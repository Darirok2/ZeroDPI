pub mod discord_udp;
pub mod fingerprint;
pub mod model;
pub mod net;
pub mod quic;
pub mod tls_http;

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::MissedTickBehavior;

use crate::config::{AppConfig, InterfaceMode, TargetSpec};
use crate::logging::AuditLogger;

use discord_udp::probe_stun_udp;
pub use fingerprint::{
    ClientHelloOutcome, DpiFingerprint, DpiType, FingerprintObservations, TtlProbeSignal,
    TtlSearchResult, binary_search_ttl_hop, build_probe_client_hello,
    classify_fingerprint_observations, fooling_mode_name, parse_fooling_mode,
    probe_dpi_fingerprint, probe_evaluator_fooling, probe_evaluator_fooling_on_targets,
};
pub use model::{
    AggregatedProbeResult, DomainReport, DomainStatus, ProbeProtocol, ProbeVerdict, ScanReport,
    SingleProbeSample,
};
use quic::probe_quic;
use tls_http::{TlsClients, TlsVersionChoice, probe_http2_bulk, probe_tls_handshake};
pub use tls_http::{discover_local_youtube_ggc_targets, extract_googlevideo_hosts_from_html};

/// Appends up to 2 ISP-assigned YouTube GGC hosts once if not already in `targets`.
pub async fn append_local_youtube_ggc_targets(
    targets: &mut Vec<TargetSpec>,
    app_cfg: &AppConfig,
    audit: Option<&AuditLogger>,
) {
    let discovered = discover_local_youtube_ggc_targets(app_cfg, audit).await;
    for t in discovered {
        if !targets
            .iter()
            .any(|existing| existing.host.eq_ignore_ascii_case(&t.host))
        {
            targets.push(t);
        }
    }
}

#[derive(Debug, Clone)]
pub enum ScanProgressEvent<'a> {
    Started {
        total_targets: usize,
        repeats: usize,
    },
    DomainDone {
        completed: usize,
        total: usize,
        elapsed_ms: u64,
        report: &'a DomainReport,
    },
    Heartbeat {
        completed: usize,
        total: usize,
        elapsed_secs: u64,
        active_hosts: Vec<String>,
    },
    Cancelled {
        completed: usize,
        total: usize,
    },
}

pub async fn run_scan(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    complexity_units: usize,
    iface_override: Option<InterfaceMode>,
    repeats_override: Option<usize>,
    audit: Option<&AuditLogger>,
) -> ScanReport {
    run_scan_with_progress(
        app_cfg,
        targets,
        complexity_units,
        iface_override,
        repeats_override,
        audit,
        None,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_scan_with_progress(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    complexity_units: usize,
    iface_override: Option<InterfaceMode>,
    repeats_override: Option<usize>,
    audit: Option<&AuditLogger>,
    cancel_check: Option<&dyn Fn() -> bool>,
    mut on_progress: Option<&mut dyn FnMut(ScanProgressEvent<'_>)>,
) -> ScanReport {
    let mut probe_cfg = app_cfg.probe.clone();
    if let Some(iface) = iface_override {
        probe_cfg.interface = iface;
    }
    if let Some(r) = repeats_override {
        probe_cfg.repeats = r.max(1);
    }

    let direct_if_index = match probe_cfg.interface {
        InterfaceMode::System => None,
        InterfaceMode::Direct => probe_cfg.direct_if_index,
    };

    if let Some(log) = audit {
        log.info(
            "probe",
            &format!(
                "scan_begin targets={} repeats={} interface={:?} direct_if_index={:?}",
                targets.len(),
                probe_cfg.repeats,
                probe_cfg.interface,
                direct_if_index
            ),
        );
    }

    let total = targets.len();
    let scan_start = Instant::now();
    if let Some(cb) = on_progress.as_deref_mut() {
        cb(ScanProgressEvent::Started {
            total_targets: total,
            repeats: probe_cfg.repeats,
        });
    }

    let clients = Arc::new(TlsClients::build());
    let sem = Arc::new(Semaphore::new(probe_cfg.max_concurrency.max(1)));
    let probe_cfg = Arc::new(probe_cfg);
    let active = Arc::new(Mutex::new(BTreeSet::<String>::new()));

    let mut join_set = JoinSet::new();
    for (idx, target) in targets.iter().cloned().enumerate() {
        let sem = sem.clone();
        let clients = clients.clone();
        let cfg = probe_cfg.clone();
        let active = active.clone();
        join_set.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore open");
            if let Ok(mut set) = active.lock() {
                set.insert(target.host.clone());
            }
            let report = probe_single_target(&target, &clients, &cfg, direct_if_index).await;
            if let Ok(mut set) = active.lock() {
                set.remove(&target.host);
            }
            (idx, report)
        });
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticker.tick().await;

    let mut indexed_domains: Vec<(usize, DomainReport)> = Vec::with_capacity(total);
    let mut completed = 0usize;

    while completed < total {
        tokio::select! {
            maybe = join_set.join_next() => {
                match maybe {
                    Some(Ok((idx, rep))) => {
                        completed += 1;
                        if let Some(log) = audit {
                            for p in &rep.probes {
                                log.info(
                                    "probe",
                                    &format!(
                                        "host={} proto={} verdict={} med_ms={} med_bytes={} ok={}/{} status={:?}",
                                        rep.host,
                                        p.protocol.short_name(),
                                        p.verdict.badge(),
                                        p.median_latency_ms,
                                        p.median_bytes_read,
                                        p.successes,
                                        p.attempts,
                                        p.http_status
                                    ),
                                );
                            }
                            log.info(
                                "probe",
                                &format!(
                                    "domain_summary host={} status={} score={:.3} med_ms={}",
                                    rep.host,
                                    rep.status.label(),
                                    rep.domain_score,
                                    rep.median_latency_ms
                                ),
                            );
                        }
                        if let Some(cb) = on_progress.as_deref_mut() {
                            cb(ScanProgressEvent::DomainDone {
                                completed,
                                total,
                                elapsed_ms: scan_start.elapsed().as_millis().min(u64::MAX as u128) as u64,
                                report: &rep,
                            });
                        }
                        indexed_domains.push((idx, rep));
                    }
                    Some(Err(_)) => {
                        completed += 1;
                    }
                    None => break,
                }
            }
            _ = ticker.tick() => {
                if cancel_check.is_some_and(|f| f()) {
                    join_set.abort_all();
                    if let Some(cb) = on_progress.as_deref_mut() {
                        cb(ScanProgressEvent::Cancelled { completed, total });
                    }
                    break;
                }
                if let Some(cb) = on_progress.as_deref_mut() {
                    let active_hosts = active
                        .lock()
                        .map(|s| s.iter().cloned().collect::<Vec<_>>())
                        .unwrap_or_default();
                    cb(ScanProgressEvent::Heartbeat {
                        completed,
                        total,
                        elapsed_secs: scan_start.elapsed().as_secs(),
                        active_hosts,
                    });
                }
            }
        }
    }

    indexed_domains.sort_by_key(|(idx, _)| *idx);
    let domains: Vec<DomainReport> = indexed_domains.into_iter().map(|(_, r)| r).collect();

    let mut report = compute_scan_report(
        domains,
        probe_cfg.interface,
        direct_if_index,
        complexity_units,
        app_cfg.fitness.latency_penalty_per_sec,
        app_cfg.fitness.complexity_penalty_per_unit,
    );

    if !report.domains.is_empty()
        && report
            .domains
            .iter()
            .all(|d| !matches!(d.status, DomainStatus::Ok | DomainStatus::PartialBypass))
    {
        let ctrl_ok = check_control_connectivity(Duration::from_secs(2)).await;
        apply_network_down_status(&mut report, ctrl_ok);
    }

    if let Some(log) = audit {
        log.info(
            "probe",
            &format!(
                "scan_done fitness={:.4} success_ratio={:.4} latency_penalty={:.4} needs_tunnel={} network_down={}",
                report.fitness,
                report.raw_success_ratio,
                report.latency_penalty,
                report.needs_tunnel.len(),
                report.network_down
            ),
        );
        log.log_memory("probe");
    }

    report
}

async fn check_control_connectivity(connect_timeout: Duration) -> bool {
    let (r1, r2) = tokio::join!(
        tokio::time::timeout(
            connect_timeout,
            tokio::net::TcpStream::connect("1.1.1.1:443")
        ),
        tokio::time::timeout(
            connect_timeout,
            tokio::net::TcpStream::connect("77.88.8.8:443")
        ),
    );
    matches!(r1, Ok(Ok(_))) || matches!(r2, Ok(Ok(_)))
}

pub fn apply_network_down_status(report: &mut ScanReport, control_reachable: bool) {
    let all_failed = !report.domains.is_empty()
        && report
            .domains
            .iter()
            .all(|d| !matches!(d.status, DomainStatus::Ok | DomainStatus::PartialBypass));
    if all_failed && !control_reachable {
        report.network_down = true;
        report.needs_tunnel.clear();
    }
}

async fn probe_single_target(
    target: &TargetSpec,
    clients: &TlsClients,
    cfg: &crate::config::ProbeConfig,
    direct_if_index: Option<u32>,
) -> DomainReport {
    let mut protocols = Vec::new();
    if target.tls12 {
        protocols.push(ProbeProtocol::Tls12);
    }
    if target.tls13 {
        protocols.push(ProbeProtocol::Tls13);
    }
    if target.http2 {
        protocols.push(ProbeProtocol::Http2Bulk);
    }
    if target.quic {
        protocols.push(ProbeProtocol::Quic);
    }
    if target.discord_udp {
        protocols.push(ProbeProtocol::DiscordUdp);
    }

    let mut aggregated = Vec::with_capacity(protocols.len());
    for proto in protocols {
        let mut samples = Vec::with_capacity(cfg.repeats);
        for _ in 0..cfg.repeats {
            let s = match proto {
                ProbeProtocol::Tls12 => {
                    probe_tls_handshake(
                        &target.host,
                        target.port,
                        TlsVersionChoice::Tls12,
                        clients,
                        cfg,
                        direct_if_index,
                    )
                    .await
                }
                ProbeProtocol::Tls13 => {
                    probe_tls_handshake(
                        &target.host,
                        target.port,
                        TlsVersionChoice::Tls13,
                        clients,
                        cfg,
                        direct_if_index,
                    )
                    .await
                }
                ProbeProtocol::Http2Bulk => {
                    probe_http2_bulk(
                        &target.host,
                        target.port,
                        &target.path,
                        target.bulk_64kb,
                        clients,
                        cfg,
                        direct_if_index,
                    )
                    .await
                }
                ProbeProtocol::Quic => {
                    probe_quic(&target.host, target.port, clients, cfg, direct_if_index).await
                }
                ProbeProtocol::DiscordUdp => {
                    probe_stun_udp(&target.host, target.port, cfg, direct_if_index).await
                }
            };
            samples.push(s);
        }
        aggregated.push(aggregate_samples(proto, &samples));
    }

    summarize_domain(target, aggregated)
}

pub fn aggregate_samples(
    protocol: ProbeProtocol,
    samples: &[SingleProbeSample],
) -> AggregatedProbeResult {
    let attempts = samples.len();
    let successes = samples.iter().filter(|s| s.verdict.is_ok()).count();

    let mut latencies: Vec<u64> = samples.iter().map(|s| s.latency_ms).collect();
    let mut bytes: Vec<usize> = samples.iter().map(|s| s.bytes_read).collect();

    let median_latency_ms = median_u64(&mut latencies);
    let median_bytes_read = median_usize(&mut bytes);
    let verdict = majority_verdict(samples);

    let alpn = samples.iter().find_map(|s| s.alpn.clone());
    let http_status = samples.iter().find_map(|s| s.http_status);

    AggregatedProbeResult {
        protocol,
        verdict,
        median_latency_ms,
        median_bytes_read,
        attempts,
        successes,
        alpn,
        http_status,
    }
}

pub fn median_u64(values: &mut [u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2
    }
}

pub fn median_usize(values: &mut [usize]) -> usize {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2
    }
}

fn majority_verdict(samples: &[SingleProbeSample]) -> ProbeVerdict {
    if samples.is_empty() {
        return ProbeVerdict::OtherError;
    }
    let ok_count = samples.iter().filter(|s| s.verdict.is_ok()).count();
    if ok_count * 2 >= samples.len() {
        return ProbeVerdict::Ok;
    }
    if samples
        .iter()
        .any(|s| s.verdict == ProbeVerdict::Dpi16KbFreeze)
    {
        return ProbeVerdict::Dpi16KbFreeze;
    }
    let mut counts: HashMap<ProbeVerdict, usize> = HashMap::new();
    for s in samples {
        if !s.verdict.is_ok() {
            *counts.entry(s.verdict).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(v, _)| v)
        .unwrap_or(ProbeVerdict::OtherError)
}

pub fn summarize_domain(target: &TargetSpec, probes: Vec<AggregatedProbeResult>) -> DomainReport {
    let applicable: Vec<&AggregatedProbeResult> = probes
        .iter()
        .filter(|p| p.verdict != ProbeVerdict::ProtocolUnsupported)
        .collect();

    let total_applicable = applicable.len();
    let ok_count = applicable.iter().filter(|p| p.verdict.is_ok()).count();
    let tunnel_count = applicable
        .iter()
        .filter(|p| p.verdict == ProbeVerdict::NeedsTunnel)
        .count();
    let has_16kb_freeze = applicable
        .iter()
        .any(|p| p.verdict == ProbeVerdict::Dpi16KbFreeze);

    let status = if total_applicable > 0 && tunnel_count == total_applicable {
        DomainStatus::NeedsTunnel
    } else if has_16kb_freeze {
        DomainStatus::Freeze16Kb
    } else if ok_count == total_applicable && total_applicable > 0 {
        DomainStatus::Ok
    } else if ok_count > 0 {
        DomainStatus::PartialBypass
    } else if tunnel_count > 0 {
        DomainStatus::NeedsTunnel
    } else {
        DomainStatus::DpiBlocked
    };

    let domain_score = if total_applicable == 0 {
        0.0
    } else {
        ok_count as f64 / total_applicable as f64
    };

    let mut lats: Vec<u64> = applicable
        .iter()
        .filter(|p| p.verdict.is_ok())
        .map(|p| p.median_latency_ms)
        .collect();
    if lats.is_empty() {
        lats = applicable.iter().map(|p| p.median_latency_ms).collect();
    }
    let median_latency_ms = median_u64(&mut lats);

    DomainReport {
        name: target.name.clone(),
        host: if target.port == 443 {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        },
        weight: target.weight,
        status,
        probes,
        domain_score,
        median_latency_ms,
    }
}

pub fn compute_scan_report(
    domains: Vec<DomainReport>,
    interface_mode: InterfaceMode,
    direct_if_index: Option<u32>,
    complexity_units: usize,
    latency_penalty_per_sec: f64,
    complexity_penalty_per_unit: f64,
) -> ScanReport {
    let mut needs_tunnel = Vec::new();
    let mut active_weight_sum = 0.0;
    let mut weighted_ok_sum = 0.0;
    let mut active_latencies = Vec::new();

    for d in &domains {
        if d.status == DomainStatus::NeedsTunnel {
            needs_tunnel.push(d.host.clone());
            continue;
        }
        active_weight_sum += d.weight;
        weighted_ok_sum += d.weight * d.domain_score;
        active_latencies.push(d.median_latency_ms);
    }

    let raw_success_ratio = if active_weight_sum > 0.0 {
        weighted_ok_sum / active_weight_sum
    } else {
        0.0
    };

    let med_lat_ms = median_u64(&mut active_latencies);
    let latency_penalty = (med_lat_ms as f64 / 1000.0) * latency_penalty_per_sec;
    let complexity_penalty = complexity_units as f64 * complexity_penalty_per_unit;
    let fitness = (raw_success_ratio - latency_penalty - complexity_penalty).max(-1.0);

    let iface_str = match interface_mode {
        InterfaceMode::System => "system",
        InterfaceMode::Direct => "direct",
    }
    .to_string();

    ScanReport {
        timestamp: Utc::now().to_rfc3339(),
        interface_mode: iface_str,
        direct_if_index,
        fitness,
        raw_success_ratio,
        latency_penalty,
        complexity_penalty,
        domains,
        needs_tunnel,
        invalid_policy: false,
        network_down: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, TargetsConfig};
    use std::io;
    use std::path::Path;

    #[test]
    fn test_median_calculation() {
        assert_eq!(median_u64(&mut []), 0);
        assert_eq!(median_u64(&mut [40, 10, 20]), 20);
        assert_eq!(median_u64(&mut [100, 10, 30, 20]), 25);
        assert_eq!(median_usize(&mut [65536, 16384, 32768]), 32768);
    }

    #[test]
    fn test_classify_16kb_freeze_vs_rst_vs_needs_tunnel() {
        assert_eq!(
            net::classify_io_error(
                net::ProbePhase::TcpConnect,
                io::ErrorKind::TimedOut,
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::NeedsTunnel
        );
        assert_eq!(
            net::classify_io_error(
                net::ProbePhase::TlsHandshake,
                io::ErrorKind::ConnectionReset,
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::DpiRst
        );
        assert_eq!(
            net::classify_io_error(
                net::ProbePhase::TlsHandshake,
                io::ErrorKind::TimedOut,
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::DpiTlsTimeout
        );
        assert_eq!(
            net::classify_io_error(
                net::ProbePhase::HttpBodyRead,
                io::ErrorKind::TimedOut,
                16384,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::Dpi16KbFreeze
        );
        assert_eq!(
            net::classify_io_error(
                net::ProbePhase::HttpBodyRead,
                io::ErrorKind::ConnectionReset,
                20480,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::Dpi16KbFreeze
        );
    }

    #[test]
    fn test_fitness_formula_penalties_and_needs_tunnel_separation() {
        let domains = vec![
            DomainReport {
                name: "OK".into(),
                host: "ok.example".into(),
                weight: 2.0,
                status: DomainStatus::Ok,
                probes: vec![],
                domain_score: 1.0,
                median_latency_ms: 200,
            },
            DomainReport {
                name: "Half".into(),
                host: "half.example".into(),
                weight: 1.0,
                status: DomainStatus::PartialBypass,
                probes: vec![],
                domain_score: 0.5,
                median_latency_ms: 400,
            },
            DomainReport {
                name: "IPBlocked".into(),
                host: "blocked.example".into(),
                weight: 5.0,
                status: DomainStatus::NeedsTunnel,
                probes: vec![],
                domain_score: 0.0,
                median_latency_ms: 3000,
            },
        ];

        let report = compute_scan_report(domains, InterfaceMode::System, None, 10, 0.05, 0.002);
        // Active weights: 2.0 * 1.0 + 1.0 * 0.5 = 2.5 / 3.0 = 0.833333...
        assert!((report.raw_success_ratio - (2.5 / 3.0)).abs() < 1e-6);
        // Median latency of [200, 400] = 300ms -> 0.3 * 0.05 = 0.015
        assert!((report.latency_penalty - 0.015).abs() < 1e-6);
        // Complexity: 10 * 0.002 = 0.02
        assert!((report.complexity_penalty - 0.02).abs() < 1e-6);
        assert_eq!(report.needs_tunnel, vec!["blocked.example".to_string()]);
        assert!((report.fitness - (2.5 / 3.0 - 0.015 - 0.02)).abs() < 1e-6);
    }

    #[test]
    fn test_load_config_and_targets_yaml() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let app =
            AppConfig::load(&root.join("config.example.yaml")).expect("load config.example.yaml");
        assert_eq!(app.safety.game_filter_locked_port, 12);
        assert!(!app.safety.auto_apply);

        let targets = TargetsConfig::load(&root.join("targets.yaml")).expect("load targets.yaml");
        assert!(targets.targets.len() >= 5);
    }

    #[test]
    fn test_read_zapret_hostlists_if_present() {
        let Ok(zdir) = std::env::var("ZERODPI_TEST_ZAPRET_DIR") else {
            return;
        };
        let list_path = Path::new(&zdir).join("lists").join("list-general.txt");
        if list_path.exists() {
            let domains = crate::config::read_zapret_hostlist(&list_path).expect("parse hostlist");
            assert!(domains.iter().any(|d| d == "discord.com"));
            assert!(!domains.iter().any(|d| d.starts_with('^')));
        }
    }

    #[test]
    fn test_extract_googlevideo_hosts_from_html() {
        let html = r#"
            {"url":"https:\/\/rr1---sn-o5035oxu-n8vl.googlevideo.com\/videoplayback?expire=1"},
            {"url":"https://rr1---sn-o5035oxu-n8vl.googlevideo.com/videoplayback?itag=18"},
            {"url":"https:\/\/rr2---sn-o5035oxu-n8vl.googlevideo.com\/initplayback"},
            {"url":"https://rr3---sn-4g5e6ns7.googlevideo.com/videoplayback"}
        "#;
        let hosts = extract_googlevideo_hosts_from_html(html, 2);
        assert_eq!(
            hosts,
            vec![
                "rr1---sn-o5035oxu-n8vl.googlevideo.com".to_string(),
                "rr2---sn-o5035oxu-n8vl.googlevideo.com".to_string(),
            ]
        );
    }

    #[test]
    fn test_apply_network_down_status_clears_needs_tunnel_on_outage() {
        let failed = vec![DomainReport {
            name: "YT".into(),
            host: "www.youtube.com".into(),
            weight: 1.0,
            status: DomainStatus::NeedsTunnel,
            probes: vec![],
            domain_score: 0.0,
            median_latency_ms: 3000,
        }];

        let mut rep_outage =
            compute_scan_report(failed.clone(), InterfaceMode::System, None, 1, 0.05, 0.002);
        assert_eq!(rep_outage.needs_tunnel, vec!["www.youtube.com".to_string()]);
        apply_network_down_status(&mut rep_outage, false);
        assert!(rep_outage.network_down);
        assert!(rep_outage.needs_tunnel.is_empty());

        let mut rep_dpi = compute_scan_report(failed, InterfaceMode::System, None, 1, 0.05, 0.002);
        apply_network_down_status(&mut rep_dpi, true);
        assert!(!rep_dpi.network_down);
        assert_eq!(rep_dpi.needs_tunnel, vec!["www.youtube.com".to_string()]);
    }
}
