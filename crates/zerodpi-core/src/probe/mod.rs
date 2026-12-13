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

use crate::config::{AppConfig, FitnessConfig, InterfaceMode, TargetSpec};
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
            let (report, saw_v6_fallback) =
                probe_single_target_with_diag(&target, &clients, &cfg, direct_if_index).await;
            if let Ok(mut set) = active.lock() {
                set.remove(&target.host);
            }
            (idx, report, saw_v6_fallback)
        });
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
    ticker.tick().await;

    let mut indexed_domains: Vec<(usize, DomainReport)> = Vec::with_capacity(total);
    let mut saw_any_v6_fallback = false;
    let mut completed = 0usize;

    while completed < total {
        tokio::select! {
            maybe = join_set.join_next() => {
                match maybe {
                    Some(Ok((idx, rep, v6_fallback))) => {
                        completed += 1;
                        saw_any_v6_fallback |= v6_fallback;
                        if let Some(log) = audit {
                            for p in &rep.probes {
                                log.info(
                                    "probe",
                                    &format!(
                                        "host={} proto={} verdict={} med_ms={} med_bytes={} med_kbps={:?} ok={}/{} status={:?}",
                                        rep.host,
                                        p.protocol.short_name(),
                                        p.verdict.badge(),
                                        p.median_latency_ms,
                                        p.median_bytes_read,
                                        p.median_throughput_kbps,
                                        p.successes,
                                        p.attempts,
                                        p.http_status
                                    ),
                                );
                            }
                            log.info(
                                "probe",
                                &format!(
                                    "domain_summary host={} status={} score={:.3} med_ms={} mbps={:?}",
                                    rep.host,
                                    rep.status.label(),
                                    rep.domain_score,
                                    rep.median_latency_ms,
                                    rep.throughput_mbps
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

    let mut report = compute_scan_report_with_speed(
        domains,
        probe_cfg.interface,
        direct_if_index,
        complexity_units,
        app_cfg.fitness.latency_penalty_per_sec,
        app_cfg.fitness.complexity_penalty_per_unit,
        app_cfg.fitness.slow_throughput_penalty_max,
        app_cfg.fitness.min_good_throughput_mbps,
    );

    if saw_any_v6_fallback {
        report.broken_ipv6_detected = true;
        let msg = "Обнаружен сломанный IPv6 у провайдера (выполнен fallback на IPv4)".to_string();
        if !report.diagnosis_summary.contains(&msg) {
            report.diagnosis_summary.push(msg);
        }
    }

    if !report.domains.is_empty()
        && report
            .domains
            .iter()
            .all(|d| !matches!(d.status, DomainStatus::Ok | DomainStatus::PartialBypass))
    {
        let (cf_ok, dom_ok) = check_control_connectivity(Duration::from_secs(2)).await;
        apply_control_diagnostics(&mut report, cf_ok, dom_ok);
    }

    if let Some(log) = audit {
        log.info(
            "probe",
            &format!(
                "scan_done fitness={:.4} success_ratio={:.4} latency_penalty={:.4} throughput_penalty={:.4} avg_mbps={:?} needs_tunnel={} network_down={} whitelist_suspected={} broken_ipv6={}",
                report.fitness,
                report.raw_success_ratio,
                report.latency_penalty,
                report.throughput_penalty,
                report.avg_throughput_mbps,
                report.needs_tunnel.len(),
                report.network_down,
                report.whitelist_suspected,
                report.broken_ipv6_detected
            ),
        );
        log.log_memory("probe");
    }

    report
}

async fn check_control_connectivity(connect_timeout: Duration) -> (bool, bool) {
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
    (matches!(r1, Ok(Ok(_))), matches!(r2, Ok(Ok(_))))
}

pub fn apply_control_diagnostics(report: &mut ScanReport, cloudflare_ok: bool, domestic_ok: bool) {
    let all_failed = !report.domains.is_empty()
        && report
            .domains
            .iter()
            .all(|d| !matches!(d.status, DomainStatus::Ok | DomainStatus::PartialBypass));
    if !all_failed {
        return;
    }

    if !cloudflare_ok && !domestic_ok {
        report.network_down = true;
        report.needs_tunnel.clear();
        let msg = "Отсутствует доступ в интернет (контрольные узлы 1.1.1.1 и 77.88.8.8 недоступны)"
            .to_string();
        if !report.diagnosis_summary.contains(&msg) {
            report.diagnosis_summary.push(msg);
        }
    } else if !cloudflare_ok && domestic_ok {
        report.whitelist_suspected = true;
        for d in &mut report.domains {
            if matches!(
                d.status,
                DomainStatus::IpBlocked | DomainStatus::NeedsTunnel
            ) {
                d.status = DomainStatus::WhitelistSuspected;
            }
        }
        report.needs_tunnel.clear();
        let msg = "Подозрение на белые списки (внешний релей/Cloudflare недоступен при рабочем локальном узле)"
            .to_string();
        if !report.diagnosis_summary.contains(&msg) {
            report.diagnosis_summary.push(msg);
        }
    }
}

pub fn apply_network_down_status(report: &mut ScanReport, control_reachable: bool) {
    apply_control_diagnostics(report, control_reachable, control_reachable);
}

async fn probe_single_target_with_diag(
    target: &TargetSpec,
    clients: &TlsClients,
    cfg: &crate::config::ProbeConfig,
    direct_if_index: Option<u32>,
) -> (DomainReport, bool) {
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

    let mut per_proto_samples = Vec::with_capacity(protocols.len());
    let mut saw_v6_fallback = false;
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
            if s.error_code.as_deref() == Some("broken_ipv6_fallback")
                || s.verdict == ProbeVerdict::BrokenIpv6
            {
                saw_v6_fallback = true;
            }
            samples.push(s);
        }
        per_proto_samples.push((proto, samples));
    }

    if saw_v6_fallback {
        for (_, samples) in &mut per_proto_samples {
            for s in samples {
                if s.error_code.as_deref() == Some("tcp_v6_only:TimedOut") {
                    s.verdict = ProbeVerdict::BrokenIpv6;
                }
            }
        }
    }

    let aggregated = per_proto_samples
        .into_iter()
        .map(|(proto, samples)| aggregate_samples(proto, &samples))
        .collect();

    (summarize_domain(target, aggregated), saw_v6_fallback)
}

pub fn aggregate_samples(
    protocol: ProbeProtocol,
    samples: &[SingleProbeSample],
) -> AggregatedProbeResult {
    let attempts = samples.len();
    let successes = samples.iter().filter(|s| s.verdict.is_ok()).count();

    let mut latencies: Vec<u64> = samples.iter().map(|s| s.latency_ms).collect();
    let mut bytes: Vec<usize> = samples.iter().map(|s| s.bytes_read).collect();
    let mut throughputs: Vec<u64> = samples
        .iter()
        .filter_map(|s| s.throughput_kbps.map(u64::from))
        .collect();

    let median_latency_ms = median_u64(&mut latencies);
    let median_bytes_read = median_usize(&mut bytes);
    let median_throughput_kbps = if throughputs.is_empty() {
        None
    } else {
        Some(median_u64(&mut throughputs).min(u32::MAX as u64) as u32)
    };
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
        median_throughput_kbps,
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
    let has_16kb_freeze = applicable
        .iter()
        .any(|p| p.verdict == ProbeVerdict::Dpi16KbFreeze);

    let status = if has_16kb_freeze {
        DomainStatus::Freeze16Kb
    } else if total_applicable > 0 && ok_count == total_applicable {
        DomainStatus::Ok
    } else if ok_count > 0 {
        DomainStatus::PartialBypass
    } else if applicable
        .iter()
        .any(|p| p.verdict == ProbeVerdict::DnsSpoofed)
    {
        DomainStatus::DnsSpoofed
    } else if applicable
        .iter()
        .any(|p| p.verdict == ProbeVerdict::DnsError)
    {
        DomainStatus::DnsError
    } else if applicable
        .iter()
        .any(|p| p.verdict == ProbeVerdict::ConnRefused)
    {
        DomainStatus::ConnRefused
    } else if applicable
        .iter()
        .any(|p| p.verdict == ProbeVerdict::MtuBlackhole)
    {
        DomainStatus::MtuBlackhole
    } else if applicable
        .iter()
        .any(|p| p.verdict == ProbeVerdict::BrokenIpv6)
    {
        DomainStatus::BrokenIpv6
    } else if applicable.iter().any(|p| p.verdict.is_tunnel_candidate()) {
        DomainStatus::IpBlocked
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

    let mut tputs: Vec<u64> = applicable
        .iter()
        .filter_map(|p| p.median_throughput_kbps.map(u64::from))
        .collect();
    let throughput_mbps = if tputs.is_empty() {
        None
    } else {
        Some(median_u64(&mut tputs) as f64 / 1000.0)
    };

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
        throughput_mbps,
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
    let defaults = FitnessConfig::default();
    compute_scan_report_with_speed(
        domains,
        interface_mode,
        direct_if_index,
        complexity_units,
        latency_penalty_per_sec,
        complexity_penalty_per_unit,
        defaults.slow_throughput_penalty_max,
        defaults.min_good_throughput_mbps,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn compute_scan_report_with_speed(
    domains: Vec<DomainReport>,
    interface_mode: InterfaceMode,
    direct_if_index: Option<u32>,
    complexity_units: usize,
    latency_penalty_per_sec: f64,
    complexity_penalty_per_unit: f64,
    slow_throughput_penalty_max: f64,
    min_good_throughput_mbps: f64,
) -> ScanReport {
    let mut needs_tunnel = Vec::new();
    let mut active_weight_sum = 0.0;
    let mut weighted_ok_sum = 0.0;
    let mut active_latencies = Vec::new();
    let mut active_throughputs = Vec::new();

    let mut broken_ipv6_detected = false;
    let mut whitelist_suspected = false;
    let mut dns_spoofed_hosts = Vec::new();
    let mut dns_error_hosts = Vec::new();
    let mut conn_refused_hosts = Vec::new();
    let mut mtu_blackhole_hosts = Vec::new();
    let mut freeze_16kb_hosts = Vec::new();

    for d in &domains {
        if d.status == DomainStatus::BrokenIpv6
            || d.probes
                .iter()
                .any(|p| p.verdict == ProbeVerdict::BrokenIpv6)
        {
            broken_ipv6_detected = true;
        }
        match d.status {
            DomainStatus::IpBlocked | DomainStatus::NeedsTunnel => {
                needs_tunnel.push(d.host.clone());
                continue;
            }
            DomainStatus::DnsSpoofed => dns_spoofed_hosts.push(d.host.clone()),
            DomainStatus::DnsError => dns_error_hosts.push(d.host.clone()),
            DomainStatus::ConnRefused => conn_refused_hosts.push(d.host.clone()),
            DomainStatus::MtuBlackhole => mtu_blackhole_hosts.push(d.host.clone()),
            DomainStatus::Freeze16Kb => freeze_16kb_hosts.push(d.host.clone()),
            DomainStatus::WhitelistSuspected => whitelist_suspected = true,
            DomainStatus::Ok
            | DomainStatus::PartialBypass
            | DomainStatus::DpiBlocked
            | DomainStatus::BrokenIpv6 => {}
        }
        active_weight_sum += d.weight;
        weighted_ok_sum += d.weight * d.domain_score;
        active_latencies.push(d.median_latency_ms);
        if let Some(mbps) = d.throughput_mbps {
            active_throughputs.push(mbps);
        }
    }

    let raw_success_ratio = if active_weight_sum > 0.0 {
        weighted_ok_sum / active_weight_sum
    } else {
        0.0
    };

    let med_lat_ms = median_u64(&mut active_latencies);
    let latency_penalty = (med_lat_ms as f64 / 1000.0) * latency_penalty_per_sec;
    let complexity_penalty = complexity_units as f64 * complexity_penalty_per_unit;

    let avg_throughput_mbps = if active_throughputs.is_empty() {
        None
    } else {
        Some(active_throughputs.iter().sum::<f64>() / active_throughputs.len() as f64)
    };
    let throughput_penalty = match avg_throughput_mbps {
        Some(mbps) if min_good_throughput_mbps > 0.0 && mbps < min_good_throughput_mbps => {
            let deficit = (min_good_throughput_mbps - mbps.max(0.0)) / min_good_throughput_mbps;
            (deficit * slow_throughput_penalty_max).clamp(0.0, slow_throughput_penalty_max)
        }
        _ => 0.0,
    };

    let fitness =
        (raw_success_ratio - latency_penalty - complexity_penalty - throughput_penalty).max(0.0);

    let mut diagnosis_summary = Vec::new();
    if broken_ipv6_detected {
        diagnosis_summary.push(
            "Обнаружен сломанный IPv6 у провайдера (fallback на IPv4 или недоступность IPv6)"
                .to_string(),
        );
    }
    if !dns_spoofed_hosts.is_empty() {
        diagnosis_summary.push(format!(
            "Подмена DNS (заглушка): {}",
            dns_spoofed_hosts.join(", ")
        ));
    }
    if !dns_error_hosts.is_empty() {
        diagnosis_summary.push(format!(
            "Ошибка DNS (домен не найден/таймаут DNS): {}",
            dns_error_hosts.join(", ")
        ));
    }
    if !conn_refused_hosts.is_empty() {
        diagnosis_summary.push(format!(
            "Порт закрыт / отказ соединения: {}",
            conn_refused_hosts.join(", ")
        ));
    }
    if !mtu_blackhole_hosts.is_empty() {
        diagnosis_summary.push(format!(
            "Потеря крупных пакетов (MTU): {}",
            mtu_blackhole_hosts.join(", ")
        ));
    }
    if !freeze_16kb_hosts.is_empty() {
        diagnosis_summary.push(format!(
            "Обрыв на ~16 КБ (ТСПУ): {}",
            freeze_16kb_hosts.join(", ")
        ));
    }
    if !needs_tunnel.is_empty() {
        diagnosis_summary.push(format!(
            "Блокировка IP (нужен релей/VPN): {}",
            needs_tunnel.join(", ")
        ));
    }
    if whitelist_suspected {
        diagnosis_summary.push(
            "Подозрение на белые списки (внешний релей/Cloudflare тоже недоступен)".to_string(),
        );
    }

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
        avg_throughput_mbps,
        throughput_penalty,
        broken_ipv6_detected,
        whitelist_suspected,
        diagnosis_summary,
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
            ProbeVerdict::IpBlocked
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
                throughput_mbps: None,
            },
            DomainReport {
                name: "Half".into(),
                host: "half.example".into(),
                weight: 1.0,
                status: DomainStatus::PartialBypass,
                probes: vec![],
                domain_score: 0.5,
                median_latency_ms: 400,
                throughput_mbps: None,
            },
            DomainReport {
                name: "IPBlocked".into(),
                host: "blocked.example".into(),
                weight: 5.0,
                status: DomainStatus::NeedsTunnel,
                probes: vec![],
                domain_score: 0.0,
                median_latency_ms: 3000,
                throughput_mbps: None,
            },
        ];

        let report = compute_scan_report(domains, InterfaceMode::System, None, 10, 0.05, 0.002);
        // Active weights: 2.0 * 1.0 + 1.0 * 0.5 = 2.5 / 3.0 = 0.833333...
        assert!((report.raw_success_ratio - (2.5 / 3.0)).abs() < 1e-6);
        // Median latency of [200, 400] = 300ms -> 0.3 * 0.05 = 0.015
        assert!((report.latency_penalty - 0.015).abs() < 1e-6);
        // Complexity: 10 * 0.002 = 0.02
        assert!((report.complexity_penalty - 0.02).abs() < 1e-6);
        assert_eq!(report.throughput_penalty, 0.0);
        assert_eq!(report.needs_tunnel, vec!["blocked.example".to_string()]);
        assert!((report.fitness - (2.5 / 3.0 - 0.015 - 0.02)).abs() < 1e-6);
    }

    #[test]
    fn test_speedtest_penalty_in_fitness_and_aggregate() {
        let samples = vec![
            SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: 100,
                bytes_read: 65536,
                http_status: Some(200),
                alpn: Some("h2".into()),
                error_code: None,
                throughput_kbps: Some(200),
            },
            SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: 120,
                bytes_read: 65536,
                http_status: Some(200),
                alpn: Some("h2".into()),
                error_code: None,
                throughput_kbps: Some(15_000),
            },
            SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: 110,
                bytes_read: 65536,
                http_status: Some(200),
                alpn: Some("h2".into()),
                error_code: None,
                throughput_kbps: Some(250),
            },
        ];
        let agg = aggregate_samples(ProbeProtocol::Http2Bulk, &samples);
        assert_eq!(agg.median_throughput_kbps, Some(250));

        let make_domain = |mbps: Option<f64>| {
            vec![DomainReport {
                name: "YT".into(),
                host: "www.youtube.com".into(),
                weight: 1.0,
                status: DomainStatus::Ok,
                probes: vec![],
                domain_score: 1.0,
                median_latency_ms: 100,
                throughput_mbps: mbps,
            }]
        };

        let fast = compute_scan_report_with_speed(
            make_domain(Some(15.0)),
            InterfaceMode::System,
            None,
            0,
            0.05,
            0.002,
            0.15,
            2.0,
        );
        let slow = compute_scan_report_with_speed(
            make_domain(Some(0.2)),
            InterfaceMode::System,
            None,
            0,
            0.05,
            0.002,
            0.15,
            2.0,
        );
        let none_speed = compute_scan_report_with_speed(
            make_domain(None),
            InterfaceMode::System,
            None,
            0,
            0.05,
            0.002,
            0.15,
            2.0,
        );

        assert_eq!(fast.throughput_penalty, 0.0);
        assert_eq!(none_speed.throughput_penalty, 0.0);
        assert!((fast.fitness - none_speed.fitness).abs() < 1e-6);
        assert!(slow.throughput_penalty > 0.13);
        assert!(slow.fitness < fast.fitness);
    }

    #[test]
    fn test_needs_tunnel_excludes_dns_connrefused_ipv6_mtu() {
        let make = |host: &str, status: DomainStatus| DomainReport {
            name: host.into(),
            host: host.into(),
            weight: 1.0,
            status,
            probes: vec![],
            domain_score: 0.0,
            median_latency_ms: 100,
            throughput_mbps: None,
        };
        let rep = compute_scan_report(
            vec![
                make("dns-err.example", DomainStatus::DnsError),
                make("dns-spoof.example", DomainStatus::DnsSpoofed),
                make("conn-ref.example", DomainStatus::ConnRefused),
                make("v6-broken.example", DomainStatus::BrokenIpv6),
                make("mtu-drop.example", DomainStatus::MtuBlackhole),
                make("real-ip-block.example", DomainStatus::IpBlocked),
            ],
            InterfaceMode::System,
            None,
            0,
            0.05,
            0.002,
        );

        assert_eq!(rep.needs_tunnel, vec!["real-ip-block.example".to_string()]);
        assert!(rep.broken_ipv6_detected);
        assert!(!rep.diagnosis_summary.is_empty());
    }

    #[test]
    fn test_apply_control_diagnostics_whitelist_vs_offline() {
        let failed = vec![DomainReport {
            name: "YT".into(),
            host: "www.youtube.com".into(),
            weight: 1.0,
            status: DomainStatus::IpBlocked,
            probes: vec![],
            domain_score: 0.0,
            median_latency_ms: 3000,
            throughput_mbps: None,
        }];

        let mut rep_wl =
            compute_scan_report(failed.clone(), InterfaceMode::System, None, 1, 0.05, 0.002);
        apply_control_diagnostics(&mut rep_wl, false, true);
        assert!(!rep_wl.network_down);
        assert!(rep_wl.whitelist_suspected);
        assert_eq!(rep_wl.domains[0].status, DomainStatus::WhitelistSuspected);
        assert!(rep_wl.needs_tunnel.is_empty());

        let mut rep_off = compute_scan_report(failed, InterfaceMode::System, None, 1, 0.05, 0.002);
        apply_control_diagnostics(&mut rep_off, false, false);
        assert!(rep_off.network_down);
        assert!(!rep_off.whitelist_suspected);
        assert!(rep_off.needs_tunnel.is_empty());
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
            throughput_mbps: None,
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

    #[test]
    fn test_old_cached_scan_report_json_deserializes_with_defaults() {
        let legacy_json = r#"{
            "timestamp": "2026-01-01T00:00:00Z",
            "interface_mode": "system",
            "direct_if_index": null,
            "fitness": 0.91,
            "raw_success_ratio": 0.95,
            "latency_penalty": 0.02,
            "complexity_penalty": 0.02,
            "domains": [
                {
                    "name": "YT",
                    "host": "www.youtube.com",
                    "weight": 1.5,
                    "status": "ok",
                    "probes": [
                        {
                            "protocol": "http2_bulk",
                            "verdict": "ok",
                            "median_latency_ms": 120,
                            "median_bytes_read": 65536,
                            "attempts": 3,
                            "successes": 3,
                            "alpn": "h2",
                            "http_status": 200
                        }
                    ],
                    "domain_score": 1.0,
                    "median_latency_ms": 120
                }
            ],
            "needs_tunnel": []
        }"#;

        let decoded: ScanReport =
            serde_json::from_str(legacy_json).expect("legacy ScanReport json");
        assert_eq!(decoded.avg_throughput_mbps, None);
        assert_eq!(decoded.throughput_penalty, 0.0);
        assert!(!decoded.broken_ipv6_detected);
        assert!(!decoded.whitelist_suspected);
        assert!(decoded.diagnosis_summary.is_empty());
        assert_eq!(decoded.domains[0].throughput_mbps, None);
        assert_eq!(decoded.domains[0].probes[0].median_throughput_kbps, None);
    }

    #[test]
    fn test_summarize_domain_multi_cause_priority_and_speed() {
        let target = TargetSpec {
            name: "Test".into(),
            host: "test.example".into(),
            port: 443,
            path: "/".into(),
            weight: 1.0,
            tls12: true,
            tls13: true,
            http2: true,
            bulk_64kb: true,
            quic: false,
            discord_udp: false,
        };
        let make_probe = |protocol, verdict, kbps| AggregatedProbeResult {
            protocol,
            verdict,
            median_latency_ms: 100,
            median_bytes_read: 0,
            attempts: 1,
            successes: usize::from(verdict == ProbeVerdict::Ok),
            alpn: None,
            http_status: None,
            median_throughput_kbps: kbps,
        };

        let ok_rep = summarize_domain(
            &target,
            vec![
                make_probe(ProbeProtocol::Tls13, ProbeVerdict::Ok, None),
                make_probe(ProbeProtocol::Http2Bulk, ProbeVerdict::Ok, Some(3500)),
            ],
        );
        assert_eq!(ok_rep.status, DomainStatus::Ok);
        assert_eq!(ok_rep.throughput_mbps, Some(3.5));

        let spoof_rep = summarize_domain(
            &target,
            vec![make_probe(
                ProbeProtocol::Tls13,
                ProbeVerdict::DnsSpoofed,
                None,
            )],
        );
        assert_eq!(spoof_rep.status, DomainStatus::DnsSpoofed);

        let mtu_rep = summarize_domain(
            &target,
            vec![make_probe(
                ProbeProtocol::Http2Bulk,
                ProbeVerdict::MtuBlackhole,
                None,
            )],
        );
        assert_eq!(mtu_rep.status, DomainStatus::MtuBlackhole);

        let v6_rep = summarize_domain(
            &target,
            vec![make_probe(
                ProbeProtocol::Tls13,
                ProbeVerdict::BrokenIpv6,
                None,
            )],
        );
        assert_eq!(v6_rep.status, DomainStatus::BrokenIpv6);
    }
}
