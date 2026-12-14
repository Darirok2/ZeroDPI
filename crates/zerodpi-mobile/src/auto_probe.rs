//! Rootless mobile auto-probe for finding working TLS Record Split / TCP Split
//! strategies and verifying Telegram WebSocket DC reachability (`DC1..DC5`).

use std::cmp::Ordering;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

use crate::modes::MobileError;
use crate::socket_desync::{
    connect_protected_tcp, write_split_tls_client_hello, write_tls_record_split,
};

const DEFAULT_PROBE_TIMEOUT_MS: u64 = 2500;
const MIN_PROBE_TIMEOUT_MS: u64 = 200;
const MAX_PROBE_TIMEOUT_MS: u64 = 10_000;
const MAX_CONCURRENT_CANDIDATES: usize = 2;

/// Default HTTPS targets probed in Fast mode when choosing a mobile bypass strategy.
pub const DEFAULT_PROBE_TARGETS: &[&str] = &[
    "www.youtube.com:443",
    "i.ytimg.com:443",
    "discord.com:443",
    "gateway.discord.gg:443",
    "yt3.ggpht.com:443",
    "cloudflare.com:443",
];

/// Extended HTTPS targets probed in Full mode.
pub const FULL_PROBE_TARGETS: &[&str] = &[
    "www.youtube.com:443",
    "i.ytimg.com:443",
    "discord.com:443",
    "gateway.discord.gg:443",
    "yt3.ggpht.com:443",
    "cloudflare.com:443",
    "rr1---sn-4g5ednsz.googlevideo.com:443",
    "cdn.discordapp.com:443",
];

/// Default Telegram WebSocket endpoints (`DC1..DC5`).
pub const DEFAULT_TELEGRAM_DCS: &[(u8, &str)] = &[
    (1, "kws1.web.telegram.org:443"),
    (2, "kws2.web.telegram.org:443"),
    (3, "kws3.web.telegram.org:443"),
    (4, "kws4.web.telegram.org:443"),
    (5, "kws5.web.telegram.org:443"),
];

/// Probe depth selected by the user without synthetic time estimates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MobileProbeMode {
    #[default]
    Fast,
    Full,
}

/// Rootless desync technique applied during mobile probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MobileDesyncKind {
    #[default]
    TlsRecordSplit,
    TlsRecordMulti,
    TcpSplit,
    Direct,
}

/// Per-domain pass/fail breakdown reported for each mobile candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDomainProbeResult {
    pub host: String,
    pub passed: bool,
    pub latency_ms: Option<u64>,
}

/// Candidate strategy evaluated by the rootless mobile probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileCandidateSpec {
    pub id: String,
    pub name: String,
    pub split_chunk_len: usize,
    pub fake_ttl: Option<u8>,
    #[serde(default)]
    pub desync_kind: MobileDesyncKind,
}

/// Request payload accepted by `run_mobile_auto_probe` and FFI callers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MobileProbeRequest {
    pub mode: MobileProbeMode,
    pub targets: Option<Vec<String>>,
    pub telegram_dc_targets: Option<Vec<(u8, String)>>,
    pub timeout_ms: Option<u64>,
}

/// Ranked probe score for a single mobile candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileCandidateResult {
    pub id: String,
    pub name: String,
    pub split_chunk_len: usize,
    pub fake_ttl: Option<u8>,
    #[serde(default)]
    pub desync_kind: MobileDesyncKind,
    pub passed: usize,
    pub total: usize,
    pub success_ratio: f64,
    pub avg_latency_ms: u64,
    #[serde(default)]
    pub domain_results: Vec<MobileDomainProbeResult>,
}

/// Reachability status for a single Telegram datacenter (`DC1..DC5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramDcStatus {
    pub dc: u8,
    pub host: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
}

/// Full report returned by `run_mobile_auto_probe`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileProbeReport {
    pub mode: MobileProbeMode,
    pub targets_tested: usize,
    pub best_candidate_id: Option<String>,
    pub candidates: Vec<MobileCandidateResult>,
    pub telegram_dcs: Vec<TelegramDcStatus>,
    #[serde(default)]
    pub best_domain_results: Vec<MobileDomainProbeResult>,
}

/// Returns the built-in rootless mobile candidate presets for `mode`.
pub fn default_mobile_candidates(mode: MobileProbeMode) -> Vec<MobileCandidateSpec> {
    let mut list = vec![
        MobileCandidateSpec {
            id: "tls-rec-sni-mid".to_string(),
            name: "TLS Record Split (SNI-Mid)".to_string(),
            split_chunk_len: 0,
            fake_ttl: None,
            desync_kind: MobileDesyncKind::TlsRecordSplit,
        },
        MobileCandidateSpec {
            id: "tls-rec-2-sni".to_string(),
            name: "TLS Record Split-2 + SNI".to_string(),
            split_chunk_len: 2,
            fake_ttl: None,
            desync_kind: MobileDesyncKind::TlsRecordSplit,
        },
        MobileCandidateSpec {
            id: "tls-rec-3-multi".to_string(),
            name: "TLS Record 3-Frag (SNI)".to_string(),
            split_chunk_len: 2,
            fake_ttl: None,
            desync_kind: MobileDesyncKind::TlsRecordMulti,
        },
        MobileCandidateSpec {
            id: "tcp-split1-sni".to_string(),
            name: "TCP Split-1 (SNI-Edge)".to_string(),
            split_chunk_len: 1,
            fake_ttl: None,
            desync_kind: MobileDesyncKind::TcpSplit,
        },
        MobileCandidateSpec {
            id: "tcp-split2".to_string(),
            name: "TCP MultiSplit-2".to_string(),
            split_chunk_len: 2,
            fake_ttl: None,
            desync_kind: MobileDesyncKind::TcpSplit,
        },
    ];

    if mode == MobileProbeMode::Full {
        list.extend([
            MobileCandidateSpec {
                id: "tls-rec-5-sni".to_string(),
                name: "TLS Record Split-5 + SNI".to_string(),
                split_chunk_len: 5,
                fake_ttl: None,
                desync_kind: MobileDesyncKind::TlsRecordSplit,
            },
            MobileCandidateSpec {
                id: "tcp-split4".to_string(),
                name: "TCP MultiSplit-4".to_string(),
                split_chunk_len: 4,
                fake_ttl: None,
                desync_kind: MobileDesyncKind::TcpSplit,
            },
            MobileCandidateSpec {
                id: "tcp-split8".to_string(),
                name: "TCP MultiSplit-8".to_string(),
                split_chunk_len: 8,
                fake_ttl: None,
                desync_kind: MobileDesyncKind::TcpSplit,
            },
            MobileCandidateSpec {
                id: "direct-baseline".to_string(),
                name: "Direct Baseline (No Split)".to_string(),
                split_chunk_len: 0,
                fake_ttl: None,
                desync_kind: MobileDesyncKind::Direct,
            },
        ]);
    }

    list
}

fn split_host_and_port(target: &str) -> (&str, u16) {
    let trimmed = target.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return (
            trimmed.rsplit_once(':').map(|(h, _)| h).unwrap_or(trimmed),
            sock.port(),
        );
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && port > 0
        && !host.is_empty()
    {
        return (host, port);
    }
    (trimmed, 443)
}

fn effective_sni_host(raw_target: &str) -> String {
    let (host, _) = split_host_and_port(raw_target);
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.is_empty() || unbracketed.parse::<IpAddr>().is_ok() {
        "www.youtube.com".to_string()
    } else {
        unbracketed.to_string()
    }
}

fn display_host_label(raw_target: &str) -> String {
    let trimmed = raw_target.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.to_string();
    }
    let (host, _) = split_host_and_port(trimmed);
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

fn normalize_connect_target(raw_target: &str) -> String {
    let trimmed = raw_target.trim();
    if trimmed.parse::<SocketAddr>().is_ok() {
        return trimmed.to_string();
    }
    let (host, port) = split_host_and_port(trimmed);
    if trimmed.contains(':')
        && trimmed
            .rsplit_once(':')
            .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        trimmed.to_string()
    } else {
        format!("{host}:{port}")
    }
}

/// Builds a minimal valid TLS 1.2 ClientHello carrying an SNI extension for `sni_host`.
pub fn build_probe_client_hello(sni_host: &str) -> Vec<u8> {
    let host_bytes = if sni_host.is_empty() || !sni_host.is_ascii() {
        b"www.youtube.com".as_slice()
    } else {
        sni_host.as_bytes()
    };

    // SNI extension (type 0x0000)
    let server_name_len = 1 + 2 + host_bytes.len();
    let sni_ext_payload_len = 2 + server_name_len;

    let mut exts = Vec::with_capacity(16 + sni_ext_payload_len);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_payload_len as u16).to_be_bytes());
    exts.extend_from_slice(&(server_name_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    // supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&0x0017u16.to_be_bytes());

    // ec_point_formats (0x000b): uncompressed (0x00)
    exts.extend_from_slice(&0x000bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.push(1);
    exts.push(0);

    // signature_algorithms (0x000d)
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&4u16.to_be_bytes());
    exts.extend_from_slice(&0x0403u16.to_be_bytes()); // ecdsa_secp256r1_sha256
    exts.extend_from_slice(&0x0804u16.to_be_bytes()); // rsa_pss_rsae_sha256

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // ClientVersion TLS 1.2
    body.extend_from_slice(&[
        0x5a, 0x44, 0x50, 0x49, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d,
    ]);
    body.push(0x00); // session_id_len = 0

    let suites: [u16; 4] = [0x1301, 0x1302, 0xc02f, 0xc02b];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for cs in suites {
        body.extend_from_slice(&cs.to_be_bytes());
    }

    body.push(1); // compression_methods_len
    body.push(0); // null compression

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let handshake_len = body.len();
    let record_len = 4 + handshake_len;

    let mut pkt = Vec::with_capacity(5 + record_len);
    pkt.push(0x16); // Handshake record
    pkt.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record version
    pkt.extend_from_slice(&(record_len as u16).to_be_bytes());
    pkt.push(0x01); // ClientHello
    let len_be = (handshake_len as u32).to_be_bytes();
    pkt.extend_from_slice(&len_be[1..4]);
    pkt.extend_from_slice(&body);
    pkt
}

async fn probe_single_target(
    connect_addr: String,
    sni_host: String,
    split_chunk_len: usize,
    desync_kind: MobileDesyncKind,
    timeout: Duration,
) -> Option<u64> {
    let started = Instant::now();
    let res = tokio::time::timeout(timeout, async {
        let mut stream = connect_protected_tcp(&connect_addr, timeout).await?;
        let _ = stream.set_nodelay(true);

        let hello = build_probe_client_hello(&sni_host);
        match desync_kind {
            MobileDesyncKind::Direct => {
                stream.write_all(&hello).await?;
                stream.flush().await?;
            }
            MobileDesyncKind::TcpSplit => {
                if split_chunk_len == 0 {
                    stream.write_all(&hello).await?;
                    stream.flush().await?;
                } else {
                    write_split_tls_client_hello(&mut stream, &hello, split_chunk_len).await?;
                }
            }
            MobileDesyncKind::TlsRecordSplit => {
                write_tls_record_split(&mut stream, &hello, split_chunk_len, false).await?;
            }
            MobileDesyncKind::TlsRecordMulti => {
                write_tls_record_split(&mut stream, &hello, split_chunk_len, true).await?;
            }
        }

        let mut head = [0u8; 5];
        let read_len = stream.read(&mut head).await?;
        if read_len >= 2 && head[0] == 0x16 && head[1] == 0x03 {
            Ok::<_, std::io::Error>(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "server did not return a TLS handshake response",
            ))
        }
    })
    .await;

    match res {
        Ok(Ok(())) => Some(started.elapsed().as_millis().max(1) as u64),
        _ => None,
    }
}

async fn probe_single_dc(dc: u8, addr: String, timeout: Duration) -> TelegramDcStatus {
    let connect_addr = normalize_connect_target(&addr);
    let sni_host = format!("kws{dc}.web.telegram.org");
    let started = Instant::now();
    let res = tokio::time::timeout(timeout, async {
        let mut stream = connect_protected_tcp(&connect_addr, timeout).await?;
        let _ = stream.set_nodelay(true);
        let hello = build_probe_client_hello(&sni_host);
        write_tls_record_split(&mut stream, &hello, 2, false).await?;
        let mut head = [0u8; 5];
        let n = stream.read(&mut head).await?;
        if n >= 2 && head[0] == 0x16 && head[1] == 0x03 {
            Ok::<_, std::io::Error>(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "Telegram WS host did not return TLS ServerHello",
            ))
        }
    })
    .await;

    match res {
        Ok(Ok(())) => TelegramDcStatus {
            dc,
            host: connect_addr,
            reachable: true,
            latency_ms: Some(started.elapsed().as_millis().max(1) as u64),
        },
        _ => TelegramDcStatus {
            dc,
            host: connect_addr,
            reachable: false,
            latency_ms: None,
        },
    }
}

/// Probes mobile candidates and Telegram `DC1..DC5` using rootless pre-protected TCP sockets.
pub fn run_mobile_auto_probe(req: &MobileProbeRequest) -> Result<MobileProbeReport, MobileError> {
    let default_targets = match req.mode {
        MobileProbeMode::Fast => DEFAULT_PROBE_TARGETS,
        MobileProbeMode::Full => FULL_PROBE_TARGETS,
    };

    let targets: Vec<(String, String, String)> = match &req.targets {
        Some(list) if !list.is_empty() => list
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|raw| {
                (
                    normalize_connect_target(raw),
                    effective_sni_host(raw),
                    display_host_label(raw),
                )
            })
            .collect(),
        _ => default_targets
            .iter()
            .map(|raw| {
                (
                    normalize_connect_target(raw),
                    effective_sni_host(raw),
                    display_host_label(raw),
                )
            })
            .collect(),
    };

    if targets.is_empty() {
        return Err(MobileError::InvalidConfig(
            "auto-probe targets list must not be empty".to_string(),
        ));
    }

    let dc_targets: Vec<(u8, String)> = match &req.telegram_dc_targets {
        Some(list) if !list.is_empty() => list
            .iter()
            .filter(|(_, addr)| !addr.trim().is_empty())
            .map(|(dc, addr)| (*dc, addr.clone()))
            .collect(),
        _ => DEFAULT_TELEGRAM_DCS
            .iter()
            .map(|(dc, addr)| (*dc, (*addr).to_string()))
            .collect(),
    };

    let timeout = Duration::from_millis(
        req.timeout_ms
            .unwrap_or(DEFAULT_PROBE_TIMEOUT_MS)
            .clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS),
    );
    let specs = default_mobile_candidates(req.mode);
    let targets_tested = targets.len();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("zerodpi-mobile-probe")
        .enable_all()
        .build()
        .map_err(|e| MobileError::Runtime(format!("failed to build probe runtime: {e}")))?;

    let (mut candidates, mut telegram_dcs) = rt.block_on(async move {
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CANDIDATES));
        let mut cand_handles = Vec::with_capacity(specs.len());
        for spec in specs {
            let tgts = targets.clone();
            let permit_sem = Arc::clone(&sem);
            cand_handles.push(tokio::spawn(async move {
                let _permit = permit_sem.acquire().await.ok();
                let mut target_handles = Vec::with_capacity(tgts.len());
                for (connect_addr, sni_host, label) in tgts {
                    target_handles.push((
                        label,
                        tokio::spawn(probe_single_target(
                            connect_addr,
                            sni_host,
                            spec.split_chunk_len,
                            spec.desync_kind,
                            timeout,
                        )),
                    ));
                }
                let mut passed = 0usize;
                let mut lat_sum = 0u64;
                let total = target_handles.len();
                let mut domain_results = Vec::with_capacity(total);
                for (label, h) in target_handles {
                    match h.await {
                        Ok(Some(ms)) => {
                            passed += 1;
                            lat_sum += ms;
                            domain_results.push(MobileDomainProbeResult {
                                host: label,
                                passed: true,
                                latency_ms: Some(ms),
                            });
                        }
                        _ => {
                            domain_results.push(MobileDomainProbeResult {
                                host: label,
                                passed: false,
                                latency_ms: None,
                            });
                        }
                    }
                }
                let success_ratio = if total == 0 {
                    0.0
                } else {
                    passed as f64 / total as f64
                };
                let avg_latency_ms = if passed > 0 {
                    lat_sum / passed as u64
                } else {
                    timeout.as_millis() as u64
                };
                MobileCandidateResult {
                    id: spec.id,
                    name: spec.name,
                    split_chunk_len: spec.split_chunk_len,
                    fake_ttl: spec.fake_ttl,
                    desync_kind: spec.desync_kind,
                    passed,
                    total,
                    success_ratio,
                    avg_latency_ms,
                    domain_results,
                }
            }));
        }

        let mut dc_handles = Vec::with_capacity(dc_targets.len());
        for (dc, addr) in dc_targets {
            dc_handles.push(tokio::spawn(probe_single_dc(dc, addr, timeout)));
        }

        let mut cand_results = Vec::with_capacity(cand_handles.len());
        for h in cand_handles {
            if let Ok(r) = h.await {
                cand_results.push(r);
            }
        }

        let mut dc_results = Vec::with_capacity(dc_handles.len());
        for h in dc_handles {
            if let Ok(r) = h.await {
                dc_results.push(r);
            }
        }
        (cand_results, dc_results)
    });

    candidates.sort_by(|a, b| {
        b.success_ratio
            .partial_cmp(&a.success_ratio)
            .unwrap_or(Ordering::Equal)
            .then_with(|| {
                (b.desync_kind != MobileDesyncKind::Direct)
                    .cmp(&(a.desync_kind != MobileDesyncKind::Direct))
            })
            .then_with(|| a.avg_latency_ms.cmp(&b.avg_latency_ms))
            .then_with(|| a.id.cmp(&b.id))
    });
    telegram_dcs.sort_by_key(|d| d.dc);

    let best_candidate_id = candidates
        .first()
        .filter(|c| c.passed > 0)
        .map(|c| c.id.clone());

    let best_domain_results = candidates
        .first()
        .map(|c| c.domain_results.clone())
        .unwrap_or_default();

    Ok(MobileProbeReport {
        mode: req.mode,
        targets_tested,
        best_candidate_id,
        candidates,
        telegram_dcs,
        best_domain_results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use zerodpi_tgproxy::{find_sni_offset, is_tls_client_hello};

    use crate::socket_desync::build_tls_record_split;

    fn reassemble_tls_handshake_records(buf: &[u8]) -> Option<Vec<u8>> {
        let mut pos = 0usize;
        let mut hs_bytes = Vec::new();
        while pos + 5 <= buf.len() {
            if buf[pos] != 0x16 || buf[pos + 1] != 0x03 {
                return None;
            }
            let rec_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            let end = pos.checked_add(5 + rec_len)?;
            if end > buf.len() {
                return None;
            }
            hs_bytes.extend_from_slice(&buf[pos + 5..end]);
            pos = end;
        }
        if hs_bytes.len() < 4 || hs_bytes[0] != 0x01 {
            return None;
        }
        let mut synthetic = Vec::with_capacity(5 + hs_bytes.len());
        synthetic.push(0x16);
        synthetic.extend_from_slice(&[0x03, 0x01]);
        synthetic.extend_from_slice(&(hs_bytes.len() as u16).to_be_bytes());
        synthetic.extend_from_slice(&hs_bytes);
        Some(synthetic)
    }

    fn spawn_tls_handshake_mock(expected_conns: usize) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls mock");
        let addr = listener.local_addr().expect("local addr").to_string();
        let handle = thread::spawn(move || {
            for stream in listener.incoming().take(expected_conns) {
                let Ok(mut sock) = stream else { break };
                let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 256];
                    for _ in 0..16 {
                        match sock.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if let Some(merged) = reassemble_tls_handshake_records(&buf)
                                    && is_tls_client_hello(&merged)
                                    && find_sni_offset(&merged).is_some()
                                {
                                    let _ =
                                        sock.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    fn spawn_drop_mock(expected_conns: usize) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind drop mock");
        let addr = listener.local_addr().expect("local addr").to_string();
        let handle = thread::spawn(move || {
            for sock in listener.incoming().take(expected_conns).flatten() {
                let _ = sock.shutdown(std::net::Shutdown::Both);
                drop(sock);
            }
        });
        (addr, handle)
    }

    #[test]
    fn probe_client_hello_is_valid_tls_with_sni() {
        let hello = build_probe_client_hello("www.youtube.com");
        assert!(is_tls_client_hello(&hello));
        assert!(find_sni_offset(&hello).is_some());
    }

    #[test]
    fn tls_record_split_reassembles_handshake_and_cuts_sni() {
        let hello = build_probe_client_hello("www.youtube.com");
        let sni_off = find_sni_offset(&hello).expect("sni offset");
        let records = build_tls_record_split(&hello, &[7, sni_off + 4]).expect("split records");
        assert!(records.len() >= 3);
        for rec in &records {
            assert_eq!(rec[0], 0x16);
            assert_eq!(rec[1], 0x03);
            let declared = u16::from_be_bytes([rec[3], rec[4]]) as usize;
            assert_eq!(rec.len(), 5 + declared);
        }
        let joined: Vec<u8> = records.concat();
        let reassembled = reassemble_tls_handshake_records(&joined).expect("valid TLS records");
        assert_eq!(reassembled, hello);
    }

    #[test]
    fn fast_and_full_catalogs_have_expected_sizes() {
        let fast = default_mobile_candidates(MobileProbeMode::Fast);
        let full = default_mobile_candidates(MobileProbeMode::Full);
        assert_eq!(fast.len(), 5);
        assert_eq!(full.len(), 9);
        assert_eq!(fast[0].id, "tls-rec-sni-mid");
        assert!(fast.iter().all(|c| c.fake_ttl.is_none()));
        assert_eq!(full.last().unwrap().id, "direct-baseline");
    }

    #[test]
    fn auto_probe_scores_targets_prefers_split_and_checks_telegram_dcs_offline() {
        let (tls_mock_addr, _mock_thread) = spawn_tls_handshake_mock(9);
        let (drop_addr, _drop_thread) = spawn_drop_mock(9);

        let dc_listeners: Vec<(u8, TcpListener)> = (1u8..=5u8)
            .map(|dc| (dc, TcpListener::bind("127.0.0.1:0").expect("bind dc mock")))
            .collect();
        let dc_addrs: Vec<(u8, String)> = dc_listeners
            .iter()
            .map(|(dc, l)| (*dc, l.local_addr().unwrap().to_string()))
            .collect();
        let dc_thread = thread::spawn(move || {
            let mut dc_workers = Vec::new();
            for (_dc, l) in dc_listeners {
                dc_workers.push(thread::spawn(move || {
                    if let Ok((mut sock, _)) = l.accept() {
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 256];
                        for _ in 0..16 {
                            match sock.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if let Some(merged) = reassemble_tls_handshake_records(&buf)
                                        && is_tls_client_hello(&merged)
                                        && find_sni_offset(&merged).is_some()
                                    {
                                        let _ = sock
                                            .write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
                                        let _ = sock.flush();
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
            for w in dc_workers {
                let _ = w.join();
            }
        });

        let report = run_mobile_auto_probe(&MobileProbeRequest {
            mode: MobileProbeMode::Full,
            targets: Some(vec![tls_mock_addr, drop_addr]),
            telegram_dc_targets: Some(dc_addrs),
            timeout_ms: Some(700),
        })
        .expect("auto probe completes");

        let _ = dc_thread.join();

        assert_eq!(report.targets_tested, 2);
        assert_eq!(report.candidates.len(), 9);
        let best_id = report.best_candidate_id.as_deref().expect("best candidate");
        assert_ne!(best_id, "direct-baseline");
        assert_eq!(report.candidates[0].passed, 1);
        assert_eq!(report.candidates[0].total, 2);
        assert!((report.candidates[0].success_ratio - 0.5).abs() < 1e-6);
        assert_eq!(report.best_domain_results.len(), 2);
        assert!(report.best_domain_results[0].passed);
        assert!(!report.best_domain_results[1].passed);

        assert_eq!(report.telegram_dcs.len(), 5);
        assert!(report.telegram_dcs.iter().all(|dc| dc.reachable));
    }

    #[test]
    fn auto_probe_returns_none_best_when_all_targets_fail() {
        let (drop_addr, _drop_thread) = spawn_drop_mock(5);
        let dead_dc = {
            let l = TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
            l.local_addr().unwrap().to_string()
        };
        let report = run_mobile_auto_probe(&MobileProbeRequest {
            mode: MobileProbeMode::Fast,
            targets: Some(vec![drop_addr]),
            telegram_dc_targets: Some(vec![(1, dead_dc)]),
            timeout_ms: Some(300),
        })
        .expect("probe still returns report");

        assert!(report.best_candidate_id.is_none());
        assert!(report.candidates.iter().all(|c| c.passed == 0));
        assert_eq!(report.best_domain_results.len(), 1);
        assert!(!report.best_domain_results[0].passed);
        assert!(!report.telegram_dcs[0].reachable);
    }
}
