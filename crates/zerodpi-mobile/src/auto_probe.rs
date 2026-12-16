//! Rootless mobile evolutionary auto-probe for finding per-branch TLS/TCP desync
//! strategies (`Coevolved Super`) and verifying Telegram WebSocket DC reachability (`DC1..DC5`).

use std::cmp::{Ordering, Reverse};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;
use zerodpi_core::Rng64;
use zerodpi_engine::genome::StrategyGenome;

use crate::modes::{
    MobileBranchKind, MobileBranchMap, MobileDesyncRule, MobileError, classify_sni_branch,
    translate_pc_genome_to_mobile,
};
use crate::socket_desync::{
    DesyncFirstWriteStream, connect_protected_tcp, push_mobile_log, send_desynced_client_hello,
    write_tls_record_split,
};

const DEFAULT_PROBE_TIMEOUT_MS: u64 = 3500;
const MIN_PROBE_TIMEOUT_MS: u64 = 200;
const MAX_PROBE_TIMEOUT_MS: u64 = 10_000;
const MAX_CONCURRENT_CANDIDATES: usize = 3;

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
    "one.one.one.one:443",
    "youtu.be:443",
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MobileDesyncKind {
    #[default]
    TlsRecordSplit,
    TlsRecordMulti,
    TlsRecordSniOne,
    TcpSplit,
    OobSplit,
    TlsRecordOob,
    TcpDisorder,
    TlsRecordDisorder,
    Disoob,
    TcpFakeTtl,
    #[serde(rename = "tlsrec_fake_ttl")]
    TlsRecFakeTtl,
    #[serde(rename = "tcp_fake_head")]
    TcpFakeHead,
    #[serde(rename = "tcp_disorder_head")]
    TcpDisorderHead,
    Direct,
}

/// Plain diagnostic category for each probed domain (shown in Android UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MobileDomainDiagStatus {
    Ok,
    #[serde(rename = "freeze_16kb")]
    Freeze16kb,
    #[serde(rename = "tls_fail")]
    TlsFail,
    #[default]
    Timeout,
    #[serde(rename = "http_error")]
    HttpError,
}

/// Per-domain pass/fail breakdown reported for each mobile candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileDomainProbeResult {
    pub host: String,
    pub passed: bool,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub diag_status: MobileDomainDiagStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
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
    pub custom_bypass_domains: Option<Vec<String>>,
    pub telegram_dc_targets: Option<Vec<(u8, String)>>,
    pub timeout_ms: Option<u64>,
    pub seed_strategy_share_code: Option<String>,
    pub seed_branches: Option<MobileBranchMap>,
}

/// Ranked probe score for a single mobile candidate (or combined `Coevolved Super`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileCandidateResult {
    pub id: String,
    pub name: String,
    pub split_chunk_len: usize,
    pub fake_ttl: Option<u8>,
    #[serde(default)]
    pub desync_kind: MobileDesyncKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_policies: Option<MobileBranchMap>,
    pub passed: usize,
    pub total: usize,
    pub success_ratio: f64,
    pub avg_latency_ms: u64,
    #[serde(default)]
    pub domain_results: Vec<MobileDomainProbeResult>,
}

/// Telemetry summary for a single evolutionary generation during auto-probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MobileGenerationStat {
    pub generation: usize,
    pub evaluated: usize,
    pub best_ratio: f64,
    pub leader_name: String,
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
    #[serde(default)]
    pub generations_run: usize,
    #[serde(default)]
    pub early_stopped: bool,
    #[serde(default)]
    pub total_evaluated: usize,
    #[serde(default)]
    pub generation_stats: Vec<MobileGenerationStat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coevolved_super: Option<MobileBranchMap>,
    #[serde(default)]
    pub coevolved_passed: usize,
    #[serde(default)]
    pub coevolved_domain_results: Vec<MobileDomainProbeResult>,
}

/// Returns the built-in rootless mobile candidate presets for `mode`.
pub fn default_mobile_candidates(mode: MobileProbeMode) -> Vec<MobileCandidateSpec> {
    let mut list = vec![
        MobileCandidateSpec {
            id: "tcp-fake-head-ttl5".to_string(),
            name: "TCP Fake-Head (ByeDPI -f2 TTL=5)".to_string(),
            split_chunk_len: 2,
            fake_ttl: Some(5),
            desync_kind: MobileDesyncKind::TcpFakeHead,
        },
        MobileCandidateSpec {
            id: "tcp-fake-head-ttl6".to_string(),
            name: "TCP Fake-Head (TTL=6)".to_string(),
            split_chunk_len: 2,
            fake_ttl: Some(6),
            desync_kind: MobileDesyncKind::TcpFakeHead,
        },
        MobileCandidateSpec {
            id: "tcp-fake-head-ttl4".to_string(),
            name: "TCP Fake-Head (TTL=4)".to_string(),
            split_chunk_len: 2,
            fake_ttl: Some(4),
            desync_kind: MobileDesyncKind::TcpFakeHead,
        },
        MobileCandidateSpec {
            id: "tcp-disorder-head-ttl5".to_string(),
            name: "TCP Disorder-1 (ByeDPI -d1 TTL=5)".to_string(),
            split_chunk_len: 1,
            fake_ttl: Some(5),
            desync_kind: MobileDesyncKind::TcpDisorderHead,
        },
        MobileCandidateSpec {
            id: "tcp-fake-ttl5".to_string(),
            name: "TCP Fake-SNI (TTL=5)".to_string(),
            split_chunk_len: 0,
            fake_ttl: Some(5),
            desync_kind: MobileDesyncKind::TcpFakeTtl,
        },
        MobileCandidateSpec {
            id: "tcp-fake-ttl6".to_string(),
            name: "TCP Fake-SNI (TTL=6)".to_string(),
            split_chunk_len: 0,
            fake_ttl: Some(6),
            desync_kind: MobileDesyncKind::TcpFakeTtl,
        },
        MobileCandidateSpec {
            id: "oob-sni-1".to_string(),
            name: "TCP OOB Split-1 (SNI+1)".to_string(),
            split_chunk_len: 1,
            fake_ttl: None,
            desync_kind: MobileDesyncKind::OobSplit,
        },
        MobileCandidateSpec {
            id: "tls-rec-sni-1".to_string(),
            name: "TLS Record 4-Frag (1+SNI)".to_string(),
            split_chunk_len: 1,
            fake_ttl: None,
            desync_kind: MobileDesyncKind::TlsRecordSniOne,
        },
    ];

    if mode == MobileProbeMode::Full {
        list.extend([
            MobileCandidateSpec {
                id: "tcp-fake-head-ttl3".to_string(),
                name: "TCP Fake-Head (TTL=3)".to_string(),
                split_chunk_len: 2,
                fake_ttl: Some(3),
                desync_kind: MobileDesyncKind::TcpFakeHead,
            },
            MobileCandidateSpec {
                id: "tcp-disorder-head-ttl6".to_string(),
                name: "TCP Disorder-1 (TTL=6)".to_string(),
                split_chunk_len: 1,
                fake_ttl: Some(6),
                desync_kind: MobileDesyncKind::TcpDisorderHead,
            },
            MobileCandidateSpec {
                id: "tcp-disorder-head-ttl4".to_string(),
                name: "TCP Disorder-1 (TTL=4)".to_string(),
                split_chunk_len: 1,
                fake_ttl: Some(4),
                desync_kind: MobileDesyncKind::TcpDisorderHead,
            },
            MobileCandidateSpec {
                id: "tcp-fake-ttl4".to_string(),
                name: "TCP Fake-SNI (TTL=4)".to_string(),
                split_chunk_len: 0,
                fake_ttl: Some(4),
                desync_kind: MobileDesyncKind::TcpFakeTtl,
            },
            MobileCandidateSpec {
                id: "tlsrec-fake-ttl5".to_string(),
                name: "TLSRec + Fake-SNI (TTL=5)".to_string(),
                split_chunk_len: 1,
                fake_ttl: Some(5),
                desync_kind: MobileDesyncKind::TlsRecFakeTtl,
            },
            MobileCandidateSpec {
                id: "disoob-ttl1".to_string(),
                name: "TCP DisOOB (TTL=1)".to_string(),
                split_chunk_len: 1,
                fake_ttl: Some(1),
                desync_kind: MobileDesyncKind::Disoob,
            },
            MobileCandidateSpec {
                id: "oob-sni-4".to_string(),
                name: "TCP OOB Split-4 (ByeDPI)".to_string(),
                split_chunk_len: 4,
                fake_ttl: None,
                desync_kind: MobileDesyncKind::OobSplit,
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

fn strip_scheme_and_path(raw: &str) -> &str {
    let trimmed = raw.trim();
    let no_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    no_scheme.split('/').next().unwrap_or(no_scheme).trim()
}

fn split_host_and_port(target: &str) -> (&str, u16) {
    let trimmed = strip_scheme_and_path(target);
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

/// Builds a rich TLS 1.2 ClientHello carrying SNI, ECDHE cipher suites, ALPN (`h2`/`http/1.1`),
/// and modern signature algorithms accepted cleanly by YouTube, Discord, and Cloudflare servers.
pub fn build_probe_client_hello(sni_host: &str) -> Vec<u8> {
    let host_bytes = if sni_host.is_empty() || !sni_host.is_ascii() {
        b"www.youtube.com".as_slice()
    } else {
        sni_host.as_bytes()
    };

    // SNI extension (type 0x0000)
    let server_name_len = 1 + 2 + host_bytes.len();
    let sni_ext_payload_len = 2 + server_name_len;

    let mut exts = Vec::with_capacity(96 + sni_ext_payload_len);
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&(sni_ext_payload_len as u16).to_be_bytes());
    exts.extend_from_slice(&(server_name_len as u16).to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(host_bytes);

    // extended_master_secret (0x0017) & renegotiation_info (0xff01)
    exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    exts.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);

    // supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017), secp384r1 (0x0018)
    exts.extend_from_slice(&0x000au16.to_be_bytes());
    exts.extend_from_slice(&8u16.to_be_bytes());
    exts.extend_from_slice(&6u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&0x0017u16.to_be_bytes());
    exts.extend_from_slice(&0x0018u16.to_be_bytes());

    // ec_point_formats (0x000b): uncompressed (0x00)
    exts.extend_from_slice(&0x000bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.push(1);
    exts.push(0);

    // ALPN (0x0010): h2, http/1.1
    exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/',
        b'1', b'.', b'1',
    ]);

    // signature_algorithms (0x000d)
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&14u16.to_be_bytes());
    exts.extend_from_slice(&12u16.to_be_bytes());
    for alg in [0x0403u16, 0x0503, 0x0804, 0x0805, 0x0401, 0x0501] {
        exts.extend_from_slice(&alg.to_be_bytes());
    }

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // ClientVersion TLS 1.2
    body.extend_from_slice(&[
        0x5a, 0x44, 0x50, 0x49, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
        0x0c, 0x0d,
    ]);
    body.push(0x00); // session_id_len = 0

    let suites: [u16; 8] = [
        0xc02f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc02b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xc02c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xcca9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcca8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0x009c, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x009d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    ];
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

struct SingleTargetOutcome {
    passed: bool,
    latency_ms: Option<u64>,
    diag_status: MobileDomainDiagStatus,
    tls_version: Option<String>,
}

fn is_loopback_connect_addr(addr: &str) -> bool {
    addr.starts_with("127.0.0.1:") || addr.starts_with("[::1]:") || addr.starts_with("localhost:")
}

async fn probe_single_target(
    connect_addr: String,
    sni_host: String,
    split_chunk_len: usize,
    fake_ttl: Option<u8>,
    desync_kind: MobileDesyncKind,
    timeout: Duration,
) -> SingleTargetOutcome {
    let started = Instant::now();
    let rule = MobileDesyncRule {
        desync_kind,
        split_chunk_len,
        fake_ttl,
    };

    if is_loopback_connect_addr(&connect_addr) {
        let res = tokio::time::timeout(timeout, async {
            let mut stream = connect_protected_tcp(&connect_addr, timeout).await?;
            let _ = stream.set_nodelay(true);

            let hello = build_probe_client_hello(&sni_host);
            send_desynced_client_hello(&mut stream, &hello, rule).await?;

            let mut head = [0u8; 6];
            let read_len = stream.read(&mut head).await?;
            if read_len >= 1 && head[0] == 0x15 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "server returned TLS Alert instead of ServerHello",
                ));
            }
            if read_len >= 2
                && head[0] == 0x16
                && head[1] == 0x03
                && (read_len < 6 || head[5] == 0x02)
            {
                Ok::<_, std::io::Error>(())
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "server did not return a TLS ServerHello response",
                ))
            }
        })
        .await;

        return match res {
            Ok(Ok(())) => SingleTargetOutcome {
                passed: true,
                latency_ms: Some(started.elapsed().as_millis().max(1) as u64),
                diag_status: MobileDomainDiagStatus::Ok,
                tls_version: Some("TLSv1.2".to_string()),
            },
            Ok(Err(_)) => SingleTargetOutcome {
                passed: false,
                latency_ms: None,
                diag_status: MobileDomainDiagStatus::TlsFail,
                tls_version: None,
            },
            Err(_) => SingleTargetOutcome {
                passed: false,
                latency_ms: None,
                diag_status: MobileDomainDiagStatus::Timeout,
                tls_version: None,
            },
        };
    }

    let Ok(stream) = connect_protected_tcp(&connect_addr, timeout).await else {
        return SingleTargetOutcome {
            passed: false,
            latency_ms: None,
            diag_status: MobileDomainDiagStatus::Timeout,
            tls_version: None,
        };
    };
    let _ = stream.set_nodelay(true);
    let desync_stream = DesyncFirstWriteStream::new(stream, rule);
    let probe_path = if sni_host.eq_ignore_ascii_case("discord.com") {
        "/login"
    } else {
        "/"
    };
    let elapsed_connect = started.elapsed();
    let remaining = timeout
        .saturating_sub(elapsed_connect)
        .max(Duration::from_millis(600));
    let outcome = zerodpi_core::probe_https_get_on_stream(
        desync_stream,
        &sni_host,
        probe_path,
        20_480,
        remaining,
    )
    .await;

    if outcome.http_ok {
        return SingleTargetOutcome {
            passed: true,
            latency_ms: Some(started.elapsed().as_millis().max(1) as u64),
            diag_status: MobileDomainDiagStatus::Ok,
            tls_version: if outcome.tls_version.is_empty() {
                None
            } else {
                Some(outcome.tls_version.to_string())
            },
        };
    }

    let diag_status = if outcome.freeze_16kb {
        MobileDomainDiagStatus::Freeze16kb
    } else if !outcome.tls_ok {
        let msg = outcome.error.as_deref().unwrap_or("");
        if msg.contains("timed out") {
            MobileDomainDiagStatus::Timeout
        } else {
            MobileDomainDiagStatus::TlsFail
        }
    } else if outcome
        .error
        .as_deref()
        .is_some_and(|e| e.contains("timed out"))
    {
        MobileDomainDiagStatus::Timeout
    } else {
        MobileDomainDiagStatus::HttpError
    };

    SingleTargetOutcome {
        passed: false,
        latency_ms: None,
        diag_status,
        tls_version: if outcome.tls_version.is_empty() {
            None
        } else {
            Some(outcome.tls_version.to_string())
        },
    }
}

async fn probe_single_dc(dc: u8, addr: String, timeout: Duration) -> TelegramDcStatus {
    let connect_addr = normalize_connect_target(&addr);
    let sni_host = format!("kws{dc}.web.telegram.org");
    let target_host = connect_addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(connect_addr.as_str());
    let pinned_ip = if zerodpi_tgproxy::is_official_kws_host(target_host, dc) {
        zerodpi_tgproxy::default_ws_ip_for_dc(dc)
    } else {
        None
    };
    let started = Instant::now();
    let res = tokio::time::timeout(timeout, async {
        if let Some(pinned_ip) = pinned_ip {
            let pinned_target = format!("{pinned_ip}:443");
            if let Ok(mut fronted) =
                connect_protected_tcp(&pinned_target, timeout.min(Duration::from_millis(2_500)))
                    .await
            {
                let _ = fronted.set_nodelay(true);
                let fronted_hello = build_probe_client_hello(zerodpi_tgproxy::TELEGRAM_FRONTING_SNI);
                if fronted.write_all(&fronted_hello).await.is_ok() {
                    let mut head = [0u8; 5];
                    if matches!(fronted.read(&mut head).await, Ok(n) if n >= 2 && head[0] == 0x16 && head[1] == 0x03)
                    {
                        return Ok::<_, std::io::Error>(());
                    }
                }
            }
        }
        let mut stream = if let Some(pinned_ip) = pinned_ip {
            let pinned_target = format!("{pinned_ip}:443");
            match connect_protected_tcp(&pinned_target, timeout.min(Duration::from_millis(2_500)))
                .await
            {
                Ok(s) => s,
                Err(_) => connect_protected_tcp(&connect_addr, timeout).await?,
            }
        } else {
            connect_protected_tcp(&connect_addr, timeout).await?
        };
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

fn rule_of_candidate(c: &MobileCandidateResult) -> MobileDesyncRule {
    MobileDesyncRule {
        desync_kind: c.desync_kind,
        split_chunk_len: c.split_chunk_len,
        fake_ttl: c.fake_ttl,
    }
}

fn sort_candidate_results(candidates: &mut [MobileCandidateResult]) {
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
}

fn uses_ttl(kind: MobileDesyncKind) -> bool {
    matches!(
        kind,
        MobileDesyncKind::TcpFakeHead
            | MobileDesyncKind::TcpFakeTtl
            | MobileDesyncKind::TcpDisorderHead
            | MobileDesyncKind::TcpDisorder
            | MobileDesyncKind::TlsRecFakeTtl
            | MobileDesyncKind::TlsRecordDisorder
            | MobileDesyncKind::Disoob
    )
}

fn format_rule_name(rule: MobileDesyncRule) -> String {
    let kind_label = match rule.desync_kind {
        MobileDesyncKind::TcpFakeHead => "TCP Fake-Head",
        MobileDesyncKind::TcpFakeTtl => "TCP Fake-SNI",
        MobileDesyncKind::TcpDisorderHead => "TCP Disorder-Head",
        MobileDesyncKind::TcpDisorder => "TCP Disorder-SNI",
        MobileDesyncKind::TlsRecFakeTtl => "TLSRec + Fake-SNI",
        MobileDesyncKind::TlsRecordDisorder => "TLSRec Disorder",
        MobileDesyncKind::Disoob => "TCP DisOOB",
        MobileDesyncKind::OobSplit => "TCP OOB Split",
        MobileDesyncKind::TlsRecordOob => "TLSRec OOB",
        MobileDesyncKind::TlsRecordSniOne => "TLSRec 4-Frag",
        MobileDesyncKind::TlsRecordMulti => "TLSRec Multi",
        MobileDesyncKind::TlsRecordSplit => "TLSRec Split",
        MobileDesyncKind::TcpSplit => "TCP Split",
        MobileDesyncKind::Direct => "Direct",
    };
    let mut out = if rule.split_chunk_len > 0 {
        format!("{kind_label} (-s{})", rule.split_chunk_len)
    } else {
        format!("{kind_label} (SNI)")
    };
    if let Some(ttl) = rule.fake_ttl {
        out.push_str(&format!(" TTL={ttl}"));
    }
    out
}

fn collect_request_seeds(
    req: &MobileProbeRequest,
    seen: &mut HashSet<MobileDesyncRule>,
) -> Vec<MobileCandidateSpec> {
    let mut seeds = Vec::new();
    let mut push_rule = |id: &str, label: &str, rule: MobileDesyncRule| {
        if seeds.len() >= 3 {
            return;
        }
        if seen.insert(rule) {
            seeds.push(MobileCandidateSpec {
                id: id.to_string(),
                name: format!("Seed PC ({label}): {}", format_rule_name(rule)),
                split_chunk_len: rule.split_chunk_len,
                fake_ttl: rule.fake_ttl,
                desync_kind: rule.desync_kind,
            });
        }
    };

    if let Some(map) = req.seed_branches {
        if let Some(r) = map.google {
            push_rule("seed-pc-google", "YT", r);
        }
        if let Some(r) = map.general {
            push_rule("seed-pc-general", "Общ", r);
        }
        if let Some(r) = map.discord_cf {
            push_rule("seed-pc-discord", "DC", r);
        }
    }

    if let Some(ref share_code) = req.seed_strategy_share_code
        && let Ok(genome) = StrategyGenome::from_share_code(share_code.trim())
    {
        let (primary, map) = translate_pc_genome_to_mobile(&genome);
        if let Some(r) = map.google {
            push_rule("seed-genome-google", "YT", r);
        }
        push_rule("seed-genome-general", "Общ", map.general.unwrap_or(primary));
        if let Some(r) = map.discord_cf {
            push_rule("seed-genome-discord", "DC", r);
        }
    }

    seeds
}

async fn evaluate_candidate_batch(
    specs: &[MobileCandidateSpec],
    targets: &[(String, String, String)],
    timeout: Duration,
    sem: Arc<Semaphore>,
) -> Vec<MobileCandidateResult> {
    let mut cand_handles = Vec::with_capacity(specs.len());
    for spec in specs.iter().cloned() {
        let tgts = targets.to_vec();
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
                        spec.fake_ttl,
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
                    Ok(out) if out.passed => {
                        let ms = out.latency_ms.unwrap_or(1);
                        passed += 1;
                        lat_sum += ms;
                        domain_results.push(MobileDomainProbeResult {
                            host: label,
                            passed: true,
                            latency_ms: Some(ms),
                            diag_status: out.diag_status,
                            tls_version: out.tls_version,
                        });
                    }
                    Ok(out) => {
                        domain_results.push(MobileDomainProbeResult {
                            host: label,
                            passed: false,
                            latency_ms: None,
                            diag_status: out.diag_status,
                            tls_version: out.tls_version,
                        });
                    }
                    Err(_) => {
                        domain_results.push(MobileDomainProbeResult {
                            host: label,
                            passed: false,
                            latency_ms: None,
                            diag_status: MobileDomainDiagStatus::Timeout,
                            tls_version: None,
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
                branch_policies: None,
                passed,
                total,
                success_ratio,
                avg_latency_ms,
                domain_results,
            }
        }));
    }

    let mut cand_results = Vec::with_capacity(cand_handles.len());
    for h in cand_handles {
        if let Ok(r) = h.await {
            cand_results.push(r);
        }
    }
    cand_results
}

fn failing_branches(
    results: &[MobileCandidateResult],
    targets: &[(String, String, String)],
) -> Vec<MobileBranchKind> {
    let mut failing = Vec::new();
    for branch in [
        MobileBranchKind::Google,
        MobileBranchKind::DiscordCloudflare,
        MobileBranchKind::General,
    ] {
        let indices: Vec<usize> = targets
            .iter()
            .enumerate()
            .filter_map(|(i, (_, _, label))| (classify_sni_branch(label) == branch).then_some(i))
            .collect();
        if indices.is_empty() {
            continue;
        }
        let all_solved = results.iter().any(|cand| {
            indices
                .iter()
                .all(|&idx| cand.domain_results.get(idx).is_some_and(|r| r.passed))
        });
        if !all_solved {
            failing.push(branch);
        }
    }
    failing
}

fn is_mlkem_safe_desync(kind: MobileDesyncKind) -> bool {
    matches!(
        kind,
        MobileDesyncKind::TcpFakeHead
            | MobileDesyncKind::TcpDisorderHead
            | MobileDesyncKind::TlsRecFakeTtl
    )
}

fn pick_branch_winner<'a>(
    results: &'a [MobileCandidateResult],
    target_indices: &[usize],
) -> Option<(&'a MobileCandidateResult, usize, u64)> {
    if target_indices.is_empty() {
        return None;
    }
    results
        .iter()
        .filter_map(|cand| {
            let mut b_passed = 0usize;
            let mut b_lat_sum = 0u64;
            for &idx in target_indices {
                if let Some(r) = cand.domain_results.get(idx)
                    && r.passed
                {
                    b_passed += 1;
                    b_lat_sum += r.latency_ms.unwrap_or(1);
                }
            }
            if b_passed == 0 {
                return None;
            }
            let b_avg_lat = b_lat_sum / (b_passed as u64);
            Some((cand, b_passed, b_avg_lat))
        })
        .max_by(|(ca, pa, la), (cb, pb, lb)| {
            pa.cmp(pb)
                .then_with(|| {
                    (ca.desync_kind != MobileDesyncKind::Direct)
                        .cmp(&(cb.desync_kind != MobileDesyncKind::Direct))
                })
                .then_with(|| {
                    is_mlkem_safe_desync(ca.desync_kind).cmp(&is_mlkem_safe_desync(cb.desync_kind))
                })
                .then_with(|| Reverse(*la).cmp(&Reverse(*lb)))
                .then_with(|| ca.passed.cmp(&cb.passed))
                .then_with(|| Reverse(ca.avg_latency_ms).cmp(&Reverse(cb.avg_latency_ms)))
                .then_with(|| Reverse(&ca.id).cmp(&Reverse(&cb.id)))
        })
}

/// Evaluates all candidates across generations and assembles a per-SNI `Coevolved Super` profile
/// when distinct branch winners improve pass count or latency over the best single candidate.
pub(crate) fn assemble_mobile_coevolved_super(
    results: &[MobileCandidateResult],
    targets: &[(String, String, String)],
    fallback_timeout_ms: u64,
) -> (
    Option<MobileBranchMap>,
    usize,
    Vec<MobileDomainProbeResult>,
    Option<MobileCandidateResult>,
) {
    if results.is_empty() || targets.is_empty() {
        return (None, 0, Vec::new(), None);
    }

    let mut google_indices = Vec::new();
    let mut discord_indices = Vec::new();
    let mut general_indices = Vec::new();
    for (idx, (_, _, label)) in targets.iter().enumerate() {
        match classify_sni_branch(label) {
            MobileBranchKind::Google => google_indices.push(idx),
            MobileBranchKind::DiscordCloudflare => discord_indices.push(idx),
            MobileBranchKind::General => general_indices.push(idx),
        }
    }

    let g_win = pick_branch_winner(results, &google_indices);
    let d_win = pick_branch_winner(results, &discord_indices);
    let gen_win = pick_branch_winner(results, &general_indices);

    let mut sorted = results.to_vec();
    sort_candidate_results(&mut sorted);
    let Some(best_single) = sorted.first() else {
        return (None, 0, Vec::new(), None);
    };
    let best_single_rule = rule_of_candidate(best_single);

    let google_rule = g_win.map(|(c, _, _)| rule_of_candidate(c));
    let discord_rule = d_win.map(|(c, _, _)| rule_of_candidate(c));
    let general_rule = gen_win
        .map(|(c, _, _)| rule_of_candidate(c))
        .or(Some(best_single_rule));

    let super_map = MobileBranchMap {
        google: google_rule,
        discord_cf: discord_rule,
        general: general_rule,
    };

    let mut combined_results = Vec::with_capacity(targets.len());
    let mut coevolved_passed = 0usize;
    let mut lat_sum = 0u64;
    for (idx, (_, _, label)) in targets.iter().enumerate() {
        let winner = match classify_sni_branch(label) {
            MobileBranchKind::Google => g_win.map(|(c, _, _)| c),
            MobileBranchKind::DiscordCloudflare => d_win.map(|(c, _, _)| c),
            MobileBranchKind::General => gen_win.map(|(c, _, _)| c),
        }
        .unwrap_or(best_single);

        if let Some(res) = winner.domain_results.get(idx) {
            if res.passed {
                coevolved_passed += 1;
                lat_sum += res.latency_ms.unwrap_or(1);
            }
            combined_results.push(res.clone());
        } else {
            combined_results.push(MobileDomainProbeResult {
                host: label.clone(),
                passed: false,
                latency_ms: None,
                diag_status: MobileDomainDiagStatus::Timeout,
                tls_version: None,
            });
        }
    }

    let total = targets.len();
    let coevolved_avg_lat = if coevolved_passed > 0 {
        lat_sum / (coevolved_passed as u64)
    } else {
        fallback_timeout_ms
    };

    let active_rules: Vec<MobileDesyncRule> = [
        if google_indices.is_empty() {
            None
        } else {
            google_rule
        },
        if discord_indices.is_empty() {
            None
        } else {
            discord_rule
        },
        if general_indices.is_empty() {
            None
        } else {
            general_rule
        },
    ]
    .into_iter()
    .flatten()
    .collect();

    let all_identical = active_rules
        .first()
        .is_none_or(|first| active_rules.iter().all(|r| r == first));

    let improves = !all_identical
        && coevolved_passed > 0
        && (coevolved_passed > best_single.passed
            || (coevolved_passed == best_single.passed
                && coevolved_avg_lat < best_single.avg_latency_ms));

    let synthetic = if improves {
        let branch_count = super_map.branch_count().max(2);
        let default_rule = general_rule
            .or(google_rule)
            .or(discord_rule)
            .unwrap_or(best_single_rule);
        Some(MobileCandidateResult {
            id: "coevolved-super".to_string(),
            name: format!("Coevolved Super ({branch_count} ветки)"),
            split_chunk_len: default_rule.split_chunk_len,
            fake_ttl: default_rule.fake_ttl,
            desync_kind: default_rule.desync_kind,
            branch_policies: Some(super_map),
            passed: coevolved_passed,
            total,
            success_ratio: if total == 0 {
                0.0
            } else {
                coevolved_passed as f64 / total as f64
            },
            avg_latency_ms: coevolved_avg_lat,
            domain_results: combined_results.clone(),
        })
    } else {
        None
    };

    (
        (coevolved_passed > 0).then_some(super_map),
        coevolved_passed,
        combined_results,
        synthetic,
    )
}

fn generate_evolution_offspring(
    generation: usize,
    batch_cap: usize,
    results: &[MobileCandidateResult],
    targets: &[(String, String, String)],
    seen: &mut HashSet<MobileDesyncRule>,
    rng: &mut Rng64,
) -> Vec<MobileCandidateSpec> {
    const KIND_POOL: &[MobileDesyncKind] = &[
        MobileDesyncKind::TcpFakeHead,
        MobileDesyncKind::TcpFakeTtl,
        MobileDesyncKind::TcpDisorderHead,
        MobileDesyncKind::TcpDisorder,
        MobileDesyncKind::TlsRecFakeTtl,
        MobileDesyncKind::TlsRecordDisorder,
        MobileDesyncKind::Disoob,
        MobileDesyncKind::OobSplit,
        MobileDesyncKind::TlsRecordOob,
        MobileDesyncKind::TlsRecordSniOne,
        MobileDesyncKind::TlsRecordMulti,
        MobileDesyncKind::TlsRecordSplit,
        MobileDesyncKind::TcpSplit,
    ];
    const TTL_POOL: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12];
    const HEAD_SPLIT_POOL: &[usize] = &[1, 2, 3, 4, 5];
    const SNI_SPLIT_POOL: &[usize] = &[0, 1, 2, 3, 4, 5, 8];

    let mut ranked = results.to_vec();
    sort_candidate_results(&mut ranked);
    let mut elites: Vec<MobileCandidateResult> = ranked.iter().take(4).cloned().collect();

    let bad_branches = failing_branches(&ranked, targets);
    for branch in &bad_branches {
        let indices: Vec<usize> = targets
            .iter()
            .enumerate()
            .filter_map(|(i, (_, _, label))| (classify_sni_branch(label) == *branch).then_some(i))
            .collect();
        if let Some((winner, _, _)) = pick_branch_winner(&ranked, &indices)
            && !elites.iter().any(|e| e.id == winner.id)
        {
            elites.push(winner.clone());
        }
    }

    let mut offspring = Vec::with_capacity(batch_cap);
    fn push_offspring(
        offspring: &mut Vec<MobileCandidateSpec>,
        seen: &mut HashSet<MobileDesyncRule>,
        generation: usize,
        batch_cap: usize,
        rule: MobileDesyncRule,
    ) {
        if offspring.len() >= batch_cap {
            return;
        }
        if seen.insert(rule) {
            let idx = offspring.len() + 1;
            offspring.push(MobileCandidateSpec {
                id: format!("evo-g{generation}-{idx}"),
                name: format!("Evo G{generation}: {}", format_rule_name(rule)),
                split_chunk_len: rule.split_chunk_len,
                fake_ttl: rule.fake_ttl,
                desync_kind: rule.desync_kind,
            });
        }
    }

    if !bad_branches.is_empty() {
        const RESCUE_RULES: &[(MobileDesyncKind, usize, Option<u8>)] = &[
            (MobileDesyncKind::TcpFakeHead, 1, Some(7)),
            (MobileDesyncKind::TcpFakeHead, 1, Some(8)),
            (MobileDesyncKind::TcpFakeHead, 1, Some(2)),
            (MobileDesyncKind::TlsRecFakeTtl, 1, Some(7)),
            (MobileDesyncKind::TlsRecFakeTtl, 1, Some(8)),
            (MobileDesyncKind::TlsRecordDisorder, 1, Some(5)),
            (MobileDesyncKind::TcpSplit, 1, None),
            (MobileDesyncKind::TcpFakeTtl, 0, Some(7)),
            (MobileDesyncKind::TcpFakeTtl, 0, Some(8)),
            (MobileDesyncKind::TcpDisorderHead, 2, Some(7)),
            (MobileDesyncKind::TcpFakeHead, 2, Some(9)),
            (MobileDesyncKind::TlsRecordMulti, 1, None),
        ];
        for &(desync_kind, split_chunk_len, fake_ttl) in RESCUE_RULES {
            if offspring.len() >= batch_cap / 2 {
                break;
            }
            push_offspring(
                &mut offspring,
                seen,
                generation,
                batch_cap,
                MobileDesyncRule {
                    desync_kind,
                    split_chunk_len,
                    fake_ttl,
                },
            );
        }
    }

    let max_attempts = batch_cap * 16;
    for _ in 0..max_attempts {
        if offspring.len() >= batch_cap {
            break;
        }
        let pa = &elites[rng.gen_range(elites.len())];
        let pb = &elites[rng.gen_range(elites.len())];

        let desync_kind = if rng.gen_bool(0.45) {
            KIND_POOL[rng.gen_range(KIND_POOL.len())]
        } else {
            pa.desync_kind
        };

        let mut split_chunk_len = if rng.gen_bool(0.50) {
            if matches!(
                desync_kind,
                MobileDesyncKind::TcpFakeHead | MobileDesyncKind::TcpDisorderHead
            ) {
                HEAD_SPLIT_POOL[rng.gen_range(HEAD_SPLIT_POOL.len())]
            } else {
                SNI_SPLIT_POOL[rng.gen_range(SNI_SPLIT_POOL.len())]
            }
        } else {
            pb.split_chunk_len
        };

        if matches!(
            desync_kind,
            MobileDesyncKind::TcpFakeHead | MobileDesyncKind::TcpDisorderHead
        ) {
            split_chunk_len = split_chunk_len.clamp(1, 5);
        } else if matches!(
            desync_kind,
            MobileDesyncKind::TcpSplit
                | MobileDesyncKind::TlsRecordSplit
                | MobileDesyncKind::TlsRecordMulti
                | MobileDesyncKind::TlsRecordOob
                | MobileDesyncKind::TlsRecordSniOne
                | MobileDesyncKind::TlsRecFakeTtl
                | MobileDesyncKind::TlsRecordDisorder
                | MobileDesyncKind::OobSplit
                | MobileDesyncKind::Disoob
        ) && split_chunk_len == 0
        {
            split_chunk_len = 1;
        }

        let fake_ttl = if uses_ttl(desync_kind) {
            if rng.gen_bool(0.55) {
                Some(TTL_POOL[rng.gen_range(TTL_POOL.len())])
            } else {
                pb.fake_ttl.or(pa.fake_ttl).or(Some(5))
            }
        } else {
            None
        };

        push_offspring(
            &mut offspring,
            seen,
            generation,
            batch_cap,
            MobileDesyncRule {
                desync_kind,
                split_chunk_len,
                fake_ttl,
            },
        );
    }

    offspring
}

/// Runs evolutionary rootless mobile probing across generations (`Fast` <= 2, `Full` <= 3),
/// verifies Telegram `DC1..DC5`, and assembles a per-SNI `Coevolved Super` winner when helpful.
pub fn run_mobile_auto_probe(req: &MobileProbeRequest) -> Result<MobileProbeReport, MobileError> {
    let default_targets = match req.mode {
        MobileProbeMode::Fast => DEFAULT_PROBE_TARGETS,
        MobileProbeMode::Full => FULL_PROBE_TARGETS,
    };

    let mut targets: Vec<(String, String, String)> = match &req.targets {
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

    if let Some(ref extra_domains) = req.custom_bypass_domains {
        let mut seen_labels: HashSet<String> = targets
            .iter()
            .map(|(_, _, lbl)| lbl.to_ascii_lowercase())
            .collect();
        for raw in extra_domains {
            let trimmed = strip_scheme_and_path(raw);
            if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                continue;
            }
            let lbl = display_host_label(trimmed);
            if !lbl.is_empty() && seen_labels.insert(lbl.to_ascii_lowercase()) {
                targets.push((
                    normalize_connect_target(trimmed),
                    effective_sni_host(trimmed),
                    lbl,
                ));
            }
        }
    }

    if targets.is_empty() {
        return Err(MobileError::InvalidConfig(
            "auto-probe targets list must not be empty".to_string(),
        ));
    }

    push_mobile_log(format!(
        "Auto-probe start: mode={:?} targets={} timeout={}ms",
        req.mode,
        targets.len(),
        req.timeout_ms.unwrap_or(DEFAULT_PROBE_TIMEOUT_MS),
    ));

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
    let timeout_ms = timeout.as_millis() as u64;
    let targets_tested = targets.len();

    let mut seen: HashSet<MobileDesyncRule> = HashSet::new();
    let mut gen1_specs = default_mobile_candidates(req.mode);
    for spec in &gen1_specs {
        seen.insert(MobileDesyncRule {
            desync_kind: spec.desync_kind,
            split_chunk_len: spec.split_chunk_len,
            fake_ttl: spec.fake_ttl,
        });
    }
    gen1_specs.extend(collect_request_seeds(req, &mut seen));

    let is_loopback_suite = targets.iter().all(|(addr, _, _)| {
        addr.starts_with("127.0.0.1:")
            || addr.starts_with("[::1]:")
            || addr.starts_with("localhost:")
    });
    let mut rng = if is_loopback_suite {
        Rng64::from_seed(0x5A44_5049_4D4F_4231)
    } else {
        Rng64::from_time()
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("zerodpi-mobile-probe")
        .enable_all()
        .build()
        .map_err(|e| MobileError::Runtime(format!("failed to build probe runtime: {e}")))?;

    let max_gens = match req.mode {
        MobileProbeMode::Fast => 2usize,
        MobileProbeMode::Full => 3usize,
    };
    let evo_batch_cap = match req.mode {
        MobileProbeMode::Fast => 6usize,
        MobileProbeMode::Full => 8usize,
    };

    let (mut all_results, mut telegram_dcs, generation_stats, generations_run, early_stopped) = rt
        .block_on(async {
            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CANDIDATES));
            let dc_fut = async {
                let mut dc_handles = Vec::with_capacity(dc_targets.len());
                for (dc, addr) in dc_targets {
                    dc_handles.push(tokio::spawn(probe_single_dc(dc, addr, timeout)));
                }
                let mut dc_results = Vec::with_capacity(dc_handles.len());
                for h in dc_handles {
                    if let Ok(r) = h.await {
                        dc_results.push(r);
                    }
                }
                dc_results
            };

            let gen1_fut =
                evaluate_candidate_batch(&gen1_specs, &targets, timeout, Arc::clone(&sem));
            let (gen1_results, dc_results) = tokio::join!(gen1_fut, dc_fut);

            let mut accumulated = gen1_results;
            let mut gen_stats = Vec::with_capacity(max_gens);

            let mut ranked_g1 = accumulated.clone();
            sort_candidate_results(&mut ranked_g1);
            let best_g1 = ranked_g1.first().cloned();
            gen_stats.push(MobileGenerationStat {
                generation: 1,
                evaluated: accumulated.len(),
                best_ratio: best_g1.as_ref().map_or(0.0, |c| c.success_ratio),
                leader_name: best_g1
                    .as_ref()
                    .map_or_else(|| "None".to_string(), |c| c.name.clone()),
            });

            let mut gens_done = 1usize;
            let mut stopped_early = false;

            let g1_passed = best_g1.as_ref().map_or(0, |c| c.passed);
            let (_, g1_super_passed, _, _) =
                assemble_mobile_coevolved_super(&accumulated, &targets, timeout_ms);
            if g1_passed == 0 || g1_super_passed >= targets_tested {
                stopped_early = true;
            } else {
                for gen_idx in 2..=max_gens {
                    let offspring = generate_evolution_offspring(
                        gen_idx,
                        evo_batch_cap,
                        &accumulated,
                        &targets,
                        &mut seen,
                        &mut rng,
                    );
                    if offspring.is_empty() {
                        stopped_early = true;
                        break;
                    }
                    let batch =
                        evaluate_candidate_batch(&offspring, &targets, timeout, Arc::clone(&sem))
                            .await;
                    let batch_len = batch.len();
                    accumulated.extend(batch);
                    gens_done = gen_idx;

                    let mut ranked = accumulated.clone();
                    sort_candidate_results(&mut ranked);
                    let leader = ranked.first();
                    gen_stats.push(MobileGenerationStat {
                        generation: gen_idx,
                        evaluated: batch_len,
                        best_ratio: leader.map_or(0.0, |c| c.success_ratio),
                        leader_name: leader.map_or_else(|| "None".to_string(), |c| c.name.clone()),
                    });

                    let (_, super_passed, _, _) =
                        assemble_mobile_coevolved_super(&accumulated, &targets, timeout_ms);
                    if super_passed >= targets_tested {
                        stopped_early = true;
                        break;
                    }
                }
            }

            (accumulated, dc_results, gen_stats, gens_done, stopped_early)
        });

    let total_evaluated = all_results.len();
    sort_candidate_results(&mut all_results);
    telegram_dcs.sort_by_key(|d| d.dc);

    let (coevolved_super, coevolved_passed, coevolved_domain_results, synthetic_super) =
        assemble_mobile_coevolved_super(&all_results, &targets, timeout_ms);

    if let Some(super_cand) = synthetic_super {
        all_results.insert(0, super_cand);
    }

    let best_candidate_id = all_results
        .first()
        .filter(|c| c.passed > 0)
        .map(|c| c.id.clone());

    let best_domain_results = all_results
        .first()
        .map(|c| c.domain_results.clone())
        .unwrap_or_default();

    if let Some(best) = all_results.first() {
        let stalls = best
            .domain_results
            .iter()
            .filter(|d| d.diag_status == MobileDomainDiagStatus::Freeze16kb)
            .count();
        push_mobile_log(format!(
            "Auto-probe done: leader='{}' {}/{} ({:.0}%) gens={} evals={} freeze16kb={stalls}",
            best.name,
            best.passed,
            best.total,
            best.success_ratio * 100.0,
            generations_run,
            total_evaluated,
        ));
    }

    Ok(MobileProbeReport {
        mode: req.mode,
        targets_tested,
        best_candidate_id,
        candidates: all_results,
        telegram_dcs,
        best_domain_results,
        generations_run,
        early_stopped,
        total_evaluated,
        generation_stats,
        coevolved_super,
        coevolved_passed,
        coevolved_domain_results,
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
        assert_eq!(fast.len(), 8);
        assert_eq!(full.len(), 16);
        assert_eq!(fast[0].id, "tcp-fake-head-ttl5");
        assert_eq!(fast[0].fake_ttl, Some(5));
        assert_eq!(full.last().unwrap().id, "direct-baseline");
    }

    #[test]
    fn auto_probe_scores_targets_prefers_split_and_checks_telegram_dcs_offline() {
        let (tls_mock_addr, _mock_thread) = spawn_tls_handshake_mock(48);
        let (drop_addr, _drop_thread) = spawn_drop_mock(48);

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
            ..Default::default()
        })
        .expect("auto probe completes");

        let _ = dc_thread.join();

        assert_eq!(report.targets_tested, 2);
        assert!(report.generations_run >= 2);
        assert!(report.total_evaluated > 16);
        assert!(report.candidates.len() >= 16);
        assert_eq!(report.generation_stats.len(), report.generations_run);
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
        let (drop_addr, _drop_thread) = spawn_drop_mock(8);
        let dead_dc = {
            let l = TcpListener::bind("127.0.0.1:0").expect("ephemeral bind");
            l.local_addr().unwrap().to_string()
        };
        let report = run_mobile_auto_probe(&MobileProbeRequest {
            mode: MobileProbeMode::Fast,
            targets: Some(vec![drop_addr]),
            telegram_dc_targets: Some(vec![(1, dead_dc)]),
            timeout_ms: Some(300),
            ..Default::default()
        })
        .expect("probe still returns report");

        assert!(report.best_candidate_id.is_none());
        assert_eq!(report.generations_run, 1);
        assert!(report.early_stopped);
        assert!(report.candidates.iter().all(|c| c.passed == 0));
        assert_eq!(report.best_domain_results.len(), 1);
        assert!(!report.best_domain_results[0].passed);
        assert!(!report.telegram_dcs[0].reachable);
    }

    #[test]
    fn coevolved_super_combines_distinct_branch_winners() {
        let targets = vec![
            (
                "www.youtube.com:443".to_string(),
                "www.youtube.com".to_string(),
                "www.youtube.com".to_string(),
            ),
            (
                "discord.com:443".to_string(),
                "discord.com".to_string(),
                "discord.com".to_string(),
            ),
        ];

        let cand_google_only = MobileCandidateResult {
            id: "evo-g2-1".to_string(),
            name: "TCP Fake-Head TTL=7".to_string(),
            split_chunk_len: 1,
            fake_ttl: Some(7),
            desync_kind: MobileDesyncKind::TcpFakeHead,
            branch_policies: None,
            passed: 1,
            total: 2,
            success_ratio: 0.5,
            avg_latency_ms: 95,
            domain_results: vec![
                MobileDomainProbeResult {
                    host: "www.youtube.com".to_string(),
                    passed: true,
                    latency_ms: Some(95),
                    diag_status: MobileDomainDiagStatus::Ok,
                    tls_version: Some("TLSv1.3".to_string()),
                },
                MobileDomainProbeResult {
                    host: "discord.com".to_string(),
                    passed: false,
                    latency_ms: None,
                    diag_status: MobileDomainDiagStatus::Timeout,
                    tls_version: None,
                },
            ],
        };

        let cand_discord_only = MobileCandidateResult {
            id: "tcp-fake-ttl5".to_string(),
            name: "TCP Fake-SNI TTL=5".to_string(),
            split_chunk_len: 0,
            fake_ttl: Some(5),
            desync_kind: MobileDesyncKind::TcpFakeTtl,
            branch_policies: None,
            passed: 1,
            total: 2,
            success_ratio: 0.5,
            avg_latency_ms: 85,
            domain_results: vec![
                MobileDomainProbeResult {
                    host: "www.youtube.com".to_string(),
                    passed: false,
                    latency_ms: None,
                    diag_status: MobileDomainDiagStatus::Timeout,
                    tls_version: None,
                },
                MobileDomainProbeResult {
                    host: "discord.com".to_string(),
                    passed: true,
                    latency_ms: Some(85),
                    diag_status: MobileDomainDiagStatus::Ok,
                    tls_version: Some("TLSv1.3".to_string()),
                },
            ],
        };

        let (super_map, super_passed, super_domains, synthetic) =
            assemble_mobile_coevolved_super(&[cand_google_only, cand_discord_only], &targets, 2500);
        let map = super_map.expect("super branch map");
        assert_eq!(super_passed, 2);
        assert_eq!(super_domains.len(), 2);
        assert!(super_domains.iter().all(|d| d.passed));

        assert_eq!(
            map.google.unwrap().desync_kind,
            MobileDesyncKind::TcpFakeHead
        );
        assert_eq!(map.google.unwrap().fake_ttl, Some(7));
        assert_eq!(
            map.discord_cf.unwrap().desync_kind,
            MobileDesyncKind::TcpFakeTtl
        );
        assert_eq!(map.discord_cf.unwrap().fake_ttl, Some(5));

        let super_cand = synthetic.expect("synthetic Coevolved Super winner");
        assert_eq!(super_cand.id, "coevolved-super");
        assert_eq!(super_cand.passed, 2);
        assert_eq!(super_cand.total, 2);
        assert!((super_cand.success_ratio - 1.0).abs() < 1e-6);
        assert!(super_cand.branch_policies.is_some());
    }
}
