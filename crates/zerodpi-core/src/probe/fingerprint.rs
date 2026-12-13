//! Active pre-evolution DPI fingerprinting (~5s budget, unprivileged).
//!
//! Uses standard user-space sockets (`socket2` + `tokio::net::TcpStream`) to:
//! 1. Test direct vs user-space split TLS `ClientHello` behavior.
//! 2. Run a connected-socket TTL binary-search ladder (`1..=16`, <= 5 probes)
//!    after the 3-way handshake completes at default TTL so no raw sockets or
//!    administrator privileges are required.
//! 3. Classify the DPI behavior into [`DpiType`] and [`DpiFingerprint`] hints
//!    to warm-seed and bias genetic evolution.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use socket2::SockRef;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinSet;
use tokio::time::timeout;
use zerodpi_engine::parser::tls::parse_tls_client_hello;
use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, FoolingMode, StrategyGenome};

use crate::config::TargetSpec;
use crate::evolve::{StrategyEvaluator, repair_branch};

use super::net::{connect_tcp, resolve_first_addr};

const DEFAULT_TTL_SEARCH_MIN: u8 = 1;
const DEFAULT_TTL_SEARCH_MAX: u8 = 16;
const MAX_CONCURRENT_PROBE_TARGETS: usize = 3;
const SEGMENT_GAP_MS: u64 = 15;

/// Coarse classification of middlebox / DPI behavior observed during pre-evolution probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiType {
    #[default]
    Unknown,
    Tspu,
    DpiStateful,
    DpiStateless,
    Clean,
}

/// Outcome of sending a single TLS `ClientHello` probe over TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientHelloOutcome {
    /// Peer returned a TLS record (`0x16` Handshake / `0x15` Alert).
    ServerHello,
    /// Connection was reset or aborted (typical active DPI RST injection).
    Reset,
    /// Peer closed the stream cleanly with 0 TLS bytes (DPI FIN injection).
    Eof,
    /// Connected socket timed out waiting for peer response.
    Timeout,
    /// DNS resolution or TCP 3-way handshake failed.
    ConnectError,
}

impl ClientHelloOutcome {
    /// Returns `true` when the ClientHello reached either the DPI box (RST/EOF) or the origin server.
    pub fn reached_active_responder(self) -> bool {
        matches!(self, Self::ServerHello | Self::Reset | Self::Eof)
    }

    /// Returns `true` when the probe failed after TCP connect (DPI block or silent drop).
    pub fn is_post_connect_block(self) -> bool {
        matches!(self, Self::Reset | Self::Eof | Self::Timeout)
    }
}

/// Raw observations fed into [`classify_fingerprint_observations`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FingerprintObservations {
    pub direct_outcome: Option<ClientHelloOutcome>,
    pub split_outcome: Option<ClientHelloOutcome>,
    pub ttl_transition_hop: Option<u8>,
    pub resets_on_16kb: bool,
    pub probe_duration_ms: u64,
    pub notes: Vec<String>,
}

/// Active DPI fingerprint returned by [`probe_dpi_fingerprint`] and consumed by evolution seeding.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DpiFingerprint {
    pub dpi_type: DpiType,
    pub estimated_hop_distance: Option<u8>,
    pub recommended_fake_ttl: Option<u8>,
    pub blocks_direct_client_hello: bool,
    pub client_split_passes: bool,
    pub splits_required: bool,
    pub resets_on_16kb: bool,
    pub preferred_fooling: Option<Vec<String>>,
    pub recommended_split: Option<String>,
    pub probe_duration_ms: u64,
    pub notes: Vec<String>,
}

impl DpiFingerprint {
    /// Parses `preferred_fooling` strings into typed [`FoolingMode`] values.
    pub fn preferred_fooling_modes(&self) -> Vec<FoolingMode> {
        let Some(names) = self.preferred_fooling.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            if let Some(mode) = parse_fooling_mode(name)
                && mode != FoolingMode::None
                && !out.contains(&mode)
            {
                out.push(mode);
            }
        }
        out
    }
}

/// Signal returned by each step of [`binary_search_ttl_hop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlProbeSignal {
    /// Packet expired in transit before reaching DPI/server (timeout, no RST/ServerHello).
    Expired,
    /// Packet reached DPI or origin server (RST, EOF, or ServerHello).
    Reached,
    /// TCP 3-way handshake failed; abort binary search early.
    Abort,
}

/// Result of [`binary_search_ttl_hop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtlSearchResult {
    pub transition_hop: Option<u8>,
    pub probes_used: u8,
}

/// Maps a `FoolingMode` variant to its canonical snake_case name.
pub fn fooling_mode_name(mode: FoolingMode) -> &'static str {
    match mode {
        FoolingMode::None => "none",
        FoolingMode::Md5Sig => "md5_sig",
        FoolingMode::BadSeq => "bad_seq",
        FoolingMode::BadSum => "bad_sum",
        FoolingMode::DataNoAck => "data_no_ack",
        FoolingMode::Ts => "ts",
        FoolingMode::HopByHop => "hop_by_hop",
    }
}

/// Parses either snake_case (`bad_seq`) or PascalCase/compact (`BadSeq`, `badseq`) fooling names.
pub fn parse_fooling_mode(name: &str) -> Option<FoolingMode> {
    match name.trim().to_ascii_lowercase().as_str() {
        "none" => Some(FoolingMode::None),
        "md5_sig" | "md5sig" | "md5" => Some(FoolingMode::Md5Sig),
        "bad_seq" | "badseq" => Some(FoolingMode::BadSeq),
        "bad_sum" | "badsum" => Some(FoolingMode::BadSum),
        "data_no_ack" | "datanoack" => Some(FoolingMode::DataNoAck),
        "ts" => Some(FoolingMode::Ts),
        "hop_by_hop" | "hopbyhop" => Some(FoolingMode::HopByHop),
        _ => None,
    }
}

/// Deterministically classifies raw probe observations into a [`DpiFingerprint`].
pub fn classify_fingerprint_observations(obs: &FingerprintObservations) -> DpiFingerprint {
    let mut notes = obs.notes.clone();
    let direct = obs
        .direct_outcome
        .unwrap_or(ClientHelloOutcome::ConnectError);
    let split = obs
        .split_outcome
        .unwrap_or(ClientHelloOutcome::ConnectError);

    if direct == ClientHelloOutcome::ConnectError && split == ClientHelloOutcome::ConnectError {
        notes.push("connect_error_or_unreachable".into());
        return DpiFingerprint {
            dpi_type: DpiType::Unknown,
            estimated_hop_distance: None,
            recommended_fake_ttl: None,
            blocks_direct_client_hello: false,
            client_split_passes: false,
            splits_required: false,
            resets_on_16kb: obs.resets_on_16kb,
            preferred_fooling: None,
            recommended_split: None,
            probe_duration_ms: obs.probe_duration_ms,
            notes,
        };
    }

    let recommended_fake_ttl = obs
        .ttl_transition_hop
        .map(|hop| hop.saturating_sub(1).max(1));

    if direct == ClientHelloOutcome::ServerHello {
        if obs.resets_on_16kb {
            notes.push("direct_tls_ok_16kb_freeze_detected".into());
            return DpiFingerprint {
                dpi_type: DpiType::Tspu,
                estimated_hop_distance: obs.ttl_transition_hop,
                recommended_fake_ttl,
                blocks_direct_client_hello: false,
                client_split_passes: split == ClientHelloOutcome::ServerHello,
                splits_required: true,
                resets_on_16kb: true,
                preferred_fooling: Some(vec!["bad_seq".into(), "ts".into()]),
                recommended_split: Some("sni_mid".into()),
                probe_duration_ms: obs.probe_duration_ms,
                notes,
            };
        }

        notes.push("clean_direct_client_hello".into());
        return DpiFingerprint {
            dpi_type: DpiType::Clean,
            estimated_hop_distance: obs.ttl_transition_hop,
            recommended_fake_ttl: None,
            blocks_direct_client_hello: false,
            client_split_passes: split == ClientHelloOutcome::ServerHello,
            splits_required: false,
            resets_on_16kb: false,
            preferred_fooling: None,
            recommended_split: None,
            probe_duration_ms: obs.probe_duration_ms,
            notes,
        };
    }

    let client_split_passes = split == ClientHelloOutcome::ServerHello;

    if client_split_passes {
        let dpi_type = if obs.ttl_transition_hop.is_some() {
            DpiType::DpiStateful
        } else {
            DpiType::DpiStateless
        };
        notes.push(format!(
            "direct_{:?}_split_passes_hop={:?}",
            direct, obs.ttl_transition_hop
        ));
        return DpiFingerprint {
            dpi_type,
            estimated_hop_distance: obs.ttl_transition_hop,
            recommended_fake_ttl,
            blocks_direct_client_hello: true,
            client_split_passes: true,
            splits_required: true,
            resets_on_16kb: obs.resets_on_16kb,
            preferred_fooling: Some(vec!["bad_seq".into(), "ts".into()]),
            recommended_split: Some("sni_mid".into()),
            probe_duration_ms: obs.probe_duration_ms,
            notes,
        };
    }

    // Both direct and split failed after TCP connect.
    if direct == ClientHelloOutcome::Timeout
        && matches!(
            split,
            ClientHelloOutcome::Timeout | ClientHelloOutcome::ConnectError
        )
        && obs.ttl_transition_hop.is_none()
        && !obs.resets_on_16kb
    {
        notes.push("both_direct_and_split_timed_out_without_hop_signal".into());
        return DpiFingerprint {
            dpi_type: DpiType::Unknown,
            estimated_hop_distance: None,
            recommended_fake_ttl: None,
            blocks_direct_client_hello: true,
            client_split_passes: false,
            splits_required: true,
            resets_on_16kb: false,
            preferred_fooling: Some(vec!["bad_seq".into(), "md5_sig".into(), "ts".into()]),
            recommended_split: Some("1".into()),
            probe_duration_ms: obs.probe_duration_ms,
            notes,
        };
    }

    notes.push(format!(
        "tspu_style_block_direct={:?}_split={:?}_hop={:?}",
        direct, split, obs.ttl_transition_hop
    ));
    DpiFingerprint {
        dpi_type: DpiType::Tspu,
        estimated_hop_distance: obs.ttl_transition_hop,
        recommended_fake_ttl,
        blocks_direct_client_hello: true,
        client_split_passes: false,
        splits_required: true,
        resets_on_16kb: obs.resets_on_16kb,
        preferred_fooling: Some(vec!["bad_seq".into(), "md5_sig".into(), "ts".into()]),
        recommended_split: Some("1".into()),
        probe_duration_ms: obs.probe_duration_ms,
        notes,
    }
}

/// Binary-searches the lowest TTL in `min_ttl..=max_ttl` where `probe_fn(ttl)` returns
/// [`TtlProbeSignal::Reached`].
///
/// For `1..=16`, guarantees finding any exact transition hop in at most 5 probes.
pub async fn binary_search_ttl_hop<F, Fut>(
    min_ttl: u8,
    max_ttl: u8,
    mut probe_fn: F,
) -> TtlSearchResult
where
    F: FnMut(u8) -> Fut,
    Fut: std::future::Future<Output = TtlProbeSignal>,
{
    let mut lo = min_ttl.max(1);
    let mut hi = max_ttl.max(lo);
    let mut found: Option<u8> = None;
    let mut probes_used: u8 = 0;

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        probes_used = probes_used.saturating_add(1);
        match probe_fn(mid).await {
            TtlProbeSignal::Reached => {
                found = Some(mid);
                if mid <= lo {
                    break;
                }
                hi = mid - 1;
            }
            TtlProbeSignal::Expired => {
                if mid == u8::MAX {
                    break;
                }
                lo = mid + 1;
            }
            TtlProbeSignal::Abort => {
                return TtlSearchResult {
                    transition_hop: None,
                    probes_used,
                };
            }
        }
    }

    TtlSearchResult {
        transition_hop: found,
        probes_used,
    }
}

/// Constructs a standards-compliant TLS 1.3/1.2 `ClientHello` record containing an SNI extension.
pub fn build_probe_client_hello(sni: &str) -> Vec<u8> {
    let effective_sni = if sni.is_empty() || sni.parse::<IpAddr>().is_ok() {
        "localhost"
    } else {
        sni
    };
    let sni_bytes = effective_sni.as_bytes();

    let mut extensions = Vec::with_capacity(128 + sni_bytes.len());

    // Extension: server_name (0x0000)
    let server_name_list_len = 3 + sni_bytes.len();
    let sni_ext_len = 2 + server_name_list_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(server_name_list_len as u16).to_be_bytes());
    extensions.push(0x00); // host_name
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    // Extension: supported_groups (0x000a) -> x25519, secp256r1
    extensions.extend_from_slice(&0x000au16.to_be_bytes());
    extensions.extend_from_slice(&6u16.to_be_bytes());
    extensions.extend_from_slice(&4u16.to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());
    extensions.extend_from_slice(&0x0017u16.to_be_bytes());

    // Extension: ec_point_formats (0x000b) -> uncompressed
    extensions.extend_from_slice(&0x000bu16.to_be_bytes());
    extensions.extend_from_slice(&2u16.to_be_bytes());
    extensions.push(1);
    extensions.push(0);

    // Extension: signature_algorithms (0x000d)
    extensions.extend_from_slice(&0x000du16.to_be_bytes());
    extensions.extend_from_slice(&8u16.to_be_bytes());
    extensions.extend_from_slice(&6u16.to_be_bytes());
    extensions.extend_from_slice(&0x0403u16.to_be_bytes());
    extensions.extend_from_slice(&0x0804u16.to_be_bytes());
    extensions.extend_from_slice(&0x0401u16.to_be_bytes());

    // Extension: supported_versions (0x002b) -> TLS 1.3, TLS 1.2
    extensions.extend_from_slice(&0x002bu16.to_be_bytes());
    extensions.extend_from_slice(&5u16.to_be_bytes());
    extensions.push(4);
    extensions.extend_from_slice(&0x0304u16.to_be_bytes());
    extensions.extend_from_slice(&0x0303u16.to_be_bytes());

    // Extension: key_share (0x0033) -> x25519 dummy 32-byte share
    extensions.extend_from_slice(&0x0033u16.to_be_bytes());
    extensions.extend_from_slice(&38u16.to_be_bytes());
    extensions.extend_from_slice(&36u16.to_be_bytes());
    extensions.extend_from_slice(&0x001du16.to_be_bytes());
    extensions.extend_from_slice(&32u16.to_be_bytes());
    extensions.extend_from_slice(&[0x42u8; 32]);

    let mut body = Vec::with_capacity(64 + extensions.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x5au8; 32]); // random
    body.push(0x00); // session_id len

    // Cipher suites
    let ciphers: [u16; 5] = [0x1301, 0x1302, 0x1303, 0xc02f, 0xc02b];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cs in ciphers {
        body.extend_from_slice(&cs.to_be_bytes());
    }

    // Compression methods: null
    body.push(0x01);
    body.push(0x00);

    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;

    let mut record = Vec::with_capacity(5 + rec_len);
    record.push(0x16); // Handshake
    record.extend_from_slice(&0x0301u16.to_be_bytes()); // TLS 1.0 record version
    record.extend_from_slice(&(rec_len as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);
    record
}

/// Runs active DPI fingerprinting across `targets` within a hard total `timeout` (typically 5s).
pub async fn probe_dpi_fingerprint(
    targets: &[(&str, u16)],
    timeout_budget: Duration,
) -> DpiFingerprint {
    let started = Instant::now();
    if targets.is_empty() {
        return DpiFingerprint {
            dpi_type: DpiType::Unknown,
            notes: vec!["no_targets".into()],
            ..Default::default()
        };
    }

    let effective_budget = if timeout_budget >= Duration::from_secs(5) {
        Duration::from_millis(4800)
    } else {
        timeout_budget.max(Duration::from_millis(50))
    };

    let res = timeout(
        effective_budget,
        run_fingerprint_probes(targets, effective_budget, started),
    )
    .await;

    let elapsed_ms = started.elapsed().as_millis().min(u64::MAX as u128) as u64;
    match res {
        Ok(mut fp) => {
            fp.probe_duration_ms = elapsed_ms;
            fp
        }
        Err(_) => DpiFingerprint {
            dpi_type: DpiType::Unknown,
            probe_duration_ms: elapsed_ms,
            notes: vec!["fingerprint_timeout_fallback".into()],
            ..Default::default()
        },
    }
}

#[derive(Debug, Clone)]
struct TargetProbeOutcome {
    host: String,
    addr: Option<SocketAddr>,
    client_hello: Vec<u8>,
    direct: ClientHelloOutcome,
    split: ClientHelloOutcome,
}

async fn run_fingerprint_probes(
    targets: &[(&str, u16)],
    budget: Duration,
    started: Instant,
) -> DpiFingerprint {
    let mut join_set = JoinSet::new();
    let connect_tmo = budget.min(Duration::from_millis(1200));
    let read_tmo = budget.min(Duration::from_millis(1200));

    for &(host, port) in targets.iter().take(MAX_CONCURRENT_PROBE_TARGETS) {
        let host_owned = host.to_string();
        join_set.spawn(async move {
            probe_target_direct_and_split(&host_owned, port, connect_tmo, read_tmo).await
        });
    }

    let mut target_outcomes = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(item) = res {
            target_outcomes.push(item);
        }
    }

    // Prefer a target that showed active DPI blocking, otherwise first reachable target.
    let chosen = target_outcomes
        .iter()
        .max_by_key(|o| score_target_informativeness(o))
        .cloned();

    let Some(primary) = chosen else {
        return classify_fingerprint_observations(&FingerprintObservations {
            probe_duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
            notes: vec!["no_target_outcomes".into()],
            ..Default::default()
        });
    };

    let mut notes = vec![format!(
        "primary={} direct={:?} split={:?}",
        primary.host, primary.direct, primary.split
    )];

    // Only run the connected-socket TTL ladder when direct ClientHello triggered an active
    // post-connect reset/EOF and enough budget remains.
    let mut ttl_transition_hop = None;
    if matches!(
        primary.direct,
        ClientHelloOutcome::Reset | ClientHelloOutcome::Eof
    ) && let Some(addr) = primary.addr
    {
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining >= Duration::from_millis(180) {
            let step_connect = remaining.min(Duration::from_millis(700));
            let step_read =
                (remaining / 4).clamp(Duration::from_millis(120), Duration::from_millis(420));
            let ch = primary.client_hello.clone();

            let search =
                binary_search_ttl_hop(DEFAULT_TTL_SEARCH_MIN, DEFAULT_TTL_SEARCH_MAX, |ttl| {
                    let ch_ref = &ch;
                    async move {
                        match probe_client_hello_with_ttl(
                            addr,
                            ch_ref,
                            Some(ttl),
                            false,
                            step_connect,
                            step_read,
                        )
                        .await
                        {
                            ClientHelloOutcome::Reset
                            | ClientHelloOutcome::Eof
                            | ClientHelloOutcome::ServerHello => TtlProbeSignal::Reached,
                            ClientHelloOutcome::Timeout => TtlProbeSignal::Expired,
                            ClientHelloOutcome::ConnectError => TtlProbeSignal::Abort,
                        }
                    }
                })
                .await;

            ttl_transition_hop = search.transition_hop;
            notes.push(format!(
                "ttl_ladder probes={} hop={:?}",
                search.probes_used, search.transition_hop
            ));
        }
    }

    let obs = FingerprintObservations {
        direct_outcome: Some(primary.direct),
        split_outcome: Some(primary.split),
        ttl_transition_hop,
        resets_on_16kb: false,
        probe_duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        notes,
    };

    classify_fingerprint_observations(&obs)
}

fn score_target_informativeness(o: &TargetProbeOutcome) -> u8 {
    match (o.direct, o.split) {
        (ClientHelloOutcome::Reset | ClientHelloOutcome::Eof, ClientHelloOutcome::ServerHello) => 5,
        (ClientHelloOutcome::Reset | ClientHelloOutcome::Eof, _) => 4,
        (ClientHelloOutcome::Timeout, ClientHelloOutcome::ServerHello) => 4,
        (ClientHelloOutcome::Timeout, _) => 2,
        (ClientHelloOutcome::ServerHello, _) => 3,
        (ClientHelloOutcome::ConnectError, ClientHelloOutcome::ServerHello) => 2,
        (ClientHelloOutcome::ConnectError, _) => 0,
    }
}

async fn probe_target_direct_and_split(
    host: &str,
    port: u16,
    connect_tmo: Duration,
    read_tmo: Duration,
) -> TargetProbeOutcome {
    let client_hello = build_probe_client_hello(host);
    let addr = match resolve_first_addr(host, port, connect_tmo, true).await {
        Ok(a) => a,
        Err(_) => {
            return TargetProbeOutcome {
                host: host.to_string(),
                addr: None,
                client_hello,
                direct: ClientHelloOutcome::ConnectError,
                split: ClientHelloOutcome::ConnectError,
            };
        }
    };

    let (direct, split) = tokio::join!(
        probe_client_hello_with_ttl(addr, &client_hello, None, false, connect_tmo, read_tmo),
        probe_client_hello_with_ttl(addr, &client_hello, None, true, connect_tmo, read_tmo),
    );

    TargetProbeOutcome {
        host: host.to_string(),
        addr: Some(addr),
        client_hello,
        direct,
        split,
    }
}

async fn probe_client_hello_with_ttl(
    addr: SocketAddr,
    client_hello: &[u8],
    ttl: Option<u8>,
    split_sni: bool,
    connect_tmo: Duration,
    read_tmo: Duration,
) -> ClientHelloOutcome {
    let mut stream = match connect_tcp(addr, connect_tmo, None).await {
        Ok(s) => s,
        Err(_) => return ClientHelloOutcome::ConnectError,
    };

    if let Some(hop_limit) = ttl {
        let sock_ref = SockRef::from(&stream);
        let ttl_val = u32::from(hop_limit.max(1));
        let res = match addr {
            SocketAddr::V4(_) => sock_ref.set_ttl(ttl_val),
            SocketAddr::V6(_) => sock_ref.set_unicast_hops_v6(ttl_val),
        };
        if res.is_err() {
            return ClientHelloOutcome::ConnectError;
        }
    }

    let write_res = if split_sni {
        write_split_client_hello(&mut stream, client_hello).await
    } else {
        stream.write_all(client_hello).await
    };
    if let Err(err) = write_res {
        return classify_stream_io_error(&err);
    }

    let mut buf = [0u8; 64];
    match timeout(read_tmo, stream.read(&mut buf)).await {
        Ok(Ok(0)) => ClientHelloOutcome::Eof,
        Ok(Ok(n)) => {
            // TLS Handshake (0x16) or TLS Alert (0x15) indicates a TLS endpoint replied.
            if n >= 3 && matches!(buf[0], 0x16 | 0x15) && buf[1] == 0x03 {
                ClientHelloOutcome::ServerHello
            } else {
                ClientHelloOutcome::Reset
            }
        }
        Ok(Err(err)) => classify_stream_io_error(&err),
        Err(_) => ClientHelloOutcome::Timeout,
    }
}

async fn write_split_client_hello(
    stream: &mut tokio::net::TcpStream,
    client_hello: &[u8],
) -> std::io::Result<()> {
    if client_hello.len() <= 4 {
        return stream.write_all(client_hello).await;
    }

    let sni_mid = parse_tls_client_hello(client_hello)
        .map(|info| info.sni_offset + (info.sni_len / 2).max(1))
        .filter(|&pos| pos > 2 && pos < client_hello.len())
        .unwrap_or_else(|| (client_hello.len() / 2).max(3));

    stream.write_all(&client_hello[..2]).await?;
    stream.flush().await?;
    tokio::time::sleep(Duration::from_millis(SEGMENT_GAP_MS)).await;

    stream.write_all(&client_hello[2..sni_mid]).await?;
    stream.flush().await?;
    tokio::time::sleep(Duration::from_millis(SEGMENT_GAP_MS)).await;

    stream.write_all(&client_hello[sni_mid..]).await?;
    stream.flush().await
}

fn classify_stream_io_error(err: &std::io::Error) -> ClientHelloOutcome {
    match err.kind() {
        std::io::ErrorKind::TimedOut => ClientHelloOutcome::Timeout,
        std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::BrokenPipe
        | std::io::ErrorKind::UnexpectedEof => ClientHelloOutcome::Reset,
        _ => ClientHelloOutcome::Reset,
    }
}

/// Default lightweight canary targets used by [`probe_evaluator_fooling`] when no custom
/// target list is supplied.
fn default_fooling_canary_targets() -> Vec<TargetSpec> {
    vec![
        TargetSpec {
            name: "YouTube".into(),
            host: "www.youtube.com".into(),
            port: 443,
            path: "/".into(),
            tls12: true,
            tls13: true,
            http2: false,
            quic: false,
            discord_udp: false,
            bulk_64kb: false,
            weight: 1.5,
        },
        TargetSpec {
            name: "Discord".into(),
            host: "discord.com".into(),
            port: 443,
            path: "/".into(),
            tls12: true,
            tls13: true,
            http2: false,
            quic: false,
            discord_udp: false,
            bulk_64kb: false,
            weight: 1.2,
        },
    ]
}

/// Runs up to 4 quick single-variant canary probes (`BadSeq`, `BadSum`, `Md5Sig`, `Ts`)
/// through `evaluator` to discover which fooling modes pass the current DPI.
pub async fn probe_evaluator_fooling<E: StrategyEvaluator>(
    evaluator: &mut E,
    base_seed: &StrategyGenome,
    ttl_hint: Option<u8>,
) -> Vec<String> {
    let canary_targets = default_fooling_canary_targets();
    probe_evaluator_fooling_on_targets(evaluator, base_seed, ttl_hint, &canary_targets).await
}

/// Same as [`probe_evaluator_fooling`], allowing callers to specify explicit canary targets.
pub async fn probe_evaluator_fooling_on_targets<E: StrategyEvaluator>(
    evaluator: &mut E,
    base_seed: &StrategyGenome,
    ttl_hint: Option<u8>,
    canary_targets: &[TargetSpec],
) -> Vec<String> {
    if canary_targets.is_empty() {
        return Vec::new();
    }

    let candidates = [
        FoolingMode::BadSeq,
        FoolingMode::BadSum,
        FoolingMode::Md5Sig,
        FoolingMode::Ts,
    ];

    let started = Instant::now();
    let max_budget = Duration::from_millis(2000);
    let mut scored: Vec<(FoolingMode, f64, f64)> = Vec::new();

    for mode in candidates {
        if started.elapsed() >= max_budget {
            break;
        }
        let variant = build_fooling_probe_variant(base_seed, mode, ttl_hint);
        let report = evaluator
            .evaluate_canary(&variant, canary_targets)
            .unwrap_or_else(|| evaluator.evaluate(&variant, canary_targets));
        if report.network_down || report.invalid_policy {
            continue;
        }
        if report.raw_success_ratio > 0.0 {
            scored.push((mode, report.raw_success_ratio, report.fitness));
        }
    }

    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| b.2.total_cmp(&a.2)));
    scored
        .into_iter()
        .map(|(mode, _, _)| fooling_mode_name(mode).to_string())
        .collect()
}

fn build_fooling_probe_variant(
    base_seed: &StrategyGenome,
    mode: FoolingMode,
    ttl_hint: Option<u8>,
) -> StrategyGenome {
    let mut g = base_seed.clone();
    g.id = format!("fp-fool-{}", fooling_mode_name(mode));
    g.name = g.id.clone();

    let mut touched_tcp = false;
    for bp in &mut g.branches {
        if !matches!(
            bp.branch,
            BranchKind::TcpGoogle
                | BranchKind::TcpGeneral443
                | BranchKind::TcpDiscordMedia
                | BranchKind::TcpGeneral80
        ) {
            continue;
        }
        touched_tcp = true;
        bp.enabled = true;
        apply_fooling_variant(bp, mode, ttl_hint);
    }

    if !touched_tcp {
        let mut bp = BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
            ..Default::default()
        };
        apply_fooling_variant(&mut bp, mode, ttl_hint);
        g.branches.push(bp);
    }

    g
}

fn apply_fooling_variant(bp: &mut BranchPolicy, mode: FoolingMode, ttl_hint: Option<u8>) {
    let has_consumer = bp.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Fake
                | DesyncAction::Fakedsplit
                | DesyncAction::Fakeddisorder
                | DesyncAction::Hostfakesplit
                | DesyncAction::Syndata
        )
    });
    if !has_consumer {
        bp.actions.insert(0, DesyncAction::Fake);
    }
    if !bp.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Multisplit
                | DesyncAction::Multidisorder
                | DesyncAction::Fakedsplit
                | DesyncAction::Fakeddisorder
                | DesyncAction::Hostfakesplit
        )
    }) {
        bp.actions.push(DesyncAction::Multisplit);
    }
    bp.fooling = vec![mode];
    if mode == FoolingMode::BadSeq {
        bp.badseq_increment.get_or_insert(-10000);
    } else {
        bp.badseq_increment = None;
    }
    if let Some(ttl) = ttl_hint.filter(|&t| t >= 1) {
        bp.autottl = None;
        bp.ttl = Some(ttl);
    }
    repair_branch(bp);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use crate::evolve::DryRunEvaluator;
    use crate::probe::{DomainReport, DomainStatus, compute_scan_report};
    use tokio::net::TcpListener;

    #[test]
    fn test_classify_fingerprint_observations_cases() {
        // 1. Clean line
        let clean = classify_fingerprint_observations(&FingerprintObservations {
            direct_outcome: Some(ClientHelloOutcome::ServerHello),
            split_outcome: Some(ClientHelloOutcome::ServerHello),
            ttl_transition_hop: None,
            resets_on_16kb: false,
            probe_duration_ms: 45,
            notes: Vec::new(),
        });
        assert_eq!(clean.dpi_type, DpiType::Clean);
        assert!(!clean.blocks_direct_client_hello);
        assert!(!clean.splits_required);
        assert_eq!(clean.recommended_fake_ttl, None);

        // 2. Stateful DPI at hop 7 with user-space split bypass
        let stateful = classify_fingerprint_observations(&FingerprintObservations {
            direct_outcome: Some(ClientHelloOutcome::Reset),
            split_outcome: Some(ClientHelloOutcome::ServerHello),
            ttl_transition_hop: Some(7),
            resets_on_16kb: false,
            probe_duration_ms: 420,
            notes: Vec::new(),
        });
        assert_eq!(stateful.dpi_type, DpiType::DpiStateful);
        assert_eq!(stateful.estimated_hop_distance, Some(7));
        assert_eq!(stateful.recommended_fake_ttl, Some(6));
        assert!(stateful.blocks_direct_client_hello);
        assert!(stateful.client_split_passes);
        assert!(stateful.splits_required);
        assert_eq!(stateful.recommended_split.as_deref(), Some("sni_mid"));

        // 3. TSPU blocking both direct and split, DPI at hop 6 -> recommended fake TTL = 5
        let tspu = classify_fingerprint_observations(&FingerprintObservations {
            direct_outcome: Some(ClientHelloOutcome::Reset),
            split_outcome: Some(ClientHelloOutcome::Reset),
            ttl_transition_hop: Some(6),
            resets_on_16kb: false,
            probe_duration_ms: 1100,
            notes: Vec::new(),
        });
        assert_eq!(tspu.dpi_type, DpiType::Tspu);
        assert_eq!(tspu.estimated_hop_distance, Some(6));
        assert_eq!(tspu.recommended_fake_ttl, Some(5));
        assert!(tspu.blocks_direct_client_hello);
        assert!(!tspu.client_split_passes);
        assert!(tspu.splits_required);
        assert!(tspu.preferred_fooling.is_some());

        // 4. Unreachable / timeout handling
        let unreachable = classify_fingerprint_observations(&FingerprintObservations {
            direct_outcome: Some(ClientHelloOutcome::ConnectError),
            split_outcome: Some(ClientHelloOutcome::ConnectError),
            ttl_transition_hop: None,
            resets_on_16kb: false,
            probe_duration_ms: 900,
            notes: Vec::new(),
        });
        assert_eq!(unreachable.dpi_type, DpiType::Unknown);
        assert!(!unreachable.blocks_direct_client_hello);
        assert_eq!(unreachable.recommended_fake_ttl, None);

        let silent_timeout = classify_fingerprint_observations(&FingerprintObservations {
            direct_outcome: Some(ClientHelloOutcome::Timeout),
            split_outcome: Some(ClientHelloOutcome::Timeout),
            ttl_transition_hop: None,
            resets_on_16kb: false,
            probe_duration_ms: 2500,
            notes: Vec::new(),
        });
        assert_eq!(silent_timeout.dpi_type, DpiType::Unknown);
        assert_eq!(silent_timeout.recommended_fake_ttl, None);
    }

    #[tokio::test]
    async fn test_binary_search_ttl_hop_finds_exact_hop_in_at_most_5_probes() {
        for true_hop in 1u8..=16u8 {
            let res = binary_search_ttl_hop(1, 16, |ttl| async move {
                if ttl >= true_hop {
                    TtlProbeSignal::Reached
                } else {
                    TtlProbeSignal::Expired
                }
            })
            .await;
            assert_eq!(
                res.transition_hop,
                Some(true_hop),
                "failed to locate true_hop={true_hop}"
            );
            assert!(
                res.probes_used <= 5,
                "true_hop={true_hop} took {} probes (> 5)",
                res.probes_used
            );
        }

        // Hop beyond max returns None in 5 probes
        let beyond = binary_search_ttl_hop(1, 16, |_ttl| async { TtlProbeSignal::Expired }).await;
        assert_eq!(beyond.transition_hop, None);
        assert_eq!(beyond.probes_used, 5);
    }

    #[tokio::test]
    async fn test_probe_dpi_fingerprint_loopback_split_bypass_and_budget() {
        // Local loopback TCP listener simulating a DPI that closes immediately if the
        // entire TLS ClientHello arrives in one read, but sends a TLS ServerHello if
        // the ClientHello arrives split across multiple segments!
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut first = [0u8; 512];
                    let Ok(n1) = sock.read(&mut first).await else {
                        return;
                    };
                    if n1 == 0 {
                        return;
                    }
                    // Direct ClientHello delivers the complete SNI in the first segment -> simulate DPI drop/EOF.
                    let has_full_sni_in_first_read = first[..n1]
                        .windows(b"localhost".len())
                        .any(|w| w == b"localhost");
                    if has_full_sni_in_first_read {
                        let _ = sock.shutdown().await;
                        return;
                    }
                    // Split ClientHello arrived with SNI split across segments -> drain remaining
                    // segments before writing ServerHello so the socket isn't closed mid-write.
                    let mut total = n1;
                    let mut rest = [0u8; 512];
                    while total < 120 {
                        match timeout(Duration::from_millis(150), sock.read(&mut rest)).await {
                            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                            Ok(Ok(k)) => total += k,
                        }
                    }
                    let server_hello =
                        [0x16u8, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00];
                    let _ = sock.write_all(&server_hello).await;
                    let _ = timeout(Duration::from_millis(50), sock.read(&mut rest)).await;
                });
            }
        });

        let started = Instant::now();
        let fp = probe_dpi_fingerprint(&[("127.0.0.1", port)], Duration::from_secs(5)).await;
        let elapsed = started.elapsed();
        server.abort();

        assert!(
            elapsed < Duration::from_secs(5),
            "fingerprint probe exceeded 5s budget: {elapsed:?}"
        );
        assert!(fp.blocks_direct_client_hello);
        assert!(fp.client_split_passes);
        assert!(matches!(
            fp.dpi_type,
            DpiType::DpiStateful | DpiType::DpiStateless
        ));
    }

    #[tokio::test]
    async fn test_probe_dpi_fingerprint_loopback_clean_server_hello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = sock.read(&mut buf).await
                        && n > 0
                    {
                        let server_hello =
                            [0x16u8, 0x03, 0x03, 0x00, 0x05, 0x02, 0x00, 0x00, 0x01, 0x00];
                        let _ = sock.write_all(&server_hello).await;
                    }
                });
            }
        });

        let fp = probe_dpi_fingerprint(&[("127.0.0.1", port)], Duration::from_secs(3)).await;
        server.abort();

        assert_eq!(fp.dpi_type, DpiType::Clean);
        assert!(!fp.blocks_direct_client_hello);
        assert!(!fp.splits_required);
    }

    #[tokio::test]
    async fn test_probe_evaluator_fooling_selects_passing_mode_and_dry_run() {
        struct Md5OnlyEvaluator;
        impl StrategyEvaluator for Md5OnlyEvaluator {
            fn evaluate(
                &mut self,
                genome: &StrategyGenome,
                targets: &[TargetSpec],
            ) -> crate::probe::ScanReport {
                self.evaluate_canary(genome, targets).unwrap()
            }

            fn evaluate_canary(
                &mut self,
                genome: &StrategyGenome,
                canary_targets: &[TargetSpec],
            ) -> Option<crate::probe::ScanReport> {
                let has_md5 = genome
                    .branches
                    .iter()
                    .any(|b| b.enabled && b.fooling.contains(&FoolingMode::Md5Sig));
                let domains = canary_targets
                    .iter()
                    .map(|t| DomainReport {
                        name: t.name.clone(),
                        host: t.host.clone(),
                        weight: t.weight,
                        status: if has_md5 {
                            DomainStatus::Ok
                        } else {
                            DomainStatus::DpiBlocked
                        },
                        probes: vec![],
                        domain_score: if has_md5 { 1.0 } else { 0.0 },
                        median_latency_ms: 40,
                        throughput_mbps: None,
                    })
                    .collect();
                Some(compute_scan_report(
                    domains,
                    crate::config::InterfaceMode::System,
                    None,
                    genome.complexity_score(),
                    0.05,
                    0.002,
                ))
            }
        }

        let seed = StrategyGenome {
            id: "base".into(),
            name: "base".into(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
                fooling: vec![FoolingMode::BadSeq],
                ..Default::default()
            }],
        };

        let mut custom = Md5OnlyEvaluator;
        let winners = probe_evaluator_fooling(&mut custom, &seed, Some(5)).await;
        assert_eq!(winners, vec!["md5_sig".to_string()]);

        let mut dry = DryRunEvaluator::new(AppConfig::default());
        let dry_winners = probe_evaluator_fooling(&mut dry, &seed, Some(5)).await;
        assert!(!dry_winners.is_empty());
    }
}
