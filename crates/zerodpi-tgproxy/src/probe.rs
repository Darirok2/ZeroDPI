//! Concurrent reachability and DPI-bypass probe for Telegram DC1–DC5
//! WebSocket endpoints.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::dc_map::{DEFAULT_WS_PATH, DEFAULT_WS_PORT, default_ws_ip_for_dc};
use crate::tls_split::SplitMode;
use crate::ws_client::{
    DialStrategy, WsError, clear_dc_cooldown_cache, connect_ws_tls, connect_ws_tls_with_mode,
    connect_ws_tls_with_strategy, parse_relay_url,
};

/// Reachability classification for a Telegram data center WebSocket gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DcStatus {
    /// Direct TLS + WebSocket handshake succeeded without splitting.
    DirectOk,
    /// Direct TLS/WS failed, but TLS `ClientHello` splitting bypassed DPI.
    SplitBypassOk,
    /// Direct and split connections failed, but the custom `wss://` relay succeeded.
    RelayRequired,
    /// TCP connected, but TLS/WebSocket handshake was reset or rejected.
    Blocked,
    /// TCP or handshake timed out.
    Timeout,
    /// Network or DNS failure before connecting.
    Error,
}

/// Probe result for a single Telegram data center (`dc` 1..=5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcProbeResult {
    pub dc: u8,
    pub ws_host: String,
    pub direct_tcp_ms: Option<u64>,
    pub direct_ws_ms: Option<u64>,
    pub split_ws_ms: Option<u64>,
    pub relay_ws_ms: Option<u64>,
    pub status: DcStatus,
}

/// Probes Telegram DC1 through DC5 WebSocket gateways concurrently.
///
/// For each DC (`1..=5`), measures direct TCP connect latency, direct TLS/WS
/// handshake latency, TLS `ClientHello`-split WS handshake latency, and
/// optional custom `wss://` relay latency within `timeout_ms`.
pub async fn check_all_telegram_dcs(
    timeout_ms: u64,
    relay_url: Option<&str>,
) -> Vec<DcProbeResult> {
    clear_dc_cooldown_cache();
    let relay_owned = relay_url.map(str::to_string);
    let mut handles = Vec::with_capacity(5);
    for dc in 1u8..=5u8 {
        let relay = relay_owned.clone();
        handles.push((
            dc,
            tokio::spawn(async move { probe_single_dc(dc, timeout_ms, relay.as_deref()).await }),
        ));
    }
    let mut results = Vec::with_capacity(5);
    for (dc, h) in handles {
        match h.await {
            Ok(res) => results.push(res),
            Err(_) => results.push(DcProbeResult {
                dc,
                ws_host: format!("kws{dc}.web.telegram.org"),
                direct_tcp_ms: None,
                direct_ws_ms: None,
                split_ws_ms: None,
                relay_ws_ms: None,
                status: DcStatus::Error,
            }),
        }
    }
    results
}

/// Probes a single Telegram data center (`1..=5`).
pub async fn probe_single_dc(dc: u8, timeout_ms: u64, relay_url: Option<&str>) -> DcProbeResult {
    let ws_host = format!("kws{dc}.web.telegram.org");
    let pinned_ip = default_ws_ip_for_dc(dc);

    let tcp_fut = probe_tcp(&ws_host, pinned_ip, DEFAULT_WS_PORT, timeout_ms);
    let direct_ws_fut = Box::pin(async {
        let (ms, timed_out) = probe_ws(&ws_host, pinned_ip, false, timeout_ms).await;
        if ms.is_some() || pinned_ip.is_none() {
            (ms, timed_out)
        } else {
            probe_ws_fronted(&ws_host, pinned_ip, timeout_ms).await
        }
    });
    let split_ws_fut = Box::pin(probe_ws(&ws_host, pinned_ip, true, timeout_ms));
    let relay_ws_fut = Box::pin(async {
        match relay_url {
            Some(url) => probe_relay(url, &ws_host, timeout_ms).await,
            None => (None, false),
        }
    });

    let (
        (direct_tcp_ms, tcp_timeout),
        (direct_ws_ms, dws_timeout),
        (split_ws_ms, sws_timeout),
        (relay_ws_ms, rws_timeout),
    ) = tokio::join!(tcp_fut, direct_ws_fut, split_ws_fut, relay_ws_fut);

    let mut final_split_ws_ms = split_ws_ms;
    let mut any_timeout = tcp_timeout || dws_timeout || sws_timeout || rws_timeout;
    if direct_ws_ms.is_none() && final_split_ws_ms.is_none() && direct_tcp_ms.is_some() {
        for mode in [SplitMode::TlsRecordSplit(2), SplitMode::TcpChunk(0)] {
            let (ms, timed_out) = probe_ws_mode(&ws_host, pinned_ip, mode, timeout_ms).await;
            if timed_out {
                any_timeout = true;
            }
            if let Some(v) = ms {
                final_split_ws_ms = Some(v);
                break;
            }
        }
    }

    let status = classify_probe_status(
        direct_tcp_ms,
        direct_ws_ms,
        final_split_ws_ms,
        relay_ws_ms,
        any_timeout,
    );

    DcProbeResult {
        dc,
        ws_host,
        direct_tcp_ms,
        direct_ws_ms,
        split_ws_ms: final_split_ws_ms,
        relay_ws_ms,
        status,
    }
}

fn classify_probe_status(
    direct_tcp_ms: Option<u64>,
    direct_ws_ms: Option<u64>,
    split_ws_ms: Option<u64>,
    relay_ws_ms: Option<u64>,
    any_timeout: bool,
) -> DcStatus {
    if direct_ws_ms.is_some() {
        DcStatus::DirectOk
    } else if split_ws_ms.is_some() {
        DcStatus::SplitBypassOk
    } else if relay_ws_ms.is_some() {
        DcStatus::RelayRequired
    } else if direct_tcp_ms.is_some() {
        DcStatus::Blocked
    } else if any_timeout {
        DcStatus::Timeout
    } else {
        DcStatus::Error
    }
}

async fn probe_tcp(
    host: &str,
    pinned_ip: Option<std::net::IpAddr>,
    port: u16,
    timeout_ms: u64,
) -> (Option<u64>, bool) {
    let start = Instant::now();
    let timeout = Duration::from_millis(timeout_ms.max(1));
    if let Some(ip) = pinned_ip {
        let addr = std::net::SocketAddr::new(ip, port);
        if matches!(
            tokio::time::timeout(timeout, TcpStream::connect(addr)).await,
            Ok(Ok(_))
        ) {
            return (Some(start.elapsed().as_millis() as u64), false);
        }
    }
    let remaining = timeout.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return (None, true);
    }
    match tokio::time::timeout(remaining, TcpStream::connect((host, port))).await {
        Ok(Ok(_)) => (Some(start.elapsed().as_millis() as u64), false),
        Ok(Err(_)) => (None, false),
        Err(_) => (None, true),
    }
}

async fn probe_ws_mode(
    host: &str,
    pinned_ip: Option<std::net::IpAddr>,
    mode: SplitMode,
    timeout_ms: u64,
) -> (Option<u64>, bool) {
    let start = Instant::now();
    match connect_ws_tls_with_mode(
        host,
        pinned_ip,
        DEFAULT_WS_PORT,
        host,
        DEFAULT_WS_PATH,
        mode,
        timeout_ms,
    )
    .await
    {
        Ok(mut ws) => {
            let _ = ws.send_close().await;
            (Some(start.elapsed().as_millis() as u64), false)
        }
        Err(err) => {
            let timed_out = matches!(err.into_ws_error(), WsError::Timeout);
            (None, timed_out)
        }
    }
}

async fn probe_ws(
    host: &str,
    pinned_ip: Option<std::net::IpAddr>,
    split_hello: bool,
    timeout_ms: u64,
) -> (Option<u64>, bool) {
    let mode = if split_hello {
        SplitMode::TcpChunk(2)
    } else {
        SplitMode::Passthrough
    };
    probe_ws_mode(host, pinned_ip, mode, timeout_ms).await
}

async fn probe_ws_fronted(
    host: &str,
    pinned_ip: Option<std::net::IpAddr>,
    timeout_ms: u64,
) -> (Option<u64>, bool) {
    let start = Instant::now();
    match connect_ws_tls_with_strategy(
        host,
        pinned_ip,
        DEFAULT_WS_PORT,
        host,
        DEFAULT_WS_PATH,
        DialStrategy::FrontedPassthrough,
        timeout_ms,
    )
    .await
    {
        Ok(mut ws) => {
            let _ = ws.send_close().await;
            (Some(start.elapsed().as_millis() as u64), false)
        }
        Err(err) => {
            let timed_out = matches!(err.into_ws_error(), WsError::Timeout);
            (None, timed_out)
        }
    }
}

async fn probe_relay(relay_url: &str, target_host: &str, timeout_ms: u64) -> (Option<u64>, bool) {
    let Ok(parsed) = parse_relay_url(relay_url, target_host) else {
        return (None, false);
    };
    let start = Instant::now();
    match connect_ws_tls(
        &parsed.host,
        parsed.port,
        &parsed.host_header,
        &parsed.path_and_query,
        false,
        0,
        timeout_ms,
    )
    .await
    {
        Ok(mut ws) => {
            let _ = ws.send_close().await;
            (Some(start.elapsed().as_millis() as u64), false)
        }
        Err(WsError::Timeout) => (None, true),
        Err(_) => (None, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_probe_outcomes_accurately() {
        assert_eq!(
            classify_probe_status(Some(20), Some(60), Some(65), None, false),
            DcStatus::DirectOk
        );
        assert_eq!(
            classify_probe_status(Some(20), None, Some(70), None, false),
            DcStatus::SplitBypassOk
        );
        assert_eq!(
            classify_probe_status(Some(20), None, None, Some(120), false),
            DcStatus::RelayRequired
        );
        assert_eq!(
            classify_probe_status(Some(20), None, None, None, false),
            DcStatus::Blocked
        );
        assert_eq!(
            classify_probe_status(None, None, None, None, true),
            DcStatus::Timeout
        );
        assert_eq!(
            classify_probe_status(None, None, None, None, false),
            DcStatus::Error
        );
    }

    #[test]
    fn serializes_dc_probe_result_json() {
        let res = DcProbeResult {
            dc: 2,
            ws_host: "kws2.web.telegram.org".into(),
            direct_tcp_ms: Some(15),
            direct_ws_ms: None,
            split_ws_ms: Some(48),
            relay_ws_ms: None,
            status: DcStatus::SplitBypassOk,
        };
        let json = serde_json::to_string(&res).unwrap();
        let decoded: DcProbeResult = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, res);
    }
}
