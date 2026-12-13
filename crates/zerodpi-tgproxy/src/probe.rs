//! Concurrent reachability and DPI-bypass probe for Telegram DC1–DC5
//! WebSocket endpoints.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;

use crate::dc_map::{DEFAULT_WS_PATH, DEFAULT_WS_PORT};
use crate::ws_client::{WsError, connect_ws_tls, parse_relay_url};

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
    let relay_owned = relay_url.map(str::to_string);
    let (r1, r2, r3, r4, r5) = tokio::join!(
        probe_single_dc(1, timeout_ms, relay_owned.as_deref()),
        probe_single_dc(2, timeout_ms, relay_owned.as_deref()),
        probe_single_dc(3, timeout_ms, relay_owned.as_deref()),
        probe_single_dc(4, timeout_ms, relay_owned.as_deref()),
        probe_single_dc(5, timeout_ms, relay_owned.as_deref()),
    );
    vec![r1, r2, r3, r4, r5]
}

/// Probes a single Telegram data center (`1..=5`).
pub async fn probe_single_dc(dc: u8, timeout_ms: u64, relay_url: Option<&str>) -> DcProbeResult {
    let ws_host = format!("kws{dc}.web.telegram.org");

    let tcp_fut = probe_tcp(&ws_host, DEFAULT_WS_PORT, timeout_ms);
    let direct_ws_fut = probe_ws(&ws_host, false, timeout_ms);
    let split_ws_fut = probe_ws(&ws_host, true, timeout_ms);
    let relay_ws_fut = async {
        match relay_url {
            Some(url) => probe_relay(url, &ws_host, timeout_ms).await,
            None => (None, false),
        }
    };

    let (
        (direct_tcp_ms, tcp_timeout),
        (direct_ws_ms, dws_timeout),
        (split_ws_ms, sws_timeout),
        (relay_ws_ms, rws_timeout),
    ) = tokio::join!(tcp_fut, direct_ws_fut, split_ws_fut, relay_ws_fut);

    let any_timeout = tcp_timeout || dws_timeout || sws_timeout || rws_timeout;
    let status = classify_probe_status(
        direct_tcp_ms,
        direct_ws_ms,
        split_ws_ms,
        relay_ws_ms,
        any_timeout,
    );

    DcProbeResult {
        dc,
        ws_host,
        direct_tcp_ms,
        direct_ws_ms,
        split_ws_ms,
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

async fn probe_tcp(host: &str, port: u16, timeout_ms: u64) -> (Option<u64>, bool) {
    let start = Instant::now();
    let timeout = Duration::from_millis(timeout_ms.max(1));
    match tokio::time::timeout(timeout, TcpStream::connect((host, port))).await {
        Ok(Ok(_)) => (Some(start.elapsed().as_millis() as u64), false),
        Ok(Err(_)) => (None, false),
        Err(_) => (None, true),
    }
}

async fn probe_ws(host: &str, split_hello: bool, timeout_ms: u64) -> (Option<u64>, bool) {
    let start = Instant::now();
    match connect_ws_tls(
        host,
        DEFAULT_WS_PORT,
        host,
        DEFAULT_WS_PATH,
        split_hello,
        2,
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
