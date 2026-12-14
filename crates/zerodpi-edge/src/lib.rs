//! ZeroDPI Stage 5 Edge Relay & LAN Proxy (`zerodpi-edge`).
//!
//! Provides strict `Z-823` IP-block relay eligibility gating, an RFC 6455 binary
//! WebSocket relay client with priority-ordered failover (`CloudflareWorker` ->
//! `CustomWsRelay`), and a dual-protocol (`SOCKS5` + `HTTP CONNECT`) LAN proxy.

pub mod lan_proxy;
pub mod policy;
pub mod ws_relay;

use std::io;
use thiserror::Error;

pub use lan_proxy::{EdgeProxyConfig, EdgeProxyServer, EdgeStats, EdgeStatsSnapshot};
pub use policy::{
    RELAY_ROUTE_LABEL, RelayEligibilityDecision, RelayEndpoint, RelayEndpointKind, RelayPlan,
    WHITELIST_RELAY_WARNING, build_relay_plan_from_scan, is_private_or_loopback_ip,
};
pub use ws_relay::{
    ConnectedRelay, ParsedRelayUrl, RelayTransport, WsFrame, WsStream, bridge_tcp_and_ws,
    compute_accept_key, connect_with_failover, parse_relay_endpoint_url,
};

/// Errors produced by the ZeroDPI Edge relay client and LAN proxy.
#[derive(Debug, Error)]
pub enum EdgeError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("operation timed out")]
    Timeout,
    #[error("invalid relay URL: {0}")]
    InvalidRelayUrl(String),
    #[error("invalid TLS server name: {0}")]
    InvalidServerName(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("WebSocket handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("random generator failure")]
    Rng,
    #[error("no relay endpoints configured")]
    NoRelayEndpoints,
    #[error("all {attempts} relay endpoint(s) failed; last error: {last_error}")]
    AllRelaysFailed { attempts: usize, last_error: String },
    #[error("relay blocked by suspected ISP whitelist: {0}")]
    WhitelistBlocked(String),
    #[error("unauthorized proxy client: {0}")]
    Unauthorized(String),
    #[error("target host is not eligible for relay or passthrough: {0}")]
    NotEligible(String),
    #[error("rejected non-LAN client IP: {0}")]
    NonLanRejected(String),
    #[error("invalid proxy configuration: {0}")]
    InvalidConfig(String),
}
