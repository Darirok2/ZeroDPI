//! ZeroDPI Stage 6 Hybrid `DPI + Personal VPN` Autopilot (`zerodpi-router`).
//!
//! Provides:
//! - Zero-dependency parsers and secret-redacting summaries for personal VPN configs
//!   (`VLESS`, `Shadowsocks`, `WireGuard`, `SOCKS5` / `HTTP` upstream proxies)
//! - 4-lane routing (`Direct`, `DpiBypass`, `PersonalVpn`, `TgWsProxy`) with hard
//!   exclusions for banking/gov/games and strict `Z-823` IP-block admission gating
//! - `sing-box` JSON split-tunnel config export
//! - Dual-protocol (`SOCKS5` + `HTTP CONNECT`) local autopilot proxy server

pub mod proxy;
pub mod routing;
pub mod singbox_export;
pub mod vpn_uri;

use std::io;
use thiserror::Error;

pub use proxy::{HybridAutopilotServer, HybridRouterStats, HybridRouterStatsSnapshot};
pub use routing::{
    DIRECT_DOMESTIC_TLDS, RouteClassification, RouteDecision, RouterPolicyConfig, TELEGRAM_DOMAINS,
    TELEGRAM_IP_CIDRS, WHITELIST_VPN_WARNING, build_hybrid_policy_from_scan,
    is_private_or_loopback_ip, is_telegram_dc_ip, is_telegram_target,
};
pub use singbox_export::{
    build_profile_outbound, export_singbox_hybrid_json, try_build_profile_outbound,
};
pub use vpn_uri::{
    Hysteria2Config, PersonalVpnProfile, ResolvedSubscription, ShadowsocksConfig, SubscriptionNode,
    TrojanConfig, UpstreamProxyConfig, UpstreamProxyKind, VlessConfig, VpnSubscriptionConfig,
    WireGuardConfig, parse_subscription_body, resolve_subscription_url,
};

/// Errors produced by the ZeroDPI hybrid router, URI parsers, and proxy server.
#[derive(Debug, Error)]
pub enum RouterError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("operation timed out")]
    Timeout,
    #[error("invalid VPN config or URI: {0}")]
    InvalidVpnUri(String),
    #[error("proxy protocol error: {0}")]
    Protocol(String),
    #[error("upstream proxy error: {0}")]
    UpstreamProxy(String),
    #[error("personal VPN route requested for '{0}', but no upstream_vpn_proxy is configured")]
    MissingUpstreamVpnProxy(String),
    #[error("tg-ws proxy route requested for '{0}', but no tg_ws_socks_addr is configured")]
    MissingTgWsProxy(String),
    #[error("sing-box export error: {0}")]
    Export(String),
}
