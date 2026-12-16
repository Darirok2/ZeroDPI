//! Pure-Rust Telegram WebSocket proxy (`zerodpi-tgproxy`).
//!
//! Provides a cross-platform local SOCKS5 proxy that intercepts Telegram MTProto
//! data center connections and tunnels them over RFC 6455 binary WebSockets
//! (`wss://kws{dc}.web.telegram.org/apiws`) with user-space TLS `ClientHello`
//! splitting and optional custom relay support.

pub mod dc_map;
pub mod mtproto;
pub mod pool;
pub mod probe;
pub mod socks5;
pub mod tls_split;
pub mod ws_client;

pub use dc_map::{
    DEFAULT_WS_PATH, DEFAULT_WS_PORT, DcRoute, default_ws_ip_for_dc, is_official_kws_host,
    is_telegram_ip, resolve_telegram_dc, resolve_ws_target_ip, ws_host_for_dc,
};
pub use mtproto::{
    Aes256Ctr, ClientMtprotoState, DEFAULT_LOCAL_MTPROTO_SECRET_HEX, bridge_mtproto_ws,
    build_tg_mtproto_links, build_upstream_obfuscated2, handshake_client_mtproto,
    parse_mtproto_secret,
};
pub use pool::{GenericWsPool, PoolDialSettings, PoolKey, WsPool};
pub use probe::{DcProbeResult, DcStatus, check_all_telegram_dcs, probe_single_dc};
pub use socks5::{
    DEFAULT_TG_PROXY_PORT, DcLiveStats, Socks5Auth, TgProxyConfig, TgProxyError, TgProxyStats,
    TgProxyStatsSnapshot, build_tg_socks_links, run_tg_proxy, run_tg_proxy_on_listener,
    run_tg_proxy_with_dialer,
};
pub use tls_split::{SplitMode, SplittingStream, find_sni_offset, is_tls_client_hello};
pub use ws_client::{
    TELEGRAM_FRONTING_SNI, WsConfig, WsError, WsFrame, WsStream, bridge_ws_stream,
    compute_accept_key, connect_telegram_ws, connect_ws_tls, connect_ws_tls_with_ip,
};
