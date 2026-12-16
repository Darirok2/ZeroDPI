//! RFC 1928 SOCKS5 proxy server routing Telegram DC traffic over WebSocket
//! tunnels while optionally passing through non-Telegram destinations.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

#[cfg(not(target_has_atomic = "64"))]
#[derive(Debug, Default)]
pub struct AtomicU64(std::sync::Mutex<u64>);

#[cfg(not(target_has_atomic = "64"))]
impl AtomicU64 {
    pub fn load(&self, _order: Ordering) -> u64 {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn fetch_add(&self, val: u64, _order: Ordering) -> u64 {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let prev = *g;
        *g = prev.wrapping_add(val);
        prev
    }

    pub fn fetch_sub(&self, val: u64, _order: Ordering) -> u64 {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let prev = *g;
        *g = prev.wrapping_sub(val);
        prev
    }
}
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::dc_map::{
    DEFAULT_WS_PATH, DcRoute, resolve_telegram_dc, resolve_ws_target_ip, ws_host_for_dc,
};
use crate::mtproto::{
    DEFAULT_LOCAL_MTPROTO_SECRET_HEX, bridge_mtproto_ws, build_upstream_obfuscated2,
    handshake_client_mtproto, inspect_plain_obfuscated2, parse_mtproto_secret,
};
use crate::pool::{PoolDialSettings, WsPool};
use crate::ws_client::{WsConfig, WsError, WsStream, bridge_ws_stream};

pub const DEFAULT_TG_PROXY_PORT: u16 = 14443;

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONN_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

/// Errors returned by the SOCKS5 proxy server.
#[derive(Debug, Error)]
pub enum TgProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("WebSocket tunnel error: {0}")]
    Ws(#[from] WsError),
    #[error("invalid SOCKS5 protocol message: {0}")]
    Protocol(String),
}

/// Optional username/password credentials for RFC 1929 SOCKS5 authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Auth {
    pub username: String,
    pub password: String,
}

/// Configuration for the Telegram WebSocket SOCKS5 proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TgProxyConfig {
    /// Local address and port on which the SOCKS5 server listens.
    pub bind_addr: SocketAddr,
    /// Split the outgoing TLS `ClientHello` into two TCP segments.
    pub split_client_hello: bool,
    /// Prefix length for the first `ClientHello` fragment (`0` = auto SNI).
    pub split_chunk_len: usize,
    /// Optional custom `wss://` relay endpoint URL.
    pub relay_url: Option<String>,
    /// Allow direct TCP passthrough for non-Telegram destinations.
    pub allow_direct_passthrough: bool,
    /// Optional per-DC WebSocket host overrides `(dc_id, hostname)`.
    pub dc_overrides: Vec<(u8, String)>,
    /// Optional per-DC WebSocket edge IP overrides `(dc_id, ip)`.
    pub dc_ip_overrides: Vec<(u8, IpAddr)>,
    /// When `true` (default), use `relay_url` only when direct WS fails.
    pub relay_fallback_only: bool,
    /// Optional SOCKS5 username/password authentication.
    pub auth: Option<Socks5Auth>,
    /// Optional MTProto Obfuscated2 hex secret (`dd...` or 32-hex) accepted on the same port.
    pub mtproto_secret: Option<String>,
    /// Upstream connect timeout in milliseconds.
    pub connect_timeout_ms: u64,
}

impl Default for TgProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT),
            split_client_hello: true,
            split_chunk_len: 2,
            relay_url: None,
            allow_direct_passthrough: true,
            dc_overrides: Vec::new(),
            dc_ip_overrides: Vec::new(),
            relay_fallback_only: true,
            auth: None,
            mtproto_secret: Some(DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string()),
            connect_timeout_ms: 10_000,
        }
    }
}

/// Live per-DC (`1..=5`) connection statistics and last diagnostic message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcLiveStats {
    pub dc: u8,
    pub ok: u64,
    pub err: u64,
    pub last_error: Option<String>,
}

/// Live atomic statistics for [`run_tg_proxy`].
#[derive(Debug, Default)]
pub struct TgProxyStats {
    pub active_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub tg_ws_tunneled: AtomicU64,
    pub mtproto_tunneled: AtomicU64,
    pub direct_passthrough: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
    pub ws_errors: AtomicU64,
    last_error: std::sync::Mutex<Option<String>>,
    dc_ok: [AtomicU64; 5],
    dc_err: [AtomicU64; 5],
    dc_last_error: std::sync::Mutex<[Option<String>; 5]>,
}

/// Serializable point-in-time snapshot of [`TgProxyStats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TgProxyStatsSnapshot {
    pub active_connections: u64,
    pub total_connections: u64,
    pub tg_ws_tunneled: u64,
    pub mtproto_tunneled: u64,
    pub direct_passthrough: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub ws_errors: u64,
}

impl TgProxyStats {
    /// Records the most recent proxy/WebSocket error for diagnostics.
    pub fn record_error(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.last_error.lock() {
            *g = Some(msg.into());
        }
    }

    /// Returns the most recent proxy/WebSocket error, if any.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }

    /// Returns `true` when at least one tunnel to DC2 or DC4 has succeeded.
    pub fn dc24_has_ok(&self) -> bool {
        self.dc_ok[1].load(Ordering::Relaxed) > 0 || self.dc_ok[3].load(Ordering::Relaxed) > 0
    }

    /// Records a successful upstream WS tunnel for `dc` (`1..=5`).
    pub fn record_dc_ok(&self, dc: u8) {
        if (1..=5).contains(&dc) {
            let idx = (dc - 1) as usize;
            self.dc_ok[idx].fetch_add(1, Ordering::Relaxed);
            if let Ok(mut g) = self.dc_last_error.lock() {
                g[idx] = None;
            }
            if let Ok(mut g) = self.last_error.lock()
                && let Some(ref msg) = *g
            {
                let same_dc_prefix = format!("DC{dc} ");
                let is_unpinned_dc_notice = matches!(dc, 2 | 4)
                    && (msg.starts_with("DC1 (")
                        || msg.starts_with("DC3 (")
                        || msg.starts_with("DC5 ("))
                    && msg.contains("недоступен напрямую");
                if msg.starts_with(&same_dc_prefix) || is_unpinned_dc_notice {
                    *g = None;
                }
            }
        }
    }

    /// Records a failed upstream WS connect for `dc` (`1..=5`), updating per-DC
    /// stats and optionally suppressing the global banner for expected unpinned
    /// DC1/DC3/DC5 timeouts while DC2/DC4 are healthy.
    pub fn record_dc_error_scoped(
        &self,
        dc: u8,
        msg: impl Into<String>,
        suppress_global_when_dc24_ok: bool,
    ) {
        let s = msg.into();
        if (1..=5).contains(&dc) {
            let idx = (dc - 1) as usize;
            self.dc_err[idx].fetch_add(1, Ordering::Relaxed);
            if let Ok(mut g) = self.dc_last_error.lock() {
                g[idx] = Some(s.clone());
            }
        }
        if !suppress_global_when_dc24_ok || !self.dc24_has_ok() {
            self.record_error(s);
        }
    }

    /// Records a failed upstream WS connect for `dc` (`1..=5`), updating both
    /// the per-DC last error and global `last_error`.
    pub fn record_dc_error(&self, dc: u8, msg: impl Into<String>) {
        self.record_dc_error_scoped(dc, msg, false);
    }

    /// Returns a 5-element snapshot covering DC1 through DC5.
    pub fn dc_snapshot(&self) -> Vec<DcLiveStats> {
        let msgs = self.dc_last_error.lock().ok();
        (1u8..=5u8)
            .map(|dc| {
                let idx = (dc - 1) as usize;
                DcLiveStats {
                    dc,
                    ok: self.dc_ok[idx].load(Ordering::Relaxed),
                    err: self.dc_err[idx].load(Ordering::Relaxed),
                    last_error: msgs.as_ref().and_then(|m| m[idx].clone()),
                }
            })
            .collect()
    }

    /// Captures a consistent relaxed snapshot of all counters.
    pub fn snapshot(&self) -> TgProxyStatsSnapshot {
        TgProxyStatsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            tg_ws_tunneled: self.tg_ws_tunneled.load(Ordering::Relaxed),
            mtproto_tunneled: self.mtproto_tunneled.load(Ordering::Relaxed),
            direct_passthrough: self.direct_passthrough.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            ws_errors: self.ws_errors.load(Ordering::Relaxed),
        }
    }
}

fn is_ws_timeout(err: &WsError) -> bool {
    matches!(err, WsError::Timeout)
        || matches!(err, WsError::Io(e) if e.kind() == io::ErrorKind::TimedOut)
}

fn format_ws_connect_error(dc: u8, ws_host: &str, has_relay: bool, err: &WsError) -> String {
    if is_ws_timeout(err) && matches!(dc, 1 | 3 | 5) && !has_relay {
        format!(
            "DC{dc} ({ws_host}): таймаут — IP DC{dc} недоступен напрямую (для DC1/DC3/DC5 обычно нужен WSS-релей; нажмите «Проверить DC1–DC5»)"
        )
    } else {
        format!("DC{dc} ({ws_host}): {err}")
    }
}

/// Builds clickable Telegram deep-link and web-link SOCKS5 URIs for `addr`.
///
/// Unspecified bind addresses (`0.0.0.0` / `::`) are normalized to loopback
/// (`127.0.0.1` / `::1`) so the returned links open directly in Telegram clients.
pub fn build_tg_socks_links(addr: SocketAddr) -> (String, String) {
    let host = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) if v6.is_unspecified() => "::1".to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    };
    let port = addr.port();
    (
        format!("tg://socks?server={host}&port={port}"),
        format!("https://t.me/socks?server={host}&port={port}"),
    )
}

#[derive(Debug, Clone)]
enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

struct ActiveConnGuard {
    stats: Arc<TgProxyStats>,
}

impl ActiveConnGuard {
    fn enter(stats: Arc<TgProxyStats>) -> Self {
        stats.active_connections.fetch_add(1, Ordering::Relaxed);
        stats.total_connections.fetch_add(1, Ordering::Relaxed);
        Self { stats }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.stats
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Runs the Telegram SOCKS5 proxy server until `shutdown` signals `true`.
pub async fn run_tg_proxy(
    config: TgProxyConfig,
    stats: Arc<TgProxyStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), TgProxyError> {
    let listener = TcpListener::bind(config.bind_addr).await?;
    run_tg_proxy_on_listener(listener, config, stats, shutdown).await
}

/// Runs the Telegram SOCKS5 proxy server on an already-bound [`TcpListener`]
/// backed by a warm [`WsPool`].
pub async fn run_tg_proxy_on_listener(
    listener: TcpListener,
    config: TgProxyConfig,
    stats: Arc<TgProxyStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), TgProxyError> {
    let pool = Arc::new(WsPool::new(PoolDialSettings {
        split_client_hello: config.split_client_hello,
        split_chunk_len: config.split_chunk_len,
        relay_url: config.relay_url.clone(),
        relay_fallback_only: config.relay_fallback_only,
        connect_timeout_ms: config.connect_timeout_ms,
        dc_overrides: config.dc_overrides.clone(),
        dc_ip_overrides: config.dc_ip_overrides.clone(),
    }));
    pool.warm_default_dcs(shutdown.clone());

    let pool_dial = Arc::clone(&pool);
    run_tg_proxy_with_dialer(listener, config, stats, shutdown, move |route, ws_cfg| {
        let pool = Arc::clone(&pool_dial);
        let is_media = route.ws_host.contains("-1.");
        let is_test = route.ws_path == "/apiws_test";
        Box::pin(async move { pool.take_or_connect(route, is_media, is_test, ws_cfg).await })
    })
    .await
}

/// Runs the Telegram SOCKS5 proxy server using a custom WebSocket dialer.
///
/// Useful for embedding custom transports or offline loopback integration tests.
pub async fn run_tg_proxy_with_dialer<F, Fut, W>(
    listener: TcpListener,
    config: TgProxyConfig,
    stats: Arc<TgProxyStats>,
    mut shutdown: watch::Receiver<bool>,
    dialer: F,
) -> Result<(), TgProxyError>
where
    F: Fn(DcRoute, WsConfig) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<WsStream<W>, WsError>> + Send + 'static,
    W: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = Arc::new(config);
    let dialer = Arc::new(dialer);

    let slots = Arc::new(tokio::sync::Semaphore::new(512));
    loop {
        if *shutdown.borrow() {
            break;
        }

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let _ = stream.set_nodelay(true);
                let cfg = Arc::clone(&config);
                let st = Arc::clone(&stats);
                let dl = Arc::clone(&dialer);
                tokio::spawn(async move {
                    let _permit = permit;
                    let _guard = ActiveConnGuard::enter(Arc::clone(&st));
                    let _ = handle_client(stream, cfg, st, dl).await;
                });
            }
        }
    }

    Ok(())
}

async fn handle_client<F, Fut, W>(
    mut client: TcpStream,
    config: Arc<TgProxyConfig>,
    stats: Arc<TgProxyStats>,
    dialer: Arc<F>,
) -> Result<(), TgProxyError>
where
    F: Fn(DcRoute, WsConfig) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<WsStream<W>, WsError>> + Send + 'static,
    W: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let deadline =
        tokio::time::Instant::now() + Duration::from_millis(config.connect_timeout_ms.max(1));
    // Peek protocol from the first 2 bytes + validate RFC 1928 method list before treating as SOCKS5:
    // - SOCKS5 greeting has VER=0x05, NMETHODS in 1..=4, valid RFC 1928 method IDs, and includes NO_AUTH or USERPASS
    // - Otherwise treat the connection as a 64-byte MTProto Obfuscated2 stream (preserving read prefix bytes)
    let mut head = [0u8; 2];
    tokio::time::timeout_at(deadline, client.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let mut methods = Vec::new();
    let is_socks5 = if head[0] == SOCKS_VERSION && (1..=4).contains(&head[1]) {
        let nmethods = head[1] as usize;
        methods.resize(nmethods, 0);
        tokio::time::timeout_at(deadline, client.read_exact(&mut methods))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        let valid_methods = methods
            .iter()
            .all(|m| matches!(m, 0x00 | 0x01 | 0x02 | 0x80..=0xFE));
        let supports_known = methods.contains(&AUTH_NONE) || methods.contains(&AUTH_USERPASS);
        valid_methods && supports_known
    } else {
        false
    };
    if !is_socks5 {
        let mut prefix = Vec::with_capacity(2 + methods.len());
        prefix.extend_from_slice(&head);
        prefix.extend_from_slice(&methods);
        return handle_mtproto_client(client, deadline, &prefix, config, stats, dialer).await;
    }

    if let Some(expected_auth) = &config.auth {
        if !methods.contains(&AUTH_USERPASS) {
            client
                .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
                .await?;
            return Err(TgProxyError::Protocol(
                "client did not offer username/password auth".into(),
            ));
        }
        client.write_all(&[SOCKS_VERSION, AUTH_USERPASS]).await?;
        tokio::time::timeout_at(deadline, verify_userpass_auth(&mut client, expected_auth))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    } else {
        if !methods.contains(&AUTH_NONE) {
            client
                .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
                .await?;
            return Err(TgProxyError::Protocol(
                "client did not offer no-auth method".into(),
            ));
        }
        client.write_all(&[SOCKS_VERSION, AUTH_NONE]).await?;
    }

    // 2. Request: VER + CMD + RSV + ATYP + DST.ADDR + DST.PORT
    let mut req_head = [0u8; 4];
    tokio::time::timeout_at(deadline, client.read_exact(&mut req_head))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if req_head[0] != SOCKS_VERSION {
        return Err(TgProxyError::Protocol(
            "invalid request SOCKS version".into(),
        ));
    }
    if req_head[1] != CMD_CONNECT {
        send_socks_reply(&mut client, REP_CMD_NOT_SUPPORTED).await?;
        return Err(TgProxyError::Protocol(format!(
            "unsupported SOCKS5 command: 0x{:02x}",
            req_head[1]
        )));
    }

    let target = match tokio::time::timeout_at(deadline, read_target_addr(&mut client, req_head[3]))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    {
        Ok(addr) => addr,
        Err(err) => {
            let _ = send_socks_reply(&mut client, REP_ATYP_NOT_SUPPORTED).await;
            return Err(err);
        }
    };

    // 3. Route Telegram DC IPs over WebSocket; handle others per config.
    if let TargetAddr::Ip(sock_addr) = &target
        && let Some(mut route) = resolve_telegram_dc(sock_addr.ip(), sock_addr.port())
    {
        if config.allow_direct_passthrough {
            send_socks_reply(&mut client, REP_SUCCEEDED).await?;
            let prefix = read_initial_socks5_payload(&mut client).await;
            let is_https_tls =
                sock_addr.port() == 443 && prefix.len() >= 2 && prefix[..2] == [0x16, 0x03];
            let is_http = is_http_method_prefix(&prefix);
            if is_https_tls || is_http {
                let timeout = Duration::from_millis(config.connect_timeout_ms.max(1));
                let mut upstream = tokio::time::timeout(timeout, TcpStream::connect(*sock_addr))
                    .await
                    .map_err(|_| TgProxyError::Ws(WsError::Timeout))??;
                let _ = upstream.set_nodelay(true);
                upstream.write_all(&prefix).await?;
                upstream.flush().await?;
                stats.direct_passthrough.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                stats
                    .bytes_tx
                    .fetch_add(prefix.len() as u64 + tx, Ordering::Relaxed);
                stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
                return Ok(());
            }

            let mut is_media = false;
            if let Ok(init64) = <[u8; 64]>::try_from(prefix.get(..64).unwrap_or(&[]))
                && let Some((obf_dc, obf_media, obf_test, _)) = inspect_plain_obfuscated2(&init64)
            {
                if (1..=5).contains(&obf_dc) {
                    route.dc = obf_dc;
                }
                is_media = obf_media;
                if obf_test {
                    route.ws_path = "/apiws_test";
                }
            }
            route.ws_host = ws_host_for_dc(route.dc, is_media, &config.dc_overrides);
            let dc = route.dc;
            let ws_host = route.ws_host.clone();
            let ws_cfg = build_ws_config(&config, dc, &ws_host);
            let mut ws = match dialer(route, ws_cfg).await {
                Ok(ws) => {
                    stats.record_dc_ok(dc);
                    ws
                }
                Err(err) => {
                    stats.ws_errors.fetch_add(1, Ordering::Relaxed);
                    let msg =
                        format_ws_connect_error(dc, &ws_host, config.relay_url.is_some(), &err);
                    let suppress = matches!(dc, 1 | 3 | 5)
                        && config.relay_url.is_none()
                        && is_ws_timeout(&err);
                    stats.record_dc_error_scoped(dc, msg, suppress);
                    return Err(TgProxyError::Ws(err));
                }
            };
            if !prefix.is_empty() {
                ws.send_binary(&prefix).await?;
            }
            stats.tg_ws_tunneled.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = bridge_ws_stream(client, ws).await?;
            stats
                .bytes_tx
                .fetch_add(prefix.len() as u64 + tx, Ordering::Relaxed);
            stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
            return Ok(());
        }

        route.ws_host = ws_host_for_dc(route.dc, false, &config.dc_overrides);
        let dc = route.dc;
        let ws_host = route.ws_host.clone();
        let ws_cfg = build_ws_config(&config, dc, &ws_host);

        let ws = match dialer(route, ws_cfg).await {
            Ok(ws) => {
                stats.record_dc_ok(dc);
                ws
            }
            Err(err) => {
                stats.ws_errors.fetch_add(1, Ordering::Relaxed);
                let msg = format_ws_connect_error(dc, &ws_host, config.relay_url.is_some(), &err);
                let suppress =
                    matches!(dc, 1 | 3 | 5) && config.relay_url.is_none() && is_ws_timeout(&err);
                stats.record_dc_error_scoped(dc, msg, suppress);
                let _ = send_socks_reply(&mut client, REP_HOST_UNREACHABLE).await;
                return Err(TgProxyError::Ws(err));
            }
        };

        send_socks_reply(&mut client, REP_SUCCEEDED).await?;
        stats.tg_ws_tunneled.fetch_add(1, Ordering::Relaxed);

        let (tx, rx) = bridge_ws_stream(client, ws).await?;
        stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
        return Ok(());
    }

    if !config.allow_direct_passthrough {
        send_socks_reply(&mut client, REP_NOT_ALLOWED).await?;
        return Ok(());
    }

    let timeout = Duration::from_millis(config.connect_timeout_ms.max(1));
    let upstream_res = tokio::time::timeout(timeout, async {
        match &target {
            TargetAddr::Ip(addr) => TcpStream::connect(*addr).await,
            TargetAddr::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await,
        }
    })
    .await;

    let mut upstream = match upstream_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let _ = send_socks_reply(&mut client, REP_CONN_REFUSED).await;
            return Err(TgProxyError::Io(e));
        }
        Err(_) => {
            let _ = send_socks_reply(&mut client, REP_HOST_UNREACHABLE).await;
            return Err(TgProxyError::Ws(WsError::Timeout));
        }
    };

    let _ = upstream.set_nodelay(true);
    send_socks_reply(&mut client, REP_SUCCEEDED).await?;
    stats.direct_passthrough.fetch_add(1, Ordering::Relaxed);

    let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
    stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    Ok(())
}

fn build_ws_config(config: &TgProxyConfig, dc: u8, ws_host: &str) -> WsConfig {
    WsConfig {
        split_client_hello: config.split_client_hello,
        split_chunk_len: config.split_chunk_len,
        relay_url: config.relay_url.clone(),
        timeout_ms: config.connect_timeout_ms,
        target_ip: resolve_ws_target_ip(dc, ws_host, &config.dc_ip_overrides),
        relay_fallback_only: config.relay_fallback_only,
    }
}

fn is_http_method_prefix(buf: &[u8]) -> bool {
    buf.starts_with(b"GET ")
        || buf.starts_with(b"POST")
        || buf.starts_with(b"HEAD")
        || buf.starts_with(b"PUT ")
        || buf.starts_with(b"OPTI")
}

async fn read_initial_socks5_payload(client: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let mut chunk = [0u8; 256];
    let first_n =
        match tokio::time::timeout(Duration::from_millis(1_800), client.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return out,
        };
    out.extend_from_slice(&chunk[..first_n]);
    if (out.len() >= 2 && out[..2] == [0x16, 0x03]) || is_http_method_prefix(&out) {
        return out;
    }
    while out.len() < 64 {
        let need = 64 - out.len();
        match tokio::time::timeout(Duration::from_millis(120), client.read(&mut chunk[..need]))
            .await
        {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&chunk[..n]),
            _ => break,
        }
    }
    out
}

async fn handle_mtproto_client<F, Fut, W>(
    mut client: TcpStream,
    deadline: tokio::time::Instant,
    prefix: &[u8],
    config: Arc<TgProxyConfig>,
    stats: Arc<TgProxyStats>,
    dialer: Arc<F>,
) -> Result<(), TgProxyError>
where
    F: Fn(DcRoute, WsConfig) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<WsStream<W>, WsError>> + Send + 'static,
    W: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(secret_hex) = config.mtproto_secret.as_deref() else {
        return Err(TgProxyError::Protocol(
            "MTProto listener disabled (no secret configured)".into(),
        ));
    };
    let secret = parse_mtproto_secret(secret_hex).map_err(TgProxyError::Protocol)?;

    let mut init = [0u8; 64];
    let copy_len = prefix.len().min(64);
    init[..copy_len].copy_from_slice(&prefix[..copy_len]);
    if copy_len < 64 {
        tokio::time::timeout_at(deadline, client.read_exact(&mut init[copy_len..]))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    }

    let state = handshake_client_mtproto(&init, &secret).map_err(|e| {
        stats.ws_errors.fetch_add(1, Ordering::Relaxed);
        stats.record_error(format!("MTProto handshake error: {e}"));
        TgProxyError::Protocol(e)
    })?;

    let ws_host = ws_host_for_dc(state.dc, state.is_media, &config.dc_overrides);
    let route = DcRoute {
        dc: state.dc,
        ws_host: ws_host.clone(),
        ws_path: if state.is_test {
            "/apiws_test"
        } else {
            DEFAULT_WS_PATH
        },
        direct_port: 443,
    };
    let ws_cfg = build_ws_config(&config, state.dc, &ws_host);

    let ws = match dialer(route, ws_cfg).await {
        Ok(ws) => {
            stats.record_dc_ok(state.dc);
            ws
        }
        Err(err) => {
            stats.ws_errors.fetch_add(1, Ordering::Relaxed);
            let msg = format_ws_connect_error(state.dc, &ws_host, config.relay_url.is_some(), &err);
            let suppress =
                matches!(state.dc, 1 | 3 | 5) && config.relay_url.is_none() && is_ws_timeout(&err);
            stats.record_dc_error_scoped(state.dc, msg, suppress);
            return Err(TgProxyError::Ws(err));
        }
    };

    let (up_init, up_enc, up_dec) = build_upstream_obfuscated2(state.protocol_tag, state.raw_dc)?;
    stats.tg_ws_tunneled.fetch_add(1, Ordering::Relaxed);
    stats.mtproto_tunneled.fetch_add(1, Ordering::Relaxed);

    let (tx, rx) =
        bridge_mtproto_ws(client, state.dec, state.enc, ws, up_init, up_enc, up_dec).await?;
    stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
    stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    Ok(())
}

async fn verify_userpass_auth(
    client: &mut TcpStream,
    expected: &Socks5Auth,
) -> Result<(), TgProxyError> {
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x01 {
        client.write_all(&[0x01, 0x01]).await?;
        return Err(TgProxyError::Protocol(
            "invalid RFC 1929 auth version".into(),
        ));
    }

    let ulen = header[1] as usize;
    let mut ubuf = vec![0u8; ulen];
    client.read_exact(&mut ubuf).await?;

    let plen = client.read_u8().await? as usize;
    let mut pbuf = vec![0u8; plen];
    client.read_exact(&mut pbuf).await?;

    let ct_sha_eq = |a: &[u8], b: &[u8]| -> bool {
        let ha = ring::digest::digest(&ring::digest::SHA256, a);
        let hb = ring::digest::digest(&ring::digest::SHA256, b);
        let mut diff = 0u8;
        for (&x, &y) in ha.as_ref().iter().zip(hb.as_ref().iter()) {
            diff |= x ^ y;
        }
        std::hint::black_box(diff) == 0
    };
    let user_ok = ct_sha_eq(&ubuf, expected.username.as_bytes());
    let pass_ok = ct_sha_eq(&pbuf, expected.password.as_bytes());
    let valid = user_ok & pass_ok;
    if valid {
        client.write_all(&[0x01, 0x00]).await?;
        Ok(())
    } else {
        client.write_all(&[0x01, 0x01]).await?;
        Err(TgProxyError::Protocol(
            "SOCKS5 authentication failed".into(),
        ))
    }
}

async fn read_target_addr(client: &mut TcpStream, atyp: u8) -> Result<TargetAddr, TgProxyError> {
    match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            client.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        ATYP_DOMAIN => {
            let len = client.read_u8().await? as usize;
            let mut buf = vec![0u8; len + 2];
            client.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf[..len].to_vec())
                .map_err(|_| TgProxyError::Protocol("invalid UTF-8 domain name".into()))?;
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            client.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        other => Err(TgProxyError::Protocol(format!(
            "unsupported ATYP: 0x{other:02x}"
        ))),
    }
}

async fn send_socks_reply(client: &mut TcpStream, rep: u8) -> io::Result<()> {
    let reply = [
        SOCKS_VERSION,
        rep,
        0x00,
        ATYP_IPV4,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    client.write_all(&reply).await?;
    client.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ws_client::{OPCODE_BINARY, OPCODE_CLOSE, compute_accept_key, try_decode_frame};
    use bytes::BytesMut;

    #[test]
    fn formats_tg_socks_links() {
        let (tg, web) = build_tg_socks_links("127.0.0.1:1080".parse().unwrap());
        assert_eq!(tg, "tg://socks?server=127.0.0.1&port=1080");
        assert_eq!(web, "https://t.me/socks?server=127.0.0.1&port=1080");

        let (tg_any, web_any) = build_tg_socks_links("0.0.0.0:9050".parse().unwrap());
        assert_eq!(tg_any, "tg://socks?server=127.0.0.1&port=9050");
        assert_eq!(web_any, "https://t.me/socks?server=127.0.0.1&port=9050");
    }

    async fn spawn_mock_ws_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = BytesMut::with_capacity(2048);
            let header_end = loop {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = sock.read_buf(&mut req_buf).await.unwrap();
                assert!(n > 0);
            };
            let req = std::str::from_utf8(&req_buf[..header_end]).unwrap();
            assert!(req.contains("GET /apiws HTTP/1.1"));
            assert!(req.contains("Host: kws1.web.telegram.org"));

            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap();

            let accept = compute_accept_key(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 \r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();

            let mut frame_buf = req_buf.split_off(header_end);
            loop {
                while let Some(frame) = try_decode_frame(&mut frame_buf).unwrap() {
                    if frame.opcode == OPCODE_CLOSE {
                        let _ = sock.write_all(&[0x88, 0x00]).await;
                        return;
                    }
                    if frame.opcode == OPCODE_BINARY {
                        let mut out = Vec::with_capacity(4 + frame.payload.len());
                        out.push(0x82);
                        out.push(frame.payload.len() as u8);
                        out.extend_from_slice(&frame.payload);
                        sock.write_all(&out).await.unwrap();
                        sock.flush().await.unwrap();
                    }
                }
                let n = sock.read_buf(&mut frame_buf).await.unwrap();
                if n == 0 {
                    break;
                }
            }
        });

        (addr, handle)
    }

    #[tokio::test]
    async fn end_to_end_socks5_to_websocket_tunnel_and_stats() {
        let (mock_ws_addr, ws_server) = spawn_mock_ws_echo_server().await;

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let stats = Arc::new(TgProxyStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg = TgProxyConfig {
            bind_addr: proxy_addr,
            allow_direct_passthrough: false,
            ..Default::default()
        };

        let stats_srv = Arc::clone(&stats);
        let proxy_task = tokio::spawn(async move {
            run_tg_proxy_with_dialer(
                proxy_listener,
                cfg,
                stats_srv,
                shutdown_rx,
                move |route, _| {
                    let target_addr = mock_ws_addr;
                    Box::pin(async move {
                        let tcp = TcpStream::connect(target_addr).await?;
                        WsStream::handshake(tcp, &route.ws_host, route.ws_path).await
                    })
                },
            )
            .await
            .unwrap();
        });

        // Connect as a SOCKS5 client targeting Telegram DC1 (149.154.175.53:443)
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        // Greeting: VER=5, NMETHODS=1, NO_AUTH=0
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        client.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x00]);

        // CONNECT 149.154.175.53:443
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 149, 154, 175, 53, 0x01, 0xBB])
            .await
            .unwrap();
        let mut conn_resp = [0u8; 10];
        client.read_exact(&mut conn_resp).await.unwrap();
        assert_eq!(&conn_resp[..2], &[0x05, 0x00]);

        // Exchange MTProto-like payload through SOCKS5 -> WS -> loopback WS echo -> SOCKS5
        let payload = b"MTPROTO_OBFUSCATED2_HANDSHAKE_BYTES";
        client.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, payload);

        drop(client);
        ws_server.await.unwrap();

        // Give the spawned handler a moment to drop ActiveConnGuard
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let snap = stats.snapshot();
        assert_eq!(snap.total_connections, 1);
        assert_eq!(snap.tg_ws_tunneled, 1);
        assert_eq!(snap.direct_passthrough, 0);
        assert_eq!(snap.ws_errors, 0);
        assert_eq!(snap.active_connections, 0);
        assert_eq!(snap.bytes_tx, payload.len() as u64);
        assert_eq!(snap.bytes_rx, payload.len() as u64);

        let _ = shutdown_tx.send(true);
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_rejects_non_telegram_when_passthrough_disabled() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let stats = Arc::new(TgProxyStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg = TgProxyConfig {
            bind_addr: proxy_addr,
            allow_direct_passthrough: false,
            ..Default::default()
        };

        let stats_srv = Arc::clone(&stats);
        let proxy_task = tokio::spawn(async move {
            run_tg_proxy_on_listener(proxy_listener, cfg, stats_srv, shutdown_rx)
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_resp = [0u8; 2];
        client.read_exact(&mut method_resp).await.unwrap();

        // CONNECT 1.1.1.1:443 (non-Telegram)
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB])
            .await
            .unwrap();
        let mut conn_resp = [0u8; 10];
        client.read_exact(&mut conn_resp).await.unwrap();
        assert_eq!(&conn_resp[..2], &[0x05, REP_NOT_ALLOWED]);

        drop(client);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert_eq!(stats.snapshot().active_connections, 0);
        assert_eq!(stats.snapshot().direct_passthrough, 0);

        let _ = shutdown_tx.send(true);
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_userpass_auth_and_direct_passthrough() {
        // Start a local echo server for non-Telegram direct passthrough
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_srv = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let stats = Arc::new(TgProxyStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg = TgProxyConfig {
            bind_addr: proxy_addr,
            allow_direct_passthrough: true,
            auth: Some(Socks5Auth {
                username: "tg".into(),
                password: "secret".into(),
            }),
            ..Default::default()
        };

        let stats_srv = Arc::clone(&stats);
        let proxy_task = tokio::spawn(async move {
            run_tg_proxy_on_listener(proxy_listener, cfg, stats_srv, shutdown_rx)
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        // Greeting offering user/pass (0x02)
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut method_resp = [0u8; 2];
        client.read_exact(&mut method_resp).await.unwrap();
        assert_eq!(method_resp, [0x05, 0x02]);

        // RFC 1929 auth: ver=1, ulen=2 "tg", plen=6 "secret"
        let mut auth_req = vec![0x01, 2];
        auth_req.extend_from_slice(b"tg");
        auth_req.push(6);
        auth_req.extend_from_slice(b"secret");
        client.write_all(&auth_req).await.unwrap();
        let mut auth_resp = [0u8; 2];
        client.read_exact(&mut auth_resp).await.unwrap();
        assert_eq!(auth_resp, [0x01, 0x00]);

        // CONNECT to echo_addr (127.0.0.1:port)
        let IpAddr::V4(v4) = echo_addr.ip() else {
            unreachable!();
        };
        let port_be = echo_addr.port().to_be_bytes();
        let oct = v4.octets();
        client
            .write_all(&[
                0x05, 0x01, 0x00, 0x01, oct[0], oct[1], oct[2], oct[3], port_be[0], port_be[1],
            ])
            .await
            .unwrap();
        let mut conn_resp = [0u8; 10];
        client.read_exact(&mut conn_resp).await.unwrap();
        assert_eq!(&conn_resp[..2], &[0x05, 0x00]);

        client.write_all(b"direct-ok").await.unwrap();
        let mut buf = [0u8; 9];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"direct-ok");

        drop(client);
        echo_srv.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let snap = stats.snapshot();
        assert_eq!(snap.direct_passthrough, 1);
        assert_eq!(snap.tg_ws_tunneled, 0);
        assert_eq!(snap.active_connections, 0);

        let _ = shutdown_tx.send(true);
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn end_to_end_mtproto_obfuscated2_to_websocket_tunnel() {
        use crate::mtproto::{Aes256Ctr, DEFAULT_LOCAL_MTPROTO_SECRET_HEX, parse_mtproto_secret};
        use ring::digest::{Context as DigestContext, SHA256};

        // Spawn a mock Telegram DC WebSocket gateway that verifies upstream Obfuscated2 init,
        // decrypts incoming frames with srv_dec, and re-encrypts echoes with srv_enc!
        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_ws_addr = ws_listener.local_addr().unwrap();
        let ws_server = tokio::spawn(async move {
            let (mut sock, _) = ws_listener.accept().await.unwrap();
            let mut req_buf = BytesMut::with_capacity(2048);
            let header_end = loop {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = sock.read_buf(&mut req_buf).await.unwrap();
                assert!(n > 0);
            };
            let req = std::str::from_utf8(&req_buf[..header_end]).unwrap();
            assert!(req.contains("Origin: https://web.telegram.org"));
            assert!(req.contains("Host: kws2.web.telegram.org"));
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap();
            let accept = compute_accept_key(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 \r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();

            let mut frame_buf = req_buf.split_off(header_end);
            let mut srv_ciphers: Option<(Aes256Ctr, Aes256Ctr)> = None;
            loop {
                while let Some(frame) = try_decode_frame(&mut frame_buf).unwrap() {
                    if frame.opcode == OPCODE_CLOSE {
                        let _ = sock.write_all(&[0x88, 0x00]).await;
                        return;
                    }
                    if frame.opcode == OPCODE_BINARY {
                        if let Some((ref mut srv_dec, ref mut srv_enc)) = srv_ciphers {
                            let mut data = frame.payload.clone();
                            srv_dec.apply_keystream(&mut data);
                            srv_enc.apply_keystream(&mut data);
                            let mut out = Vec::with_capacity(4 + data.len());
                            out.push(0x82);
                            out.push(data.len() as u8);
                            out.extend_from_slice(&data);
                            sock.write_all(&out).await.unwrap();
                            sock.flush().await.unwrap();
                        } else {
                            assert_eq!(frame.payload.len(), 64);
                            let up = &frame.payload;
                            let mut dk = [0u8; 32];
                            dk.copy_from_slice(&up[8..40]);
                            let mut di = [0u8; 16];
                            di.copy_from_slice(&up[40..56]);
                            let mut rev = [0u8; 48];
                            rev.copy_from_slice(&up[8..56]);
                            rev.reverse();
                            let mut ek = [0u8; 32];
                            ek.copy_from_slice(&rev[..32]);
                            let mut ei = [0u8; 16];
                            ei.copy_from_slice(&rev[32..48]);
                            let mut srv_dec = Aes256Ctr::new(dk, di);
                            let mut dummy = [0u8; 64];
                            dummy.copy_from_slice(up);
                            srv_dec.apply_keystream(&mut dummy);
                            assert_eq!(&dummy[56..60], &[0xdd; 4]);
                            assert_eq!(i16::from_le_bytes([dummy[60], dummy[61]]), 2);
                            let srv_enc = Aes256Ctr::new(ek, ei);
                            srv_ciphers = Some((srv_dec, srv_enc));
                        }
                    }
                }
                if sock.read_buf(&mut frame_buf).await.unwrap() == 0 {
                    break;
                }
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let stats = Arc::new(TgProxyStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg = TgProxyConfig {
            bind_addr: proxy_addr,
            allow_direct_passthrough: false,
            ..Default::default()
        };

        let stats_srv = Arc::clone(&stats);
        let proxy_task = tokio::spawn(async move {
            run_tg_proxy_with_dialer(
                proxy_listener,
                cfg,
                stats_srv,
                shutdown_rx,
                move |route, _| {
                    let target_addr = mock_ws_addr;
                    assert_eq!(route.dc, 2);
                    assert_eq!(route.ws_host, "kws2.web.telegram.org");
                    Box::pin(async move {
                        let tcp = TcpStream::connect(target_addr).await?;
                        WsStream::handshake(tcp, &route.ws_host, route.ws_path).await
                    })
                },
            )
            .await
            .unwrap();
        });

        let secret = parse_mtproto_secret(DEFAULT_LOCAL_MTPROTO_SECRET_HEX).unwrap();
        let mut client_init = [0x33u8; 64];
        client_init[0] = 0x19;
        client_init[56..60].copy_from_slice(&[0xdd; 4]);
        client_init[60..62].copy_from_slice(&2i16.to_le_bytes());
        client_init[62..64].copy_from_slice(&[0, 0]);

        let mut enc_ctx = DigestContext::new(&SHA256);
        enc_ctx.update(&client_init[8..40]);
        enc_ctx.update(&secret);
        let mut enc_key = [0u8; 32];
        enc_key.copy_from_slice(enc_ctx.finish().as_ref());
        let mut enc_iv = [0u8; 16];
        enc_iv.copy_from_slice(&client_init[40..56]);

        let mut rev = [0u8; 48];
        rev.copy_from_slice(&client_init[8..56]);
        rev.reverse();
        let mut dec_ctx = DigestContext::new(&SHA256);
        dec_ctx.update(&rev[..32]);
        dec_ctx.update(&secret);
        let mut dec_key = [0u8; 32];
        dec_key.copy_from_slice(dec_ctx.finish().as_ref());
        let mut dec_iv = [0u8; 16];
        dec_iv.copy_from_slice(&rev[32..48]);

        let mut c_enc = Aes256Ctr::new(enc_key, enc_iv);
        let mut c_dec = Aes256Ctr::new(dec_key, dec_iv);
        let mut encrypted_init = client_init;
        c_enc.apply_keystream(&mut encrypted_init);
        client_init[56..64].copy_from_slice(&encrypted_init[56..64]);

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(&client_init).await.unwrap();

        let msg = b"HELLO_MTPROTO_WS_REALISTIC_DC";
        let mut cipher_msg = *msg;
        c_enc.apply_keystream(&mut cipher_msg);
        client.write_all(&cipher_msg).await.unwrap();

        let mut back = vec![0u8; msg.len()];
        client.read_exact(&mut back).await.unwrap();
        c_dec.apply_keystream(&mut back);
        assert_eq!(&back, msg);

        drop(client);
        ws_server.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let snap = stats.snapshot();
        assert_eq!(snap.mtproto_tunneled, 1);
        assert_eq!(snap.tg_ws_tunneled, 1);
        assert_eq!(snap.ws_errors, 0);

        let _ = shutdown_tx.send(true);
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_tracks_per_dc_stats_and_contextual_timeout_error() {
        let (mock_ws_addr, ws_server) = spawn_mock_ws_echo_server().await;
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let stats = Arc::new(TgProxyStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg = TgProxyConfig {
            bind_addr: proxy_addr,
            allow_direct_passthrough: false,
            ..Default::default()
        };

        let stats_srv = Arc::clone(&stats);
        let proxy_task = tokio::spawn(async move {
            run_tg_proxy_with_dialer(
                proxy_listener,
                cfg,
                stats_srv,
                shutdown_rx,
                move |route, _| {
                    let target_addr = mock_ws_addr;
                    Box::pin(async move {
                        if route.dc == 2 {
                            return Err(WsError::Timeout);
                        }
                        let tcp = TcpStream::connect(target_addr).await?;
                        WsStream::handshake(tcp, &route.ws_host, route.ws_path).await
                    })
                },
            )
            .await
            .unwrap();
        });

        // 1. Trigger DC2 timeout
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        c2.read_exact(&mut m).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x00, 0x01, 149, 154, 167, 51, 0x01, 0xBB])
            .await
            .unwrap();
        let mut r2 = [0u8; 10];
        c2.read_exact(&mut r2).await.unwrap();
        assert_eq!(&r2[..2], &[0x05, REP_HOST_UNREACHABLE]);
        drop(c2);

        // 2. Trigger DC1 success (mock_ws_echo_server expects kws1.web.telegram.org)
        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        c1.read_exact(&mut m).await.unwrap();
        c1.write_all(&[0x05, 0x01, 0x00, 0x01, 149, 154, 175, 53, 0x01, 0xBB])
            .await
            .unwrap();
        let mut r1 = [0u8; 10];
        c1.read_exact(&mut r1).await.unwrap();
        assert_eq!(&r1[..2], &[0x05, REP_SUCCEEDED]);
        c1.write_all(b"ok").await.unwrap();
        let mut echo = [0u8; 2];
        c1.read_exact(&mut echo).await.unwrap();
        drop(c1);

        ws_server.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;

        let dcs = stats.dc_snapshot();
        assert_eq!(dcs.len(), 5);
        assert_eq!(dcs[0].dc, 1);
        assert_eq!(dcs[0].ok, 1);
        assert_eq!(dcs[0].err, 0);
        assert_eq!(dcs[1].dc, 2);
        assert_eq!(dcs[1].ok, 0);
        assert_eq!(dcs[1].err, 1);
        assert!(
            dcs[1]
                .last_error
                .as_deref()
                .unwrap()
                .contains("DC2 (kws2.web.telegram.org)")
        );

        // Verify DC1 contextual timeout error formatting without relay
        let msg = format_ws_connect_error(1, "kws1.web.telegram.org", false, &WsError::Timeout);
        assert!(msg.contains("DC1 (kws1.web.telegram.org)"));
        assert!(msg.contains("WSS-релей"));

        let _ = shutdown_tx.send(true);
        proxy_task.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_routes_obfuscated2_media_dc_and_handles_05_prefixed_mtproto() {
        use crate::mtproto::{Aes256Ctr, DEFAULT_LOCAL_MTPROTO_SECRET_HEX, parse_mtproto_secret};
        use ring::digest::{Context as DigestContext, SHA256};

        let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_ws_addr = ws_listener.local_addr().unwrap();
        let recorded_hosts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let recorded_srv = Arc::clone(&recorded_hosts);

        let ws_server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = ws_listener.accept().await.unwrap();
                let mut req_buf = BytesMut::with_capacity(2048);
                let header_end = loop {
                    if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = sock.read_buf(&mut req_buf).await.unwrap();
                    assert!(n > 0);
                };
                let req = std::str::from_utf8(&req_buf[..header_end]).unwrap();
                let host = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("host")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap();
                recorded_srv.lock().unwrap().push(host);
                let key = req
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("sec-websocket-key")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap();
                let accept = compute_accept_key(&key);
                let resp = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\
                     \r\n"
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.flush().await.unwrap();

                let mut frame_buf = req_buf.split_off(header_end);
                while let Some(frame) = try_decode_frame(&mut frame_buf).unwrap() {
                    if frame.opcode == OPCODE_BINARY {
                        let _ = sock.write_all(&[0x88, 0x00]).await;
                        break;
                    }
                }
                if frame_buf.is_empty()
                    && let Ok(Ok(n)) = tokio::time::timeout(
                        Duration::from_millis(500),
                        sock.read_buf(&mut frame_buf),
                    )
                    .await
                    && n > 0
                {
                    let _ = sock.write_all(&[0x88, 0x00]).await;
                }
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let stats = Arc::new(TgProxyStats::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let cfg = TgProxyConfig {
            bind_addr: proxy_addr,
            allow_direct_passthrough: true,
            ..Default::default()
        };

        let stats_srv = Arc::clone(&stats);
        let proxy_task = tokio::spawn(async move {
            run_tg_proxy_with_dialer(
                proxy_listener,
                cfg,
                stats_srv,
                shutdown_rx,
                move |route, _| {
                    let target_addr = mock_ws_addr;
                    Box::pin(async move {
                        let tcp = TcpStream::connect(target_addr).await?;
                        WsStream::handshake(tcp, &route.ws_host, route.ws_path).await
                    })
                },
            )
            .await
            .unwrap();
        });

        // 1. SOCKS5 with allow_direct_passthrough=true sending plain Obfuscated2 media (-2)
        // must route to kws2-1.web.telegram.org instead of kws2.web.telegram.org.
        let mut s_client = TcpStream::connect(proxy_addr).await.unwrap();
        s_client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        s_client.read_exact(&mut m).await.unwrap();
        s_client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 149, 154, 167, 51, 0x01, 0xBB])
            .await
            .unwrap();
        let mut r = [0u8; 10];
        s_client.read_exact(&mut r).await.unwrap();
        assert_eq!(&r[..2], &[0x05, REP_SUCCEEDED]);

        let mut obf_init = [0x31u8; 64];
        obf_init[0] = 0x19;
        obf_init[56..60].copy_from_slice(&[0xee; 4]);
        obf_init[60..62].copy_from_slice(&(-2i16).to_le_bytes());
        obf_init[62..64].copy_from_slice(&[0, 0]);
        let mut k = [0u8; 32];
        k.copy_from_slice(&obf_init[8..40]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&obf_init[40..56]);
        let mut enc = Aes256Ctr::new(k, iv);
        let mut enc_copy = obf_init;
        enc.apply_keystream(&mut enc_copy);
        obf_init[56..64].copy_from_slice(&enc_copy[56..64]);
        s_client.write_all(&obf_init).await.unwrap();
        let mut sink = [0u8; 16];
        let _ = s_client.read(&mut sink).await;
        drop(s_client);

        // 2. MTProto Obfuscated2 header accidentally starting with 0x05 0x01 0xAA must NOT fail as invalid SOCKS5!
        let secret = parse_mtproto_secret(DEFAULT_LOCAL_MTPROTO_SECRET_HEX).unwrap();
        let mut m_init = [0x33u8; 64];
        m_init[0] = 0x05;
        m_init[1] = 0x01;
        m_init[2] = 0xAA;
        m_init[56..60].copy_from_slice(&[0xdd; 4]);
        m_init[60..62].copy_from_slice(&(-4i16).to_le_bytes());
        m_init[62..64].copy_from_slice(&[0, 0]);

        let mut enc_ctx = DigestContext::new(&SHA256);
        enc_ctx.update(&m_init[8..40]);
        enc_ctx.update(&secret);
        let mut ek = [0u8; 32];
        ek.copy_from_slice(enc_ctx.finish().as_ref());
        let mut eiv = [0u8; 16];
        eiv.copy_from_slice(&m_init[40..56]);
        let mut mc_enc = Aes256Ctr::new(ek, eiv);
        let mut m_copy = m_init;
        mc_enc.apply_keystream(&mut m_copy);
        m_init[56..64].copy_from_slice(&m_copy[56..64]);

        let mut m_client = TcpStream::connect(proxy_addr).await.unwrap();
        m_client.write_all(&m_init).await.unwrap();
        let _ = m_client.read(&mut sink).await;
        drop(m_client);

        ws_server.await.unwrap();
        let hosts = recorded_hosts.lock().unwrap().clone();
        assert_eq!(
            hosts,
            vec![
                "kws2-1.web.telegram.org".to_string(),
                "kws4-1.web.telegram.org".to_string(),
            ]
        );

        let _ = shutdown_tx.send(true);
        proxy_task.await.unwrap();
    }

    #[test]
    fn scoped_dc_error_suppresses_unpinned_dc_timeout_when_dc24_healthy() {
        let stats = TgProxyStats::default();
        stats.record_dc_ok(2);
        let dc1_msg = format_ws_connect_error(1, "kws1.web.telegram.org", false, &WsError::Timeout);
        stats.record_dc_error_scoped(1, dc1_msg, true);

        let snap = stats.dc_snapshot();
        assert_eq!(snap[0].err, 1);
        assert!(snap[0].last_error.is_some());
        assert!(stats.last_error().is_none());

        // If DC1 fails before DC2 succeeds, DC2 succeeding clears the unpinned DC1 notice.
        let stats2 = TgProxyStats::default();
        let dc1_msg2 = format_ws_connect_error(
            1,
            "kws1.web.telegram.org",
            false,
            &WsError::Io(io::Error::new(io::ErrorKind::TimedOut, "timed out")),
        );
        stats2.record_dc_error_scoped(1, dc1_msg2, true);
        assert!(stats2.last_error().is_some());
        stats2.record_dc_ok(2);
        assert!(stats2.last_error().is_none());

        // DC2/DC4 errors always surface in global last_error.
        let dc2_msg = format_ws_connect_error(2, "kws2.web.telegram.org", false, &WsError::Timeout);
        stats2.record_dc_error_scoped(2, dc2_msg, false);
        assert!(
            stats2
                .last_error()
                .as_deref()
                .is_some_and(|s| s.starts_with("DC2 (kws2.web.telegram.org)"))
        );
    }
}
