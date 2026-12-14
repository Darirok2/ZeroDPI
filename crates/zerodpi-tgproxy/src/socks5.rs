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

use crate::dc_map::{DEFAULT_WS_PATH, DcRoute, resolve_telegram_dc, ws_host_for_dc};
use crate::mtproto::{
    DEFAULT_LOCAL_MTPROTO_SECRET_HEX, bridge_mtproto_ws, build_upstream_obfuscated2,
    handshake_client_mtproto, parse_mtproto_secret,
};
use crate::ws_client::{WsConfig, WsError, WsStream, bridge_ws_stream, connect_telegram_ws};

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
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
            split_client_hello: true,
            split_chunk_len: 2,
            relay_url: None,
            allow_direct_passthrough: true,
            dc_overrides: Vec::new(),
            auth: None,
            mtproto_secret: Some(DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string()),
            connect_timeout_ms: 10_000,
        }
    }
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

/// Runs the Telegram SOCKS5 proxy server on an already-bound [`TcpListener`].
pub async fn run_tg_proxy_on_listener(
    listener: TcpListener,
    config: TgProxyConfig,
    stats: Arc<TgProxyStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), TgProxyError> {
    run_tg_proxy_with_dialer(listener, config, stats, shutdown, |route, ws_cfg| {
        Box::pin(async move { connect_telegram_ws(&route, &ws_cfg).await })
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
                let (stream, _) = accepted?;
                let _ = stream.set_nodelay(true);
                let cfg = Arc::clone(&config);
                let st = Arc::clone(&stats);
                let dl = Arc::clone(&dialer);
                tokio::spawn(async move {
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
    // Peek protocol from the first 2 bytes:
    // - SOCKS5 greeting has VER=0x05 and NMETHODS in 1..=8
    // - MTProto Obfuscated2 starts with a 64-byte random header
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    let is_socks5 = head[0] == SOCKS_VERSION && (1..=8).contains(&head[1]);
    if !is_socks5 {
        return handle_mtproto_client(client, head, config, stats, dialer).await;
    }

    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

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
        verify_userpass_auth(&mut client, expected_auth).await?;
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
    client.read_exact(&mut req_head).await?;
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

    let target = match read_target_addr(&mut client, req_head[3]).await {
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
        if sock_addr.port() == 443 && config.allow_direct_passthrough {
            send_socks_reply(&mut client, REP_SUCCEEDED).await?;
            let mut peek_hdr = [0u8; 2];
            let is_https_tls =
                tokio::time::timeout(Duration::from_millis(300), client.peek(&mut peek_hdr))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .is_some_and(|n| n >= 2 && peek_hdr == [0x16, 0x03]);
            if is_https_tls {
                let timeout = Duration::from_millis(config.connect_timeout_ms.max(1));
                let mut upstream = tokio::time::timeout(timeout, TcpStream::connect(*sock_addr))
                    .await
                    .map_err(|_| TgProxyError::Ws(WsError::Timeout))??;
                let _ = upstream.set_nodelay(true);
                stats.direct_passthrough.fetch_add(1, Ordering::Relaxed);
                let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
                stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
                stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
                return Ok(());
            }
            route.ws_host = ws_host_for_dc(route.dc, false, &config.dc_overrides);
            let ws_cfg = WsConfig {
                split_client_hello: config.split_client_hello,
                split_chunk_len: config.split_chunk_len,
                relay_url: config.relay_url.clone(),
                timeout_ms: config.connect_timeout_ms,
            };
            let ws = match dialer(route, ws_cfg).await {
                Ok(ws) => ws,
                Err(err) => {
                    stats.ws_errors.fetch_add(1, Ordering::Relaxed);
                    stats.record_error(format!("WS DC connect error: {err}"));
                    return Err(TgProxyError::Ws(err));
                }
            };
            stats.tg_ws_tunneled.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = bridge_ws_stream(client, ws).await?;
            stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
            stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
            return Ok(());
        }

        route.ws_host = ws_host_for_dc(route.dc, false, &config.dc_overrides);
        let ws_cfg = WsConfig {
            split_client_hello: config.split_client_hello,
            split_chunk_len: config.split_chunk_len,
            relay_url: config.relay_url.clone(),
            timeout_ms: config.connect_timeout_ms,
        };

        let ws = match dialer(route, ws_cfg).await {
            Ok(ws) => ws,
            Err(err) => {
                stats.ws_errors.fetch_add(1, Ordering::Relaxed);
                stats.record_error(format!("WS DC connect error: {err}"));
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

async fn handle_mtproto_client<F, Fut, W>(
    mut client: TcpStream,
    head2: [u8; 2],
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
    init[..2].copy_from_slice(&head2);
    client.read_exact(&mut init[2..]).await?;

    let state = handshake_client_mtproto(&init, &secret).map_err(|e| {
        stats.ws_errors.fetch_add(1, Ordering::Relaxed);
        stats.record_error(format!("MTProto handshake error: {e}"));
        TgProxyError::Protocol(e)
    })?;

    let ws_host = ws_host_for_dc(state.dc, state.is_media, &config.dc_overrides);
    let route = DcRoute {
        dc: state.dc,
        ws_host,
        ws_path: DEFAULT_WS_PATH,
        direct_port: 443,
    };
    let ws_cfg = WsConfig {
        split_client_hello: config.split_client_hello,
        split_chunk_len: config.split_chunk_len,
        relay_url: config.relay_url.clone(),
        timeout_ms: config.connect_timeout_ms,
    };

    let ws = match dialer(route, ws_cfg).await {
        Ok(ws) => ws,
        Err(err) => {
            stats.ws_errors.fetch_add(1, Ordering::Relaxed);
            stats.record_error(format!("MTProto WS connect error: {err}"));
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

    let valid = ubuf == expected.username.as_bytes() && pbuf == expected.password.as_bytes();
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
}
