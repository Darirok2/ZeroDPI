//! Minimal pure-Rust RFC 6455 WebSocket binary client over `tokio-rustls` and
//! [`SplittingStream`](crate::tls_split::SplittingStream).
//!
//! Uses `ring` for random key/mask generation and SHA-1 handshake verification,
//! `webpki-roots` for TLS certificate validation, and a built-in base64 helper
//! with zero external WebSocket or encoding dependencies.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, BytesMut};
use ring::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::dc_map::{DcRoute, default_ws_ip_for_dc, is_official_kws_host};
use crate::tls_split::{SplitMode, SplittingStream};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_FRAME_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_FRAG_BUF_BYTES: usize = 4 * 1024 * 1024;
const CLIENT_READ_BUF_BYTES: usize = 64 * 1024;

/// Neutral SNI used for Telegram WebSocket edge IPs (matching Flowseal `tg-ws-proxy`).
///
/// Even when the outer TLS ClientHello carries this benign SNI, Telegram's edge IP
/// (`149.154.167.220`) still serves its genuine CA-signed `CN=*.telegram.org` certificate,
/// which we strictly validate against Mozilla `webpki-roots` for `telegram.org`.
pub const TELEGRAM_FRONTING_SNI: &str = "sprinthost.ru";

pub(crate) const OPCODE_CONTINUATION: u8 = 0x00;
pub(crate) const OPCODE_TEXT: u8 = 0x01;
pub(crate) const OPCODE_BINARY: u8 = 0x02;
pub(crate) const OPCODE_CLOSE: u8 = 0x08;
pub(crate) const OPCODE_PING: u8 = 0x09;
pub(crate) const OPCODE_PONG: u8 = 0x0A;

/// Errors returned by the WebSocket client and tunnel bridge.
#[derive(Debug, Error)]
pub enum WsError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("connection timed out")]
    Timeout,
    #[error("invalid relay URL: {0}")]
    InvalidRelayUrl(String),
    #[error("invalid TLS server name: {0}")]
    InvalidServerName(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("WebSocket handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("WebSocket protocol error: {0}")]
    Protocol(String),
    #[error("random generator failure")]
    Rng,
}

/// Configuration for establishing an upstream Telegram WebSocket connection.
#[derive(Debug, Clone)]
pub struct WsConfig {
    /// Whether to split the outgoing TLS `ClientHello`.
    pub split_client_hello: bool,
    /// Prefix length for the first `ClientHello` TCP fragment (`0` = auto SNI).
    pub split_chunk_len: usize,
    /// Optional custom `wss://` relay endpoint URL.
    pub relay_url: Option<String>,
    /// Connect + TLS + WS handshake timeout in milliseconds.
    pub timeout_ms: u64,
    /// Optional explicit IP address to try first before DNS resolution.
    pub target_ip: Option<IpAddr>,
    /// When `true` (default), use `relay_url` only as a fallback when direct WS fails.
    /// When `false`, route all Telegram DCs through `relay_url` directly.
    pub relay_fallback_only: bool,
}

impl Default for WsConfig {
    fn default() -> Self {
        Self {
            split_client_hello: true,
            split_chunk_len: 2,
            relay_url: None,
            timeout_ms: 10_000,
            target_ip: None,
            relay_fallback_only: true,
        }
    }
}

const DC_COOLDOWN_TTL: Duration = Duration::from_secs(45);
const MIN_CONSECUTIVE_TCP_FAILS: u32 = 2;

fn direct_fail_cache() -> &'static Mutex<HashMap<u8, (u32, Instant)>> {
    static CACHE: OnceLock<Mutex<HashMap<u8, (u32, Instant)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn is_dc_direct_cooled_down(dc: u8) -> bool {
    let Ok(mut guard) = direct_fail_cache().lock() else {
        return false;
    };
    if let Some(&(fails, failed_at)) = guard.get(&dc) {
        if failed_at.elapsed() < DC_COOLDOWN_TTL {
            return fails >= MIN_CONSECUTIVE_TCP_FAILS;
        }
        guard.remove(&dc);
    }
    false
}

fn mark_dc_direct_failed(dc: u8) {
    if let Ok(mut guard) = direct_fail_cache().lock() {
        let now = Instant::now();
        let next_fails = match guard.get(&dc).copied() {
            Some((prev, at)) if at.elapsed() < DC_COOLDOWN_TTL => prev.saturating_add(1),
            _ => 1,
        };
        guard.insert(dc, (next_fails, now));
    }
}

fn clear_dc_direct_failed(dc: u8) {
    if let Ok(mut guard) = direct_fail_cache().lock() {
        guard.remove(&dc);
    }
}

/// Clears cached dead-DC direct dial cooldowns (used before fresh diagnostics probes).
pub fn clear_dc_cooldown_cache() {
    if let Ok(mut guard) = direct_fail_cache().lock() {
        guard.clear();
    }
}

pub(crate) enum DialFailure {
    Tcp(WsError),
    HttpRejected(WsError),
    TlsOrWs(WsError),
}

impl DialFailure {
    pub(crate) fn into_ws_error(self) -> WsError {
        match self {
            Self::Tcp(e) | Self::HttpRejected(e) | Self::TlsOrWs(e) => e,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DialStrategy {
    FrontedPassthrough,
    DirectPassthrough,
    TlsRecordSplit(usize),
    TcpChunk(usize),
}

impl DialStrategy {
    fn split_mode(self) -> SplitMode {
        match self {
            Self::FrontedPassthrough | Self::DirectPassthrough => SplitMode::Passthrough,
            Self::TlsRecordSplit(n) => SplitMode::TlsRecordSplit(n),
            Self::TcpChunk(n) => SplitMode::TcpChunk(n),
        }
    }
}

fn dc_dial_strategy_cache() -> &'static Mutex<HashMap<u8, DialStrategy>> {
    static CACHE: OnceLock<Mutex<HashMap<u8, DialStrategy>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn get_cached_dc_dial_strategy(dc: u8) -> Option<DialStrategy> {
    dc_dial_strategy_cache()
        .lock()
        .ok()
        .and_then(|guard| guard.get(&dc).copied())
}

fn set_cached_dc_dial_strategy(dc: u8, strategy: DialStrategy) {
    if let Ok(mut guard) = dc_dial_strategy_cache().lock() {
        guard.insert(dc, strategy);
    }
}

pub(crate) fn build_dial_candidates(
    dc: u8,
    allow_fronting: bool,
    split_enabled: bool,
    default_chunk: usize,
) -> Vec<DialStrategy> {
    let mut modes = Vec::with_capacity(6);
    if let Some(cached) = get_cached_dc_dial_strategy(dc)
        && (allow_fronting || cached != DialStrategy::FrontedPassthrough)
        && (split_enabled
            || matches!(
                cached,
                DialStrategy::FrontedPassthrough | DialStrategy::DirectPassthrough
            ))
    {
        modes.push(cached);
    }
    if allow_fronting && !modes.contains(&DialStrategy::FrontedPassthrough) {
        modes.push(DialStrategy::FrontedPassthrough);
    }
    if !modes.contains(&DialStrategy::DirectPassthrough) {
        modes.push(DialStrategy::DirectPassthrough);
    }
    if split_enabled {
        for mode in [
            DialStrategy::TlsRecordSplit(2),
            DialStrategy::TcpChunk(0),
            DialStrategy::TcpChunk(default_chunk),
        ] {
            if !modes.contains(&mode) {
                modes.push(mode);
            }
        }
    }
    modes
}

/// A decoded RFC 6455 WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    /// Whether the `FIN` bit was set.
    pub fin: bool,
    /// 4-bit frame opcode (`0x00..=0x0A`).
    pub opcode: u8,
    /// Unmasked payload bytes.
    pub payload: Vec<u8>,
}

/// Parsed relay target derived from a custom `wss://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RelayTarget {
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
}

/// Pure-Rust standard base64 encoder with `=` padding.
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);

    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }

    out
}

/// Computes the expected RFC 6455 `Sec-WebSocket-Accept` header value.
pub fn compute_accept_key(sec_websocket_key: &str) -> String {
    let mut ctx = DigestContext::new(&SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(sec_websocket_key.trim().as_bytes());
    ctx.update(WS_GUID);
    let digest = ctx.finish();
    base64_encode(digest.as_ref())
}

/// Parses a custom relay (`wss://...` Worker or `cfproxy://domain.tld`) and resolves
/// `host`, `port`, `host_header`, and `path_and_query` for `target_host`.
pub(crate) fn parse_relay_url(relay_url: &str, target_host: &str) -> Result<RelayTarget, WsError> {
    let trimmed = relay_url.trim();
    if let Some(cf_rest) = trimmed.strip_prefix("cfproxy://") {
        let authority = cf_rest.split(['/', '?']).next().unwrap_or("").trim();
        if authority.is_empty() {
            return Err(WsError::InvalidRelayUrl(
                "missing domain after cfproxy://".into(),
            ));
        }
        let (base_domain, port) = parse_authority_host_port(authority)?;
        let dc_prefix = target_host.split('.').next().unwrap_or("kws2");
        let host = if base_domain.eq_ignore_ascii_case("telegram.org") {
            target_host.to_string()
        } else {
            format!("{dc_prefix}.{base_domain}")
        };
        let host_header = format_host_header(&host, port);
        return Ok(RelayTarget {
            host,
            port,
            host_header,
            path_and_query: "/apiws".to_string(),
        });
    }

    let rest = trimmed.strip_prefix("wss://").ok_or_else(|| {
        WsError::InvalidRelayUrl("relay URL must use wss:// or cfproxy:// scheme".into())
    })?;

    let (authority, raw_path) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() {
        return Err(WsError::InvalidRelayUrl("missing relay host".into()));
    }

    let (host, port) = parse_authority_host_port(authority)?;
    let host_header = format_host_header(&host, port);

    let base_path = if raw_path.starts_with('?') {
        format!("/{raw_path}")
    } else if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.to_string()
    };

    let path_and_query = if base_path.contains("{host}") {
        base_path.replace("{host}", target_host)
    } else if base_path.contains("target=") {
        base_path
    } else if base_path.contains('?') {
        format!("{base_path}&target={target_host}")
    } else {
        format!("{base_path}?target={target_host}")
    };

    Ok(RelayTarget {
        host,
        port,
        host_header,
        path_and_query,
    })
}

fn parse_authority_host_port(authority: &str) -> Result<(String, u16), WsError> {
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| WsError::InvalidRelayUrl("unclosed IPv6 host bracket".into()))?;
        let ipv6_host = &after_bracket[..close];
        let port_part = &after_bracket[close + 1..];
        let port = if let Some(p) = port_part.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| WsError::InvalidRelayUrl("invalid port".into()))?
        } else if port_part.is_empty() {
            443
        } else {
            return Err(WsError::InvalidRelayUrl("invalid authority".into()));
        };
        (ipv6_host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| WsError::InvalidRelayUrl("invalid port".into()))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };

    if host.is_empty() {
        return Err(WsError::InvalidRelayUrl("empty relay host".into()));
    }
    Ok((host, port))
}

fn format_host_header(host: &str, port: u16) -> String {
    if port == 443 {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn shared_tls_connector() -> Result<&'static TlsConnector, WsError> {
    static CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
    let res = CONNECTOR.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(cfg)))
    });

    match res {
        Ok(c) => Ok(c),
        Err(e) => Err(WsError::TlsConfig(e.clone())),
    }
}

/// Custom certificate verifier used only when connecting directly to pinned
/// Telegram edge IPs (`149.154.167.220`) with a neutral SNI (`sprinthost.ru`):
/// it verifies full WebPKI trust + expiry + signature against real
/// `telegram.org` / `web.telegram.org` SANs instead of bypassing verification.
#[derive(Debug)]
struct TelegramFrontedCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for TelegramFrontedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let tg = ServerName::try_from("telegram.org").expect("valid static DNS name");
        if let Ok(ok) =
            self.inner
                .verify_server_cert(end_entity, intermediates, &tg, ocsp_response, now)
        {
            return Ok(ok);
        }
        let web_tg = ServerName::try_from("web.telegram.org").expect("valid static DNS name");
        self.inner
            .verify_server_cert(end_entity, intermediates, &web_tg, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn shared_telegram_fronted_tls_connector() -> Result<&'static TlsConnector, WsError> {
    static CONNECTOR: OnceLock<Result<TlsConnector, String>> = OnceLock::new();
    let res = CONNECTOR.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| e.to_string())?;
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| e.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(TelegramFrontedCertVerifier { inner }))
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(cfg)))
    });

    match res {
        Ok(c) => Ok(c),
        Err(e) => Err(WsError::TlsConfig(e.clone())),
    }
}

/// Active RFC 6455 WebSocket stream over an arbitrary async transport.
pub struct WsStream<S> {
    inner: S,
    read_buf: BytesMut,
    rng: SystemRandom,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// Performs an HTTP/1.1 WebSocket upgrade handshake over `stream`.
    pub async fn handshake(mut stream: S, host: &str, path: &str) -> Result<Self, WsError> {
        let rng = SystemRandom::new();
        let mut key_bytes = [0u8; 16];
        rng.fill(&mut key_bytes).map_err(|_| WsError::Rng)?;
        let ws_key = base64_encode(&key_bytes);
        let expected_accept = compute_accept_key(&ws_key);

        let request = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Origin: https://web.telegram.org\r\n\
             User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             \r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;

        let mut read_buf = BytesMut::with_capacity(4096);
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&read_buf) {
                break pos;
            }
            if read_buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(WsError::HandshakeFailed(
                    "HTTP response headers exceeded 16 KiB limit".into(),
                ));
            }
            let n = stream.read_buf(&mut read_buf).await?;
            if n == 0 {
                return Err(WsError::HandshakeFailed(
                    "EOF before WebSocket handshake completed".into(),
                ));
            }
        };

        let header_bytes = read_buf.split_to(header_end);
        let header_str = std::str::from_utf8(&header_bytes)
            .map_err(|_| WsError::HandshakeFailed("non-UTF-8 HTTP response headers".into()))?;

        validate_upgrade_headers(header_str, &expected_accept)?;

        Ok(Self {
            inner: stream,
            read_buf,
            rng,
        })
    }

    /// Sends a masked binary WebSocket frame (`opcode = 0x02`).
    pub async fn send_binary(&mut self, payload: &[u8]) -> Result<(), WsError> {
        write_masked_frame(&mut self.inner, OPCODE_BINARY, payload, &self.rng).await
    }

    /// Sends a masked Ping control frame (`opcode = 0x09`).
    pub async fn send_ping(&mut self, payload: &[u8]) -> Result<(), WsError> {
        write_masked_frame(&mut self.inner, OPCODE_PING, payload, &self.rng).await
    }

    /// Sends a masked Close control frame (`opcode = 0x08`).
    pub async fn send_close(&mut self) -> Result<(), WsError> {
        write_masked_frame(&mut self.inner, OPCODE_CLOSE, &[], &self.rng).await
    }

    /// Reads the next WebSocket frame, returning `None` on clean EOF.
    pub async fn recv_frame(&mut self) -> Result<Option<WsFrame>, WsError> {
        loop {
            if let Some(frame) = try_decode_frame(&mut self.read_buf)? {
                return Ok(Some(frame));
            }
            let n = self.inner.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(WsError::Protocol(
                    "truncated WebSocket frame before EOF".into(),
                ));
            }
        }
    }

    /// Consumes this [`WsStream`], returning the underlying stream and any
    /// already-buffered unread bytes.
    pub fn into_parts(self) -> (S, BytesMut, SystemRandom) {
        (self.inner, self.read_buf, self.rng)
    }
}

impl WsStream<TlsStream<SplittingStream<TcpStream>>> {
    /// Checks whether the underlying TCP connection is still healthy and not closed
    /// by the remote Telegram edge server before handing it out of `WsPool`.
    pub async fn is_socket_alive(&self) -> bool {
        let tcp = self.inner.get_ref().0.get_ref();
        if tcp.take_error().ok().flatten().is_some() {
            return false;
        }
        let mut probe = [0u8; 1];
        !matches!(
            tokio::time::timeout(Duration::from_millis(1), tcp.peek(&mut probe)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }
}

/// Connects directly or via relay to a Telegram WebSocket endpoint using
/// `tokio-rustls` over [`SplittingStream`].
pub async fn connect_telegram_ws(
    route: &DcRoute,
    config: &WsConfig,
) -> Result<WsStream<TlsStream<SplittingStream<TcpStream>>>, WsError> {
    let official_kws = is_official_kws_host(&route.ws_host, route.dc);
    let effective_ip = config.target_ip.or_else(|| {
        if official_kws {
            default_ws_ip_for_dc(route.dc)
        } else {
            None
        }
    });

    if let Some(relay) = &config.relay_url
        && !config.relay_fallback_only
    {
        return dial_via_relay(relay, route, config).await;
    }

    if is_dc_direct_cooled_down(route.dc) {
        if let Some(relay) = &config.relay_url {
            return dial_via_relay(relay, route, config).await;
        }
        // Pinned working DCs (DC2 & DC4 on 149.154.167.220) must never be hard-blacklisted
        // when no relay is configured; only fast-fail unpinned dead DCs (DC1/DC3/DC5).
        if default_ws_ip_for_dc(route.dc).is_none() {
            return Err(WsError::Timeout);
        }
    }

    let direct_timeout_ms = if config.relay_url.is_some() {
        config.timeout_ms.min(4_000)
    } else {
        config.timeout_ms
    };

    let allow_fronting = official_kws && effective_ip.is_some();
    let candidates = build_dial_candidates(
        route.dc,
        allow_fronting,
        config.split_client_hello,
        config.split_chunk_len,
    );
    let direct_deadline = Instant::now() + Duration::from_millis(direct_timeout_ms.max(1));
    let mut first_err: Option<WsError> = None;
    let mut tcp_unreachable = false;
    let mut http_rejected = false;

    for (idx, strategy) in candidates.iter().copied().enumerate() {
        let rem_ms = direct_deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        if rem_ms == 0 || (idx > 0 && rem_ms < 800) {
            break;
        }
        let max_attempt = if allow_fronting && idx == 0 {
            4_500
        } else {
            2_800
        };
        let attempt_ms = if candidates.len() > 1 {
            rem_ms.min(max_attempt)
        } else {
            rem_ms
        };
        match connect_ws_tls_with_strategy(
            &route.ws_host,
            effective_ip,
            443,
            &route.ws_host,
            route.ws_path,
            strategy,
            attempt_ms,
        )
        .await
        {
            Ok(ws) => {
                set_cached_dc_dial_strategy(route.dc, strategy);
                clear_dc_direct_failed(route.dc);
                return Ok(ws);
            }
            Err(DialFailure::Tcp(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
                tcp_unreachable = true;
                break;
            }
            Err(DialFailure::HttpRejected(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
                http_rejected = true;
                break;
            }
            Err(DialFailure::TlsOrWs(err)) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if tcp_unreachable {
        mark_dc_direct_failed(route.dc);
    }

    let first_err = first_err.unwrap_or(WsError::Timeout);

    // Retry primary kws{dc} host when `-1` media host failed after TCP connected
    // for a non-timeout reason (avoiding extra timeout hangs when the DC IP is blackholed).
    if !tcp_unreachable && !matches!(first_err, WsError::Timeout) && route.ws_host.contains("-1.") {
        let fallback_host = format!("kws{}.web.telegram.org", route.dc);
        let fallback_strategy = candidates
            .first()
            .copied()
            .unwrap_or(DialStrategy::DirectPassthrough);
        if let Ok(ws) = connect_ws_tls_with_strategy(
            &fallback_host,
            effective_ip,
            443,
            &fallback_host,
            route.ws_path,
            fallback_strategy,
            direct_timeout_ms.min(2_800),
        )
        .await
        {
            clear_dc_direct_failed(route.dc);
            return Ok(ws);
        }
    }

    // Fallback to venus (DC2) / vesta (DC4) web WebSocket host if kws{dc} returned HTTP non-101.
    if !tcp_unreachable
        && http_rejected
        && official_kws
        && let Some(alt_host) = match route.dc {
            2 => Some("venus.web.telegram.org"),
            4 => Some("vesta.web.telegram.org"),
            _ => None,
        }
    {
        let fallback_strategy = candidates
            .first()
            .copied()
            .unwrap_or(DialStrategy::DirectPassthrough);
        if let Ok(ws) = connect_ws_tls_with_strategy(
            alt_host,
            effective_ip,
            443,
            alt_host,
            route.ws_path,
            fallback_strategy,
            direct_timeout_ms.min(2_800),
        )
        .await
        {
            clear_dc_direct_failed(route.dc);
            return Ok(ws);
        }
    }

    if let Some(relay) = &config.relay_url {
        mark_dc_direct_failed(route.dc);
        return dial_via_relay(relay, route, config).await;
    }

    Err(first_err)
}

async fn dial_via_relay(
    relay: &str,
    route: &DcRoute,
    config: &WsConfig,
) -> Result<WsStream<TlsStream<SplittingStream<TcpStream>>>, WsError> {
    let parsed = parse_relay_url(relay, &route.ws_host)?;
    match connect_ws_tls_with_strategy(
        &parsed.host,
        None,
        parsed.port,
        &parsed.host_header,
        &parsed.path_and_query,
        DialStrategy::DirectPassthrough,
        config.timeout_ms,
    )
    .await
    {
        Ok(ws) => Ok(ws),
        Err(DialFailure::Tcp(e) | DialFailure::HttpRejected(e)) => Err(e),
        Err(DialFailure::TlsOrWs(_e)) if config.split_client_hello => {
            connect_ws_tls_with_ip(
                &parsed.host,
                None,
                parsed.port,
                &parsed.host_header,
                &parsed.path_and_query,
                true,
                config.split_chunk_len,
                config.timeout_ms,
            )
            .await
        }
        Err(DialFailure::TlsOrWs(e)) => Err(e),
    }
}

fn is_network_unreachable(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
    ) || matches!(err.raw_os_error(), Some(10051 | 10065 | 101 | 113))
}

fn finish_tcp_error(last_io: Option<io::Error>) -> WsError {
    match last_io {
        Some(err) if err.kind() == io::ErrorKind::TimedOut => WsError::Timeout,
        Some(err) => WsError::Io(err),
        None => WsError::Timeout,
    }
}

async fn connect_tcp_smart(
    connect_host: &str,
    target_ip: Option<IpAddr>,
    connect_port: u16,
    tcp_timeout: Duration,
) -> Result<TcpStream, WsError> {
    let deadline = Instant::now() + tcp_timeout;
    let mut last_io: Option<io::Error> = None;

    if let Some(pinned_ip) = target_ip {
        let addr = SocketAddr::new(pinned_ip, connect_port);
        let pin_budget = (tcp_timeout / 3 * 2)
            .max(Duration::from_millis(1))
            .min(Duration::from_millis(3_500));
        match tokio::time::timeout(pin_budget, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(e)) => last_io = Some(e),
            Err(_) => {
                last_io = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("TCP connect to pinned {addr} timed out"),
                ));
            }
        }
    }

    let rem_dns = deadline.saturating_duration_since(Instant::now());
    if rem_dns.is_zero() {
        return Err(finish_tcp_error(last_io));
    }

    let mut addrs: Vec<SocketAddr> = match tokio::time::timeout(
        rem_dns,
        tokio::net::lookup_host((connect_host, connect_port)),
    )
    .await
    {
        Ok(Ok(iter)) => iter.collect(),
        Ok(Err(e)) => {
            return Err(finish_tcp_error(Some(last_io.unwrap_or(e))));
        }
        Err(_) => {
            return Err(finish_tcp_error(last_io));
        }
    };

    // Sort IPv4 before IPv6 and skip any address identical to already-failed pinned_ip.
    addrs.sort_by_key(|a| u8::from(a.is_ipv6()));
    if let Some(pinned_ip) = target_ip {
        addrs.retain(|a| a.ip() != pinned_ip);
    }

    if addrs.is_empty() {
        return Err(last_io.map(WsError::Io).unwrap_or_else(|| {
            WsError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "no resolved addresses",
            ))
        }));
    }

    let mut ipv6_unreachable = false;
    for addr in addrs {
        if addr.is_ipv6() && ipv6_unreachable {
            continue;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(finish_tcp_error(last_io));
        }
        let step_budget = rem.min(Duration::from_millis(1_500));
        match tokio::time::timeout(step_budget, TcpStream::connect(addr)).await {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(e)) => {
                if addr.is_ipv6() && is_network_unreachable(&e) {
                    ipv6_unreachable = true;
                    if last_io.is_none() {
                        last_io = Some(e);
                    }
                } else {
                    last_io = Some(e);
                }
            }
            Err(_) => {
                last_io = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("TCP connect to {addr} timed out"),
                ));
            }
        }
    }

    Err(finish_tcp_error(last_io))
}

/// Connects to `connect_host:connect_port` over TCP + optional `ClientHello`
/// splitting + TLS (`webpki-roots`) and completes a WebSocket upgrade.
#[allow(clippy::too_many_arguments)]
pub async fn connect_ws_tls(
    connect_host: &str,
    connect_port: u16,
    host_header: &str,
    path: &str,
    split_client_hello: bool,
    split_chunk_len: usize,
    timeout_ms: u64,
) -> Result<WsStream<TlsStream<SplittingStream<TcpStream>>>, WsError> {
    connect_ws_tls_with_ip(
        connect_host,
        None,
        connect_port,
        host_header,
        path,
        split_client_hello,
        split_chunk_len,
        timeout_ms,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_ws_tls_with_strategy(
    connect_host: &str,
    target_ip: Option<IpAddr>,
    connect_port: u16,
    host_header: &str,
    path: &str,
    strategy: DialStrategy,
    timeout_ms: u64,
) -> Result<WsStream<TlsStream<SplittingStream<TcpStream>>>, DialFailure> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let tcp_timeout = if target_ip.is_some() {
        timeout.min(Duration::from_millis(4_500))
    } else {
        timeout.min(Duration::from_millis(2_500))
    };
    let fronted = strategy == DialStrategy::FrontedPassthrough;
    let connector = if fronted {
        shared_telegram_fronted_tls_connector().map_err(DialFailure::TlsOrWs)?
    } else {
        shared_tls_connector().map_err(DialFailure::TlsOrWs)?
    };
    let sni_host = if fronted {
        TELEGRAM_FRONTING_SNI
    } else {
        connect_host
    };
    let server_name = ServerName::try_from(sni_host.to_string())
        .map_err(|_| DialFailure::TlsOrWs(WsError::InvalidServerName(sni_host.to_string())))?;

    let started = Instant::now();
    let tcp = connect_tcp_smart(connect_host, target_ip, connect_port, tcp_timeout)
        .await
        .map_err(DialFailure::Tcp)?;

    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err(DialFailure::TlsOrWs(WsError::Timeout));
    }

    let split_stream = SplittingStream::from_tcp_with_mode(tcp, strategy.split_mode());
    let handshake_fut = async {
        let tls = connector
            .connect(server_name, split_stream)
            .await
            .map_err(|e| DialFailure::TlsOrWs(WsError::Io(e)))?;
        WsStream::handshake(tls, host_header, path)
            .await
            .map_err(|e| match &e {
                WsError::HandshakeFailed(msg) if msg.contains("expected HTTP/1.1 101") => {
                    DialFailure::HttpRejected(e)
                }
                _ => DialFailure::TlsOrWs(e),
            })
    };
    tokio::time::timeout(remaining, handshake_fut)
        .await
        .map_err(|_| DialFailure::TlsOrWs(WsError::Timeout))?
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn connect_ws_tls_with_mode(
    connect_host: &str,
    target_ip: Option<IpAddr>,
    connect_port: u16,
    host_header: &str,
    path: &str,
    mode: SplitMode,
    timeout_ms: u64,
) -> Result<WsStream<TlsStream<SplittingStream<TcpStream>>>, DialFailure> {
    let strategy = match mode {
        SplitMode::Passthrough => DialStrategy::DirectPassthrough,
        SplitMode::TlsRecordSplit(n) => DialStrategy::TlsRecordSplit(n),
        SplitMode::TcpChunk(n) => DialStrategy::TcpChunk(n),
    };
    connect_ws_tls_with_strategy(
        connect_host,
        target_ip,
        connect_port,
        host_header,
        path,
        strategy,
        timeout_ms,
    )
    .await
}

/// Connects to `connect_host:connect_port` trying an optional `target_ip` first
/// (before falling back to DNS, IPv4 preferred), while always verifying TLS SNI
/// against `connect_host` and sending HTTP `Host: {host_header}`.
#[allow(clippy::too_many_arguments)]
pub async fn connect_ws_tls_with_ip(
    connect_host: &str,
    target_ip: Option<IpAddr>,
    connect_port: u16,
    host_header: &str,
    path: &str,
    split_client_hello: bool,
    split_chunk_len: usize,
    timeout_ms: u64,
) -> Result<WsStream<TlsStream<SplittingStream<TcpStream>>>, WsError> {
    let mode = if split_client_hello {
        SplitMode::TcpChunk(split_chunk_len)
    } else {
        SplitMode::Passthrough
    };
    connect_ws_tls_with_mode(
        connect_host,
        target_ip,
        connect_port,
        host_header,
        path,
        mode,
        timeout_ms,
    )
    .await
    .map_err(DialFailure::into_ws_error)
}

/// Bridges a raw client stream (such as a SOCKS5 `CONNECT` socket) and a
/// connected [`WsStream`] bidirectionally.
///
/// Returns `(bytes_tx, bytes_rx)` where `bytes_tx` is bytes forwarded from the
/// client into WebSocket binary frames, and `bytes_rx` is payload bytes
/// forwarded from WebSocket frames back to the client.
pub async fn bridge_ws_stream<C, W>(client: C, ws: WsStream<W>) -> Result<(u64, u64), WsError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (ws_inner, mut ws_read_buf, rng) = ws.into_parts();
    let (mut ws_r, mut ws_w) = tokio::io::split(ws_inner);

    enum CtrlMsg {
        Pong(Vec<u8>),
        Close,
    }

    let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<CtrlMsg>(16);
    let (eof_tx, mut eof_rx) = tokio::sync::oneshot::channel::<()>();

    let ws_to_client = async {
        let mut frag_buf: Option<Vec<u8>> = None;
        let mut bytes_rx: u64 = 0;
        let mut client_eof = false;

        loop {
            while let Some(frame) = try_decode_frame(&mut ws_read_buf)? {
                match frame.opcode {
                    OPCODE_BINARY | OPCODE_TEXT => {
                        if frame.fin {
                            if let Some(mut acc) = frag_buf.take() {
                                if acc.len().saturating_add(frame.payload.len())
                                    > MAX_FRAG_BUF_BYTES
                                {
                                    return Err(WsError::Protocol(format!(
                                        "fragmented WebSocket message exceeds {MAX_FRAG_BUF_BYTES} byte limit"
                                    )));
                                }
                                acc.extend_from_slice(&frame.payload);
                                client_w.write_all(&acc).await?;
                                bytes_rx += acc.len() as u64;
                            } else if !frame.payload.is_empty() {
                                client_w.write_all(&frame.payload).await?;
                                bytes_rx += frame.payload.len() as u64;
                            }
                        } else {
                            if frame.payload.len() > MAX_FRAG_BUF_BYTES {
                                return Err(WsError::Protocol(format!(
                                    "fragmented WebSocket message exceeds {MAX_FRAG_BUF_BYTES} byte limit"
                                )));
                            }
                            frag_buf = Some(frame.payload);
                        }
                    }
                    OPCODE_CONTINUATION => {
                        let Some(acc) = frag_buf.as_mut() else {
                            return Err(WsError::Protocol(
                                "unexpected continuation frame without initial fragment".into(),
                            ));
                        };
                        if acc.len().saturating_add(frame.payload.len()) > MAX_FRAG_BUF_BYTES {
                            return Err(WsError::Protocol(format!(
                                "fragmented WebSocket message exceeds {MAX_FRAG_BUF_BYTES} byte limit"
                            )));
                        }
                        acc.extend_from_slice(&frame.payload);
                        if frame.fin {
                            let full = frag_buf.take().unwrap_or_default();
                            if !full.is_empty() {
                                client_w.write_all(&full).await?;
                                bytes_rx += full.len() as u64;
                            }
                        }
                    }
                    OPCODE_PING => {
                        let _ = ctrl_tx.send(CtrlMsg::Pong(frame.payload)).await;
                    }
                    OPCODE_PONG => {}
                    OPCODE_CLOSE => {
                        let _ = ctrl_tx.send(CtrlMsg::Close).await;
                        let _ = client_w.shutdown().await;
                        return Ok::<u64, WsError>(bytes_rx);
                    }
                    other => {
                        return Err(WsError::Protocol(format!(
                            "unsupported WebSocket opcode: 0x{other:02x}"
                        )));
                    }
                }
            }

            if client_eof {
                match tokio::time::timeout(Duration::from_secs(2), ws_r.read_buf(&mut ws_read_buf))
                    .await
                {
                    Ok(Ok(0)) | Err(_) => {
                        let _ = client_w.shutdown().await;
                        return Ok::<u64, WsError>(bytes_rx);
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => return Err(WsError::Io(err)),
                }
            } else {
                tokio::select! {
                    _ = &mut eof_rx => {
                        client_eof = true;
                    }
                    res = ws_r.read_buf(&mut ws_read_buf) => {
                        let n = res?;
                        if n == 0 {
                            let _ = ctrl_tx.send(CtrlMsg::Close).await;
                            let _ = client_w.shutdown().await;
                            return Ok::<u64, WsError>(bytes_rx);
                        }
                    }
                }
            }
        }
    };

    let client_to_ws = async {
        let mut client_buf = vec![0u8; CLIENT_READ_BUF_BYTES];
        let mut bytes_tx: u64 = 0;

        loop {
            tokio::select! {
                ctrl = ctrl_rx.recv() => {
                    match ctrl {
                        Some(CtrlMsg::Pong(data)) => {
                            write_masked_frame(&mut ws_w, OPCODE_PONG, &data, &rng).await?;
                        }
                        Some(CtrlMsg::Close) | None => {
                            let _ = write_masked_frame(&mut ws_w, OPCODE_CLOSE, &[], &rng).await;
                            let _ = ws_w.shutdown().await;
                            return Ok::<u64, WsError>(bytes_tx);
                        }
                    }
                }
                res = client_r.read(&mut client_buf) => {
                    let n = res?;
                    if n == 0 {
                        let _ = write_masked_frame(&mut ws_w, OPCODE_CLOSE, &[], &rng).await;
                        let _ = ws_w.shutdown().await;
                        let _ = eof_tx.send(());
                        return Ok::<u64, WsError>(bytes_tx);
                    }
                    write_masked_frame(&mut ws_w, OPCODE_BINARY, &client_buf[..n], &rng).await?;
                    bytes_tx += n as u64;
                }
            }
        }
    };

    let (bytes_rx, bytes_tx) = tokio::try_join!(ws_to_client, client_to_ws)?;
    Ok((bytes_tx, bytes_rx))
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn validate_upgrade_headers(headers: &str, expected_accept: &str) -> Result<(), WsError> {
    let mut lines = headers.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| WsError::HandshakeFailed("empty HTTP response".into()))?;

    if !status_line.starts_with("HTTP/1.1 101") {
        return Err(WsError::HandshakeFailed(format!(
            "expected HTTP/1.1 101 Switching Protocols, got: {status_line}"
        )));
    }

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_match = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_lower = name.trim().to_ascii_lowercase();
        let val = value.trim();
        match name_lower.as_str() {
            "upgrade" if val.to_ascii_lowercase().contains("websocket") => {
                has_upgrade = true;
            }
            "connection" if val.to_ascii_lowercase().contains("upgrade") => {
                has_connection = true;
            }
            "sec-websocket-accept" if val == expected_accept => {
                accept_match = true;
            }
            _ => {}
        }
    }

    if !has_upgrade || !has_connection || !accept_match {
        return Err(WsError::HandshakeFailed(format!(
            "missing/invalid upgrade headers (upgrade={has_upgrade}, connection={has_connection}, accept={accept_match})"
        )));
    }

    Ok(())
}

pub(crate) fn try_decode_frame(buf: &mut BytesMut) -> Result<Option<WsFrame>, WsError> {
    if buf.len() < 2 {
        return Ok(None);
    }

    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let opcode = b0 & 0x0f;
    let masked = (b1 & 0x80) != 0;
    let len_byte = b1 & 0x7f;

    let mut offset = 2usize;
    let payload_len: usize = match len_byte {
        0..=125 => len_byte as usize,
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            offset = 4;
            u16::from_be_bytes([buf[2], buf[3]]) as usize
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            offset = 10;
            let raw = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if raw > MAX_FRAME_PAYLOAD_BYTES as u64 {
                return Err(WsError::Protocol(format!(
                    "WebSocket frame payload {raw} exceeds maximum allowed"
                )));
            }
            raw as usize
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_FRAME_PAYLOAD_BYTES {
        return Err(WsError::Protocol(format!(
            "WebSocket frame payload {payload_len} exceeds maximum allowed"
        )));
    }

    let mask_len = if masked { 4 } else { 0 };
    let total_len = offset + mask_len + payload_len;
    if buf.len() < total_len {
        return Ok(None);
    }

    buf.advance(offset);
    let mask = if masked {
        let m = [buf[0], buf[1], buf[2], buf[3]];
        buf.advance(4);
        Some(m)
    } else {
        None
    };

    let mut payload = buf.split_to(payload_len).to_vec();
    if let Some(m) = mask {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= m[i % 4];
        }
    }

    Ok(Some(WsFrame {
        fin,
        opcode,
        payload,
    }))
}

pub(crate) async fn write_masked_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    rng: &SystemRandom,
) -> Result<(), WsError> {
    let mut mask = [0u8; 4];
    rng.fill(&mut mask).map_err(|_| WsError::Rng)?;

    let mut frame = BytesMut::with_capacity(14 + payload.len());
    frame.put_u8(0x80 | (opcode & 0x0f));

    let len = payload.len();
    if len < 126 {
        frame.put_u8(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        frame.put_u8(0x80 | 126);
        frame.put_u16(len as u16);
    } else {
        frame.put_u8(0x80 | 127);
        frame.put_u64(len as u64);
    }

    frame.extend_from_slice(&mask);
    let start = frame.len();
    frame.extend_from_slice(payload);
    for (i, byte) in frame[start..].iter_mut().enumerate() {
        *byte ^= mask[i % 4];
    }

    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn computes_rfc6455_accept_key() {
        // Official RFC 6455 Section 1.3 test vector
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn parses_custom_relay_url() {
        let r1 = parse_relay_url("wss://relay.example.com/ws", "kws1.web.telegram.org").unwrap();
        assert_eq!(r1.host, "relay.example.com");
        assert_eq!(r1.port, 443);
        assert_eq!(r1.host_header, "relay.example.com");
        assert_eq!(r1.path_and_query, "/ws?target=kws1.web.telegram.org");

        let r2 = parse_relay_url(
            "wss://relay.example.com:8443/tunnel?token=abc",
            "kws4.web.telegram.org",
        )
        .unwrap();
        assert_eq!(r2.port, 8443);
        assert_eq!(r2.host_header, "relay.example.com:8443");
        assert_eq!(
            r2.path_and_query,
            "/tunnel?token=abc&target=kws4.web.telegram.org"
        );
    }

    async fn accept_ws_upgrade_loopback(mut sock: tokio::net::TcpStream) -> tokio::net::TcpStream {
        let mut req_buf = BytesMut::with_capacity(2048);
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&req_buf) {
                break pos;
            }
            let n = sock.read_buf(&mut req_buf).await.unwrap();
            assert!(n > 0);
        };
        let req_str = std::str::from_utf8(&req_buf[..header_end]).unwrap();
        let key = req_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .expect("client must send Sec-WebSocket-Key");

        let accept = compute_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {accept}\r\n\
             Sec-WebSocket-Protocol: binary\r\n\
             \r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
        sock
    }

    fn encode_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + payload.len());
        out.push(0x80 | opcode);
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test]
    async fn ws_handshake_framing_and_ping_pong_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut sock = accept_ws_upgrade_loopback(sock).await;

            let mut buf = BytesMut::with_capacity(1024);
            // 1. Receive masked binary frame from client
            let frame = loop {
                if let Some(f) = try_decode_frame(&mut buf).unwrap() {
                    break f;
                }
                let n = sock.read_buf(&mut buf).await.unwrap();
                assert!(n > 0);
            };
            assert_eq!(frame.opcode, OPCODE_BINARY);
            assert_eq!(frame.payload, b"hello-mtproto");

            // 2. Send Ping + unmasked binary frame to client
            sock.write_all(&encode_server_frame(OPCODE_PING, b"keepalive"))
                .await
                .unwrap();
            sock.write_all(&encode_server_frame(OPCODE_BINARY, b"server-reply"))
                .await
                .unwrap();
            sock.flush().await.unwrap();

            // 3. Expect Pong with same payload from bridge/client
            let pong = loop {
                if let Some(f) = try_decode_frame(&mut buf).unwrap() {
                    break f;
                }
                let n = sock.read_buf(&mut buf).await.unwrap();
                assert!(n > 0);
            };
            assert_eq!(pong.opcode, OPCODE_PONG);
            assert_eq!(pong.payload, b"keepalive");

            // 4. Send Close
            sock.write_all(&encode_server_frame(OPCODE_CLOSE, &[]))
                .await
                .unwrap();
            sock.flush().await.unwrap();
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let ws = WsStream::handshake(tcp, "kws1.web.telegram.org", "/apiws")
            .await
            .unwrap();

        let (mut local_client, proxy_side) = tokio::io::duplex(4096);
        let bridge_task = tokio::spawn(async move { bridge_ws_stream(proxy_side, ws).await });

        local_client.write_all(b"hello-mtproto").await.unwrap();
        let mut recv = vec![0u8; 64];
        let n = local_client.read(&mut recv).await.unwrap();
        assert_eq!(&recv[..n], b"server-reply");

        let (tx, rx) = bridge_task.await.unwrap().unwrap();
        assert_eq!(tx, b"hello-mtproto".len() as u64);
        assert_eq!(rx, b"server-reply".len() as u64);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn connect_tcp_smart_prefers_pinned_ip_and_falls_back_to_dns() {
        // 1. Bind a working loopback listener and verify pinned IP is used first.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv1 = tokio::spawn(async move {
            let (_s, _) = listener.accept().await.unwrap();
        });
        let tcp = connect_tcp_smart(
            "nonexistent.invalid",
            Some(addr.ip()),
            addr.port(),
            Duration::from_secs(2),
        )
        .await
        .expect("pinned IP should connect without DNS resolution");
        assert_eq!(tcp.peer_addr().unwrap(), addr);
        srv1.await.unwrap();

        // 2. When pinned IP fails/refuses (using an unroutable/localhost alt or IPv6 loopback),
        // connect_tcp_smart falls back to DNS for localhost.
        let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let srv2 = tokio::spawn(async move {
            let (_s, _) = listener2.accept().await.unwrap();
        });
        // Use 127.0.0.254 as a failing/refused pinned IP on Windows? Actually binding a listener
        // on 127.0.0.1:addr2.port() won't be listening on 127.0.0.2:addr2.port() if bound to 127.0.0.1!
        let alt_pinned: IpAddr = "127.0.0.2".parse().unwrap();
        let tcp2 = connect_tcp_smart(
            "localhost",
            Some(alt_pinned),
            addr2.port(),
            Duration::from_secs(2),
        )
        .await
        .expect("should fall back to localhost DNS (127.0.0.1) when pinned IP refuses");
        assert_eq!(tcp2.peer_addr().unwrap().ip(), addr2.ip());
        srv2.await.unwrap();
    }

    #[test]
    fn ws_config_defaults_to_fallback_relay_mode() {
        let cfg = WsConfig::default();
        assert!(cfg.relay_fallback_only);
        assert!(cfg.target_ip.is_none());
        assert!(cfg.split_client_hello);
    }

    #[test]
    fn dial_candidates_respect_cache_and_fronting_priority() {
        assert_eq!(
            build_dial_candidates(2, true, false, 2),
            vec![
                DialStrategy::FrontedPassthrough,
                DialStrategy::DirectPassthrough,
            ]
        );
        if let Ok(mut guard) = dc_dial_strategy_cache().lock() {
            guard.remove(&25);
        }
        assert_eq!(
            build_dial_candidates(25, true, true, 2),
            vec![
                DialStrategy::FrontedPassthrough,
                DialStrategy::DirectPassthrough,
                DialStrategy::TlsRecordSplit(2),
                DialStrategy::TcpChunk(0),
                DialStrategy::TcpChunk(2),
            ]
        );
        set_cached_dc_dial_strategy(25, DialStrategy::TlsRecordSplit(2));
        assert_eq!(
            build_dial_candidates(25, false, true, 2),
            vec![
                DialStrategy::TlsRecordSplit(2),
                DialStrategy::DirectPassthrough,
                DialStrategy::TcpChunk(0),
                DialStrategy::TcpChunk(2),
            ]
        );
        if let Ok(mut guard) = dc_dial_strategy_cache().lock() {
            guard.remove(&25);
        }
    }

    #[test]
    fn parses_cfproxy_and_placeholder_relays() {
        let cf1 = parse_relay_url("cfproxy://example.com", "kws5.web.telegram.org").unwrap();
        assert_eq!(cf1.host, "kws5.example.com");
        assert_eq!(cf1.port, 443);
        assert_eq!(cf1.path_and_query, "/apiws");

        let cf2 =
            parse_relay_url("cfproxy://my.domain.org:8443", "kws2-1.web.telegram.org").unwrap();
        assert_eq!(cf2.host, "kws2-1.my.domain.org");
        assert_eq!(cf2.port, 8443);
        assert_eq!(cf2.host_header, "kws2-1.my.domain.org:8443");
        assert_eq!(cf2.path_and_query, "/apiws");
    }

    #[test]
    fn pinned_dc_never_hard_blacklists_and_unpinned_requires_two_failures() {
        clear_dc_cooldown_cache();
        // Single transient failure must NOT trigger cooldown (requires >= 2 consecutive failures)
        mark_dc_direct_failed(1);
        assert!(!is_dc_direct_cooled_down(1));

        // Second consecutive failure triggers cooldown for unpinned DCs
        mark_dc_direct_failed(1);
        assert!(is_dc_direct_cooled_down(1));

        // Clearing removes it cleanly
        clear_dc_direct_failed(1);
        assert!(!is_dc_direct_cooled_down(1));
        clear_dc_cooldown_cache();
    }

    #[test]
    fn finish_tcp_error_maps_timeout_and_detects_unreachable_ipv6() {
        assert!(matches!(
            finish_tcp_error(Some(io::Error::new(io::ErrorKind::TimedOut, "timed out"))),
            WsError::Timeout
        ));
        assert!(matches!(finish_tcp_error(None), WsError::Timeout));
        assert!(is_network_unreachable(&io::Error::new(
            io::ErrorKind::NetworkUnreachable,
            "net unreach"
        )));
        assert!(is_network_unreachable(&io::Error::from_raw_os_error(10051)));
        assert!(is_network_unreachable(&io::Error::from_raw_os_error(101)));
        assert!(!is_network_unreachable(&io::Error::new(
            io::ErrorKind::TimedOut,
            "timeout"
        )));
    }
}
