//! Pure-Rust RFC 6455 WebSocket binary relay client with priority-ordered
//! automatic failover (`CloudflareWorker` -> `CustomWsRelay`).
//!
//! Uses `tokio-rustls`, `webpki-roots`, and `ring` for TLS and SHA-1/masking
//! without external WebSocket or base64 dependencies.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use ring::digest::{Context as DigestContext, SHA1_FOR_LEGACY_USE_ONLY};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::EdgeError;
use crate::policy::{RelayEndpoint, RelayEndpointKind};

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_FRAME_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const MAX_FRAG_BUF_BYTES: usize = 4 * 1024 * 1024;
const CLIENT_READ_BUF_BYTES: usize = 16 * 1024;
const CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

pub const OPCODE_CONTINUATION: u8 = 0x00;
pub const OPCODE_TEXT: u8 = 0x01;
pub const OPCODE_BINARY: u8 = 0x02;
pub const OPCODE_CLOSE: u8 = 0x08;
pub const OPCODE_PING: u8 = 0x09;
pub const OPCODE_PONG: u8 = 0x0A;

/// Underlying transport for an upstream WebSocket relay connection.
pub enum RelayTransport {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for RelayTransport {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayTransport {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// A decoded RFC 6455 WebSocket frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Parsed WebSocket relay URL components.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRelayUrl {
    pub use_tls: bool,
    pub host: String,
    pub port: u16,
    pub host_header: String,
    pub path_and_query: String,
    pub target_authority: String,
}

/// Established WebSocket relay session with failover metadata.
pub struct ConnectedRelay {
    pub stream: WsStream<RelayTransport>,
    pub endpoint_name: String,
    pub endpoint_url: String,
    pub endpoint_kind: RelayEndpointKind,
    pub used_fallback: bool,
    pub attempts: usize,
}

/// Pure-Rust standard base64 encoder with `=` padding.
pub fn base64_encode(input: &[u8]) -> String {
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

/// Formats `host` and `port` into `host:port` (bracketed if IPv6).
pub fn format_target_authority(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Parses a `wss://` or `ws://` relay endpoint URL and attaches `?target=host:port`.
pub fn parse_relay_endpoint_url(
    relay_url: &str,
    target_host: &str,
    target_port: u16,
) -> Result<ParsedRelayUrl, EdgeError> {
    let trimmed = relay_url.trim();
    let (use_tls, default_port, rest) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (true, 443u16, r)
    } else if let Some(r) = trimmed.strip_prefix("ws://") {
        (false, 80u16, r)
    } else {
        return Err(EdgeError::InvalidRelayUrl(
            "relay URL must use wss:// or ws:// scheme".into(),
        ));
    };

    let (authority, raw_path) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    if authority.is_empty() {
        return Err(EdgeError::InvalidRelayUrl("missing relay host".into()));
    }

    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| EdgeError::InvalidRelayUrl("unclosed IPv6 host bracket".into()))?;
        let ipv6_host = &after_bracket[..close];
        let port_part = &after_bracket[close + 1..];
        let port = if let Some(p) = port_part.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| EdgeError::InvalidRelayUrl("invalid port".into()))?
        } else if port_part.is_empty() {
            default_port
        } else {
            return Err(EdgeError::InvalidRelayUrl("invalid authority".into()));
        };
        (ipv6_host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| EdgeError::InvalidRelayUrl("invalid port".into()))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(EdgeError::InvalidRelayUrl("empty relay host".into()));
    }

    let host_header = if port == default_port {
        if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let base_path = if raw_path.starts_with('?') {
        format!("/{raw_path}")
    } else if raw_path.is_empty() {
        "/".to_string()
    } else {
        raw_path.to_string()
    };

    let target_authority = format_target_authority(target_host, target_port);
    let encoded_target = percent_encode_query_value(&target_authority);
    let path_and_query = if base_path.contains("target=") {
        base_path
    } else if base_path.contains('?') {
        format!("{base_path}&target={encoded_target}")
    } else {
        format!("{base_path}?target={encoded_target}")
    };

    Ok(ParsedRelayUrl {
        use_tls,
        host,
        port,
        host_header,
        path_and_query,
        target_authority,
    })
}

fn percent_encode_query_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b':') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn shared_tls_connector() -> Result<&'static TlsConnector, EdgeError> {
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
        Err(e) => Err(EdgeError::TlsConfig(e.clone())),
    }
}

/// Active RFC 6455 WebSocket stream over an arbitrary async transport.
pub struct WsStream<S> {
    inner: S,
    read_buf: BytesMut,
    rng: SystemRandom,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    /// Performs an HTTP/1.1 WebSocket upgrade handshake over `stream` with optional
    /// extra headers (such as `X-ZeroDPI-Target` and `Authorization`).
    pub async fn handshake_with_headers(
        mut stream: S,
        host: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<Self, EdgeError> {
        if host.contains(['\r', '\n', '\0']) || path.contains(['\r', '\n', '\0']) {
            return Err(EdgeError::HandshakeFailed(
                "control characters in WebSocket host or path".into(),
            ));
        }
        for (name, value) in extra_headers {
            if name.contains(['\r', '\n', '\0', ':']) || value.contains(['\r', '\n', '\0']) {
                return Err(EdgeError::HandshakeFailed(
                    "control characters in WebSocket header".into(),
                ));
            }
        }
        let rng = SystemRandom::new();
        let mut key_bytes = [0u8; 16];
        rng.fill(&mut key_bytes).map_err(|_| EdgeError::Rng)?;
        let ws_key = base64_encode(&key_bytes);
        let expected_accept = compute_accept_key(&ws_key);

        let mut request = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: binary\r\n"
        );
        for (name, value) in extra_headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");

        stream.write_all(request.as_bytes()).await?;
        stream.flush().await?;

        let mut read_buf = BytesMut::with_capacity(4096);
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&read_buf) {
                break pos;
            }
            if read_buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err(EdgeError::HandshakeFailed(
                    "HTTP response headers exceeded 16 KiB limit".into(),
                ));
            }
            let n = stream.read_buf(&mut read_buf).await?;
            if n == 0 {
                return Err(EdgeError::HandshakeFailed(
                    "EOF before WebSocket handshake completed".into(),
                ));
            }
        };

        let header_bytes = read_buf.split_to(header_end);
        let header_str = std::str::from_utf8(&header_bytes)
            .map_err(|_| EdgeError::HandshakeFailed("non-UTF-8 HTTP response headers".into()))?;

        validate_upgrade_headers(header_str, &expected_accept)?;

        Ok(Self {
            inner: stream,
            read_buf,
            rng,
        })
    }

    /// Sends a masked binary WebSocket frame (`opcode = 0x02`).
    pub async fn send_binary(&mut self, payload: &[u8]) -> Result<(), EdgeError> {
        write_masked_frame(&mut self.inner, OPCODE_BINARY, payload, &self.rng).await
    }

    /// Sends a masked Ping control frame (`opcode = 0x09`).
    pub async fn send_ping(&mut self, payload: &[u8]) -> Result<(), EdgeError> {
        write_masked_frame(&mut self.inner, OPCODE_PING, payload, &self.rng).await
    }

    /// Sends a masked Close control frame (`opcode = 0x08`).
    pub async fn send_close(&mut self) -> Result<(), EdgeError> {
        write_masked_frame(&mut self.inner, OPCODE_CLOSE, &[], &self.rng).await
    }

    /// Reads the next WebSocket frame, returning `None` on clean EOF.
    pub async fn recv_frame(&mut self) -> Result<Option<WsFrame>, EdgeError> {
        loop {
            if let Some(frame) = try_decode_frame(&mut self.read_buf)? {
                return Ok(Some(frame));
            }
            let n = self.inner.read_buf(&mut self.read_buf).await?;
            if n == 0 {
                if self.read_buf.is_empty() {
                    return Ok(None);
                }
                return Err(EdgeError::Protocol(
                    "truncated WebSocket frame before EOF".into(),
                ));
            }
        }
    }

    /// Consumes this [`WsStream`], returning the underlying stream and buffered unread bytes.
    pub fn into_parts(self) -> (S, BytesMut, SystemRandom) {
        (self.inner, self.read_buf, self.rng)
    }
}

/// Connects to a single [`RelayEndpoint`] for `target_host:target_port`.
pub async fn connect_endpoint(
    endpoint: &RelayEndpoint,
    target_host: &str,
    target_port: u16,
    timeout_ms: u64,
) -> Result<WsStream<RelayTransport>, EdgeError> {
    let parsed = parse_relay_endpoint_url(&endpoint.url, target_host, target_port)?;
    let timeout = Duration::from_millis(timeout_ms.max(1));

    let work = async {
        let tcp = TcpStream::connect((parsed.host.as_str(), parsed.port)).await?;
        let _ = tcp.set_nodelay(true);

        let transport = if parsed.use_tls {
            let connector = shared_tls_connector()?;
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|_| EdgeError::InvalidServerName(parsed.host.clone()))?;
            let tls = connector.connect(server_name, tcp).await?;
            RelayTransport::Tls(Box::new(tls))
        } else {
            RelayTransport::Plain(tcp)
        };

        let mut headers: Vec<(&str, String)> =
            vec![("X-ZeroDPI-Target", parsed.target_authority.clone())];
        if let Some(token) = endpoint.auth_token.as_deref()
            && !token.is_empty()
        {
            headers.push(("Authorization", format!("Bearer {token}")));
        }
        let header_refs: Vec<(&str, &str)> =
            headers.iter().map(|(k, v)| (*k, v.as_str())).collect();

        WsStream::handshake_with_headers(
            transport,
            &parsed.host_header,
            &parsed.path_and_query,
            &header_refs,
        )
        .await
    };

    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| EdgeError::Timeout)?
}

/// Connects to relay endpoints sorted by ascending `priority`, automatically
/// failing over from primary (e.g. `CloudflareWorker`) to secondary endpoints
/// (e.g. `CustomWsRelay`) when the primary fails or times out.
pub async fn connect_with_failover(
    endpoints: &[RelayEndpoint],
    target_host: &str,
    target_port: u16,
    timeout_ms: u64,
) -> Result<ConnectedRelay, EdgeError> {
    if endpoints.is_empty() {
        return Err(EdgeError::NoRelayEndpoints);
    }

    let mut ordered: Vec<&RelayEndpoint> = endpoints.iter().collect();
    ordered.sort_by_key(|ep| ep.priority);

    let mut last_error = String::new();
    for (idx, endpoint) in ordered.iter().enumerate() {
        match connect_endpoint(endpoint, target_host, target_port, timeout_ms).await {
            Ok(stream) => {
                return Ok(ConnectedRelay {
                    stream,
                    endpoint_name: endpoint.name.clone(),
                    endpoint_url: endpoint.url.clone(),
                    endpoint_kind: endpoint.kind,
                    used_fallback: idx > 0,
                    attempts: idx + 1,
                });
            }
            Err(err) => {
                last_error = format!("{} ({}): {err}", endpoint.name, endpoint.url);
            }
        }
    }

    Err(EdgeError::AllRelaysFailed {
        attempts: ordered.len(),
        last_error,
    })
}

/// Bidirectional TCP <-> WebSocket binary frame bridge returning `(tx_bytes, rx_bytes)`.
pub async fn bridge_tcp_and_ws<C, W>(client: C, ws: WsStream<W>) -> Result<(u64, u64), EdgeError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    bridge_tcp_and_ws_with_initial(client, ws, &[]).await
}

/// Bidirectional TCP <-> WebSocket binary frame bridge that forwards any
/// `initial_client_bytes` already buffered before switching to live I/O.
pub async fn bridge_tcp_and_ws_with_initial<C, W>(
    client: C,
    ws: WsStream<W>,
    initial_client_bytes: &[u8],
) -> Result<(u64, u64), EdgeError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (ws_inner, mut ws_read_buf, rng) = ws.into_parts();
    let (mut ws_r, mut ws_w) = tokio::io::split(ws_inner);

    if !initial_client_bytes.is_empty() {
        write_masked_frame(&mut ws_w, OPCODE_BINARY, initial_client_bytes, &rng).await?;
    }
    let initial_tx = initial_client_bytes.len() as u64;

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
                                    return Err(EdgeError::Protocol(format!(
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
                                return Err(EdgeError::Protocol(format!(
                                    "fragmented WebSocket message exceeds {MAX_FRAG_BUF_BYTES} byte limit"
                                )));
                            }
                            frag_buf = Some(frame.payload);
                        }
                    }
                    OPCODE_CONTINUATION => {
                        let Some(acc) = frag_buf.as_mut() else {
                            return Err(EdgeError::Protocol(
                                "unexpected continuation frame without initial fragment".into(),
                            ));
                        };
                        if acc.len().saturating_add(frame.payload.len()) > MAX_FRAG_BUF_BYTES {
                            return Err(EdgeError::Protocol(format!(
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
                        return Ok::<u64, EdgeError>(bytes_rx);
                    }
                    other => {
                        return Err(EdgeError::Protocol(format!(
                            "unsupported WebSocket opcode: 0x{other:02x}"
                        )));
                    }
                }
            }

            if client_eof {
                match tokio::time::timeout(CLOSE_DRAIN_TIMEOUT, ws_r.read_buf(&mut ws_read_buf))
                    .await
                {
                    Ok(Ok(0)) | Err(_) => {
                        let _ = client_w.shutdown().await;
                        return Ok::<u64, EdgeError>(bytes_rx);
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(err)) => return Err(EdgeError::Io(err)),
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
                            return Ok::<u64, EdgeError>(bytes_rx);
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
                            return Ok::<u64, EdgeError>(bytes_tx);
                        }
                    }
                }
                res = client_r.read(&mut client_buf) => {
                    let n = res?;
                    if n == 0 {
                        let _ = write_masked_frame(&mut ws_w, OPCODE_CLOSE, &[], &rng).await;
                        let _ = ws_w.shutdown().await;
                        let _ = eof_tx.send(());
                        return Ok::<u64, EdgeError>(bytes_tx);
                    }
                    write_masked_frame(&mut ws_w, OPCODE_BINARY, &client_buf[..n], &rng).await?;
                    bytes_tx += n as u64;
                }
            }
        }
    };

    let (rx_res, tx_res) = tokio::join!(ws_to_client, client_to_ws);
    let rx_total = rx_res?;
    let tx_total = initial_tx.saturating_add(tx_res?);
    Ok((tx_total, rx_total))
}

pub(crate) fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn validate_upgrade_headers(headers: &str, expected_accept: &str) -> Result<(), EdgeError> {
    let mut lines = headers.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| EdgeError::HandshakeFailed("empty HTTP response".into()))?;

    if !status_line.starts_with("HTTP/1.1 101") {
        return Err(EdgeError::HandshakeFailed(format!(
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
        return Err(EdgeError::HandshakeFailed(format!(
            "missing/invalid upgrade headers (upgrade={has_upgrade}, connection={has_connection}, accept={accept_match})"
        )));
    }

    Ok(())
}

pub fn try_decode_frame(buf: &mut BytesMut) -> Result<Option<WsFrame>, EdgeError> {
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
                return Err(EdgeError::Protocol(format!(
                    "WebSocket frame payload {raw} exceeds maximum allowed"
                )));
            }
            raw as usize
        }
        _ => unreachable!(),
    };

    if payload_len > MAX_FRAME_PAYLOAD_BYTES {
        return Err(EdgeError::Protocol(format!(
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
) -> Result<(), EdgeError> {
    let mut mask = [0u8; 4];
    rng.fill(&mut mask).map_err(|_| EdgeError::Rng)?;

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
