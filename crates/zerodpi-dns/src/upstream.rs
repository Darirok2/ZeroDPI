//! Encrypted DoH (DNS-over-HTTPS) and DoT (DNS-over-TLS) upstream transport.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::wire::DNS_HEADER_LEN;

const MAX_DOH_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_DNS_TCP_MSG_LEN: usize = 65_535;

/// Boxed future alias used by [`DnsTransport`].
pub type DnsFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors raised while framing, connecting, or querying DoH/DoT upstreams.
#[derive(Debug, Error)]
pub enum DnsUpstreamError {
    #[error("no DNS upstreams configured")]
    NoUpstreams,
    #[error("invalid TLS server name '{0}'")]
    InvalidServerName(String),
    #[error("TLS client initialization failed: {0}")]
    TlsConfig(String),
    #[error("upstream I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("upstream request timed out after {0:?}")]
    Timeout(Duration),
    #[error("malformed HTTP response from DoH upstream: {0}")]
    InvalidHttpResponse(String),
    #[error("DoH upstream returned HTTP status {0}")]
    HttpStatus(u16),
    #[error("malformed DoT frame: {0}")]
    InvalidDotFrame(String),
    #[error("upstream returned empty or undersized DNS payload ({0} bytes)")]
    UndersizedDnsPayload(usize),
    #[error("all configured DNS upstreams failed (last error: {0})")]
    AllFailed(String),
}

/// Configured encrypted DNS upstream endpoint (DoH or DoT).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DnsUpstreamKind {
    Doh {
        name: String,
        connect_addr: String,
        port: u16,
        path: String,
        server_name: String,
    },
    Dot {
        name: String,
        connect_addr: String,
        port: u16,
        server_name: String,
    },
}

impl DnsUpstreamKind {
    /// Cloudflare DNS-over-HTTPS (`1.1.1.1:443/dns-query`).
    pub fn cloudflare_doh() -> Self {
        Self::Doh {
            name: "cloudflare-doh".to_string(),
            connect_addr: "1.1.1.1".to_string(),
            port: 443,
            path: "/dns-query".to_string(),
            server_name: "cloudflare-dns.com".to_string(),
        }
    }

    /// Google Public DNS-over-HTTPS (`8.8.8.8:443/dns-query`).
    pub fn google_doh() -> Self {
        Self::Doh {
            name: "google-doh".to_string(),
            connect_addr: "8.8.8.8".to_string(),
            port: 443,
            path: "/dns-query".to_string(),
            server_name: "dns.google".to_string(),
        }
    }

    /// Cloudflare DNS-over-TLS (`1.1.1.1:853`).
    pub fn cloudflare_dot() -> Self {
        Self::Dot {
            name: "cloudflare-dot".to_string(),
            connect_addr: "1.1.1.1".to_string(),
            port: 853,
            server_name: "cloudflare-dns.com".to_string(),
        }
    }

    /// Google Public DNS-over-TLS (`8.8.8.8:853`).
    pub fn google_dot() -> Self {
        Self::Dot {
            name: "google-dot".to_string(),
            connect_addr: "8.8.8.8".to_string(),
            port: 853,
            server_name: "dns.google".to_string(),
        }
    }

    /// Quad9 DNS-over-HTTPS (`9.9.9.9:443/dns-query`).
    pub fn quad9_doh() -> Self {
        Self::Doh {
            name: "quad9-doh".to_string(),
            connect_addr: "9.9.9.9".to_string(),
            port: 443,
            path: "/dns-query".to_string(),
            server_name: "dns.quad9.net".to_string(),
        }
    }

    /// Human-readable upstream identifier.
    pub fn name(&self) -> &str {
        match self {
            Self::Doh { name, .. } | Self::Dot { name, .. } => name,
        }
    }
}

/// Builds an HTTP/1.1 `POST` RFC 8484 DoH wire-format request.
pub fn build_doh_http_request(host: &str, path: &str, wire_query: &[u8]) -> Vec<u8> {
    let normalized_path = if path.starts_with('/') {
        path.to_string()
    } else if path.is_empty() {
        "/dns-query".to_string()
    } else {
        format!("/{path}")
    };

    let header = format!(
        "POST {normalized_path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: ZeroDPI-DNS/1.0\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        wire_query.len()
    );

    let mut req = Vec::with_capacity(header.len() + wire_query.len());
    req.extend_from_slice(header.as_bytes());
    req.extend_from_slice(wire_query);
    req
}

/// Parses an HTTP/1.1 DoH response, supporting `Content-Length`, `Transfer-Encoding: chunked`,
/// and connection-close EOF framing.
pub fn parse_doh_http_response(raw: &[u8]) -> Result<Vec<u8>, DnsUpstreamError> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| DnsUpstreamError::InvalidHttpResponse("missing header terminator".into()))?;

    let header_bytes = &raw[..header_end];
    let body = &raw[header_end + 4..];

    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| DnsUpstreamError::InvalidHttpResponse("non-UTF8 HTTP headers".into()))?;
    let mut lines = header_str.split("\r\n");

    let status_line = lines
        .next()
        .ok_or_else(|| DnsUpstreamError::InvalidHttpResponse("missing status line".into()))?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(DnsUpstreamError::InvalidHttpResponse(format!(
            "unexpected HTTP version '{version}'"
        )));
    }
    let status_code: u16 = status_parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| DnsUpstreamError::InvalidHttpResponse("invalid status code".into()))?;
    if status_code != 200 {
        return Err(DnsUpstreamError::HttpStatus(status_code));
    }

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim();
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && value.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                let len = value.parse::<usize>().map_err(|_| {
                    DnsUpstreamError::InvalidHttpResponse("invalid Content-Length".into())
                })?;
                content_length = Some(len);
            }
        }
    }

    let payload = if is_chunked {
        decode_chunked_body(body)?
    } else if let Some(expected_len) = content_length {
        if body.len() < expected_len {
            return Err(DnsUpstreamError::InvalidHttpResponse(format!(
                "truncated Content-Length body: expected {expected_len}, got {}",
                body.len()
            )));
        }
        body[..expected_len].to_vec()
    } else {
        body.to_vec()
    };

    if payload.len() < DNS_HEADER_LEN {
        return Err(DnsUpstreamError::UndersizedDnsPayload(payload.len()));
    }
    Ok(payload)
}

fn decode_chunked_body(body: &[u8]) -> Result<Vec<u8>, DnsUpstreamError> {
    let mut pos = 0usize;
    let mut out = Vec::new();

    loop {
        let rel_crlf = body[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| {
                DnsUpstreamError::InvalidHttpResponse("unterminated chunk size line".into())
            })?;
        let line = std::str::from_utf8(&body[pos..pos + rel_crlf]).map_err(|_| {
            DnsUpstreamError::InvalidHttpResponse("non-UTF8 chunk size line".into())
        })?;
        let hex_len = line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| DnsUpstreamError::InvalidHttpResponse("invalid chunk hex size".into()))?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            break;
        }

        let end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| DnsUpstreamError::InvalidHttpResponse("chunk size overflow".into()))?;
        let next = end
            .checked_add(2)
            .ok_or_else(|| DnsUpstreamError::InvalidHttpResponse("chunk size overflow".into()))?;
        if next > body.len() {
            return Err(DnsUpstreamError::InvalidHttpResponse(
                "truncated chunk payload".into(),
            ));
        }
        if out.len().saturating_add(chunk_len) > MAX_DOH_RESPONSE_BYTES {
            return Err(DnsUpstreamError::InvalidHttpResponse(
                "DoH chunked response exceeds size limit".into(),
            ));
        }
        out.extend_from_slice(&body[pos..end]);
        if &body[end..next] != b"\r\n" {
            return Err(DnsUpstreamError::InvalidHttpResponse(
                "missing CRLF after chunk payload".into(),
            ));
        }
        pos = next;
    }

    Ok(out)
}

/// Frames a DNS wire query for DNS-over-TLS / DNS-over-TCP (2-byte big-endian length prefix).
pub fn build_dot_frame(wire_query: &[u8]) -> Vec<u8> {
    let clamped_len = wire_query.len().min(MAX_DNS_TCP_MSG_LEN);
    let mut frame = BytesMut::with_capacity(2 + clamped_len);
    frame.put_u16(clamped_len as u16);
    frame.put_slice(&wire_query[..clamped_len]);
    frame.to_vec()
}

/// Parses a single length-prefixed DoT frame from a byte slice, returning `(payload, bytes_consumed)`.
pub fn parse_dot_frame(buf: &[u8]) -> Result<(Vec<u8>, usize), DnsUpstreamError> {
    if buf.len() < 2 {
        return Err(DnsUpstreamError::InvalidDotFrame(
            "buffer shorter than 2-byte length prefix".into(),
        ));
    }
    let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if msg_len < DNS_HEADER_LEN {
        return Err(DnsUpstreamError::UndersizedDnsPayload(msg_len));
    }
    if buf.len() < 2 + msg_len {
        return Err(DnsUpstreamError::InvalidDotFrame(format!(
            "truncated DoT frame: expected {msg_len} bytes, got {}",
            buf.len() - 2
        )));
    }
    Ok((buf[2..2 + msg_len].to_vec(), 2 + msg_len))
}

/// Reads a single 2-byte length-prefixed DoT DNS message from an async reader.
pub async fn read_dot_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, DnsUpstreamError> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len < DNS_HEADER_LEN {
        return Err(DnsUpstreamError::UndersizedDnsPayload(msg_len));
    }
    let mut payload = vec![0u8; msg_len];
    reader.read_exact(&mut payload).await?;
    Ok(payload)
}

/// Abstract encrypted DNS transport allowing deterministic loopback mocks in tests.
pub trait DnsTransport: Send + Sync {
    /// Sends `wire_query` across `upstreams` in order, returning the first valid DNS response.
    fn query<'a>(
        &'a self,
        wire_query: &'a [u8],
        upstreams: &'a [DnsUpstreamKind],
        timeout: Duration,
    ) -> DnsFuture<'a, Result<Vec<u8>, DnsUpstreamError>>;
}

/// Production TLS 1.2/1.3 DoH and DoT client backed by `tokio-rustls`, `webpki-roots`, and `ring`.
#[derive(Clone)]
pub struct TlsDnsClient {
    doh_connector: TlsConnector,
    dot_connector: TlsConnector,
}

impl TlsDnsClient {
    /// Constructs a new TLS DNS client using WebPKI root certificates and the `ring` provider.
    pub fn new() -> Result<Self, DnsUpstreamError> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let roots = Arc::new(roots);
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let mut doh_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| DnsUpstreamError::TlsConfig(e.to_string()))?
            .with_root_certificates(Arc::clone(&roots))
            .with_no_client_auth();
        doh_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let dot_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| DnsUpstreamError::TlsConfig(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            doh_connector: TlsConnector::from(Arc::new(doh_cfg)),
            dot_connector: TlsConnector::from(Arc::new(dot_cfg)),
        })
    }

    async fn query_single(
        &self,
        upstream: &DnsUpstreamKind,
        wire_query: &[u8],
    ) -> Result<Vec<u8>, DnsUpstreamError> {
        match upstream {
            DnsUpstreamKind::Doh {
                connect_addr,
                port,
                path,
                server_name,
                ..
            } => {
                let tcp = connect_upstream_tcp(connect_addr, *port).await?;
                let sni = ServerName::try_from(server_name.clone())
                    .map_err(|_| DnsUpstreamError::InvalidServerName(server_name.clone()))?;
                let mut tls = self.doh_connector.connect(sni, tcp).await?;

                let req = build_doh_http_request(server_name, path, wire_query);
                tls.write_all(&req).await?;
                tls.flush().await?;

                let mut raw = Vec::with_capacity(2048);
                let mut chunk = [0u8; 4096];
                loop {
                    let n = match tls.read(&mut chunk).await {
                        Ok(n) => n,
                        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => break,
                        Err(err) => return Err(err.into()),
                    };
                    if n == 0 {
                        break;
                    }
                    if raw.len().saturating_add(n) > MAX_DOH_RESPONSE_BYTES {
                        return Err(DnsUpstreamError::InvalidHttpResponse(
                            "DoH response exceeds size limit".into(),
                        ));
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hdr_lower =
                            String::from_utf8_lossy(&raw[..hdr_end]).to_ascii_lowercase();
                        let explicit_framing = hdr_lower.contains("content-length:")
                            || hdr_lower.contains("transfer-encoding:");
                        if explicit_framing && parse_doh_http_response(&raw).is_ok() {
                            break;
                        }
                    }
                }
                parse_doh_http_response(&raw)
            }
            DnsUpstreamKind::Dot {
                connect_addr,
                port,
                server_name,
                ..
            } => {
                let tcp = connect_upstream_tcp(connect_addr, *port).await?;
                let sni = ServerName::try_from(server_name.clone())
                    .map_err(|_| DnsUpstreamError::InvalidServerName(server_name.clone()))?;
                let mut tls = self.dot_connector.connect(sni, tcp).await?;

                let frame = build_dot_frame(wire_query);
                tls.write_all(&frame).await?;
                tls.flush().await?;
                read_dot_frame(&mut tls).await
            }
        }
    }
}

async fn connect_upstream_tcp(connect_addr: &str, port: u16) -> Result<TcpStream, std::io::Error> {
    // Connect directly when configured with an IP literal so resolution never recurses into system DNS.
    if let Ok(ip) = connect_addr.parse::<IpAddr>() {
        return TcpStream::connect(SocketAddr::new(ip, port)).await;
    }
    TcpStream::connect((connect_addr, port)).await
}

impl DnsTransport for TlsDnsClient {
    fn query<'a>(
        &'a self,
        wire_query: &'a [u8],
        upstreams: &'a [DnsUpstreamKind],
        timeout: Duration,
    ) -> DnsFuture<'a, Result<Vec<u8>, DnsUpstreamError>> {
        Box::pin(async move {
            if upstreams.is_empty() {
                return Err(DnsUpstreamError::NoUpstreams);
            }

            let mut last_err = String::new();
            for upstream in upstreams {
                let attempt =
                    tokio::time::timeout(timeout, self.query_single(upstream, wire_query)).await;
                match attempt {
                    Ok(Ok(resp)) => return Ok(resp),
                    Ok(Err(err)) => {
                        last_err = format!("{}: {err}", upstream.name());
                    }
                    Err(_) => {
                        last_err = format!(
                            "{}: {}",
                            upstream.name(),
                            DnsUpstreamError::Timeout(timeout)
                        );
                    }
                }
            }

            Err(DnsUpstreamError::AllFailed(last_err))
        })
    }
}
