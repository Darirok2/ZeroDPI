use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, StatusCode};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::config::ProbeConfig;

use super::model::{ProbeVerdict, SingleProbeSample};
use super::net::{ProbePhase, classify_io_error, connect_tcp, resolve_first_addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsVersionChoice {
    Tls12,
    Tls13,
}

#[derive(Clone)]
pub struct TlsClients {
    pub tls12: Arc<ClientConfig>,
    pub tls13: Arc<ClientConfig>,
    pub h2_or_11: Arc<ClientConfig>,
    pub quic_h3: Arc<ClientConfig>,
}

impl TlsClients {
    pub fn build() -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let roots = Arc::new(root_store);
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());

        let mut tls12 = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("valid TLS 1.2 config")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        tls12.alpn_protocols = vec![b"http/1.1".to_vec()];

        let mut tls13 = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("valid TLS 1.3 config")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        tls13.alpn_protocols = vec![b"http/1.1".to_vec()];

        let mut h2_or_11 = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .expect("valid TLS 1.2/1.3 config")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        h2_or_11.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let mut quic_h3 = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("valid QUIC TLS 1.3 config")
            .with_root_certificates(roots)
            .with_no_client_auth();
        quic_h3.alpn_protocols = vec![b"h3".to_vec()];

        Self {
            tls12: Arc::new(tls12),
            tls13: Arc::new(tls13),
            h2_or_11: Arc::new(h2_or_11),
            quic_h3: Arc::new(quic_h3),
        }
    }
}

fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    ServerName::try_from(host.to_string()).map_err(|_| "invalid_sni_host".to_string())
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

pub async fn probe_tls_handshake(
    host: &str,
    port: u16,
    version: TlsVersionChoice,
    clients: &TlsClients,
    cfg: &ProbeConfig,
    direct_if_index: Option<u32>,
) -> SingleProbeSample {
    let start = Instant::now();
    let connect_tmo = Duration::from_millis(cfg.connect_timeout_ms);
    let tls_tmo = Duration::from_millis(cfg.tls_timeout_ms);

    let sni = match server_name(host) {
        Ok(s) => s,
        Err(code) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::OtherError,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(code),
            };
        }
    };

    let addr = match resolve_first_addr(host, port, connect_tmo, direct_if_index.is_some()).await {
        Ok(a) => a,
        Err(e) => {
            return SingleProbeSample {
                verdict: classify_io_error(
                    ProbePhase::Dns,
                    e.kind(),
                    0,
                    cfg.min_bulk_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("dns:{:?}", e.kind())),
            };
        }
    };

    let tcp = match connect_tcp(addr, connect_tmo, direct_if_index).await {
        Ok(s) => s,
        Err(e) => {
            return SingleProbeSample {
                verdict: classify_io_error(
                    ProbePhase::TcpConnect,
                    e.kind(),
                    0,
                    cfg.min_bulk_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("tcp:{:?}", e.kind())),
            };
        }
    };

    let tls_cfg = match version {
        TlsVersionChoice::Tls12 => clients.tls12.clone(),
        TlsVersionChoice::Tls13 => clients.tls13.clone(),
    };
    let connector = TlsConnector::from(tls_cfg);

    match timeout(tls_tmo, connector.connect(sni, tcp)).await {
        Ok(Ok(tls_stream)) => {
            let alpn = tls_stream
                .get_ref()
                .1
                .alpn_protocol()
                .map(|b| String::from_utf8_lossy(b).into_owned());
            SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: None,
            }
        }
        Ok(Err(e)) => {
            let verdict = if is_tls_version_unsupported(&e) {
                ProbeVerdict::ProtocolUnsupported
            } else {
                classify_io_error(
                    ProbePhase::TlsHandshake,
                    e.kind(),
                    0,
                    cfg.min_bulk_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                )
            };
            SingleProbeSample {
                verdict,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("tls:{:?}", e.kind())),
            }
        }
        Err(_) => SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: elapsed_ms(start),
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some("tls:timeout".to_string()),
        },
    }
}

fn is_tls_version_unsupported(e: &io::Error) -> bool {
    let msg = e.to_string().to_lowercase();
    msg.contains("protocolversion") || msg.contains("inappropriate") || msg.contains("unsupported")
}

pub async fn probe_http2_bulk(
    host: &str,
    port: u16,
    path: &str,
    require_64kb: bool,
    clients: &TlsClients,
    cfg: &ProbeConfig,
    direct_if_index: Option<u32>,
) -> SingleProbeSample {
    let start = Instant::now();
    let connect_tmo = Duration::from_millis(cfg.connect_timeout_ms);
    let tls_tmo = Duration::from_millis(cfg.tls_timeout_ms);
    let read_tmo = Duration::from_millis(cfg.read_timeout_ms);
    let target_bytes = if require_64kb { cfg.min_bulk_bytes } else { 1 };

    let sni = match server_name(host) {
        Ok(s) => s,
        Err(code) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::OtherError,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(code),
            };
        }
    };

    let addr = match resolve_first_addr(host, port, connect_tmo, direct_if_index.is_some()).await {
        Ok(a) => a,
        Err(e) => {
            return SingleProbeSample {
                verdict: classify_io_error(
                    ProbePhase::Dns,
                    e.kind(),
                    0,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("dns:{:?}", e.kind())),
            };
        }
    };

    let tcp = match connect_tcp(addr, connect_tmo, direct_if_index).await {
        Ok(s) => s,
        Err(e) => {
            return SingleProbeSample {
                verdict: classify_io_error(
                    ProbePhase::TcpConnect,
                    e.kind(),
                    0,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("tcp:{:?}", e.kind())),
            };
        }
    };

    let connector = TlsConnector::from(clients.h2_or_11.clone());
    let tls_stream = match timeout(tls_tmo, connector.connect(sni, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return SingleProbeSample {
                verdict: classify_io_error(
                    ProbePhase::TlsHandshake,
                    e.kind(),
                    0,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("tls:{:?}", e.kind())),
            };
        }
        Err(_) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::DpiTlsTimeout,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some("tls:timeout".to_string()),
            };
        }
    };

    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned());

    if alpn.as_deref() == Some("h2") {
        read_via_h2(
            tls_stream,
            host,
            path,
            require_64kb,
            target_bytes,
            read_tmo,
            cfg,
            start,
            alpn,
        )
        .await
    } else {
        read_via_http11(
            tls_stream,
            host,
            path,
            require_64kb,
            target_bytes,
            read_tmo,
            cfg,
            start,
            alpn,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_via_h2(
    tls_stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    host: &str,
    path: &str,
    require_64kb: bool,
    target_bytes: usize,
    read_tmo: Duration,
    cfg: &ProbeConfig,
    start: Instant,
    alpn: Option<String>,
) -> SingleProbeSample {
    let hs = match timeout(read_tmo, h2::client::handshake(tls_stream)).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            let kind = if e.is_io() {
                e.get_io()
                    .map_or(io::ErrorKind::ConnectionReset, io::Error::kind)
            } else {
                io::ErrorKind::ConnectionReset
            };
            return SingleProbeSample {
                verdict: classify_io_error(
                    ProbePhase::HttpBodyRead,
                    kind,
                    0,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some("h2_handshake".to_string()),
            };
        }
        Err(_) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::DpiTlsTimeout,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some("h2_handshake_timeout".to_string()),
            };
        }
    };

    let (mut client, h2_conn) = hs;
    let driver = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let uri = format!("https://{host}{path}");
    let req = match Request::builder()
        .method("GET")
        .uri(uri)
        .header("user-agent", "ZeroDPI-Probe/0.1")
        .header("accept", "*/*")
        .header("accept-encoding", "identity")
        .body(())
    {
        Ok(r) => r,
        Err(_) => {
            driver.abort();
            return SingleProbeSample {
                verdict: ProbeVerdict::OtherError,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some("invalid_uri".to_string()),
            };
        }
    };

    let (resp_fut, _send_stream) = match client.send_request(req, true) {
        Ok(pair) => pair,
        Err(_) => {
            driver.abort();
            return SingleProbeSample {
                verdict: ProbeVerdict::DpiRst,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some("h2_send_failed".to_string()),
            };
        }
    };

    let resp = match timeout(read_tmo, resp_fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            driver.abort();
            let kind = e
                .get_io()
                .map_or(io::ErrorKind::ConnectionReset, io::Error::kind);
            return SingleProbeSample {
                verdict: classify_io_error(
                    ProbePhase::HttpBodyRead,
                    kind,
                    0,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some("h2_headers_err".to_string()),
            };
        }
        Err(_) => {
            driver.abort();
            return SingleProbeSample {
                verdict: ProbeVerdict::DpiTlsTimeout,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some("h2_headers_timeout".to_string()),
            };
        }
    };

    let status_code = resp.status();
    if !require_64kb && is_no_body_http_status(status_code.as_u16()) {
        driver.abort();
        return SingleProbeSample {
            verdict: ProbeVerdict::Ok,
            latency_ms: elapsed_ms(start),
            bytes_read: 0,
            http_status: Some(status_code.as_u16()),
            alpn,
            error_code: None,
        };
    }
    let mut body = resp.into_body();
    let mut total_bytes = 0usize;
    let deadline = Instant::now() + read_tmo;

    loop {
        if require_64kb && total_bytes >= cfg.min_bulk_bytes {
            driver.abort();
            return SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: elapsed_ms(start),
                bytes_read: total_bytes,
                http_status: Some(status_code.as_u16()),
                alpn,
                error_code: None,
            };
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            driver.abort();
            let verdict = classify_io_error(
                ProbePhase::HttpBodyRead,
                io::ErrorKind::TimedOut,
                total_bytes,
                target_bytes,
                cfg.freeze_min_bytes,
                cfg.freeze_max_bytes,
            );
            return SingleProbeSample {
                verdict,
                latency_ms: elapsed_ms(start),
                bytes_read: total_bytes,
                http_status: Some(status_code.as_u16()),
                alpn,
                error_code: Some("h2_body_timeout".to_string()),
            };
        }

        match timeout(remaining, body.data()).await {
            Ok(Some(Ok(chunk))) => {
                let len = chunk.len();
                total_bytes += len;
                let _ = body.flow_control().release_capacity(len);
            }
            Ok(Some(Err(e))) => {
                driver.abort();
                let kind = e
                    .get_io()
                    .map_or(io::ErrorKind::ConnectionReset, io::Error::kind);
                let verdict = classify_io_error(
                    ProbePhase::HttpBodyRead,
                    kind,
                    total_bytes,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                );
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status: Some(status_code.as_u16()),
                    alpn,
                    error_code: Some("h2_body_err".to_string()),
                };
            }
            Ok(None) => {
                driver.abort();
                let ok_clean = is_acceptable_http_status(status_code)
                    && (!require_64kb || total_bytes >= cfg.min_bulk_bytes || total_bytes > 0);
                // If bulk_64kb was explicitly expected on a large payload target (e.g. >1KB)
                // and server cleanly sent END_STREAM, it's still reachable (not DPI freeze).
                let verdict = if ok_clean {
                    ProbeVerdict::Ok
                } else {
                    ProbeVerdict::OtherError
                };
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status: Some(status_code.as_u16()),
                    alpn,
                    error_code: None,
                };
            }
            Err(_) => {
                driver.abort();
                let verdict = classify_io_error(
                    ProbePhase::HttpBodyRead,
                    io::ErrorKind::TimedOut,
                    total_bytes,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                );
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status: Some(status_code.as_u16()),
                    alpn,
                    error_code: Some("h2_body_timeout".to_string()),
                };
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_via_http11(
    mut tls_stream: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
    host: &str,
    path: &str,
    require_64kb: bool,
    target_bytes: usize,
    read_tmo: Duration,
    cfg: &ProbeConfig,
    start: Instant,
    alpn: Option<String>,
) -> SingleProbeSample {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZeroDPI-Probe/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    if let Err(e) = timeout(read_tmo, tls_stream.write_all(req.as_bytes())).await {
        let _ = e;
        return SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: elapsed_ms(start),
            bytes_read: 0,
            http_status: None,
            alpn,
            error_code: Some("h1_write_timeout".to_string()),
        };
    }

    let mut total_bytes = 0usize;
    let mut header_buf = Vec::with_capacity(2048);
    let mut headers_done = false;
    let mut http_status: Option<u16> = None;
    let mut buf = [0u8; 16384];
    let deadline = Instant::now() + read_tmo;

    loop {
        if require_64kb && headers_done && total_bytes >= cfg.min_bulk_bytes {
            return SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: elapsed_ms(start),
                bytes_read: total_bytes,
                http_status,
                alpn,
                error_code: None,
            };
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let verdict = classify_io_error(
                ProbePhase::HttpBodyRead,
                io::ErrorKind::TimedOut,
                total_bytes,
                target_bytes,
                cfg.freeze_min_bytes,
                cfg.freeze_max_bytes,
            );
            return SingleProbeSample {
                verdict,
                latency_ms: elapsed_ms(start),
                bytes_read: total_bytes,
                http_status,
                alpn,
                error_code: Some("h1_read_timeout".to_string()),
            };
        }

        match timeout(remaining, tls_stream.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let verdict = if http_status.is_some() {
                    ProbeVerdict::Ok
                } else {
                    classify_io_error(
                        ProbePhase::HttpBodyRead,
                        io::ErrorKind::UnexpectedEof,
                        total_bytes,
                        target_bytes,
                        cfg.freeze_min_bytes,
                        cfg.freeze_max_bytes,
                    )
                };
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status,
                    alpn,
                    error_code: None,
                };
            }
            Ok(Ok(n)) => {
                let slice = &buf[..n];
                if !headers_done {
                    header_buf.extend_from_slice(slice);
                    if let Some(pos) = find_header_end(&header_buf) {
                        headers_done = true;
                        http_status = parse_http11_status(&header_buf[..pos]);
                        total_bytes += header_buf.len().saturating_sub(pos + 4);
                        header_buf.clear();
                        if !require_64kb && http_status.is_some_and(is_no_body_http_status) {
                            return SingleProbeSample {
                                verdict: ProbeVerdict::Ok,
                                latency_ms: elapsed_ms(start),
                                bytes_read: total_bytes,
                                http_status,
                                alpn,
                                error_code: None,
                            };
                        }
                    } else if header_buf.len() > 32768 {
                        return SingleProbeSample {
                            verdict: ProbeVerdict::OtherError,
                            latency_ms: elapsed_ms(start),
                            bytes_read: 0,
                            http_status: None,
                            alpn,
                            error_code: Some("h1_headers_too_large".to_string()),
                        };
                    }
                } else {
                    total_bytes += n;
                }
            }
            Ok(Err(e)) => {
                if headers_done
                    && http_status.is_some()
                    && !require_64kb
                    && matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    )
                {
                    return SingleProbeSample {
                        verdict: ProbeVerdict::Ok,
                        latency_ms: elapsed_ms(start),
                        bytes_read: total_bytes,
                        http_status,
                        alpn,
                        error_code: None,
                    };
                }
                let verdict = classify_io_error(
                    ProbePhase::HttpBodyRead,
                    e.kind(),
                    total_bytes,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                );
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status,
                    alpn,
                    error_code: Some(format!("h1:{:?}", e.kind())),
                };
            }
            Err(_) => {
                let verdict = classify_io_error(
                    ProbePhase::HttpBodyRead,
                    io::ErrorKind::TimedOut,
                    total_bytes,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                );
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status,
                    alpn,
                    error_code: Some("h1_read_timeout".to_string()),
                };
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    Bytes::from_static(b"\r\n\r\n");
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http11_status(header_bytes: &[u8]) -> Option<u16> {
    let first_line = header_bytes.split(|&b| b == b'\n').next()?;
    let line = std::str::from_utf8(first_line).ok()?;
    let code_str = line.split_whitespace().nth(1)?;
    code_str.parse::<u16>().ok()
}

fn is_acceptable_http_status(status: StatusCode) -> bool {
    let code = status.as_u16();
    (100..600).contains(&code)
}

fn is_no_body_http_status(code: u16) -> bool {
    matches!(code, 204 | 304)
}

/// Extracts unique ISP-assigned `rr*---sn-*.googlevideo.com` media hosts from YouTube watch HTML.
pub fn extract_googlevideo_hosts_from_html(html: &str, max_hosts: usize) -> Vec<String> {
    if max_hosts == 0 || html.is_empty() {
        return Vec::new();
    }
    let normalized = html.replace("\\/", "/");
    let mut hosts: Vec<String> = Vec::with_capacity(max_hosts);
    let mut search_from = 0usize;

    while hosts.len() < max_hosts {
        let Some(rel) = normalized[search_from..].find("https://") else {
            break;
        };
        let host_start = search_from + rel + "https://".len();
        let rest = &normalized[host_start..];
        let host_len = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '.')
            .unwrap_or(rest.len());
        let host = &rest[..host_len];
        if host.starts_with("rr")
            && host.ends_with(".googlevideo.com")
            && host.len() > "rr.googlevideo.com".len()
            && !hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
        {
            hosts.push(host.to_ascii_lowercase());
        }
        search_from = host_start + host_len.max(1);
        if search_from >= normalized.len() {
            break;
        }
    }

    hosts
}

/// Fetches a lightweight YouTube watch page once (<=3.5s) to discover up to 2 local GGC video
/// CDN hosts assigned to the user's ISP, returning `Vec::new()` gracefully on any error.
pub async fn discover_local_youtube_ggc_targets(
    app_cfg: &crate::config::AppConfig,
    audit: Option<&crate::logging::AuditLogger>,
) -> Vec<crate::config::TargetSpec> {
    let direct_if_index = match app_cfg.probe.interface {
        crate::config::InterfaceMode::System => None,
        crate::config::InterfaceMode::Direct => app_cfg.probe.direct_if_index,
    };

    let fetch_fut = async {
        let clients = TlsClients::build();
        let sni = server_name("www.youtube.com").ok()?;
        let addr = resolve_first_addr(
            "www.youtube.com",
            443,
            Duration::from_millis(2000),
            direct_if_index.is_some(),
        )
        .await
        .ok()?;
        let tcp = connect_tcp(addr, Duration::from_millis(2000), direct_if_index)
            .await
            .ok()?;
        let connector = TlsConnector::from(clients.tls13);
        let mut tls = connector.connect(sni, tcp).await.ok()?;

        let req = b"GET /watch?v=jNQXAC9IVRw HTTP/1.1\r\nHost: www.youtube.com\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n";
        tls.write_all(req).await.ok()?;

        let mut buf = [0u8; 16384];
        let mut collected = Vec::<u8>::with_capacity(262_144);
        let mut found = Vec::new();
        while collected.len() < 1_572_864 {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    collected.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&collected);
                    found = extract_googlevideo_hosts_from_html(&text, 2);
                    if found.len() >= 2 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Some(found)
    };

    let hosts = match timeout(Duration::from_millis(3500), fetch_fut).await {
        Ok(Some(h)) => h,
        _ => return Vec::new(),
    };

    if !hosts.is_empty()
        && let Some(log) = audit
    {
        log.info(
            "probe",
            &format!("ggc_discovered hosts={}", hosts.join(",")),
        );
    }

    hosts
        .into_iter()
        .enumerate()
        .map(|(idx, host)| crate::config::TargetSpec {
            name: format!("YouTube Local GGC #{}", idx + 1),
            host,
            port: 443,
            path: "/generate_204".to_string(),
            weight: 2.0,
            tls12: true,
            tls13: true,
            http2: true,
            bulk_64kb: false,
            quic: true,
            discord_udp: false,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::is_no_body_http_status;

    #[test]
    fn no_body_http_statuses_recognized() {
        assert!(is_no_body_http_status(204));
        assert!(is_no_body_http_status(304));
        assert!(!is_no_body_http_status(200));
        assert!(!is_no_body_http_status(404));
    }
}
