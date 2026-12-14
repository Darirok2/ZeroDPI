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
use super::net::{
    ProbePhase, classify_io_error_with_os, connect_tcp, connect_tcp_with_ipv6_check,
    is_likely_spoofed_dns_ip, resolve_addrs_classified, resolve_first_addr,
};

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

fn compute_throughput_kbps(
    bytes_read: usize,
    body_elapsed_ms: u64,
    require_64kb: bool,
    freeze_max_bytes: usize,
) -> Option<u32> {
    if bytes_read == 0 {
        return None;
    }
    if !require_64kb && bytes_read < freeze_max_bytes {
        return None;
    }
    let kbps = ((bytes_read as u64) * 8 / body_elapsed_ms.max(1)).min(u32::MAX as u64) as u32;
    Some(kbps)
}

fn classify_tcp_connect_failure(
    addrs: &[std::net::SocketAddr],
    err: &io::Error,
    target_bytes: usize,
    cfg: &ProbeConfig,
) -> (ProbeVerdict, String) {
    let v6_only = !addrs.is_empty() && addrs.iter().all(|a| a.is_ipv6());
    if v6_only {
        if matches!(
            err.kind(),
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
        ) {
            return (
                ProbeVerdict::BrokenIpv6,
                format!("tcp_v6_only:{:?}", err.kind()),
            );
        }
        if err.kind() == io::ErrorKind::TimedOut {
            return (
                classify_io_error_with_os(
                    ProbePhase::TcpConnect,
                    err.kind(),
                    err.raw_os_error(),
                    0,
                    target_bytes,
                    cfg.freeze_min_bytes,
                    cfg.freeze_max_bytes,
                ),
                "tcp_v6_only:TimedOut".to_string(),
            );
        }
    }
    let verdict = classify_io_error_with_os(
        ProbePhase::TcpConnect,
        err.kind(),
        err.raw_os_error(),
        0,
        target_bytes,
        cfg.freeze_min_bytes,
        cfg.freeze_max_bytes,
    );
    (verdict, format!("tcp:{:?}", err.kind()))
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
                throughput_kbps: None,
            };
        }
    };

    let addrs =
        match resolve_addrs_classified(host, port, connect_tmo, direct_if_index.is_some()).await {
            Ok(a) => a,
            Err(e) => {
                return SingleProbeSample {
                    verdict: classify_io_error_with_os(
                        ProbePhase::Dns,
                        e.kind(),
                        e.raw_os_error(),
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
                    throughput_kbps: None,
                };
            }
        };

    if let Some(spoofed) = addrs
        .iter()
        .find(|a| is_likely_spoofed_dns_ip(host, a.ip()))
    {
        return SingleProbeSample {
            verdict: ProbeVerdict::DnsSpoofed,
            latency_ms: elapsed_ms(start),
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some(format!("dns_spoofed:{}", spoofed.ip())),
            throughput_kbps: None,
        };
    }

    let outcome = match connect_tcp_with_ipv6_check(&addrs, connect_tmo, direct_if_index).await {
        Ok(o) => o,
        Err(e) => {
            let (verdict, error_code) =
                classify_tcp_connect_failure(&addrs, &e, cfg.min_bulk_bytes, cfg);
            return SingleProbeSample {
                verdict,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(error_code),
                throughput_kbps: None,
            };
        }
    };
    let broken_ipv6_fallback = outcome.broken_ipv6;
    let tcp = outcome.stream;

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
                error_code: if broken_ipv6_fallback {
                    Some("broken_ipv6_fallback".to_string())
                } else {
                    None
                },
                throughput_kbps: None,
            }
        }
        Ok(Err(e)) => {
            let verdict = if is_tls_version_unsupported(&e) {
                ProbeVerdict::ProtocolUnsupported
            } else {
                classify_io_error_with_os(
                    ProbePhase::TlsHandshake,
                    e.kind(),
                    e.raw_os_error(),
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
                throughput_kbps: None,
            }
        }
        Err(_) => SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: elapsed_ms(start),
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some("tls:timeout".to_string()),
            throughput_kbps: None,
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
                throughput_kbps: None,
            };
        }
    };

    let addrs =
        match resolve_addrs_classified(host, port, connect_tmo, direct_if_index.is_some()).await {
            Ok(a) => a,
            Err(e) => {
                return SingleProbeSample {
                    verdict: classify_io_error_with_os(
                        ProbePhase::Dns,
                        e.kind(),
                        e.raw_os_error(),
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
                    throughput_kbps: None,
                };
            }
        };

    if let Some(spoofed) = addrs
        .iter()
        .find(|a| is_likely_spoofed_dns_ip(host, a.ip()))
    {
        return SingleProbeSample {
            verdict: ProbeVerdict::DnsSpoofed,
            latency_ms: elapsed_ms(start),
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some(format!("dns_spoofed:{}", spoofed.ip())),
            throughput_kbps: None,
        };
    }

    let outcome = match connect_tcp_with_ipv6_check(&addrs, connect_tmo, direct_if_index).await {
        Ok(o) => o,
        Err(e) => {
            let (verdict, error_code) = classify_tcp_connect_failure(&addrs, &e, target_bytes, cfg);
            return SingleProbeSample {
                verdict,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(error_code),
                throughput_kbps: None,
            };
        }
    };
    let broken_ipv6_fallback = outcome.broken_ipv6;
    let tcp = outcome.stream;

    let connector = TlsConnector::from(clients.h2_or_11.clone());
    let tls_stream = match timeout(tls_tmo, connector.connect(sni, tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return SingleProbeSample {
                verdict: classify_io_error_with_os(
                    ProbePhase::TlsHandshake,
                    e.kind(),
                    e.raw_os_error(),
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
                throughput_kbps: None,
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
                throughput_kbps: None,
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
            broken_ipv6_fallback,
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
            broken_ipv6_fallback,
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
    broken_ipv6_fallback: bool,
) -> SingleProbeSample {
    let ok_err_code = if broken_ipv6_fallback {
        Some("broken_ipv6_fallback".to_string())
    } else {
        None
    };

    let hs = match timeout(read_tmo, h2::client::handshake(tls_stream)).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            let io_err = e.get_io();
            let kind = io_err.map_or(io::ErrorKind::ConnectionReset, io::Error::kind);
            let raw_os = io_err.and_then(io::Error::raw_os_error);
            return SingleProbeSample {
                verdict: classify_io_error_with_os(
                    ProbePhase::HttpBodyRead,
                    kind,
                    raw_os,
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
                throughput_kbps: None,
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
                throughput_kbps: None,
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
                throughput_kbps: None,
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
                throughput_kbps: None,
            };
        }
    };

    let resp = match timeout(read_tmo, resp_fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            driver.abort();
            let io_err = e.get_io();
            let kind = io_err.map_or(io::ErrorKind::ConnectionReset, io::Error::kind);
            let raw_os = io_err.and_then(io::Error::raw_os_error);
            return SingleProbeSample {
                verdict: classify_io_error_with_os(
                    ProbePhase::HttpBodyRead,
                    kind,
                    raw_os,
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
                throughput_kbps: None,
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
                throughput_kbps: None,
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
            error_code: ok_err_code,
            throughput_kbps: None,
        };
    }
    let mut body = resp.into_body();
    let mut total_bytes = 0usize;
    let body_start = Instant::now();
    let deadline = body_start + read_tmo;

    loop {
        if require_64kb && total_bytes >= cfg.min_bulk_bytes {
            driver.abort();
            let throughput_kbps = compute_throughput_kbps(
                total_bytes,
                elapsed_ms(body_start),
                require_64kb,
                cfg.freeze_max_bytes,
            );
            return SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: elapsed_ms(start),
                bytes_read: total_bytes,
                http_status: Some(status_code.as_u16()),
                alpn,
                error_code: ok_err_code,
                throughput_kbps,
            };
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            driver.abort();
            let verdict = classify_io_error_with_os(
                ProbePhase::HttpBodyRead,
                io::ErrorKind::TimedOut,
                None,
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
                throughput_kbps: None,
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
                let io_err = e.get_io();
                let kind = io_err.map_or(io::ErrorKind::ConnectionReset, io::Error::kind);
                let raw_os = io_err.and_then(io::Error::raw_os_error);
                let verdict = classify_io_error_with_os(
                    ProbePhase::HttpBodyRead,
                    kind,
                    raw_os,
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
                    throughput_kbps: None,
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
                let throughput_kbps = if ok_clean {
                    compute_throughput_kbps(
                        total_bytes,
                        elapsed_ms(body_start),
                        require_64kb,
                        cfg.freeze_max_bytes,
                    )
                } else {
                    None
                };
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status: Some(status_code.as_u16()),
                    alpn,
                    error_code: if ok_clean { ok_err_code } else { None },
                    throughput_kbps,
                };
            }
            Err(_) => {
                driver.abort();
                let verdict = classify_io_error_with_os(
                    ProbePhase::HttpBodyRead,
                    io::ErrorKind::TimedOut,
                    None,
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
                    throughput_kbps: None,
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
    broken_ipv6_fallback: bool,
) -> SingleProbeSample {
    let ok_err_code = if broken_ipv6_fallback {
        Some("broken_ipv6_fallback".to_string())
    } else {
        None
    };

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZeroDPI-Probe/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    let req_start = Instant::now();
    match timeout(read_tmo, tls_stream.write_all(req.as_bytes())).await {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            let verdict = classify_io_error_with_os(
                ProbePhase::HttpBodyRead,
                e.kind(),
                e.raw_os_error(),
                0,
                target_bytes,
                cfg.freeze_min_bytes,
                cfg.freeze_max_bytes,
            );
            return SingleProbeSample {
                verdict,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some(format!("h1_write:{:?}", e.kind())),
                throughput_kbps: None,
            };
        }
        Err(_) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::DpiTlsTimeout,
                latency_ms: elapsed_ms(start),
                bytes_read: 0,
                http_status: None,
                alpn,
                error_code: Some("h1_write_timeout".to_string()),
                throughput_kbps: None,
            };
        }
    }

    let mut total_bytes = 0usize;
    let mut header_buf = Vec::with_capacity(2048);
    let mut headers_done = false;
    let mut http_status: Option<u16> = None;
    let mut buf = [0u8; 16384];
    let mut body_start: Option<Instant> = None;
    let deadline = Instant::now() + read_tmo;

    loop {
        if require_64kb && headers_done && total_bytes >= cfg.min_bulk_bytes {
            let body_ms = elapsed_ms(body_start.unwrap_or(req_start));
            let throughput_kbps =
                compute_throughput_kbps(total_bytes, body_ms, require_64kb, cfg.freeze_max_bytes);
            return SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: elapsed_ms(start),
                bytes_read: total_bytes,
                http_status,
                alpn,
                error_code: ok_err_code,
                throughput_kbps,
            };
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let verdict = classify_io_error_with_os(
                ProbePhase::HttpBodyRead,
                io::ErrorKind::TimedOut,
                None,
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
                throughput_kbps: None,
            };
        }

        match timeout(remaining, tls_stream.read(&mut buf)).await {
            Ok(Ok(0)) => {
                let verdict = if http_status.is_some() {
                    ProbeVerdict::Ok
                } else {
                    classify_io_error_with_os(
                        ProbePhase::HttpBodyRead,
                        io::ErrorKind::UnexpectedEof,
                        None,
                        total_bytes,
                        target_bytes,
                        cfg.freeze_min_bytes,
                        cfg.freeze_max_bytes,
                    )
                };
                let throughput_kbps = if verdict.is_ok() {
                    let body_ms = elapsed_ms(body_start.unwrap_or(req_start));
                    compute_throughput_kbps(
                        total_bytes,
                        body_ms,
                        require_64kb,
                        cfg.freeze_max_bytes,
                    )
                } else {
                    None
                };
                return SingleProbeSample {
                    verdict,
                    latency_ms: elapsed_ms(start),
                    bytes_read: total_bytes,
                    http_status,
                    alpn,
                    error_code: if verdict.is_ok() { ok_err_code } else { None },
                    throughput_kbps,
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
                        body_start = Some(if total_bytes > 0 {
                            req_start
                        } else {
                            Instant::now()
                        });
                        if !require_64kb && http_status.is_some_and(is_no_body_http_status) {
                            return SingleProbeSample {
                                verdict: ProbeVerdict::Ok,
                                latency_ms: elapsed_ms(start),
                                bytes_read: total_bytes,
                                http_status,
                                alpn,
                                error_code: ok_err_code,
                                throughput_kbps: None,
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
                            throughput_kbps: None,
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
                    let body_ms = elapsed_ms(body_start.unwrap_or(req_start));
                    let throughput_kbps = compute_throughput_kbps(
                        total_bytes,
                        body_ms,
                        require_64kb,
                        cfg.freeze_max_bytes,
                    );
                    return SingleProbeSample {
                        verdict: ProbeVerdict::Ok,
                        latency_ms: elapsed_ms(start),
                        bytes_read: total_bytes,
                        http_status,
                        alpn,
                        error_code: ok_err_code,
                        throughput_kbps,
                    };
                }
                let verdict = classify_io_error_with_os(
                    ProbePhase::HttpBodyRead,
                    e.kind(),
                    e.raw_os_error(),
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
                    throughput_kbps: None,
                };
            }
            Err(_) => {
                let verdict = classify_io_error_with_os(
                    ProbePhase::HttpBodyRead,
                    io::ErrorKind::TimedOut,
                    None,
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
                    throughput_kbps: None,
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
        let step = if host_len > 0 {
            host_len
        } else {
            rest.chars().next().map_or(1, char::len_utf8)
        };
        search_from = host_start + step;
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

    #[test]
    fn extract_googlevideo_handles_multibyte_utf8_and_replacement_chars() {
        let html = "тест https://\u{FFFD}.googlevideo.com https://кириллица.googlevideo.com https://rr1---sn-test.googlevideo.com/videoplayback";
        let hosts = super::extract_googlevideo_hosts_from_html(html, 4);
        assert_eq!(hosts, vec!["rr1---sn-test.googlevideo.com"]);
    }
}
