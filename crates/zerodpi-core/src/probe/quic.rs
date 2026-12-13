use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, Endpoint, EndpointConfig, TokioRuntime};
use tokio::time::timeout;

use crate::config::ProbeConfig;

use super::model::{ProbeVerdict, SingleProbeSample};
use super::net::{
    ProbePhase, bind_udp, classify_io_error, is_likely_spoofed_dns_ip, resolve_first_addr,
};
use super::tls_http::TlsClients;

pub async fn probe_quic(
    host: &str,
    port: u16,
    clients: &TlsClients,
    cfg: &ProbeConfig,
    direct_if_index: Option<u32>,
) -> SingleProbeSample {
    let start = Instant::now();
    let connect_tmo = Duration::from_millis(cfg.connect_timeout_ms);
    let quic_tmo = Duration::from_millis(cfg.quic_timeout_ms);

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
                latency_ms: start.elapsed().as_millis() as u64,
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("dns:{:?}", e.kind())),
                throughput_kbps: None,
            };
        }
    };

    if is_likely_spoofed_dns_ip(host, addr.ip()) {
        return SingleProbeSample {
            verdict: ProbeVerdict::DnsSpoofed,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some(format!("dns_spoofed:{}", addr.ip())),
            throughput_kbps: None,
        };
    }

    let udp = match bind_udp(addr.is_ipv6(), direct_if_index) {
        Ok(s) => s,
        Err(e) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::OtherError,
                latency_ms: start.elapsed().as_millis() as u64,
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("udp_bind:{:?}", e.kind())),
                throughput_kbps: None,
            };
        }
    };

    let quic_crypto = match QuicClientConfig::try_from(clients.quic_h3.clone()) {
        Ok(c) => c,
        Err(_) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::OtherError,
                latency_ms: start.elapsed().as_millis() as u64,
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some("quic_crypto_init".to_string()),
                throughput_kbps: None,
            };
        }
    };

    let mut endpoint =
        match Endpoint::new(EndpointConfig::default(), None, udp, Arc::new(TokioRuntime)) {
            Ok(ep) => ep,
            Err(e) => {
                return SingleProbeSample {
                    verdict: ProbeVerdict::OtherError,
                    latency_ms: start.elapsed().as_millis() as u64,
                    bytes_read: 0,
                    http_status: None,
                    alpn: None,
                    error_code: Some(format!("quic_ep:{:?}", e.kind())),
                    throughput_kbps: None,
                };
            }
        };

    endpoint.set_default_client_config(QuinnClientConfig::new(Arc::new(quic_crypto)));

    let connecting = match endpoint.connect(addr, host) {
        Ok(c) => c,
        Err(e) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::OtherError,
                latency_ms: start.elapsed().as_millis() as u64,
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("quic_start:{e}")),
                throughput_kbps: None,
            };
        }
    };

    let res = match timeout(quic_tmo, connecting).await {
        Ok(Ok(conn)) => {
            conn.close(0u32.into(), b"probe_done");
            SingleProbeSample {
                verdict: ProbeVerdict::Ok,
                latency_ms: start.elapsed().as_millis() as u64,
                bytes_read: 0,
                http_status: None,
                alpn: Some("h3".to_string()),
                error_code: None,
                throughput_kbps: None,
            }
        }
        Ok(Err(quinn::ConnectionError::TimedOut)) => SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some("quic_timed_out".to_string()),
            throughput_kbps: None,
        },
        Ok(Err(quinn::ConnectionError::Reset)) => SingleProbeSample {
            verdict: ProbeVerdict::DpiRst,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some("quic_reset".to_string()),
            throughput_kbps: None,
        },
        Ok(Err(e)) => SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some(format!("quic_err:{e}")),
            throughput_kbps: None,
        },
        Err(_) => SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some("quic_timeout".to_string()),
            throughput_kbps: None,
        },
    };

    endpoint.close(0u32.into(), b"");
    res
}
