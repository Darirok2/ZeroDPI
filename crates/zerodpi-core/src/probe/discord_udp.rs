use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::config::ProbeConfig;

use super::model::{ProbeVerdict, SingleProbeSample};
use super::net::{
    ProbePhase, bind_udp, classify_io_error, classify_io_error_with_os, is_likely_spoofed_dns_ip,
    resolve_first_addr,
};

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;

/// Sends a minimal RFC 5389 STUN Binding Request over UDP (used only for explicit
/// Discord Voice targets) and validates the Binding Response header + transaction ID.
pub async fn probe_stun_udp(
    host: &str,
    port: u16,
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

    let std_udp = match bind_udp(addr.is_ipv6(), direct_if_index) {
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

    let udp = match UdpSocket::from_std(std_udp) {
        Ok(s) => s,
        Err(e) => {
            return SingleProbeSample {
                verdict: ProbeVerdict::OtherError,
                latency_ms: start.elapsed().as_millis() as u64,
                bytes_read: 0,
                http_status: None,
                alpn: None,
                error_code: Some(format!("udp_tokio:{:?}", e.kind())),
                throughput_kbps: None,
            };
        }
    };

    if let Err(e) = udp.connect(addr).await {
        return SingleProbeSample {
            verdict: classify_io_error_with_os(
                ProbePhase::TcpConnect,
                e.kind(),
                e.raw_os_error(),
                0,
                cfg.min_bulk_bytes,
                cfg.freeze_min_bytes,
                cfg.freeze_max_bytes,
            ),
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some(format!("udp_connect:{:?}", e.kind())),
            throughput_kbps: None,
        };
    }

    let tx_id = build_tx_id();
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);

    if let Err(e) = udp.send(&pkt).await {
        return SingleProbeSample {
            verdict: ProbeVerdict::OtherError,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some(format!("stun_send:{:?}", e.kind())),
            throughput_kbps: None,
        };
    }

    let mut recv_buf = [0u8; 512];
    match timeout(quic_tmo, udp.recv(&mut recv_buf)).await {
        Ok(Ok(n)) if n >= 20 => {
            let msg_type = u16::from_be_bytes([recv_buf[0], recv_buf[1]]);
            let cookie = u32::from_be_bytes([recv_buf[4], recv_buf[5], recv_buf[6], recv_buf[7]]);
            if msg_type == 0x0101 && cookie == STUN_MAGIC_COOKIE && recv_buf[8..20] == tx_id {
                SingleProbeSample {
                    verdict: ProbeVerdict::Ok,
                    latency_ms: start.elapsed().as_millis() as u64,
                    bytes_read: n,
                    http_status: None,
                    alpn: Some("stun".to_string()),
                    error_code: None,
                    throughput_kbps: None,
                }
            } else {
                SingleProbeSample {
                    verdict: ProbeVerdict::OtherError,
                    latency_ms: start.elapsed().as_millis() as u64,
                    bytes_read: n,
                    http_status: None,
                    alpn: None,
                    error_code: Some("stun_invalid_resp".to_string()),
                    throughput_kbps: None,
                }
            }
        }
        Ok(Ok(n)) => SingleProbeSample {
            verdict: ProbeVerdict::OtherError,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: n,
            http_status: None,
            alpn: None,
            error_code: Some("stun_short".to_string()),
            throughput_kbps: None,
        },
        Ok(Err(e)) => SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some(format!("stun_recv:{:?}", e.kind())),
            throughput_kbps: None,
        },
        Err(_) => SingleProbeSample {
            verdict: ProbeVerdict::DpiTlsTimeout,
            latency_ms: start.elapsed().as_millis() as u64,
            bytes_read: 0,
            http_status: None,
            alpn: None,
            error_code: Some("stun_timeout".to_string()),
            throughput_kbps: None,
        },
    }
}

fn build_tx_id() -> [u8; 12] {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let mut out = [0u8; 12];
    let bytes = nanos.to_le_bytes();
    out.copy_from_slice(&bytes[..12]);
    out[0] ^= 0x5A;
    out[11] ^= 0xA5;
    out
}
