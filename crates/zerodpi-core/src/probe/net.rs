use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::timeout;

use super::model::ProbeVerdict;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbePhase {
    Dns,
    TcpConnect,
    TlsHandshake,
    HttpBodyRead,
}

pub async fn resolve_addrs_classified(
    host: &str,
    port: u16,
    resolve_timeout: Duration,
    prefer_ipv4: bool,
) -> io::Result<Vec<SocketAddr>> {
    let target = format!("{host}:{port}");
    let raw: Vec<SocketAddr> = timeout(resolve_timeout, lookup_host(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns_timeout"))??
        .collect();

    if raw.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "dns_empty"));
    }

    let mut addrs = Vec::with_capacity(raw.len());
    for addr in raw {
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
    }

    if prefer_ipv4 {
        let mut v4 = Vec::with_capacity(addrs.len());
        let mut v6 = Vec::new();
        for addr in addrs {
            if addr.is_ipv4() {
                v4.push(addr);
            } else {
                v6.push(addr);
            }
        }
        v4.extend(v6);
        return Ok(v4);
    }

    Ok(addrs)
}

pub async fn resolve_first_addr(
    host: &str,
    port: u16,
    resolve_timeout: Duration,
    prefer_ipv4: bool,
) -> io::Result<SocketAddr> {
    let addrs = resolve_addrs_classified(host, port, resolve_timeout, prefer_ipv4).await?;
    Ok(addrs[0])
}

/// Returns `true` when a public hostname resolves to a sinkhole/non-routable IP
/// (unspecified, loopback, RFC1918 private, or link-local), indicating likely DNS spoofing.
pub fn is_likely_spoofed_dns_ip(host: &str, ip: IpAddr) -> bool {
    let trimmed = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(|c| c == '[' || c == ']');
    if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return false;
    }

    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_loopback() || v4.is_private() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let mapped_spoof = v6.to_ipv4_mapped().is_some_and(|v4| {
                v4.is_unspecified() || v4.is_loopback() || v4.is_private() || v4.is_link_local()
            });
            v6.is_unspecified() || v6.is_loopback() || is_ula || is_link_local || mapped_spoof
        }
    }
}

#[derive(Debug)]
pub struct TcpConnectOutcome {
    pub stream: TcpStream,
    pub broken_ipv6: bool,
    pub connected_ipv6: bool,
}

pub async fn connect_tcp_with_ipv6_check(
    addrs: &[SocketAddr],
    connect_timeout: Duration,
    direct_if_index: Option<u32>,
) -> io::Result<TcpConnectOutcome> {
    let first = *addrs
        .first()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty_addrs"))?;

    match connect_tcp(first, connect_timeout, direct_if_index).await {
        Ok(stream) => Ok(TcpConnectOutcome {
            stream,
            broken_ipv6: false,
            connected_ipv6: first.is_ipv6(),
        }),
        Err(first_err) => {
            if first.is_ipv6()
                && matches!(
                    first_err.kind(),
                    io::ErrorKind::TimedOut
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::NetworkUnreachable
                )
                && let Some(&v4) = addrs.iter().find(|a| a.is_ipv4())
            {
                let stream = connect_tcp(v4, connect_timeout, direct_if_index).await?;
                return Ok(TcpConnectOutcome {
                    stream,
                    broken_ipv6: true,
                    connected_ipv6: false,
                });
            }
            if first.is_ipv4()
                && let Some(&v6) = addrs.iter().find(|a| a.is_ipv6())
                && let Ok(stream) = connect_tcp(v6, connect_timeout, direct_if_index).await
            {
                return Ok(TcpConnectOutcome {
                    stream,
                    broken_ipv6: false,
                    connected_ipv6: true,
                });
            }
            Err(first_err)
        }
    }
}

#[cfg(windows)]
fn apply_direct_if_index(sock: &Socket, is_v6: bool, if_index: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, setsockopt,
    };

    let raw = sock.as_raw_socket() as SOCKET;
    let (level, optname, val_bytes) = if is_v6 {
        // IPV6_UNICAST_IF expects host-order interface index
        (IPPROTO_IPV6, IPV6_UNICAST_IF, if_index.to_ne_bytes())
    } else {
        // IP_UNICAST_IF on Windows expects network byte order (big-endian)
        (IPPROTO_IP, IP_UNICAST_IF, if_index.to_be_bytes())
    };

    let rc = unsafe {
        setsockopt(
            raw,
            level,
            optname,
            val_bytes.as_ptr(),
            val_bytes.len() as i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn apply_direct_if_index(_sock: &Socket, _is_v6: bool, _if_index: u32) -> io::Result<()> {
    Ok(())
}

pub async fn connect_tcp(
    addr: SocketAddr,
    connect_timeout: Duration,
    direct_if_index: Option<u32>,
) -> io::Result<TcpStream> {
    let domain = match addr.ip() {
        IpAddr::V4(_) => Domain::IPV4,
        IpAddr::V6(_) => Domain::IPV6,
    };

    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_nodelay(true)?;
    sock.set_nonblocking(true)?;

    if let Some(if_idx) = direct_if_index {
        apply_direct_if_index(&sock, addr.is_ipv6(), if_idx)?;
    }

    match sock.connect(&addr.into()) {
        Ok(()) => {}
        Err(e) if is_connect_in_progress(&e) => {}
        Err(e) => return Err(e),
    }

    let std_stream: std::net::TcpStream = sock.into();
    let stream = TcpStream::from_std(std_stream)?;

    timeout(connect_timeout, stream.writable())
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tcp_connect_timeout"))??;

    if let Some(err) = stream.take_error()? {
        return Err(err);
    }
    Ok(stream)
}

fn is_connect_in_progress(e: &io::Error) -> bool {
    if e.kind() == io::ErrorKind::WouldBlock {
        return true;
    }
    // WSAEINPROGRESS (10036) / WSAEWOULDBLOCK (10035)
    matches!(e.raw_os_error(), Some(10035) | Some(10036) | Some(115))
}

pub fn bind_udp(is_v6: bool, direct_if_index: Option<u32>) -> io::Result<UdpSocket> {
    let (domain, bind_addr): (Domain, SocketAddr) = if is_v6 {
        (Domain::IPV6, "[::]:0".parse().expect("valid v6 bind addr"))
    } else {
        (
            Domain::IPV4,
            "0.0.0.0:0".parse().expect("valid v4 bind addr"),
        )
    };

    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;
    if let Some(if_idx) = direct_if_index {
        apply_direct_if_index(&sock, is_v6, if_idx)?;
    }
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

fn is_mtu_os_error(raw_os_error: Option<i32>) -> bool {
    // Windows WSAEMSGSIZE (10040), Linux EMSGSIZE (90)
    matches!(raw_os_error, Some(10040) | Some(90))
}

/// Maps low-level I/O failures into ZeroDPI probe verdicts with 16KB freeze and MTU detection.
pub fn classify_io_error_with_os(
    phase: ProbePhase,
    err_kind: io::ErrorKind,
    raw_os_error: Option<i32>,
    bytes_read: usize,
    min_bulk_bytes: usize,
    freeze_min_bytes: usize,
    freeze_max_bytes: usize,
) -> ProbeVerdict {
    if phase != ProbePhase::Dns && is_mtu_os_error(raw_os_error) {
        return ProbeVerdict::MtuBlackhole;
    }

    match phase {
        ProbePhase::Dns => ProbeVerdict::DnsError,
        ProbePhase::TcpConnect => match err_kind {
            io::ErrorKind::ConnectionRefused => ProbeVerdict::ConnRefused,
            io::ErrorKind::TimedOut
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted => ProbeVerdict::IpBlocked,
            _ => ProbeVerdict::OtherError,
        },
        ProbePhase::TlsHandshake => match err_kind {
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => ProbeVerdict::DpiRst,
            io::ErrorKind::TimedOut => ProbeVerdict::DpiTlsTimeout,
            _ => ProbeVerdict::OtherError,
        },
        ProbePhase::HttpBodyRead => {
            let is_cut_or_stall = matches!(
                err_kind,
                io::ErrorKind::TimedOut
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
            );
            if is_cut_or_stall
                && bytes_read < min_bulk_bytes
                && bytes_read >= freeze_min_bytes
                && bytes_read <= freeze_max_bytes
            {
                return ProbeVerdict::Dpi16KbFreeze;
            }
            if is_cut_or_stall && bytes_read < min_bulk_bytes {
                return if err_kind == io::ErrorKind::TimedOut {
                    ProbeVerdict::DpiTlsTimeout
                } else {
                    ProbeVerdict::DpiRst
                };
            }
            ProbeVerdict::OtherError
        }
    }
}

/// Maps low-level I/O failures into ZeroDPI probe verdicts with 16KB freeze detection.
pub fn classify_io_error(
    phase: ProbePhase,
    err_kind: io::ErrorKind,
    bytes_read: usize,
    min_bulk_bytes: usize,
    freeze_min_bytes: usize,
    freeze_max_bytes: usize,
) -> ProbeVerdict {
    classify_io_error_with_os(
        phase,
        err_kind,
        None,
        bytes_read,
        min_bulk_bytes,
        freeze_min_bytes,
        freeze_max_bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_classify_io_error_multi_cause() {
        assert_eq!(
            classify_io_error(
                ProbePhase::Dns,
                io::ErrorKind::TimedOut,
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::DnsError
        );
        assert_eq!(
            classify_io_error(
                ProbePhase::Dns,
                io::ErrorKind::NotFound,
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::DnsError
        );
        assert_eq!(
            classify_io_error(
                ProbePhase::TcpConnect,
                io::ErrorKind::ConnectionRefused,
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::ConnRefused
        );
        assert_eq!(
            classify_io_error(
                ProbePhase::TcpConnect,
                io::ErrorKind::TimedOut,
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::IpBlocked
        );
        assert_eq!(
            classify_io_error_with_os(
                ProbePhase::TcpConnect,
                io::ErrorKind::Other,
                Some(10040),
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::MtuBlackhole
        );
        assert_eq!(
            classify_io_error_with_os(
                ProbePhase::HttpBodyRead,
                io::ErrorKind::Other,
                Some(90),
                0,
                65536,
                1024,
                32768
            ),
            ProbeVerdict::MtuBlackhole
        );
    }

    #[test]
    fn test_is_likely_spoofed_dns_ip() {
        assert!(is_likely_spoofed_dns_ip(
            "www.youtube.com",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
        ));
        assert!(is_likely_spoofed_dns_ip(
            "discord.com",
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))
        ));
        assert!(is_likely_spoofed_dns_ip(
            "discord.com",
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        ));
        assert!(is_likely_spoofed_dns_ip(
            "discord.com",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        ));
        assert!(is_likely_spoofed_dns_ip(
            "discord.com",
            IpAddr::V4(Ipv4Addr::new(169, 254, 10, 1))
        ));
        assert!(is_likely_spoofed_dns_ip(
            "discord.com",
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        ));
        assert!(is_likely_spoofed_dns_ip(
            "discord.com",
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        ));
        assert!(!is_likely_spoofed_dns_ip(
            "www.youtube.com",
            IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14))
        ));
        assert!(!is_likely_spoofed_dns_ip(
            "localhost",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
        ));
        assert!(!is_likely_spoofed_dns_ip(
            "printer.local",
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50))
        ));
        assert!(!is_likely_spoofed_dns_ip(
            "127.0.0.1",
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))
        ));
    }
}
