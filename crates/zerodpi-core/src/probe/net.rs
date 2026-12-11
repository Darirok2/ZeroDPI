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

pub async fn resolve_first_addr(
    host: &str,
    port: u16,
    resolve_timeout: Duration,
    prefer_ipv4: bool,
) -> io::Result<SocketAddr> {
    let target = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = timeout(resolve_timeout, lookup_host(target))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns_timeout"))??
        .collect();

    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "dns_empty"));
    }

    if prefer_ipv4 && let Some(v4) = addrs.iter().find(|a| a.is_ipv4()) {
        return Ok(*v4);
    }
    Ok(addrs[0])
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

/// Maps low-level I/O failures into ZeroDPI probe verdicts with 16KB freeze detection.
pub fn classify_io_error(
    phase: ProbePhase,
    err_kind: io::ErrorKind,
    bytes_read: usize,
    min_bulk_bytes: usize,
    freeze_min_bytes: usize,
    freeze_max_bytes: usize,
) -> ProbeVerdict {
    match phase {
        ProbePhase::Dns | ProbePhase::TcpConnect => match err_kind {
            io::ErrorKind::TimedOut
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::NotFound => ProbeVerdict::NeedsTunnel,
            io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => {
                ProbeVerdict::NeedsTunnel
            }
            _ => ProbeVerdict::NeedsTunnel,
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
            if is_cut_or_stall && bytes_read == 0 {
                return if err_kind == io::ErrorKind::TimedOut {
                    ProbeVerdict::DpiTlsTimeout
                } else {
                    ProbeVerdict::DpiRst
                };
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
