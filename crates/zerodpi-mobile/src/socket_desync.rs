//! Rootless Android-compatible socket desync helpers and embedded Tokio runtime
//! hosting `zerodpi-tgproxy` and local SOCKS5/TLS-split forwarding.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use zerodpi_engine::genome::StrategyGenome;
use zerodpi_engine::is_hard_protected_domain;
use zerodpi_tgproxy::{
    DEFAULT_LOCAL_MTPROTO_SECRET_HEX, TgProxyConfig, TgProxyStats, build_tg_mtproto_links,
    find_sni_offset, is_telegram_ip, is_tls_client_hello, run_tg_proxy_on_listener,
};

use crate::auto_probe::MobileDesyncKind;
use crate::modes::{
    AndroidCompatMode, MobileBranchKind, MobileBranchMap, MobileConfig, MobileDesyncRule,
    MobileError, classify_sni_branch, is_domain_in_list, translate_pc_genome_to_mobile,
};

const MAX_MOBILE_LOG_LINES: usize = 150;

fn mobile_log_ring() -> &'static Mutex<VecDeque<String>> {
    static RING: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(VecDeque::with_capacity(MAX_MOBILE_LOG_LINES)))
}

fn mobile_log_epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

pub(crate) fn push_mobile_log(msg: impl AsRef<str>) {
    let text = msg.as_ref().trim();
    if text.is_empty() {
        return;
    }
    let elapsed = mobile_log_epoch().elapsed();
    let secs = elapsed.as_secs();
    let line = format!("[{:02}:{:02}] {text}", (secs / 60) % 100, secs % 60);
    let mut guard = match mobile_log_ring().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if guard.len() >= MAX_MOBILE_LOG_LINES {
        guard.pop_front();
    }
    guard.push_back(line);
}

pub(crate) fn recent_mobile_logs(limit: usize) -> Vec<String> {
    let guard = match mobile_log_ring().lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let take_n = limit.min(guard.len());
    guard
        .iter()
        .skip(guard.len().saturating_sub(take_n))
        .cloned()
        .collect()
}

/// Default IPv4/IPv6 hop limit restored after temporary TTL-limited writes.
pub const DEFAULT_TTL_HOP_LIMIT: u8 = 64;

const SPLIT_SEGMENT_GAP: Duration = Duration::from_millis(2);
const TLS_RECORD_GAP: Duration = Duration::from_millis(4);

#[cfg(target_os = "android")]
mod android_protect {
    use std::io;
    use std::os::fd::{AsRawFd, RawFd};
    use std::sync::atomic::{AtomicPtr, Ordering};

    use tokio::net::TcpStream;

    type ProtectFn = extern "C" fn(i32) -> bool;

    static PROTECT_CB: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());

    /// Registers an Android `VpnService.protect(fd)` callback for outgoing sockets.
    pub fn set_protect_callback(cb: Option<ProtectFn>) {
        let ptr = cb.map(|f| f as *mut ()).unwrap_or(std::ptr::null_mut());
        PROTECT_CB.store(ptr, Ordering::Release);
    }

    /// Invokes the registered Android `VpnService.protect(fd)` callback for a raw descriptor.
    pub(crate) fn protect_raw_fd(fd: RawFd) -> io::Result<()> {
        let ptr = PROTECT_CB.load(Ordering::Acquire);
        if ptr.is_null() {
            return Ok(());
        }
        // SAFETY: `PROTECT_CB` only stores `None` (null) or a valid `extern "C" fn(i32) -> bool`.
        let cb: ProtectFn = unsafe { std::mem::transmute(ptr) };
        if cb(fd) {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "Android VpnService.protect({fd}) returned false"
            )))
        }
    }

    /// Invokes the registered Android `VpnService.protect(fd)` callback if set.
    pub fn protect_stream(stream: &TcpStream) -> io::Result<()> {
        protect_raw_fd(stream.as_raw_fd())
    }
}

#[cfg(not(target_os = "android"))]
mod android_protect {
    use std::io;
    use tokio::net::TcpStream;

    pub fn protect_stream(_stream: &TcpStream) -> io::Result<()> {
        Ok(())
    }
}

/// Registers an Android `VpnService.protect(fd)` callback on Android targets.
#[cfg(target_os = "android")]
pub fn set_android_protect_callback(cb: Option<extern "C" fn(i32) -> bool>) {
    android_protect::set_protect_callback(cb);
}

/// Non-Android stub for [`set_android_protect_callback`].
#[cfg(not(target_os = "android"))]
pub fn set_android_protect_callback(_cb: Option<extern "C" fn(i32) -> bool>) {}

/// Protects an outgoing TCP/UDP file descriptor on Android via `VpnService.protect(fd)`.
#[cfg(target_os = "android")]
pub(crate) fn android_protect_fd(fd: std::os::fd::RawFd) -> io::Result<()> {
    android_protect::protect_raw_fd(fd)
}

/// Protects an outgoing TCP socket from VPN routing loops when running inside
/// Android `VpnService` (Mode B); no-op on non-Android platforms.
pub fn protect_socket_for_vpn(stream: &TcpStream) -> io::Result<()> {
    android_protect::protect_stream(stream)
}

/// Resolves `connect_addr`, prioritizes IPv4 before IPv6, protects the underlying socket
/// via `VpnService.protect(fd)` BEFORE connecting when running inside Mode B VPN, and opens
/// a non-blocking TCP stream.
pub async fn connect_protected_tcp(connect_addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host(connect_addr).await?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {connect_addr}"),
        ));
    }
    addrs.sort_by_key(|a| a.is_ipv6());

    let per_addr_timeout = if addrs.len() > 1 {
        (timeout / 2).clamp(Duration::from_millis(400), Duration::from_millis(1200))
    } else {
        timeout
    };

    let mut last_err = None;
    let mut ipv6_unreachable = false;
    for addr in addrs {
        if addr.is_ipv6() && ipv6_unreachable {
            continue;
        }
        let attempt = tokio::task::spawn_blocking(move || -> io::Result<std::net::TcpStream> {
            let domain = if addr.is_ipv6() {
                Domain::IPV6
            } else {
                Domain::IPV4
            };
            let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            #[cfg(target_os = "android")]
            {
                use std::os::fd::AsRawFd;
                android_protect::protect_raw_fd(sock.as_raw_fd())?;
            }
            sock.connect_timeout(&addr.into(), per_addr_timeout)?;
            sock.set_nonblocking(true)?;
            Ok(sock.into())
        })
        .await
        .map_err(|e| io::Error::other(format!("connect task failed: {e}")))?;

        match attempt {
            Ok(std_stream) => return TcpStream::from_std(std_stream),
            Err(err) => {
                let is_unreach = matches!(
                    err.kind(),
                    io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable
                ) || matches!(err.raw_os_error(), Some(101 | 113 | 10051 | 10065));
                if addr.is_ipv6() && is_unreach {
                    ipv6_unreachable = true;
                    if last_err.is_none() {
                        last_err = Some(err);
                    }
                } else {
                    last_err = Some(err);
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotConnected,
            format!("failed to connect to {connect_addr}"),
        )
    }))
}

fn stream_is_ipv6(stream: &TcpStream) -> io::Result<bool> {
    let addr = stream.peer_addr().or_else(|_| stream.local_addr())?;
    Ok(addr.is_ipv6())
}

/// Reads the current IPv4 TTL or IPv6 unicast hop limit from `stream`.
pub fn get_ttl_hop_limit(stream: &TcpStream) -> io::Result<u8> {
    let sock_ref = SockRef::from(stream);
    let raw = if stream_is_ipv6(stream)? {
        sock_ref.unicast_hops_v6()?
    } else {
        sock_ref.ttl()?
    };
    Ok(raw.clamp(1, u32::from(u8::MAX)) as u8)
}

/// Applies an IPv4 `IP_TTL` or IPv6 `IPV6_UNICAST_HOPS` value on `stream`
/// without root privileges using `socket2::SockRef`.
pub fn apply_ttl_hop_limit(stream: &TcpStream, ttl_or_hops: u8) -> io::Result<()> {
    if ttl_or_hops == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ttl_or_hops must be within 1..=255",
        ));
    }
    let sock_ref = SockRef::from(stream);
    let val = u32::from(ttl_or_hops);
    if stream_is_ipv6(stream)? {
        sock_ref.set_unicast_hops_v6(val)
    } else {
        sock_ref.set_ttl(val)
    }
}

/// Restores a previously captured TTL/hop limit, or [`DEFAULT_TTL_HOP_LIMIT`] (`64`).
pub fn restore_default_ttl_hop_limit(
    stream: &TcpStream,
    previous_ttl: Option<u8>,
) -> io::Result<()> {
    let target = previous_ttl
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_TTL_HOP_LIMIT);
    apply_ttl_hop_limit(stream, target)
}

/// RAII guard that lowers a socket's TTL/hop limit and restores its original
/// TTL/hop limit when dropped.
#[derive(Debug)]
pub struct TtlHopGuard<'a> {
    stream: &'a TcpStream,
    previous_ttl: Option<u8>,
}

impl<'a> TtlHopGuard<'a> {
    /// Captures the current TTL/hop limit on `stream` and applies `ttl_or_hops`.
    pub fn enter(stream: &'a TcpStream, ttl_or_hops: u8) -> io::Result<Self> {
        let previous_ttl = get_ttl_hop_limit(stream).ok();
        apply_ttl_hop_limit(stream, ttl_or_hops)?;
        Ok(Self {
            stream,
            previous_ttl,
        })
    }
}

impl Drop for TtlHopGuard<'_> {
    fn drop(&mut self) {
        let _ = restore_default_ttl_hop_limit(self.stream, self.previous_ttl);
    }
}

/// Computes split cut indices (`1..payload.len()`) for `multisplit` / `tlsrec_split`
/// before SNI on a TLS `ClientHello` (or generic payload fallback).
fn compute_split_cuts(payload: &[u8], split_chunk_len: usize) -> Vec<usize> {
    if payload.len() <= 1 {
        return Vec::new();
    }

    let first_cut = if split_chunk_len > 0 {
        split_chunk_len.clamp(1, payload.len() - 1)
    } else {
        2.min(payload.len() - 1)
    };

    let mut cuts = vec![first_cut];

    if is_tls_client_hello(payload)
        && let Some(sni_off) = find_sni_offset(payload)
    {
        let sni_cut = (sni_off + 1).clamp(1, payload.len() - 1);
        if sni_cut > first_cut {
            cuts.push(sni_cut);
        } else if sni_off > first_cut && sni_off < payload.len() {
            cuts.push(sni_off);
        }
    } else if split_chunk_len > 0 && payload.len() > first_cut * 2 {
        let second_cut = (first_cut * 2).min(payload.len() - 1);
        if second_cut > first_cut {
            cuts.push(second_cut);
        }
    }

    cuts
}

/// Rootless user-space TLS `ClientHello` splitter (`multisplit` / `tlsrec_split`).
///
/// Splits an outgoing TLS `ClientHello` across the record header and before/inside
/// the SNI extension over a standard TCP socket without raw-socket privileges.
pub async fn write_split_tls_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
) -> io::Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    let _ = stream.set_nodelay(true);

    let cuts = compute_split_cuts(payload, split_chunk_len);
    if cuts.is_empty() {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }

    let mut start = 0usize;
    for cut in cuts {
        if cut > start && cut < payload.len() {
            stream.write_all(&payload[start..cut]).await?;
            stream.flush().await?;
            tokio::task::yield_now().await;
            tokio::time::sleep(SPLIT_SEGMENT_GAP).await;
            start = cut;
        }
    }

    if start < payload.len() {
        stream.write_all(&payload[start..]).await?;
        stream.flush().await?;
    }

    Ok(())
}

fn find_sni_span(payload: &[u8]) -> Option<(usize, usize)> {
    let sni_off = find_sni_offset(payload)?;
    if sni_off < 2 {
        return None;
    }
    let name_len = u16::from_be_bytes([payload[sni_off - 2], payload[sni_off - 1]]) as usize;
    if name_len == 0 || sni_off.checked_add(name_len)? > payload.len() {
        return None;
    }
    Some((sni_off, name_len))
}

pub(crate) fn extract_tls_sni_str(payload: &[u8]) -> Option<&str> {
    let (off, len) = find_sni_span(payload)?;
    std::str::from_utf8(&payload[off..off + len]).ok()
}

/// Splits a TLS Handshake `ClientHello` record (`0x16 0x03 ...`) into multiple valid
/// TLS Handshake records cut at `payload_cuts` (offsets relative to `payload`).
///
/// Returns `None` when `payload` is not a complete TLS Handshake record or no valid cut lies inside it.
pub fn build_tls_record_split(payload: &[u8], payload_cuts: &[usize]) -> Option<Vec<Vec<u8>>> {
    if payload.len() < 9 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if rec_len < 4 || payload.len() < 5 + rec_len {
        return None;
    }
    let hs = &payload[5..5 + rec_len];
    let (ver_hi, ver_lo) = (payload[1], payload[2]);

    let mut hs_cuts: Vec<usize> = payload_cuts
        .iter()
        .filter_map(|&c| c.checked_sub(5))
        .filter(|&c| c > 0 && c < hs.len())
        .collect();
    hs_cuts.sort_unstable();
    hs_cuts.dedup();
    if hs_cuts.is_empty() {
        return None;
    }

    let mut records = Vec::with_capacity(hs_cuts.len() + 2);
    let mut start = 0usize;
    for cut in hs_cuts {
        let chunk = &hs[start..cut];
        let mut rec = Vec::with_capacity(5 + chunk.len());
        rec.push(0x16);
        rec.push(ver_hi);
        rec.push(ver_lo);
        rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        rec.extend_from_slice(chunk);
        records.push(rec);
        start = cut;
    }
    if start < hs.len() {
        let chunk = &hs[start..];
        let mut rec = Vec::with_capacity(5 + chunk.len());
        rec.push(0x16);
        rec.push(ver_hi);
        rec.push(ver_lo);
        rec.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        rec.extend_from_slice(chunk);
        records.push(rec);
    }
    if payload.len() > 5 + rec_len {
        records.push(payload[5 + rec_len..].to_vec());
    }
    Some(records)
}

/// Sends a TLS `ClientHello` split across multiple valid RFC 5246/8446 TLS Handshake records
/// targeting the SNI hostname without requiring root privileges or lowering `IP_TTL`.
pub async fn write_tls_record_split(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    multi_cut: bool,
) -> io::Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    let _ = stream.set_nodelay(true);

    let mut cuts = Vec::new();
    if split_chunk_len > 0 {
        cuts.push(5 + split_chunk_len);
    }
    if let Some((sni_off, sni_len)) = find_sni_span(payload) {
        let mid = sni_off + (sni_len / 2).max(1);
        cuts.push(mid);
        if multi_cut {
            cuts.push(sni_off + 1);
        }
    } else if cuts.is_empty() && payload.len() > 7 {
        cuts.push(5 + (payload.len() - 5) / 2);
    }

    let Some(records) = build_tls_record_split(payload, &cuts) else {
        return write_split_tls_client_hello(stream, payload, split_chunk_len).await;
    };

    for (idx, rec) in records.iter().enumerate() {
        if idx > 0 {
            tokio::task::yield_now().await;
            tokio::time::sleep(TLS_RECORD_GAP).await;
        }
        stream.write_all(rec).await?;
        stream.flush().await?;
    }
    Ok(())
}

/// Sends a split TLS `ClientHello` at normal hop limit (`_ttl_or_hops` is intentionally
/// not applied on real `ClientHello` packets because low TTL drops legitimate handshakes in transit).
pub async fn write_split_tls_client_hello_with_ttl(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    _ttl_or_hops: Option<u8>,
) -> io::Result<()> {
    write_split_tls_client_hello(stream, payload, split_chunk_len).await
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn write_oob_chunk(stream: &TcpStream, data_with_oob: &[u8]) -> io::Result<()> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd;

    const MSG_OOB: i32 = 0x1;
    unsafe extern "C" {
        fn send(sockfd: i32, buf: *const c_void, len: usize, flags: i32) -> isize;
    }

    if data_with_oob.is_empty() {
        return Ok(());
    }
    let mut sent = 0usize;
    while sent < data_with_oob.len() {
        stream.writable().await?;
        let remaining = &data_with_oob[sent..];
        let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
            let rc = unsafe {
                send(
                    stream.as_raw_fd(),
                    remaining.as_ptr().cast::<c_void>(),
                    remaining.len(),
                    MSG_OOB,
                )
            };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else if rc == 0 {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "MSG_OOB send returned 0",
                ))
            } else {
                Ok(rc as usize)
            }
        });
        match res {
            Ok(n) => {
                sent += n;
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => {
                if sent == 0 && data_with_oob.len() > 1 {
                    return write_all_immut(stream, &data_with_oob[..data_with_oob.len() - 1])
                        .await;
                }
                return Err(e);
            }
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
async fn write_oob_chunk(stream: &TcpStream, data_with_oob: &[u8]) -> io::Result<()> {
    if data_with_oob.len() > 1 {
        write_all_immut(stream, &data_with_oob[..data_with_oob.len() - 1]).await?;
    }
    Ok(())
}

/// ByeDPI-style `MSG_OOB` TCP split (`--oob 1+s`): sends the pre-SNI slice plus a single OOB URG
/// byte `'a'`, pauses briefly, then sends the rest of the handshake.
pub async fn write_oob_split_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
) -> io::Result<()> {
    if payload.len() <= 2 {
        return stream.write_all(payload).await;
    }
    let _ = stream.set_nodelay(true);
    let raw_cut = if let Some(sni_off) = find_sni_offset(payload) {
        sni_off
            .saturating_add(split_chunk_len.max(1))
            .clamp(1, payload.len() - 1)
    } else {
        split_chunk_len.clamp(1, payload.len() - 1)
    };
    let is_mlkem = raw_cut > 1200;
    let cut = if is_mlkem {
        split_chunk_len.clamp(1, 5).min(payload.len() - 1)
    } else {
        raw_cut
    };
    let mut first = Vec::with_capacity(cut + 1);
    first.extend_from_slice(&payload[..cut]);
    first.push(b'a');
    write_oob_chunk(stream, &first).await?;
    stream.flush().await?;
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(3)).await;
    if is_mlkem {
        write_tail_sni_three_chunks(stream, payload, cut).await
    } else {
        stream.write_all(&payload[cut..]).await?;
        stream.flush().await
    }
}

/// ByeDPI-style `--tlsrec <n>+s --oob`: splits into TLS Handshake records and tags the first record
/// with a TCP `MSG_OOB` URG byte before sending the remaining SNI-split records.
pub async fn write_tls_record_oob(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
) -> io::Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    let _ = stream.set_nodelay(true);

    let mut cuts = Vec::new();
    if split_chunk_len > 0 {
        cuts.push(5 + split_chunk_len);
    }
    if let Some((sni_off, sni_len)) = find_sni_span(payload) {
        cuts.push(sni_off + 1);
        cuts.push(sni_off + (sni_len / 2).max(1));
    }
    let Some(records) = build_tls_record_split(payload, &cuts) else {
        return write_oob_split_client_hello(stream, payload, split_chunk_len).await;
    };

    for (idx, rec) in records.iter().enumerate() {
        if idx == 0 {
            let mut tagged = Vec::with_capacity(rec.len() + 1);
            tagged.extend_from_slice(rec);
            tagged.push(b'a');
            write_oob_chunk(stream, &tagged).await?;
            stream.flush().await?;
        } else {
            tokio::task::yield_now().await;
            tokio::time::sleep(TLS_RECORD_GAP).await;
            stream.write_all(rec).await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

/// 4-fragment TLS record split cutting at byte 1 of handshake, before SNI, and mid-SNI.
pub async fn write_tls_record_sni_four_frag(
    stream: &mut TcpStream,
    payload: &[u8],
) -> io::Result<()> {
    if payload.is_empty() {
        return Ok(());
    }
    let _ = stream.set_nodelay(true);
    let mut cuts = vec![6usize];
    if let Some((sni_off, sni_len)) = find_sni_span(payload) {
        cuts.push(sni_off);
        cuts.push(sni_off + (sni_len / 2).max(1));
    } else if payload.len() > 16 {
        cuts.push(5 + (payload.len() - 5) / 2);
    }
    let Some(records) = build_tls_record_split(payload, &cuts) else {
        return write_tls_record_split(stream, payload, 1, true).await;
    };
    for (idx, rec) in records.iter().enumerate() {
        if idx > 0 {
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        stream.write_all(rec).await?;
        stream.flush().await?;
    }
    Ok(())
}

async fn write_all_immut(stream: &TcpStream, data: &[u8]) -> io::Result<()> {
    let mut sent = 0usize;
    while sent < data.len() {
        stream.writable().await?;
        match stream.try_write(&data[sent..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "TCP write returned 0",
                ));
            }
            Ok(n) => sent += n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn compute_disorder_cut(payload: &[u8], split_chunk_len: usize) -> usize {
    let raw_cut = if split_chunk_len == 0 {
        find_sni_span(payload)
            .map(|(off, len)| off + (len / 2).max(1))
            .unwrap_or(5)
    } else {
        find_sni_offset(payload)
            .map(|off| off.saturating_add(split_chunk_len))
            .unwrap_or(split_chunk_len)
    };
    let max_cut = payload.len().saturating_sub(3).max(1);
    raw_cut.clamp(1, max_cut)
}

async fn write_tail_three_chunks(stream: &mut TcpStream, tail: &[u8]) -> io::Result<()> {
    if tail.len() >= 3 {
        for chunk in [&tail[..1], &tail[1..2], &tail[2..]] {
            tokio::task::yield_now().await;
            tokio::time::sleep(SPLIT_SEGMENT_GAP).await;
            stream.write_all(chunk).await?;
            stream.flush().await?;
        }
    } else {
        stream.write_all(tail).await?;
        stream.flush().await?;
    }
    Ok(())
}

async fn write_tail_sni_three_chunks(
    stream: &mut TcpStream,
    payload: &[u8],
    cut: usize,
) -> io::Result<()> {
    let tail = &payload[cut..];
    if is_tls_client_hello(payload)
        && let Some((sni_off, sni_len)) = find_sni_span(payload)
    {
        let sni_mid = sni_off + (sni_len / 2).max(1);
        if sni_mid > cut + 1 && sni_mid < payload.len() {
            let sni_rel = sni_mid - cut;
            for chunk in [&tail[..1], &tail[1..sni_rel], &tail[sni_rel..]] {
                tokio::task::yield_now().await;
                tokio::time::sleep(SPLIT_SEGMENT_GAP).await;
                stream.write_all(chunk).await?;
                stream.flush().await?;
            }
            return Ok(());
        }
    }
    write_tail_three_chunks(stream, tail).await
}

/// Sends an out-of-order TCP ClientHello (`TtlHopGuard` low TTL for prefix, then restores TTL
/// and sends the remainder in 3 small TCP writes so Fast Retransmit delivers clean bytes past TSPU).
pub async fn write_disorder_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    disorder_ttl: u8,
) -> io::Result<()> {
    if payload.len() <= 4 {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }
    let _ = stream.set_nodelay(true);
    if find_sni_offset(payload).is_some_and(|off| off > 1200) {
        return write_disorder_head_client_hello(
            stream,
            payload,
            split_chunk_len.clamp(1, 5),
            disorder_ttl,
        )
        .await;
    }
    let cut = compute_disorder_cut(payload, split_chunk_len);

    let Ok(ttl_guard) = TtlHopGuard::enter(stream, disorder_ttl.clamp(1, 32)) else {
        return write_split_tls_client_hello(stream, payload, split_chunk_len.max(1)).await;
    };
    write_all_immut(stream, &payload[..cut]).await?;
    tokio::time::sleep(Duration::from_millis(3)).await;
    drop(ttl_guard);

    write_tail_three_chunks(stream, &payload[cut..]).await
}

/// ByeDPI-style `--disoob`: sends the pre-SNI prefix + `MSG_OOB` URG byte under `disorder_ttl`,
/// restores original TTL, and sends the remainder in 3 small segments.
pub async fn write_disoob_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    disorder_ttl: u8,
) -> io::Result<()> {
    if payload.len() <= 4 {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }
    let _ = stream.set_nodelay(true);
    let raw_cut = compute_disorder_cut(payload, split_chunk_len);
    let cut = if raw_cut > 1200 {
        split_chunk_len.clamp(1, 5).min(payload.len() - 1)
    } else {
        raw_cut
    };

    let Ok(ttl_guard) = TtlHopGuard::enter(stream, disorder_ttl.clamp(1, 32)) else {
        return write_oob_split_client_hello(stream, payload, split_chunk_len).await;
    };
    let mut tagged = Vec::with_capacity(cut + 1);
    tagged.extend_from_slice(&payload[..cut]);
    tagged.push(b'a');
    write_oob_chunk(stream, &tagged).await?;
    tokio::time::sleep(Duration::from_millis(3)).await;
    drop(ttl_guard);

    write_tail_three_chunks(stream, &payload[cut..]).await
}

/// Builds a same-length decoy TLS ClientHello prefix by mutating ClientRandom, CipherSuites
/// (GREASE `0x0A0A` so real servers reject leaky TTL packets with a handshake failure alert),
/// and SNI bytes (`max.ru`) while keeping byte length identical for `memfd` + `pwrite`.
pub fn build_fake_tls_prefix(real_prefix: &[u8], full_payload: &[u8]) -> Vec<u8> {
    let mut fake = real_prefix.to_vec();
    if fake.len() <= 8 && !fake.is_empty() && fake[0] == 0x16 {
        fake[0] = 0x17;
        return fake;
    }
    if fake.len() >= 15 && fake[0] == 0x16 {
        fake[11..15].copy_from_slice(&[0xBA, 0xDF, 0xA0, 0xE1]);
    }
    if fake.len() > 46 && fake[0] == 0x16 && fake[5] == 0x01 {
        let sid_len = usize::from(fake[43]);
        let cs_len_off = 44usize.saturating_add(sid_len);
        if cs_len_off + 2 <= fake.len() {
            let cs_len = usize::from(u16::from_be_bytes([fake[cs_len_off], fake[cs_len_off + 1]]));
            let cs_start = cs_len_off + 2;
            let cs_end = cs_start.saturating_add(cs_len).min(fake.len());
            let (pairs, rem) = fake[cs_start..cs_end].as_chunks_mut::<2>();
            for pair in pairs {
                pair[0] = 0x0A;
                pair[1] = 0x0A;
            }
            if let Some(last) = rem.first_mut() {
                *last = 0x0A;
            }
        }
    }
    if let Some((sni_off, sni_len)) = find_sni_span(full_payload)
        && sni_off < fake.len()
    {
        let end = (sni_off + sni_len).min(fake.len());
        let mask = b"max.ru";
        for (idx, b) in fake[sni_off..end].iter_mut().enumerate() {
            *b = mask[idx % mask.len()];
        }
    } else if fake.len() > 8 {
        let half = fake.len() / 2;
        for b in &mut fake[half..] {
            *b ^= 0x5A;
        }
    }
    fake
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn create_fake_memfd(len: usize) -> io::Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let raw = unsafe {
        libc::syscall(
            libc::SYS_memfd_create,
            c"zdpi_fake".as_ptr(),
            0 as libc::c_uint,
        )
    } as libc::c_int;
    let owned = if raw >= 0 {
        // SAFETY: `raw` is a newly created open memfd file descriptor.
        unsafe { OwnedFd::from_raw_fd(raw) }
    } else {
        let uniq = format!(
            "zdpi_fake_{}_{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let path = std::env::temp_dir().join(uniq);
        let c_path = CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid tmp path"))?;
        let tfd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
                0o600 as libc::mode_t,
            )
        };
        if tfd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe {
            libc::unlink(c_path.as_ptr());
        }
        // SAFETY: `tfd` is a newly created open unlinked temp file descriptor.
        unsafe { OwnedFd::from_raw_fd(tfd) }
    };
    let rc = unsafe { libc::ftruncate(owned.as_raw_fd(), len as libc::off_t) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(owned)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn pwrite_fd_all(fd: std::os::fd::RawFd, data: &[u8]) -> io::Result<()> {
    let mut off = 0usize;
    while off < data.len() {
        let rc = unsafe {
            libc::pwrite(
                fd,
                data[off..].as_ptr().cast::<libc::c_void>(),
                data.len() - off,
                off as libc::off_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "pwrite returned 0",
            ));
        }
        off += rc as usize;
    }
    Ok(())
}

/// ByeDPI-style rootless TCP `--fake --ttl`: sends a same-length decoy ClientHello prefix via
/// zero-copy `sendfile(sock, memfd)` at low TTL, then overwrites the pinned `memfd` page with
/// the real ClientHello bytes (`pwrite`), restores normal TTL, and triggers Fast Retransmit.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn write_fake_ttl_sendfile_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    fake_ttl: u8,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if payload.len() <= 8 {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }
    let _ = stream.set_nodelay(true);

    let max_cut = payload.len().saturating_sub(3).max(1);
    let cut = if split_chunk_len == 0 {
        find_sni_span(payload)
            .map(|(off, len)| off.saturating_add(len))
            .unwrap_or_else(|| (payload.len() / 2).max(8))
    } else {
        find_sni_offset(payload)
            .map(|off| off.saturating_add(split_chunk_len))
            .unwrap_or(split_chunk_len)
    }
    .clamp(1, max_cut);
    if cut > 1200 {
        return write_fake_head_sendfile_client_hello(stream, payload, 2, fake_ttl).await;
    }
    if stream.peer_addr().is_ok_and(|a| a.ip().is_loopback()) {
        return write_disorder_client_hello(stream, payload, split_chunk_len, fake_ttl).await;
    }

    let Ok(memfd) = create_fake_memfd(cut) else {
        return write_disorder_client_hello(stream, payload, split_chunk_len, fake_ttl).await;
    };
    let fake_prefix = build_fake_tls_prefix(&payload[..cut], payload);
    if pwrite_fd_all(memfd.as_raw_fd(), &fake_prefix).is_err() {
        return write_disorder_client_hello(stream, payload, split_chunk_len, fake_ttl).await;
    }

    let Ok(ttl_guard) = TtlHopGuard::enter(stream, fake_ttl.clamp(1, 32)) else {
        return write_disorder_client_hello(stream, payload, split_chunk_len, fake_ttl).await;
    };

    let mut file_off: libc::off_t = 0;
    let mut sent = 0usize;
    while sent < cut {
        stream.writable().await?;
        let remaining = cut - sent;
        let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
            let rc = unsafe {
                libc::sendfile(
                    stream.as_raw_fd(),
                    memfd.as_raw_fd(),
                    &mut file_off,
                    remaining,
                )
            };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else if rc == 0 {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sendfile returned 0",
                ))
            } else {
                Ok(rc as usize)
            }
        });
        match res {
            Ok(n) => sent += n,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) if sent == 0 => {
                drop(ttl_guard);
                return write_disorder_client_hello(stream, payload, split_chunk_len, fake_ttl)
                    .await;
            }
            Err(e) => return Err(e),
        }
    }

    tokio::time::sleep(Duration::from_millis(3)).await;
    pwrite_fd_all(memfd.as_raw_fd(), &payload[..cut])?;
    drop(ttl_guard);

    write_tail_three_chunks(stream, &payload[cut..]).await
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn write_fake_ttl_sendfile_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    fake_ttl: u8,
) -> io::Result<()> {
    write_disorder_client_hello(stream, payload, split_chunk_len, fake_ttl).await
}

/// Sends only the absolute first `head_len` bytes (`1..=5`, e.g. `0x16 0x03`) at low `disorder_ttl`
/// so TSPU drops the TLS record header marker before forwarding the remainder at full TTL.
pub async fn write_disorder_head_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    head_len: usize,
    disorder_ttl: u8,
) -> io::Result<()> {
    if payload.len() <= 4 {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }
    let _ = stream.set_nodelay(true);
    let cut = head_len
        .clamp(1, 5)
        .min(payload.len().saturating_sub(3).max(1));

    let Ok(ttl_guard) = TtlHopGuard::enter(stream, disorder_ttl.clamp(1, 32)) else {
        return write_split_tls_client_hello(stream, payload, cut).await;
    };
    write_all_immut(stream, &payload[..cut]).await?;
    tokio::time::sleep(Duration::from_millis(3)).await;
    drop(ttl_guard);

    write_tail_sni_three_chunks(stream, payload, cut).await
}

/// Sends fake TLS record header bytes (`[0x17, 0x03, ...]` via `memfd + sendfile`) at low `fake_ttl`,
/// overwrites the `memfd` with the real header (`[0x16, 0x03, ...]`) via `pwrite`, restores normal
/// TTL, and delivers the remainder in 3 small TCP writes. Immune to Chrome ML-KEM extension ordering.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn write_fake_head_sendfile_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    head_len: usize,
    fake_ttl: u8,
) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    if payload.len() <= 4 {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }
    let _ = stream.set_nodelay(true);
    let cut = head_len
        .clamp(1, 5)
        .min(payload.len().saturating_sub(3).max(1));
    if stream.peer_addr().is_ok_and(|a| a.ip().is_loopback()) {
        return write_disorder_head_client_hello(stream, payload, cut, fake_ttl).await;
    }

    let Ok(memfd) = create_fake_memfd(cut) else {
        return write_disorder_head_client_hello(stream, payload, cut, fake_ttl).await;
    };
    let fake_head = build_fake_tls_prefix(&payload[..cut], payload);
    if pwrite_fd_all(memfd.as_raw_fd(), &fake_head).is_err() {
        return write_disorder_head_client_hello(stream, payload, cut, fake_ttl).await;
    }
    let Ok(ttl_guard) = TtlHopGuard::enter(stream, fake_ttl.clamp(1, 32)) else {
        return write_split_tls_client_hello(stream, payload, cut).await;
    };

    let mut file_off: libc::off_t = 0;
    let mut sent = 0usize;
    while sent < cut {
        stream.writable().await?;
        let remaining = cut - sent;
        let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
            let rc = unsafe {
                libc::sendfile(
                    stream.as_raw_fd(),
                    memfd.as_raw_fd(),
                    &mut file_off,
                    remaining,
                )
            };
            if rc < 0 {
                Err(io::Error::last_os_error())
            } else if rc == 0 {
                Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "sendfile returned 0",
                ))
            } else {
                Ok(rc as usize)
            }
        });
        match res {
            Ok(n) => sent += n,
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(_) if sent == 0 => {
                drop(ttl_guard);
                return write_disorder_head_client_hello(stream, payload, cut, fake_ttl).await;
            }
            Err(e) => return Err(e),
        }
    }

    tokio::time::sleep(Duration::from_millis(3)).await;
    pwrite_fd_all(memfd.as_raw_fd(), &payload[..cut])?;
    drop(ttl_guard);

    write_tail_sni_three_chunks(stream, payload, cut).await
}

/// Windows/non-Linux fallback for [`write_fake_head_sendfile_client_hello`].
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub async fn write_fake_head_sendfile_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    head_len: usize,
    fake_ttl: u8,
) -> io::Result<()> {
    write_disorder_head_client_hello(stream, payload, head_len, fake_ttl).await
}

/// Combines ByeDPI-style TLS record split (`--tlsrec 1+s`) with `memfd` + `sendfile` + `pwrite`
/// fake ClientHello injection at low TTL so neither the fast-retransmit segment nor the tail
/// exposes an unsplit SNI to TSPU.
pub async fn write_tlsrec_fake_ttl_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    fake_ttl: u8,
) -> io::Result<()> {
    if !is_tls_client_hello(payload) || payload.len() <= 46 {
        return write_fake_ttl_sendfile_client_hello(stream, payload, split_chunk_len, fake_ttl)
            .await;
    }
    let _ = stream.set_nodelay(true);

    if find_sni_offset(payload).is_some_and(|off| off > 1180) {
        return write_fake_head_sendfile_client_hello(stream, payload, 2, fake_ttl).await;
    }

    let max_cut = payload.len().saturating_sub(3).min(1200);
    if max_cut <= 6 {
        return write_fake_ttl_sendfile_client_hello(stream, payload, split_chunk_len, fake_ttl)
            .await;
    }
    let sni_cut = find_sni_offset(payload)
        .map(|off| off.saturating_add(split_chunk_len.max(1)))
        .unwrap_or(10)
        .clamp(6, max_cut);

    let len1 = (sni_cut - 5) as u16;
    let mut rec1 = Vec::with_capacity(sni_cut);
    rec1.extend_from_slice(&[payload[0], payload[1], payload[2]]);
    rec1.extend_from_slice(&len1.to_be_bytes());
    rec1.extend_from_slice(&payload[5..sni_cut]);

    let len2 = (payload.len() - sni_cut) as u16;
    let mut rec2 = Vec::with_capacity(5 + usize::from(len2));
    rec2.extend_from_slice(&[payload[0], payload[1], payload[2]]);
    rec2.extend_from_slice(&len2.to_be_bytes());
    rec2.extend_from_slice(&payload[sni_cut..]);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !stream.peer_addr().is_ok_and(|a| a.ip().is_loopback()) {
        use std::os::fd::AsRawFd;

        let Ok(memfd) = create_fake_memfd(rec1.len()) else {
            return write_fake_ttl_sendfile_client_hello(
                stream,
                payload,
                split_chunk_len,
                fake_ttl,
            )
            .await;
        };
        let fake_rec1 = build_fake_tls_prefix(&rec1, payload);
        if pwrite_fd_all(memfd.as_raw_fd(), &fake_rec1).is_err() {
            return write_fake_ttl_sendfile_client_hello(
                stream,
                payload,
                split_chunk_len,
                fake_ttl,
            )
            .await;
        }
        let Ok(ttl_guard) = TtlHopGuard::enter(stream, fake_ttl.clamp(1, 32)) else {
            return write_tls_record_disorder(stream, payload, split_chunk_len, fake_ttl).await;
        };
        let mut file_off: libc::off_t = 0;
        let mut sent = 0usize;
        while sent < rec1.len() {
            stream.writable().await?;
            let remaining = rec1.len() - sent;
            let res = stream.try_io(tokio::io::Interest::WRITABLE, || {
                let rc = unsafe {
                    libc::sendfile(
                        stream.as_raw_fd(),
                        memfd.as_raw_fd(),
                        &mut file_off,
                        remaining,
                    )
                };
                if rc < 0 {
                    Err(io::Error::last_os_error())
                } else if rc == 0 {
                    Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sendfile returned 0",
                    ))
                } else {
                    Ok(rc as usize)
                }
            });
            match res {
                Ok(n) => sent += n,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(_) if sent == 0 => {
                    drop(ttl_guard);
                    return write_tls_record_disorder(stream, payload, split_chunk_len, fake_ttl)
                        .await;
                }
                Err(e) => return Err(e),
            }
        }
        tokio::time::sleep(Duration::from_millis(3)).await;
        pwrite_fd_all(memfd.as_raw_fd(), &rec1)?;
        drop(ttl_guard);
        return write_tail_three_chunks(stream, &rec2).await;
    }

    let Ok(ttl_guard) = TtlHopGuard::enter(stream, fake_ttl.clamp(1, 32)) else {
        return write_tls_record_disorder(stream, payload, split_chunk_len, fake_ttl).await;
    };
    write_all_immut(stream, &rec1).await?;
    tokio::time::sleep(Duration::from_millis(3)).await;
    drop(ttl_guard);
    write_tail_three_chunks(stream, &rec2).await
}

/// Splits ClientHello into valid TLS records and drops `records[0]` at low TTL (`disorder_ttl`)
/// before sending remaining records at full TTL to trigger out-of-order retransmission.
pub async fn write_tls_record_disorder(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    disorder_ttl: u8,
) -> io::Result<()> {
    if payload.len() <= 4 {
        stream.write_all(payload).await?;
        return stream.flush().await;
    }
    let _ = stream.set_nodelay(true);

    let mut cuts = vec![5 + split_chunk_len.max(1)];
    if let Some((sni_off, sni_len)) = find_sni_span(payload) {
        cuts.push(sni_off + 1);
        cuts.push(sni_off + (sni_len / 2).max(1));
    }
    let Some(records) = build_tls_record_split(payload, &cuts) else {
        return write_disorder_client_hello(stream, payload, split_chunk_len, disorder_ttl).await;
    };
    if records.len() < 2 {
        return write_disorder_client_hello(stream, payload, split_chunk_len, disorder_ttl).await;
    }

    let Ok(ttl_guard) = TtlHopGuard::enter(stream, disorder_ttl.clamp(1, 32)) else {
        return write_tls_record_split(stream, payload, split_chunk_len, true).await;
    };
    write_all_immut(stream, &records[0]).await?;
    tokio::time::sleep(Duration::from_millis(3)).await;
    drop(ttl_guard);

    if records.len() == 2 && records[1].len() >= 3 {
        let tail = &records[1];
        for chunk in [&tail[..1], &tail[1..2], &tail[2..]] {
            tokio::task::yield_now().await;
            tokio::time::sleep(SPLIT_SEGMENT_GAP).await;
            stream.write_all(chunk).await?;
            stream.flush().await?;
        }
    } else {
        for rec in &records[1..] {
            tokio::task::yield_now().await;
            tokio::time::sleep(SPLIT_SEGMENT_GAP).await;
            stream.write_all(rec).await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

/// Serializable runtime counters exposed to Android UI and FFI callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileStatsSnapshot {
    pub running: bool,
    pub mode: AndroidCompatMode,
    pub connections_total: u64,
    pub tg_ws_connections: u64,
    #[serde(default)]
    pub mtproto_tunneled: u64,
    pub split_hellos_sent: u64,
    #[serde(default)]
    pub doh_queries: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Default)]
pub(crate) struct MobileSocksStats {
    pub(crate) connections_total: AtomicU64,
    pub(crate) doh_queries: AtomicU64,
    pub(crate) bytes_tx: AtomicU64,
    pub(crate) bytes_rx: AtomicU64,
}

/// Platform TUN descriptor passed into [`MobileRuntime::start_with_tun`].
#[cfg(unix)]
pub type TunFdArg = std::os::fd::OwnedFd;
/// Platform TUN descriptor passed into [`MobileRuntime::start_with_tun`].
#[cfg(not(unix))]
pub type TunFdArg = i32;

/// Background mobile runtime hosting `zerodpi-tgproxy` and local SOCKS5/desync listeners.
pub struct MobileRuntime {
    config: MobileConfig,
    listen_addr: SocketAddr,
    tg_proxy_addr: Option<SocketAddr>,
    tg_stats: Arc<TgProxyStats>,
    socks_stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    tokio_rt: Option<tokio::runtime::Runtime>,
}

impl MobileRuntime {
    /// Validates `config`, optionally verifies its `zdpi1:...` share code,
    /// binds listeners, and launches the local SOCKS5 TLS-desync proxy + `zerodpi-tgproxy`.
    pub fn start(config: MobileConfig) -> Result<Self, MobileError> {
        Self::start_with_tun(config, None)
    }

    /// Launches [`MobileRuntime`] and, when `tun_fd` is provided on Unix/Android,
    /// starts the pure-Rust Mode B TUN dataplane owning `tun_fd`.
    pub fn start_with_tun(
        config: MobileConfig,
        tun_fd: Option<TunFdArg>,
    ) -> Result<Self, MobileError> {
        config.validate()?;

        let decoded_genome = config
            .strategy_share_code
            .as_deref()
            .map(StrategyGenome::from_share_code)
            .transpose()
            .map_err(MobileError::InvalidShareCode)?;

        let desync_policy = derive_runtime_policy(&config, decoded_genome.as_ref());
        let effective_split_len = desync_policy.default_rule.split_chunk_len;
        #[cfg_attr(not(unix), allow(unused_variables))]
        let effective_ttl = desync_policy.default_rule.fake_ttl;

        let requested_listen = config.parsed_listen_addr()?;
        let requested_tg = config.parsed_tg_proxy_addr()?;

        let tokio_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("zerodpi-mobile")
            .enable_all()
            .build()
            .map_err(|e| MobileError::Runtime(format!("failed to build tokio runtime: {e}")))?;

        let (listen_listener, listen_addr) = tokio_rt.block_on(async {
            let listener = TcpListener::bind(requested_listen).await?;
            let addr = listener.local_addr()?;
            Ok::<_, std::io::Error>((listener, addr))
        })?;

        let separate_tg_listener = match requested_tg {
            Some(tg_req) if tg_req != requested_listen => {
                let (listener, addr) = tokio_rt.block_on(async {
                    let listener = TcpListener::bind(tg_req).await?;
                    let addr = listener.local_addr()?;
                    Ok::<_, std::io::Error>((listener, addr))
                })?;
                Some((listener, addr))
            }
            _ => None,
        };

        let tg_stats = Arc::new(TgProxyStats::default());
        let socks_stats = Arc::new(MobileSocksStats::default());
        let split_hellos_sent = Arc::new(AtomicU64::new(0));
        let running = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut tasks = Vec::new();
        let actual_tg_addr = if let Some((tg_listener, tg_addr)) = separate_tg_listener {
            let tg_cfg = TgProxyConfig {
                bind_addr: tg_addr,
                split_client_hello: true,
                split_chunk_len: effective_split_len,
                relay_url: config.tg_relay_url.clone(),
                relay_fallback_only: true,
                allow_direct_passthrough: true,
                mtproto_secret: Some(DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string()),
                ..Default::default()
            };
            let tg_stats_clone = Arc::clone(&tg_stats);
            let tg_shutdown = shutdown_rx.clone();
            tasks.push(tokio_rt.spawn(async move {
                let _ = run_tg_proxy_on_listener(tg_listener, tg_cfg, tg_stats_clone, tg_shutdown)
                    .await;
            }));
            Some(tg_addr)
        } else if requested_tg.is_some() {
            Some(listen_addr)
        } else {
            None
        };

        let tg_forward_addr = actual_tg_addr.filter(|&a| a != listen_addr);
        let socks_stats_srv = Arc::clone(&socks_stats);
        let split_counter = Arc::clone(&split_hellos_sent);
        let primary_shutdown = shutdown_rx.clone();
        let policy_for_socks = desync_policy.clone();
        tasks.push(tokio_rt.spawn(async move {
            let _ = serve_mobile_socks5_listener(
                listen_listener,
                policy_for_socks,
                tg_forward_addr,
                socks_stats_srv,
                split_counter,
                primary_shutdown,
            )
            .await;
        }));

        let has_tun = tun_fd.is_some();
        push_mobile_log(format!(
            "Runtime started: mode={} desync={:?} split={} ttl={:?} doh={} direct={} tun={has_tun}",
            config.mode.as_str(),
            desync_policy.default_rule.desync_kind,
            desync_policy.default_rule.split_chunk_len,
            desync_policy.default_rule.fake_ttl,
            desync_policy.enable_doh,
            desync_policy.direct_domains.len(),
        ));

        if let Some(raw_tun_fd) = tun_fd {
            #[cfg(unix)]
            {
                let udp_ttl = effective_ttl.unwrap_or(4);
                let tun_stats = Arc::clone(&socks_stats);
                let tun_splits = Arc::clone(&split_hellos_sent);
                let tun_shutdown = shutdown_rx;
                let tun_handle = tokio_rt
                    .block_on(async move {
                        crate::tun_vpn::spawn_tun_fd_pump(
                            raw_tun_fd,
                            desync_policy,
                            udp_ttl,
                            tg_forward_addr,
                            tun_stats,
                            tun_splits,
                            tun_shutdown,
                        )
                    })
                    .map_err(|e| {
                        MobileError::Runtime(format!("failed to start Mode B TUN: {e}"))
                    })?;
                tasks.push(tun_handle);
            }
            #[cfg(not(unix))]
            {
                let _ = raw_tun_fd;
                return Err(MobileError::Runtime(
                    "Mode B TUN dataplane requires Unix/Android".to_string(),
                ));
            }
        }

        Ok(Self {
            config,
            listen_addr,
            tg_proxy_addr: actual_tg_addr,
            tg_stats,
            socks_stats,
            split_hellos_sent,
            running,
            shutdown_tx,
            tasks,
            tokio_rt: Some(tokio_rt),
        })
    }

    /// Returns the actual bound local SOCKS5 address.
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Returns the actual bound Telegram WebSocket proxy address, if enabled.
    pub fn tg_proxy_addr(&self) -> Option<SocketAddr> {
        self.tg_proxy_addr
    }

    /// Returns the active [`MobileConfig`].
    pub fn config(&self) -> &MobileConfig {
        &self.config
    }

    /// Returns the most recent proxy/WebSocket error recorded by the Telegram proxy, if any.
    pub fn last_error(&self) -> Option<String> {
        self.tg_stats.last_error()
    }

    /// Returns `true` when at least one Telegram DC2/DC4 tunnel has succeeded cleanly.
    pub fn dc24_healthy(&self) -> bool {
        self.tg_stats
            .dc_snapshot()
            .into_iter()
            .filter(|d| d.dc == 2 || d.dc == 4)
            .map(|d| d.ok)
            .sum::<u64>()
            > 0
    }

    /// Returns the native MTProto `tg://proxy?...` deep link for the active Telegram proxy listener.
    pub fn mtproto_link(&self) -> Option<String> {
        self.tg_proxy_addr
            .map(|addr| build_tg_mtproto_links(addr, DEFAULT_LOCAL_MTPROTO_SECRET_HEX).0)
    }

    /// Returns a point-in-time snapshot of mobile runtime counters.
    pub fn stats(&self) -> MobileStatsSnapshot {
        let tg = self.tg_stats.snapshot();
        let socks_conns = self.socks_stats.connections_total.load(Ordering::Relaxed);
        let socks_tx = self.socks_stats.bytes_tx.load(Ordering::Relaxed);
        let socks_rx = self.socks_stats.bytes_rx.load(Ordering::Relaxed);
        MobileStatsSnapshot {
            running: self.running.load(Ordering::Acquire),
            mode: self.config.mode,
            connections_total: tg.total_connections.saturating_add(socks_conns),
            tg_ws_connections: tg.tg_ws_tunneled,
            mtproto_tunneled: tg.mtproto_tunneled,
            split_hellos_sent: self.split_hellos_sent.load(Ordering::Relaxed),
            doh_queries: self.socks_stats.doh_queries.load(Ordering::Relaxed),
            bytes_tx: tg.bytes_tx.saturating_add(socks_tx),
            bytes_rx: tg.bytes_rx.saturating_add(socks_rx),
        }
    }

    /// Signals shutdown and waits briefly for background proxy tasks to exit.
    pub fn stop(&mut self) {
        let was_running = self.running.swap(false, Ordering::AcqRel);
        if was_running {
            push_mobile_log("Runtime stopping");
        }
        let _ = self.shutdown_tx.send(true);

        if let Some(rt) = self.tokio_rt.take() {
            let tasks = std::mem::take(&mut self.tasks);
            rt.block_on(async move {
                for task in tasks {
                    let _ = tokio::time::timeout(Duration::from_millis(250), task).await;
                }
            });
            rt.shutdown_timeout(Duration::from_millis(500));
        }
    }
}

impl Drop for MobileRuntime {
    fn drop(&mut self) {
        self.stop();
    }
}

fn derive_runtime_policy(
    config: &MobileConfig,
    decoded_genome: Option<&StrategyGenome>,
) -> SocksDesyncPolicy {
    let (translated_primary, translated_map) = decoded_genome
        .map(translate_pc_genome_to_mobile)
        .unwrap_or((
            MobileDesyncRule {
                desync_kind: MobileDesyncKind::TlsRecordSplit,
                split_chunk_len: 2,
                fake_ttl: None,
            },
            MobileBranchMap::default(),
        ));

    let fallback_split = if config.split_chunk_len > 0 {
        config.split_chunk_len
    } else if decoded_genome.is_some() {
        translated_primary.split_chunk_len
    } else {
        0
    };

    let default_rule = MobileDesyncRule {
        desync_kind: config.desync_kind.unwrap_or(translated_primary.desync_kind),
        split_chunk_len: fallback_split,
        fake_ttl: config.fake_ttl.or(translated_primary.fake_ttl),
    };

    let direct_domains = Arc::new(config.direct_domains.clone());
    let enable_doh = config.enable_doh;

    if let Some(map) = config.branch_policies {
        SocksDesyncPolicy::from_branch_map(default_rule, map, direct_domains, enable_doh)
    } else if decoded_genome.is_some() {
        SocksDesyncPolicy {
            default_rule,
            google_rule: translated_map.google,
            discord_cf_rule: translated_map.discord_cf,
            direct_domains,
            enable_doh,
        }
    } else {
        SocksDesyncPolicy::from_rule(default_rule, direct_domains, enable_doh)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SocksDesyncPolicy {
    pub(crate) default_rule: MobileDesyncRule,
    pub(crate) google_rule: Option<MobileDesyncRule>,
    pub(crate) discord_cf_rule: Option<MobileDesyncRule>,
    pub(crate) direct_domains: Arc<Vec<String>>,
    pub(crate) enable_doh: bool,
}

impl SocksDesyncPolicy {
    #[cfg(test)]
    pub(crate) fn single(
        desync_kind: MobileDesyncKind,
        split_chunk_len: usize,
        fake_ttl: Option<u8>,
    ) -> Self {
        Self {
            default_rule: MobileDesyncRule {
                desync_kind,
                split_chunk_len,
                fake_ttl,
            },
            google_rule: None,
            discord_cf_rule: None,
            direct_domains: Arc::new(Vec::new()),
            enable_doh: true,
        }
    }

    pub(crate) fn from_rule(
        rule: MobileDesyncRule,
        direct_domains: Arc<Vec<String>>,
        enable_doh: bool,
    ) -> Self {
        Self {
            default_rule: rule,
            google_rule: None,
            discord_cf_rule: None,
            direct_domains,
            enable_doh,
        }
    }

    pub(crate) fn from_branch_map(
        default_rule: MobileDesyncRule,
        map: MobileBranchMap,
        direct_domains: Arc<Vec<String>>,
        enable_doh: bool,
    ) -> Self {
        Self {
            default_rule: map.general.unwrap_or(default_rule),
            google_rule: map.google,
            discord_cf_rule: map.discord_cf,
            direct_domains,
            enable_doh,
        }
    }

    pub(crate) fn is_direct_domain(&self, host: &str) -> bool {
        is_domain_in_list(host, &self.direct_domains)
    }

    pub(crate) fn rule_for_sni(&self, sni: Option<&str>) -> MobileDesyncRule {
        let Some(host) = sni else {
            return self.default_rule;
        };
        match classify_sni_branch(host) {
            MobileBranchKind::Google => self.google_rule.unwrap_or(self.default_rule),
            MobileBranchKind::DiscordCloudflare => {
                self.discord_cf_rule.unwrap_or(self.default_rule)
            }
            MobileBranchKind::General => self.default_rule,
        }
    }
}

type FirstWriteFuture = Pin<Box<dyn Future<Output = io::Result<(TcpStream, usize)>> + Send>>;

enum FirstWriteState {
    PendingFirst,
    SendingFirst(FirstWriteFuture),
    PassThrough,
    Poisoned,
}

/// Wraps a `TcpStream` so the initial TLS ClientHello written by `tokio-rustls` is sent via
/// [`send_desynced_client_hello`], while all subsequent TLS records flow transparently.
pub(crate) struct DesyncFirstWriteStream {
    stream: Option<TcpStream>,
    rule: MobileDesyncRule,
    state: FirstWriteState,
}

impl DesyncFirstWriteStream {
    pub(crate) fn new(stream: TcpStream, rule: MobileDesyncRule) -> Self {
        Self {
            stream: Some(stream),
            rule,
            state: FirstWriteState::PendingFirst,
        }
    }

    fn poll_in_flight(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        if let FirstWriteState::SendingFirst(ref mut fut) = self.state {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok((tcp, n))) => {
                    self.stream = Some(tcp);
                    self.state = FirstWriteState::PassThrough;
                    return Poll::Ready(Ok(Some(n)));
                }
                Poll::Ready(Err(err)) => {
                    self.state = FirstWriteState::Poisoned;
                    return Poll::Ready(Err(err));
                }
            }
        }
        Poll::Ready(Ok(None))
    }
}

impl AsyncRead for DesyncFirstWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.poll_in_flight(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(_)) => {}
        }
        let Some(ref mut tcp) = self.stream else {
            return Poll::Ready(Err(io::Error::other("desync stream unavailable")));
        };
        Pin::new(tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for DesyncFirstWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.state {
                FirstWriteState::PendingFirst => {
                    if is_tls_client_hello(buf) {
                        let Some(mut tcp) = self.stream.take() else {
                            self.state = FirstWriteState::Poisoned;
                            return Poll::Ready(Err(io::Error::other("desync stream missing")));
                        };
                        let data = buf.to_vec();
                        let len = data.len();
                        let rule = self.rule;
                        let fut = Box::pin(async move {
                            let _ = send_desynced_client_hello(&mut tcp, &data, rule).await?;
                            Ok((tcp, len))
                        });
                        self.state = FirstWriteState::SendingFirst(fut);
                    } else {
                        self.state = FirstWriteState::PassThrough;
                    }
                }
                FirstWriteState::SendingFirst(_) => match self.poll_in_flight(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(Some(n))) => return Poll::Ready(Ok(n.min(buf.len()))),
                    Poll::Ready(Ok(None)) => {}
                },
                FirstWriteState::PassThrough => {
                    let Some(ref mut tcp) = self.stream else {
                        return Poll::Ready(Err(io::Error::other("desync stream missing")));
                    };
                    return Pin::new(tcp).poll_write(cx, buf);
                }
                FirstWriteState::Poisoned => {
                    return Poll::Ready(Err(io::Error::other("desync stream poisoned")));
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_in_flight(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(_)) => {}
        }
        let Some(ref mut tcp) = self.stream else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_in_flight(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(_)) => {}
        }
        let Some(ref mut tcp) = self.stream else {
            return Poll::Ready(Ok(()));
        };
        Pin::new(tcp).poll_shutdown(cx)
    }
}

/// Applies the configured mobile rootless desync technique when sending `payload` to `stream`.
/// Returns `true` when an active desync/split technique was used (or `false` for direct/passthrough).
pub(crate) async fn send_desynced_client_hello(
    stream: &mut TcpStream,
    payload: &[u8],
    rule: MobileDesyncRule,
) -> io::Result<bool> {
    let MobileDesyncRule {
        desync_kind,
        split_chunk_len,
        fake_ttl,
    } = rule;
    match desync_kind {
        MobileDesyncKind::Direct => {
            stream.write_all(payload).await?;
            stream.flush().await?;
            Ok(false)
        }
        MobileDesyncKind::TcpSplit => {
            if split_chunk_len == 0 {
                stream.write_all(payload).await?;
                stream.flush().await?;
                Ok(false)
            } else {
                write_split_tls_client_hello(stream, payload, split_chunk_len).await?;
                Ok(true)
            }
        }
        MobileDesyncKind::OobSplit => {
            write_oob_split_client_hello(stream, payload, split_chunk_len).await?;
            Ok(true)
        }
        MobileDesyncKind::TlsRecordSplit => {
            write_tls_record_split(stream, payload, split_chunk_len, false).await?;
            Ok(true)
        }
        MobileDesyncKind::TlsRecordMulti => {
            write_tls_record_split(stream, payload, split_chunk_len, true).await?;
            Ok(true)
        }
        MobileDesyncKind::TlsRecordOob => {
            write_tls_record_oob(stream, payload, split_chunk_len).await?;
            Ok(true)
        }
        MobileDesyncKind::TlsRecordSniOne => {
            write_tls_record_sni_four_frag(stream, payload).await?;
            Ok(true)
        }
        MobileDesyncKind::TcpDisorder => {
            write_disorder_client_hello(stream, payload, split_chunk_len, fake_ttl.unwrap_or(1))
                .await?;
            Ok(true)
        }
        MobileDesyncKind::TlsRecordDisorder => {
            write_tls_record_disorder(stream, payload, split_chunk_len, fake_ttl.unwrap_or(1))
                .await?;
            Ok(true)
        }
        MobileDesyncKind::Disoob => {
            write_disoob_client_hello(stream, payload, split_chunk_len, fake_ttl.unwrap_or(1))
                .await?;
            Ok(true)
        }
        MobileDesyncKind::TcpFakeTtl => {
            write_fake_ttl_sendfile_client_hello(
                stream,
                payload,
                split_chunk_len,
                fake_ttl.unwrap_or(4),
            )
            .await?;
            Ok(true)
        }
        MobileDesyncKind::TlsRecFakeTtl => {
            write_tlsrec_fake_ttl_client_hello(
                stream,
                payload,
                split_chunk_len,
                fake_ttl.unwrap_or(5),
            )
            .await?;
            Ok(true)
        }
        MobileDesyncKind::TcpFakeHead => {
            write_fake_head_sendfile_client_hello(
                stream,
                payload,
                split_chunk_len.max(2),
                fake_ttl.unwrap_or(5),
            )
            .await?;
            Ok(true)
        }
        MobileDesyncKind::TcpDisorderHead => {
            write_disorder_head_client_hello(
                stream,
                payload,
                split_chunk_len.max(1),
                fake_ttl.unwrap_or(5),
            )
            .await?;
            Ok(true)
        }
    }
}

async fn serve_mobile_socks5_listener(
    listener: TcpListener,
    policy: SocksDesyncPolicy,
    tg_forward_addr: Option<SocketAddr>,
    stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(512));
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
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                let st = Arc::clone(&stats);
                let sp = Arc::clone(&split_hellos_sent);
                let pol = policy.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = handle_mobile_socks5_client(
                        stream,
                        pol,
                        tg_forward_addr,
                        st,
                        sp,
                    ).await;
                });
            }
        }
    }
    Ok(())
}

async fn send_socks5_reply(client: &mut TcpStream, rep: u8) -> io::Result<()> {
    let reply = [0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    client.write_all(&reply).await
}

async fn handle_mobile_socks5_client(
    mut client: TcpStream,
    policy: SocksDesyncPolicy,
    tg_forward_addr: Option<SocketAddr>,
    stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
) -> io::Result<()> {
    stats.connections_total.fetch_add(1, Ordering::Relaxed);
    let _ = client.set_nodelay(true);

    let (target_host, parsed_ip, raw_req, port) =
        tokio::time::timeout(Duration::from_secs(9), async {
            let mut hdr = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut hdr))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting timeout")
                })??;
            if hdr[0] != 0x05 || hdr[1] == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid SOCKS5 greeting",
                ));
            }
            let mut methods = vec![0u8; usize::from(hdr[1])];
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut methods))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 methods timeout"))??;
            if !methods.contains(&0x00) {
                let _ = client.write_all(&[0x05, 0xFF]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 NO_AUTH required",
                ));
            }
            client.write_all(&[0x05, 0x00]).await?;

            let mut req_head = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut req_head))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 request timeout"))??;
            if req_head[0] != 0x05 || req_head[1] != 0x01 {
                let _ = send_socks5_reply(&mut client, 0x07).await;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "only SOCKS5 CONNECT is supported",
                ));
            }

            let atyp = req_head[3];
            let mut raw_req = vec![0x05, 0x01, 0x00, atyp];
            let (target_host, parsed_ip) = match atyp {
                0x01 => {
                    let mut b = [0u8; 4];
                    client.read_exact(&mut b).await?;
                    raw_req.extend_from_slice(&b);
                    let ip = IpAddr::V4(Ipv4Addr::from(b));
                    (ip.to_string(), Some(ip))
                }
                0x03 => {
                    let mut len_b = [0u8; 1];
                    client.read_exact(&mut len_b).await?;
                    let len = usize::from(len_b[0]);
                    if len == 0 {
                        let _ = send_socks5_reply(&mut client, 0x08).await;
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty domain"));
                    }
                    let mut dom = vec![0u8; len];
                    client.read_exact(&mut dom).await?;
                    let dom_str = std::str::from_utf8(&dom)
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 domain"))?
                        .trim()
                        .to_string();
                    if dom_str.is_empty()
                        || dom_str.chars().any(|c| c.is_control() || c.is_whitespace())
                    {
                        let _ = send_socks5_reply(&mut client, 0x08).await;
                        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad domain"));
                    }
                    raw_req.push(len_b[0]);
                    raw_req.extend_from_slice(&dom);
                    let ip_opt = dom_str.parse::<IpAddr>().ok();
                    (dom_str, ip_opt)
                }
                0x04 => {
                    let mut b = [0u8; 16];
                    client.read_exact(&mut b).await?;
                    raw_req.extend_from_slice(&b);
                    let ip = IpAddr::V6(Ipv6Addr::from(b));
                    (ip.to_string(), Some(ip))
                }
                _ => {
                    let _ = send_socks5_reply(&mut client, 0x08).await;
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad ATYP"));
                }
            };
            let mut port_b = [0u8; 2];
            client.read_exact(&mut port_b).await?;
            raw_req.extend_from_slice(&port_b);
            let port = u16::from_be_bytes(port_b);
            if port == 0 {
                let _ = send_socks5_reply(&mut client, 0x05).await;
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "port 0"));
            }

            Ok::<_, io::Error>((target_host, parsed_ip, raw_req, port))
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    if let Some(ip) = parsed_ip
        && is_telegram_ip(ip)
        && let Some(tg_addr) = tg_forward_addr
    {
        let mut tg_stream = match TcpStream::connect(tg_addr).await {
            Ok(s) => s,
            Err(e) => {
                let _ = send_socks5_reply(&mut client, 0x05).await;
                return Err(e);
            }
        };
        tg_stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut s_rep = [0u8; 2];
        tg_stream.read_exact(&mut s_rep).await?;
        if s_rep != [0x05, 0x00] {
            let _ = send_socks5_reply(&mut client, 0x05).await;
            return Err(io::Error::other("upstream tg-proxy auth failed"));
        }
        tg_stream.write_all(&raw_req).await?;
        let mut conn_rep = [0u8; 4];
        tg_stream.read_exact(&mut conn_rep).await?;
        if conn_rep[1] != 0x00 {
            let _ = send_socks5_reply(&mut client, conn_rep[1]).await;
            return Err(io::Error::other("upstream tg-proxy CONNECT rejected"));
        }
        match conn_rep[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                tg_stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                tg_stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut l = [0u8; 1];
                tg_stream.read_exact(&mut l).await?;
                let mut skip = vec![0u8; usize::from(l[0]) + 2];
                tg_stream.read_exact(&mut skip).await?;
            }
            _ => {}
        }
        send_socks5_reply(&mut client, 0x00).await?;
        let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut tg_stream).await?;
        stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
        stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
        return Ok(());
    }

    let connect_target = match parsed_ip {
        Some(ip) => SocketAddr::new(ip, port).to_string(),
        None => format!("{target_host}:{port}"),
    };
    let mut upstream = match connect_protected_tcp(&connect_target, Duration::from_secs(6)).await {
        Ok(s) => s,
        Err(e) => {
            let _ = send_socks5_reply(&mut client, 0x05).await;
            return Err(e);
        }
    };
    let _ = upstream.set_nodelay(true);
    send_socks5_reply(&mut client, 0x00).await?;

    let mut first_buf = vec![0u8; 4096];
    let first_n =
        match tokio::time::timeout(Duration::from_secs(2), client.read(&mut first_buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(e),
            Err(_) => 0,
        };

    if first_n > 0 {
        let first_pkt = &first_buf[..first_n];
        stats.bytes_tx.fetch_add(first_n as u64, Ordering::Relaxed);
        let sni = extract_tls_sni_str(first_pkt).unwrap_or(target_host.as_str());
        let protect_bypass = is_hard_protected_domain(sni)
            || is_hard_protected_domain(&target_host)
            || policy.is_direct_domain(sni)
            || policy.is_direct_domain(&target_host);
        if !protect_bypass && is_tls_client_hello(first_pkt) {
            let rule = policy.rule_for_sni(Some(sni));
            if send_desynced_client_hello(&mut upstream, first_pkt, rule).await? {
                split_hellos_sent.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            upstream.write_all(first_pkt).await?;
            upstream.flush().await?;
        }
    }

    let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
    stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
    stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::*;
    use crate::auto_probe::build_probe_client_hello;

    #[test]
    fn mobile_runtime_socks5_splits_tls_client_hello_and_counts_splits() {
        let hello = build_probe_client_hello("www.youtube.com");
        let expected_hs_len = hello.len() - 5;
        let mock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = mock.local_addr().unwrap();

        let mock_task = std::thread::spawn(move || -> usize {
            let (mut sock, _) = mock.accept().unwrap();
            let _ = sock.set_read_timeout(Some(Duration::from_millis(2000)));
            let mut raw = Vec::new();
            let mut buf = [0u8; 512];
            loop {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        raw.extend_from_slice(&buf[..n]);
                        let mut pos = 0usize;
                        let mut records = 0usize;
                        let mut total_hs = 0usize;
                        while pos + 5 <= raw.len() {
                            if raw[pos] != 0x16 || raw[pos + 1] != 0x03 {
                                break;
                            }
                            let rlen = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
                            if pos + 5 + rlen > raw.len() {
                                break;
                            }
                            records += 1;
                            total_hs += rlen;
                            pos += 5 + rlen;
                        }
                        if records >= 2 && total_hs == expected_hs_len && pos == raw.len() {
                            let _ = sock.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
                            let _ = sock.flush();
                            let _ = sock.shutdown(std::net::Shutdown::Write);
                            let mut drain = [0u8; 128];
                            while matches!(sock.read(&mut drain), Ok(m) if m > 0) {}
                            return records;
                        }
                    }
                }
            }
            0
        });

        let cfg = MobileConfig {
            mode: AndroidCompatMode::ModeAStandaloneProxy,
            listen_addr: "127.0.0.1:0".to_string(),
            tg_proxy_addr: Some("127.0.0.1:0".to_string()),
            desync_kind: Some(MobileDesyncKind::TlsRecordSplit),
            split_chunk_len: 2,
            ..Default::default()
        };
        let mut rt = MobileRuntime::start(cfg).unwrap();
        let socks_addr = rt.listen_addr();

        let mut client = std::net::TcpStream::connect(socks_addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(1000)))
            .unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).unwrap();
        let mut g = [0u8; 2];
        client.read_exact(&mut g).unwrap();
        assert_eq!(g, [0x05, 0x00]);

        let IpAddr::V4(v4) = mock_addr.ip() else {
            unreachable!()
        };
        let mut req = vec![0x05, 0x01, 0x00, 0x01];
        req.extend_from_slice(&v4.octets());
        req.extend_from_slice(&mock_addr.port().to_be_bytes());
        client.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).unwrap();
        assert_eq!(rep[1], 0x00);

        let hello = build_probe_client_hello("www.youtube.com");
        client.write_all(&hello).unwrap();
        let mut server_hello = [0u8; 7];
        client.read_exact(&mut server_hello).unwrap();
        assert_eq!(&server_hello[..2], &[0x16, 0x03]);
        drop(client);

        let records = mock_task.join().unwrap();
        assert!(records >= 2, "expected split TLS records, got {records}");
        let st = rt.stats();
        assert_eq!(st.split_hellos_sent, 1);
        assert!(st.connections_total >= 1);
        rt.stop();
    }

    #[tokio::test]
    async fn oob_and_four_frag_splitters_deliver_complete_client_hello() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let hello = build_probe_client_hello("www.youtube.com");
        for kind in ["oob_split", "tls_rec_oob", "tls_rec_four"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut out = Vec::new();
                let _ = s.read_to_end(&mut out).await;
                out
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            match kind {
                "oob_split" => write_oob_split_client_hello(&mut client, &hello, 1)
                    .await
                    .unwrap(),
                "tls_rec_oob" => write_tls_record_oob(&mut client, &hello, 1).await.unwrap(),
                "tls_rec_four" => write_tls_record_sni_four_frag(&mut client, &hello)
                    .await
                    .unwrap(),
                _ => unreachable!(),
            }
            client.shutdown().await.unwrap();
            drop(client);

            let received = srv.await.unwrap();
            if kind == "oob_split" {
                assert_eq!(received, hello);
            } else {
                // Reassemble handshake records
                let mut pos = 0usize;
                let mut hs = Vec::new();
                let mut recs = 0usize;
                while pos + 5 <= received.len() {
                    assert_eq!(received[pos], 0x16);
                    let rlen = u16::from_be_bytes([received[pos + 3], received[pos + 4]]) as usize;
                    hs.extend_from_slice(&received[pos + 5..pos + 5 + rlen]);
                    pos += 5 + rlen;
                    recs += 1;
                }
                assert_eq!(pos, received.len());
                assert!(recs >= 3, "{kind} expected >=3 TLS records, got {recs}");
                assert_eq!(hs, &hello[5..]);
            }
        }
    }

    #[tokio::test]
    async fn disorder_splitters_deliver_exact_client_hello_and_restore_ttl() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let hello = build_probe_client_hello("www.youtube.com");
        for kind in ["tcp_disorder", "tls_rec_disorder"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut out = Vec::new();
                let _ = s.read_to_end(&mut out).await;
                out
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            let original_ttl = get_ttl_hop_limit(&client).unwrap();
            match kind {
                "tcp_disorder" => write_disorder_client_hello(&mut client, &hello, 1, 1)
                    .await
                    .unwrap(),
                "tls_rec_disorder" => write_tls_record_disorder(&mut client, &hello, 1, 1)
                    .await
                    .unwrap(),
                _ => unreachable!(),
            }
            assert_eq!(
                get_ttl_hop_limit(&client).unwrap(),
                original_ttl,
                "{kind} must restore original TTL"
            );
            client.shutdown().await.unwrap();
            drop(client);

            let received = srv.await.unwrap();
            if kind == "tcp_disorder" {
                assert_eq!(received, hello);
            } else {
                let mut pos = 0usize;
                let mut hs = Vec::new();
                let mut recs = 0usize;
                while pos + 5 <= received.len() {
                    assert_eq!(received[pos], 0x16);
                    let rlen = u16::from_be_bytes([received[pos + 3], received[pos + 4]]) as usize;
                    hs.extend_from_slice(&received[pos + 5..pos + 5 + rlen]);
                    pos += 5 + rlen;
                    recs += 1;
                }
                assert_eq!(pos, received.len());
                assert!(recs >= 3, "{kind} expected >=3 TLS records, got {recs}");
                assert_eq!(hs, &hello[5..]);
            }
        }
    }

    #[tokio::test]
    async fn fake_ttl_sendfile_and_disoob_deliver_hello_and_restore_ttl() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let hello = build_probe_client_hello("www.youtube.com");
        assert_eq!(hello[0], 0x16);
        let fake_head = build_fake_tls_prefix(&hello[..2], &hello);
        assert_eq!(fake_head, vec![0x17, hello[1]]);

        let fake_prefix = build_fake_tls_prefix(&hello[..40], &hello);
        assert_eq!(fake_prefix.len(), 40);
        assert_ne!(&fake_prefix[..], &hello[..40]);

        let (sni_off, sni_len) = find_sni_span(&hello).expect("probe hello has SNI");
        let cut = sni_off + sni_len;
        let fake_full = build_fake_tls_prefix(&hello[..cut], &hello);
        assert_eq!(fake_full.len(), cut);
        assert_eq!(&fake_full[sni_off..cut], b"max.rumax.rumax");
        let sid_len = usize::from(fake_full[43]);
        let cs_off = 44 + sid_len;
        let cs_len = usize::from(u16::from_be_bytes([
            fake_full[cs_off],
            fake_full[cs_off + 1],
        ]));
        assert!(cs_len >= 2);
        for chunk in fake_full[cs_off + 2..cs_off + 2 + cs_len]
            .as_chunks::<2>()
            .0
        {
            assert_eq!(chunk, &[0x0A, 0x0A]);
        }

        for kind in [
            "tcp_fake_ttl",
            "disoob",
            "tcp_fake_head",
            "tcp_disorder_head",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut out = Vec::new();
                let _ = s.read_to_end(&mut out).await;
                out
            });
            let mut client = TcpStream::connect(addr).await.unwrap();
            let original_ttl = get_ttl_hop_limit(&client).unwrap();
            match kind {
                "tcp_fake_ttl" => write_fake_ttl_sendfile_client_hello(&mut client, &hello, 0, 4)
                    .await
                    .unwrap(),
                "disoob" => write_disoob_client_hello(&mut client, &hello, 1, 1)
                    .await
                    .unwrap(),
                "tcp_fake_head" => write_fake_head_sendfile_client_hello(&mut client, &hello, 2, 5)
                    .await
                    .unwrap(),
                "tcp_disorder_head" => write_disorder_head_client_hello(&mut client, &hello, 1, 5)
                    .await
                    .unwrap(),
                _ => unreachable!(),
            }
            assert_eq!(
                get_ttl_hop_limit(&client).unwrap(),
                original_ttl,
                "{kind} must restore original TTL"
            );
            client.shutdown().await.unwrap();
            drop(client);
            let received = srv.await.unwrap();
            assert_eq!(received, hello, "{kind} payload mismatch");
        }

        // Verify TlsRecFakeTtl delivers 2 valid TLS records whose bodies concatenate to `hello[5..]`
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out).await;
            out
        });
        let mut client = TcpStream::connect(addr).await.unwrap();
        let original_ttl = get_ttl_hop_limit(&client).unwrap();
        write_tlsrec_fake_ttl_client_hello(&mut client, &hello, 1, 5)
            .await
            .unwrap();
        assert_eq!(
            get_ttl_hop_limit(&client).unwrap(),
            original_ttl,
            "tlsrec_fake_ttl must restore original TTL"
        );
        client.shutdown().await.unwrap();
        drop(client);
        let rec_bytes = srv.await.unwrap();
        let mut pos = 0usize;
        let mut rec_count = 0usize;
        let mut merged_body = Vec::new();
        while pos < rec_bytes.len() {
            assert!(pos + 5 <= rec_bytes.len());
            assert_eq!(rec_bytes[pos], 0x16);
            let rlen = usize::from(u16::from_be_bytes([rec_bytes[pos + 3], rec_bytes[pos + 4]]));
            assert!(pos + 5 + rlen <= rec_bytes.len());
            merged_body.extend_from_slice(&rec_bytes[pos + 5..pos + 5 + rlen]);
            pos += 5 + rlen;
            rec_count += 1;
        }
        assert_eq!(rec_count, 2);
        assert_eq!(merged_body, &hello[5..]);
    }
}
