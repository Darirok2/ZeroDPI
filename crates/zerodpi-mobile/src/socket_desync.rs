//! Rootless Android-compatible socket desync helpers and embedded Tokio runtime
//! hosting `zerodpi-tgproxy` and local SOCKS5/TLS-split forwarding.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use zerodpi_engine::genome::StrategyGenome;
use zerodpi_engine::is_hard_protected_domain;
use zerodpi_tgproxy::{
    DEFAULT_LOCAL_MTPROTO_SECRET_HEX, TgProxyConfig, TgProxyStats, build_tg_mtproto_links,
    find_sni_offset, is_telegram_ip, is_tls_client_hello, run_tg_proxy_on_listener,
};

use crate::auto_probe::MobileDesyncKind;
use crate::modes::{AndroidCompatMode, MobileConfig, MobileError};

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
    pub fn protect_raw_fd(fd: RawFd) -> io::Result<()> {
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

/// Protects an outgoing TCP socket from VPN routing loops when running inside
/// Android `VpnService` (Mode B); no-op on non-Android platforms.
pub fn protect_socket_for_vpn(stream: &TcpStream) -> io::Result<()> {
    android_protect::protect_stream(stream)
}

/// Resolves `connect_addr`, protects the underlying socket via `VpnService.protect(fd)`
/// BEFORE connecting when running inside Mode B VPN, and opens a non-blocking TCP stream.
pub async fn connect_protected_tcp(connect_addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(connect_addr).await?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("no addresses resolved for {connect_addr}"),
        ));
    }

    let mut last_err = None;
    for addr in addrs {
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
            sock.connect_timeout(&addr.into(), timeout)?;
            sock.set_nonblocking(true)?;
            Ok(sock.into())
        })
        .await
        .map_err(|e| io::Error::other(format!("connect task failed: {e}")))?;

        match attempt {
            Ok(std_stream) => return TcpStream::from_std(std_stream),
            Err(err) => last_err = Some(err),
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
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Default)]
struct MobileSocksStats {
    connections_total: AtomicU64,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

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
        config.validate()?;

        let decoded_genome = config
            .strategy_share_code
            .as_deref()
            .map(StrategyGenome::from_share_code)
            .transpose()
            .map_err(MobileError::InvalidShareCode)?;

        let effective_split_len = derive_split_chunk_len(&config, decoded_genome.as_ref());
        let effective_desync = config
            .desync_kind
            .unwrap_or_else(|| derive_desync_kind(decoded_genome.as_ref()));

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
        let primary_shutdown = shutdown_rx;
        tasks.push(tokio_rt.spawn(async move {
            let _ = serve_mobile_socks5_listener(
                listen_listener,
                effective_desync,
                effective_split_len,
                tg_forward_addr,
                socks_stats_srv,
                split_counter,
                primary_shutdown,
            )
            .await;
        }));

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
            bytes_tx: tg.bytes_tx.saturating_add(socks_tx),
            bytes_rx: tg.bytes_rx.saturating_add(socks_rx),
        }
    }

    /// Signals shutdown and waits briefly for background proxy tasks to exit.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Release);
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

fn derive_desync_kind(genome: Option<&StrategyGenome>) -> MobileDesyncKind {
    if let Some(g) = genome {
        for branch in &g.branches {
            if branch.enabled {
                for act in &branch.actions {
                    match act {
                        zerodpi_engine::genome::DesyncAction::Multidisorder
                        | zerodpi_engine::genome::DesyncAction::Fakeddisorder
                        | zerodpi_engine::genome::DesyncAction::Multisplit
                        | zerodpi_engine::genome::DesyncAction::Fakedsplit => {
                            return MobileDesyncKind::TlsRecordSplit;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    MobileDesyncKind::TlsRecordSplit
}

fn derive_split_chunk_len(config: &MobileConfig, genome: Option<&StrategyGenome>) -> usize {
    if config.split_chunk_len > 0 {
        return config.split_chunk_len;
    }
    if let Some(g) = genome {
        for branch in &g.branches {
            if branch.enabled {
                for pos in &branch.split_pos {
                    if let zerodpi_engine::genome::SplitPos::Abs(v) = pos
                        && *v > 0
                    {
                        return (*v as usize).min(crate::modes::MAX_SPLIT_CHUNK_LEN);
                    }
                }
            }
        }
    }
    0
}

async fn serve_mobile_socks5_listener(
    listener: TcpListener,
    desync_kind: MobileDesyncKind,
    split_chunk_len: usize,
    tg_forward_addr: Option<SocketAddr>,
    stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()> {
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
                let (stream, _) = accepted?;
                let st = Arc::clone(&stats);
                let sp = Arc::clone(&split_hellos_sent);
                tokio::spawn(async move {
                    let _ = handle_mobile_socks5_client(
                        stream,
                        desync_kind,
                        split_chunk_len,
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
    desync_kind: MobileDesyncKind,
    split_chunk_len: usize,
    tg_forward_addr: Option<SocketAddr>,
    stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
) -> io::Result<()> {
    stats.connections_total.fetch_add(1, Ordering::Relaxed);
    let _ = client.set_nodelay(true);

    let mut hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting timeout"))??;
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
            if dom_str.is_empty() || dom_str.chars().any(|c| c.is_control() || c.is_whitespace()) {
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
        let protect_bypass = is_hard_protected_domain(&target_host);
        if !protect_bypass && is_tls_client_hello(first_pkt) {
            match desync_kind {
                MobileDesyncKind::Direct => {
                    upstream.write_all(first_pkt).await?;
                    upstream.flush().await?;
                }
                MobileDesyncKind::TcpSplit => {
                    write_split_tls_client_hello(&mut upstream, first_pkt, split_chunk_len).await?;
                    split_hellos_sent.fetch_add(1, Ordering::Relaxed);
                }
                MobileDesyncKind::TlsRecordSplit => {
                    write_tls_record_split(&mut upstream, first_pkt, split_chunk_len, false)
                        .await?;
                    split_hellos_sent.fetch_add(1, Ordering::Relaxed);
                }
                MobileDesyncKind::TlsRecordMulti => {
                    write_tls_record_split(&mut upstream, first_pkt, split_chunk_len, true).await?;
                    split_hellos_sent.fetch_add(1, Ordering::Relaxed);
                }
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
}
