//! Rootless Android-compatible socket desync helpers and embedded Tokio runtime
//! hosting `zerodpi-tgproxy` and local SOCKS5/TLS-split forwarding.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use socket2::SockRef;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use zerodpi_engine::genome::StrategyGenome;
use zerodpi_tgproxy::{
    TgProxyConfig, TgProxyStats, find_sni_offset, is_tls_client_hello, run_tg_proxy_on_listener,
};

use crate::modes::{AndroidCompatMode, MobileConfig, MobileError};

/// Default IPv4/IPv6 hop limit restored after temporary TTL-limited writes.
pub const DEFAULT_TTL_HOP_LIMIT: u8 = 64;

const SPLIT_SEGMENT_GAP: Duration = Duration::from_millis(2);

#[cfg(target_os = "android")]
mod android_protect {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicPtr, Ordering};

    use tokio::net::TcpStream;

    type ProtectFn = extern "C" fn(i32) -> bool;

    static PROTECT_CB: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());

    /// Registers an Android `VpnService.protect(fd)` callback for outgoing sockets.
    pub fn set_protect_callback(cb: Option<ProtectFn>) {
        let ptr = cb.map(|f| f as *mut ()).unwrap_or(std::ptr::null_mut());
        PROTECT_CB.store(ptr, Ordering::Release);
    }

    /// Invokes the registered Android `VpnService.protect(fd)` callback if set.
    pub fn protect_stream(stream: &TcpStream) -> io::Result<()> {
        let ptr = PROTECT_CB.load(Ordering::Acquire);
        if ptr.is_null() {
            return Ok(());
        }
        // SAFETY: `PROTECT_CB` only stores `None` (null) or a valid `extern "C" fn(i32) -> bool`.
        let cb: ProtectFn = unsafe { std::mem::transmute(ptr) };
        let fd = stream.as_raw_fd();
        if cb(fd) {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "Android VpnService.protect({fd}) returned false"
            )))
        }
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

/// Protects an outgoing TCP socket from VPN routing loops when running inside
/// Android `VpnService` (Mode B); no-op on non-Android platforms.
pub fn protect_socket_for_vpn(stream: &TcpStream) -> io::Result<()> {
    android_protect::protect_stream(stream)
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

/// Sends a split TLS `ClientHello` while optionally applying a temporary
/// TTL/hop limit and restoring the original socket TTL immediately afterward.
pub async fn write_split_tls_client_hello_with_ttl(
    stream: &mut TcpStream,
    payload: &[u8],
    split_chunk_len: usize,
    ttl_or_hops: Option<u8>,
) -> io::Result<()> {
    if let Some(ttl) = ttl_or_hops {
        let prev = get_ttl_hop_limit(stream).ok();
        apply_ttl_hop_limit(stream, ttl)?;
        let write_res = write_split_tls_client_hello(stream, payload, split_chunk_len).await;
        let restore_res = restore_default_ttl_hop_limit(stream, prev);
        write_res?;
        restore_res?;
        Ok(())
    } else {
        write_split_tls_client_hello(stream, payload, split_chunk_len).await
    }
}

/// Serializable runtime counters exposed to Android UI and FFI callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileStatsSnapshot {
    pub running: bool,
    pub mode: AndroidCompatMode,
    pub connections_total: u64,
    pub tg_ws_connections: u64,
    pub split_hellos_sent: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

/// Background mobile runtime hosting `zerodpi-tgproxy` and local SOCKS5/desync listeners.
pub struct MobileRuntime {
    config: MobileConfig,
    listen_addr: SocketAddr,
    tg_proxy_addr: Option<SocketAddr>,
    tg_stats: Arc<TgProxyStats>,
    split_hellos_sent: Arc<AtomicU64>,
    running: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    tokio_rt: Option<tokio::runtime::Runtime>,
}

impl MobileRuntime {
    /// Validates `config`, optionally verifies its `zdpi1:...` share code,
    /// binds listeners, and launches `zerodpi-tgproxy` on a dedicated Tokio runtime.
    pub fn start(config: MobileConfig) -> Result<Self, MobileError> {
        config.validate()?;

        let decoded_genome = config
            .strategy_share_code
            .as_deref()
            .map(StrategyGenome::from_share_code)
            .transpose()
            .map_err(MobileError::InvalidShareCode)?;

        let effective_split_len = derive_split_chunk_len(&config, decoded_genome.as_ref());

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
        let split_hellos_sent = Arc::new(AtomicU64::new(0));
        let running = Arc::new(AtomicBool::new(true));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut tasks = Vec::new();

        let primary_cfg = TgProxyConfig {
            bind_addr: listen_addr,
            split_client_hello: true,
            split_chunk_len: effective_split_len,
            allow_direct_passthrough: true,
            ..Default::default()
        };

        let primary_stats = Arc::clone(&tg_stats);
        let primary_shutdown = shutdown_rx.clone();
        tasks.push(tokio_rt.spawn(async move {
            let _ = run_tg_proxy_on_listener(
                listen_listener,
                primary_cfg,
                primary_stats,
                primary_shutdown,
            )
            .await;
        }));

        let actual_tg_addr = if let Some((tg_listener, tg_addr)) = separate_tg_listener {
            let tg_cfg = TgProxyConfig {
                bind_addr: tg_addr,
                split_client_hello: true,
                split_chunk_len: effective_split_len,
                allow_direct_passthrough: true,
                ..Default::default()
            };
            let tg_stats_clone = Arc::clone(&tg_stats);
            let tg_shutdown = shutdown_rx;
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

        Ok(Self {
            config,
            listen_addr,
            tg_proxy_addr: actual_tg_addr,
            tg_stats,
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

    /// Returns a point-in-time snapshot of mobile runtime counters.
    pub fn stats(&self) -> MobileStatsSnapshot {
        let tg = self.tg_stats.snapshot();
        let extra_splits = self.split_hellos_sent.load(Ordering::Relaxed);
        MobileStatsSnapshot {
            running: self.running.load(Ordering::Acquire),
            mode: self.config.mode,
            connections_total: tg.total_connections,
            tg_ws_connections: tg.tg_ws_tunneled,
            split_hellos_sent: tg.tg_ws_tunneled.saturating_add(extra_splits),
            bytes_tx: tg.bytes_tx,
            bytes_rx: tg.bytes_rx,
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
