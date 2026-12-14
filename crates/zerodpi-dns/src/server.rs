//! Local UDP DNS proxy server with bounded TTL cache, Type 65 (HTTPS/ECH) blocking,
//! encrypted DoH/DoT upstream forwarding, and Windows system DNS cache flushing.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::upstream::{DnsTransport, DnsUpstreamError, DnsUpstreamKind, TlsDnsClient};
use crate::wire::{
    DNS_HEADER_LEN, QTYPE_HTTPS, build_nodata_response, extract_min_ttl_secs, parse_dns_question,
    rewrite_transaction_id, strip_https_rrs_from_response,
};

const MAX_UDP_DNS_PACKET: usize = 4096;
const MIN_CACHE_TTL_SECS: u32 = 30;
const MAX_CACHE_TTL_SECS: u32 = 3600;

/// Errors returned by the local DNS proxy and cache flush operations.
#[derive(Debug, Error)]
pub enum DnsProxyError {
    #[error("DNS proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("upstream transport error: {0}")]
    Upstream(#[from] DnsUpstreamError),
    #[error("system DNS cache flush failed: {0}")]
    FlushFailed(String),
}

/// Configuration for the local ZeroDPI DoH/DoT DNS proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProxyConfig {
    pub bind_addr: SocketAddr,
    pub upstreams: Vec<DnsUpstreamKind>,
    pub block_type65_ech: bool,
    pub cache_capacity: usize,
    pub timeout_ms: u64,
}

impl Default for DnsProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5353),
            upstreams: vec![
                DnsUpstreamKind::cloudflare_doh(),
                DnsUpstreamKind::google_doh(),
            ],
            block_type65_ech: true,
            cache_capacity: 4096,
            timeout_ms: 3000,
        }
    }
}

impl DnsProxyConfig {
    /// Deserializes a proxy configuration from JSON.
    pub fn from_json(raw: &str) -> anyhow::Result<Self> {
        serde_json::from_str(raw).context("failed to parse DNS proxy JSON config")
    }

    /// Serializes this proxy configuration to JSON.
    pub fn to_json(&self) -> anyhow::Result<String> {
        serde_json::to_string_pretty(self).context("failed to serialize DNS proxy config")
    }
}

/// Atomic counters tracking local DNS proxy activity.
#[derive(Debug, Default)]
pub struct DnsProxyStats {
    pub queries_total: AtomicU64,
    pub cache_hits: AtomicU64,
    pub type65_blocked: AtomicU64,
    pub upstream_ok: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub flushes: AtomicU64,
}

impl DnsProxyStats {
    /// Creates a new shared statistics counter instance.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Captures a consistent point-in-time snapshot of all counters.
    pub fn snapshot(&self) -> DnsProxyStatsSnapshot {
        DnsProxyStatsSnapshot {
            queries_total: self.queries_total.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            type65_blocked: self.type65_blocked.load(Ordering::Relaxed),
            upstream_ok: self.upstream_ok.load(Ordering::Relaxed),
            upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            flushes: self.flushes.load(Ordering::Relaxed),
        }
    }
}

/// Serializable snapshot of [`DnsProxyStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProxyStatsSnapshot {
    pub queries_total: u64,
    pub cache_hits: u64,
    pub type65_blocked: u64,
    pub upstream_ok: u64,
    pub upstream_errors: u64,
    pub flushes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    qname: String,
    qtype: u16,
    qclass: u16,
}

struct CacheEntry {
    response: Vec<u8>,
    expires_at: Instant,
    last_used_seq: u64,
}

struct DnsResponseCache {
    capacity: usize,
    seq: u64,
    entries: HashMap<CacheKey, CacheEntry>,
}

impl DnsResponseCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            seq: 0,
            entries: HashMap::new(),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn get(&mut self, key: &CacheKey, now: Instant) -> Option<Vec<u8>> {
        if self.capacity == 0 {
            return None;
        }
        let is_expired = now >= self.entries.get(key)?.expires_at;
        if is_expired {
            self.entries.remove(key);
            return None;
        }
        let seq = self.next_seq();
        let entry = self.entries.get_mut(key)?;
        entry.last_used_seq = seq;
        Some(entry.response.clone())
    }

    fn insert(&mut self, key: CacheKey, response: Vec<u8>, ttl_secs: u32, now: Instant) {
        if self.capacity == 0 {
            return;
        }
        if !self.entries.contains_key(&key) && self.entries.len() >= self.capacity {
            self.entries.retain(|_, entry| now < entry.expires_at);
            if self.entries.len() >= self.capacity
                && let Some(evict_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used_seq)
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&evict_key);
            }
        }
        let seq = self.next_seq();
        let expires_at = now + Duration::from_secs(u64::from(ttl_secs));
        self.entries.insert(
            key,
            CacheEntry {
                response,
                expires_at,
                last_used_seq: seq,
            },
        );
    }
}

/// Runs the local UDP DNS proxy using [`TlsDnsClient`] over `tokio-rustls`.
pub async fn run_dns_proxy(
    config: DnsProxyConfig,
    stats: Arc<DnsProxyStats>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), DnsProxyError> {
    let socket = UdpSocket::bind(config.bind_addr).await?;
    let transport: Arc<dyn DnsTransport> = Arc::new(TlsDnsClient::new()?);
    run_dns_proxy_with_transport(socket, config, stats, shutdown, transport).await
}

/// Runs the local UDP DNS proxy over a caller-provided socket and [`DnsTransport`].
pub async fn run_dns_proxy_with_transport(
    socket: UdpSocket,
    config: DnsProxyConfig,
    stats: Arc<DnsProxyStats>,
    mut shutdown: watch::Receiver<bool>,
    transport: Arc<dyn DnsTransport>,
) -> Result<(), DnsProxyError> {
    let socket = Arc::new(socket);
    let config = Arc::new(config);
    let cache = Arc::new(Mutex::new(DnsResponseCache::new(config.cache_capacity)));
    let mut recv_buf = [0u8; MAX_UDP_DNS_PACKET];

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
            recv_res = socket.recv_from(&mut recv_buf) => {
                let (len, peer) = match recv_res {
                    Ok(v) => v,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::ConnectionReset
                            || e.raw_os_error() == Some(10054) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                let packet = recv_buf[..len].to_vec();
                let socket_c = Arc::clone(&socket);
                let config_c = Arc::clone(&config);
                let stats_c = Arc::clone(&stats);
                let transport_c = Arc::clone(&transport);
                let cache_c = Arc::clone(&cache);

                tokio::spawn(async move {
                    handle_udp_query(
                        socket_c,
                        peer,
                        packet,
                        config_c,
                        stats_c,
                        transport_c,
                        cache_c,
                    )
                    .await;
                });
            }
        }
    }

    Ok(())
}

async fn handle_udp_query(
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    packet: Vec<u8>,
    config: Arc<DnsProxyConfig>,
    stats: Arc<DnsProxyStats>,
    transport: Arc<dyn DnsTransport>,
    cache: Arc<Mutex<DnsResponseCache>>,
) {
    let Ok(question) = parse_dns_question(&packet) else {
        return;
    };

    stats.queries_total.fetch_add(1, Ordering::Relaxed);

    if config.block_type65_ech && question.qtype == QTYPE_HTTPS {
        if let Ok(resp) = build_nodata_response(&packet) {
            stats.type65_blocked.fetch_add(1, Ordering::Relaxed);
            let _ = socket.send_to(&resp, peer).await;
        }
        return;
    }

    let cache_key = CacheKey {
        qname: question.qname.to_ascii_lowercase(),
        qtype: question.qtype,
        qclass: question.qclass,
    };

    let cached_hit = cache
        .lock()
        .ok()
        .and_then(|mut guard| guard.get(&cache_key, Instant::now()));
    if let Some(mut cached) = cached_hit {
        rewrite_transaction_id(&mut cached, question.id);
        stats.cache_hits.fetch_add(1, Ordering::Relaxed);
        let _ = socket.send_to(&cached, peer).await;
        return;
    }

    let timeout = Duration::from_millis(config.timeout_ms);
    match transport.query(&packet, &config.upstreams, timeout).await {
        Ok(mut resp) => {
            stats.upstream_ok.fetch_add(1, Ordering::Relaxed);
            if config.block_type65_ech {
                resp = strip_https_rrs_from_response(&resp);
            }
            rewrite_transaction_id(&mut resp, question.id);

            let is_noerror = resp.len() >= DNS_HEADER_LEN && (resp[3] & 0x0F) == 0;
            if is_noerror {
                let ttl = extract_min_ttl_secs(&resp)
                    .unwrap_or(MIN_CACHE_TTL_SECS)
                    .clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
                if let Ok(mut guard) = cache.lock() {
                    guard.insert(cache_key, resp.clone(), ttl, Instant::now());
                }
            }

            let _ = socket.send_to(&resp, peer).await;
        }
        Err(_) => {
            stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
            if let Some(servfail) = build_servfail_response(&packet, question.question_end_offset) {
                let _ = socket.send_to(&servfail, peer).await;
            }
        }
    }
}

fn build_servfail_response(query: &[u8], question_end_offset: usize) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN || question_end_offset > query.len() {
        return None;
    }
    let query_flags = u16::from_be_bytes([query[2], query[3]]);
    // QR=1, preserve OPCODE + RD, RA=1, RCODE=2 (SERVFAIL)
    let resp_flags = 0x8000 | (query_flags & 0x7800) | (query_flags & 0x0100) | 0x0080 | 0x0002;

    let mut resp = Vec::with_capacity(question_end_offset);
    resp.extend_from_slice(&query[0..2]);
    resp.extend_from_slice(&resp_flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    resp.extend_from_slice(&query[DNS_HEADER_LEN..question_end_offset]);
    Some(resp)
}

/// Flushes the OS DNS resolver cache (`ipconfig /flushdns` on Windows; clean no-op elsewhere).
pub fn flush_system_dns_cache() -> Result<String, DnsProxyError> {
    #[cfg(windows)]
    {
        let output = std::process::Command::new("ipconfig")
            .arg("/flushdns")
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
            let detail = if stderr.is_empty() { stdout } else { stderr };
            return Err(DnsProxyError::FlushFailed(detail));
        }
        let msg = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if msg.is_empty() {
            Ok("Windows DNS resolver cache flushed".to_string())
        } else {
            Ok(msg)
        }
    }

    #[cfg(not(windows))]
    {
        Ok("System DNS cache flush is a no-op on non-Windows platforms".to_string())
    }
}
