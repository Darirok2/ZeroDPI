//! Warm WebSocket connection pool (`WsPool`) for low-latency Telegram tunneling.
//!
//! Pre-warms idle TLS+WebSocket tunnels to Telegram's primary reachable DCs
//! (`DC2` and `DC4`, both control and media hosts) and refills consumed slots
//! asynchronously so client requests attach immediately without a cold ~250–600ms
//! TCP + TLS + WS handshake delay.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;

use crate::dc_map::{DEFAULT_WS_PATH, DcRoute, resolve_ws_target_ip, ws_host_for_dc};
use crate::tls_split::SplittingStream;
use crate::ws_client::{WsConfig, WsError, WsStream, connect_telegram_ws};

const MAX_IDLE_PER_KEY: usize = 2;
const MIN_WARM_PER_KEY: usize = 1;
const MAX_IDLE_AGE: Duration = Duration::from_secs(25);
const WARM_REFRESH_INTERVAL: Duration = Duration::from_secs(20);

/// Pool cache key identifying `(dc, is_media, is_test)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PoolKey {
    pub dc: u8,
    pub is_media: bool,
    pub is_test: bool,
}

impl PoolKey {
    pub const fn new(dc: u8, is_media: bool, is_test: bool) -> Self {
        Self {
            dc,
            is_media,
            is_test,
        }
    }
}

struct PooledWs<S> {
    stream: WsStream<S>,
    created_at: Instant,
}

/// Configuration snapshot needed by background warm-up tasks.
#[derive(Debug, Clone)]
pub struct PoolDialSettings {
    pub split_client_hello: bool,
    pub split_chunk_len: usize,
    pub relay_url: Option<String>,
    pub relay_fallback_only: bool,
    pub connect_timeout_ms: u64,
    pub dc_overrides: Vec<(u8, String)>,
    pub dc_ip_overrides: Vec<(u8, IpAddr)>,
}

/// Thread-safe WebSocket connection pool parameterized by underlying stream type.
pub struct GenericWsPool<S> {
    settings: PoolDialSettings,
    idle: Mutex<HashMap<PoolKey, VecDeque<PooledWs<S>>>>,
    refilling: Mutex<HashSet<PoolKey>>,
}

/// Production WebSocket connection pool storing TLS+WebSocket streams.
pub type WsPool = GenericWsPool<TlsStream<SplittingStream<TcpStream>>>;

impl<S> GenericWsPool<S> {
    /// Creates an empty pool with the provided dial settings.
    pub fn new(settings: PoolDialSettings) -> Self {
        Self {
            settings,
            idle: Mutex::new(HashMap::new()),
            refilling: Mutex::new(HashSet::new()),
        }
    }

    /// Pops a fresh (non-expired) idle WebSocket stream for `key`, discarding any stale ones.
    pub fn pop_fresh(&self, key: PoolKey, max_age: Duration) -> (Option<WsStream<S>>, usize) {
        let Ok(mut guard) = self.idle.lock() else {
            return (None, 0);
        };
        let Some(queue) = guard.get_mut(&key) else {
            return (None, 0);
        };
        // Pop newest from back so fresh sockets get used first, evicting expired front/back entries.
        while let Some(entry) = queue.pop_back() {
            if entry.created_at.elapsed() < max_age {
                let rem = queue.len();
                return (Some(entry.stream), rem);
            }
        }
        (None, 0)
    }

    /// Inserts an idle WebSocket stream back or from background warm-up, respecting capacity.
    pub fn push_idle(&self, key: PoolKey, stream: WsStream<S>) {
        if let Ok(mut guard) = self.idle.lock() {
            let queue = guard.entry(key).or_default();
            while let Some(front) = queue.front() {
                if front.created_at.elapsed() >= MAX_IDLE_AGE {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            if queue.len() < MAX_IDLE_PER_KEY {
                queue.push_back(PooledWs {
                    stream,
                    created_at: Instant::now(),
                });
            }
        }
    }

    /// Clears all idle connections (called on shutdown).
    pub fn clear(&self) {
        if let Ok(mut guard) = self.idle.lock() {
            guard.clear();
        }
    }

    /// Returns total idle sockets currently stored across all buckets.
    pub fn idle_count(&self, key: PoolKey) -> usize {
        self.idle
            .lock()
            .ok()
            .and_then(|g| g.get(&key).map(VecDeque::len))
            .unwrap_or(0)
    }

    fn ws_config_for(&self, dc: u8, ws_host: &str) -> WsConfig {
        WsConfig {
            split_client_hello: self.settings.split_client_hello,
            split_chunk_len: self.settings.split_chunk_len,
            relay_url: self.settings.relay_url.clone(),
            timeout_ms: self.settings.connect_timeout_ms,
            target_ip: resolve_ws_target_ip(dc, ws_host, &self.settings.dc_ip_overrides),
            relay_fallback_only: self.settings.relay_fallback_only,
        }
    }

    fn route_for(&self, key: PoolKey) -> DcRoute {
        let ws_host = ws_host_for_dc(key.dc, key.is_media, &self.settings.dc_overrides);
        DcRoute {
            dc: key.dc,
            ws_host,
            ws_path: if key.is_test {
                "/apiws_test"
            } else {
                DEFAULT_WS_PATH
            },
            direct_port: 443,
        }
    }

    fn try_begin_refill(&self, key: PoolKey) -> bool {
        self.refilling
            .lock()
            .map(|mut g| g.insert(key))
            .unwrap_or(false)
    }

    fn end_refill(&self, key: PoolKey) {
        if let Ok(mut g) = self.refilling.lock() {
            g.remove(&key);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + 'static> GenericWsPool<S> {
    /// Pops a fresh idle WebSocket stream if available; otherwise dials using `dial_fn`.
    /// Also triggers asynchronous refill if the bucket dropped below `MIN_WARM_PER_KEY`.
    pub async fn take_or_connect_with<F, Fut>(
        self: &Arc<Self>,
        route: DcRoute,
        is_media: bool,
        is_test: bool,
        ws_cfg: WsConfig,
        dial_fn: Arc<F>,
    ) -> Result<WsStream<S>, WsError>
    where
        F: Fn(DcRoute, WsConfig) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<WsStream<S>, WsError>> + Send + 'static,
    {
        let key = PoolKey::new(route.dc, is_media, is_test);
        let (cached, rem) = self.pop_fresh(key, MAX_IDLE_AGE);
        if let Some(ws) = cached {
            if rem < MIN_WARM_PER_KEY && !is_test {
                self.spawn_refill_with(key, MIN_WARM_PER_KEY, Arc::clone(&dial_fn));
            }
            return Ok(ws);
        }

        let ws = dial_fn(route, ws_cfg).await?;
        if !is_test {
            self.spawn_refill_with(key, 1, dial_fn);
        }
        Ok(ws)
    }

    fn spawn_refill_with<F, Fut>(
        self: &Arc<Self>,
        key: PoolKey,
        target_idle: usize,
        dial_fn: Arc<F>,
    ) where
        F: Fn(DcRoute, WsConfig) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<WsStream<S>, WsError>> + Send + 'static,
    {
        if !self.try_begin_refill(key) {
            return;
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let route = this.route_for(key);
            let cfg = this.ws_config_for(key.dc, &route.ws_host);
            let needed = target_idle.saturating_sub(this.idle_count(key));
            for _ in 0..needed {
                match dial_fn(route.clone(), cfg.clone()).await {
                    Ok(ws) => this.push_idle(key, ws),
                    Err(_) => break,
                }
            }
            this.end_refill(key);
        });
    }
}

impl WsPool {
    /// Returns a warm, live pooled Telegram WS stream or dials a fresh one on demand.
    pub async fn take_or_connect(
        self: &Arc<Self>,
        route: DcRoute,
        is_media: bool,
        is_test: bool,
        ws_cfg: WsConfig,
    ) -> Result<WsStream<TlsStream<SplittingStream<TcpStream>>>, WsError> {
        let key = PoolKey::new(route.dc, is_media, is_test);
        let dial =
            Arc::new(|r: DcRoute, c: WsConfig| async move { connect_telegram_ws(&r, &c).await });

        loop {
            let (cached, rem) = self.pop_fresh(key, MAX_IDLE_AGE);
            let Some(ws) = cached else {
                break;
            };
            if ws.is_socket_alive().await {
                if rem < MIN_WARM_PER_KEY && !is_test {
                    self.spawn_refill_with(key, MIN_WARM_PER_KEY, Arc::clone(&dial));
                }
                return Ok(ws);
            }
            drop(ws);
        }

        let ws = connect_telegram_ws(&route, &ws_cfg).await?;
        if !is_test {
            self.spawn_refill_with(key, MIN_WARM_PER_KEY, dial);
        }
        Ok(ws)
    }

    /// Background warm-up loop keeping `DC2` and `DC4` control + media WS connections
    /// ready until `shutdown` signals `true`.
    pub fn warm_default_dcs(self: &Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let pool = Arc::clone(self);
        tokio::spawn(async move {
            let dial =
                Arc::new(
                    |r: DcRoute, c: WsConfig| async move { connect_telegram_ws(&r, &c).await },
                );
            let warm_keys = [
                PoolKey::new(2, false, false),
                PoolKey::new(4, false, false),
                PoolKey::new(2, true, false),
                PoolKey::new(4, true, false),
            ];
            loop {
                if *shutdown.borrow() {
                    break;
                }
                for key in warm_keys {
                    if *shutdown.borrow() {
                        break;
                    }
                    let existing = pool.idle_count(key);
                    if existing < MIN_WARM_PER_KEY {
                        pool.spawn_refill_with(key, MIN_WARM_PER_KEY, Arc::clone(&dial));
                    }
                    tokio::time::sleep(Duration::from_millis(350)).await;
                }

                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(WARM_REFRESH_INTERVAL) => {}
                }
            }
            pool.clear();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn test_settings() -> PoolDialSettings {
        PoolDialSettings {
            split_client_hello: false,
            split_chunk_len: 2,
            relay_url: None,
            relay_fallback_only: true,
            connect_timeout_ms: 2_000,
            dc_overrides: Vec::new(),
            dc_ip_overrides: Vec::new(),
        }
    }

    async fn spawn_loopback_ws_server(max_conns: usize) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..max_conns {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let mut total = 0;
                    loop {
                        let Ok(n) = sock.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        total += n;
                        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req = std::str::from_utf8(&buf[..total]).unwrap();
                    let key = req
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap();
                    let accept = crate::ws_client::compute_accept_key(&key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn pool_reuses_warm_sockets_and_evicts_expired_entries() {
        let addr = spawn_loopback_ws_server(8).await;
        let pool = Arc::new(GenericWsPool::<TcpStream>::new(test_settings()));
        let key = PoolKey::new(2, false, false);

        // Pre-populate 1 socket manually and confirm pop_fresh hits it with zero dialer calls.
        let s1 = WsStream::handshake(
            TcpStream::connect(addr).await.unwrap(),
            "kws2.web.telegram.org",
            "/apiws",
        )
        .await
        .unwrap();
        pool.push_idle(key, s1);
        assert_eq!(pool.idle_count(key), 1);

        let dial_calls = Arc::new(AtomicUsize::new(0));
        let dial_calls_cl = Arc::clone(&dial_calls);
        let dial = Arc::new(move |r: DcRoute, _c: WsConfig| {
            let calls = Arc::clone(&dial_calls_cl);
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                let tcp = TcpStream::connect(addr).await?;
                WsStream::handshake(tcp, &r.ws_host, r.ws_path).await
            }
        });

        let route = DcRoute {
            dc: 2,
            ws_host: "kws2.web.telegram.org".to_string(),
            ws_path: "/apiws",
            direct_port: 443,
        };

        let _ws = pool
            .take_or_connect_with(route.clone(), false, false, WsConfig::default(), dial)
            .await
            .unwrap();
        assert_eq!(dial_calls.load(Ordering::SeqCst), 0);

        // Wait briefly for background refill to restock MIN_WARM_PER_KEY sockets.
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(pool.idle_count(key) >= 1);

        // pop_fresh with Duration::ZERO must evict all stale entries.
        let (stale, rem) = pool.pop_fresh(key, Duration::ZERO);
        assert!(stale.is_none());
        assert_eq!(rem, 0);
        assert_eq!(pool.idle_count(key), 0);
    }
}
