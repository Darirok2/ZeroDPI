//! Dual-protocol (`SOCKS5` + `HTTP CONNECT`) hybrid DPI + Personal VPN autopilot proxy server.
//!
//! Routes each accepted connection according to [`RouterPolicyConfig::classify_host`]:
//! - `Direct` / `DpiBypass` -> direct TCP connection (processed locally by host ZeroDPI)
//! - `TgWsProxy` -> chained via SOCKS5 to `tg_ws_socks_addr`
//! - `PersonalVpn` -> chained via SOCKS5 or HTTP CONNECT to `upstream_vpn_proxy`

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::RouterError;
use crate::routing::{RouteDecision, RouterPolicyConfig};
use crate::vpn_uri::{UpstreamProxyConfig, UpstreamProxyKind, encode_base64_standard};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_GENERAL_FAILURE: u8 = 0x01;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONN_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 10_000;
const MAX_HTTP_CONNECT_HEADER_BYTES: usize = 16 * 1024;

/// Live atomic counters for [`HybridAutopilotServer`].
#[derive(Debug, Default)]
pub struct HybridRouterStats {
    pub connections_total: AtomicU64,
    pub direct_hits: AtomicU64,
    pub dpi_bypass_hits: AtomicU64,
    pub personal_vpn_hits: AtomicU64,
    pub tg_ws_hits: AtomicU64,
    pub errors: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

/// Serializable point-in-time snapshot of [`HybridRouterStats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridRouterStatsSnapshot {
    pub connections_total: u64,
    pub direct_hits: u64,
    pub dpi_bypass_hits: u64,
    pub personal_vpn_hits: u64,
    pub tg_ws_hits: u64,
    pub errors: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

impl HybridRouterStats {
    /// Captures a relaxed point-in-time snapshot of all lane counters.
    pub fn snapshot(&self) -> HybridRouterStatsSnapshot {
        HybridRouterStatsSnapshot {
            connections_total: self.connections_total.load(Ordering::Relaxed),
            direct_hits: self.direct_hits.load(Ordering::Relaxed),
            dpi_bypass_hits: self.dpi_bypass_hits.load(Ordering::Relaxed),
            personal_vpn_hits: self.personal_vpn_hits.load(Ordering::Relaxed),
            tg_ws_hits: self.tg_ws_hits.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }
}

/// Dual-protocol (`SOCKS5` + `HTTP CONNECT`) hybrid DPI + Personal VPN autopilot server.
pub struct HybridAutopilotServer {
    listener: TcpListener,
    policy: Arc<RouterPolicyConfig>,
    stats: Arc<HybridRouterStats>,
    connect_timeout_ms: u64,
    direct_dial_override: Option<SocketAddr>,
}

impl HybridAutopilotServer {
    /// Binds a TCP listener on `listen_addr` using the provided [`RouterPolicyConfig`].
    pub async fn bind(
        listen_addr: SocketAddr,
        policy: RouterPolicyConfig,
    ) -> Result<Self, RouterError> {
        let listener = TcpListener::bind(listen_addr).await?;
        Ok(Self::from_listener(listener, policy))
    }

    /// Wraps an already-bound [`TcpListener`] with the provided [`RouterPolicyConfig`].
    pub fn from_listener(listener: TcpListener, policy: RouterPolicyConfig) -> Self {
        Self {
            listener,
            policy: Arc::new(policy),
            stats: Arc::new(HybridRouterStats::default()),
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
            direct_dial_override: None,
        }
    }

    /// Sets the upstream connect / handshake timeout in milliseconds.
    pub fn with_connect_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.connect_timeout_ms = timeout_ms.max(1);
        self
    }

    /// Overrides the target socket address used for `Direct` and `DpiBypass` TCP dials
    /// (useful for deterministic offline loopback tests).
    pub fn with_direct_dial_override(mut self, addr: SocketAddr) -> Self {
        self.direct_dial_override = Some(addr);
        self
    }

    /// Attaches a shared [`HybridRouterStats`] instance before calling [`Self::run`].
    pub fn with_stats(mut self, stats: Arc<HybridRouterStats>) -> Self {
        self.stats = stats;
        self
    }

    /// Returns the local socket address the listener is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Returns a shared handle to the live statistics counters.
    pub fn stats(&self) -> Arc<HybridRouterStats> {
        Arc::clone(&self.stats)
    }

    /// Returns a reference to the active routing policy.
    pub fn policy(&self) -> &RouterPolicyConfig {
        &self.policy
    }

    /// Runs the accept loop until `shutdown` transitions to `true` or the sender drops.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), RouterError> {
        let listener = self.listener;
        let policy = self.policy;
        let stats = self.stats;
        let timeout_ms = self.connect_timeout_ms;
        let direct_dial_override = self.direct_dial_override;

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
                    let Ok((stream, _peer)) = accepted else {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    };
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                    let pol = Arc::clone(&policy);
                    let st = Arc::clone(&stats);
                    tokio::spawn(async move {
                        let _permit = permit;
                        if handle_connection(
                            stream,
                            pol,
                            Arc::clone(&st),
                            timeout_ms,
                            direct_dial_override,
                        )
                        .await
                        .is_err()
                        {
                            st.errors.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    fn host(&self) -> String {
        match self {
            Self::Ip(addr) => addr.ip().to_string(),
            Self::Domain(host, _) => host.clone(),
        }
    }

    fn port(&self) -> u16 {
        match self {
            Self::Ip(addr) => addr.port(),
            Self::Domain(_, port) => *port,
        }
    }
}

struct UpstreamConnection {
    stream: TcpStream,
    initial_from_upstream: Vec<u8>,
}

async fn handle_connection(
    stream: TcpStream,
    policy: Arc<RouterPolicyConfig>,
    stats: Arc<HybridRouterStats>,
    timeout_ms: u64,
    direct_dial_override: Option<SocketAddr>,
) -> Result<(), RouterError> {
    stats.connections_total.fetch_add(1, Ordering::Relaxed);
    let _ = stream.set_nodelay(true);

    let io_timeout = Duration::from_millis(timeout_ms.max(1));
    let mut first = [0u8; 1];
    let deadline = tokio::time::Instant::now() + io_timeout;
    let peeked = tokio::time::timeout_at(deadline, stream.peek(&mut first))
        .await
        .map_err(|_| RouterError::Timeout)??;
    if peeked == 0 {
        return Ok(());
    }

    if first[0] == SOCKS_VERSION {
        handle_socks5(
            stream,
            deadline,
            policy,
            stats,
            timeout_ms,
            direct_dial_override,
        )
        .await
    } else if first[0].is_ascii_alphabetic() {
        handle_http_connect(
            stream,
            deadline,
            policy,
            stats,
            timeout_ms,
            direct_dial_override,
        )
        .await
    } else {
        Err(RouterError::Protocol(format!(
            "unrecognized proxy protocol prefix byte: 0x{:02x}",
            first[0]
        )))
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    deadline: tokio::time::Instant,
    policy: Arc<RouterPolicyConfig>,
    stats: Arc<HybridRouterStats>,
    timeout_ms: u64,
    direct_dial_override: Option<SocketAddr>,
) -> Result<(), RouterError> {
    let target = tokio::time::timeout_at(deadline, async {
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await?;
        if head[0] != SOCKS_VERSION {
            return Err(RouterError::Protocol(format!(
                "unsupported SOCKS version: {}",
                head[0]
            )));
        }

        let mut methods = vec![0u8; head[1] as usize];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&AUTH_NONE) {
            let _ = client.write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE]).await;
            return Err(RouterError::Protocol(
                "SOCKS5 client did not offer no-auth method".into(),
            ));
        }
        client.write_all(&[SOCKS_VERSION, AUTH_NONE]).await?;

        let mut req_head = [0u8; 4];
        client.read_exact(&mut req_head).await?;
        if req_head[0] != SOCKS_VERSION {
            return Err(RouterError::Protocol(
                "invalid SOCKS5 request version".into(),
            ));
        }
        if req_head[1] != CMD_CONNECT {
            let _ = send_socks_reply(&mut client, REP_CMD_NOT_SUPPORTED).await;
            return Err(RouterError::Protocol(format!(
                "unsupported SOCKS5 command: 0x{:02x}",
                req_head[1]
            )));
        }

        let target = match read_socks_target(&mut client, req_head[3]).await {
            Ok(addr) => addr,
            Err(err) => {
                let _ = send_socks_reply(&mut client, REP_ATYP_NOT_SUPPORTED).await;
                return Err(err);
            }
        };

        Ok::<_, RouterError>(target)
    })
    .await
    .map_err(|_| RouterError::Timeout)??;
    let target_host = target.host();
    let target_port = target.port();
    let classification = policy.classify_host(&target_host, target_port);

    let upstream = match connect_for_lane(
        classification.decision,
        &policy,
        &target,
        timeout_ms,
        direct_dial_override,
    )
    .await
    {
        Ok(u) => u,
        Err(err) => {
            let rep = match &err {
                RouterError::Timeout => REP_HOST_UNREACHABLE,
                RouterError::Io(_) => REP_CONN_REFUSED,
                _ => REP_GENERAL_FAILURE,
            };
            let _ = send_socks_reply(&mut client, rep).await;
            return Err(err);
        }
    };

    send_socks_reply(&mut client, REP_SUCCEEDED).await?;
    record_lane_hit(&stats, classification.decision);

    bridge_streams(client, upstream, &[], &stats).await
}

async fn handle_http_connect(
    mut client: TcpStream,
    deadline: tokio::time::Instant,
    policy: Arc<RouterPolicyConfig>,
    stats: Arc<HybridRouterStats>,
    timeout_ms: u64,
    direct_dial_override: Option<SocketAddr>,
) -> Result<(), RouterError> {
    let (target, leftover) = tokio::time::timeout_at(deadline, async {
        let mut read_buf = BytesMut::with_capacity(2048);
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&read_buf) {
                break pos;
            }
            if read_buf.len() >= MAX_HTTP_CONNECT_HEADER_BYTES {
                let _ = write_http_error(&mut client, "431 Request Header Fields Too Large").await;
                return Err(RouterError::Protocol(
                    "HTTP CONNECT headers exceeded 16 KiB limit".into(),
                ));
            }
            let n = client.read_buf(&mut read_buf).await?;
            if n == 0 {
                return Err(RouterError::Protocol(
                    "EOF while reading HTTP CONNECT request".into(),
                ));
            }
        };

        let header_bytes = read_buf.split_to(header_end);
        let leftover = read_buf.to_vec();

        let header_str = std::str::from_utf8(&header_bytes)
            .map_err(|_| RouterError::Protocol("non-UTF-8 HTTP CONNECT headers".into()))?;
        let request_line = header_str
            .split("\r\n")
            .next()
            .ok_or_else(|| RouterError::Protocol("empty HTTP CONNECT request".into()))?;

        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let authority = parts.next().unwrap_or_default();
        let version = parts.next().unwrap_or_default();

        if !method.eq_ignore_ascii_case("CONNECT") {
            let _ = write_http_error(&mut client, "405 Method Not Allowed").await;
            return Err(RouterError::Protocol(format!(
                "unsupported HTTP proxy method: {method}"
            )));
        }
        if !version.starts_with("HTTP/1.") {
            let _ = write_http_error(&mut client, "400 Bad Request").await;
            return Err(RouterError::Protocol(format!(
                "unsupported HTTP version: {version}"
            )));
        }

        let target = match parse_connect_authority(authority) {
            Ok(t) => t,
            Err(err) => {
                let _ = write_http_error(&mut client, "400 Bad Request").await;
                return Err(err);
            }
        };

        Ok::<_, RouterError>((target, leftover))
    })
    .await
    .map_err(|_| RouterError::Timeout)??;
    let target_host = target.host();
    let target_port = target.port();
    let classification = policy.classify_host(&target_host, target_port);

    let upstream = match connect_for_lane(
        classification.decision,
        &policy,
        &target,
        timeout_ms,
        direct_dial_override,
    )
    .await
    {
        Ok(u) => u,
        Err(err) => {
            let _ = write_http_error(&mut client, "502 Bad Gateway").await;
            return Err(err);
        }
    };

    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client.flush().await?;
    record_lane_hit(&stats, classification.decision);

    bridge_streams(client, upstream, &leftover, &stats).await
}

fn record_lane_hit(stats: &HybridRouterStats, decision: RouteDecision) {
    match decision {
        RouteDecision::Direct => {
            stats.direct_hits.fetch_add(1, Ordering::Relaxed);
        }
        RouteDecision::DpiBypass => {
            stats.dpi_bypass_hits.fetch_add(1, Ordering::Relaxed);
        }
        RouteDecision::PersonalVpn => {
            stats.personal_vpn_hits.fetch_add(1, Ordering::Relaxed);
        }
        RouteDecision::TgWsProxy => {
            stats.tg_ws_hits.fetch_add(1, Ordering::Relaxed);
        }
    }
}

async fn connect_for_lane(
    decision: RouteDecision,
    policy: &RouterPolicyConfig,
    target: &TargetAddr,
    timeout_ms: u64,
    direct_dial_override: Option<SocketAddr>,
) -> Result<UpstreamConnection, RouterError> {
    match decision {
        RouteDecision::Direct | RouteDecision::DpiBypass => {
            let stream = connect_direct(target, timeout_ms, direct_dial_override).await?;
            Ok(UpstreamConnection {
                stream,
                initial_from_upstream: Vec::new(),
            })
        }
        RouteDecision::TgWsProxy => {
            let tg_addr = policy
                .tg_ws_socks_addr
                .ok_or_else(|| RouterError::MissingTgWsProxy(target.host()))?;
            let upstream_cfg = UpstreamProxyConfig {
                kind: UpstreamProxyKind::Socks5,
                host: tg_addr.ip().to_string(),
                port: tg_addr.port(),
                username: None,
                password: None,
            };
            connect_via_socks5_upstream(&upstream_cfg, target, timeout_ms).await
        }
        RouteDecision::PersonalVpn => {
            let upstream_cfg = policy
                .upstream_vpn_proxy
                .as_ref()
                .ok_or_else(|| RouterError::MissingUpstreamVpnProxy(target.host()))?;
            match upstream_cfg.kind {
                UpstreamProxyKind::Socks5 => {
                    connect_via_socks5_upstream(upstream_cfg, target, timeout_ms).await
                }
                UpstreamProxyKind::HttpConnect => {
                    connect_via_http_upstream(upstream_cfg, target, timeout_ms).await
                }
            }
        }
    }
}

async fn connect_direct(
    target: &TargetAddr,
    timeout_ms: u64,
    direct_dial_override: Option<SocketAddr>,
) -> Result<TcpStream, RouterError> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let stream = tokio::time::timeout(timeout, async {
        if let Some(override_addr) = direct_dial_override {
            TcpStream::connect(override_addr).await
        } else {
            match target {
                TargetAddr::Ip(addr) => TcpStream::connect(*addr).await,
                TargetAddr::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await,
            }
        }
    })
    .await
    .map_err(|_| RouterError::Timeout)??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn connect_via_socks5_upstream(
    upstream: &UpstreamProxyConfig,
    target: &TargetAddr,
    timeout_ms: u64,
) -> Result<UpstreamConnection, RouterError> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect((upstream.host.as_str(), upstream.port)).await?;
        let _ = stream.set_nodelay(true);

        let has_auth = upstream.username.is_some();
        if has_auth {
            stream
                .write_all(&[SOCKS_VERSION, 0x02, AUTH_NONE, AUTH_USERPASS])
                .await?;
        } else {
            stream.write_all(&[SOCKS_VERSION, 0x01, AUTH_NONE]).await?;
        }

        let mut method_resp = [0u8; 2];
        stream.read_exact(&mut method_resp).await?;
        if method_resp[0] != SOCKS_VERSION {
            return Err(RouterError::UpstreamProxy(
                "upstream proxy returned non-SOCKS5 version".into(),
            ));
        }

        match method_resp[1] {
            AUTH_NONE => {}
            AUTH_USERPASS => {
                let user = upstream.username.as_deref().unwrap_or_default();
                let pass = upstream.password.as_deref().unwrap_or_default();
                if user.len() > 255 || pass.len() > 255 {
                    return Err(RouterError::UpstreamProxy(
                        "SOCKS5 username/password exceeds 255 bytes".into(),
                    ));
                }
                let mut auth_req = Vec::with_capacity(3 + user.len() + pass.len());
                auth_req.push(0x01);
                auth_req.push(user.len() as u8);
                auth_req.extend_from_slice(user.as_bytes());
                auth_req.push(pass.len() as u8);
                auth_req.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth_req).await?;

                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(RouterError::UpstreamProxy(
                        "upstream SOCKS5 authentication failed".into(),
                    ));
                }
            }
            other => {
                return Err(RouterError::UpstreamProxy(format!(
                    "upstream SOCKS5 rejected auth methods: 0x{other:02x}"
                )));
            }
        }

        let mut connect_req = Vec::with_capacity(32);
        connect_req.extend_from_slice(&[SOCKS_VERSION, CMD_CONNECT, 0x00]);
        match target {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                connect_req.push(ATYP_IPV4);
                connect_req.extend_from_slice(&v4.ip().octets());
                connect_req.extend_from_slice(&v4.port().to_be_bytes());
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                connect_req.push(ATYP_IPV6);
                connect_req.extend_from_slice(&v6.ip().octets());
                connect_req.extend_from_slice(&v6.port().to_be_bytes());
            }
            TargetAddr::Domain(host, port) => {
                let host_bytes = host.as_bytes();
                if host_bytes.len() > 255 {
                    return Err(RouterError::Protocol(
                        "target domain exceeds 255 bytes for SOCKS5".into(),
                    ));
                }
                connect_req.push(ATYP_DOMAIN);
                connect_req.push(host_bytes.len() as u8);
                connect_req.extend_from_slice(host_bytes);
                connect_req.extend_from_slice(&port.to_be_bytes());
            }
        }
        stream.write_all(&connect_req).await?;
        stream.flush().await?;

        let mut rep_head = [0u8; 4];
        stream.read_exact(&mut rep_head).await?;
        if rep_head[0] != SOCKS_VERSION {
            return Err(RouterError::UpstreamProxy(
                "invalid SOCKS5 CONNECT reply version from upstream".into(),
            ));
        }

        // Drain BND.ADDR + BND.PORT from the SOCKS5 reply before checking rep_head[1].
        match rep_head[3] {
            ATYP_IPV4 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            ATYP_DOMAIN => {
                let len = stream.read_u8().await? as usize;
                let mut skip = vec![0u8; len + 2];
                stream.read_exact(&mut skip).await?;
            }
            ATYP_IPV6 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            other => {
                return Err(RouterError::UpstreamProxy(format!(
                    "upstream SOCKS5 reply used unsupported ATYP 0x{other:02x}"
                )));
            }
        }

        if rep_head[1] != REP_SUCCEEDED {
            return Err(RouterError::UpstreamProxy(format!(
                "upstream SOCKS5 CONNECT failed with reply code 0x{:02x}",
                rep_head[1]
            )));
        }

        Ok(UpstreamConnection {
            stream,
            initial_from_upstream: Vec::new(),
        })
    })
    .await
    .map_err(|_| RouterError::Timeout)?
}

async fn connect_via_http_upstream(
    upstream: &UpstreamProxyConfig,
    target: &TargetAddr,
    timeout_ms: u64,
) -> Result<UpstreamConnection, RouterError> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect((upstream.host.as_str(), upstream.port)).await?;
        let _ = stream.set_nodelay(true);

        let authority = match target {
            TargetAddr::Ip(SocketAddr::V6(v6)) => format!("[{}]:{}", v6.ip(), v6.port()),
            TargetAddr::Ip(addr) => addr.to_string(),
            TargetAddr::Domain(host, port) => {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
        };

        let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(user) = &upstream.username {
            let pass = upstream.password.as_deref().unwrap_or_default();
            let token = encode_base64_standard(format!("{user}:{pass}").as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let mut resp_buf = BytesMut::with_capacity(1024);
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&resp_buf) {
                break pos;
            }
            if resp_buf.len() >= MAX_HTTP_CONNECT_HEADER_BYTES {
                return Err(RouterError::UpstreamProxy(
                    "upstream HTTP CONNECT response exceeded 16 KiB".into(),
                ));
            }
            let n = stream.read_buf(&mut resp_buf).await?;
            if n == 0 {
                return Err(RouterError::UpstreamProxy(
                    "upstream HTTP proxy closed before CONNECT response".into(),
                ));
            }
        };

        let header_bytes = resp_buf.split_to(header_end);
        let initial_from_upstream = resp_buf.to_vec();
        let header_str = std::str::from_utf8(&header_bytes).map_err(|_| {
            RouterError::UpstreamProxy("upstream HTTP CONNECT response is not UTF-8".into())
        })?;
        let status_line = header_str.split("\r\n").next().unwrap_or_default();
        let status_code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(RouterError::UpstreamProxy(format!(
                "upstream HTTP CONNECT rejected tunnel: {status_line}"
            )));
        }

        Ok(UpstreamConnection {
            stream,
            initial_from_upstream,
        })
    })
    .await
    .map_err(|_| RouterError::Timeout)?
}

async fn bridge_streams(
    mut client: TcpStream,
    mut upstream: UpstreamConnection,
    initial_from_client: &[u8],
    stats: &HybridRouterStats,
) -> Result<(), RouterError> {
    if !initial_from_client.is_empty() {
        upstream.stream.write_all(initial_from_client).await?;
        upstream.stream.flush().await?;
        stats
            .bytes_tx
            .fetch_add(initial_from_client.len() as u64, Ordering::Relaxed);
    }

    if !upstream.initial_from_upstream.is_empty() {
        client.write_all(&upstream.initial_from_upstream).await?;
        client.flush().await?;
        stats.bytes_rx.fetch_add(
            upstream.initial_from_upstream.len() as u64,
            Ordering::Relaxed,
        );
    }

    let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream.stream).await?;
    stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
    stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn parse_connect_authority(authority: &str) -> Result<TargetAddr, RouterError> {
    let trimmed = authority.trim();
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let close = after_bracket.find(']').ok_or_else(|| {
            RouterError::Protocol("unclosed IPv6 bracket in HTTP CONNECT target".into())
        })?;
        let ip_str = &after_bracket[..close];
        let port_str = after_bracket[close + 1..]
            .strip_prefix(':')
            .ok_or_else(|| {
                RouterError::Protocol("missing port in IPv6 HTTP CONNECT target".into())
            })?;
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| RouterError::Protocol("invalid IPv6 address in HTTP CONNECT".into()))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| RouterError::Protocol("invalid port in HTTP CONNECT".into()))?;
        if port == 0 {
            return Err(RouterError::Protocol(
                "port cannot be 0 in HTTP CONNECT".into(),
            ));
        }
        return Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| RouterError::Protocol("CONNECT target must be host:port".into()))?;
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(RouterError::Protocol(
            "invalid or empty host in CONNECT target".into(),
        ));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| RouterError::Protocol("invalid port in CONNECT target".into()))?;
    if port == 0 {
        return Err(RouterError::Protocol(
            "port cannot be 0 in CONNECT target".into(),
        ));
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
    } else {
        Ok(TargetAddr::Domain(host.to_string(), port))
    }
}

async fn read_socks_target(client: &mut TcpStream, atyp: u8) -> Result<TargetAddr, RouterError> {
    match atyp {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            client.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
        }
        ATYP_DOMAIN => {
            let len = client.read_u8().await? as usize;
            let mut buf = vec![0u8; len + 2];
            client.read_exact(&mut buf).await?;
            let host = String::from_utf8(buf[..len].to_vec())
                .map_err(|_| RouterError::Protocol("invalid UTF-8 domain name".into()))?;
            if host.is_empty()
                || host
                    .bytes()
                    .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
            {
                return Err(RouterError::Protocol(
                    "invalid control/whitespace character in SOCKS5 domain".into(),
                ));
            }
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            Ok(TargetAddr::Domain(host, port))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            client.read_exact(&mut buf).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)))
        }
        other => Err(RouterError::Protocol(format!(
            "unsupported ATYP: 0x{other:02x}"
        ))),
    }
}

async fn send_socks_reply(client: &mut TcpStream, rep: u8) -> io::Result<()> {
    let reply = [
        SOCKS_VERSION,
        rep,
        0x00,
        ATYP_IPV4,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
    ];
    client.write_all(&reply).await?;
    client.flush().await
}

async fn write_http_error(client: &mut TcpStream, status: &str) -> io::Result<()> {
    let resp = format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n");
    client.write_all(resp.as_bytes()).await?;
    client.flush().await
}
