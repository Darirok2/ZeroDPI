//! Dual-protocol LAN proxy (`SOCKS5` + `HTTP CONNECT`) for ZeroDPI Edge Relay.
//!
//! Peeks the first byte on each accepted TCP connection to dispatch `0x05` to
//! RFC 1928/1929 SOCKS5 and ASCII `CONNECT ...` to HTTP CONNECT, enforcing LAN
//! private-IP ACLs, optional authentication, and `Z-823` relay eligibility.

use std::collections::HashSet;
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

use crate::EdgeError;
use crate::policy::{RELAY_ROUTE_LABEL, RelayEndpoint, RelayPlan, is_private_or_loopback_ip};
use crate::ws_relay::{
    base64_encode, bridge_tcp_and_ws_with_initial, connect_with_failover, find_double_crlf,
};

const SOCKS_VERSION: u8 = 0x05;
const AUTH_NONE: u8 = 0x00;
const AUTH_USERPASS: u8 = 0x02;
const AUTH_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

const REP_SUCCEEDED: u8 = 0x00;
const REP_NOT_ALLOWED: u8 = 0x02;
const REP_HOST_UNREACHABLE: u8 = 0x04;
const REP_CONN_REFUSED: u8 = 0x05;
const REP_CMD_NOT_SUPPORTED: u8 = 0x07;
const REP_ATYP_NOT_SUPPORTED: u8 = 0x08;

const MAX_HTTP_CONNECT_HEADER_BYTES: usize = 16 * 1024;

/// Configuration for [`EdgeProxyServer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeProxyConfig {
    pub listen_addr: SocketAddr,
    pub lan_mode: bool,
    pub lan_allow_private_only: bool,
    pub lan_auth: Option<(String, String)>,
    pub relay_hosts: HashSet<String>,
    pub allow_direct_passthrough: bool,
    pub endpoints: Vec<RelayEndpoint>,
    pub whitelist_suspected: bool,
    pub connect_timeout_ms: u64,
}

impl Default for EdgeProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1081),
            lan_mode: false,
            lan_allow_private_only: true,
            lan_auth: None,
            relay_hosts: HashSet::new(),
            allow_direct_passthrough: false,
            endpoints: Vec::new(),
            whitelist_suspected: false,
            connect_timeout_ms: 10_000,
        }
    }
}

impl EdgeProxyConfig {
    /// Builds an [`EdgeProxyConfig`] from a `Z-823` [`RelayPlan`] and relay endpoints.
    pub fn from_relay_plan(
        listen_addr: SocketAddr,
        plan: &RelayPlan,
        endpoints: Vec<RelayEndpoint>,
    ) -> Self {
        Self {
            listen_addr,
            relay_hosts: plan.eligible_hosts.iter().cloned().collect(),
            endpoints,
            whitelist_suspected: plan.whitelist_warning.is_some(),
            ..Default::default()
        }
    }

    /// Enforces H6: LAN mode or non-loopback bind MUST specify non-empty `lan_auth` credentials.
    pub fn validate(&self) -> Result<(), EdgeError> {
        if self.lan_mode || !self.listen_addr.ip().is_loopback() {
            let valid_auth = self
                .lan_auth
                .as_ref()
                .is_some_and(|(u, p)| !u.trim().is_empty() && !p.trim().is_empty());
            if !valid_auth {
                return Err(EdgeError::InvalidConfig(
                    "LAN or non-loopback proxy requires non-empty lan_auth credentials".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Live atomic counters for [`EdgeProxyServer`].
#[derive(Debug, Default)]
pub struct EdgeStats {
    pub connections_total: AtomicU64,
    pub relay_connections: AtomicU64,
    pub relay_fallback_used: AtomicU64,
    pub direct_passthrough_connections: AtomicU64,
    pub rejected_non_lan: AtomicU64,
    pub rejected_unauthorized: AtomicU64,
    pub rejected_not_eligible: AtomicU64,
    pub bytes_tx: AtomicU64,
    pub bytes_rx: AtomicU64,
}

/// Serializable point-in-time snapshot of [`EdgeStats`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeStatsSnapshot {
    pub route_mode: String,
    pub connections_total: u64,
    pub relay_connections: u64,
    pub relay_fallback_used: u64,
    pub direct_passthrough_connections: u64,
    pub rejected_non_lan: u64,
    pub rejected_unauthorized: u64,
    pub rejected_not_eligible: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

impl EdgeStats {
    /// Captures a relaxed point-in-time snapshot with `route_mode = "relay"`.
    pub fn snapshot(&self) -> EdgeStatsSnapshot {
        EdgeStatsSnapshot {
            route_mode: RELAY_ROUTE_LABEL.to_string(),
            connections_total: self.connections_total.load(Ordering::Relaxed),
            relay_connections: self.relay_connections.load(Ordering::Relaxed),
            relay_fallback_used: self.relay_fallback_used.load(Ordering::Relaxed),
            direct_passthrough_connections: self
                .direct_passthrough_connections
                .load(Ordering::Relaxed),
            rejected_non_lan: self.rejected_non_lan.load(Ordering::Relaxed),
            rejected_unauthorized: self.rejected_unauthorized.load(Ordering::Relaxed),
            rejected_not_eligible: self.rejected_not_eligible.load(Ordering::Relaxed),
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
        }
    }
}

/// Dual-protocol (`SOCKS5` + `HTTP CONNECT`) LAN edge proxy server.
pub struct EdgeProxyServer {
    listener: TcpListener,
    config: Arc<EdgeProxyConfig>,
    stats: Arc<EdgeStats>,
}

impl EdgeProxyServer {
    /// Binds a TCP listener at `config.listen_addr` after validating security invariants.
    pub async fn bind(config: EdgeProxyConfig) -> Result<Self, EdgeError> {
        config.validate()?;
        let listener = TcpListener::bind(config.listen_addr).await?;
        Ok(Self::from_listener(listener, config))
    }

    /// Wraps an already-bound [`TcpListener`].
    pub fn from_listener(listener: TcpListener, config: EdgeProxyConfig) -> Self {
        Self {
            listener,
            config: Arc::new(config),
            stats: Arc::new(EdgeStats::default()),
        }
    }

    /// Attaches a custom shared [`EdgeStats`] instance before running.
    pub fn with_stats(mut self, stats: Arc<EdgeStats>) -> Self {
        self.stats = stats;
        self
    }

    /// Returns the local socket address the proxy is listening on.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Returns a shared handle to the server's live statistics.
    pub fn stats(&self) -> Arc<EdgeStats> {
        Arc::clone(&self.stats)
    }

    /// Returns `true` when `peer_ip` satisfies the configured LAN ACL policy.
    pub fn is_peer_allowed(config: &EdgeProxyConfig, peer_ip: IpAddr) -> bool {
        let enforce_private = (config.lan_mode || !config.listen_addr.ip().is_loopback())
            && config.lan_allow_private_only;
        if enforce_private {
            is_private_or_loopback_ip(peer_ip)
        } else {
            true
        }
    }

    /// Runs the accept loop until `shutdown` transitions to `true`.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) -> Result<(), EdgeError> {
        let listener = self.listener;
        let mut config = self.config;
        Arc::make_mut(&mut config).listen_addr = listener.local_addr()?;
        config.validate()?;
        let stats = self.stats;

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
                    let Ok((stream, peer_addr)) = accepted else {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    };
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                    let cfg = Arc::clone(&config);
                    let st = Arc::clone(&stats);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = handle_connection(stream, peer_addr, cfg, st).await;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteDecision {
    Relay,
    Direct,
    RejectNotEligible,
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn decide_route(config: &EdgeProxyConfig, target_host: &str) -> RouteDecision {
    let normalized_target = normalize_host(target_host);
    let is_relay_host = config.relay_hosts.iter().any(|host| {
        let rule = normalize_host(host);
        !rule.is_empty()
            && (normalized_target == rule || normalized_target.ends_with(&format!(".{rule}")))
    });

    if is_relay_host {
        if config.whitelist_suspected {
            RouteDecision::RejectNotEligible
        } else {
            RouteDecision::Relay
        }
    } else if config.allow_direct_passthrough {
        RouteDecision::Direct
    } else {
        RouteDecision::RejectNotEligible
    }
}

pub(crate) async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    config: Arc<EdgeProxyConfig>,
    stats: Arc<EdgeStats>,
) -> Result<(), EdgeError> {
    stats.connections_total.fetch_add(1, Ordering::Relaxed);

    if !EdgeProxyServer::is_peer_allowed(&config, peer_addr.ip()) {
        stats.rejected_non_lan.fetch_add(1, Ordering::Relaxed);
        return Err(EdgeError::NonLanRejected(peer_addr.ip().to_string()));
    }

    let _ = stream.set_nodelay(true);
    let io_timeout = Duration::from_millis(config.connect_timeout_ms.max(1));
    let mut first = [0u8; 1];
    let deadline = tokio::time::Instant::now() + io_timeout;
    let peeked = tokio::time::timeout_at(deadline, stream.peek(&mut first))
        .await
        .map_err(|_| EdgeError::Timeout)??;
    if peeked == 0 {
        return Ok(());
    }

    if first[0] == SOCKS_VERSION {
        handle_socks5(stream, deadline, config, stats).await
    } else if first[0].is_ascii_alphabetic() {
        handle_http_connect(stream, deadline, config, stats).await
    } else {
        Err(EdgeError::Protocol(format!(
            "unrecognized proxy protocol prefix byte: 0x{:02x}",
            first[0]
        )))
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    deadline: tokio::time::Instant,
    config: Arc<EdgeProxyConfig>,
    stats: Arc<EdgeStats>,
) -> Result<(), EdgeError> {
    let target = tokio::time::timeout_at(deadline, async {
        let mut head = [0u8; 2];
        client.read_exact(&mut head).await?;
        if head[0] != SOCKS_VERSION {
            return Err(EdgeError::Protocol(format!(
                "unsupported SOCKS version: {}",
                head[0]
            )));
        }

        let mut methods = vec![0u8; head[1] as usize];
        client.read_exact(&mut methods).await?;

        if let Some((expected_user, expected_pass)) = &config.lan_auth {
            if !methods.contains(&AUTH_USERPASS) {
                client
                    .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
                    .await?;
                stats.rejected_unauthorized.fetch_add(1, Ordering::Relaxed);
                return Err(EdgeError::Unauthorized(
                    "SOCKS5 client did not offer username/password auth".into(),
                ));
            }
            client.write_all(&[SOCKS_VERSION, AUTH_USERPASS]).await?;
            if !verify_socks5_userpass(&mut client, expected_user, expected_pass).await? {
                stats.rejected_unauthorized.fetch_add(1, Ordering::Relaxed);
                return Err(EdgeError::Unauthorized(
                    "invalid SOCKS5 username or password".into(),
                ));
            }
        } else {
            if !methods.contains(&AUTH_NONE) {
                client
                    .write_all(&[SOCKS_VERSION, AUTH_NO_ACCEPTABLE])
                    .await?;
                return Err(EdgeError::Protocol(
                    "SOCKS5 client did not offer no-auth method".into(),
                ));
            }
            client.write_all(&[SOCKS_VERSION, AUTH_NONE]).await?;
        }

        let mut req_head = [0u8; 4];
        client.read_exact(&mut req_head).await?;
        if req_head[0] != SOCKS_VERSION {
            return Err(EdgeError::Protocol("invalid SOCKS5 request version".into()));
        }
        if req_head[1] != CMD_CONNECT {
            send_socks_reply(&mut client, REP_CMD_NOT_SUPPORTED).await?;
            return Err(EdgeError::Protocol(format!(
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

        Ok::<_, EdgeError>(target)
    })
    .await
    .map_err(|_| EdgeError::Timeout)??;
    let target_host = target.host();
    let target_port = target.port();

    match decide_route(&config, &target_host) {
        RouteDecision::RejectNotEligible => {
            stats.rejected_not_eligible.fetch_add(1, Ordering::Relaxed);
            send_socks_reply(&mut client, REP_NOT_ALLOWED).await?;
            Err(EdgeError::NotEligible(target_host))
        }
        RouteDecision::Relay => {
            let connected = match connect_with_failover(
                &config.endpoints,
                &target_host,
                target_port,
                config.connect_timeout_ms,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    let _ = send_socks_reply(&mut client, REP_HOST_UNREACHABLE).await;
                    return Err(err);
                }
            };

            send_socks_reply(&mut client, REP_SUCCEEDED).await?;
            stats.relay_connections.fetch_add(1, Ordering::Relaxed);
            if connected.used_fallback {
                stats.relay_fallback_used.fetch_add(1, Ordering::Relaxed);
            }

            let (tx, rx) = bridge_tcp_and_ws_with_initial(client, connected.stream, &[]).await?;
            stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
            stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
            Ok(())
        }
        RouteDecision::Direct => {
            let mut upstream = match connect_direct(&target, config.connect_timeout_ms).await {
                Ok(s) => s,
                Err(err) => {
                    let rep = match &err {
                        EdgeError::Timeout => REP_HOST_UNREACHABLE,
                        _ => REP_CONN_REFUSED,
                    };
                    let _ = send_socks_reply(&mut client, rep).await;
                    return Err(err);
                }
            };

            send_socks_reply(&mut client, REP_SUCCEEDED).await?;
            stats
                .direct_passthrough_connections
                .fetch_add(1, Ordering::Relaxed);

            let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
            stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
            Ok(())
        }
    }
}

async fn handle_http_connect(
    mut client: TcpStream,
    deadline: tokio::time::Instant,
    config: Arc<EdgeProxyConfig>,
    stats: Arc<EdgeStats>,
) -> Result<(), EdgeError> {
    let (target, leftover) = tokio::time::timeout_at(deadline, async {
        let mut read_buf = BytesMut::with_capacity(2048);
        let header_end = loop {
            if let Some(pos) = find_double_crlf(&read_buf) {
                break pos;
            }
            if read_buf.len() >= MAX_HTTP_CONNECT_HEADER_BYTES {
                let _ = write_http_error(&mut client, "431 Request Header Fields Too Large").await;
                return Err(EdgeError::Protocol(
                    "HTTP CONNECT headers exceeded 16 KiB limit".into(),
                ));
            }
            let n = client.read_buf(&mut read_buf).await?;
            if n == 0 {
                return Err(EdgeError::Protocol(
                    "EOF while reading HTTP CONNECT request".into(),
                ));
            }
        };

        let header_bytes = read_buf.split_to(header_end);
        let leftover = read_buf.to_vec();

        let header_str = std::str::from_utf8(&header_bytes)
            .map_err(|_| EdgeError::Protocol("non-UTF-8 HTTP CONNECT headers".into()))?;
        let mut lines = header_str.split("\r\n");
        let request_line = lines
            .next()
            .ok_or_else(|| EdgeError::Protocol("empty HTTP CONNECT request".into()))?;

        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default();
        let authority = parts.next().unwrap_or_default();
        let version = parts.next().unwrap_or_default();

        if !method.eq_ignore_ascii_case("CONNECT") {
            let _ = write_http_error(&mut client, "405 Method Not Allowed").await;
            return Err(EdgeError::Protocol(format!(
                "unsupported HTTP proxy method: {method}"
            )));
        }
        if !version.starts_with("HTTP/1.") {
            let _ = write_http_error(&mut client, "400 Bad Request").await;
            return Err(EdgeError::Protocol(format!(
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

        if let Some((expected_user, expected_pass)) = &config.lan_auth
            && !verify_http_basic_auth(lines, expected_user, expected_pass)
        {
            stats.rejected_unauthorized.fetch_add(1, Ordering::Relaxed);
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                  Proxy-Authenticate: Basic realm=\"ZeroDPI Edge\"\r\n\
                  Connection: close\r\n\
                  \r\n",
                )
                .await?;
            client.flush().await?;
            return Err(EdgeError::Unauthorized(
                "missing or invalid HTTP Proxy-Authorization".into(),
            ));
        }

        Ok::<_, EdgeError>((target, leftover))
    })
    .await
    .map_err(|_| EdgeError::Timeout)??;
    let target_host = target.host();
    let target_port = target.port();

    match decide_route(&config, &target_host) {
        RouteDecision::RejectNotEligible => {
            stats.rejected_not_eligible.fetch_add(1, Ordering::Relaxed);
            let _ = write_http_error(&mut client, "403 Forbidden").await;
            Err(EdgeError::NotEligible(target_host))
        }
        RouteDecision::Relay => {
            let connected = match connect_with_failover(
                &config.endpoints,
                &target_host,
                target_port,
                config.connect_timeout_ms,
            )
            .await
            {
                Ok(c) => c,
                Err(err) => {
                    let _ = write_http_error(&mut client, "502 Bad Gateway").await;
                    return Err(err);
                }
            };

            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            client.flush().await?;

            stats.relay_connections.fetch_add(1, Ordering::Relaxed);
            if connected.used_fallback {
                stats.relay_fallback_used.fetch_add(1, Ordering::Relaxed);
            }

            let (tx, rx) =
                bridge_tcp_and_ws_with_initial(client, connected.stream, &leftover).await?;
            stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
            stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
            Ok(())
        }
        RouteDecision::Direct => {
            let mut upstream = match connect_direct(&target, config.connect_timeout_ms).await {
                Ok(s) => s,
                Err(err) => {
                    let _ = write_http_error(&mut client, "502 Bad Gateway").await;
                    return Err(err);
                }
            };

            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            client.flush().await?;

            stats
                .direct_passthrough_connections
                .fetch_add(1, Ordering::Relaxed);

            if !leftover.is_empty() {
                upstream.write_all(&leftover).await?;
                upstream.flush().await?;
                stats
                    .bytes_tx
                    .fetch_add(leftover.len() as u64, Ordering::Relaxed);
            }

            let (tx, rx) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await?;
            stats.bytes_tx.fetch_add(tx, Ordering::Relaxed);
            stats.bytes_rx.fetch_add(rx, Ordering::Relaxed);
            Ok(())
        }
    }
}

async fn connect_direct(target: &TargetAddr, timeout_ms: u64) -> Result<TcpStream, EdgeError> {
    let timeout = Duration::from_millis(timeout_ms.max(1));
    let stream = tokio::time::timeout(timeout, async {
        match target {
            TargetAddr::Ip(addr) => TcpStream::connect(*addr).await,
            TargetAddr::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await,
        }
    })
    .await
    .map_err(|_| EdgeError::Timeout)??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn verify_socks5_userpass(
    client: &mut TcpStream,
    expected_user: &str,
    expected_pass: &str,
) -> Result<bool, EdgeError> {
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x01 {
        client.write_all(&[0x01, 0x01]).await?;
        return Err(EdgeError::Protocol("invalid RFC 1929 auth version".into()));
    }

    let ulen = header[1] as usize;
    let mut ubuf = vec![0u8; ulen];
    client.read_exact(&mut ubuf).await?;

    let plen = client.read_u8().await? as usize;
    let mut pbuf = vec![0u8; plen];
    client.read_exact(&mut pbuf).await?;

    let user_ok = ct_bytes_eq(&ubuf, expected_user.as_bytes());
    let pass_ok = ct_bytes_eq(&pbuf, expected_pass.as_bytes());
    let valid = user_ok & pass_ok;
    if valid {
        client.write_all(&[0x01, 0x00]).await?;
        Ok(true)
    } else {
        client.write_all(&[0x01, 0x01]).await?;
        Ok(false)
    }
}

fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = ring::digest::digest(&ring::digest::SHA256, a);
    let hb = ring::digest::digest(&ring::digest::SHA256, b);
    let mut diff = 0u8;
    for (&x, &y) in ha.as_ref().iter().zip(hb.as_ref().iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn validate_proxy_host(host: &str) -> Result<(), EdgeError> {
    if host.is_empty()
        || host.len() > 255
        || host.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        return Err(EdgeError::Protocol("invalid target host".into()));
    }
    Ok(())
}

fn verify_http_basic_auth<'a>(
    lines: impl Iterator<Item = &'a str>,
    expected_user: &str,
    expected_pass: &str,
) -> bool {
    let expected_token = base64_encode(format!("{expected_user}:{expected_pass}").as_bytes());
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("proxy-authorization") {
            continue;
        }
        let mut auth_parts = value.trim().splitn(2, char::is_whitespace);
        let scheme = auth_parts.next().unwrap_or_default();
        let token = auth_parts.next().unwrap_or_default().trim();
        if scheme.eq_ignore_ascii_case("basic")
            && ct_bytes_eq(token.as_bytes(), expected_token.as_bytes())
        {
            return true;
        }
    }
    false
}

fn parse_connect_authority(authority: &str) -> Result<TargetAddr, EdgeError> {
    let trimmed = authority.trim();
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| EdgeError::Protocol("unclosed IPv6 bracket in CONNECT".into()))?;
        let ip_str = &after_bracket[..close];
        let port_str = after_bracket[close + 1..]
            .strip_prefix(':')
            .ok_or_else(|| EdgeError::Protocol("missing port in IPv6 CONNECT target".into()))?;
        let ip: Ipv6Addr = ip_str
            .parse()
            .map_err(|_| EdgeError::Protocol("invalid IPv6 address in CONNECT".into()))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| EdgeError::Protocol("invalid port in CONNECT".into()))?;
        if port == 0 {
            return Err(EdgeError::Protocol("port cannot be 0 in CONNECT".into()));
        }
        return Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V6(ip), port)));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| EdgeError::Protocol("CONNECT target must be host:port".into()))?;
    validate_proxy_host(host)?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| EdgeError::Protocol("invalid port in CONNECT target".into()))?;
    if port == 0 {
        return Err(EdgeError::Protocol("port cannot be 0 in CONNECT".into()));
    }

    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)))
    } else {
        Ok(TargetAddr::Domain(host.to_string(), port))
    }
}

async fn read_socks_target(client: &mut TcpStream, atyp: u8) -> Result<TargetAddr, EdgeError> {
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
                .map_err(|_| EdgeError::Protocol("invalid UTF-8 domain name".into()))?;
            validate_proxy_host(&host)?;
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
        other => Err(EdgeError::Protocol(format!(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{RELAY_ROUTE_LABEL, RelayEligibilityDecision};

    #[tokio::test]
    async fn prebound_listener_checks_auth_before_accepting() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = EdgeProxyServer::from_listener(
            listener,
            EdgeProxyConfig {
                lan_mode: true,
                ..Default::default()
            },
        );
        let (_tx, rx) = watch::channel(true);
        assert!(matches!(
            server.run(rx).await,
            Err(EdgeError::InvalidConfig(_))
        ));
    }

    #[tokio::test]
    async fn incomplete_handshakes_expire() {
        for prefix in [b"\x05".as_slice(), b"CONNECT "] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (socket, peer) = listener.accept().await.unwrap();
            client.write_all(prefix).await.unwrap();
            let cfg = Arc::new(EdgeProxyConfig {
                connect_timeout_ms: 50,
                ..Default::default()
            });
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                handle_connection(socket, peer, cfg, Arc::new(EdgeStats::default())),
            )
            .await
            .unwrap();
            assert!(matches!(result, Err(EdgeError::Timeout)));
        }
    }

    #[tokio::test]
    async fn rejects_non_lan_peer_ip_when_private_only_enabled() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_sock, _) = listener.accept().await.unwrap();
        let _client_sock = client_task.await.unwrap();

        let cfg = Arc::new(EdgeProxyConfig {
            lan_mode: true,
            lan_allow_private_only: true,
            ..Default::default()
        });
        let stats = Arc::new(EdgeStats::default());
        let public_peer: SocketAddr = "203.0.113.99:40000".parse().unwrap();

        let err = handle_connection(server_sock, public_peer, cfg, Arc::clone(&stats))
            .await
            .expect_err("public peer IP must be rejected in LAN private-only mode");
        assert!(matches!(err, EdgeError::NonLanRejected(_)));

        let snap = stats.snapshot();
        assert_eq!(snap.route_mode, "relay");
        assert_eq!(snap.connections_total, 1);
        assert_eq!(snap.rejected_non_lan, 1);
    }

    #[test]
    fn builds_proxy_config_from_relay_plan() {
        let plan = RelayPlan {
            mode_label: RELAY_ROUTE_LABEL,
            eligible_hosts: vec!["blocked.example".into()],
            whitelist_warning: None,
            decisions: vec![RelayEligibilityDecision::EligibleIpBlocked {
                host: "blocked.example".into(),
                route_label: RELAY_ROUTE_LABEL,
            }],
        };

        let cfg =
            EdgeProxyConfig::from_relay_plan("127.0.0.1:1081".parse().unwrap(), &plan, Vec::new());
        assert!(cfg.relay_hosts.contains("blocked.example"));
        assert!(!cfg.whitelist_suspected);
    }

    #[tokio::test]
    async fn rejects_crlf_injection_in_connect_and_socks5_domain() {
        assert!(parse_connect_authority("evil.com\r\nX-Injected: 1:443").is_err());
        assert!(parse_connect_authority("evil.com/path?a=1:443").is_err());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).await.unwrap();
        let (mut server_sock, _) = listener.accept().await.unwrap();

        let bad_dom = b"evil.com\r\nX-Evil: 1";
        let mut payload = vec![bad_dom.len() as u8];
        payload.extend_from_slice(bad_dom);
        payload.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&payload).await.unwrap();

        assert!(
            read_socks_target(&mut server_sock, ATYP_DOMAIN)
                .await
                .is_err()
        );
    }
}
