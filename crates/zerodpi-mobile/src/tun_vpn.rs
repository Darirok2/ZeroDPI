//! Pure-Rust Mode B local VPN TUN dataplane using `smoltcp` (transparent TCP proxy ->
//! `send_desynced_client_hello` / `tg-ws-proxy`) and protected UDP forwarding with low-TTL
//! QUIC Initial fake packets.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(unix)]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
#[cfg(unix)]
use tokio::sync::watch;
use tokio::sync::{Notify, mpsc};
use zerodpi_engine::is_hard_protected_domain;
use zerodpi_tgproxy::{is_telegram_ip, is_tls_client_hello};

#[cfg(unix)]
use crate::auto_probe::MobileDesyncKind;
#[cfg(unix)]
use crate::modes::MobileDesyncRule;
#[cfg(unix)]
use crate::socket_desync::DesyncFirstWriteStream;
use crate::socket_desync::{
    DEFAULT_TTL_HOP_LIMIT, MobileSocksStats, SocksDesyncPolicy, connect_protected_tcp,
    extract_tls_sni_str, push_mobile_log, send_desynced_client_hello,
};

const MAX_TCP_SESSIONS: usize = 512;
const TCP_SOCK_BUF_BYTES: usize = 65_536;
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
#[cfg_attr(not(unix), allow(dead_code))]
const TUN_MTU: usize = 1500;
#[cfg_attr(not(unix), allow(dead_code))]
const MAX_UDP_FLOWS: usize = 512;
#[cfg_attr(not(unix), allow(dead_code))]
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(45);

/// Parsed IPv4 header slice returned by [`parse_ipv4_packet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpv4Packet<'a> {
    pub protocol: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub payload: &'a [u8],
}

/// Parses an IPv4 packet buffer, verifying version, IHL, and declared total length.
pub fn parse_ipv4_packet(pkt: &[u8]) -> Option<ParsedIpv4Packet<'_>> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if total_len < ihl || total_len > pkt.len() {
        return None;
    }
    // No fragment reassembly here. Never treat a fragment as a complete transport header.
    if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff != 0 {
        return None;
    }
    Some(ParsedIpv4Packet {
        protocol: pkt[9],
        src_ip: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst_ip: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        payload: &pkt[ihl..total_len],
    })
}

fn internet_checksum(mut sum: u32, data: &[u8]) -> u16 {
    let (chunks, rem) = data.as_chunks::<2>();
    for pair in chunks {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    if let Some(&byte) = rem.first() {
        sum += u32::from(byte) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a valid IPv4 + UDP packet with computed IPv4 header and RFC 768 UDP checksums.
/// Returns an empty buffer if the DF packet would exceed the TUN MTU.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    if payload.len() > TUN_MTU - 28 {
        return Vec::new();
    }
    let udp_len = 8 + payload.len();
    let total_len = 20usize.saturating_add(udp_len);
    let mut out = vec![0u8; total_len];

    out[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[6] = 0x40; // DF
    out[8] = 64; // TTL
    out[9] = 17; // UDP
    out[12..16].copy_from_slice(&src_ip.octets());
    out[16..20].copy_from_slice(&dst_ip.octets());
    let ip_sum = internet_checksum(0, &out[..20]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    out[20..22].copy_from_slice(&src_port.to_be_bytes());
    out[22..24].copy_from_slice(&dst_port.to_be_bytes());
    out[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[28..28 + payload.len()].copy_from_slice(payload);

    let mut pseudo = 0u32;
    for pair in src_ip.octets().as_chunks::<2>().0 {
        pseudo += u32::from(u16::from_be_bytes(*pair));
    }
    for pair in dst_ip.octets().as_chunks::<2>().0 {
        pseudo += u32::from(u16::from_be_bytes(*pair));
    }
    pseudo += 17u32;
    pseudo += udp_len as u32;
    let udp_sum = internet_checksum(pseudo, &out[20..]);
    let final_sum = if udp_sum == 0 { 0xFFFF } else { udp_sum };
    out[26..28].copy_from_slice(&final_sum.to_be_bytes());
    out
}

/// Builds an IPv4 ICMP Destination Unreachable (Type 3, Code 3: Port Unreachable) packet
/// referencing `orig_pkt` so UDP/443 (QUIC) falls back immediately to TCP/HTTP2.
pub fn build_ipv4_icmp_port_unreachable(orig_pkt: &[u8]) -> Option<Vec<u8>> {
    let parsed = parse_ipv4_packet(orig_pkt)?;
    let ihl = usize::from(orig_pkt[0] & 0x0F) * 4;
    if orig_pkt.len() < ihl + 8 {
        return None;
    }
    let quote_len = ihl + 8;
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut out = vec![0u8; total_len];

    out[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[6] = 0x40; // DF
    out[8] = 64; // TTL
    out[9] = 1; // ICMP
    out[12..16].copy_from_slice(&parsed.dst_ip.octets());
    out[16..20].copy_from_slice(&parsed.src_ip.octets());
    let ip_sum = internet_checksum(0, &out[..20]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    out[20] = 3; // Destination Unreachable
    out[21] = 3; // Port Unreachable
    out[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let icmp_sum = internet_checksum(0, &out[20..]);
    out[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    Some(out)
}

/// Returns `true` for QUIC Initial datagrams targeting UDP/443.
pub fn is_quic_initial_packet(dst_port: u16, payload: &[u8]) -> bool {
    dst_port == 443 && payload.len() >= 1200 && (payload[0] & 0xC0) == 0xC0
}

/// Constructs a same-size decoy QUIC Initial packet preserving the long-header prefix
/// while scrambling the DCID/SCID/token/encrypted payload for low-TTL TSPU desync.
pub fn build_fake_quic_initial(real_pkt: &[u8]) -> Vec<u8> {
    let len = real_pkt.len().max(1200);
    let mut fake = vec![0xA5u8; len];
    let keep = real_pkt.len().min(5);
    fake[..keep].copy_from_slice(&real_pkt[..keep]);
    for (idx, b) in fake[keep..].iter_mut().enumerate() {
        *b = (idx.wrapping_mul(37) ^ 0x5C) as u8;
    }
    fake
}

/// Opens a UDP socket bound to a local ephemeral port and protected via `VpnService.protect(fd)`.
pub async fn create_protected_udp_socket(is_v6: bool) -> io::Result<UdpSocket> {
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let bind_addr: SocketAddr = if is_v6 {
        "[::]:0".parse().expect("valid v6 bind addr")
    } else {
        "0.0.0.0:0".parse().expect("valid v4 bind addr")
    };
    let std_sock = tokio::task::spawn_blocking(move || -> io::Result<std::net::UdpSocket> {
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        #[cfg(target_os = "android")]
        {
            use std::os::fd::AsRawFd;
            crate::socket_desync::android_protect_fd(sock.as_raw_fd())?;
        }
        sock.bind(&bind_addr.into())?;
        sock.set_nonblocking(true)?;
        Ok(sock.into())
    })
    .await
    .map_err(|e| io::Error::other(format!("udp socket task failed: {e}")))??;
    UdpSocket::from_std(std_sock)
}

fn set_udp_ttl(sock: &UdpSocket, ttl: u8, is_v6: bool) -> io::Result<()> {
    let sref = SockRef::from(sock);
    if is_v6 {
        sref.set_unicast_hops_v6(u32::from(ttl))
    } else {
        sref.set_ttl(u32::from(ttl))
    }
}

fn get_udp_ttl(sock: &UdpSocket, is_v6: bool) -> Option<u8> {
    let sref = SockRef::from(sock);
    let raw = if is_v6 {
        sref.unicast_hops_v6().ok()?
    } else {
        sref.ttl().ok()?
    };
    Some(raw.clamp(1, u32::from(u8::MAX)) as u8)
}

/// Sends UDP datagram `payload` to `dst`, injecting 2 low-TTL fake QUIC Initials first
/// whenever a real QUIC Initial targeting UDP/443 is detected.
pub async fn send_udp_with_quic_fake_ttl(
    sock: &UdpSocket,
    dst: SocketAddr,
    payload: &[u8],
    udp_fake_ttl: u8,
) -> io::Result<bool> {
    if is_quic_initial_packet(dst.port(), payload) && udp_fake_ttl > 0 {
        let is_v6 = dst.is_ipv6();
        let prev_ttl = get_udp_ttl(sock, is_v6);
        let ttl = udp_fake_ttl.clamp(1, 32);
        if set_udp_ttl(sock, ttl, is_v6).is_ok() {
            let fake = build_fake_quic_initial(payload);
            let _ = sock.send_to(&fake, dst).await;
            let _ = sock.send_to(&fake, dst).await;
            tokio::time::sleep(Duration::from_millis(1)).await;
            let _ = set_udp_ttl(sock, prev_ttl.unwrap_or(DEFAULT_TTL_HOP_LIMIT), is_v6);
            sock.send_to(payload, dst).await?;
            return Ok(true);
        }
    }
    sock.send_to(payload, dst).await?;
    Ok(false)
}

struct QueueRxToken(Vec<u8>);

impl RxToken for QueueRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct QueueTxToken<'a> {
    tx_queue: &'a mut VecDeque<Vec<u8>>,
}

impl TxToken for QueueTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.tx_queue.push_back(buf);
        res
    }
}

struct QueueTunDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl QueueTunDevice {
    #[cfg_attr(not(unix), allow(dead_code))]
    fn new(mtu: usize) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
            mtu,
        }
    }
}

impl Device for QueueTunDevice {
    type RxToken<'a>
        = QueueRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = QueueTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            QueueRxToken(pkt),
            QueueTxToken {
                tx_queue: &mut self.tx_queue,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(QueueTxToken {
            tx_queue: &mut self.tx_queue,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct TcpTunSession {
    handle: SocketHandle,
    dst: SocketAddrV4,
    to_remote: Option<mpsc::Sender<Vec<u8>>>,
    from_remote: Option<mpsc::Receiver<Vec<u8>>>,
    pending_tx: VecDeque<u8>,
    remote_closed: bool,
    last_active: StdInstant,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src: SocketAddrV4,
    dst: SocketAddrV4,
}

/// Transparent in-memory `smoltcp` TCP stack bridging Mode B TUN packets to protected
/// outbound sockets (with ByeDPI desync) and `tg-ws-proxy`.
pub struct TunTcpEngine {
    device: QueueTunDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    sessions: HashMap<FlowKey, TcpTunSession>,
    epoch: StdInstant,
    policy: SocksDesyncPolicy,
    tg_forward_addr: Option<SocketAddr>,
    stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
    wake_notify: Arc<Notify>,
}

impl TunTcpEngine {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn new(
        policy: SocksDesyncPolicy,
        tg_forward_addr: Option<SocketAddr>,
        stats: Arc<MobileSocksStats>,
        split_hellos_sent: Arc<AtomicU64>,
        wake_notify: Arc<Notify>,
    ) -> Self {
        let epoch = StdInstant::now();
        let mut device = QueueTunDevice::new(TUN_MTU);
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 0x5A44_5049_CAFE_BABEu64;
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::ZERO);
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 88, 0, 1), 32));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 88, 0, 1));

        Self {
            device,
            iface,
            sockets: SocketSet::new(vec![]),
            sessions: HashMap::new(),
            epoch,
            policy,
            tg_forward_addr,
            stats,
            split_hellos_sent,
            wake_notify,
        }
    }

    fn smol_now(&self) -> SmolInstant {
        let micros = self.epoch.elapsed().as_micros().min(i64::MAX as u128) as i64;
        SmolInstant::from_micros(micros)
    }

    /// Feeds one raw IPv4 TCP packet captured from the TUN interface into `smoltcp`.
    pub fn ingest_ipv4_tcp(&mut self, pkt: &[u8]) {
        let Some(parsed) = parse_ipv4_packet(pkt) else {
            return;
        };
        if parsed.protocol != 6 || parsed.payload.len() < 20 {
            return;
        }
        let src_port = u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]);
        let dst_port = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);
        if src_port == 0 || dst_port == 0 {
            return;
        }
        let tcp_flags = parsed.payload[13];
        let key = FlowKey {
            src: SocketAddrV4::new(parsed.src_ip, src_port),
            dst: SocketAddrV4::new(parsed.dst_ip, dst_port),
        };

        // Pure SYN without ACK opens a listening smoltcp socket bound to `(dst_ip, dst_port)`.
        if (tcp_flags & 0x12) == 0x02 && !self.sessions.contains_key(&key) {
            if self.sessions.len() >= MAX_TCP_SESSIONS {
                return;
            }
            // Flush previously queued packets before matching this SYN so concurrent
            // SYNs to the same (dst_ip, dst_port) cannot swap listening sockets.
            self.iface
                .poll(self.smol_now(), &mut self.device, &mut self.sockets);

            let mut sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; TCP_SOCK_BUF_BYTES]),
                TcpSocketBuffer::new(vec![0u8; TCP_SOCK_BUF_BYTES]),
            );
            sock.set_nagle_enabled(false);
            sock.set_ack_delay(None);
            let listen_ep = IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(parsed.dst_ip)),
                port: dst_port,
            };
            if sock.listen(listen_ep).is_err() {
                return;
            }
            let handle = self.sockets.add(sock);
            self.stats.connections_total.fetch_add(1, Ordering::Relaxed);
            self.sessions.insert(
                key,
                TcpTunSession {
                    handle,
                    dst: key.dst,
                    to_remote: None,
                    from_remote: None,
                    pending_tx: VecDeque::new(),
                    remote_closed: false,
                    last_active: StdInstant::now(),
                },
            );
            self.device.rx_queue.push_back(pkt.to_vec());
            self.iface
                .poll(self.smol_now(), &mut self.device, &mut self.sockets);
            return;
        } else if let Some(sess) = self.sessions.get_mut(&key) {
            sess.last_active = StdInstant::now();
        }

        self.device.rx_queue.push_back(pkt.to_vec());
    }

    /// Runs one poll cycle of `smoltcp`, pumps bidirectional TCP relays, and emits reply IP packets.
    pub fn poll_step(&mut self, out_tx_packets: &mut Vec<Vec<u8>>) -> Duration {
        let now = self.smol_now();
        self.iface.poll(now, &mut self.device, &mut self.sockets);

        let keys: Vec<FlowKey> = self.sessions.keys().copied().collect();
        let mut stale = Vec::new();
        for key in keys {
            let Some(sess) = self.sessions.get_mut(&key) else {
                continue;
            };
            let sock = self.sockets.get_mut::<TcpSocket>(sess.handle);

            if sock.state() == tcp::State::Closed
                || (sock.state() == tcp::State::TimeWait
                    && sess.last_active.elapsed() > Duration::from_secs(5))
                || (sess.last_active.elapsed() > TCP_IDLE_TIMEOUT && sess.pending_tx.is_empty())
            {
                if sock.is_open() {
                    sock.abort();
                }
                stale.push(key);
                continue;
            }

            if (sock.may_recv() || sock.can_recv())
                && sess.to_remote.is_none()
                && !sess.remote_closed
            {
                let (to_tx, to_rx) = mpsc::channel::<Vec<u8>>(128);
                let (from_tx, from_rx) = mpsc::channel::<Vec<u8>>(128);
                sess.to_remote = Some(to_tx);
                sess.from_remote = Some(from_rx);
                spawn_tun_tcp_remote(
                    sess.dst,
                    to_rx,
                    from_tx,
                    self.policy.clone(),
                    self.tg_forward_addr,
                    Arc::clone(&self.stats),
                    Arc::clone(&self.split_hellos_sent),
                    Arc::clone(&self.wake_notify),
                );
            }

            if let Some(ref to_tx) = sess.to_remote
                && sock.can_recv()
            {
                let mut read_buf = [0u8; 8192];
                while sock.can_recv() && to_tx.capacity() > 0 {
                    let n = sock
                        .recv(|buf| {
                            let take = buf.len().min(read_buf.len());
                            read_buf[..take].copy_from_slice(&buf[..take]);
                            (take, take)
                        })
                        .unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    self.stats.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
                    sess.last_active = StdInstant::now();
                    if to_tx.try_send(read_buf[..n].to_vec()).is_err() {
                        sess.remote_closed = true;
                        break;
                    }
                }
            }

            if !sock.may_recv() && !sock.can_recv() {
                sess.to_remote = None;
            }

            if let Some(ref mut from_rx) = sess.from_remote {
                while sess.pending_tx.len() < TCP_SOCK_BUF_BYTES {
                    match from_rx.try_recv() {
                        Ok(chunk) => {
                            sess.last_active = StdInstant::now();
                            sess.pending_tx.extend(chunk);
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            sess.remote_closed = true;
                            break;
                        }
                    }
                }
            }

            while !sess.pending_tx.is_empty() && sock.can_send() {
                let (front, _) = sess.pending_tx.as_slices();
                if front.is_empty() {
                    sess.pending_tx.make_contiguous();
                    continue;
                }
                match sock.send_slice(front) {
                    Ok(sent) if sent > 0 => {
                        self.stats
                            .bytes_rx
                            .fetch_add(sent as u64, Ordering::Relaxed);
                        sess.pending_tx.drain(..sent);
                        sess.last_active = StdInstant::now();
                    }
                    _ => break,
                }
            }

            if sess.remote_closed && sess.pending_tx.is_empty() && sock.is_open() {
                sock.close();
            }
        }

        for key in stale {
            if let Some(sess) = self.sessions.remove(&key) {
                self.sockets.remove(sess.handle);
            }
        }

        self.iface
            .poll(self.smol_now(), &mut self.device, &mut self.sockets);
        while let Some(pkt) = self.device.tx_queue.pop_front() {
            out_tx_packets.push(pkt);
        }

        // Extra pump rounds when queued bulk HTTP/2 responses fit into fresh TCP windows.
        for _round in 0..3 {
            let mut progressed = false;
            for sess in self.sessions.values_mut() {
                let sock = self.sockets.get_mut::<TcpSocket>(sess.handle);
                if let Some(ref mut from_rx) = sess.from_remote {
                    while sess.pending_tx.len() < TCP_SOCK_BUF_BYTES {
                        match from_rx.try_recv() {
                            Ok(chunk) => {
                                sess.last_active = StdInstant::now();
                                sess.pending_tx.extend(chunk);
                                progressed = true;
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                sess.remote_closed = true;
                                break;
                            }
                        }
                    }
                }
                while !sess.pending_tx.is_empty() && sock.can_send() {
                    let (front, _) = sess.pending_tx.as_slices();
                    if front.is_empty() {
                        sess.pending_tx.make_contiguous();
                        continue;
                    }
                    match sock.send_slice(front) {
                        Ok(sent) if sent > 0 => {
                            self.stats
                                .bytes_rx
                                .fetch_add(sent as u64, Ordering::Relaxed);
                            sess.pending_tx.drain(..sent);
                            sess.last_active = StdInstant::now();
                            progressed = true;
                        }
                        _ => break,
                    }
                }
                if sess.remote_closed && sess.pending_tx.is_empty() && sock.is_open() {
                    sock.close();
                }
            }
            if !progressed {
                break;
            }
            self.iface
                .poll(self.smol_now(), &mut self.device, &mut self.sockets);
            while let Some(pkt) = self.device.tx_queue.pop_front() {
                out_tx_packets.push(pkt);
            }
        }

        self.iface
            .poll_delay(self.smol_now(), &self.sockets)
            .map(|d| Duration::from_millis(d.total_millis().clamp(1, 20)))
            .unwrap_or_else(|| Duration::from_millis(20))
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_tun_tcp_remote(
    dst: SocketAddrV4,
    mut to_rx: mpsc::Receiver<Vec<u8>>,
    from_tx: mpsc::Sender<Vec<u8>>,
    policy: SocksDesyncPolicy,
    tg_forward_addr: Option<SocketAddr>,
    stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
    wake_notify: Arc<Notify>,
) {
    tokio::spawn(async move {
        let res = run_tun_tcp_remote(
            dst,
            &mut to_rx,
            &from_tx,
            policy,
            tg_forward_addr,
            &stats,
            &split_hellos_sent,
            &wake_notify,
        )
        .await;
        let _ = res;
        wake_notify.notify_one();
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_tun_tcp_remote(
    dst: SocketAddrV4,
    to_rx: &mut mpsc::Receiver<Vec<u8>>,
    from_tx: &mpsc::Sender<Vec<u8>>,
    policy: SocksDesyncPolicy,
    tg_forward_addr: Option<SocketAddr>,
    _stats: &MobileSocksStats,
    split_hellos_sent: &AtomicU64,
    wake_notify: &Notify,
) -> io::Result<()> {
    // Reject opportunistic DNS-over-TLS (port 853) so Android routes DNS over UDP/53 -> encrypted DoH.
    if dst.port() == 853 && policy.enable_doh {
        return Ok(());
    }
    let is_tg_tunnel = is_telegram_ip(IpAddr::V4(*dst.ip())) && tg_forward_addr.is_some();
    let mut upstream = if is_tg_tunnel && let Some(tg_addr) = tg_forward_addr {
        connect_via_local_socks5(tg_addr, dst).await?
    } else {
        let s = connect_protected_tcp(&dst.to_string(), Duration::from_secs(6)).await?;
        let _ = s.set_nodelay(true);
        s
    };

    let mut first_client_chunk_handled = is_tg_tunnel;
    let mut client_eof = false;
    let mut read_buf = [0u8; 8192];
    let mut sni_log: Option<String> = None;
    let mut ch_len = 0usize;
    let mut desync_kind_used = policy.default_rule.desync_kind;
    let mut total_rx = 0u64;

    let loop_res: io::Result<()> = async {
        loop {
            tokio::select! {
                chunk = to_rx.recv(), if !client_eof => {
                    match chunk {
                        Some(mut data) => {
                            if !first_client_chunk_handled {
                                first_client_chunk_handled = true;
                                if data.len() >= 5 && data[0] == 0x16 && data[1] == 0x03 {
                                    let record_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
                                    let expected_len = 5usize.saturating_add(record_len).min(16_384);
                                    while data.len() < expected_len {
                                        match tokio::time::timeout(Duration::from_millis(250), to_rx.recv()).await {
                                            Ok(Some(more)) if !more.is_empty() => data.extend_from_slice(&more),
                                            Ok(None) => {
                                                client_eof = true;
                                                break;
                                            }
                                            _ => break,
                                        }
                                    }
                                }
                                let sni = extract_tls_sni_str(&data);
                                if let Some(host) = sni {
                                    sni_log = Some(host.to_string());
                                    ch_len = data.len();
                                }
                                let protect_bypass = sni.is_some_and(|host| {
                                    is_hard_protected_domain(host) || policy.is_direct_domain(host)
                                });
                                if !protect_bypass && is_tls_client_hello(&data) {
                                    let rule = policy.rule_for_sni(sni);
                                    desync_kind_used = rule.desync_kind;
                                    if send_desynced_client_hello(&mut upstream, &data, rule).await? {
                                        split_hellos_sent.fetch_add(1, Ordering::Relaxed);
                                    }
                                } else {
                                    upstream.write_all(&data).await?;
                                    upstream.flush().await?;
                                }
                                if client_eof {
                                    let _ = upstream.shutdown().await;
                                }
                            } else {
                                upstream.write_all(&data).await?;
                            }
                        }
                        None => {
                            let _ = upstream.shutdown().await;
                            client_eof = true;
                        }
                    }
                }
                rd = upstream.read(&mut read_buf) => {
                    match rd {
                        Ok(0) => break,
                        Ok(n) => {
                            total_rx = total_rx.saturating_add(n as u64);
                            if from_tx.send(read_buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                            wake_notify.notify_one();
                        }
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    if let Some(ref s) = sni_log {
        let lower = s.to_ascii_lowercase();
        if lower.contains("discord") || lower.contains("cloudflare") {
            let err_suffix = match &loop_res {
                Ok(()) => String::new(),
                Err(e) => format!(" err={e}"),
            };
            push_mobile_log(format!(
                "TUN {dst} sni={s} ch={ch_len} rule={desync_kind_used:?} rx={total_rx}{err_suffix}"
            ));
        }
    }
    loop_res
}

async fn connect_via_local_socks5(tg_addr: SocketAddr, dst: SocketAddrV4) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(tg_addr).await?;
    let _ = s.set_nodelay(true);
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut rep = [0u8; 2];
    s.read_exact(&mut rep).await?;
    if rep != [0x05, 0x00] {
        return Err(io::Error::other("tg-ws SOCKS5 greeting rejected"));
    }
    let mut req = Vec::with_capacity(10);
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
    req.extend_from_slice(&dst.ip().octets());
    req.extend_from_slice(&dst.port().to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(io::Error::other("tg-ws SOCKS5 CONNECT failed"));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            s.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            s.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut skip = vec![0u8; usize::from(l[0]) + 2];
            s.read_exact(&mut skip).await?;
        }
        _ => {}
    }
    Ok(s)
}

#[cfg_attr(not(unix), allow(dead_code))]
struct UdpFlowEntry {
    socket: Arc<UdpSocket>,
    send_lock: Arc<tokio::sync::Mutex<()>>,
    last_active: StdInstant,
    reader_task: tokio::task::JoinHandle<()>,
}

#[cfg_attr(not(unix), allow(dead_code))]
struct UdpNatTable {
    flows: HashMap<FlowKey, UdpFlowEntry>,
    udp_fake_ttl: u8,
    tx_writer: mpsc::Sender<Vec<u8>>,
    stats: Arc<MobileSocksStats>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl UdpNatTable {
    fn new(
        udp_fake_ttl: u8,
        tx_writer: mpsc::Sender<Vec<u8>>,
        stats: Arc<MobileSocksStats>,
    ) -> Self {
        Self {
            flows: HashMap::new(),
            udp_fake_ttl,
            tx_writer,
            stats,
        }
    }

    fn reap_idle(&mut self) {
        self.flows.retain(|_, flow| {
            let alive = flow.last_active.elapsed() <= UDP_IDLE_TIMEOUT;
            if !alive {
                flow.reader_task.abort();
            }
            alive
        });
    }

    async fn forward_packet(&mut self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) {
        let key = FlowKey { src, dst };
        if let Some(flow) = self.flows.get_mut(&key) {
            flow.last_active = StdInstant::now();
            self.stats
                .bytes_tx
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
            let sock = Arc::clone(&flow.socket);
            let send_lock = Arc::clone(&flow.send_lock);
            let ttl = self.udp_fake_ttl;
            let data = payload.to_vec();
            tokio::spawn(async move {
                let _guard = send_lock.lock().await;
                let _ = send_udp_with_quic_fake_ttl(&sock, SocketAddr::V4(dst), &data, ttl).await;
            });
            return;
        }

        if self.flows.len() >= MAX_UDP_FLOWS {
            self.reap_idle();
            if self.flows.len() >= MAX_UDP_FLOWS {
                return;
            }
        }

        let Ok(sock) = create_protected_udp_socket(false).await else {
            return;
        };
        let sock = Arc::new(sock);
        let reader_sock = Arc::clone(&sock);
        let tx_out = self.tx_writer.clone();
        let stats_rx = Arc::clone(&self.stats);
        let reader_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(Ok((n, peer))) =
                tokio::time::timeout(UDP_IDLE_TIMEOUT, reader_sock.recv_from(&mut buf)).await
            {
                if let SocketAddr::V4(peer_v4) = peer {
                    stats_rx.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
                    let ip_pkt = build_ipv4_udp_packet(
                        *peer_v4.ip(),
                        peer_v4.port(),
                        *src.ip(),
                        src.port(),
                        &buf[..n],
                    );
                    if !ip_pkt.is_empty() && tx_out.send(ip_pkt).await.is_err() {
                        break;
                    }
                }
            }
        });

        self.stats.connections_total.fetch_add(1, Ordering::Relaxed);
        self.stats
            .bytes_tx
            .fetch_add(payload.len() as u64, Ordering::Relaxed);
        let send_sock = Arc::clone(&sock);
        let send_lock = Arc::new(tokio::sync::Mutex::new(()));
        let send_lock_task = Arc::clone(&send_lock);
        let ttl = self.udp_fake_ttl;
        let data = payload.to_vec();
        tokio::spawn(async move {
            let _guard = send_lock_task.lock().await;
            let _ = send_udp_with_quic_fake_ttl(&send_sock, SocketAddr::V4(dst), &data, ttl).await;
        });

        self.flows.insert(
            key,
            UdpFlowEntry {
                socket: sock,
                send_lock,
                last_active: StdInstant::now(),
                reader_task,
            },
        );
    }
}

impl Drop for UdpNatTable {
    fn drop(&mut self) {
        for (_, flow) in self.flows.drain() {
            flow.reader_task.abort();
        }
    }
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
const DOH_CACHE_TTL: Duration = Duration::from_secs(60);
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
const DOH_CACHE_MAX_ENTRIES: usize = 512;

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct DnsCacheKey {
    qname: String,
    qtype: u16,
    qclass: u16,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
#[derive(Debug, Clone)]
struct DnsCacheEntry {
    wire_response: Vec<u8>,
    inserted_at: StdInstant,
}

/// Parses a DNS wire query packet, extracting normalized `(qname, qtype, qclass)`
/// without following compression pointers in the Question section.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn parse_dns_query_key(payload: &[u8]) -> Option<DnsCacheKey> {
    if payload.len() < 17 {
        return None;
    }
    // QR bit (0x80) must be 0 for a DNS query; QDCOUNT >= 1.
    if (payload[2] & 0x80) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut qname = String::with_capacity(64);
    let mut labels = 0usize;
    loop {
        let len_byte = *payload.get(pos)?;
        pos += 1;
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        if len_byte == 0 {
            break;
        }
        let label_len = usize::from(len_byte);
        let end = pos.checked_add(label_len)?;
        let label_bytes = payload.get(pos..end)?;
        if labels > 0 {
            qname.push('.');
        }
        for &b in label_bytes {
            qname.push(char::from(b.to_ascii_lowercase()));
        }
        pos = end;
        labels += 1;
        if qname.len() > 255 {
            return None;
        }
    }
    if qname.is_empty() || pos.checked_add(4)? > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    let qclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
    Some(DnsCacheKey {
        qname,
        qtype,
        qclass,
    })
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn patch_dns_txid(template: &[u8], txid: [u8; 2]) -> Option<Vec<u8>> {
    if template.len() < 12 {
        return None;
    }
    let mut out = template.to_vec();
    out[0] = txid[0];
    out[1] = txid[1];
    Some(out)
}

/// Builds a valid empty DNS NOERROR response (`QR=1, RA=1, ANCOUNT=0`) preserving
/// the single Question section so HTTPS/SVCB (QTYPE 65) queries resolve cleanly without H3/ECH hints.
#[cfg_attr(not(any(unix, test)), allow(dead_code))]
fn build_empty_dns_noerror(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 17 || (query[2] & 0x80) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let len_byte = *query.get(pos)?;
        pos += 1;
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        if len_byte == 0 {
            break;
        }
        pos = pos.checked_add(usize::from(len_byte))?;
    }
    let qend = pos.checked_add(4)?;
    if qend > query.len() {
        return None;
    }
    let mut resp = Vec::with_capacity(qend);
    resp.extend_from_slice(&query[..qend]);
    resp[2] = (query[2] & 0x01) | 0x80; // QR=1, preserve RD
    resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
    resp[4] = 0x00;
    resp[5] = 0x01; // QDCOUNT=1
    resp[6..12].fill(0); // AN/NS/AR=0
    Some(resp)
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
#[derive(Clone)]
struct DohDnsCache {
    entries: Arc<Mutex<HashMap<DnsCacheKey, DnsCacheEntry>>>,
}

#[cfg_attr(not(any(unix, test)), allow(dead_code))]
impl DohDnsCache {
    fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn get_patched(&self, key: &DnsCacheKey, txid: [u8; 2]) -> Option<Vec<u8>> {
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if let Some(entry) = guard.get(key) {
            if entry.inserted_at.elapsed() <= DOH_CACHE_TTL {
                return patch_dns_txid(&entry.wire_response, txid);
            }
            guard.remove(key);
        }
        None
    }

    fn insert(&self, key: DnsCacheKey, wire_response: Vec<u8>) {
        if wire_response.len() < 12
            || wire_response.len() > TUN_MTU - 28
            || wire_response[2] & 0x82 != 0x80
            || wire_response[3] & 0x0f != 0
        {
            return;
        }
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if guard.len() >= DOH_CACHE_MAX_ENTRIES {
            guard.retain(|_, v| v.inserted_at.elapsed() <= DOH_CACHE_TTL);
            if guard.len() >= DOH_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(
            key,
            DnsCacheEntry {
                wire_response,
                inserted_at: StdInstant::now(),
            },
        );
    }
}

#[cfg(unix)]
struct DohResolver {
    cache: DohDnsCache,
    tx_writer: mpsc::Sender<Vec<u8>>,
    stats: Arc<MobileSocksStats>,
    logged_first_ok: Arc<AtomicBool>,
}

#[cfg(unix)]
impl DohResolver {
    fn new(tx_writer: mpsc::Sender<Vec<u8>>, stats: Arc<MobileSocksStats>) -> Self {
        Self {
            cache: DohDnsCache::new(),
            tx_writer,
            stats,
            logged_first_ok: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Resolves a DNS query over DoH (`1.1.1.1` / `8.8.8.8`), returning `true` when handled
    /// (cache hit or async task spawned), or `false` if payload isn't a cacheable DNS query.
    fn handle_dns_query(&self, src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> bool {
        let Some(key) = parse_dns_query_key(payload) else {
            return false;
        };
        if payload.len() > TUN_MTU - 28 {
            return false;
        }
        if key.qtype == 65
            && let Some(empty_resp) = build_empty_dns_noerror(payload)
        {
            self.stats.doh_queries.fetch_add(1, Ordering::Relaxed);
            let pkt =
                build_ipv4_udp_packet(*dst.ip(), dst.port(), *src.ip(), src.port(), &empty_resp);
            let _ = self.tx_writer.try_send(pkt);
            return true;
        }
        let txid = [payload[0], payload[1]];
        if let Some(cached) = self.cache.get_patched(&key, txid) {
            self.stats.doh_queries.fetch_add(1, Ordering::Relaxed);
            self.stats
                .bytes_rx
                .fetch_add(cached.len() as u64, Ordering::Relaxed);
            let pkt = build_ipv4_udp_packet(*dst.ip(), dst.port(), *src.ip(), src.port(), &cached);
            let _ = self.tx_writer.try_send(pkt);
            return true;
        }

        let cache = self.cache.clone();
        let tx_out = self.tx_writer.clone();
        let stats = Arc::clone(&self.stats);
        let logged_first_ok = Arc::clone(&self.logged_first_ok);
        let query_bytes = payload.to_vec();

        tokio::spawn(async move {
            let split_rule = MobileDesyncRule {
                desync_kind: MobileDesyncKind::TlsRecordSplit,
                split_chunk_len: 2,
                fake_ttl: None,
            };
            let upstreams = [("1.1.1.1:443", "1.1.1.1"), ("8.8.8.8:443", "dns.google")];
            for (addr, sni) in upstreams {
                let timeout = Duration::from_millis(2500);
                if let Ok(stream) = connect_protected_tcp(addr, timeout).await {
                    let _ = stream.set_nodelay(true);
                    let wrapped = DesyncFirstWriteStream::new(stream, split_rule);
                    if let Ok(resp) = zerodpi_core::send_doh_query_on_stream(
                        wrapped,
                        sni,
                        "/dns-query",
                        &query_bytes,
                        timeout,
                    )
                    .await
                    {
                        if resp.len() < 12
                            || resp.len() > TUN_MTU - 28
                            || resp[2] & 0x82 != 0x80
                            || resp[3] & 0x0f == 2
                        {
                            continue;
                        }
                        cache.insert(key, resp.clone());
                        if let Some(patched) = patch_dns_txid(&resp, txid) {
                            stats.doh_queries.fetch_add(1, Ordering::Relaxed);
                            stats
                                .bytes_rx
                                .fetch_add(patched.len() as u64, Ordering::Relaxed);
                            if !logged_first_ok.swap(true, Ordering::AcqRel) {
                                push_mobile_log(format!("DoH active via {sni} ({addr})"));
                            }
                            let pkt = build_ipv4_udp_packet(
                                *dst.ip(),
                                dst.port(),
                                *src.ip(),
                                src.port(),
                                &patched,
                            );
                            let _ = tx_out.send(pkt).await;
                        }
                        return;
                    }
                }
            }

            // Keep DoH failures local. Never resend the question over plaintext UDP.
            if let Some(mut failure) = build_empty_dns_noerror(&query_bytes) {
                failure[3] |= 2; // SERVFAIL
                let pkt =
                    build_ipv4_udp_packet(*dst.ip(), dst.port(), *src.ip(), src.port(), &failure);
                let _ = tx_out.send(pkt).await;
            }
            push_mobile_log(format!(
                "DoH lookup failed for {} (qtype={})",
                key.qname, key.qtype
            ));
        });
        true
    }
}

/// Spawns the Unix/Android Mode B TUN dataplane reading raw IP packets from `owned_fd`
/// and owning `owned_fd` until shutdown.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_tun_fd_pump(
    owned_fd: std::os::fd::OwnedFd,
    policy: SocksDesyncPolicy,
    udp_fake_ttl: u8,
    tg_forward_addr: Option<SocketAddr>,
    stats: Arc<MobileSocksStats>,
    split_hellos_sent: Arc<AtomicU64>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<tokio::task::JoinHandle<()>> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd;

    let raw_for_read = owned_fd.as_raw_fd();
    if raw_for_read < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Mode B TUN file descriptor must be >= 0",
        ));
    }

    let owned_fd = Arc::new(owned_fd);
    let owned_for_write = Arc::clone(&owned_fd);

    let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (tx_tx, mut tx_rx) = mpsc::channel::<Vec<u8>>(1024);
    let reader_stop = Arc::new(AtomicBool::new(false));
    let reader_stop_bg = Arc::clone(&reader_stop);

    let reader_join = std::thread::Builder::new()
        .name("zerodpi-tun-rx".to_string())
        .spawn(move || {
            let _keep_alive = owned_fd;
            let mut buf = [0u8; 4096];
            while !reader_stop_bg.load(Ordering::Acquire) {
                let mut pfd = libc::pollfd {
                    fd: raw_for_read,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
                if prc == 0 {
                    continue;
                }
                if prc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    break;
                }
                if (pfd.revents & libc::POLLIN) != 0 {
                    let n = unsafe {
                        libc::read(raw_for_read, buf.as_mut_ptr().cast::<c_void>(), buf.len())
                    };
                    if n <= 0 {
                        let err = io::Error::last_os_error();
                        if n < 0
                            && (err.kind() == io::ErrorKind::WouldBlock
                                || err.kind() == io::ErrorKind::Interrupted)
                        {
                            continue;
                        }
                        break;
                    }
                    if rx_tx.blocking_send(buf[..n as usize].to_vec()).is_err() {
                        break;
                    }
                }
            }
        })?;

    tokio::spawn(async move {
        let fd_num = owned_for_write.as_raw_fd();
        while let Some(pkt) = tx_rx.recv().await {
            let _keep = &owned_for_write;
            let _ = unsafe { libc::write(fd_num, pkt.as_ptr().cast::<c_void>(), pkt.len()) };
        }
    });

    #[cfg(unix)]
    async fn dispatch_tun_rx_packet(
        pkt: &[u8],
        tcp_engine: &mut TunTcpEngine,
        udp_nat: &mut UdpNatTable,
        doh: &DohResolver,
        enable_doh: bool,
        tx_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        let Some(parsed) = parse_ipv4_packet(pkt) else {
            return;
        };
        if parsed.protocol == 17 && parsed.payload.len() >= 8 {
            if usize::from(u16::from_be_bytes([parsed.payload[4], parsed.payload[5]]))
                != parsed.payload.len()
            {
                return;
            }
            let sp = u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]);
            let dp = u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]);
            if dp == 443 {
                if let Some(icmp) = build_ipv4_icmp_port_unreachable(pkt) {
                    let _ = tx_tx.try_send(icmp);
                }
                return;
            }
            if dp == 53 && enable_doh {
                if sp > 0 {
                    doh.handle_dns_query(
                        SocketAddrV4::new(parsed.src_ip, sp),
                        SocketAddrV4::new(parsed.dst_ip, dp),
                        &parsed.payload[8..],
                    );
                }
                return;
            }
            if sp > 0 && dp > 0 {
                udp_nat
                    .forward_packet(
                        SocketAddrV4::new(parsed.src_ip, sp),
                        SocketAddrV4::new(parsed.dst_ip, dp),
                        &parsed.payload[8..],
                    )
                    .await;
            }
        } else if parsed.protocol == 6 {
            tcp_engine.ingest_ipv4_tcp(pkt);
        }
    }

    let handle = tokio::spawn(async move {
        let wake_notify = Arc::new(Notify::new());
        let enable_doh = policy.enable_doh;
        let mut tcp_engine = TunTcpEngine::new(
            policy,
            tg_forward_addr,
            Arc::clone(&stats),
            Arc::clone(&split_hellos_sent),
            Arc::clone(&wake_notify),
        );
        let mut udp_nat = UdpNatTable::new(udp_fake_ttl, tx_tx.clone(), Arc::clone(&stats));
        let doh = DohResolver::new(tx_tx.clone(), Arc::clone(&stats));
        let mut out_batch = Vec::new();
        let mut last_reap = StdInstant::now();

        'pump: loop {
            if *shutdown.borrow() {
                break;
            }
            let delay = tcp_engine.poll_step(&mut out_batch);
            for pkt in out_batch.drain(..) {
                if tx_tx.send(pkt).await.is_err() {
                    break 'pump;
                }
            }
            if last_reap.elapsed() >= Duration::from_secs(10) {
                udp_nat.reap_idle();
                last_reap = StdInstant::now();
            }

            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                pkt_opt = rx_rx.recv() => {
                    match pkt_opt {
                        Some(pkt) => {
                            dispatch_tun_rx_packet(&pkt, &mut tcp_engine, &mut udp_nat, &doh, enable_doh, &tx_tx).await;
                            while let Ok(more) = rx_rx.try_recv() {
                                dispatch_tun_rx_packet(&more, &mut tcp_engine, &mut udp_nat, &doh, enable_doh, &tx_tx).await;
                            }
                        }
                        None => break,
                    }
                }
                _ = wake_notify.notified() => {}
                _ = tokio::time::sleep(delay) => {}
            }
        }
        reader_stop.store(true, Ordering::Release);
        drop(rx_rx);
        drop(tx_tx);
        drop(udp_nat);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = reader_join.join();
        })
        .await;
    });

    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auto_probe::{MobileDesyncKind, build_probe_client_hello};

    #[test]
    fn rejects_fragments_and_oversized_udp() {
        let ip = Ipv4Addr::LOCALHOST;
        let mut pkt = build_ipv4_udp_packet(ip, 1, ip, 2, &[0; TUN_MTU - 28]);
        assert_eq!(pkt.len(), TUN_MTU);
        assert!(parse_ipv4_packet(&pkt).is_some());
        for flags in [0x2000u16, 1] {
            pkt[6..8].copy_from_slice(&flags.to_be_bytes());
            assert!(parse_ipv4_packet(&pkt).is_none());
        }
        assert!(build_ipv4_udp_packet(ip, 1, ip, 2, &[0; TUN_MTU - 27]).is_empty());
    }

    #[test]
    fn dns_cache_skips_failed_and_truncated_replies() {
        let query =
            b"\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x03org\x00\x00\x01\x00\x01";
        let cache = DohDnsCache::new();
        let key = parse_dns_query_key(query).unwrap();
        for flags in [[0x81, 0x82], [0x83, 0x80], [0x81, 0x80]] {
            let mut reply = build_empty_dns_noerror(query).unwrap();
            reply[2..4].copy_from_slice(&flags);
            cache.insert(key.clone(), reply);
            assert_eq!(
                cache.get_patched(&key, [2, 3]).is_some(),
                flags == [0x81, 0x80]
            );
        }
    }

    #[test]
    fn ipv4_udp_packet_build_and_quic_fake_detection_work() {
        let src = Ipv4Addr::new(142, 250, 1, 1);
        let dst = Ipv4Addr::new(10, 88, 0, 2);
        let payload = b"hello-udp";
        let pkt = build_ipv4_udp_packet(src, 443, dst, 51234, payload);
        let parsed = parse_ipv4_packet(&pkt).expect("valid ipv4 packet");
        assert_eq!(parsed.protocol, 17);
        assert_eq!(parsed.src_ip, src);
        assert_eq!(parsed.dst_ip, dst);
        assert_eq!(
            u16::from_be_bytes([parsed.payload[0], parsed.payload[1]]),
            443
        );
        assert_eq!(
            u16::from_be_bytes([parsed.payload[2], parsed.payload[3]]),
            51234
        );
        assert_eq!(&parsed.payload[8..], payload);

        let mut quic_init = vec![0x00u8; 1280];
        quic_init[0] = 0xC3;
        quic_init[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        assert!(is_quic_initial_packet(443, &quic_init));
        assert!(!is_quic_initial_packet(53, &quic_init));
        let fake = build_fake_quic_initial(&quic_init);
        assert_eq!(fake.len(), 1280);
        assert_eq!(&fake[..5], &quic_init[..5]);
        assert_ne!(&fake[10..30], &quic_init[10..30]);
    }

    #[test]
    fn ipv4_icmp_port_unreachable_has_valid_headers_and_checksum() {
        let client_ip = Ipv4Addr::new(10, 88, 0, 2);
        let server_ip = Ipv4Addr::new(142, 251, 152, 4);
        let quic_pkt = build_ipv4_udp_packet(client_ip, 54321, server_ip, 443, &[0xC3; 1200]);
        let icmp = build_ipv4_icmp_port_unreachable(&quic_pkt).expect("valid ICMP");
        let parsed = parse_ipv4_packet(&icmp).expect("valid IPv4 wrapper");
        assert_eq!(parsed.protocol, 1);
        assert_eq!(parsed.src_ip, server_ip);
        assert_eq!(parsed.dst_ip, client_ip);
        assert_eq!(internet_checksum(0, &icmp[..20]), 0);
        assert_eq!(parsed.payload[0], 3);
        assert_eq!(parsed.payload[1], 3);
        assert_eq!(internet_checksum(0, parsed.payload), 0);
        assert_eq!(&parsed.payload[8..], &quic_pkt[..28]);
    }

    #[tokio::test]
    async fn smoltcp_tun_engine_relays_tls_tcp_handshake_with_desync() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let SocketAddr::V4(target_v4) = target_addr else {
            panic!("expected v4")
        };

        let hello = build_probe_client_hello("www.youtube.com");
        let expected_len = hello.len();
        let srv_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            while got.len() < expected_len {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            sock.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00])
                .await
                .unwrap();
            sock.flush().await.unwrap();
            got
        });

        let stats = Arc::new(MobileSocksStats::default());
        let split_cnt = Arc::new(AtomicU64::new(0));
        let wake = Arc::new(Notify::new());
        let mut engine = TunTcpEngine::new(
            SocksDesyncPolicy::single(MobileDesyncKind::TcpFakeTtl, 0, Some(4)),
            None,
            Arc::clone(&stats),
            Arc::clone(&split_cnt),
            Arc::clone(&wake),
        );

        // Client stack running on the other end of the in-memory TUN wire!
        let mut client_dev = QueueTunDevice::new(TUN_MTU);
        let mut c_cfg = Config::new(HardwareAddress::Ip);
        c_cfg.random_seed = 0x1122_3344_5566_7788u64;
        let mut client_iface = Interface::new(c_cfg, &mut client_dev, SmolInstant::ZERO);
        client_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 88, 0, 2), 24));
        });
        let mut client_sockets = SocketSet::new(vec![]);
        let c_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        );
        let c_handle = client_sockets.add(c_sock);
        client_sockets
            .get_mut::<TcpSocket>(c_handle)
            .connect(
                client_iface.context(),
                (IpAddress::Ipv4(*target_v4.ip()), target_v4.port()),
                (IpAddress::v4(10, 88, 0, 2), 40001u16),
            )
            .unwrap();

        let mut hello_sent = false;
        let mut server_reply = Vec::new();
        let mut out_batch = Vec::new();

        for _ in 0..80 {
            client_iface.poll(engine.smol_now(), &mut client_dev, &mut client_sockets);
            while let Some(pkt) = client_dev.tx_queue.pop_front() {
                engine.ingest_ipv4_tcp(&pkt);
            }
            engine.poll_step(&mut out_batch);
            for pkt in out_batch.drain(..) {
                client_dev.rx_queue.push_back(pkt);
            }

            {
                let cs = client_sockets.get_mut::<TcpSocket>(c_handle);
                if !hello_sent && cs.may_send() {
                    cs.send_slice(&hello).unwrap();
                    hello_sent = true;
                }
                if cs.can_recv() {
                    let _ = cs.recv(|b| {
                        server_reply.extend_from_slice(b);
                        (b.len(), ())
                    });
                    if server_reply.len() >= 7 {
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let got = srv_task.await.unwrap();
        assert_eq!(got, hello);
        assert_eq!(
            &server_reply[..7],
            &[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]
        );
        assert_eq!(split_cnt.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn smoltcp_tun_engine_handles_fragmented_hello_and_concurrent_syns() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let SocketAddr::V4(target_v4) = target_addr else {
            panic!("expected v4")
        };

        let mut big_hello = build_probe_client_hello("www.youtube.com");
        // Pad ClientHello record length > 1600 bytes to force multi-segment TCP transfer (like Chrome ML-KEM).
        let extra = vec![0x42u8; 1650 - big_hello.len()];
        let new_record_len = (big_hello.len() - 5 + extra.len()) as u16;
        big_hello[3..5].copy_from_slice(&new_record_len.to_be_bytes());
        big_hello.extend_from_slice(&extra);

        let small_hello = build_probe_client_hello("discord.com");

        let srv_task = tokio::spawn(async move {
            let mut results = Vec::new();
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                results.push(tokio::spawn(async move {
                    let mut got = Vec::new();
                    let mut buf = [0u8; 1024];
                    loop {
                        let n = sock.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        got.extend_from_slice(&buf[..n]);
                        if got.len() >= 5 {
                            let decl = 5 + usize::from(u16::from_be_bytes([got[3], got[4]]));
                            if got.len() >= decl {
                                break;
                            }
                        }
                    }
                    sock.write_all(&[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00])
                        .await
                        .unwrap();
                    sock.flush().await.unwrap();
                    got
                }));
            }
            let mut out = Vec::new();
            for h in results {
                out.push(h.await.unwrap());
            }
            out
        });

        let stats = Arc::new(MobileSocksStats::default());
        let split_cnt = Arc::new(AtomicU64::new(0));
        let wake = Arc::new(Notify::new());
        let mut engine = TunTcpEngine::new(
            SocksDesyncPolicy::single(MobileDesyncKind::TcpFakeTtl, 0, Some(4)),
            None,
            Arc::clone(&stats),
            Arc::clone(&split_cnt),
            Arc::clone(&wake),
        );

        let mut client_dev = QueueTunDevice::new(TUN_MTU);
        let mut c_cfg = Config::new(HardwareAddress::Ip);
        c_cfg.random_seed = 0x2233_4455_6677_8899u64;
        let mut client_iface = Interface::new(c_cfg, &mut client_dev, SmolInstant::ZERO);
        client_iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::v4(10, 88, 0, 2), 24));
        });
        let mut client_sockets = SocketSet::new(vec![]);
        let h1 = client_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        ));
        let h2 = client_sockets.add(TcpSocket::new(
            TcpSocketBuffer::new(vec![0u8; 8192]),
            TcpSocketBuffer::new(vec![0u8; 8192]),
        ));
        client_sockets
            .get_mut::<TcpSocket>(h1)
            .connect(
                client_iface.context(),
                (IpAddress::Ipv4(*target_v4.ip()), target_v4.port()),
                (IpAddress::v4(10, 88, 0, 2), 40011u16),
            )
            .unwrap();
        client_sockets
            .get_mut::<TcpSocket>(h2)
            .connect(
                client_iface.context(),
                (IpAddress::Ipv4(*target_v4.ip()), target_v4.port()),
                (IpAddress::v4(10, 88, 0, 2), 40012u16),
            )
            .unwrap();

        let mut off1 = 0usize;
        let mut sent2 = false;
        let mut rep1 = Vec::new();
        let mut rep2 = Vec::new();
        let mut out_batch = Vec::new();

        for _ in 0..150 {
            client_iface.poll(engine.smol_now(), &mut client_dev, &mut client_sockets);
            while let Some(pkt) = client_dev.tx_queue.pop_front() {
                engine.ingest_ipv4_tcp(&pkt);
            }
            engine.poll_step(&mut out_batch);
            for pkt in out_batch.drain(..) {
                client_dev.rx_queue.push_back(pkt);
            }

            {
                let cs1 = client_sockets.get_mut::<TcpSocket>(h1);
                if off1 < big_hello.len() && cs1.can_send() {
                    let end = (off1 + 700).min(big_hello.len());
                    if let Ok(n) = cs1.send_slice(&big_hello[off1..end]) {
                        off1 += n;
                    }
                }
                if cs1.can_recv() {
                    let _ = cs1.recv(|b| {
                        rep1.extend_from_slice(b);
                        (b.len(), ())
                    });
                }
            }
            {
                let cs2 = client_sockets.get_mut::<TcpSocket>(h2);
                if !sent2 && cs2.may_send() {
                    cs2.send_slice(&small_hello).unwrap();
                    sent2 = true;
                }
                if cs2.can_recv() {
                    let _ = cs2.recv(|b| {
                        rep2.extend_from_slice(b);
                        (b.len(), ())
                    });
                }
            }
            if rep1.len() >= 7 && rep2.len() >= 7 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let got_list = srv_task.await.unwrap();
        assert_eq!(got_list.len(), 2);
        assert!(got_list.iter().any(|g| g == &big_hello));
        assert!(got_list.iter().any(|g| g == &small_hello));
        assert_eq!(&rep1[..7], &[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        assert_eq!(&rep2[..7], &[0x16, 0x03, 0x03, 0x00, 0x02, 0x02, 0x00]);
        assert_eq!(split_cnt.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn tun_policy_routes_by_sni_branch_and_bypasses_hard_protected() {
        use crate::modes::{MobileBranchMap, MobileDesyncRule};

        let map = MobileBranchMap {
            google: Some(MobileDesyncRule {
                desync_kind: MobileDesyncKind::TcpFakeHead,
                split_chunk_len: 1,
                fake_ttl: Some(5),
            }),
            discord_cf: Some(MobileDesyncRule {
                desync_kind: MobileDesyncKind::TcpFakeTtl,
                split_chunk_len: 0,
                fake_ttl: Some(6),
            }),
            general: Some(MobileDesyncRule {
                desync_kind: MobileDesyncKind::TlsRecordSplit,
                split_chunk_len: 2,
                fake_ttl: None,
            }),
        };
        let policy = SocksDesyncPolicy::from_branch_map(
            map.general.unwrap(),
            map,
            Arc::new(vec!["custom.direct.example".to_string()]),
            true,
        );

        assert!(policy.is_direct_domain("sub.custom.direct.example"));
        assert!(!policy.is_direct_domain("www.youtube.com"));

        assert_eq!(
            policy.rule_for_sni(Some("www.youtube.com")).desync_kind,
            MobileDesyncKind::TcpFakeHead
        );
        assert_eq!(
            policy
                .rule_for_sni(Some("rr1---sn-4g5ednsz.googlevideo.com"))
                .fake_ttl,
            Some(5)
        );
        assert_eq!(
            policy.rule_for_sni(Some("gateway.discord.gg")).desync_kind,
            MobileDesyncKind::TcpFakeTtl
        );
        assert_eq!(
            policy.rule_for_sni(Some("cloudflare.com")).fake_ttl,
            Some(6)
        );
        assert_eq!(
            policy.rule_for_sni(Some("example.org")).desync_kind,
            MobileDesyncKind::TlsRecordSplit
        );

        let bank_hello = build_probe_client_hello("online.sberbank.ru");
        let sni = extract_tls_sni_str(&bank_hello).expect("sni");
        assert!(is_hard_protected_domain(sni));
    }

    #[test]
    fn doh_query_key_parser_and_ttl_cache_patch_txid() {
        // Query for "Discord.COM" IN A with TXID 0x1234
        let query: Vec<u8> = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Flags: standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // AN/NS/AR
            7, b'D', b'i', b's', b'c', b'o', b'r', b'd', 3, b'C', b'O', b'M', 0, // QNAME
            0x00, 0x01, // QTYPE = A
            0x00, 0x01, // QCLASS = IN
        ];
        let key = parse_dns_query_key(&query).expect("valid DNS query");
        assert_eq!(key.qname, "discord.com");
        assert_eq!(key.qtype, 1);
        assert_eq!(key.qclass, 1);

        // Response packet (QR=1) must be ignored by parse_dns_query_key.
        let mut resp = query.clone();
        resp[2] |= 0x80;
        assert!(parse_dns_query_key(&resp).is_none());

        let cache = DohDnsCache::new();
        cache.insert(key.clone(), resp);
        let cached_for_new_txid = cache.get_patched(&key, [0xAA, 0xBB]).expect("cache hit");
        assert_eq!(&cached_for_new_txid[..2], &[0xAA, 0xBB]);

        let mut https_q = query.clone();
        let qlen = https_q.len();
        https_q[qlen - 4] = 0x00;
        https_q[qlen - 3] = 65; // QTYPE = HTTPS
        let noerr = build_empty_dns_noerror(&https_q).expect("valid empty HTTPS NOERROR");
        assert_eq!(noerr[0..2], [0x12, 0x34]);
        assert_eq!(noerr[2] & 0x80, 0x80); // QR=1
        assert_eq!(noerr[3] & 0x0F, 0); // NOERROR
        assert_eq!(&noerr[6..12], &[0, 0, 0, 0, 0, 0]);
        assert_eq!(noerr.len(), https_q.len());
    }
}
