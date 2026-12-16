//! Pure-Rust Netlink `NETLINK_NETFILTER` NFQUEUE protocol codec and Linux socket loop.

use anyhow::{Context, Result, bail};
use zerodpi_engine::{CompiledPolicy, ConntrackTable, DesyncStats, PacketAction, process_packet};

pub const NFNL_SUBSYS_QUEUE: u16 = 3;
pub const NFQNL_MSG_PACKET: u16 = 0;
pub const NFQNL_MSG_VERDICT: u16 = 1;
pub const NFQNL_MSG_CONFIG: u16 = 2;

pub const NLMSG_TYPE_PACKET: u16 = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
pub const NLMSG_TYPE_VERDICT: u16 = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
pub const NLMSG_TYPE_CONFIG: u16 = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_ACK: u16 = 0x0004;

pub const NLMSG_HDR_LEN: usize = 16;
pub const NFGENMSG_LEN: usize = 4;
pub const NLA_HDR_LEN: usize = 4;
const NLA_TYPE_MASK: u16 = 0x3FFF;

pub const NFQA_PACKET_HDR: u16 = 1;
pub const NFQA_VERDICT_HDR: u16 = 2;
pub const NFQA_PAYLOAD: u16 = 10;

pub const NFQA_CFG_CMD: u16 = 1;
pub const NFQA_CFG_PARAMS: u16 = 2;

pub const NFQNL_CFG_CMD_BIND: u8 = 1;
pub const NFQNL_COPY_PACKET: u8 = 2;

pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;

/// Default `SO_MARK` bitmask for reinjected packets (must match nftables `mark_mask`).
pub const DEFAULT_REINJECT_MARK: u32 = 0x1000;

/// Parsed Netlink NFQUEUE packet notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfqueuePacket {
    pub packet_id: u32,
    pub hw_protocol: u16,
    pub hook: u8,
    pub queue_num: u16,
    pub payload: Vec<u8>,
}

/// Verdict issued back to the Linux kernel for a queued packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NfqueueVerdict {
    Accept,
    Drop,
}

impl NfqueueVerdict {
    /// Converts the verdict into the Linux `NF_ACCEPT` / `NF_DROP` integer constant.
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Accept => NF_ACCEPT,
            Self::Drop => NF_DROP,
        }
    }
}

/// Outcome of routing an [`NfqueuePacket`] through [`zerodpi_engine::process_packet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfqueueProcessingResult {
    pub verdict: NfqueueVerdict,
    pub reinject_packets: Vec<Vec<u8>>,
    pub modified_payload: Option<Vec<u8>>,
}

#[inline]
fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn build_nfq_msg(
    msg_type: u16,
    flags: u16,
    queue_num: u16,
    seq: u32,
    attrs: &[(u16, &[u8])],
) -> Vec<u8> {
    let attrs_len: usize = attrs
        .iter()
        .map(|(_, val)| align4(NLA_HDR_LEN + val.len()))
        .sum();
    let total_len = NLMSG_HDR_LEN + NFGENMSG_LEN + attrs_len;
    let mut buf = Vec::with_capacity(total_len);

    // struct nlmsghdr (host byte order)
    buf.extend_from_slice(&(total_len as u32).to_ne_bytes());
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid

    // struct nfgenmsg
    buf.push(0); // nfgen_family = AF_UNSPEC
    buf.push(0); // version = NFNETLINK_V0
    buf.extend_from_slice(&queue_num.to_be_bytes());

    // Netlink attributes (4-byte aligned)
    for &(attr_type, val) in attrs {
        let nla_len = (NLA_HDR_LEN + val.len()) as u16;
        buf.extend_from_slice(&nla_len.to_ne_bytes());
        buf.extend_from_slice(&attr_type.to_ne_bytes());
        buf.extend_from_slice(val);
        let pad = align4(val.len()) - val.len();
        buf.resize(buf.len() + pad, 0);
    }

    buf
}

/// Parses a single `NFQNL_MSG_PACKET` Netlink frame into an [`NfqueuePacket`].
pub fn parse_nfq_packet_msg(buf: &[u8]) -> Result<NfqueuePacket> {
    if buf.len() < NLMSG_HDR_LEN + NFGENMSG_LEN {
        bail!(
            "netlink packet frame too short: {} bytes (need at least {})",
            buf.len(),
            NLMSG_HDR_LEN + NFGENMSG_LEN
        );
    }

    let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    if nlmsg_len < NLMSG_HDR_LEN + NFGENMSG_LEN || nlmsg_len > buf.len() {
        bail!(
            "invalid netlink nlmsg_len={nlmsg_len} for buffer of {} bytes",
            buf.len()
        );
    }
    if nlmsg_type != NLMSG_TYPE_PACKET {
        bail!("unexpected netlink message type 0x{nlmsg_type:04x}, expected NFQNL_MSG_PACKET");
    }

    let queue_num = u16::from_be_bytes([buf[18], buf[19]]);
    let mut packet_hdr: Option<(u32, u16, u8)> = None;
    let mut payload = Vec::new();

    let mut offset = NLMSG_HDR_LEN + NFGENMSG_LEN;
    while offset + NLA_HDR_LEN <= nlmsg_len {
        let nla_len = u16::from_ne_bytes([buf[offset], buf[offset + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([buf[offset + 2], buf[offset + 3]]) & NLA_TYPE_MASK;
        if nla_len < NLA_HDR_LEN || offset + nla_len > nlmsg_len {
            bail!("malformed netlink attribute at offset {offset}: nla_len={nla_len}");
        }
        let val = &buf[offset + NLA_HDR_LEN..offset + nla_len];
        match nla_type {
            NFQA_PACKET_HDR => {
                if val.len() < 7 {
                    bail!("NFQA_PACKET_HDR too short: {} bytes", val.len());
                }
                let packet_id = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                let hw_protocol = u16::from_be_bytes([val[4], val[5]]);
                let hook = val[6];
                packet_hdr = Some((packet_id, hw_protocol, hook));
            }
            NFQA_PAYLOAD => {
                payload = val.to_vec();
            }
            _ => {}
        }

        let step = align4(nla_len);
        offset = offset.saturating_add(step);
    }

    let (packet_id, hw_protocol, hook) =
        packet_hdr.context("missing NFQA_PACKET_HDR attribute in netlink frame")?;

    Ok(NfqueuePacket {
        packet_id,
        hw_protocol,
        hook,
        queue_num,
        payload,
    })
}

/// Builds a `NFQNL_MSG_VERDICT` Netlink message for `queue_num` and `packet_id`.
pub fn build_nfq_verdict_msg(
    queue_num: u16,
    packet_id: u32,
    verdict: NfqueueVerdict,
    seq: u32,
) -> Vec<u8> {
    build_nfq_verdict_msg_with_payload(queue_num, packet_id, verdict, seq, None)
}

/// Builds a `NFQNL_MSG_VERDICT` Netlink message with an optional modified `NFQA_PAYLOAD`.
pub fn build_nfq_verdict_msg_with_payload(
    queue_num: u16,
    packet_id: u32,
    verdict: NfqueueVerdict,
    seq: u32,
    modified_payload: Option<&[u8]>,
) -> Vec<u8> {
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&verdict.as_u32().to_be_bytes());
    hdr[4..8].copy_from_slice(&packet_id.to_be_bytes());
    if let Some(payload) = modified_payload {
        build_nfq_msg(
            NLMSG_TYPE_VERDICT,
            NLM_F_REQUEST,
            queue_num,
            seq,
            &[(NFQA_VERDICT_HDR, &hdr), (NFQA_PAYLOAD, payload)],
        )
    } else {
        build_nfq_msg(
            NLMSG_TYPE_VERDICT,
            NLM_F_REQUEST,
            queue_num,
            seq,
            &[(NFQA_VERDICT_HDR, &hdr)],
        )
    }
}

/// Builds a `NFQNL_MSG_CONFIG` Netlink message that binds `queue_num` with `NFQNL_COPY_PACKET`.
pub fn build_nfq_config_bind_msg(queue_num: u16, copy_range: u32, seq: u32) -> Vec<u8> {
    let cmd = [NFQNL_CFG_CMD_BIND, 0u8, 0u8, 0u8];
    let mut params = [0u8; 5];
    params[0..4].copy_from_slice(&copy_range.to_be_bytes());
    params[4] = NFQNL_COPY_PACKET;
    build_nfq_msg(
        NLMSG_TYPE_CONFIG,
        NLM_F_REQUEST | NLM_F_ACK,
        queue_num,
        seq,
        &[(NFQA_CFG_CMD, &cmd), (NFQA_CFG_PARAMS, &params)],
    )
}

/// Evaluates an [`NfqueuePacket`] with the ZeroDPI desync engine.
///
/// - `PacketAction::Pass` returns `Accept` with no reinjection packets.
/// - `PacketAction::Drop` returns `Drop` with no reinjection packets.
/// - `PacketAction::Replace(emitted)` returns `Drop` (suppressing the original
///   un-desynced packet) and emits `emitted` via raw socket with `SO_MARK`.
pub fn process_nfqueue_packet(
    pkt: &NfqueuePacket,
    now_ms: u64,
    conntrack: &mut ConntrackTable,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
) -> NfqueueProcessingResult {
    // Netfilter hooks: 3 = NF_INET_LOCAL_OUT, 4 = NF_INET_POST_ROUTING; 0/1 = PRE_ROUTING/LOCAL_IN.
    let is_outbound = matches!(pkt.hook, 3 | 4);
    match process_packet(&pkt.payload, is_outbound, now_ms, conntrack, policy, stats) {
        PacketAction::Pass => NfqueueProcessingResult {
            verdict: NfqueueVerdict::Accept,
            reinject_packets: Vec::new(),
            modified_payload: None,
        },
        PacketAction::Drop => NfqueueProcessingResult {
            verdict: NfqueueVerdict::Drop,
            reinject_packets: Vec::new(),
            modified_payload: None,
        },
        PacketAction::Replace(emitted) => {
            if !is_outbound && emitted.len() == 1 {
                NfqueueProcessingResult {
                    verdict: NfqueueVerdict::Accept,
                    reinject_packets: Vec::new(),
                    modified_payload: emitted.into_iter().next(),
                }
            } else {
                NfqueueProcessingResult {
                    verdict: NfqueueVerdict::Drop,
                    reinject_packets: emitted,
                    modified_payload: None,
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub mod linux_runtime {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use anyhow::{Context, Result, bail};
    use zerodpi_engine::{CompiledPolicy, ConntrackTable, DesyncStats};

    use super::{
        DEFAULT_REINJECT_MARK, NLMSG_HDR_LEN, NLMSG_TYPE_PACKET, build_nfq_config_bind_msg,
        build_nfq_verdict_msg_with_payload, parse_nfq_packet_msg, process_nfqueue_packet,
    };

    const AF_INET: i32 = 2;
    const AF_INET6: i32 = 10;
    const AF_NETLINK: i32 = 16;
    const SOCK_RAW: i32 = 3;
    const NETLINK_NETFILTER: i32 = 12;
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_RAW: i32 = 255;
    const IP_HDRINCL: i32 = 3;
    const SO_MARK: i32 = 36;
    const POLLIN: i16 = 0x0001;
    const NLMSG_ERROR: u16 = 2;

    #[cfg(any(target_arch = "mips", target_arch = "mips64"))]
    const SOL_SOCKET: i32 = 0xffff;
    #[cfg(not(any(target_arch = "mips", target_arch = "mips64")))]
    const SOL_SOCKET: i32 = 1;

    #[allow(dead_code)]
    #[repr(C)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    unsafe extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn bind(sockfd: i32, addr: *const u8, addrlen: u32) -> i32;
        fn setsockopt(sockfd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32)
        -> i32;
        fn recv(sockfd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
        fn send(sockfd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
        fn sendto(
            sockfd: i32,
            buf: *const u8,
            len: usize,
            flags: i32,
            dest_addr: *const u8,
            addrlen: u32,
        ) -> isize;
        fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
        fn close(fd: i32) -> i32;
    }

    struct OwnedFd(i32);

    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    close(self.0);
                }
            }
        }
    }

    /// Runtime parameters for [`run_nfqueue_loop`].
    #[derive(Debug, Clone, Copy)]
    pub struct NfqueueLoopConfig {
        pub queue_num: u16,
        pub mark: u32,
        pub copy_range: u32,
    }

    impl Default for NfqueueLoopConfig {
        fn default() -> Self {
            Self {
                queue_num: 200,
                mark: DEFAULT_REINJECT_MARK,
                copy_range: 0xffff,
            }
        }
    }

    fn now_epoch_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn open_raw_v4_socket(mark: u32) -> Result<OwnedFd> {
        let fd = unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_RAW) };
        if fd < 0 {
            return Err(io::Error::last_os_error()).context("failed to open AF_INET raw socket");
        }
        let owned = OwnedFd(fd);
        let one: i32 = 1;
        let rc_hdr = unsafe {
            setsockopt(
                owned.0,
                IPPROTO_IP,
                IP_HDRINCL,
                (&one as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as u32,
            )
        };
        if rc_hdr < 0 {
            return Err(io::Error::last_os_error()).context("setsockopt(IP_HDRINCL) failed");
        }
        let mark_i32 = mark as i32;
        let rc_mark = unsafe {
            setsockopt(
                owned.0,
                SOL_SOCKET,
                SO_MARK,
                (&mark_i32 as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as u32,
            )
        };
        if rc_mark < 0 {
            return Err(io::Error::last_os_error()).context("setsockopt(SO_MARK) on IPv4 failed");
        }
        Ok(owned)
    }

    fn open_raw_v6_socket(mark: u32) -> Option<OwnedFd> {
        let fd = unsafe { socket(AF_INET6, SOCK_RAW, IPPROTO_RAW) };
        if fd < 0 {
            return None;
        }
        let owned = OwnedFd(fd);
        let mark_i32 = mark as i32;
        let rc_mark = unsafe {
            setsockopt(
                owned.0,
                SOL_SOCKET,
                SO_MARK,
                (&mark_i32 as *const i32).cast::<u8>(),
                std::mem::size_of::<i32>() as u32,
            )
        };
        if rc_mark < 0 {
            return None;
        }
        Some(owned)
    }

    fn send_raw_packet(v4_fd: i32, v6_fd: Option<i32>, pkt: &[u8]) -> bool {
        let Some(&first) = pkt.first() else {
            return false;
        };
        match first >> 4 {
            4 if pkt.len() >= 20 => {
                let addr = SockAddrIn {
                    sin_family: AF_INET as u16,
                    sin_port: 0,
                    sin_addr: [pkt[16], pkt[17], pkt[18], pkt[19]],
                    sin_zero: [0; 8],
                };
                let n = unsafe {
                    sendto(
                        v4_fd,
                        pkt.as_ptr(),
                        pkt.len(),
                        0,
                        (&addr as *const SockAddrIn).cast::<u8>(),
                        std::mem::size_of::<SockAddrIn>() as u32,
                    )
                };
                n >= 0
            }
            6 if pkt.len() >= 40 => {
                let Some(fd6) = v6_fd else {
                    return false;
                };
                let mut dst = [0u8; 16];
                dst.copy_from_slice(&pkt[24..40]);
                let addr = SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: dst,
                    sin6_scope_id: 0,
                };
                let n = unsafe {
                    sendto(
                        fd6,
                        pkt.as_ptr(),
                        pkt.len(),
                        0,
                        (&addr as *const SockAddrIn6).cast::<u8>(),
                        std::mem::size_of::<SockAddrIn6>() as u32,
                    )
                };
                n >= 0
            }
            _ => false,
        }
    }

    /// Runs the blocking Linux NFQUEUE packet processing and raw reinjection loop
    /// until `shutdown` becomes `true`.
    pub fn run_nfqueue_loop(
        cfg: &NfqueueLoopConfig,
        policy: &CompiledPolicy,
        shutdown: &AtomicBool,
    ) -> Result<DesyncStats> {
        let nl_fd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER) };
        if nl_fd < 0 {
            return Err(io::Error::last_os_error()).context("failed to open NETLINK_NETFILTER");
        }
        let nl_owned = OwnedFd(nl_fd);

        let sa = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let rc_bind = unsafe {
            bind(
                nl_owned.0,
                (&sa as *const SockAddrNl).cast::<u8>(),
                std::mem::size_of::<SockAddrNl>() as u32,
            )
        };
        if rc_bind < 0 {
            return Err(io::Error::last_os_error()).context("netlink bind() failed");
        }

        let raw_v4 = open_raw_v4_socket(cfg.mark)?;
        let raw_v6 = open_raw_v6_socket(cfg.mark);

        let bind_msg = build_nfq_config_bind_msg(cfg.queue_num, cfg.copy_range, 1);
        let sent = unsafe { send(nl_owned.0, bind_msg.as_ptr(), bind_msg.len(), 0) };
        if sent < 0 {
            return Err(io::Error::last_os_error()).context("failed to send NFQUEUE bind command");
        }

        let mut buf = vec![0u8; 65536];
        let ack_len = unsafe { recv(nl_owned.0, buf.as_mut_ptr(), buf.len(), 0) };
        if ack_len < 0 {
            return Err(io::Error::last_os_error()).context("failed to read NFQUEUE bind ACK");
        }
        let ack_n = ack_len as usize;
        if ack_n >= NLMSG_HDR_LEN + 4 {
            let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
            if nlmsg_type == NLMSG_ERROR {
                let err_code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
                if err_code != 0 {
                    bail!(
                        "NFQUEUE bind to queue {} rejected by kernel (errno={}): ensure CAP_NET_ADMIN and nfnetlink_queue module",
                        cfg.queue_num,
                        -err_code
                    );
                }
            }
        }

        let mut conntrack = ConntrackTable::new();
        let mut stats = DesyncStats::default();
        let mut verdict_seq = 2u32;

        while !shutdown.load(Ordering::Relaxed) {
            let mut pfd = PollFd {
                fd: nl_owned.0,
                events: POLLIN,
                revents: 0,
            };
            let prc = unsafe { poll(&mut pfd, 1, 250) };
            if prc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err).context("netlink poll() failed");
            }
            if prc == 0 {
                continue;
            }

            let n = unsafe { recv(nl_owned.0, buf.as_mut_ptr(), buf.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                stats.recv_errors += 1;
                continue;
            }
            let total = n as usize;
            let now_ms = now_epoch_ms();
            let mut off = 0usize;
            while off + NLMSG_HDR_LEN <= total {
                let msg_len =
                    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
                        as usize;
                let msg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                if msg_len < NLMSG_HDR_LEN || off + msg_len > total {
                    break;
                }

                if msg_type == NLMSG_TYPE_PACKET
                    && let Ok(pkt) = parse_nfq_packet_msg(&buf[off..off + msg_len])
                {
                    let res =
                        process_nfqueue_packet(&pkt, now_ms, &mut conntrack, policy, &mut stats);
                    let mut effective_verdict = res.verdict;
                    if effective_verdict == super::NfqueueVerdict::Drop
                        && !res.reinject_packets.is_empty()
                    {
                        let can_send_all = res.reinject_packets.iter().all(|seg| {
                            seg.first()
                                .is_some_and(|b| (b >> 4) != 6 || raw_v6.is_some())
                        });
                        if can_send_all {
                            let mut sent_ok = 0usize;
                            for raw_seg in &res.reinject_packets {
                                if send_raw_packet(raw_v4.0, raw_v6.as_ref().map(|f| f.0), raw_seg)
                                {
                                    sent_ok += 1;
                                } else {
                                    stats.send_errors += 1;
                                }
                            }
                            if sent_ok == 0 {
                                effective_verdict = super::NfqueueVerdict::Accept;
                            }
                        } else {
                            stats.send_errors += 1;
                            effective_verdict = super::NfqueueVerdict::Accept;
                        }
                    }
                    let verdict_msg = build_nfq_verdict_msg_with_payload(
                        pkt.queue_num,
                        pkt.packet_id,
                        effective_verdict,
                        verdict_seq,
                        if effective_verdict == super::NfqueueVerdict::Accept {
                            res.modified_payload.as_deref()
                        } else {
                            None
                        },
                    );
                    verdict_seq = verdict_seq.wrapping_add(1);
                    let vrc =
                        unsafe { send(nl_owned.0, verdict_msg.as_ptr(), verdict_msg.len(), 0) };
                    if vrc < 0 {
                        stats.send_errors += 1;
                    }
                }

                let aligned = (msg_len + 3) & !3;
                off = off.saturating_add(aligned);
            }
        }

        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn craft_test_nfq_packet_msg(
        queue_num: u16,
        packet_id: u32,
        hw_protocol: u16,
        hook: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt_hdr = [0u8; 7];
        pkt_hdr[0..4].copy_from_slice(&packet_id.to_be_bytes());
        pkt_hdr[4..6].copy_from_slice(&hw_protocol.to_be_bytes());
        pkt_hdr[6] = hook;
        build_nfq_msg(
            NLMSG_TYPE_PACKET,
            0,
            queue_num,
            42,
            &[(NFQA_PACKET_HDR, &pkt_hdr), (NFQA_PAYLOAD, payload)],
        )
    }

    #[test]
    fn test_nfq_packet_parse_and_verdict_roundtrip() {
        let sample_payload = vec![0x45, 0x00, 0x00, 0x28, 0x12, 0x34];
        let raw_msg = craft_test_nfq_packet_msg(200, 0x1122_3344, 0x0800, 4, &sample_payload);
        let parsed = parse_nfq_packet_msg(&raw_msg).expect("parse NFQUEUE packet");
        assert_eq!(parsed.queue_num, 200);
        assert_eq!(parsed.packet_id, 0x1122_3344);
        assert_eq!(parsed.hw_protocol, 0x0800);
        assert_eq!(parsed.hook, 4);
        assert_eq!(parsed.payload, sample_payload);

        let verdict_msg = build_nfq_verdict_msg(200, parsed.packet_id, NfqueueVerdict::Drop, 7);
        let nlmsg_len = u32::from_ne_bytes([
            verdict_msg[0],
            verdict_msg[1],
            verdict_msg[2],
            verdict_msg[3],
        ]);
        assert_eq!(nlmsg_len as usize, verdict_msg.len());
        assert_eq!(
            u16::from_ne_bytes([verdict_msg[4], verdict_msg[5]]),
            NLMSG_TYPE_VERDICT
        );
        assert_eq!(u16::from_be_bytes([verdict_msg[18], verdict_msg[19]]), 200);
        assert_eq!(
            u32::from_be_bytes([
                verdict_msg[24],
                verdict_msg[25],
                verdict_msg[26],
                verdict_msg[27]
            ]),
            NF_DROP
        );
        assert_eq!(
            u32::from_be_bytes([
                verdict_msg[28],
                verdict_msg[29],
                verdict_msg[30],
                verdict_msg[31]
            ]),
            0x1122_3344
        );
    }

    #[test]
    fn test_nfq_config_bind_msg_layout() {
        let msg = build_nfq_config_bind_msg(200, 0xffff, 1);
        let nlmsg_len = u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]) as usize;
        assert_eq!(nlmsg_len, msg.len());
        assert_eq!(u16::from_ne_bytes([msg[4], msg[5]]), NLMSG_TYPE_CONFIG);
        assert_eq!(u16::from_be_bytes([msg[18], msg[19]]), 200);
    }
}
