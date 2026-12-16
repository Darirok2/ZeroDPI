//! Zero-copy IPv4/IPv6 + TCP/UDP packet parser, RFC 1071 checksums, and packet crafter.
//!
//! All offsets and slices are bounds-checked; zero unsafe pointer casts on packet payloads.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;

/// Canonicalized bidirectional 5-tuple flow key (outbound and inbound share the same key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub is_ipv6: bool,
    pub l3_len: usize,
    pub l4_proto: u8,
    pub l4_offset: usize,
    pub l4_header_len: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub ttl: u8,
    pub ip_id: u16,
    pub seq: u32,
    pub ack: u32,
    pub tcp_flags: u8,
    pub window: u16,
    /// Byte offset inside the full packet of the 4-byte TCP TSval option (kind=8, len=10).
    pub ts_val_offset: Option<usize>,
}

impl ParsedPacket {
    pub fn parse(data: &[u8]) -> Option<Self> {
        let first = *data.first()?;
        let version = first >> 4;
        match version {
            4 => parse_ipv4(data),
            6 => parse_ipv6(data),
            _ => None,
        }
    }

    pub fn payload<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        let end = (self.payload_offset + self.payload_len).min(data.len());
        if self.payload_offset <= end {
            &data[self.payload_offset..end]
        } else {
            &[]
        }
    }

    pub fn flow_key(&self, is_outbound: bool) -> FlowKey {
        if is_outbound {
            FlowKey {
                proto: self.l4_proto,
                local_ip: self.src_ip,
                local_port: self.src_port,
                remote_ip: self.dst_ip,
                remote_port: self.dst_port,
            }
        } else {
            FlowKey {
                proto: self.l4_proto,
                local_ip: self.dst_ip,
                local_port: self.dst_port,
                remote_ip: self.src_ip,
                remote_port: self.src_port,
            }
        }
    }

    pub fn is_syn_ack(&self) -> bool {
        self.l4_proto == IPPROTO_TCP
            && (self.tcp_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
    }

    pub fn is_syn_only(&self) -> bool {
        self.l4_proto == IPPROTO_TCP && (self.tcp_flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN
    }

    pub fn is_rst(&self) -> bool {
        self.l4_proto == IPPROTO_TCP && (self.tcp_flags & TCP_RST) != 0
    }
}

fn parse_ipv4(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 20 {
        return None;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < ihl {
        return None;
    }
    let total_len = (u16::from_be_bytes([data[2], data[3]]) as usize).min(data.len());
    if total_len < ihl {
        return None;
    }
    let ip_id = u16::from_be_bytes([data[4], data[5]]);
    let ttl = data[8];
    let proto = data[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));

    parse_l4(
        data, false, ihl, total_len, proto, ttl, ip_id, src_ip, dst_ip,
    )
}

fn parse_ipv6(data: &[u8]) -> Option<ParsedPacket> {
    if data.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    let total_len = (40usize.checked_add(payload_len)?).min(data.len());
    let mut proto = data[6];
    let ttl = data[7];
    let src_bytes: [u8; 16] = data[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = data[24..40].try_into().ok()?;
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    // Skip common extension headers if present (hop-by-hop=0, routing=43, dstopt=60)
    let mut offset = 40usize;
    for _ in 0..8 {
        if matches!(proto, 0 | 43 | 60) && offset + 2 <= total_len {
            let next = data[offset];
            let ext_len = ((data[offset + 1] as usize) + 1) * 8;
            if offset + ext_len > total_len {
                return None;
            }
            proto = next;
            offset += ext_len;
        } else {
            break;
        }
    }

    parse_l4(data, true, offset, total_len, proto, ttl, 0, src_ip, dst_ip)
}

#[allow(clippy::too_many_arguments)]
fn parse_l4(
    data: &[u8],
    is_ipv6: bool,
    l4_offset: usize,
    total_len: usize,
    proto: u8,
    ttl: u8,
    ip_id: u16,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<ParsedPacket> {
    match proto {
        IPPROTO_TCP => {
            if total_len < l4_offset + 20 {
                return None;
            }
            let tcp = &data[l4_offset..total_len];
            let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
            let data_off = ((tcp[12] >> 4) as usize) * 4;
            if data_off < 20 || l4_offset + data_off > total_len {
                return None;
            }
            let tcp_flags = tcp[13];
            let window = u16::from_be_bytes([tcp[14], tcp[15]]);
            let ts_val_offset =
                find_tcp_tsval_offset(&tcp[20..data_off]).map(|rel| l4_offset + 20 + rel);
            let payload_offset = l4_offset + data_off;
            let payload_len = total_len - payload_offset;

            Some(ParsedPacket {
                is_ipv6,
                l3_len: l4_offset,
                l4_proto: proto,
                l4_offset,
                l4_header_len: data_off,
                payload_offset,
                payload_len,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ttl,
                ip_id,
                seq,
                ack,
                tcp_flags,
                window,
                ts_val_offset,
            })
        }
        IPPROTO_UDP => {
            if total_len < l4_offset + 8 {
                return None;
            }
            let udp = &data[l4_offset..total_len];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let payload_offset = l4_offset + 8;
            let payload_len = total_len - payload_offset;
            Some(ParsedPacket {
                is_ipv6,
                l3_len: l4_offset,
                l4_proto: proto,
                l4_offset,
                l4_header_len: 8,
                payload_offset,
                payload_len,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                ttl,
                ip_id,
                seq: 0,
                ack: 0,
                tcp_flags: 0,
                window: 0,
                ts_val_offset: None,
            })
        }
        _ => None,
    }
}

fn find_tcp_opt_value_offset(opts: &[u8], target_kind: u8, target_len: usize) -> Option<usize> {
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        match kind {
            0 => break,  // EOL
            1 => i += 1, // NOP
            _ => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = opts[i + 1] as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == target_kind && len == target_len {
                    return Some(i + 2);
                }
                i += len;
            }
        }
    }
    None
}

fn find_tcp_tsval_offset(opts: &[u8]) -> Option<usize> {
    find_tcp_opt_value_offset(opts, 8, 10)
}

fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    sum
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn ipv4_checksum(header: &[u8]) -> u16 {
    let sum = ones_complement_sum(0, header);
    fold_checksum(sum)
}

pub fn recalc_ipv4_checksum(pkt: &mut [u8]) -> bool {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return false;
    }
    pkt[10] = 0;
    pkt[11] = 0;
    let csum = ipv4_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    true
}

fn pseudo_header_sum(pkt: &[u8], l4_offset: usize, l4_proto: u8, l4_len: usize) -> Option<u32> {
    let version = pkt.first()? >> 4;
    let mut sum = 0u32;
    match version {
        4 => {
            if pkt.len() < 20 || l4_offset > pkt.len() {
                return None;
            }
            sum = ones_complement_sum(sum, &pkt[12..20]);
            sum += l4_proto as u32;
            sum += l4_len as u32;
        }
        6 => {
            if pkt.len() < 40 || l4_offset > pkt.len() {
                return None;
            }
            sum = ones_complement_sum(sum, &pkt[8..40]);
            sum += (l4_len >> 16) as u32;
            sum += (l4_len & 0xffff) as u32;
            sum += l4_proto as u32;
        }
        _ => return None,
    }
    Some(sum)
}

pub fn recalc_tcp_checksum(pkt: &mut [u8]) -> bool {
    let Some(parsed) = ParsedPacket::parse(pkt) else {
        return false;
    };
    if parsed.l4_proto != IPPROTO_TCP || pkt.len() < parsed.l4_offset + 20 {
        return false;
    }
    let l4_len = pkt.len() - parsed.l4_offset;
    pkt[parsed.l4_offset + 16] = 0;
    pkt[parsed.l4_offset + 17] = 0;
    let Some(mut sum) = pseudo_header_sum(pkt, parsed.l4_offset, IPPROTO_TCP, l4_len) else {
        return false;
    };
    sum = ones_complement_sum(sum, &pkt[parsed.l4_offset..]);
    let csum = fold_checksum(sum);
    pkt[parsed.l4_offset + 16..parsed.l4_offset + 18].copy_from_slice(&csum.to_be_bytes());
    true
}

pub fn corrupt_tcp_checksum(pkt: &mut [u8]) -> bool {
    if !recalc_tcp_checksum(pkt) {
        return false;
    }
    let Some(parsed) = ParsedPacket::parse(pkt) else {
        return false;
    };
    let off = parsed.l4_offset + 16;
    pkt[off] ^= 0xff;
    pkt[off + 1] ^= 0xff;
    true
}

pub fn recalc_udp_checksum(pkt: &mut [u8]) -> bool {
    let Some(parsed) = ParsedPacket::parse(pkt) else {
        return false;
    };
    if parsed.l4_proto != IPPROTO_UDP || pkt.len() < parsed.l4_offset + 8 {
        return false;
    }
    let l4_len = pkt.len() - parsed.l4_offset;
    pkt[parsed.l4_offset + 6] = 0;
    pkt[parsed.l4_offset + 7] = 0;
    let Some(mut sum) = pseudo_header_sum(pkt, parsed.l4_offset, IPPROTO_UDP, l4_len) else {
        return false;
    };
    sum = ones_complement_sum(sum, &pkt[parsed.l4_offset..]);
    let mut csum = fold_checksum(sum);
    if csum == 0 {
        csum = 0xffff;
    }
    pkt[parsed.l4_offset + 6..parsed.l4_offset + 8].copy_from_slice(&csum.to_be_bytes());
    true
}

#[derive(Debug, Clone, Default)]
pub struct TcpCraftOpts {
    pub seq_delta: i64,
    pub ack_delta: i64,
    pub ttl: Option<u8>,
    pub ip_id: Option<u16>,
    pub flags_override: Option<u8>,
    pub bad_sum: bool,
    pub add_md5sig: bool,
    pub ts_increment: Option<i32>,
    pub data_no_ack: bool,
    pub hop_by_hop: bool,
    pub window_override: Option<u16>,
}

/// Crafts a new TCP/IP packet from `template` with `new_payload` and evasion options.
pub fn build_tcp_packet(
    template: &[u8],
    parsed: &ParsedPacket,
    new_payload: &[u8],
    opts: TcpCraftOpts,
) -> Option<Vec<u8>> {
    if parsed.l4_proto != IPPROTO_TCP {
        return None;
    }
    let hop_opts_len = if parsed.is_ipv6 && opts.hop_by_hop {
        8usize
    } else {
        0usize
    };
    let extra_md5 = if opts.add_md5sig && parsed.l4_header_len + 20 <= 60 {
        20usize
    } else {
        0usize
    };
    let new_l4_hdr_len = parsed.l4_header_len + extra_md5;
    let new_total_len = parsed.l4_offset + hop_opts_len + new_l4_hdr_len + new_payload.len();
    if !parsed.is_ipv6 && new_total_len > u16::MAX as usize {
        return None;
    }
    if parsed.is_ipv6 && (new_total_len - 40) > u16::MAX as usize {
        return None;
    }

    let mut out = Vec::with_capacity(new_total_len);
    if hop_opts_len > 0 {
        if parsed.l4_offset < 40 || template.len() < parsed.payload_offset {
            return None;
        }
        out.extend_from_slice(&template[..40]);
        let next_proto_after_base = out[6];
        out[6] = 0; // IPPROTO_HOPOPTS
        // Valid 8-byte IPv6 Hop-by-Hop header with PadN(4) option
        out.extend_from_slice(&[next_proto_after_base, 0, 0x01, 0x04, 0, 0, 0, 0]);
        out.extend_from_slice(&template[40..parsed.payload_offset]);
    } else {
        out.extend_from_slice(&template[..parsed.payload_offset]);
    }
    if extra_md5 > 0 {
        let tcp_off = parsed.l4_offset + hop_opts_len;
        let orig_opts_start = tcp_off + 20;
        let orig_opts_end = tcp_off + parsed.l4_header_len;
        if orig_opts_end <= out.len() {
            let mut idx = orig_opts_start;
            while idx < orig_opts_end {
                let kind = out[idx];
                if kind == 0 {
                    // Replace EOL and trailing padding with NOP so appended MD5 option is parsed.
                    out[idx..orig_opts_end].fill(1);
                    break;
                } else if kind == 1 {
                    idx += 1;
                } else {
                    if idx + 1 >= orig_opts_end {
                        break;
                    }
                    let opt_len = out[idx + 1] as usize;
                    if opt_len < 2 {
                        break;
                    }
                    idx += opt_len;
                }
            }
        }
        // TCP MD5 Signature option (kind=19, len=18, 16-byte dummy digest) + 2 NOP padding = 20B
        out.push(19);
        out.push(18);
        out.extend_from_slice(&[0u8; 16]);
        out.push(1);
        out.push(1);
    }
    out.extend_from_slice(new_payload);

    // Update L3 length, TTL, IP ID
    if parsed.is_ipv6 {
        let l3_payload = (new_total_len - 40) as u16;
        out[4..6].copy_from_slice(&l3_payload.to_be_bytes());
        if let Some(ttl) = opts.ttl {
            out[7] = ttl.max(1);
        }
    } else {
        out[2..4].copy_from_slice(&(new_total_len as u16).to_be_bytes());
        if let Some(id) = opts.ip_id {
            out[4..6].copy_from_slice(&id.to_be_bytes());
        }
        if let Some(ttl) = opts.ttl {
            out[8] = ttl.max(1);
        }
    }

    // Update TCP data offset, seq, ack, flags, optional TSval
    let tcp_off = parsed.l4_offset + hop_opts_len;
    let doff_words = (new_l4_hdr_len / 4) as u8;
    out[tcp_off + 12] = (doff_words << 4) | (out[tcp_off + 12] & 0x0f);

    let new_seq = (parsed.seq as i64).wrapping_add(opts.seq_delta) as u32;
    let new_ack = (parsed.ack as i64).wrapping_add(opts.ack_delta) as u32;
    out[tcp_off + 4..tcp_off + 8].copy_from_slice(&new_seq.to_be_bytes());
    out[tcp_off + 8..tcp_off + 12].copy_from_slice(&new_ack.to_be_bytes());

    let mut flags = opts.flags_override.unwrap_or(parsed.tcp_flags);
    if opts.data_no_ack {
        flags &= !TCP_ACK;
    }
    out[tcp_off + 13] = flags;

    if let (Some(ts_off), Some(inc)) = (parsed.ts_val_offset, opts.ts_increment) {
        let shifted_ts_off = ts_off + hop_opts_len;
        if shifted_ts_off + 4 <= out.len() {
            let old_ts = u32::from_be_bytes([
                out[shifted_ts_off],
                out[shifted_ts_off + 1],
                out[shifted_ts_off + 2],
                out[shifted_ts_off + 3],
            ]);
            let new_ts = (old_ts as i64).wrapping_add(inc as i64) as u32;
            out[shifted_ts_off..shifted_ts_off + 4].copy_from_slice(&new_ts.to_be_bytes());
        }
    }

    if let Some(win) = opts.window_override {
        out[tcp_off + 14..tcp_off + 16].copy_from_slice(&win.to_be_bytes());
    }

    if !parsed.is_ipv6 {
        recalc_ipv4_checksum(&mut out);
    }
    if opts.bad_sum {
        corrupt_tcp_checksum(&mut out);
    } else {
        recalc_tcp_checksum(&mut out);
    }

    Some(out)
}

pub fn build_udp_packet(
    template: &[u8],
    parsed: &ParsedPacket,
    new_payload: &[u8],
    ttl: Option<u8>,
    ip_id: Option<u16>,
) -> Option<Vec<u8>> {
    if parsed.l4_proto != IPPROTO_UDP {
        return None;
    }
    let new_udp_len = 8 + new_payload.len();
    let new_total_len = parsed.l4_offset + new_udp_len;
    if new_total_len > u16::MAX as usize {
        return None;
    }

    let mut out = Vec::with_capacity(new_total_len);
    out.extend_from_slice(&template[..parsed.payload_offset]);
    out.extend_from_slice(new_payload);

    if parsed.is_ipv6 {
        let l3_payload = (new_total_len - 40) as u16;
        out[4..6].copy_from_slice(&l3_payload.to_be_bytes());
        if let Some(ttl) = ttl {
            out[7] = ttl.max(1);
        }
    } else {
        out[2..4].copy_from_slice(&(new_total_len as u16).to_be_bytes());
        if let Some(id) = ip_id {
            out[4..6].copy_from_slice(&id.to_be_bytes());
        }
        if let Some(ttl) = ttl {
            out[8] = ttl.max(1);
        }
        recalc_ipv4_checksum(&mut out);
    }

    out[parsed.l4_offset + 4..parsed.l4_offset + 6]
        .copy_from_slice(&(new_udp_len as u16).to_be_bytes());
    recalc_udp_checksum(&mut out);
    Some(out)
}

/// Rewrites TCP receive window on inbound SYN-ACK (`DesyncAction::Wssize`) or early outbound packets.
pub fn clamp_tcp_window(pkt: &[u8], parsed: &ParsedPacket, new_window: u16) -> Option<Vec<u8>> {
    if parsed.l4_proto != IPPROTO_TCP || pkt.len() < parsed.l4_offset + 20 {
        return None;
    }
    let mut out = pkt.to_vec();
    out[parsed.l4_offset + 14..parsed.l4_offset + 16].copy_from_slice(&new_window.to_be_bytes());
    recalc_tcp_checksum(&mut out);
    Some(out)
}

/// Clamps TCP receive window and optional TCP Window Scale option (kind=3, len=3) on SYN-ACK.
pub fn clamp_tcp_window_and_scale(
    pkt: &[u8],
    parsed: &ParsedPacket,
    new_window: u16,
    new_scale: Option<u8>,
) -> Option<Vec<u8>> {
    if parsed.l4_proto != IPPROTO_TCP || pkt.len() < parsed.l4_offset + parsed.l4_header_len {
        return None;
    }
    let mut out = pkt.to_vec();
    let mut changed = false;

    if parsed.window > new_window {
        out[parsed.l4_offset + 14..parsed.l4_offset + 16]
            .copy_from_slice(&new_window.to_be_bytes());
        changed = true;
    }

    if let Some(scale) = new_scale
        && parsed.l4_header_len > 20
        && let Some(rel) = find_tcp_opt_value_offset(
            &pkt[parsed.l4_offset + 20..parsed.l4_offset + parsed.l4_header_len],
            3,
            3,
        )
    {
        let abs = parsed.l4_offset + 20 + rel;
        if out[abs] != scale {
            out[abs] = scale;
            changed = true;
        }
    }

    if !changed {
        return None;
    }
    recalc_tcp_checksum(&mut out);
    Some(out)
}

/// Splits a single TLS Handshake record into two valid consecutive TLS Handshake records
/// at `split_offset` (relative to the start of the TLS record, i.e. > 5).
pub fn split_tls_into_two_records(tls_client_hello: &[u8], split_offset: usize) -> Option<Vec<u8>> {
    if tls_client_hello.len() < 10 || tls_client_hello[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([tls_client_hello[3], tls_client_hello[4]]) as usize;
    let total = 5usize.checked_add(rec_len)?;
    if tls_client_hello.len() < total || split_offset <= 5 || split_offset >= total {
        return None;
    }

    let part1 = &tls_client_hello[5..split_offset];
    let part2 = &tls_client_hello[split_offset..total];
    let trailing = &tls_client_hello[total..];

    let mut out = Vec::with_capacity(tls_client_hello.len() + 5);
    out.extend_from_slice(&tls_client_hello[0..3]);
    out.extend_from_slice(&(part1.len() as u16).to_be_bytes());
    out.extend_from_slice(part1);

    out.extend_from_slice(&tls_client_hello[0..3]);
    out.extend_from_slice(&(part2.len() as u16).to_be_bytes());
    out.extend_from_slice(part2);

    out.extend_from_slice(trailing);
    Some(out)
}

/// Builds an exact `real_host_len`-byte fake SNI/Host slice from `fake_host` for Hostfakesplit.
pub fn craft_fake_host_slice(real_host_len: usize, fake_host: &str) -> Vec<u8> {
    if real_host_len == 0 {
        return Vec::new();
    }
    let src = if fake_host.is_empty() {
        b"www.google.com".as_slice()
    } else {
        fake_host.as_bytes()
    };
    if src.len() >= real_host_len {
        return src[..real_host_len].to_vec();
    }
    let mut out = Vec::with_capacity(real_host_len);
    let pad = real_host_len - src.len();
    if pad >= 2 {
        for i in 0..pad - 1 {
            out.push(b'a' + (i % 26) as u8);
        }
        out.push(b'.');
    } else {
        out.push(b'a');
    }
    out.extend_from_slice(src);
    out.truncate(real_host_len);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5sig_replaces_eol_padding_with_nop() {
        // 20B IPv4 + 28B TCP (8 bytes options: MSS(4) + EOL(1) + 3 padding zeros)
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&48u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[93, 184, 216, 34]);
        recalc_ipv4_checksum(&mut pkt);

        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 7 << 4; // 28B TCP header
        pkt[33] = TCP_ACK | TCP_PSH;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        // Original TCP options: MSS=1460 (02 04 05 B4), then EOL (00) + 3 zero pad bytes
        pkt[40..48].copy_from_slice(&[2, 4, 0x05, 0xb4, 0, 0, 0, 0]);
        recalc_tcp_checksum(&mut pkt);

        let parsed = ParsedPacket::parse(&pkt).expect("valid packet");
        let crafted = build_tcp_packet(
            &pkt,
            &parsed,
            b"GET /",
            TcpCraftOpts {
                add_md5sig: true,
                ..Default::default()
            },
        )
        .expect("md5sig crafted");

        // Original options area (bytes 40..48) must have EOL replaced with NOP (1)
        assert_eq!(&crafted[40..48], &[2, 4, 0x05, 0xb4, 1, 1, 1, 1]);
        // Appended MD5 option at offset 48: kind=19, len=18
        assert_eq!(crafted[48], 19);
        assert_eq!(crafted[49], 18);
    }
}
