//! Dynamic WinDivert 2.2.2 FFI loader, kernel filter builder (`ifIdx`-isolated),
//! and batched `WinDivertRecvEx` / `WinDivertSendEx` packet loop with 0-ms `PolicyHotSwap`.

#[cfg(windows)]
use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::{self, File};
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::ptr::{null, null_mut};
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::sync::{Arc, RwLock};
#[cfg(windows)]
use std::time::Instant;

use anyhow::{Context, Result, bail};
use ring::digest::{Context as Sha256Context, SHA256};

/// Pinned SHA-256 hashes of verified WinDivert 2.2.2 x64 user-mode DLL and kernel driver.
pub const ALLOWED_WINDIVERT_DLL_SHA256: &[&str] = &[
    // Official WinDivert-2.2.2-A (basil00/WinDivert MSVC x64)
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    // Flowseal zapret-discord-youtube 2.0.0 / bol-van zapret-win-bundle WinDivert 2.2.2 x64
    "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
];
pub const ALLOWED_WINDIVERT_SYS_SHA256: &[&str] =
    &["8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2"];

fn strip_verbatim(p: &Path) -> PathBuf {
    let raw = p.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Computes lowercase hex SHA-256 digest of a regular file.
pub fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    let mut ctx = Sha256Context::new(&SHA256);
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(64);
    for b in digest.as_ref() {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Verifies `WinDivert.dll` and sibling `WinDivert64.sys` against pinned SHA-256 digests
/// and rejects symlinks/reparse points before loading into process address space.
pub fn verify_windivert_integrity(dll_path: &Path) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(dll_path)
        .with_context(|| format!("missing WinDivert DLL at {}", dll_path.display()))?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_file() {
        bail!(
            "refusing untrusted/symlink WinDivert DLL path {}",
            dll_path.display()
        );
    }

    let canon_dll = strip_verbatim(
        &fs::canonicalize(dll_path)
            .with_context(|| format!("failed to canonicalize {}", dll_path.display()))?,
    );
    let dll_hash = sha256_file_hex(&canon_dll)?;
    if !ALLOWED_WINDIVERT_DLL_SHA256
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&dll_hash))
    {
        bail!(
            "WinDivert.dll SHA-256 mismatch at {}: got {dll_hash}",
            canon_dll.display()
        );
    }

    let sys_path = canon_dll
        .parent()
        .context("WinDivert.dll has no parent dir")?
        .join("WinDivert64.sys");
    let sys_meta = fs::symlink_metadata(&sys_path).with_context(|| {
        format!(
            "missing sibling WinDivert64.sys next to {} (expected at {})",
            canon_dll.display(),
            sys_path.display()
        )
    })?;
    if sys_meta.file_type().is_symlink() || is_reparse_point(&sys_meta) || !sys_meta.is_file() {
        bail!(
            "refusing untrusted/symlink WinDivert64.sys at {}",
            sys_path.display()
        );
    }
    let canon_sys = strip_verbatim(&fs::canonicalize(&sys_path)?);
    let sys_hash = sha256_file_hex(&canon_sys)?;
    if !ALLOWED_WINDIVERT_SYS_SHA256
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&sys_hash))
    {
        bail!(
            "WinDivert64.sys SHA-256 mismatch at {}: got {sys_hash}",
            canon_sys.display()
        );
    }

    Ok(canon_dll)
}

#[cfg(windows)]
use crate::conntrack::ConntrackTable;
#[cfg(windows)]
use crate::desync::{
    DesyncStats, LiveDesyncCounters, PacketAction, is_discord_ip_discovery, is_dtls_client_hello,
    is_stun_packet, process_packet_with_process, process_packet_with_reflex,
};
#[cfg(windows)]
use crate::genome::BranchKind;
#[cfg(windows)]
use crate::packet::ParsedPacket;
#[cfg(any(windows, test))]
use crate::packet::{IPPROTO_TCP, IPPROTO_UDP};
#[cfg(windows)]
use crate::policy::{LocalPolicyCache, PolicyHotSwap};
#[cfg(windows)]
use crate::process_map::{ProcessRole, ProcessSocketMap};
#[cfg(windows)]
use crate::reflex::LiveReflexTable;
#[cfg(windows)]
use crate::trace::{PacketTraceInput, PacketTraceRing};

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_LAYER_SOCKET: u32 = 3;
pub const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
pub const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;
pub const WINDIVERT_EVENT_SOCKET_BIND: u8 = 3;
pub const WINDIVERT_EVENT_SOCKET_CONNECT: u8 = 4;
pub const WINDIVERT_EVENT_SOCKET_LISTEN: u8 = 5;
pub const WINDIVERT_EVENT_SOCKET_ACCEPT: u8 = 6;
pub const WINDIVERT_EVENT_SOCKET_CLOSE: u8 = 7;
pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;
pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

pub const BATCH_CAP: usize = 32;
pub const RECV_BUF_BYTES: usize = 128 * 1024;

/// Decoded socket-layer event from WinDivert 2.2 `WINDIVERT_DATA_SOCKET`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketEventData {
    pub event: u8,
    pub endpoint_id: u64,
    pub parent_endpoint_id: u64,
    pub pid: u32,
    pub is_ipv6: bool,
    pub proto: u8,
    /// Local address bytes: IPv4 stored in `local_addr[0..4]`, IPv6 in `local_addr[0..16]`.
    pub local_addr: [u8; 16],
    /// Remote address bytes: IPv4 stored in `remote_addr[0..4]`, IPv6 in `remote_addr[0..16]`.
    pub remote_addr: [u8; 16],
    pub local_port: u16,
    pub remote_port: u16,
}

/// Exact C ABI layout of WinDivert 2.2 `WINDIVERT_ADDRESS` (80 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub flags: u32,
    pub reserved2: u32,
    pub data: [u8; 64],
}

const _: () = assert!(size_of::<WinDivertAddress>() == 80);

impl Default for WinDivertAddress {
    fn default() -> Self {
        unsafe { zeroed() }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn layer(&self) -> u8 {
        (self.flags & 0xFF) as u8
    }

    #[inline]
    pub fn event(&self) -> u8 {
        ((self.flags >> 8) & 0xFF) as u8
    }

    #[inline]
    pub fn is_outbound(&self) -> bool {
        (self.flags & (1 << 17)) != 0
    }

    #[inline]
    pub fn is_loopback(&self) -> bool {
        (self.flags & (1 << 18)) != 0
    }

    #[inline]
    pub fn is_ipv6(&self) -> bool {
        (self.flags & (1 << 20)) != 0
    }

    #[inline]
    pub fn if_idx(&self) -> u32 {
        u32::from_le_bytes([self.data[0], self.data[1], self.data[2], self.data[3]])
    }

    #[inline]
    pub fn clear_checksum_flags(&mut self) {
        // Clear IPChecksum (bit 21), TCPChecksum (bit 22), UDPChecksum (bit 23)
        // so WinDivert / NDIS does not overwrite crafted bad checksums or relies on our recalc.
        self.flags &= !((1 << 21) | (1 << 22) | (1 << 23));
    }

    /// Parses `WINDIVERT_DATA_SOCKET` from `self.data` when `self.layer() == WINDIVERT_LAYER_SOCKET`.
    pub fn parse_socket_event(&self) -> Option<SocketEventData> {
        if self.layer() != WINDIVERT_LAYER_SOCKET as u8 {
            return None;
        }
        let endpoint_id = u64::from_le_bytes(self.data[0..8].try_into().ok()?);
        let parent_endpoint_id = u64::from_le_bytes(self.data[8..16].try_into().ok()?);
        let pid = u32::from_le_bytes(self.data[16..20].try_into().ok()?);
        let is_ipv6 = self.is_ipv6();
        let local_addr = decode_windivert_addr(&self.data[20..36], is_ipv6);
        let remote_addr = decode_windivert_addr(&self.data[36..52], is_ipv6);
        let local_port = u16::from_le_bytes([self.data[52], self.data[53]]);
        let remote_port = u16::from_le_bytes([self.data[54], self.data[55]]);
        let proto = self.data[56];

        Some(SocketEventData {
            event: self.event(),
            endpoint_id,
            parent_endpoint_id,
            pid,
            is_ipv6,
            proto,
            local_addr,
            remote_addr,
            local_port,
            remote_port,
        })
    }

    /// Encodes a `SocketEventData` into a WinDivert 2.2 `WINDIVERT_ADDRESS` (useful for filter testing).
    pub fn from_socket_event(ev: &SocketEventData) -> Self {
        let mut flags = (WINDIVERT_LAYER_SOCKET & 0xFF) | ((ev.event as u32) << 8);
        if ev.is_ipv6 {
            flags |= 1 << 20;
        }
        let mut data = [0u8; 64];
        data[0..8].copy_from_slice(&ev.endpoint_id.to_le_bytes());
        data[8..16].copy_from_slice(&ev.parent_endpoint_id.to_le_bytes());
        data[16..20].copy_from_slice(&ev.pid.to_le_bytes());
        encode_windivert_addr(&ev.local_addr, ev.is_ipv6, &mut data[20..36]);
        encode_windivert_addr(&ev.remote_addr, ev.is_ipv6, &mut data[36..52]);
        data[52..54].copy_from_slice(&ev.local_port.to_le_bytes());
        data[54..56].copy_from_slice(&ev.remote_port.to_le_bytes());
        data[56] = ev.proto;

        Self {
            timestamp: 0,
            flags,
            reserved2: 0,
            data,
        }
    }
}

fn decode_windivert_addr(raw_words: &[u8], is_ipv6: bool) -> [u8; 16] {
    let w0 = u32::from_le_bytes([raw_words[0], raw_words[1], raw_words[2], raw_words[3]]);
    let w1 = u32::from_le_bytes([raw_words[4], raw_words[5], raw_words[6], raw_words[7]]);
    let w2 = u32::from_le_bytes([raw_words[8], raw_words[9], raw_words[10], raw_words[11]]);
    let w3 = u32::from_le_bytes([raw_words[12], raw_words[13], raw_words[14], raw_words[15]]);

    let mut out = [0u8; 16];
    if !is_ipv6 {
        out[0..4].copy_from_slice(&w0.to_be_bytes());
    } else {
        out[0..4].copy_from_slice(&w3.to_be_bytes());
        out[4..8].copy_from_slice(&w2.to_be_bytes());
        out[8..12].copy_from_slice(&w1.to_be_bytes());
        out[12..16].copy_from_slice(&w0.to_be_bytes());
    }
    out
}

fn encode_windivert_addr(addr: &[u8; 16], is_ipv6: bool, dst: &mut [u8]) {
    if !is_ipv6 {
        let w0 = u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]);
        let w1 = 0x0000_FFFFu32;
        dst[0..4].copy_from_slice(&w0.to_le_bytes());
        dst[4..8].copy_from_slice(&w1.to_le_bytes());
        dst[8..16].fill(0);
    } else {
        let w3 = u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]);
        let w2 = u32::from_be_bytes([addr[4], addr[5], addr[6], addr[7]]);
        let w1 = u32::from_be_bytes([addr[8], addr[9], addr[10], addr[11]]);
        let w0 = u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]);
        dst[0..4].copy_from_slice(&w0.to_le_bytes());
        dst[4..8].copy_from_slice(&w1.to_le_bytes());
        dst[8..12].copy_from_slice(&w2.to_le_bytes());
        dst[12..16].copy_from_slice(&w3.to_le_bytes());
    }
}

pub const RIOT_GAME_UDP_PORTS: &[(u16, u16)] = &[(5000, 5500), (7000, 8500)];

/// Returns `true` if the adapter name/description looks like a virtual, VPN, TUN, or loopback adapter
/// that should be bypassed when auto-detecting a physical NIC index.
pub fn is_virtual_adapter_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "wintun",
        "happ",
        "wireguard",
        "tap-",
        "tap ",
        "tun",
        "openvpn",
        "vpn",
        "radmin",
        "tailscale",
        "zerotier",
        "hyper-v",
        "wsl",
        "loopback",
        "virtual",
        "vmware",
        "vbox",
        "hamachi",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Auto-detects the primary physical Ethernet/Wi-Fi adapter `ifIdx`, skipping VPN/TUN/virtual NICs.
#[cfg(windows)]
pub fn detect_physical_if_index() -> Option<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestInterface, GetIfTable, MIB_IFROW, MIB_IFTABLE,
    };

    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;
    const MIB_IF_OPER_STATUS_OPERATIONAL: i32 = 5;

    let mut best_idx: u32 = 0;
    let dest_ip = u32::from_ne_bytes([1, 1, 1, 1]);
    let best_ok = unsafe { GetBestInterface(dest_ip, &mut best_idx) == 0 };

    let mut size: u32 = 0;
    unsafe {
        GetIfTable(null_mut(), &mut size, 0);
    }
    if size < size_of::<MIB_IFTABLE>() as u32 {
        return None;
    }

    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetIfTable(buf.as_mut_ptr() as *mut MIB_IFTABLE, &mut size, 0) };
    if rc != 0 {
        return None;
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_IFTABLE) };
    let count = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();
    let mut fallback: Option<u32> = None;

    for i in 0..count {
        let row: &MIB_IFROW = unsafe { &*rows_ptr.add(i) };
        if row.dwType != IF_TYPE_ETHERNET_CSMACD && row.dwType != IF_TYPE_IEEE80211 {
            continue;
        }
        if row.dwOperStatus != MIB_IF_OPER_STATUS_OPERATIONAL {
            continue;
        }
        let dlen = (row.dwDescrLen as usize).min(row.bDescr.len());
        let descr = String::from_utf8_lossy(&row.bDescr[..dlen]);
        if is_virtual_adapter_name(&descr) || is_ndis_filter_subinterface(&descr) {
            continue;
        }
        if best_ok && row.dwIndex == best_idx {
            return Some(row.dwIndex);
        }
        if fallback.is_none() {
            fallback = Some(row.dwIndex);
        }
    }

    fallback
}

#[cfg(not(windows))]
pub fn detect_physical_if_index() -> Option<u32> {
    None
}

/// Lists operational network adapters (`ifIdx`, type, virtual flag, and name) for diagnostics.
#[cfg(any(windows, test))]
fn is_ndis_filter_subinterface(descr: &str) -> bool {
    let low = descr.to_ascii_lowercase();
    [
        "-wfp ",
        "-qos packet scheduler",
        "-native wifi filter driver",
        "-virtual filtering platform",
        "-hyper-v virtual switch extension filter",
        "lightweight filter",
        "wan miniport",
        "network monitor",
        "npcap",
        "virtual wifi filter",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

#[cfg(windows)]
pub fn list_network_adapters() -> Vec<String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestInterface, GetIfTable, MIB_IFROW, MIB_IFTABLE,
    };

    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_TUNNEL: u32 = 131;
    const MIB_IF_OPER_STATUS_OPERATIONAL: i32 = 5;

    let mut best_idx: u32 = 0;
    let dest_ip = u32::from_ne_bytes([1, 1, 1, 1]);
    let best_ok = unsafe { GetBestInterface(dest_ip, &mut best_idx) == 0 };

    let mut size: u32 = 0;
    unsafe {
        GetIfTable(null_mut(), &mut size, 0);
    }
    if size < size_of::<MIB_IFTABLE>() as u32 {
        return Vec::new();
    }

    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetIfTable(buf.as_mut_ptr() as *mut MIB_IFTABLE, &mut size, 0) };
    if rc != 0 {
        return Vec::new();
    }

    let table = unsafe { &*(buf.as_ptr() as *const MIB_IFTABLE) };
    let count = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();
    let mut rows = Vec::new();

    for i in 0..count {
        let row: &MIB_IFROW = unsafe { &*rows_ptr.add(i) };
        if row.dwOperStatus != MIB_IF_OPER_STATUS_OPERATIONAL {
            continue;
        }
        let ty = match row.dwType {
            IF_TYPE_ETHERNET_CSMACD => "eth",
            IF_TYPE_IEEE80211 => "wifi",
            IF_TYPE_PROP_VIRTUAL => "virt",
            IF_TYPE_TUNNEL => "tun",
            _ => continue,
        };
        let dlen = (row.dwDescrLen as usize).min(row.bDescr.len());
        let raw_descr = String::from_utf8_lossy(&row.bDescr[..dlen]);
        let clean_descr: String = raw_descr
            .chars()
            .filter(|c| !c.is_control())
            .collect::<String>()
            .trim()
            .to_string();
        let is_best = best_ok && row.dwIndex == best_idx;
        if is_ndis_filter_subinterface(&clean_descr) && !is_best {
            continue;
        }
        let virt = is_virtual_adapter_name(&clean_descr);
        let best = if is_best { " best=true" } else { "" };
        rows.push((
            !is_best,
            virt,
            row.dwIndex,
            format!(
                "ifIdx={} type={ty} virt={virt}{best} name=\"{clean_descr}\"",
                row.dwIndex
            ),
        ));
    }

    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    rows.truncate(32);
    rows.into_iter().map(|r| r.3).collect()
}

#[cfg(not(windows))]
pub fn list_network_adapters() -> Vec<String> {
    Vec::new()
}

/// Builds a strict kernel-level WinDivert filter:
/// - Isolates to physical `ifIdx` when specified (completely bypasses `happ-tun` and VPN TUN adapters)
/// - Never intercepts gaming UDP ports
/// - Captures inbound TCP ONLY for `SYN+ACK` and `RST` (zero bulk download overhead in user-space!)
pub fn build_safe_filter(phys_if_index: Option<u32>, enable_discord_voice: bool) -> String {
    let tcp_ports = "(tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443)";
    let udp_ports = if enable_discord_voice {
        "(udp.DstPort == 443 or (udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 50100))"
    } else {
        "udp.DstPort == 443"
    };
    let inbound_tcp_ctrl = "((tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443) and ((tcp.Syn and tcp.Ack) or tcp.Rst or tcp.Fin or (tcp.PayloadLength > 0 and tcp.PayloadLength <= 32)))";

    let traffic =
        format!("(outbound and ({tcp_ports} or {udp_ports})) or (inbound and {inbound_tcp_ctrl})");

    match phys_if_index {
        Some(idx) => format!("!loopback and ifIdx == {idx} and ({traffic})"),
        None => format!("!loopback and ({traffic})"),
    }
}

/// Builds a WinDivert network-layer filter with optional wide Discord UDP capture (`1024..=65535`).
///
/// Always keeps `RIOT_GAME_UDP_PORTS` (`5000..=5500` and `7000..=8500`) strictly excluded at the
/// kernel filter level even when `discord_wide_udp` is enabled.
pub fn build_safe_filter_with_process_mode(
    phys_if_index: Option<u32>,
    discord_wide_udp: bool,
) -> String {
    if !discord_wide_udp {
        return build_safe_filter(phys_if_index, true);
    }

    let tcp_ports = "(tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.DstPort == 2053 or tcp.DstPort == 2083 or tcp.DstPort == 2087 or tcp.DstPort == 2096 or tcp.DstPort == 8443)";
    // Expand UDP outbound capture to 1024..=65535 while explicitly carving out Riot game UDP ranges
    // 5000..=5500 and 7000..=8500 (which also excludes mDNS 5353).
    let udp_ports = "(udp.DstPort == 443 or (udp.DstPort >= 1024 and udp.DstPort <= 4999) or (udp.DstPort >= 5501 and udp.DstPort <= 6999) or (udp.DstPort >= 8501 and udp.DstPort <= 65535))";
    let inbound_tcp_ctrl = "((tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443) and ((tcp.Syn and tcp.Ack) or tcp.Rst or tcp.Fin or (tcp.PayloadLength > 0 and tcp.PayloadLength <= 32)))";

    let traffic =
        format!("(outbound and ({tcp_ports} or {udp_ports})) or (inbound and {inbound_tcp_ctrl})");

    match phys_if_index {
        Some(idx) => format!("!loopback and ifIdx == {idx} and ({traffic})"),
        None => format!("!loopback and ({traffic})"),
    }
}

/// Builds a `WINDIVERT_LAYER_SOCKET` filter for tracking TCP/UDP socket ownership events.
///
/// `WINDIVERT_LAYER_SOCKET` operates above interface routing, so `ifIdx` is not valid at this layer
/// and `_if_idx` is accepted for call-site symmetry. WinDivert 2.2 exposes `protocol` (not `socket.Protocol`).
pub fn build_socket_tracker_filter(_if_idx: Option<u32>) -> String {
    "!loopback and (protocol == 6 or protocol == 17)".to_string()
}

#[cfg(windows)]
type FnWinDivertOpen = unsafe extern "system" fn(*const c_char, u32, i16, u64) -> isize;
#[cfg(windows)]
type FnWinDivertRecvEx = unsafe extern "system" fn(
    isize,
    *mut c_void,
    u32,
    *mut u32,
    u64,
    *mut WinDivertAddress,
    *mut u32,
    *mut c_void,
) -> i32;
#[cfg(windows)]
type FnWinDivertSendEx = unsafe extern "system" fn(
    isize,
    *const c_void,
    u32,
    *mut u32,
    u64,
    *const WinDivertAddress,
    u32,
    *mut c_void,
) -> i32;
#[cfg(windows)]
type FnWinDivertClose = unsafe extern "system" fn(isize) -> i32;
#[cfg(windows)]
type FnWinDivertShutdown = unsafe extern "system" fn(isize, u32) -> i32;
#[cfg(windows)]
type FnWinDivertSetParam = unsafe extern "system" fn(isize, u32, u64) -> i32;
#[cfg(windows)]
type FnWinDivertHelperCompileFilter = unsafe extern "system" fn(
    *const c_char,
    u32,
    *mut c_char,
    u32,
    *mut *const c_char,
    *mut u32,
) -> i32;
#[cfg(windows)]
type FnWinDivertHelperEvalFilter =
    unsafe extern "system" fn(*const c_char, *const c_void, u32, *const WinDivertAddress) -> i32;

#[cfg(windows)]
#[derive(Debug)]
pub struct WinDivertOpenError {
    pub label: &'static str,
    pub raw_code: Option<i32>,
    pub message: String,
}

#[cfg(windows)]
impl WinDivertOpenError {
    pub fn new(label: &'static str, err: &std::io::Error) -> Self {
        Self {
            label,
            raw_code: err.raw_os_error(),
            message: err.to_string(),
        }
    }

    pub fn raw_os_error(&self) -> Option<i32> {
        self.raw_code
    }
}

#[cfg(windows)]
impl std::fmt::Display for WinDivertOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed: {}", self.label, self.message)
    }
}

#[cfg(windows)]
impl std::error::Error for WinDivertOpenError {}

#[cfg(windows)]
pub struct WinDivertApi {
    module: windows_sys::Win32::Foundation::HMODULE,
    open: FnWinDivertOpen,
    recv_ex: FnWinDivertRecvEx,
    send_ex: FnWinDivertSendEx,
    close: FnWinDivertClose,
    shutdown: FnWinDivertShutdown,
    set_param: FnWinDivertSetParam,
    compile_filter: FnWinDivertHelperCompileFilter,
    eval_filter: FnWinDivertHelperEvalFilter,
}

#[cfg(windows)]
unsafe impl Send for WinDivertApi {}
#[cfg(windows)]
unsafe impl Sync for WinDivertApi {}

#[cfg(windows)]
impl WinDivertApi {
    pub fn load(dll_path: &Path) -> Result<Self> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW,
        };

        let verified_dll = verify_windivert_integrity(dll_path)?;

        let wide: Vec<u16> = verified_dll
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let module =
            unsafe { LoadLibraryExW(wide.as_ptr(), null_mut(), LOAD_WITH_ALTERED_SEARCH_PATH) };
        if module.is_null() {
            let err = std::io::Error::last_os_error();
            bail!("LoadLibraryExW({}) failed: {err}", verified_dll.display());
        }

        unsafe fn load_sym<T>(
            module: windows_sys::Win32::Foundation::HMODULE,
            name: &[u8],
        ) -> Result<T> {
            let proc = unsafe { GetProcAddress(module, name.as_ptr()) }.with_context(|| {
                format!(
                    "missing WinDivert symbol {:?}",
                    CStr::from_bytes_with_nul(name)
                )
            })?;
            Ok(unsafe { std::mem::transmute_copy(&proc) })
        }

        unsafe {
            Ok(Self {
                module,
                open: load_sym(module, b"WinDivertOpen\0")?,
                recv_ex: load_sym(module, b"WinDivertRecvEx\0")?,
                send_ex: load_sym(module, b"WinDivertSendEx\0")?,
                close: load_sym(module, b"WinDivertClose\0")?,
                shutdown: load_sym(module, b"WinDivertShutdown\0")?,
                set_param: load_sym(module, b"WinDivertSetParam\0")?,
                compile_filter: load_sym(module, b"WinDivertHelperCompileFilter\0")?,
                eval_filter: load_sym(module, b"WinDivertHelperEvalFilter\0")?,
            })
        }
    }

    /// Validates a WinDivert filter string through the real DLL compiler without opening a kernel driver handle.
    pub fn compile_filter_dry_run(&self, filter: &str) -> Result<()> {
        self.compile_filter_dry_run_layer(filter, WINDIVERT_LAYER_NETWORK)
    }

    /// Validates a WinDivert filter string for a specific WinDivert layer without opening a handle.
    pub fn compile_filter_dry_run_layer(&self, filter: &str, layer: u32) -> Result<()> {
        let c_filter = CString::new(filter).context("filter contains NUL byte")?;
        let mut err_ptr: *const c_char = null();
        let mut err_pos: u32 = 0;

        let ok = unsafe {
            (self.compile_filter)(
                c_filter.as_ptr(),
                layer,
                null_mut(),
                0,
                &mut err_ptr,
                &mut err_pos,
            )
        };
        if ok == 0 {
            let msg = if err_ptr.is_null() {
                "unknown WinDivert filter error".to_string()
            } else {
                unsafe { CStr::from_ptr(err_ptr) }
                    .to_string_lossy()
                    .into_owned()
            };
            bail!("WinDivertHelperCompileFilter(layer={layer}) failed at pos {err_pos}: {msg}");
        }
        Ok(())
    }

    /// Evaluates a WinDivert filter expression against a packet (may be empty on socket layer)
    /// and a `WinDivertAddress` using `WinDivertHelperEvalFilter`.
    pub fn eval_filter(
        &self,
        filter: &str,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) -> Result<bool> {
        use windows_sys::Win32::Foundation::{GetLastError, SetLastError};

        let c_filter = CString::new(filter).context("filter contains NUL byte")?;
        let pkt_ptr = if packet.is_empty() {
            null()
        } else {
            packet.as_ptr() as *const c_void
        };
        unsafe { SetLastError(0) };
        let ok =
            unsafe { (self.eval_filter)(c_filter.as_ptr(), pkt_ptr, packet.len() as u32, addr) };
        if ok != 0 {
            return Ok(true);
        }
        let err = unsafe { GetLastError() };
        if err != 0 {
            bail!(
                "WinDivertHelperEvalFilter failed with Win32 error {err}: {}",
                std::io::Error::from_raw_os_error(err as i32)
            );
        }
        Ok(false)
    }

    pub fn open_network(&self, filter: &str, priority: i16) -> Result<isize> {
        let c_filter = CString::new(filter).context("filter contains NUL byte")?;
        let handle =
            unsafe { (self.open)(c_filter.as_ptr(), WINDIVERT_LAYER_NETWORK, priority, 0) };
        if handle == -1 {
            let err = std::io::Error::last_os_error();
            return Err(WinDivertOpenError::new("WinDivertOpen", &err).into());
        }
        unsafe {
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_LENGTH, 4096);
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_TIME, 2000);
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_SIZE, 4 * 1024 * 1024);
        }
        Ok(handle)
    }

    /// Opens a sniff-only, recv-only `WINDIVERT_LAYER_SOCKET` handle for process socket tracking.
    pub fn open_socket_tracker(&self, filter: &str, priority: i16) -> Result<isize> {
        let c_filter = CString::new(filter).context("filter contains NUL byte")?;
        let handle = unsafe {
            (self.open)(
                c_filter.as_ptr(),
                WINDIVERT_LAYER_SOCKET,
                priority,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )
        };
        if handle == -1 {
            let err = std::io::Error::last_os_error();
            return Err(WinDivertOpenError::new("WinDivertOpen(SOCKET)", &err).into());
        }
        unsafe {
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_LENGTH, 4096);
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_TIME, 2000);
        }
        Ok(handle)
    }

    /// Runs a batched WinDivertRecvEx / WinDivertSendEx loop until `stop` becomes true
    /// or `WinDivertShutdown` signals clean stop. Returns `Err` on fatal driver failures.
    pub fn run_loop(
        &self,
        handle: isize,
        stop: &AtomicBool,
        hot_swap: &PolicyHotSwap,
    ) -> Result<DesyncStats> {
        self.run_loop_with_processes(handle, stop, hot_swap, None)
    }

    /// Runs the batched WinDivert packet loop with optional per-process classification via
    /// `ProcessSocketMap`.
    pub fn run_loop_with_processes(
        &self,
        handle: isize,
        stop: &AtomicBool,
        hot_swap: &PolicyHotSwap,
        process_map: Option<&Arc<ProcessSocketMap>>,
    ) -> Result<DesyncStats> {
        self.run_loop_with_context(handle, stop, hot_swap, process_map, None)
    }

    /// Runs the batched WinDivert packet loop with optional per-process classification and
    /// shared `LiveReflexTable` context.
    pub fn run_loop_with_context(
        &self,
        handle: isize,
        stop: &AtomicBool,
        hot_swap: &PolicyHotSwap,
        process_map: Option<&Arc<ProcessSocketMap>>,
        reflex: Option<&Arc<RwLock<LiveReflexTable>>>,
    ) -> Result<DesyncStats> {
        self.run_loop_with_telemetry(handle, stop, hot_swap, process_map, reflex, None)
    }

    /// Runs the batched WinDivert packet loop with optional per-process classification,
    /// shared `LiveReflexTable` context, and lock-free `LiveDesyncCounters` telemetry sync.
    #[allow(clippy::too_many_arguments)]
    pub fn run_loop_with_telemetry(
        &self,
        handle: isize,
        stop: &AtomicBool,
        hot_swap: &PolicyHotSwap,
        process_map: Option<&Arc<ProcessSocketMap>>,
        reflex: Option<&Arc<RwLock<LiveReflexTable>>>,
        live_stats: Option<&Arc<LiveDesyncCounters>>,
    ) -> Result<DesyncStats> {
        self.run_loop_with_trace(
            handle,
            stop,
            hot_swap,
            process_map,
            reflex,
            live_stats,
            None,
        )
    }

    /// Runs the batched WinDivert packet loop with optional per-process classification,
    /// shared `LiveReflexTable` context, lock-free `LiveDesyncCounters`, and optional live packet tracing.
    #[allow(clippy::too_many_arguments)]
    pub fn run_loop_with_trace(
        &self,
        handle: isize,
        stop: &AtomicBool,
        hot_swap: &PolicyHotSwap,
        process_map: Option<&Arc<ProcessSocketMap>>,
        reflex: Option<&Arc<RwLock<LiveReflexTable>>>,
        live_stats: Option<&Arc<LiveDesyncCounters>>,
        trace: Option<&Arc<PacketTraceRing>>,
    ) -> Result<DesyncStats> {
        const ERROR_NO_DATA: i32 = 232;
        const ERROR_OPERATION_ABORTED: i32 = 995;
        const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
        const ERROR_IO_PENDING: i32 = 997;

        let mut recv_buf = vec![0u8; RECV_BUF_BYTES];
        let mut addrs = [WinDivertAddress::default(); BATCH_CAP];
        let mut conntrack = ConntrackTable::new();
        let mut stats = DesyncStats::default();
        let mut cache = LocalPolicyCache::new(hot_swap);
        let started = Instant::now();
        let mut last_prune_ms: u64 = 0;
        let mut last_udp_reseed_ms: u64 = 0;
        let mut consecutive_transient = 0u32;

        let mut pass_buf = Vec::with_capacity(RECV_BUF_BYTES);
        let mut pass_addrs = Vec::with_capacity(BATCH_CAP);

        while !stop.load(Ordering::Acquire) {
            let mut read_len: u32 = 0;
            let mut addr_len: u32 = (BATCH_CAP * size_of::<WinDivertAddress>()) as u32;
            let ok = unsafe {
                (self.recv_ex)(
                    handle,
                    recv_buf.as_mut_ptr() as *mut c_void,
                    recv_buf.len() as u32,
                    &mut read_len,
                    0,
                    addrs.as_mut_ptr(),
                    &mut addr_len,
                    null_mut(),
                )
            };
            if ok == 0 {
                let os_err = std::io::Error::last_os_error();
                let raw = os_err.raw_os_error();
                if stop.load(Ordering::Acquire)
                    || matches!(raw, Some(ERROR_NO_DATA) | Some(ERROR_OPERATION_ABORTED))
                {
                    break;
                }
                if matches!(
                    raw,
                    Some(ERROR_INSUFFICIENT_BUFFER) | Some(ERROR_IO_PENDING)
                ) {
                    stats.recv_errors += 1;
                    consecutive_transient += 1;
                    if consecutive_transient > 8 {
                        bail!("WinDivertRecvEx exceeded max transient retries: {os_err}");
                    }
                    let delay_ms = (5u64 << (consecutive_transient - 1)).min(100);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    continue;
                }
                stats.recv_errors += 1;
                bail!(
                    "WinDivertRecvEx failed fatally (recv_errors={}): {os_err}",
                    stats.recv_errors
                );
            }
            consecutive_transient = 0;

            let pkt_count = (addr_len as usize) / size_of::<WinDivertAddress>();
            let now_ms = started.elapsed().as_millis() as u64;
            if now_ms.saturating_sub(last_prune_ms) >= 10_000 {
                conntrack.prune_idle(now_ms);
                if let Some(shared_reflex) = reflex
                    && let Ok(mut guard) = shared_reflex.write()
                {
                    guard.prune_expired(now_ms);
                }
                last_prune_ms = now_ms;
            }
            let (policy, policy_changed) = cache.get_with_changed(hot_swap);
            if policy_changed {
                conntrack.clear_cached_decisions();
            }

            let mut offset = 0usize;
            let total_bytes = read_len as usize;
            pass_buf.clear();
            pass_addrs.clear();
            let tracing = trace.is_some_and(|t| t.is_enabled());

            for (addr_idx, &raw_addr) in addrs.iter().take(pkt_count).enumerate() {
                if offset >= total_bytes {
                    break;
                }
                let rem = &recv_buf[offset..total_bytes];
                let Some(pkt_len) = packet_wire_len(rem) else {
                    // Likely LSO/TSO jumbo segment: flush queued passed packets, then re-inject
                    // the remaining unsplit slice + addresses untouched so nothing is dropped.
                    if !pass_addrs.is_empty() {
                        if !self.send_batch(handle, &pass_buf, &pass_addrs) {
                            stats.send_errors += 1;
                        }
                        pass_buf.clear();
                        pass_addrs.clear();
                    }
                    if !self.send_batch(handle, rem, &addrs[addr_idx..pkt_count]) {
                        stats.send_errors += 1;
                    }
                    break;
                };
                let pkt = &recv_buf[offset..offset + pkt_len];
                offset += pkt_len;

                let mut addr = raw_addr;
                let is_outbound = addr.is_outbound();
                let mut exe_name: Option<String> = None;
                let mut reseed_attempted = false;
                let mut reseed_hit = false;
                let process_role: Option<ProcessRole> = if is_outbound
                    && let Some(pmap) = process_map
                    && let Some((proto, is_ipv6, src_addr, src_port)) =
                        extract_outbound_endpoint(pkt)
                {
                    let mut role = if tracing {
                        match pmap.classify_outbound_with_exe(proto, is_ipv6, src_addr, src_port) {
                            Some((r, exe)) => {
                                exe_name = Some(exe);
                                Some(r)
                            }
                            None => None,
                        }
                    } else {
                        pmap.classify_outbound(proto, is_ipv6, src_addr, src_port)
                    };
                    let needs_udp_reseed = role.is_none()
                        || (role == Some(ProcessRole::Neutral)
                            && pmap.is_outbound_kernel_owned(proto, is_ipv6, src_addr, src_port));
                    if needs_udp_reseed
                        && proto == IPPROTO_UDP
                        && policy.process_policy.discord_wide_udp
                        && policy.branches.contains_key(&BranchKind::UdpDiscordVoice)
                        && now_ms.saturating_sub(last_udp_reseed_ms) >= 500
                        && let Some(parsed) = ParsedPacket::parse(pkt)
                        && parsed.dst_port >= 1024
                        && !(19294..=19344).contains(&parsed.dst_port)
                        && !(50000..=50100).contains(&parsed.dst_port)
                        && !RIOT_GAME_UDP_PORTS
                            .iter()
                            .any(|&(lo, hi)| (lo..=hi).contains(&parsed.dst_port))
                        && !matches!(parsed.dst_port, 1900 | 5353)
                    {
                        let pl = parsed.payload(pkt);
                        if is_discord_ip_discovery(pl)
                            || is_stun_packet(pl)
                            || is_dtls_client_hello(pl)
                        {
                            last_udp_reseed_ms = now_ms;
                            reseed_attempted = true;
                            let _ = pmap.seed_from_os_tables();
                            role = if tracing {
                                match pmap
                                    .classify_outbound_with_exe(proto, is_ipv6, src_addr, src_port)
                                {
                                    Some((r, exe)) => {
                                        exe_name = Some(exe);
                                        Some(r)
                                    }
                                    None => None,
                                }
                            } else {
                                pmap.classify_outbound(proto, is_ipv6, src_addr, src_port)
                            };
                            reseed_hit = role.is_some()
                                && !pmap
                                    .is_outbound_kernel_owned(proto, is_ipv6, src_addr, src_port);
                        }
                    }
                    role
                } else {
                    None
                };

                let pre_stats = if tracing { Some(stats.clone()) } else { None };
                let action = if let Some(shared_reflex) = reflex {
                    let mut guard = shared_reflex.write().unwrap_or_else(|p| p.into_inner());
                    process_packet_with_reflex(
                        pkt,
                        is_outbound,
                        now_ms,
                        &mut conntrack,
                        policy,
                        &mut stats,
                        process_role,
                        &mut guard,
                    )
                } else {
                    process_packet_with_process(
                        pkt,
                        is_outbound,
                        now_ms,
                        &mut conntrack,
                        policy,
                        &mut stats,
                        process_role,
                    )
                };

                let mut send_err_code: Option<i32> = None;
                match &action {
                    PacketAction::Pass => {
                        pass_buf.extend_from_slice(pkt);
                        pass_addrs.push(addr);
                    }
                    PacketAction::Drop => {}
                    PacketAction::Replace(crafted) => {
                        // Preserve strict FIFO wire order when Pass packets precede Replace in the same batch
                        if !pass_addrs.is_empty() {
                            if !self.send_batch(handle, &pass_buf, &pass_addrs) {
                                stats.send_errors += 1;
                                if send_err_code.is_none() {
                                    send_err_code = std::io::Error::last_os_error().raw_os_error();
                                }
                            }
                            pass_buf.clear();
                            pass_addrs.clear();
                        }
                        addr.clear_checksum_flags();
                        let mut any_send_failed = false;
                        for cp in crafted {
                            if !self.send_batch(handle, cp, std::slice::from_ref(&addr)) {
                                any_send_failed = true;
                                if send_err_code.is_none() {
                                    send_err_code = std::io::Error::last_os_error().raw_os_error();
                                }
                                break;
                            }
                        }
                        if any_send_failed {
                            stats.send_errors += 1;
                            // Fail-open: re-inject original unmodified packet so connection is not blackholed.
                            let _ = self.send_batch(handle, pkt, std::slice::from_ref(&raw_addr));
                        }
                    }
                }
                if let Some(t) = trace
                    && let Some(ref pre) = pre_stats
                {
                    t.record_packet(&PacketTraceInput {
                        raw: pkt,
                        is_outbound,
                        if_idx: addr.if_idx(),
                        process_role,
                        exe_name: exe_name.as_deref(),
                        action: &action,
                        pre_stats: pre,
                        post_stats: &stats,
                        send_err: send_err_code,
                        reseed_attempted,
                        reseed_hit,
                        policy,
                    });
                }
            }

            if !pass_addrs.is_empty() && !self.send_batch(handle, &pass_buf, &pass_addrs) {
                stats.send_errors += 1;
            }
            if let Some(counters) = live_stats {
                counters.sync_from(&stats);
            }
        }

        if let Some(counters) = live_stats {
            counters.sync_from(&stats);
        }

        Ok(stats)
    }

    fn send_batch(&self, handle: isize, buf: &[u8], addrs: &[WinDivertAddress]) -> bool {
        if addrs.is_empty() || buf.is_empty() {
            return true;
        }
        let mut sent: u32 = 0;
        let ok = unsafe {
            (self.send_ex)(
                handle,
                buf.as_ptr() as *const c_void,
                buf.len() as u32,
                &mut sent,
                0,
                addrs.as_ptr(),
                std::mem::size_of_val(addrs) as u32,
                null_mut(),
            )
        };
        ok != 0
    }

    pub fn shutdown_and_close(&self, handle: isize) {
        unsafe {
            let _ = (self.shutdown)(handle, WINDIVERT_SHUTDOWN_BOTH);
            let _ = (self.close)(handle);
        }
    }
}

#[cfg(windows)]
impl Drop for WinDivertApi {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::FreeLibrary;
        if !self.module.is_null() {
            unsafe {
                let _ = FreeLibrary(self.module);
            }
        }
    }
}

/// RAII handle guard ensuring `WinDivertShutdown` + `WinDivertClose` even on early return.
#[cfg(windows)]
pub struct EngineSession {
    api: Arc<WinDivertApi>,
    handle: isize,
}

#[cfg(windows)]
impl EngineSession {
    pub fn open(api: Arc<WinDivertApi>, filter: &str, priority: i16) -> Result<Self> {
        let handle = api.open_network(filter, priority)?;
        Ok(Self { api, handle })
    }

    pub fn handle(&self) -> isize {
        self.handle
    }

    pub fn shutdown(&self) {
        unsafe {
            let _ = (self.api.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }
}

#[cfg(windows)]
impl Drop for EngineSession {
    fn drop(&mut self) {
        self.api.shutdown_and_close(self.handle);
    }
}

/// RAII handle guard for a `WINDIVERT_LAYER_SOCKET` (`SNIFF | RECV_ONLY`) tracker session.
#[cfg(windows)]
pub struct SocketTrackerSession {
    api: Arc<WinDivertApi>,
    handle: isize,
}

#[cfg(windows)]
impl SocketTrackerSession {
    pub fn open(api: Arc<WinDivertApi>, filter: &str, priority: i16) -> Result<Self> {
        let handle = api.open_socket_tracker(filter, priority)?;
        Ok(Self { api, handle })
    }

    pub fn handle(&self) -> isize {
        self.handle
    }

    pub fn shutdown(&self) {
        unsafe {
            let _ = (self.api.shutdown)(self.handle, WINDIVERT_SHUTDOWN_BOTH);
        }
    }

    /// Pumps `WINDIVERT_LAYER_SOCKET` events into `process_map` until `stop` becomes true
    /// or `WinDivertShutdown` aborts the handle. Returns total socket events processed.
    pub fn pump_until_stopped(
        &self,
        stop: &AtomicBool,
        process_map: &ProcessSocketMap,
    ) -> Result<u64> {
        const ERROR_NO_DATA: i32 = 232;
        const ERROR_OPERATION_ABORTED: i32 = 995;
        const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
        const ERROR_IO_PENDING: i32 = 997;

        let mut addrs = [WinDivertAddress::default(); BATCH_CAP];
        let mut total_events = 0u64;
        let mut consecutive_transient = 0u32;

        while !stop.load(Ordering::Acquire) {
            let mut addr_len: u32 = (BATCH_CAP * size_of::<WinDivertAddress>()) as u32;
            let ok = unsafe {
                (self.api.recv_ex)(
                    self.handle,
                    null_mut(),
                    0,
                    null_mut(),
                    0,
                    addrs.as_mut_ptr(),
                    &mut addr_len,
                    null_mut(),
                )
            };
            if ok == 0 {
                let os_err = std::io::Error::last_os_error();
                let raw = os_err.raw_os_error();
                if stop.load(Ordering::Acquire)
                    || matches!(raw, Some(ERROR_NO_DATA) | Some(ERROR_OPERATION_ABORTED))
                {
                    break;
                }
                if matches!(
                    raw,
                    Some(ERROR_INSUFFICIENT_BUFFER) | Some(ERROR_IO_PENDING)
                ) {
                    consecutive_transient += 1;
                    if consecutive_transient > 8 {
                        bail!("SocketTrackerSession WinDivertRecvEx exceeded retries: {os_err}");
                    }
                    let delay_ms = (5u64 << (consecutive_transient - 1)).min(100);
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    continue;
                }
                bail!("SocketTrackerSession WinDivertRecvEx failed fatally: {os_err}");
            }
            consecutive_transient = 0;

            let ev_count = (addr_len as usize) / size_of::<WinDivertAddress>();
            for addr in addrs.iter().take(ev_count) {
                if let Some(ev) = addr.parse_socket_event() {
                    process_map.upsert_socket(&ev);
                    total_events += 1;
                }
            }
        }

        Ok(total_events)
    }

    /// Spawns a background thread pumping socket events into `process_map`.
    pub fn spawn_background(
        self: Arc<Self>,
        stop: Arc<AtomicBool>,
        process_map: Arc<ProcessSocketMap>,
    ) -> std::thread::JoinHandle<Result<u64>> {
        std::thread::spawn(move || self.pump_until_stopped(&stop, &process_map))
    }
}

#[cfg(windows)]
impl Drop for SocketTrackerSession {
    fn drop(&mut self) {
        self.api.shutdown_and_close(self.handle);
    }
}

/// Zero-allocation extraction of `(proto, is_ipv6, src_ip_bytes, src_port)` for outbound
/// IPv4/IPv6 TCP/UDP packets.
#[cfg(any(windows, test))]
fn extract_outbound_endpoint(buf: &[u8]) -> Option<(u8, bool, &[u8], u16)> {
    let first = *buf.first()?;
    match first >> 4 {
        4 if buf.len() >= 20 => {
            let ihl = ((first & 0x0f) as usize) * 4;
            if ihl < 20 || buf.len() < ihl + 4 {
                return None;
            }
            let proto = buf[9];
            if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
                return None;
            }
            let src_ip = &buf[12..16];
            let src_port = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
            Some((proto, false, src_ip, src_port))
        }
        6 if buf.len() >= 44 => {
            let mut proto = buf[6];
            let src_ip = &buf[8..24];
            let mut off = 40usize;
            for _ in 0..8 {
                if matches!(proto, 0 | 43 | 60) && off + 2 <= buf.len() {
                    let next = buf[off];
                    let ext_len = ((buf[off + 1] as usize) + 1) * 8;
                    if off + ext_len > buf.len() {
                        return None;
                    }
                    proto = next;
                    off += ext_len;
                } else {
                    break;
                }
            }
            if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) || buf.len() < off + 4 {
                return None;
            }
            let src_port = u16::from_be_bytes([buf[off], buf[off + 1]]);
            Some((proto, true, src_ip, src_port))
        }
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn packet_wire_len(buf: &[u8]) -> Option<usize> {
    let first = *buf.first()?;
    match first >> 4 {
        4 if buf.len() >= 20 => {
            let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            if total < 20 || total > buf.len() {
                None
            } else {
                Some(total)
            }
        }
        6 if buf.len() >= 40 => {
            let plen = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            if plen == 0 || 40 + plen > buf.len() {
                None
            } else {
                Some(40 + plen)
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_filter_excludes_riot_ports(f: &str) {
        let mut ranges: Vec<(u16, u16)> = Vec::new();
        for part in f.split("udp.DstPort == ").skip(1) {
            let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            let p: u16 = digits.parse().unwrap();
            ranges.push((p, p));
        }
        for part in f.split("udp.DstPort >= ").skip(1) {
            let lo_s: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
            let lo: u16 = lo_s.parse().unwrap();
            let hi = part
                .split("udp.DstPort <= ")
                .nth(1)
                .map(|s| {
                    s.chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect::<String>()
                })
                .unwrap()
                .parse::<u16>()
                .unwrap();
            ranges.push((lo, hi));
        }
        assert!(!ranges.is_empty());
        for &(r_lo, r_hi) in RIOT_GAME_UDP_PORTS {
            for &(u_lo, u_hi) in &ranges {
                let overlaps = u_lo <= r_hi && r_lo <= u_hi;
                assert!(
                    !overlaps,
                    "UDP filter range {u_lo}..={u_hi} overlaps Riot range {r_lo}..={r_hi} in {f}"
                );
            }
        }
    }

    #[test]
    fn test_packet_wire_len_rejects_lso_zero_and_truncated() {
        let mut ipv4_ok = vec![0u8; 40];
        ipv4_ok[0] = 0x45;
        ipv4_ok[2..4].copy_from_slice(&40u16.to_be_bytes());
        assert_eq!(packet_wire_len(&ipv4_ok), Some(40));

        // LSO / TSO offloaded IPv4 packet has total_len == 0
        let mut ipv4_lso = vec![0u8; 64];
        ipv4_lso[0] = 0x45;
        assert_eq!(packet_wire_len(&ipv4_lso), None);

        // Truncated IPv4 total_len < 20
        ipv4_lso[2..4].copy_from_slice(&12u16.to_be_bytes());
        assert_eq!(packet_wire_len(&ipv4_lso), None);

        // Valid IPv6 vs LSO/jumbogram IPv6 plen == 0
        let mut ipv6 = vec![0u8; 60];
        ipv6[0] = 0x60;
        assert_eq!(packet_wire_len(&ipv6), None);
        ipv6[4..6].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(packet_wire_len(&ipv6), Some(60));
    }

    #[test]
    fn test_verify_windivert_integrity_rejects_tampered_binaries() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "zerodpi_wd_integrity_{}_{}",
            std::process::id(),
            nonce
        ));
        fs::create_dir_all(&dir).unwrap();
        let dll = dir.join("WinDivert.dll");
        let sys = dir.join("WinDivert64.sys");
        fs::write(&dll, b"fake dll bytes").unwrap();
        fs::write(&sys, b"fake sys bytes").unwrap();

        assert!(verify_windivert_integrity(&dll).is_err());
        assert!(WinDivertApi::load(&dll).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_filter_excludes_riot_game_udp_ports_and_virtual_names() {
        assert!(is_virtual_adapter_name("Wintun Userspace Tunnel"));
        assert!(is_virtual_adapter_name("happ-tun0"));
        assert!(is_virtual_adapter_name("WireGuard Tunnel"));
        assert!(!is_virtual_adapter_name(
            "Intel(R) Ethernet Controller I225-V"
        ));

        for enable_voice in [false, true] {
            let f_none = build_safe_filter(None, enable_voice);
            let f_idx = build_safe_filter(Some(7), enable_voice);
            for f in [&f_none, &f_idx] {
                assert!(f.contains("!loopback"));
                assert_eq!(f.contains("19294"), enable_voice);
                assert_eq!(f.contains("50000"), enable_voice);
                assert_filter_excludes_riot_ports(f);
            }
        }
    }

    #[test]
    fn test_process_mode_filter_wide_udp_excludes_riot_and_socket_filter() {
        for wide_udp in [false, true] {
            let f_none = build_safe_filter_with_process_mode(None, wide_udp);
            let f_idx = build_safe_filter_with_process_mode(Some(12), wide_udp);
            for f in [&f_none, &f_idx] {
                assert!(f.contains("!loopback"));
                assert_filter_excludes_riot_ports(f);
                if wide_udp {
                    assert!(f.contains("udp.DstPort >= 1024 and udp.DstPort <= 4999"));
                    assert!(f.contains("udp.DstPort >= 5501 and udp.DstPort <= 6999"));
                    assert!(f.contains("udp.DstPort >= 8501 and udp.DstPort <= 65535"));
                    assert!(!f.contains("udp.DstPort == 53 "));
                }
            }
        }

        let sock_f = build_socket_tracker_filter(Some(12));
        assert!(sock_f.contains("!loopback"));
        assert!(sock_f.contains("protocol == 6"));
        assert!(sock_f.contains("protocol == 17"));
        assert!(!sock_f.contains("socket."));
        assert!(!sock_f.contains("ifIdx"));
    }

    #[cfg(windows)]
    #[test]
    fn test_socket_tracker_filter_compiles_with_real_windivert_if_present() {
        let mut candidates = vec![
            PathBuf::from(r"C:\Fix1\zapret-discord-youtube-1.10.2\bin\WinDivert.dll"),
            PathBuf::from(r"bin\WinDivert.dll"),
        ];
        if let Ok(pf) = std::env::var("ProgramFiles")
            && !pf.trim().is_empty()
        {
            candidates.push(
                PathBuf::from(pf.trim())
                    .join("ZeroDPI")
                    .join("bin")
                    .join("WinDivert.dll"),
            );
        }
        let Some(dll) = candidates.into_iter().find(|p| p.is_file()) else {
            return;
        };
        let Ok(api) = WinDivertApi::load(&dll) else {
            return;
        };
        let sock_f = build_socket_tracker_filter(None);
        api.compile_filter_dry_run_layer(&sock_f, WINDIVERT_LAYER_SOCKET)
            .expect("WINDIVERT_LAYER_SOCKET filter must compile cleanly against WinDivert.dll");
    }

    #[test]
    fn test_windivert_data_socket_abi_roundtrip_v4_and_v6() {
        let mut local_v4 = [0u8; 16];
        local_v4[..4].copy_from_slice(&[192, 168, 1, 25]);
        let mut remote_v4 = [0u8; 16];
        remote_v4[..4].copy_from_slice(&[162, 159, 130, 234]);

        let ev4 = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CONNECT,
            endpoint_id: 0x1122_3344_5566_7788,
            parent_endpoint_id: 0x99AA_BBCC_DDEE_FF00,
            pid: 4242,
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: local_v4,
            remote_addr: remote_v4,
            local_port: 54321,
            remote_port: 50001,
        };
        let addr4 = WinDivertAddress::from_socket_event(&ev4);
        assert_eq!(addr4.layer(), WINDIVERT_LAYER_SOCKET as u8);
        assert_eq!(addr4.event(), WINDIVERT_EVENT_SOCKET_CONNECT);
        assert!(!addr4.is_ipv6());
        assert_eq!(addr4.parse_socket_event(), Some(ev4));

        let ev6 = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_BIND,
            endpoint_id: 77,
            parent_endpoint_id: 0,
            pid: 9999,
            is_ipv6: true,
            proto: IPPROTO_TCP,
            local_addr: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
            remote_addr: [0u8; 16],
            local_port: 60123,
            remote_port: 443,
        };
        let addr6 = WinDivertAddress::from_socket_event(&ev6);
        assert!(addr6.is_ipv6());
        assert_eq!(addr6.parse_socket_event(), Some(ev6));

        // Non-socket layer returns None
        let net_addr = WinDivertAddress::default();
        assert_eq!(net_addr.parse_socket_event(), None);
    }

    #[test]
    fn test_ipv6_packet_wire_len_and_outbound_endpoint() {
        let src_v6: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst_v6: [u8; 16] = [
            0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x68, 0x10, 0x84, 0xe5,
        ];

        // 1. Standard IPv6 TCP packet (40B base + 20B TCP)
        let mut tcp_v6 = vec![0u8; 60];
        tcp_v6[0] = 0x60;
        tcp_v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        tcp_v6[6] = IPPROTO_TCP;
        tcp_v6[7] = 64;
        tcp_v6[8..24].copy_from_slice(&src_v6);
        tcp_v6[24..40].copy_from_slice(&dst_v6);
        tcp_v6[40..42].copy_from_slice(&51234u16.to_be_bytes());
        tcp_v6[42..44].copy_from_slice(&443u16.to_be_bytes());

        assert_eq!(packet_wire_len(&tcp_v6), Some(60));
        assert_eq!(
            extract_outbound_endpoint(&tcp_v6),
            Some((IPPROTO_TCP, true, &src_v6[..], 51234))
        );

        // 2. IPv6 TCP packet with 8-byte Hop-by-Hop header (40B base + 8B HopOpts + 20B TCP)
        let mut hop_v6 = vec![0u8; 68];
        hop_v6[0] = 0x60;
        hop_v6[4..6].copy_from_slice(&28u16.to_be_bytes());
        hop_v6[6] = 0; // IPPROTO_HOPOPTS
        hop_v6[7] = 5;
        hop_v6[8..24].copy_from_slice(&src_v6);
        hop_v6[24..40].copy_from_slice(&dst_v6);
        hop_v6[40..48].copy_from_slice(&[IPPROTO_TCP, 0, 0x01, 0x04, 0, 0, 0, 0]);
        hop_v6[48..50].copy_from_slice(&54321u16.to_be_bytes());
        hop_v6[50..52].copy_from_slice(&443u16.to_be_bytes());

        assert_eq!(packet_wire_len(&hop_v6), Some(68));
        assert_eq!(
            extract_outbound_endpoint(&hop_v6),
            Some((IPPROTO_TCP, true, &src_v6[..], 54321))
        );

        // 3. IPv6 UDP packet (40B base + 12B UDP)
        let mut udp_v6 = vec![0u8; 52];
        udp_v6[0] = 0x60;
        udp_v6[4..6].copy_from_slice(&12u16.to_be_bytes());
        udp_v6[6] = IPPROTO_UDP;
        udp_v6[8..24].copy_from_slice(&src_v6);
        udp_v6[24..40].copy_from_slice(&dst_v6);
        udp_v6[40..42].copy_from_slice(&60000u16.to_be_bytes());
        udp_v6[42..44].copy_from_slice(&443u16.to_be_bytes());

        assert_eq!(packet_wire_len(&udp_v6), Some(52));
        assert_eq!(
            extract_outbound_endpoint(&udp_v6),
            Some((IPPROTO_UDP, true, &src_v6[..], 60000))
        );

        // 4. Non-TCP/UDP next header (e.g. ICMPv6 = 58) is ignored
        let mut icmp_v6 = vec![0u8; 56];
        icmp_v6[0] = 0x60;
        icmp_v6[4..6].copy_from_slice(&16u16.to_be_bytes());
        icmp_v6[6] = 58;
        assert_eq!(extract_outbound_endpoint(&icmp_v6), None);
    }

    #[test]
    fn test_ndis_filter_subinterface_detection() {
        assert!(is_ndis_filter_subinterface(
            "Intel(R) Wi-Fi 7 BE200 320MHz-WFP Native MAC Layer LightWeight Filter-0000"
        ));
        assert!(is_ndis_filter_subinterface(
            "Famatech Radmin VPN Ethernet Adapter-QoS Packet Scheduler-0000"
        ));
        assert!(is_ndis_filter_subinterface(
            "Hyper-V Virtual Ethernet Adapter-WFP 802.3 MAC Layer LightWeight Filter-0000"
        ));
        assert!(is_ndis_filter_subinterface("WAN Miniport (IP)"));
        assert!(is_ndis_filter_subinterface(
            "WAN Miniport (IP)-WFP Native MAC Layer LightWeight Filter-0000"
        ));
        assert!(is_ndis_filter_subinterface(
            "Microsoft Wi-Fi Direct Virtual Adapter-Native WiFi Filter Driver-0000"
        ));
        assert!(is_ndis_filter_subinterface(
            "Realtek 8821CE Wireless LAN 802.11ac PCI-E NIC-Npcap Packet Driver (NPCAP)-0000"
        ));
        assert!(is_ndis_filter_subinterface(
            "Realtek 8821CE Wireless LAN 802.11ac PCI-E NIC-Virtual WiFi Filter Driver-0000"
        ));

        assert!(!is_ndis_filter_subinterface(
            "Intel(R) Wi-Fi 7 BE200 320MHz"
        ));
        assert!(!is_ndis_filter_subinterface(
            "Famatech Radmin VPN Ethernet Adapter"
        ));
        assert!(!is_ndis_filter_subinterface(
            "Hyper-V Virtual Ethernet Adapter"
        ));
    }
}
