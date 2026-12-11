//! Dynamic WinDivert 2.2.2 FFI loader, kernel filter builder (`ifIdx`-isolated),
//! and batched `WinDivertRecvEx` / `WinDivertSendEx` packet loop with 0-ms `PolicyHotSwap`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::fs::{self, File};
use std::io::Read;
use std::mem::{size_of, zeroed};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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

use crate::conntrack::ConntrackTable;
use crate::desync::{DesyncStats, PacketAction, process_packet};
use crate::policy::{LocalPolicyCache, PolicyHotSwap};

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;
pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

pub const BATCH_CAP: usize = 32;
pub const RECV_BUF_BYTES: usize = 128 * 1024;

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
    pub fn is_outbound(&self) -> bool {
        (self.flags & (1 << 17)) != 0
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
        if is_virtual_adapter_name(&descr) {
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
    let inbound_tcp_ctrl = "((tcp.SrcPort == 80 or tcp.SrcPort == 443 or tcp.SrcPort == 2053 or tcp.SrcPort == 2083 or tcp.SrcPort == 2087 or tcp.SrcPort == 2096 or tcp.SrcPort == 8443) and ((tcp.Syn and tcp.Ack) or tcp.Rst))";

    let traffic =
        format!("(outbound and ({tcp_ports} or {udp_ports})) or (inbound and {inbound_tcp_ctrl})");

    match phys_if_index {
        Some(idx) => format!("!loopback and ifIdx == {idx} and ({traffic})"),
        None => format!("!loopback and ({traffic})"),
    }
}

type FnWinDivertOpen = unsafe extern "system" fn(*const c_char, u32, i16, u64) -> isize;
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
type FnWinDivertClose = unsafe extern "system" fn(isize) -> i32;
type FnWinDivertShutdown = unsafe extern "system" fn(isize, u32) -> i32;
type FnWinDivertSetParam = unsafe extern "system" fn(isize, u32, u64) -> i32;
type FnWinDivertHelperCompileFilter = unsafe extern "system" fn(
    *const c_char,
    u32,
    *mut c_char,
    u32,
    *mut *const c_char,
    *mut u32,
) -> i32;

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
            })
        }
    }

    /// Validates a WinDivert filter string through the real DLL compiler without opening a kernel driver handle.
    pub fn compile_filter_dry_run(&self, filter: &str) -> Result<()> {
        let c_filter = CString::new(filter).context("filter contains NUL byte")?;
        let mut err_ptr: *const c_char = null();
        let mut err_pos: u32 = 0;

        let ok = unsafe {
            (self.compile_filter)(
                c_filter.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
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
            bail!("WinDivertHelperCompileFilter failed at pos {err_pos}: {msg}");
        }
        Ok(())
    }

    pub fn open_network(&self, filter: &str, priority: i16) -> Result<isize> {
        let c_filter = CString::new(filter).context("filter contains NUL byte")?;
        let handle =
            unsafe { (self.open)(c_filter.as_ptr(), WINDIVERT_LAYER_NETWORK, priority, 0) };
        if handle == -1 {
            let err = std::io::Error::last_os_error();
            bail!("WinDivertOpen failed: {err}");
        }
        unsafe {
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_LENGTH, 4096);
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_TIME, 2000);
            let _ = (self.set_param)(handle, WINDIVERT_PARAM_QUEUE_SIZE, 4 * 1024 * 1024);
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

            for &raw_addr in addrs.iter().take(pkt_count) {
                if offset >= total_bytes {
                    break;
                }
                let rem = &recv_buf[offset..total_bytes];
                let Some(pkt_len) = packet_wire_len(rem) else {
                    if pkt_count == 1 {
                        // Likely LSO/TSO jumbo segment: pass untouched without splitting.
                        pass_buf.extend_from_slice(rem);
                        pass_addrs.push(raw_addr);
                    }
                    break;
                };
                let pkt = &recv_buf[offset..offset + pkt_len];
                offset += pkt_len;

                let mut addr = raw_addr;
                match process_packet(
                    pkt,
                    addr.is_outbound(),
                    now_ms,
                    &mut conntrack,
                    policy,
                    &mut stats,
                ) {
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
                            }
                            pass_buf.clear();
                            pass_addrs.clear();
                        }
                        addr.clear_checksum_flags();
                        let mut any_send_failed = false;
                        for cp in &crafted {
                            if !self.send_batch(handle, cp, std::slice::from_ref(&addr)) {
                                any_send_failed = true;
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
            }

            if !pass_addrs.is_empty() && !self.send_batch(handle, &pass_buf, &pass_addrs) {
                stats.send_errors += 1;
            }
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

                // Extract UDP ranges/singles from filter and verify zero overlap with RIOT_GAME_UDP_PORTS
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
        }
    }
}
