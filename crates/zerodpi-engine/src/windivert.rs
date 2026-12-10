//! Dynamic WinDivert 2.2.2 FFI loader, kernel filter builder (`ifIdx`-isolated),
//! and batched `WinDivertRecvEx` / `WinDivertSendEx` packet loop with 0-ms `PolicyHotSwap`.

use std::ffi::{CStr, CString, c_char, c_void};
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use anyhow::{Context, Result, bail};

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

    let traffic = format!(
        "(outbound and ({tcp_ports} or {udp_ports})) or (inbound and {inbound_tcp_ctrl})"
    );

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
        use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

        let wide: Vec<u16> = dll_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if module.is_null() {
            let err = std::io::Error::last_os_error();
            bail!("LoadLibraryW({}) failed: {err}", dll_path.display());
        }

        unsafe fn load_sym<T>(
            module: windows_sys::Win32::Foundation::HMODULE,
            name: &[u8],
        ) -> Result<T> {
            let proc = unsafe { GetProcAddress(module, name.as_ptr()) }
                .with_context(|| format!("missing WinDivert symbol {:?}", CStr::from_bytes_with_nul(name)))?;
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
        let handle = unsafe { (self.open)(c_filter.as_ptr(), WINDIVERT_LAYER_NETWORK, priority, 0) };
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

    /// Runs a batched WinDivertRecvEx / WinDivertSendEx loop until `stop` becomes true.
    pub fn run_loop(
        &self,
        handle: isize,
        stop: &AtomicBool,
        hot_swap: &PolicyHotSwap,
    ) -> DesyncStats {
        let mut recv_buf = vec![0u8; RECV_BUF_BYTES];
        let mut addrs = [WinDivertAddress::default(); BATCH_CAP];
        let mut conntrack = ConntrackTable::new();
        let mut stats = DesyncStats::default();
        let mut cache = LocalPolicyCache::new(hot_swap);
        let started = Instant::now();

        let mut pass_buf = Vec::with_capacity(RECV_BUF_BYTES);
        let mut pass_addrs = Vec::with_capacity(BATCH_CAP);

        while !stop.load(Ordering::Relaxed) {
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
                break;
            }

            let pkt_count = (addr_len as usize) / size_of::<WinDivertAddress>();
            let now_ms = started.elapsed().as_millis() as u64;
            let policy = cache.get(hot_swap);

            let mut offset = 0usize;
            let total_bytes = read_len as usize;
            pass_buf.clear();
            pass_addrs.clear();

            for idx in 0..pkt_count {
                if offset >= total_bytes {
                    break;
                }
                let pkt_len = packet_wire_len(&recv_buf[offset..total_bytes]).unwrap_or(total_bytes - offset);
                let pkt = &recv_buf[offset..offset + pkt_len];
                offset += pkt_len;

                let mut addr = addrs[idx];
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
                            let mut sent: u32 = 0;
                            unsafe {
                                let _ = (self.send_ex)(
                                    handle,
                                    pass_buf.as_ptr() as *const c_void,
                                    pass_buf.len() as u32,
                                    &mut sent,
                                    0,
                                    pass_addrs.as_ptr(),
                                    (pass_addrs.len() * size_of::<WinDivertAddress>()) as u32,
                                    null_mut(),
                                );
                            }
                            pass_buf.clear();
                            pass_addrs.clear();
                        }
                        addr.clear_checksum_flags();
                        for cp in crafted {
                            let mut sent: u32 = 0;
                            unsafe {
                                let _ = (self.send_ex)(
                                    handle,
                                    cp.as_ptr() as *const c_void,
                                    cp.len() as u32,
                                    &mut sent,
                                    0,
                                    &addr,
                                    size_of::<WinDivertAddress>() as u32,
                                    null_mut(),
                                );
                            }
                        }
                    }
                }
            }

            if !pass_addrs.is_empty() {
                let mut sent: u32 = 0;
                unsafe {
                    let _ = (self.send_ex)(
                        handle,
                        pass_buf.as_ptr() as *const c_void,
                        pass_buf.len() as u32,
                        &mut sent,
                        0,
                        pass_addrs.as_ptr(),
                        (pass_addrs.len() * size_of::<WinDivertAddress>()) as u32,
                        null_mut(),
                    );
                }
            }
        }

        stats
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
        4 if buf.len() >= 20 => Some((u16::from_be_bytes([buf[2], buf[3]]) as usize).min(buf.len())),
        6 if buf.len() >= 40 => {
            let plen = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            Some((40 + plen).min(buf.len()))
        }
        _ => None,
    }
}
