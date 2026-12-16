//! Windows Named Pipe IPC server & client (`\\.\pipe\zerodpi_ctl`) for live service telemetry
//! and zero-restart policy/list hot-reload.

use std::ffi::{OsStr, c_void};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::PSECURITY_DESCRIPTOR;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use zerodpi_core::current_memory_stats;
use zerodpi_engine::DesyncStats;

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\zerodpi_ctl";
pub const STATUS_PIPE_NAME: &str = r"\\.\pipe\zerodpi_status";
pub const MAX_IPC_REQUEST_BYTES: usize = 16 * 1024;
pub const MAX_IPC_RESPONSE_BYTES: usize = 64 * 1024;

const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_BYTE: u32 = 0x0000_0000;
const PIPE_READMODE_BYTE: u32 = 0x0000_0000;
const PIPE_WAIT: u32 = 0x0000_0000;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;
const PIPE_UNLIMITED_INSTANCES: u32 = 255;

const SDDL_REVISION_1: u32 = 1;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 3;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

#[allow(dead_code)]
const ERROR_FILE_NOT_FOUND: u32 = 2;
#[allow(dead_code)]
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_BROKEN_PIPE: u32 = 109;
#[allow(dead_code)]
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_NO_DATA: u32 = 232;
const ERROR_PIPE_CONNECTED: u32 = 535;

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: PSECURITY_DESCRIPTOR,
    b_inherit_handle: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    dw_low_date_time: u32,
    dw_high_date_time: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        string_sd_revision: u32,
        sd: *mut PSECURITY_DESCRIPTOR,
        sd_size: *mut u32,
    ) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *const SecurityAttributes,
    ) -> HANDLE;
    fn ConnectNamedPipe(h_named_pipe: HANDLE, lp_overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: HANDLE) -> i32;
    fn FlushFileBuffers(h_file: HANDLE) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: HANDLE,
    ) -> HANDLE;
    #[allow(dead_code)]
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    fn ReadFile(
        h_file: HANDLE,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        h_file: HANDLE,
        lp_buffer: *const c_void,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn PeekNamedPipe(
        h_named_pipe: HANDLE,
        lp_buffer: *mut c_void,
        n_buffer_size: u32,
        lp_bytes_read: *mut u32,
        lp_total_bytes_avail: *mut u32,
        lp_bytes_left_this_message: *mut u32,
    ) -> i32;
    fn GetProcessTimes(
        h_process: HANDLE,
        lp_creation_time: *mut FileTime,
        lp_exit_time: *mut FileTime,
        lp_kernel_time: *mut FileTime,
        lp_user_time: *mut FileTime,
    ) -> i32;
}

struct LocalAllocGuard(PSECURITY_DESCRIPTOR);
impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

struct HandleGuard(HANDLE);
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct SendHandle(HANDLE);
unsafe impl Send for SendHandle {}
impl SendHandle {
    fn into_raw(mut self) -> HANDLE {
        let h = self.0;
        self.0 = INVALID_HANDLE_VALUE;
        h
    }
}
impl Drop for SendHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct ExitSignalGuard(Arc<AtomicBool>);
impl Drop for ExitSignalGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeSecurityMode {
    AdminOnly,
    AuthenticatedLocal,
    #[allow(dead_code)]
    CurrentOwnerForTests,
}

/// Returns the Win32 SDDL DACL string enforcing the requested pipe access policy.
pub fn sddl_for_pipe_mode(mode: PipeSecurityMode) -> &'static str {
    match mode {
        PipeSecurityMode::AdminOnly => "D:P(A;;GA;;;SY)(A;;GA;;;BA)",
        PipeSecurityMode::AuthenticatedLocal => "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)",
        PipeSecurityMode::CurrentOwnerForTests => "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcTgDcStats {
    pub dc: u8,
    pub ok: u64,
    pub err: u64,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStats,
    ReloadLists,
    GetStatus,
    AddUserDomain {
        domain: String,
        #[serde(default)]
        exclude: bool,
    },
    RemoveUserDomain {
        domain: String,
        #[serde(default)]
        exclude: bool,
    },
    SetTrace {
        enabled: bool,
        #[serde(default)]
        duration_secs: u32,
    },
    GetTraceStatus,
    DumpTrace,
    GetTgProxyStatus,
    SetTgProxy {
        enabled: bool,
        #[serde(default)]
        update_relay: bool,
        #[serde(default)]
        relay_url: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveServiceStats {
    pub pid: u32,
    pub uptime_secs: u64,
    pub strategy_name: String,
    pub genome_hash: String,
    pub policy_generation: u64,
    pub memory_rss_mb: f64,
    pub memory_private_mb: f64,
    pub cpu_percent: f32,
    pub stats: DesyncStats,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Pong {
        version: String,
        pid: u32,
    },
    Stats(LiveServiceStats),
    Reloaded {
        strategy_name: String,
        genome_hash: String,
        generation: u64,
        reloaded_at_unix: i64,
    },
    Status {
        running: bool,
        mode: String,
        strategy_name: String,
        genome_hash: String,
        uptime_secs: u64,
    },
    DomainUpdated {
        domain: String,
        exclude: bool,
        changed: bool,
        generation: u64,
    },
    TraceStatus {
        enabled: bool,
        remaining_secs: u64,
        captured: u64,
        dropped: u64,
        #[serde(default)]
        trace_file: Option<String>,
        #[serde(default)]
        tail: Vec<String>,
    },
    TgProxyStatus {
        enabled: bool,
        running: bool,
        port_busy: bool,
        addr: String,
        #[serde(default)]
        relay_url: Option<String>,
        active_connections: u64,
        tg_ws_tunneled: u64,
        mtproto_tunneled: u64,
        ws_errors: u64,
        #[serde(default)]
        dc_stats: Vec<IpcTgDcStats>,
        #[serde(default)]
        last_error: Option<String>,
    },
    Error {
        message: String,
    },
}

struct CpuSamplerState {
    last_wall: Instant,
    last_cpu_100ns: u64,
}

/// Samples current process CPU utilization using Win32 `GetProcessTimes`, normalized across
/// logical CPUs and clamped to `0.0..=100.0`.
pub struct CpuPercentSampler {
    logical_cpus: f64,
    state: Mutex<CpuSamplerState>,
}

impl Default for CpuPercentSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuPercentSampler {
    pub fn new() -> Self {
        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .max(1) as f64;
        Self {
            logical_cpus,
            state: Mutex::new(CpuSamplerState {
                last_wall: Instant::now(),
                last_cpu_100ns: query_process_cpu_100ns(),
            }),
        }
    }

    pub fn sample(&self) -> f32 {
        let now = Instant::now();
        let cur_cpu = query_process_cpu_100ns();
        let Ok(mut guard) = self.state.lock() else {
            return 0.0;
        };
        let wall_100ns = now.duration_since(guard.last_wall).as_nanos() as f64 / 100.0;
        let delta_cpu = cur_cpu.saturating_sub(guard.last_cpu_100ns) as f64;
        guard.last_wall = now;
        guard.last_cpu_100ns = cur_cpu;

        if wall_100ns <= 0.0 {
            return 0.0;
        }
        let pct = (delta_cpu / (wall_100ns * self.logical_cpus)) * 100.0;
        if !pct.is_finite() {
            0.0
        } else {
            (pct as f32).clamp(0.0, 100.0)
        }
    }
}

fn filetime_to_u64(ft: FileTime) -> u64 {
    (u64::from(ft.dw_high_date_time) << 32) | u64::from(ft.dw_low_date_time)
}

fn query_process_cpu_100ns() -> u64 {
    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return 0;
    }
    filetime_to_u64(kernel).saturating_add(filetime_to_u64(user))
}

/// Returns `(memory_rss_mb, memory_private_mb)` for the current process.
pub fn current_process_memory_mb() -> (f64, f64) {
    const MIB: f64 = 1024.0 * 1024.0;
    let mut pmc = ProcessMemoryCountersEx {
        cb: size_of::<ProcessMemoryCountersEx>() as u32,
        ..Default::default()
    };
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            GetCurrentProcess(),
            (&raw mut pmc).cast::<PROCESS_MEMORY_COUNTERS>(),
            pmc.cb,
        )
    };
    if ok != 0 {
        return (
            pmc.working_set_size as f64 / MIB,
            pmc.private_usage as f64 / MIB,
        );
    }
    (current_memory_stats().working_set_mb(), 0.0)
}

fn create_pipe_instance(
    pipe_name: &str,
    mode: PipeSecurityMode,
    first_instance: bool,
) -> Result<HANDLE> {
    let wide_sddl = to_wide(sddl_for_pipe_mode(mode));
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        bail!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _sd_guard = LocalAllocGuard(sd);

    let sa = SecurityAttributes {
        n_length: size_of::<SecurityAttributes>() as u32,
        lp_security_descriptor: sd,
        b_inherit_handle: 0,
    };

    let wide_name = to_wide(pipe_name);
    let open_mode = if first_instance {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    };
    let handle = unsafe {
        CreateNamedPipeW(
            wide_name.as_ptr(),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            5_000,
            &sa,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        bail!(
            "CreateNamedPipeW({pipe_name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(handle)
}

fn read_bounded_line(handle: HANDLE, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    read_bounded_line_with_stop(handle, max_bytes, None, None)
}

fn read_bounded_line_with_stop(
    handle: HANDLE,
    max_bytes: usize,
    stop: Option<&AtomicBool>,
    idle_timeout: Option<Duration>,
) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let started = Instant::now();

    loop {
        if let Some(flag) = stop
            && flag.load(Ordering::Acquire)
        {
            return Ok(None);
        }

        if idle_timeout.is_some() || stop.is_some() {
            let mut avail: u32 = 0;
            let peek_ok =
                unsafe { PeekNamedPipe(handle, null_mut(), 0, null_mut(), &mut avail, null_mut()) };
            if peek_ok == 0 {
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    break;
                }
                bail!(
                    "PeekNamedPipe failed: {}",
                    std::io::Error::from_raw_os_error(err as i32)
                );
            }
            if avail == 0 {
                if let Some(lim) = idle_timeout
                    && started.elapsed() >= lim
                {
                    bail!("IPC request timed out waiting for client data");
                }
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        }

        let remaining = (max_bytes + 1).saturating_sub(buf.len());
        if remaining == 0 {
            bail!("IPC message exceeds {max_bytes} byte limit");
        }
        let to_read = remaining.min(chunk.len()) as u32;
        let mut bytes_read: u32 = 0;
        let ok = unsafe {
            ReadFile(
                handle,
                chunk.as_mut_ptr().cast::<c_void>(),
                to_read,
                &mut bytes_read,
                null_mut(),
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                break;
            }
            bail!(
                "ReadFile on pipe failed: {}",
                std::io::Error::from_raw_os_error(err as i32)
            );
        }
        if bytes_read == 0 {
            break;
        }
        let slice = &chunk[..bytes_read as usize];
        if let Some(nl) = slice.iter().position(|&b| b == b'\n') {
            if buf.len() + nl > max_bytes {
                bail!("IPC message exceeds {max_bytes} byte limit");
            }
            buf.extend_from_slice(&slice[..nl]);
            return Ok(Some(buf));
        }
        if buf.len() + slice.len() > max_bytes {
            bail!("IPC message exceeds {max_bytes} byte limit");
        }
        buf.extend_from_slice(slice);
    }

    if buf.is_empty() {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

fn write_all_handle(handle: HANDLE, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let mut written: u32 = 0;
        let ok = unsafe {
            WriteFile(
                handle,
                data.as_ptr().cast::<c_void>(),
                data.len().min(u32::MAX as usize) as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok == 0 {
            bail!(
                "WriteFile on pipe failed: {}",
                std::io::Error::last_os_error()
            );
        }
        if written == 0 {
            bail!("WriteFile on pipe wrote 0 bytes");
        }
        data = &data[written as usize..];
    }
    Ok(())
}

fn serialize_bounded_response(resp: &IpcResponse) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(resp).unwrap_or_else(|err| {
        serde_json::to_vec(&IpcResponse::Error {
            message: format!("response serialization failed: {err}"),
        })
        .unwrap_or_else(|_| br#"{"status":"error","message":"serialization failed"}"#.to_vec())
    });
    bytes.push(b'\n');
    if bytes.len() > MAX_IPC_RESPONSE_BYTES {
        let mut fallback = serde_json::to_vec(&IpcResponse::Error {
            message: format!("response exceeds {MAX_IPC_RESPONSE_BYTES} byte limit"),
        })
        .unwrap_or_else(|_| br#"{"status":"error","message":"response too large"}"#.to_vec());
        fallback.push(b'\n');
        return fallback;
    }
    bytes
}

fn handle_pipe_client(
    handle: HANDLE,
    stop: &AtomicBool,
    handler: &Arc<dyn Fn(IpcRequest) -> IpcResponse + Send + Sync>,
) {
    let response = match read_bounded_line_with_stop(
        handle,
        MAX_IPC_REQUEST_BYTES,
        Some(stop),
        Some(Duration::from_secs(2)),
    ) {
        Ok(None) => return,
        Ok(Some(raw)) => {
            let trimmed = raw.strip_suffix(b"\r").unwrap_or(&raw);
            match serde_json::from_slice::<IpcRequest>(trimmed) {
                Ok(req) => handler(req),
                Err(err) => IpcResponse::Error {
                    message: format!("invalid IPC request: {err}"),
                },
            }
        }
        Err(err) => IpcResponse::Error {
            message: format!("{err:#}"),
        },
    };

    let payload = serialize_bounded_response(&response);
    let _ = write_all_handle(handle, &payload);
    unsafe {
        let _ = FlushFileBuffers(handle);
    }
}

fn wake_pipe_connect(pipe_name: &str) {
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    let wide_name = to_wide(pipe_name);
    let handle = unsafe {
        CreateFileW(
            wide_name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT,
            null_mut(),
        )
    };
    if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
        unsafe {
            let _ = CloseHandle(handle);
        }
    }
}

pub type IpcRequestHandler = Arc<dyn Fn(IpcRequest) -> IpcResponse + Send + Sync>;

pub struct IpcPipeServer {
    pipe_name: String,
    stop_flag: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl IpcPipeServer {
    pub fn spawn(
        pipe_name: impl Into<String>,
        security_mode: PipeSecurityMode,
        stop_flag: Arc<AtomicBool>,
        handler: IpcRequestHandler,
    ) -> Result<Self> {
        let pipe_name = pipe_name.into();
        let initial_handle = SendHandle(create_pipe_instance(&pipe_name, security_mode, true)?);
        let exited = Arc::new(AtomicBool::new(false));

        let thread_pipe_name = pipe_name.clone();
        let thread_stop = Arc::clone(&stop_flag);
        let thread_exited = Arc::clone(&exited);

        let worker = std::thread::Builder::new()
            .name("zerodpi-ipc-pipe".to_string())
            .spawn(move || {
                let _exit_guard = ExitSignalGuard(thread_exited);
                let mut handle_guard = Some(HandleGuard(initial_handle.into_raw()));

                while !thread_stop.load(Ordering::Acquire) {
                    let handle = match handle_guard.as_ref() {
                        Some(guard) => guard.0,
                        None => {
                            match create_pipe_instance(&thread_pipe_name, security_mode, true) {
                                Ok(h) => {
                                    handle_guard = Some(HandleGuard(h));
                                    h
                                }
                                Err(_) => {
                                    if thread_stop.load(Ordering::Acquire) {
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_millis(25));
                                    continue;
                                }
                            }
                        }
                    };

                    let connected = unsafe { ConnectNamedPipe(handle, null_mut()) };
                    if connected == 0 {
                        let err = unsafe { GetLastError() };
                        if err != ERROR_PIPE_CONNECTED {
                            if thread_stop.load(Ordering::Acquire) {
                                break;
                            }
                            if err == 6 {
                                // ERROR_INVALID_HANDLE: recreate the persistent handle.
                                handle_guard = None;
                            } else {
                                unsafe {
                                    let _ = DisconnectNamedPipe(handle);
                                }
                            }
                            continue;
                        }
                    }

                    if thread_stop.load(Ordering::Acquire) {
                        unsafe {
                            let _ = DisconnectNamedPipe(handle);
                        }
                        break;
                    }

                    handle_pipe_client(handle, &thread_stop, &handler);
                    unsafe {
                        let _ = DisconnectNamedPipe(handle);
                    }
                }
            })
            .context("failed to spawn IPC pipe server thread")?;

        Ok(Self {
            pipe_name,
            stop_flag,
            exited,
            worker: Some(worker),
        })
    }

    pub fn shutdown_and_join(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let Some(worker) = self.worker.take() else {
            return;
        };

        for _ in 0..400 {
            if self.exited.load(Ordering::Acquire) {
                break;
            }
            wake_pipe_connect(&self.pipe_name);
            if self.exited.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }

        let _ = worker.join();
    }
}

impl Drop for IpcPipeServer {
    fn drop(&mut self) {
        self.shutdown_and_join();
    }
}

#[allow(dead_code)]
fn connect_pipe_client(pipe_name: &str, timeout: Duration) -> Result<HandleGuard> {
    const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
    let wide_name = to_wide(pipe_name);
    let deadline = Instant::now() + timeout;

    loop {
        let handle = unsafe {
            CreateFileW(
                wide_name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT,
                null_mut(),
            )
        };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            return Ok(HandleGuard(handle));
        }

        let err = unsafe { GetLastError() };
        if err == ERROR_ACCESS_DENIED {
            bail!("access denied opening control pipe {pipe_name}");
        }

        let now = Instant::now();
        if now >= deadline {
            bail!(
                "timed out connecting to control pipe {pipe_name}: {}",
                std::io::Error::from_raw_os_error(err as i32)
            );
        }

        let remaining_ms = deadline.duration_since(now).as_millis().clamp(1, 200) as u32;
        if err == ERROR_PIPE_BUSY {
            unsafe {
                let _ = WaitNamedPipeW(wide_name.as_ptr(), remaining_ms);
            }
        } else if err == ERROR_FILE_NOT_FOUND {
            std::thread::sleep(Duration::from_millis(10.min(u64::from(remaining_ms))));
        } else {
            bail!(
                "failed to open control pipe {pipe_name}: {}",
                std::io::Error::from_raw_os_error(err as i32)
            );
        }
    }
}

fn is_unprivileged_status_or_domain_cmd(req: &IpcRequest) -> bool {
    matches!(
        req,
        IpcRequest::Ping
            | IpcRequest::GetStats
            | IpcRequest::ReloadLists
            | IpcRequest::GetStatus
            | IpcRequest::AddUserDomain { .. }
            | IpcRequest::RemoveUserDomain { .. }
            | IpcRequest::SetTrace { .. }
            | IpcRequest::GetTraceStatus
            | IpcRequest::DumpTrace
            | IpcRequest::GetTgProxyStatus
            | IpcRequest::SetTgProxy { .. }
    )
}

#[allow(dead_code)]
pub fn send_ipc_request(
    pipe_name: Option<&str>,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse> {
    let mut encoded = serde_json::to_vec(req)?;
    encoded.push(b'\n');
    if encoded.len() > MAX_IPC_REQUEST_BYTES {
        bail!(
            "IPC request ({} bytes) exceeds {MAX_IPC_REQUEST_BYTES} byte limit",
            encoded.len()
        );
    }

    let target = pipe_name.unwrap_or(CONTROL_PIPE_NAME);
    let guard = match connect_pipe_client(target, timeout) {
        Ok(g) => g,
        Err(err)
            if pipe_name.is_none()
                && is_unprivileged_status_or_domain_cmd(req)
                && err.to_string().contains("access denied") =>
        {
            connect_pipe_client(STATUS_PIPE_NAME, timeout)?
        }
        Err(err) => return Err(err),
    };
    write_all_handle(guard.0, &encoded)?;

    let raw_line = read_bounded_line(guard.0, MAX_IPC_RESPONSE_BYTES)?
        .context("control pipe closed before returning response")?;
    let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(&raw_line);
    let resp: IpcResponse =
        serde_json::from_slice(trimmed).context("failed to parse IPC response JSON")?;
    Ok(resp)
}

#[allow(dead_code)]
pub fn query_service_stats(pipe_name: Option<&str>) -> Result<LiveServiceStats> {
    match send_ipc_request(pipe_name, &IpcRequest::GetStats, Duration::from_secs(3))? {
        IpcResponse::Stats(stats) => Ok(stats),
        IpcResponse::Error { message } => bail!("service returned IPC error: {message}"),
        other => bail!("unexpected IPC response for GetStats: {other:?}"),
    }
}

#[allow(dead_code)]
pub fn request_service_reload(pipe_name: Option<&str>) -> Result<IpcResponse> {
    send_ipc_request(pipe_name, &IpcRequest::ReloadLists, Duration::from_secs(5))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_test_pipe_name() -> String {
        let seq = TEST_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(r"\\.\pipe\zerodpi_ctl_test_{}_{}", std::process::id(), seq)
    }

    fn send_raw_line(pipe_name: &str, payload: &[u8]) -> Result<IpcResponse> {
        let guard = connect_pipe_client(pipe_name, Duration::from_secs(3))?;
        write_all_handle(guard.0, payload)?;
        let raw_line = read_bounded_line(guard.0, MAX_IPC_RESPONSE_BYTES)?
            .context("pipe closed without response")?;
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(&raw_line);
        Ok(serde_json::from_slice(trimmed)?)
    }

    #[test]
    fn test_sddl_for_pipe_mode() {
        assert_eq!(
            sddl_for_pipe_mode(PipeSecurityMode::AdminOnly),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        );
        assert_eq!(
            sddl_for_pipe_mode(PipeSecurityMode::CurrentOwnerForTests),
            "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)"
        );
    }

    #[test]
    fn test_cpu_percent_sampler_and_memory_helpers() {
        let sampler = CpuPercentSampler::new();
        std::thread::sleep(Duration::from_millis(15));
        let cpu = sampler.sample();
        assert!(cpu.is_finite());
        assert!((0.0..=100.0).contains(&cpu));

        let (rss_mb, private_mb) = current_process_memory_mb();
        assert!(rss_mb > 0.0);
        assert!(private_mb >= 0.0);
    }

    #[test]
    fn test_ipc_pipe_roundtrip_all_commands_and_clean_shutdown() {
        let pipe_name = unique_test_pipe_name();
        let stop = Arc::new(AtomicBool::new(false));
        let generation = Arc::new(AtomicU64::new(1));
        let gen_for_handler = Arc::clone(&generation);

        let handler: IpcRequestHandler = Arc::new(move |req| match req {
            IpcRequest::Ping => IpcResponse::Pong {
                version: "0.4.2-test".to_string(),
                pid: std::process::id(),
            },
            IpcRequest::GetStats => IpcResponse::Stats(LiveServiceStats {
                pid: std::process::id(),
                uptime_secs: 42,
                strategy_name: "alt-test".to_string(),
                genome_hash: "deadbeef".to_string(),
                policy_generation: gen_for_handler.load(Ordering::Acquire),
                memory_rss_mb: 12.5,
                memory_private_mb: 8.25,
                cpu_percent: 3.5,
                stats: DesyncStats {
                    packets_seen: 99,
                    packets_desynced: 12,
                    ..DesyncStats::default()
                },
            }),
            IpcRequest::ReloadLists => {
                let next_gen = gen_for_handler.fetch_add(1, Ordering::AcqRel) + 1;
                IpcResponse::Reloaded {
                    strategy_name: "alt-test".to_string(),
                    genome_hash: "cafebabe".to_string(),
                    generation: next_gen,
                    reloaded_at_unix: 1_770_000_000,
                }
            }
            IpcRequest::GetStatus => IpcResponse::Status {
                running: true,
                mode: "console".to_string(),
                strategy_name: "alt-test".to_string(),
                genome_hash: "cafebabe".to_string(),
                uptime_secs: 43,
            },
            IpcRequest::AddUserDomain { domain, exclude }
            | IpcRequest::RemoveUserDomain { domain, exclude } => {
                let next_gen = gen_for_handler.fetch_add(1, Ordering::AcqRel) + 1;
                IpcResponse::DomainUpdated {
                    domain,
                    exclude,
                    changed: true,
                    generation: next_gen,
                }
            }
            IpcRequest::SetTrace { .. } | IpcRequest::GetTraceStatus | IpcRequest::DumpTrace => {
                IpcResponse::TraceStatus {
                    enabled: false,
                    remaining_secs: 0,
                    captured: 0,
                    dropped: 0,
                    trace_file: None,
                    tail: Vec::new(),
                }
            }
            IpcRequest::GetTgProxyStatus => IpcResponse::TgProxyStatus {
                enabled: false,
                running: false,
                port_busy: false,
                addr: "127.0.0.1:1080".to_string(),
                relay_url: None,
                active_connections: 0,
                tg_ws_tunneled: 0,
                mtproto_tunneled: 0,
                ws_errors: 0,
                dc_stats: Vec::new(),
                last_error: None,
            },
            IpcRequest::SetTgProxy {
                enabled,
                update_relay,
                relay_url,
            } => IpcResponse::TgProxyStatus {
                enabled,
                running: enabled,
                port_busy: false,
                addr: "127.0.0.1:1080".to_string(),
                relay_url: if update_relay { relay_url } else { None },
                active_connections: 0,
                tg_ws_tunneled: 0,
                mtproto_tunneled: 0,
                ws_errors: 0,
                dc_stats: vec![IpcTgDcStats {
                    dc: 2,
                    ok: 1,
                    err: 0,
                    last_error: None,
                }],
                last_error: None,
            },
        });

        let mut server = IpcPipeServer::spawn(
            pipe_name.clone(),
            PipeSecurityMode::CurrentOwnerForTests,
            stop,
            handler,
        )
        .expect("spawn test IPC pipe server");

        let pong = send_ipc_request(Some(&pipe_name), &IpcRequest::Ping, Duration::from_secs(3))
            .expect("ping roundtrip");
        assert_eq!(
            pong,
            IpcResponse::Pong {
                version: "0.4.2-test".to_string(),
                pid: std::process::id(),
            }
        );

        let stats = query_service_stats(Some(&pipe_name)).expect("query_service_stats");
        assert_eq!(stats.policy_generation, 1);
        assert_eq!(stats.stats.packets_seen, 99);
        assert_eq!(stats.stats.packets_desynced, 12);

        let reloaded = request_service_reload(Some(&pipe_name)).expect("request_service_reload");
        assert_eq!(
            reloaded,
            IpcResponse::Reloaded {
                strategy_name: "alt-test".to_string(),
                genome_hash: "cafebabe".to_string(),
                generation: 2,
                reloaded_at_unix: 1_770_000_000,
            }
        );

        let status = send_ipc_request(
            Some(&pipe_name),
            &IpcRequest::GetStatus,
            Duration::from_secs(3),
        )
        .expect("get_status roundtrip");
        assert_eq!(
            status,
            IpcResponse::Status {
                running: true,
                mode: "console".to_string(),
                strategy_name: "alt-test".to_string(),
                genome_hash: "cafebabe".to_string(),
                uptime_secs: 43,
            }
        );

        let tg_get = send_ipc_request(
            Some(&pipe_name),
            &IpcRequest::GetTgProxyStatus,
            Duration::from_secs(3),
        )
        .expect("get_tg_proxy_status roundtrip");
        assert!(matches!(
            tg_get,
            IpcResponse::TgProxyStatus {
                enabled: false,
                running: false,
                ..
            }
        ));

        let tg_set = send_ipc_request(
            Some(&pipe_name),
            &IpcRequest::SetTgProxy {
                enabled: true,
                update_relay: true,
                relay_url: Some("wss://relay.example.com".to_string()),
            },
            Duration::from_secs(3),
        )
        .expect("set_tg_proxy roundtrip");
        assert!(matches!(
            tg_set,
            IpcResponse::TgProxyStatus {
                enabled: true,
                running: true,
                relay_url: Some(ref r),
                ref dc_stats,
                ..
            } if r == "wss://relay.example.com" && dc_stats.len() == 1
        ));

        let shutdown_start = Instant::now();
        server.shutdown_and_join();
        assert!(
            shutdown_start.elapsed() < Duration::from_secs(2),
            "shutdown_and_join took too long"
        );
    }

    #[test]
    fn test_ipc_pipe_rejects_malformed_and_oversized_requests() {
        let pipe_name = unique_test_pipe_name();
        let stop = Arc::new(AtomicBool::new(false));
        let handler: IpcRequestHandler = Arc::new(|req| match req {
            IpcRequest::Ping => IpcResponse::Pong {
                version: "0.4.2-test".to_string(),
                pid: std::process::id(),
            },
            _ => IpcResponse::Error {
                message: "unexpected".to_string(),
            },
        });

        let mut server = IpcPipeServer::spawn(
            pipe_name.clone(),
            PipeSecurityMode::CurrentOwnerForTests,
            stop,
            handler,
        )
        .expect("spawn test IPC pipe server");

        let malformed_resp = send_raw_line(&pipe_name, b"{not valid json}\n")
            .expect("malformed request returns Error response");
        match malformed_resp {
            IpcResponse::Error { message } => {
                assert!(message.contains("invalid IPC request"), "got: {message}");
            }
            other => panic!("expected Error response, got {other:?}"),
        }

        let mut oversized = vec![b'a'; MAX_IPC_REQUEST_BYTES + 256];
        oversized.push(b'\n');
        let oversized_resp = send_raw_line(&pipe_name, &oversized)
            .expect("oversized request returns Error response");
        match oversized_resp {
            IpcResponse::Error { message } => {
                assert!(message.contains("byte limit"), "got: {message}");
            }
            other => panic!("expected Error response, got {other:?}"),
        }

        // Server remains healthy after bad inputs.
        let pong = send_ipc_request(Some(&pipe_name), &IpcRequest::Ping, Duration::from_secs(3))
            .expect("ping after malformed/oversized");
        assert!(matches!(pong, IpcResponse::Pong { .. }));

        server.shutdown_and_join();
    }
}
