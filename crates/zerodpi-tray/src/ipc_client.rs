//! Win32 Named Pipe IPC client (`\\.\pipe\zerodpi_ctl`), traffic-light state logic,
//! safe hostlist domain sanitizer, and atomic list appender + hot-reload trigger.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use zerodpi_engine::{DesyncStats, is_hard_protected_domain};

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\zerodpi_ctl";
pub const STATUS_PIPE_NAME: &str = r"\\.\pipe\zerodpi_status";
pub const MAX_IPC_REQUEST_BYTES: usize = 16 * 1024;
pub const MAX_IPC_RESPONSE_BYTES: usize = 64 * 1024;

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficLightState {
    Green,
    Yellow,
    Red,
}

impl TrafficLightState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Yellow => "yellow",
            Self::Red => "red",
        }
    }
}

/// Computes the traffic-light health indicator from the service status response and optional live stats.
pub fn compute_traffic_light(
    status_result: Option<&IpcResponse>,
    stats_opt: Option<&LiveServiceStats>,
) -> TrafficLightState {
    let embedded_stats = match status_result {
        None | Some(IpcResponse::Error { .. }) => return TrafficLightState::Red,
        Some(IpcResponse::Status { running: false, .. }) => return TrafficLightState::Red,
        Some(IpcResponse::Stats(s)) => Some(s),
        Some(
            IpcResponse::Status { running: true, .. }
            | IpcResponse::Pong { .. }
            | IpcResponse::Reloaded { .. }
            | IpcResponse::DomainUpdated { .. }
            | IpcResponse::TraceStatus { .. }
            | IpcResponse::TgProxyStatus { .. },
        ) => None,
    };

    let Some(live) = stats_opt.or(embedded_stats) else {
        return TrafficLightState::Yellow;
    };

    let total_errors = live
        .stats
        .recv_errors
        .saturating_add(live.stats.send_errors);

    // High packet/driver error rate or errors with zero traffic indicate severe degradation.
    if total_errors >= 50
        || (live.stats.packets_seen > 0
            && total_errors.saturating_mul(10) > live.stats.packets_seen)
        || (live.stats.packets_seen == 0 && total_errors > 0)
    {
        return TrafficLightState::Red;
    }

    if total_errors > 0 {
        return TrafficLightState::Yellow;
    }

    if live.stats.packets_seen == 0 {
        return TrafficLightState::Yellow;
    }

    if live.stats.packets_desynced == 0 && live.stats.reflex_promoted_hosts == 0 {
        return TrafficLightState::Yellow;
    }

    TrafficLightState::Green
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceSnapshot {
    pub light: TrafficLightState,
    pub running: bool,
    pub strategy_name: Option<String>,
    pub genome_hash: Option<String>,
    pub packets_seen: u64,
    pub packets_desynced: u64,
    pub reflex_promoted_hosts: u64,
    pub uptime_secs: u64,
    pub error: Option<String>,
}

impl ServiceSnapshot {
    pub fn offline(error: Option<String>) -> Self {
        Self {
            light: TrafficLightState::Red,
            running: false,
            strategy_name: None,
            genome_hash: None,
            packets_seen: 0,
            packets_desynced: 0,
            reflex_promoted_hosts: 0,
            uptime_secs: 0,
            error,
        }
    }
}

/// Queries service status & live stats over the Named Pipe and computes [`ServiceSnapshot`].
pub fn query_service_snapshot(pipe_name: Option<&str>) -> ServiceSnapshot {
    let timeout = Duration::from_millis(250);
    let status_resp = match send_ipc_request(pipe_name, &IpcRequest::GetStatus, timeout) {
        Ok(resp) => resp,
        Err(err) => return ServiceSnapshot::offline(Some(format!("{err:#}"))),
    };

    let (running, strategy_name, genome_hash, uptime_secs, status_err) = match &status_resp {
        IpcResponse::Status {
            running,
            strategy_name,
            genome_hash,
            uptime_secs,
            ..
        } => (
            *running,
            if strategy_name.is_empty() {
                None
            } else {
                Some(strategy_name.clone())
            },
            if genome_hash.is_empty() {
                None
            } else {
                Some(genome_hash.clone())
            },
            *uptime_secs,
            None,
        ),
        IpcResponse::Error { message } => {
            return ServiceSnapshot::offline(Some(message.clone()));
        }
        other => (
            false,
            None,
            None,
            0,
            Some(format!("unexpected status response: {other:?}")),
        ),
    };

    if !running {
        return ServiceSnapshot {
            light: TrafficLightState::Red,
            running: false,
            strategy_name,
            genome_hash,
            packets_seen: 0,
            packets_desynced: 0,
            reflex_promoted_hosts: 0,
            uptime_secs,
            error: status_err,
        };
    }

    let stats_opt = match send_ipc_request(pipe_name, &IpcRequest::GetStats, timeout) {
        Ok(IpcResponse::Stats(live)) => Some(live),
        _ => None,
    };

    let light = compute_traffic_light(Some(&status_resp), stats_opt.as_ref());
    let (
        final_strategy,
        final_hash,
        packets_seen,
        packets_desynced,
        reflex_promoted_hosts,
        final_uptime,
    ) = if let Some(live) = stats_opt {
        let strat = if live.strategy_name.is_empty() {
            strategy_name
        } else {
            Some(live.strategy_name)
        };
        let hash = if live.genome_hash.is_empty() {
            genome_hash
        } else {
            Some(live.genome_hash)
        };
        (
            strat,
            hash,
            live.stats.packets_seen,
            live.stats.packets_desynced,
            live.stats.reflex_promoted_hosts,
            live.uptime_secs,
        )
    } else {
        (strategy_name, genome_hash, 0, 0, 0, uptime_secs)
    };

    ServiceSnapshot {
        light,
        running,
        strategy_name: final_strategy,
        genome_hash: final_hash,
        packets_seen,
        packets_desynced,
        reflex_promoted_hosts,
        uptime_secs: final_uptime,
        error: None,
    }
}

/// Validates and normalizes a user-supplied domain name for hostlist storage.
///
/// Rejects empty strings, whitespace, paths, query/fragment delimiters, and non-hostname
/// characters while cleanly stripping an optional `:port` suffix and lowercasing ASCII.
pub fn normalize_user_domain(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("domain must not be empty");
    }
    if trimmed.chars().any(char::is_whitespace) {
        bail!("domain must not contain whitespace");
    }
    if trimmed.contains(['/', '\\', '?', '#', '@']) {
        bail!("domain must not contain path, query, fragment, or userinfo characters");
    }

    let host_part = if let Some((host, port_str)) = trimmed.split_once(':') {
        if port_str.is_empty()
            || port_str.contains(':')
            || !port_str.bytes().all(|b| b.is_ascii_digit())
        {
            bail!("invalid port in domain '{trimmed}'");
        }
        let port: u16 = port_str
            .parse()
            .with_context(|| format!("port out of range in '{trimmed}'"))?;
        if port == 0 {
            bail!("port must be >= 1");
        }
        host
    } else {
        trimmed
    };

    let host = host_part.to_ascii_lowercase();
    if host.len() > 253 {
        bail!("domain exceeds 253-byte hostname limit");
    }
    if host.starts_with('.') || host.ends_with('.') || !host.contains('.') {
        bail!("domain '{host}' must be a valid multi-label hostname");
    }

    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid label length in domain '{host}'");
        }
        let bytes = label.as_bytes();
        let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !valid_edge(bytes[0]) || !valid_edge(bytes[bytes.len() - 1]) {
            bail!("domain label '{label}' cannot start or end with '-'");
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            bail!("domain label '{label}' contains unsupported characters");
        }
        last_label = label;
    }

    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        bail!("numeric IPv4 literals are not valid hostlist domains");
    }

    Ok(host)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppendReloadOutcome {
    pub domain: String,
    pub list_file: String,
    pub added: bool,
    pub reloaded: bool,
    pub generation: Option<u64>,
    pub reload_error: Option<String>,
}

fn validate_list_filename(filename: &str) -> Result<()> {
    if filename.is_empty()
        || filename.contains(['/', '\\'])
        || filename.contains("..")
        || filename == "."
    {
        bail!("invalid hostlist filename '{filename}'");
    }
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent dir {}", parent.display()))?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("list");
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));

    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("failed to create temp file {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("failed to rename temp file into {}", path.display()));
    }
    Ok(())
}

/// Returns `true` when `err` indicates the `ZeroDPI` service Named Pipe is simply not running yet.
pub fn is_pipe_offline_error(err: &anyhow::Error) -> bool {
    let full = format!("{err:#}");
    let lower = full.to_ascii_lowercase();
    full.contains("os error 2")
        || full.contains("Не удается найти указанный файл")
        || lower.contains("not found")
        || lower.contains("timed out connecting to control pipe")
        || lower.contains("cannot find the file specified")
}

/// Formats a Windows Named Pipe IPC failure into a clear user-facing Russian message.
pub fn format_pipe_error_ru(err: &anyhow::Error) -> String {
    if is_pipe_offline_error(err) {
        return "Служба ZeroDPI сейчас не запущена — нажмите «Запустить» в панели слева."
            .to_string();
    }
    let full = format!("{err:#}");
    let lower = full.to_ascii_lowercase();
    if lower.contains("access denied") || full.contains("os error 5") {
        return "Нет прав доступа к службе ZeroDPI — перезапустите ZeroDPI от имени администратора."
            .to_string();
    }
    format!("Ошибка связи со службой ZeroDPI: {full}")
}

/// Atomically appends a normalized domain to `zapret_dir/lists/<filename>` (deduplicated
/// case-insensitively) and adds/reloads it in the running service via Named Pipe IPC.
fn default_service_lists_dir(zapret_dir: &Path) -> Option<std::path::PathBuf> {
    let pf = std::env::var("ProgramFiles").ok()?;
    let trimmed = pf.trim();
    if trimmed.is_empty() {
        return None;
    }
    let svc_lists = std::path::PathBuf::from(trimmed)
        .join("ZeroDPI")
        .join("lists");
    let local_lists = zapret_dir.join("lists");
    let canon_svc = fs::canonicalize(&svc_lists).unwrap_or_else(|_| svc_lists.clone());
    let canon_loc = fs::canonicalize(&local_lists).unwrap_or(local_lists);
    if canon_svc
        .to_string_lossy()
        .eq_ignore_ascii_case(&canon_loc.to_string_lossy())
    {
        return None;
    }
    if svc_lists.is_dir() {
        Some(svc_lists)
    } else {
        None
    }
}

fn add_domain_in_lists_dir(lists_dir: &Path, filename: &str, normalized: &str) -> Result<bool> {
    fs::create_dir_all(lists_dir)
        .with_context(|| format!("failed to create lists dir {}", lists_dir.display()))?;
    let opposite = if filename == "list-exclude-user.txt" {
        "list-general-user.txt"
    } else {
        "list-exclude-user.txt"
    };
    let _ = remove_domain_in_lists_dir(lists_dir, opposite, normalized);

    let path = lists_dir.join(filename);
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let already_present = existing
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(normalized));
    if already_present {
        Ok(false)
    } else {
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(normalized);
        updated.push('\n');
        atomic_write(&path, updated.as_bytes())?;
        Ok(true)
    }
}

fn remove_domain_in_lists_dir(lists_dir: &Path, filename: &str, normalized: &str) -> Result<bool> {
    let path = lists_dir.join(filename);
    let Ok(existing) = fs::read_to_string(&path) else {
        return Ok(false);
    };
    let mut kept: Vec<&str> = Vec::new();
    let mut removed = false;
    for line in existing.lines() {
        if line.trim().eq_ignore_ascii_case(normalized) {
            removed = true;
        } else if !line.trim().is_empty() {
            kept.push(line);
        }
    }
    if removed {
        let mut body = kept.join("\n");
        if !body.is_empty() {
            body.push('\n');
        }
        atomic_write(&path, body.as_bytes())?;
    }
    Ok(removed)
}

pub fn append_domain_and_reload(
    zapret_dir: &Path,
    filename: &str,
    domain: &str,
    pipe_name: Option<&str>,
) -> Result<AppendReloadOutcome> {
    validate_list_filename(filename)?;
    let normalized = normalize_user_domain(domain)?;
    let exclude = filename == "list-exclude-user.txt";
    if !exclude && is_hard_protected_domain(&normalized) {
        bail!("Банк/Гос LOCK: защищённый домен нельзя направлять в обход DPI");
    }

    let write_local = || -> Result<bool> {
        let added = add_domain_in_lists_dir(&zapret_dir.join("lists"), filename, &normalized)?;
        if let Some(svc_lists) = default_service_lists_dir(zapret_dir) {
            let _ = add_domain_in_lists_dir(&svc_lists, filename, &normalized);
        }
        Ok(added)
    };

    let ipc_res = send_ipc_request(
        pipe_name,
        &IpcRequest::AddUserDomain {
            domain: normalized.clone(),
            exclude,
        },
        Duration::from_millis(800),
    );
    match ipc_res {
        Ok(IpcResponse::DomainUpdated {
            changed,
            generation,
            ..
        }) => {
            let _ = write_local();
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added: changed,
                reloaded: true,
                generation: Some(generation),
                reload_error: None,
            })
        }
        Ok(IpcResponse::Error { message }) => {
            let added = write_local()?;
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added,
                reloaded: false,
                generation: None,
                reload_error: Some(message),
            })
        }
        Ok(other) => {
            let added = write_local()?;
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added,
                reloaded: false,
                generation: None,
                reload_error: Some(format!("unexpected AddUserDomain response: {other:?}")),
            })
        }
        Err(err) => {
            let added = write_local()?;
            let reload_error = Some(if is_pipe_offline_error(&err) {
                "Служба ZeroDPI остановлена — правило сохранено локально и вступит в силу после запуска обхода.".to_string()
            } else {
                format_pipe_error_ru(&err)
            });
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added,
                reloaded: false,
                generation: None,
                reload_error,
            })
        }
    }
}

/// Atomically removes a normalized domain from `zapret_dir/lists/<filename>` and triggers
/// removal + hot-reload in the running service via Named Pipe IPC.
pub fn remove_domain_and_reload(
    zapret_dir: &Path,
    filename: &str,
    domain: &str,
    pipe_name: Option<&str>,
) -> Result<AppendReloadOutcome> {
    validate_list_filename(filename)?;
    let normalized = normalize_user_domain(domain)?;
    let exclude = filename == "list-exclude-user.txt";

    let remove_local = || -> Result<bool> {
        let removed = remove_domain_in_lists_dir(&zapret_dir.join("lists"), filename, &normalized)?;
        if let Some(svc_lists) = default_service_lists_dir(zapret_dir) {
            let _ = remove_domain_in_lists_dir(&svc_lists, filename, &normalized);
        }
        Ok(removed)
    };

    let ipc_res = send_ipc_request(
        pipe_name,
        &IpcRequest::RemoveUserDomain {
            domain: normalized.clone(),
            exclude,
        },
        Duration::from_millis(800),
    );
    match ipc_res {
        Ok(IpcResponse::DomainUpdated {
            changed,
            generation,
            ..
        }) => {
            let _ = remove_local();
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added: changed,
                reloaded: true,
                generation: Some(generation),
                reload_error: None,
            })
        }
        Ok(IpcResponse::Error { message }) => {
            let removed = remove_local()?;
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added: removed,
                reloaded: false,
                generation: None,
                reload_error: Some(message),
            })
        }
        Ok(other) => {
            let removed = remove_local()?;
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added: removed,
                reloaded: false,
                generation: None,
                reload_error: Some(format!("unexpected RemoveUserDomain response: {other:?}")),
            })
        }
        Err(err) => {
            let removed = remove_local()?;
            let reload_error = Some(if is_pipe_offline_error(&err) {
                "Служба ZeroDPI остановлена — изменение сохранено локально и вступит в силу после запуска обхода.".to_string()
            } else {
                format_pipe_error_ru(&err)
            });
            Ok(AppendReloadOutcome {
                domain: normalized,
                list_file: filename.to_string(),
                added: removed,
                reloaded: false,
                generation: None,
                reload_error,
            })
        }
    }
}

#[cfg(windows)]
mod win_pipe {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, bail};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};

    use super::{
        CONTROL_PIPE_NAME, IpcRequest, IpcResponse, MAX_IPC_REQUEST_BYTES, MAX_IPC_RESPONSE_BYTES,
        STATUS_PIPE_NAME,
    };

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_BROKEN_PIPE: u32 = 109;
    const ERROR_PIPE_BUSY: u32 = 231;
    const ERROR_NO_DATA: u32 = 232;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *const c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: HANDLE,
        ) -> HANDLE;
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

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    enum PipeConnectError {
        AccessDenied(anyhow::Error),
        Other(anyhow::Error),
    }

    fn connect_pipe_client(
        pipe_name: &str,
        timeout: Duration,
    ) -> std::result::Result<HandleGuard, PipeConnectError> {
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
                return Err(PipeConnectError::AccessDenied(anyhow::anyhow!(
                    "access denied opening control pipe {pipe_name}"
                )));
            }

            let now = Instant::now();
            if now >= deadline {
                return Err(PipeConnectError::Other(anyhow::anyhow!(
                    "timed out connecting to control pipe {pipe_name}: {}",
                    std::io::Error::from_raw_os_error(err as i32)
                )));
            }

            let remaining_ms = deadline.duration_since(now).as_millis().clamp(1, 200) as u32;
            if err == ERROR_PIPE_BUSY {
                unsafe {
                    let _ = WaitNamedPipeW(wide_name.as_ptr(), remaining_ms);
                }
            } else if err == ERROR_FILE_NOT_FOUND {
                std::thread::sleep(Duration::from_millis(10.min(u64::from(remaining_ms))));
            } else {
                return Err(PipeConnectError::Other(anyhow::anyhow!(
                    "failed to open control pipe {pipe_name}: {}",
                    std::io::Error::from_raw_os_error(err as i32)
                )));
            }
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

    fn read_bounded_line(handle: HANDLE, max_bytes: usize) -> Result<Option<Vec<u8>>> {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 4096];

        loop {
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

    pub fn send_ipc_request(
        pipe_name: Option<&str>,
        req: &IpcRequest,
        timeout: Duration,
    ) -> Result<IpcResponse> {
        let target = pipe_name.unwrap_or(CONTROL_PIPE_NAME);
        let mut encoded = serde_json::to_vec(req)?;
        encoded.push(b'\n');
        if encoded.len() > MAX_IPC_REQUEST_BYTES {
            bail!(
                "IPC request ({} bytes) exceeds {MAX_IPC_REQUEST_BYTES} byte limit",
                encoded.len()
            );
        }

        let can_use_status_pipe = matches!(
            req,
            IpcRequest::Ping
                | IpcRequest::GetStatus
                | IpcRequest::GetStats
                | IpcRequest::ReloadLists
                | IpcRequest::AddUserDomain { .. }
                | IpcRequest::RemoveUserDomain { .. }
                | IpcRequest::SetTrace { .. }
                | IpcRequest::GetTraceStatus
                | IpcRequest::DumpTrace
                | IpcRequest::GetTgProxyStatus
                | IpcRequest::SetTgProxy { .. }
        );
        let guard = match connect_pipe_client(target, timeout) {
            Ok(g) => g,
            Err(PipeConnectError::AccessDenied(err))
                if target.eq_ignore_ascii_case(CONTROL_PIPE_NAME) && can_use_status_pipe =>
            {
                match connect_pipe_client(STATUS_PIPE_NAME, timeout) {
                    Ok(g) => g,
                    Err(PipeConnectError::AccessDenied(e2) | PipeConnectError::Other(e2)) => {
                        return Err(e2).context(err);
                    }
                }
            }
            Err(PipeConnectError::AccessDenied(err) | PipeConnectError::Other(err)) => {
                return Err(err);
            }
        };
        write_all_handle(guard.0, &encoded)?;

        let raw_line = read_bounded_line(guard.0, MAX_IPC_RESPONSE_BYTES)?
            .context("control pipe closed before returning response")?;
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(&raw_line);
        let resp: IpcResponse =
            serde_json::from_slice(trimmed).context("failed to parse IPC response JSON")?;
        Ok(resp)
    }
}

#[cfg(windows)]
pub use win_pipe::send_ipc_request;

#[cfg(not(windows))]
pub fn send_ipc_request(
    _pipe_name: Option<&str>,
    _req: &IpcRequest,
    _timeout: Duration,
) -> Result<IpcResponse> {
    bail!("Windows Named Pipe IPC is only supported on Windows")
}
