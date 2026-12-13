//! Native Windows Service Control Manager (SCM) dispatcher host for `zerodpi run-policy`.
//!
//! Fixes `os error 1053` when `zapret` starts `zerodpi.exe run-policy` as a Windows service:
//! implements `StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW`, and `SetServiceStatus`,
//! with clean fallback to console Ctrl+C mode when invoked interactively (`ERROR_FAILED_SERVICE_CONTROLLER_CONNECT = 1063`).

use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use zerodpi_core::{AppConfig, AuditLogger};
use zerodpi_engine::StrategyGenome;
use zerodpi_engine::policy::{CompiledPolicy, PolicyHotSwap};
use zerodpi_engine::process_map::{ProcessPolicyConfig, ProcessSocketMap, normalize_exe_name};
use zerodpi_engine::windivert::{
    EngineSession, SocketTrackerSession, WinDivertApi, build_safe_filter,
    build_safe_filter_with_process_mode, build_socket_tracker_filter, detect_physical_if_index,
};

use super::acl::{PathAclGuard, Win32AclGuard};
use super::watchdog::{install_ctrl_handler, is_ctrl_cancelled};

const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

#[derive(Debug, Clone)]
struct ServiceLaunchConfig {
    service_name: String,
    config_path: PathBuf,
    policy_path: PathBuf,
    logs_dir: PathBuf,
    allow_coexist: bool,
}

struct ActiveServiceControl {
    stop_flag: Arc<AtomicBool>,
    session: Arc<EngineSession>,
    status_handle: usize,
}

static SERVICE_CONFIG: OnceLock<ServiceLaunchConfig> = OnceLock::new();
static ACTIVE_CONTROL: Mutex<Option<ActiveServiceControl>> = Mutex::new(None);

/// Strips the Windows verbatim path prefix (`\\?\`) so SCM `ImagePath` and file paths stay clean.
pub fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    let raw = p.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
    }
}

/// Resolves relative `--logs-dir` against the parent folder of `config_path` so SCM execution
/// from `C:\Windows\System32` still writes audit logs into `<project>\logs\`.
pub fn resolve_service_logs_dir(cli_logs_dir: &Path, config_path: &Path) -> PathBuf {
    let clean_logs = strip_verbatim_prefix(cli_logs_dir);
    if clean_logs.is_absolute() {
        return clean_logs;
    }
    let clean_cfg = strip_verbatim_prefix(config_path);
    if let Some(parent) = clean_cfg.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.join(clean_logs);
    }
    clean_logs
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

const ERROR_SERVICE_SPECIFIC_ERROR: u32 = 1066;

fn set_status(
    handle: SERVICE_STATUS_HANDLE,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: service_specific_exit_code,
        dwCheckPoint: check_point,
        dwWaitHint: wait_hint,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            if let Ok(guard) = ACTIVE_CONTROL.lock()
                && let Some(ctrl) = guard.as_ref()
            {
                let h = ctrl.status_handle as SERVICE_STATUS_HANDLE;
                set_status(h, SERVICE_STOP_PENDING, 0, 0, 0, 1, 5_000);
                ctrl.stop_flag.store(true, Ordering::SeqCst);
                ctrl.session.shutdown();
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let Some(cfg) = SERVICE_CONFIG.get() else {
        return;
    };

    let wide_name = to_wide(&cfg.service_name);
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(wide_name.as_ptr(), Some(service_ctrl_handler), null_mut())
    };
    if status_handle.is_null() {
        return;
    }

    set_status(status_handle, SERVICE_START_PENDING, 0, 0, 0, 1, 10_000);

    let err_marker_path = cfg.logs_dir.join("service_last_error.txt");
    let _ = fs::remove_file(&err_marker_path);

    let audit = AuditLogger::new(&cfg.logs_dir, "run-policy").ok();
    if let Some(log) = audit.as_ref() {
        log.info(
            "service_host",
            &format!(
                "scm_service_main service={} config={} policy={}",
                cfg.service_name,
                cfg.config_path.display(),
                cfg.policy_path.display()
            ),
        );
    }

    match run_engine_for_service(cfg, Some(status_handle), audit.as_ref()) {
        Ok(()) => {
            if let Some(log) = audit.as_ref() {
                log.flush();
            }
            set_status(status_handle, SERVICE_STOPPED, 0, 0, 0, 0, 0);
        }
        Err(err) => {
            let _ = fs::create_dir_all(&cfg.logs_dir);
            let _ = fs::write(&err_marker_path, format!("{err:#}"));
            if let Some(log) = audit.as_ref() {
                log.error("service_host", &format!("service_failed: {err:#}"));
                log.flush();
            }
            set_status(
                status_handle,
                SERVICE_STOPPED,
                0,
                ERROR_SERVICE_SPECIFIC_ERROR,
                1,
                0,
                0,
            );
        }
    }
}

pub fn open_windivert_with_retry(
    api: &Arc<WinDivertApi>,
    filter: &str,
    attempts: usize,
    delay: Duration,
) -> Result<Arc<EngineSession>> {
    let mut last_err = None;
    for idx in 0..attempts.max(1) {
        match EngineSession::open(api.clone(), filter, 0) {
            Ok(session) => return Ok(Arc::new(session)),
            Err(err) => {
                last_err = Some(err);
                if idx + 1 < attempts.max(1) {
                    std::thread::sleep(delay);
                }
            }
        }
    }
    Err(last_err.expect("at least one WinDivertOpen attempt"))
}

pub(crate) struct ProcessTrackingRuntime {
    pub map: Arc<ProcessSocketMap>,
    tracker: Arc<SocketTrackerSession>,
    pump_handle: Option<std::thread::JoinHandle<Result<u64>>>,
}

impl ProcessTrackingRuntime {
    pub(crate) fn shutdown_and_join(&mut self, audit: Option<&AuditLogger>, scope: &str) {
        self.tracker.shutdown();
        if let Some(handle) = self.pump_handle.take() {
            match handle.join() {
                Ok(Ok(events)) => {
                    if let Some(log) = audit {
                        log.info(scope, &format!("socket_tracker_stopped events={events}"));
                    }
                }
                Ok(Err(err)) => {
                    if let Some(log) = audit {
                        log.warn(scope, &format!("socket_tracker_err={err:#}"));
                    }
                }
                Err(_) => {
                    if let Some(log) = audit {
                        log.warn(scope, "socket_tracker_thread_panicked");
                    }
                }
            }
        }
    }
}

pub(crate) fn build_process_policy_config(app_cfg: &AppConfig) -> ProcessPolicyConfig {
    let mut proc_cfg = ProcessPolicyConfig {
        enabled: app_cfg.safety.process_bypass,
        discord_wide_udp: app_cfg.safety.process_bypass
            && app_cfg.safety.discord_any_udp_port
            && app_cfg.probe.enable_discord_voice,
        ..ProcessPolicyConfig::default()
    };
    for exe in &app_cfg.safety.blocked_game_processes {
        let norm = normalize_exe_name(exe);
        if !norm.is_empty() && !proc_cfg.exclude_processes.iter().any(|e| e == &norm) {
            proc_cfg.exclude_processes.push(norm);
        }
    }
    proc_cfg
}

pub(crate) fn build_configured_network_filter(app_cfg: &AppConfig, phys_if: Option<u32>) -> String {
    if app_cfg.probe.enable_discord_voice
        && app_cfg.safety.process_bypass
        && app_cfg.safety.discord_any_udp_port
    {
        build_safe_filter_with_process_mode(phys_if, true)
    } else {
        build_safe_filter(phys_if, app_cfg.probe.enable_discord_voice)
    }
}

pub(crate) fn start_process_tracker_if_enabled(
    api: &Arc<WinDivertApi>,
    proc_cfg: ProcessPolicyConfig,
    phys_if: Option<u32>,
    stop: &Arc<AtomicBool>,
    audit: Option<&AuditLogger>,
    scope: &str,
) -> Option<ProcessTrackingRuntime> {
    if !proc_cfg.enabled {
        return None;
    }

    let map = Arc::new(ProcessSocketMap::new(proc_cfg));
    let seeded = map.seed_from_os_tables();
    let tracker_filter = build_socket_tracker_filter(phys_if);
    match SocketTrackerSession::open(api.clone(), &tracker_filter, 0) {
        Ok(tracker) => {
            let tracker = Arc::new(tracker);
            let pump_handle = tracker.clone().spawn_background(stop.clone(), map.clone());
            if let Some(log) = audit {
                log.info(
                    scope,
                    &format!("socket_tracker_started seeded_endpoints={seeded}"),
                );
            }
            Some(ProcessTrackingRuntime {
                map,
                tracker,
                pump_handle: Some(pump_handle),
            })
        }
        Err(err) => {
            if let Some(log) = audit {
                log.warn(
                    scope,
                    &format!(
                        "socket_tracker_unavailable seeded_endpoints={seeded} fallback=network_only err={err:#}"
                    ),
                );
            }
            None
        }
    }
}

fn run_engine_for_service(
    cfg: &ServiceLaunchConfig,
    status_handle: Option<SERVICE_STATUS_HANDLE>,
    audit: Option<&AuditLogger>,
) -> Result<()> {
    let is_scm_service = status_handle.is_some();
    let app_cfg = if is_scm_service {
        AppConfig::load_for_service(&cfg.config_path).with_context(|| {
            format!(
                "failed to load service config {}",
                cfg.config_path.display()
            )
        })?
    } else {
        AppConfig::load_or_default(&cfg.config_path)
            .with_context(|| format!("failed to load config {}", cfg.config_path.display()))?
    };

    let mut dll_path = app_cfg.zapret_dir.join("bin").join("WinDivert.dll");
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        let bundled = exe_dir.join("bin").join("WinDivert.dll");
        if bundled.is_file()
            && zerodpi_engine::windivert::verify_windivert_integrity(&bundled).is_ok()
        {
            dll_path = bundled;
        }
    }

    if is_scm_service {
        let exe_path = strip_verbatim_prefix(&std::env::current_exe()?);
        let acl = Win32AclGuard;
        acl.verify_not_user_writable(&exe_path)?;
        acl.verify_not_user_writable(&cfg.config_path)?;
        acl.verify_not_user_writable(&cfg.policy_path)?;
        acl.verify_not_user_writable(&dll_path)?;
        if let Some(sys_parent) = dll_path.parent() {
            let sys_path = sys_parent.join("WinDivert64.sys");
            if sys_path.exists() {
                acl.verify_not_user_writable(&sys_path)?;
            }
        }
    }

    let raw = fs::read_to_string(&cfg.policy_path)
        .with_context(|| format!("failed to read policy file {}", cfg.policy_path.display()))?;
    let genome: StrategyGenome = serde_json::from_str(&raw)?;
    let bin_dir = dll_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| app_cfg.zapret_dir.join("bin"));
    if let Err(errs) = genome.validate(Some(&bin_dir)) {
        bail!("policy validation failed: {}", errs.join("; "));
    }
    let proc_cfg = build_process_policy_config(&app_cfg);
    let compiled = Arc::new(
        CompiledPolicy::compile(&genome, &app_cfg.zapret_dir)?
            .with_process_policy(proc_cfg.clone())
            .with_reflex_enabled(app_cfg.safety.live_reflex),
    );
    let hot_swap = PolicyHotSwap::new(compiled);

    let api = Arc::new(WinDivertApi::load(&dll_path)?);
    let phys_if = app_cfg
        .probe
        .direct_if_index
        .or_else(detect_physical_if_index);
    let filter = build_configured_network_filter(&app_cfg, phys_if);
    let conflicts = crate::win::process::check_conflicting_engines_live();
    if !conflicts.is_empty() {
        if !cfg.allow_coexist {
            bail!(
                "conflicting desync engine(s) active: {} (stop them first or pass --allow-coexist)",
                conflicts.join(", ")
            );
        }
        if let Some(log) = audit {
            log.warn(
                "run_policy",
                &format!("coexist_override conflicts={}", conflicts.join(",")),
            );
        }
    }
    let session = open_windivert_with_retry(&api, &filter, 6, Duration::from_millis(350))?;

    let stop = Arc::new(AtomicBool::new(false));
    let mut tracker_rt =
        start_process_tracker_if_enabled(&api, proc_cfg, phys_if, &stop, audit, "run_policy");
    if let Some(handle) = status_handle {
        if let Ok(mut guard) = ACTIVE_CONTROL.lock() {
            *guard = Some(ActiveServiceControl {
                stop_flag: stop.clone(),
                session: session.clone(),
                status_handle: handle as usize,
            });
        }
        set_status(
            handle,
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            0,
            0,
            0,
            0,
        );
    } else {
        install_ctrl_handler();
        let stop_watcher = stop.clone();
        let sess_for_ctrl = session.clone();
        std::thread::spawn(move || {
            while !is_ctrl_cancelled() {
                std::thread::sleep(Duration::from_millis(200));
            }
            stop_watcher.store(true, Ordering::SeqCst);
            sess_for_ctrl.shutdown();
        });
    }

    if let Some(log) = audit {
        log.info(
            "run_policy",
            &format!(
                "engine_started policy={} mode={}",
                genome.name,
                if status_handle.is_some() {
                    "scm"
                } else {
                    "console"
                }
            ),
        );
    }

    let loop_res = api.run_loop_with_processes(
        session.handle(),
        &stop,
        &hot_swap,
        tracker_rt.as_ref().map(|rt| &rt.map),
    );
    stop.store(true, Ordering::SeqCst);
    if let Some(rt) = tracker_rt.as_mut() {
        rt.shutdown_and_join(audit, "run_policy");
    }

    if status_handle.is_some()
        && let Ok(mut guard) = ACTIVE_CONTROL.lock()
    {
        *guard = None;
    }
    drop(session);

    let stats = loop_res?;
    if let Some(log) = audit {
        log.info(
            "run_policy",
            &format!(
                "engine_stopped seen={} desynced={} rsts_dropped={} quic={} discord_voice={} discord_proc_udp={} proc_excluded={} reflex_promoted={} reflex_hits={} reflex_protected_skips={} recv_err={} send_err={}",
                stats.packets_seen,
                stats.packets_desynced,
                stats.fake_rsts_dropped,
                stats.quic_desynced,
                stats.discord_voice_desynced,
                stats.discord_process_udp_desynced,
                stats.process_excluded,
                stats.reflex_promoted_hosts,
                stats.reflex_hits,
                stats.reflex_protected_skips,
                stats.recv_errors,
                stats.send_errors
            ),
        );
        log.log_memory("run_policy");
        log.flush();
    }

    Ok(())
}

/// Runs `zerodpi run-policy` as a native Windows Service under SCM, falling back cleanly
/// to interactive console mode if started directly from a terminal (error 1063).
pub fn run_policy_service(
    service_name: &str,
    config_path: &Path,
    policy_path: &Path,
    logs_dir: &Path,
    allow_coexist: bool,
) -> Result<()> {
    let clean_cfg = strip_verbatim_prefix(config_path);
    let clean_pol = strip_verbatim_prefix(policy_path);
    let resolved_logs = resolve_service_logs_dir(logs_dir, &clean_cfg);

    let launch = ServiceLaunchConfig {
        service_name: service_name.to_string(),
        config_path: clean_cfg,
        policy_path: clean_pol,
        logs_dir: resolved_logs,
        allow_coexist,
    };
    let _ = SERVICE_CONFIG.set(launch.clone());

    let mut wide_name = to_wide(service_name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: wide_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];

    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok != 0 {
        return Ok(());
    }

    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
        let audit = AuditLogger::new(&launch.logs_dir, "run-policy")?;
        println!(
            "ZeroDPI run-policy started in console mode (not under Windows SCM). Press Ctrl+C to stop."
        );
        return run_engine_for_service(&launch, None, Some(&audit));
    }

    bail!("StartServiceCtrlDispatcherW failed: {err}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_verbatim_prefix() {
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"\\?\C:\Project\GenZapret\config.yaml")),
            PathBuf::from(r"C:\Project\GenZapret\config.yaml")
        );
        assert_eq!(
            strip_verbatim_prefix(Path::new(r"C:\Project\GenZapret\config.yaml")),
            PathBuf::from(r"C:\Project\GenZapret\config.yaml")
        );
    }

    #[test]
    fn test_resolve_service_logs_dir_relative_to_config() {
        let logs =
            resolve_service_logs_dir(Path::new("logs"), Path::new(r"\\?\C:\ZeroDPI\config.yaml"));
        assert_eq!(logs, PathBuf::from(r"C:\ZeroDPI\logs"));

        let abs_logs = resolve_service_logs_dir(
            Path::new(r"C:\Custom\Logs"),
            Path::new(r"C:\ZeroDPI\config.yaml"),
        );
        assert_eq!(abs_logs, PathBuf::from(r"C:\Custom\Logs"));
    }
}
