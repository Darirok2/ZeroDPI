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
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use zerodpi_core::{AppConfig, AuditLogger, atomic_write};
use zerodpi_engine::policy::{CompiledPolicy, PolicyHotSwap};
use zerodpi_engine::process_map::{ProcessPolicyConfig, ProcessSocketMap, normalize_exe_name};
use zerodpi_engine::windivert::{
    EngineSession, SocketTrackerSession, WinDivertApi, build_safe_filter,
    build_safe_filter_with_process_mode, build_socket_tracker_filter, detect_physical_if_index,
};
use zerodpi_engine::{
    LiveDesyncCounters, LiveReflexTable, StrategyGenome, is_hard_protected_domain,
};

use super::acl::{PathAclGuard, Win32AclGuard};
use super::ipc_pipe::{
    CONTROL_PIPE_NAME, CpuPercentSampler, IpcPipeServer, IpcRequest, IpcResponse, LiveServiceStats,
    PipeSecurityMode, STATUS_PIPE_NAME, current_process_memory_mb,
};
use super::process::detect_active_games;
use super::turbo_guard::{GameTurboController, GameTurboTransition, build_game_turbo_genome};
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

    let audit = AuditLogger::new(&cfg.logs_dir, "run-policy")
        .ok()
        .map(Arc::new);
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

fn reload_policy_from_disk(
    policy_path: &Path,
    config_path: &Path,
    bin_dir: &Path,
    is_scm_service: bool,
    hot_swap: &PolicyHotSwap,
    turbo_controller: Option<&Arc<Mutex<GameTurboController>>>,
) -> Result<(String, String, u64)> {
    if is_scm_service {
        let acl = Win32AclGuard;
        acl.verify_not_user_writable(config_path)?;
        acl.verify_not_user_writable(policy_path)?;
    }

    let fresh_app_cfg = if is_scm_service {
        AppConfig::load_for_service(config_path)
            .with_context(|| format!("failed to load service config {}", config_path.display()))?
    } else {
        AppConfig::load_or_default(config_path)
            .with_context(|| format!("failed to load config {}", config_path.display()))?
    };

    let raw = fs::read_to_string(policy_path)
        .with_context(|| format!("failed to read policy file {}", policy_path.display()))?;
    let genome: StrategyGenome = serde_json::from_str(&raw)?;
    if let Err(errs) = genome.validate(Some(bin_dir)) {
        bail!("policy validation failed: {}", errs.join("; "));
    }

    let fresh_proc_cfg = build_process_policy_config(&fresh_app_cfg);
    let normal_compiled = Arc::new(
        CompiledPolicy::compile(&genome, &fresh_app_cfg.zapret_dir)?
            .with_process_policy(fresh_proc_cfg.clone())
            .with_reflex_enabled(fresh_app_cfg.safety.live_reflex),
    );
    let active_policy = if let Some(ctrl) = turbo_controller {
        let turbo_genome = build_game_turbo_genome(&genome);
        let turbo_compiled = Arc::new(
            CompiledPolicy::compile(&turbo_genome, &fresh_app_cfg.zapret_dir)?
                .with_process_policy(fresh_proc_cfg)
                .with_reflex_enabled(fresh_app_cfg.safety.live_reflex),
        );
        let mut guard = ctrl
            .lock()
            .map_err(|_| anyhow::anyhow!("game turbo controller mutex poisoned"))?;
        guard.update_policies(normal_compiled, turbo_compiled)
    } else {
        normal_compiled
    };
    let strategy_name = active_policy.genome_name.clone();
    let genome_hash = active_policy.genome_hash.clone();
    let generation = hot_swap.swap(active_policy);
    Ok((strategy_name, genome_hash, generation))
}

fn run_engine_for_service(
    cfg: &ServiceLaunchConfig,
    status_handle: Option<SERVICE_STATUS_HANDLE>,
    audit: Option<&Arc<AuditLogger>>,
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
    let turbo_genome = build_game_turbo_genome(&genome);
    let turbo_compiled = Arc::new(
        CompiledPolicy::compile(&turbo_genome, &app_cfg.zapret_dir)?
            .with_process_policy(proc_cfg.clone())
            .with_reflex_enabled(app_cfg.safety.live_reflex),
    );
    let turbo_controller = Arc::new(Mutex::new(GameTurboController::new(
        Arc::clone(&compiled),
        turbo_compiled,
    )));
    let hot_swap = Arc::new(PolicyHotSwap::new(compiled));
    let live_counters = Arc::new(LiveDesyncCounters::new());
    let shared_reflex = Arc::new(RwLock::new(LiveReflexTable::default()));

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
    let mut tracker_rt = start_process_tracker_if_enabled(
        &api,
        proc_cfg,
        phys_if,
        &stop,
        audit.map(Arc::as_ref),
        "run_policy",
    );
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

    fn normalize_user_domain_ipc(raw: &str) -> Result<String> {
        let mut s = raw.trim().to_ascii_lowercase();
        for pfx in ["https://", "http://"] {
            if let Some(rest) = s.strip_prefix(pfx) {
                s = rest.to_string();
            }
        }
        if let Some((host, _)) = s.split_once('/') {
            s = host.to_string();
        }
        if let Some((host, _)) = s.split_once(':') {
            s = host.to_string();
        }
        let clean = s.trim_matches('.').to_string();
        if clean.is_empty()
            || clean.len() > 253
            || clean.contains(char::is_whitespace)
            || !clean.contains('.')
            || !clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            bail!("invalid domain name: '{raw}'");
        }
        Ok(clean)
    }

    fn update_service_user_list_file(
        lists_dir: &Path,
        filename: &str,
        domain: &str,
        add: bool,
        is_scm_service: bool,
    ) -> Result<bool> {
        fs::create_dir_all(lists_dir)?;
        let path = lists_dir.join(filename);
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let mut lines: Vec<String> = existing
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToString::to_string)
            .collect();
        let changed = if add {
            if lines.iter().any(|l| l.eq_ignore_ascii_case(domain)) {
                false
            } else {
                lines.push(domain.to_string());
                true
            }
        } else {
            let before = lines.len();
            lines.retain(|l| !l.eq_ignore_ascii_case(domain));
            lines.len() != before
        };
        if !changed {
            return Ok(false);
        }
        let mut out = lines.join("\n");
        if !out.is_empty() {
            out.push('\n');
        }
        atomic_write(&path, out.as_bytes())?;
        if is_scm_service {
            let _ = Win32AclGuard.apply_admin_only_dacl(&path, false);
        }
        Ok(true)
    }

    let started_at = Instant::now();
    let cpu_sampler = Arc::new(CpuPercentSampler::new());
    let list_edit_lock = Arc::new(Mutex::new(()));
    let ipc_stop = Arc::new(AtomicBool::new(false));
    let ipc_handler: super::ipc_pipe::IpcRequestHandler = {
        let hot_swap = Arc::clone(&hot_swap);
        let turbo_controller = Arc::clone(&turbo_controller);
        let live_counters = Arc::clone(&live_counters);
        let policy_path = cfg.policy_path.clone();
        let config_path = cfg.config_path.clone();
        let bin_dir = bin_dir.clone();
        let audit = audit.cloned();
        let cpu_sampler = Arc::clone(&cpu_sampler);
        let engine_stop = Arc::clone(&stop);
        let list_edit_lock = Arc::clone(&list_edit_lock);

        Arc::new(move |req: IpcRequest| match req {
            IpcRequest::Ping => IpcResponse::Pong {
                version: env!("CARGO_PKG_VERSION").to_string(),
                pid: std::process::id(),
            },
            IpcRequest::GetStats => {
                let policy = hot_swap.snapshot();
                let (memory_rss_mb, memory_private_mb) = current_process_memory_mb();
                IpcResponse::Stats(LiveServiceStats {
                    pid: std::process::id(),
                    uptime_secs: started_at.elapsed().as_secs(),
                    strategy_name: policy.genome_name.clone(),
                    genome_hash: policy.genome_hash.clone(),
                    policy_generation: hot_swap.generation(),
                    memory_rss_mb,
                    memory_private_mb,
                    cpu_percent: cpu_sampler.sample(),
                    stats: live_counters.snapshot(),
                })
            }
            IpcRequest::GetStatus => {
                let policy = hot_swap.snapshot();
                IpcResponse::Status {
                    running: !engine_stop.load(Ordering::Acquire),
                    mode: if is_scm_service { "scm" } else { "console" }.to_string(),
                    strategy_name: policy.genome_name.clone(),
                    genome_hash: policy.genome_hash.clone(),
                    uptime_secs: started_at.elapsed().as_secs(),
                }
            }
            IpcRequest::ReloadLists => {
                match reload_policy_from_disk(
                    &policy_path,
                    &config_path,
                    &bin_dir,
                    is_scm_service,
                    &hot_swap,
                    Some(&turbo_controller),
                ) {
                    Ok((strategy_name, genome_hash, generation)) => {
                        let reloaded_at_unix = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        if let Some(log) = audit.as_ref() {
                            log.info(
                                "ipc_pipe",
                                &format!(
                                    "policy_reloaded strategy={strategy_name} hash={genome_hash} generation={generation}"
                                ),
                            );
                        }
                        IpcResponse::Reloaded {
                            strategy_name,
                            genome_hash,
                            generation,
                            reloaded_at_unix,
                        }
                    }
                    Err(err) => {
                        if let Some(log) = audit.as_ref() {
                            log.warn("ipc_pipe", &format!("policy_reload_failed: {err:#}"));
                        }
                        IpcResponse::Error {
                            message: format!("{err:#}"),
                        }
                    }
                }
            }
            IpcRequest::AddUserDomain { domain, exclude } => {
                let clean = match normalize_user_domain_ipc(&domain) {
                    Ok(d) => d,
                    Err(err) => {
                        return IpcResponse::Error {
                            message: format!("{err:#}"),
                        };
                    }
                };
                if !exclude && is_hard_protected_domain(&clean) {
                    return IpcResponse::Error {
                        message: format!(
                            "Домен '{clean}' защищён Bank/Gov/Riot LOCK — добавление в обход запрещено."
                        ),
                    };
                }
                let _lock = list_edit_lock.lock().unwrap_or_else(|p| p.into_inner());
                let zapret_dir = bin_dir
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| bin_dir.clone());
                let lists_dir = zapret_dir.join("lists");
                let filename = if exclude {
                    "list-exclude-user.txt"
                } else {
                    "list-general-user.txt"
                };
                let changed = match update_service_user_list_file(
                    &lists_dir,
                    filename,
                    &clean,
                    true,
                    is_scm_service,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        return IpcResponse::Error {
                            message: format!("failed updating {filename}: {err:#}"),
                        };
                    }
                };
                match reload_policy_from_disk(
                    &policy_path,
                    &config_path,
                    &bin_dir,
                    is_scm_service,
                    &hot_swap,
                    Some(&turbo_controller),
                ) {
                    Ok((_, _, generation)) => IpcResponse::DomainUpdated {
                        domain: clean,
                        exclude,
                        changed,
                        generation,
                    },
                    Err(err) => IpcResponse::Error {
                        message: format!("domain saved but reload failed: {err:#}"),
                    },
                }
            }
            IpcRequest::RemoveUserDomain { domain, exclude } => {
                let clean = match normalize_user_domain_ipc(&domain) {
                    Ok(d) => d,
                    Err(err) => {
                        return IpcResponse::Error {
                            message: format!("{err:#}"),
                        };
                    }
                };
                let _lock = list_edit_lock.lock().unwrap_or_else(|p| p.into_inner());
                let zapret_dir = bin_dir
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| bin_dir.clone());
                let lists_dir = zapret_dir.join("lists");
                let filename = if exclude {
                    "list-exclude-user.txt"
                } else {
                    "list-general-user.txt"
                };
                let changed = match update_service_user_list_file(
                    &lists_dir,
                    filename,
                    &clean,
                    false,
                    is_scm_service,
                ) {
                    Ok(c) => c,
                    Err(err) => {
                        return IpcResponse::Error {
                            message: format!("failed updating {filename}: {err:#}"),
                        };
                    }
                };
                match reload_policy_from_disk(
                    &policy_path,
                    &config_path,
                    &bin_dir,
                    is_scm_service,
                    &hot_swap,
                    Some(&turbo_controller),
                ) {
                    Ok((_, _, generation)) => IpcResponse::DomainUpdated {
                        domain: clean,
                        exclude,
                        changed,
                        generation,
                    },
                    Err(err) => IpcResponse::Error {
                        message: format!("domain removed but reload failed: {err:#}"),
                    },
                }
            }
        })
    };

    let mut ipc_server = match IpcPipeServer::spawn(
        CONTROL_PIPE_NAME,
        PipeSecurityMode::AdminOnly,
        Arc::clone(&ipc_stop),
        Arc::clone(&ipc_handler),
    ) {
        Ok(srv) => {
            if let Some(log) = audit {
                log.info("ipc_pipe", &format!("listening pipe={CONTROL_PIPE_NAME}"));
            }
            Some(srv)
        }
        Err(err) => {
            if let Some(log) = audit {
                log.warn(
                    "ipc_pipe",
                    &format!("ipc_pipe_unavailable pipe={CONTROL_PIPE_NAME} err={err:#}"),
                );
            }
            None
        }
    };

    let mut status_ipc_server = match IpcPipeServer::spawn(
        STATUS_PIPE_NAME,
        PipeSecurityMode::AuthenticatedLocal,
        ipc_stop,
        ipc_handler,
    ) {
        Ok(srv) => {
            if let Some(log) = audit {
                log.info("ipc_pipe", &format!("listening pipe={STATUS_PIPE_NAME}"));
            }
            Some(srv)
        }
        Err(err) => {
            if let Some(log) = audit {
                log.warn(
                    "ipc_pipe",
                    &format!("status_ipc_pipe_unavailable pipe={STATUS_PIPE_NAME} err={err:#}"),
                );
            }
            None
        }
    };

    let turbo_handle = {
        let stop = Arc::clone(&stop);
        let hot_swap = Arc::clone(&hot_swap);
        let controller = Arc::clone(&turbo_controller);
        let extra_blocked = app_cfg.safety.blocked_game_processes.clone();
        let audit = audit.cloned();
        std::thread::Builder::new()
            .name("game_turbo_guard".to_string())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    let detected = detect_active_games(&extra_blocked);
                    let transition = match controller.lock() {
                        Ok(mut guard) => guard.poll_step(&detected, &hot_swap),
                        Err(_) => GameTurboTransition::None,
                    };
                    match transition {
                        GameTurboTransition::Entered(games) => {
                            if let Some(log) = audit.as_ref() {
                                log.info(
                                    "game_turbo",
                                    &format!("game_turbo_entered games={}", games.join(",")),
                                );
                            }
                        }
                        GameTurboTransition::Exited => {
                            if let Some(log) = audit.as_ref() {
                                log.info("game_turbo", "game_turbo_exited");
                            }
                        }
                        GameTurboTransition::None => {}
                    }

                    for _ in 0..12 {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(250));
                    }
                }
            })
            .context("failed to spawn game_turbo_guard thread")?
    };

    let loop_res = api.run_loop_with_telemetry(
        session.handle(),
        &stop,
        &hot_swap,
        tracker_rt.as_ref().map(|rt| &rt.map),
        Some(&shared_reflex),
        Some(&live_counters),
    );
    stop.store(true, Ordering::SeqCst);
    let _ = turbo_handle.join();
    if let Some(srv) = status_ipc_server.as_mut() {
        srv.shutdown_and_join();
    }
    if let Some(srv) = ipc_server.as_mut() {
        srv.shutdown_and_join();
    }
    if let Some(rt) = tracker_rt.as_mut() {
        rt.shutdown_and_join(audit.map(Arc::as_ref), "run_policy");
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
        let audit = Arc::new(AuditLogger::new(&launch.logs_dir, "run-policy")?);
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

    #[test]
    fn test_reload_policy_from_disk_recompiles_lists_and_bumps_generation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zapret_dir = dir.path().join("zapret");
        let bin_dir = zapret_dir.join("bin");
        let lists_dir = zapret_dir.join("lists");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&lists_dir).unwrap();
        fs::write(bin_dir.join("WinDivert.dll"), b"stub").unwrap();

        let cfg_path = dir.path().join("config.yaml");
        let app_cfg = AppConfig {
            zapret_dir: zapret_dir.clone(),
            ..AppConfig::default()
        };
        app_cfg.save_yaml_atomic(&cfg_path).unwrap();

        let genome = zerodpi_engine::builtin_fallback_seeds(&[])
            .into_iter()
            .next()
            .expect("fallback seed");
        let policy_path = dir.path().join("active_policy.json");
        fs::write(&policy_path, serde_json::to_vec_pretty(&genome).unwrap()).unwrap();

        let list_general = lists_dir.join("list-general.txt");
        fs::write(&list_general, "example-before.com\n").unwrap();

        let initial = Arc::new(CompiledPolicy::compile(&genome, &zapret_dir).unwrap());
        let hot_swap = PolicyHotSwap::new(initial);
        assert!(!hot_swap.snapshot().is_host_included("example-after.com"));
        assert_eq!(hot_swap.generation(), 1);

        fs::write(&list_general, "example-before.com\nexample-after.com\n").unwrap();
        let (name, hash, generation) =
            reload_policy_from_disk(&policy_path, &cfg_path, &bin_dir, false, &hot_swap, None)
                .expect("reload_policy_from_disk");

        assert_eq!(name, genome.name);
        assert!(!hash.is_empty());
        assert_eq!(generation, 2);
        assert!(hot_swap.snapshot().is_host_included("example-after.com"));
    }

    #[test]
    fn test_reload_policy_from_disk_preserves_active_game_turbo_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let zapret_dir = dir.path().join("zapret");
        let bin_dir = zapret_dir.join("bin");
        let lists_dir = zapret_dir.join("lists");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&lists_dir).unwrap();
        fs::write(bin_dir.join("WinDivert.dll"), b"stub").unwrap();

        let cfg_path = dir.path().join("config.yaml");
        let app_cfg = AppConfig {
            zapret_dir: zapret_dir.clone(),
            ..AppConfig::default()
        };
        app_cfg.save_yaml_atomic(&cfg_path).unwrap();

        let genome = zerodpi_engine::builtin_fallback_seeds(&[])
            .into_iter()
            .next()
            .expect("fallback seed");
        let turbo_genome = build_game_turbo_genome(&genome);
        let policy_path = dir.path().join("active_policy.json");
        fs::write(&policy_path, serde_json::to_vec_pretty(&genome).unwrap()).unwrap();

        let list_general = lists_dir.join("list-general.txt");
        fs::write(&list_general, "example-before.com\n").unwrap();

        let initial_normal = Arc::new(CompiledPolicy::compile(&genome, &zapret_dir).unwrap());
        let initial_turbo = Arc::new(CompiledPolicy::compile(&turbo_genome, &zapret_dir).unwrap());
        let hot_swap = PolicyHotSwap::new(Arc::clone(&initial_normal));
        let turbo_ctrl = Arc::new(Mutex::new(GameTurboController::new(
            initial_normal,
            initial_turbo,
        )));

        {
            let mut guard = turbo_ctrl.lock().unwrap();
            assert_eq!(
                guard.poll_step(&["VALORANT.exe".to_string()], &hot_swap),
                GameTurboTransition::Entered(vec!["VALORANT.exe".to_string()])
            );
        }
        assert_eq!(hot_swap.snapshot().genome_id, turbo_genome.id);

        fs::write(&list_general, "example-before.com\nexample-after.com\n").unwrap();
        let (name, _hash, generation) = reload_policy_from_disk(
            &policy_path,
            &cfg_path,
            &bin_dir,
            false,
            &hot_swap,
            Some(&turbo_ctrl),
        )
        .expect("reload_policy_from_disk");

        assert_eq!(name, turbo_genome.name);
        assert_eq!(generation, 3);
        assert_eq!(hot_swap.snapshot().genome_id, turbo_genome.id);
        assert!(hot_swap.snapshot().is_host_included("example-after.com"));
    }
}
