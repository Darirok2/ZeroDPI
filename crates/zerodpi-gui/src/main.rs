#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! ZeroDPI Desktop (`zerodpi-gui`) entrypoint launching the local 7-tab Tactical Deck UI.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
#[cfg(not(windows))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::oneshot;
#[cfg(not(windows))]
use zerodpi_core::AuditLogger;
use zerodpi_gui::server::{GuiConfig, GuiServer, is_elevated_admin};
use zerodpi_tray::ipc_client::CONTROL_PIPE_NAME;

#[derive(Debug, Parser)]
#[command(
    name = "zerodpi-gui",
    version,
    about = "ZeroDPI Desktop 7-tab Tactical Deck launcher"
)]
struct CliArgs {
    /// Loopback port for the local GUI HTTP server (0 chooses a free ephemeral port).
    #[arg(long, default_value_t = 0)]
    port: u16,

    /// Root directory containing `config.yaml`, `lists/`, and `zerodpi.exe`.
    #[arg(long, default_value = ".")]
    zapret_dir: PathBuf,

    /// Windows Named Pipe endpoint.
    #[arg(long, default_value = CONTROL_PIPE_NAME)]
    pipe: String,

    /// Print the authenticated URL without opening a GUI window.
    #[arg(long)]
    no_open: bool,

    /// Do not prompt for UAC elevation on startup.
    #[arg(long)]
    no_elevate: bool,
}

fn clean_windows_path(p: &Path) -> PathBuf {
    let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = canon.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        canon
    }
}

fn resolve_effective_zapret_dir(raw: &Path) -> PathBuf {
    if raw == Path::new(".") {
        if let Ok(exe) = std::env::current_exe()
            && let Some(dir) = exe.parent()
            && (dir.join("zerodpi.exe").is_file()
                || dir.join("bin").join("WinDivert.dll").is_file())
        {
            return clean_windows_path(dir);
        }
        if let Ok(cwd) = std::env::current_dir() {
            return clean_windows_path(&cwd);
        }
    }
    clean_windows_path(raw)
}

fn gui_mutex_name(pipe: &str) -> String {
    if pipe == CONTROL_PIPE_NAME {
        return r"Local\ZeroDPI_GUI_SingleInstance_v1".to_string();
    }
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in pipe.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!(r"Local\ZeroDPI_GUI_SingleInstance_v1_{hash:016x}")
}

#[cfg(windows)]
struct GuiInstanceGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for GuiInstanceGuard {
    fn drop(&mut self) {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
        }
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn acquire_gui_single_instance(name: &str) -> Option<GuiInstanceGuard> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_ALREADY_EXISTS: u32 = 183;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateMutexW(
            attrs: *mut std::ffi::c_void,
            initial_owner: i32,
            name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
    }

    let wide_name: Vec<u16> = OsStr::new(name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, wide_name.as_ptr()) };
    let err = unsafe { GetLastError() };
    if handle.is_null() {
        if err == ERROR_ACCESS_DENIED {
            return None;
        }
        return Some(GuiInstanceGuard(std::ptr::null_mut()));
    }
    if err == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    Some(GuiInstanceGuard(handle))
}

#[cfg(windows)]
fn is_gui_instance_running(name: &str) -> bool {
    acquire_gui_single_instance(name).is_none()
}

#[cfg(windows)]
fn focus_existing_gui_window() {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    const GW_OWNER: u32 = 4;
    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn FindWindowExW(
            hwnd_parent: *mut c_void,
            hwnd_child_after: *mut c_void,
            lpsz_class: *const u16,
            lpsz_window: *const u16,
        ) -> *mut c_void;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, process_id: *mut u32) -> u32;
        fn GetWindow(hwnd: *mut c_void, u_cmd: u32) -> *mut c_void;
        fn GetClassNameW(hwnd: *mut c_void, lp_class_name: *mut u16, n_max_count: i32) -> i32;
        fn IsIconic(hwnd: *mut c_void) -> i32;
        fn ShowWindow(hwnd: *mut c_void, n_cmd_show: i32) -> i32;
        fn BringWindowToTop(hwnd: *mut c_void) -> i32;
        fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    }

    let title_w: Vec<u16> = OsStr::new("ZeroDPI")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let self_pid = std::process::id();
    let mut prev: *mut c_void = null_mut();

    loop {
        let hwnd = unsafe { FindWindowExW(null_mut(), prev, null_mut(), title_w.as_ptr()) };
        if hwnd.is_null() {
            break;
        }
        prev = hwnd;

        let mut owner_pid: u32 = 0;
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut owner_pid);
        }
        if owner_pid == self_pid {
            continue;
        }
        if unsafe { !GetWindow(hwnd, GW_OWNER).is_null() } {
            continue;
        }
        let mut cls_buf = [0u16; 64];
        let cls_len = unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
        if cls_len > 0 {
            let cls = String::from_utf16_lossy(&cls_buf[..cls_len as usize]);
            if cls == "CabinetWClass" || cls == "ExploreWClass" {
                continue;
            }
        }
        let cmd = if unsafe { IsIconic(hwnd) } != 0 {
            SW_RESTORE
        } else {
            SW_SHOW
        };
        unsafe {
            let _ = ShowWindow(hwnd, cmd);
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
        }
        break;
    }
}

#[cfg(windows)]
fn relaunch_elevated(zapret_dir: &Path, port: u16, pipe: &str) -> bool {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;

    const SW_HIDE: i32 = 0;

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let dir_str = zapret_dir.to_string_lossy();
    let dir_clean = dir_str.trim_end_matches('\\').replace('"', "");
    let params = format!(
        "--no-elevate --port {port} --zapret-dir \"{}\" --pipe \"{}\"",
        dir_clean,
        pipe.replace('"', "")
    );
    let op_w = wide(OsStr::new("runas"));
    let exe_w = wide(exe.as_os_str());
    let par_w = wide(OsStr::new(&params));
    let cwd_w = wide(zapret_dir.as_os_str());

    let rc = unsafe {
        ShellExecuteW(
            null_mut(),
            op_w.as_ptr(),
            exe_w.as_ptr(),
            par_w.as_ptr(),
            cwd_w.as_ptr(),
            SW_HIDE,
        )
    };
    rc > 32
}

#[cfg(windows)]
fn spawn_sibling_tray(zapret_dir: &Path) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let tray_exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("zerodpi-tray.exe")))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| zapret_dir.join("zerodpi-tray.exe"));
    if tray_exe.is_file() {
        let dir_arg = zapret_dir.to_string_lossy().to_string();
        if is_elevated_admin()
            && try_spawn_unelevated_process(
                &tray_exe,
                &["--zapret-dir".to_string(), dir_arg],
                CREATE_NO_WINDOW,
            )
        {
            return;
        }
        let _ = Command::new(&tray_exe)
            .arg("--zapret-dir")
            .arg(zapret_dir)
            .current_dir(zapret_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
}

#[cfg(windows)]
fn try_spawn_unelevated_process(exe: &Path, args: &[String], creation_flags: u32) -> bool {
    use std::ffi::{OsStr, c_void};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_QUERY: u32 = 0x0008;
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const SECURITY_IMPERSONATION: i32 = 2;
    const TOKEN_PRIMARY: i32 = 1;
    const LOGON_WITH_PROFILE: u32 = 0x0000_0001;

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetShellWindow() -> *mut c_void;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, lpdw_process_id: *mut u32) -> u32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(proc_h: *mut c_void, access: u32, tok: *mut *mut c_void) -> i32;
        fn DuplicateTokenEx(
            existing: *mut c_void,
            desired_access: u32,
            attrs: *const c_void,
            impersonation_level: i32,
            token_type: i32,
            new_token: *mut *mut c_void,
        ) -> i32;
        fn CreateProcessWithTokenW(
            h_token: *mut c_void,
            dw_logon_flags: u32,
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    let shell_hwnd = unsafe { GetShellWindow() };
    if shell_hwnd.is_null() {
        return false;
    }
    let mut shell_pid: u32 = 0;
    unsafe {
        let _ = GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
    }
    if shell_pid == 0 {
        return false;
    }

    let shell_proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid) };
    if shell_proc.is_null() {
        return false;
    }
    let mut shell_tok: *mut c_void = null_mut();
    let tok_ok = unsafe {
        OpenProcessToken(
            shell_proc,
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
            &mut shell_tok,
        )
    };
    unsafe {
        let _ = CloseHandle(shell_proc);
    }
    if tok_ok == 0 || shell_tok.is_null() {
        return false;
    }

    let mut primary_tok: *mut c_void = null_mut();
    let dup_ok = unsafe {
        DuplicateTokenEx(
            shell_tok,
            MAXIMUM_ALLOWED,
            null(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut primary_tok,
        )
    };
    unsafe {
        let _ = CloseHandle(shell_tok);
    }
    if dup_ok == 0 || primary_tok.is_null() {
        return false;
    }

    let mut cmdline = format!("\"{}\"", exe.to_string_lossy().replace('"', ""));
    for arg in args {
        cmdline.push(' ');
        if arg.contains([' ', '\t', '"']) {
            cmdline.push('"');
            cmdline.push_str(&arg.replace('"', "\\\""));
            cmdline.push('"');
        } else {
            cmdline.push_str(arg);
        }
    }

    let app_w = wide(exe.as_os_str());
    let mut cmd_w = wide(OsStr::new(&cmdline));
    let mut si: StartupInfoW = unsafe { std::mem::zeroed() };
    si.cb = size_of::<StartupInfoW>() as u32;
    let mut pi = ProcessInformation {
        h_process: null_mut(),
        h_thread: null_mut(),
        dw_process_id: 0,
        dw_thread_id: 0,
    };

    let created = unsafe {
        CreateProcessWithTokenW(
            primary_tok,
            LOGON_WITH_PROFILE,
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            creation_flags,
            null(),
            null(),
            &si,
            &mut pi,
        )
    };
    unsafe {
        let _ = CloseHandle(primary_tok);
    }
    if created == 0 {
        return false;
    }
    if !pi.h_thread.is_null() {
        unsafe {
            let _ = CloseHandle(pi.h_thread);
        }
    }
    if !pi.h_process.is_null() {
        unsafe {
            let _ = CloseHandle(pi.h_process);
        }
    }
    true
}

#[cfg_attr(not(windows), allow(dead_code))]
fn resolve_app_root() -> Option<PathBuf> {
    std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|l| PathBuf::from(l).join("ZeroDPI"))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn cleanup_legacy_browser_profiles(app_root: &Path) {
    let _ = std::fs::remove_dir_all(app_root.join("gui-profile"));
    let _ = std::fs::remove_dir_all(app_root.join("gui-profile-v2"));
}

#[cfg(not(windows))]
const IDLE_TICK_SECS: u64 = 15;
#[cfg(not(windows))]
const IDLE_MAX_STALE_TICKS: u32 = 20;

#[cfg_attr(windows, allow(dead_code))]
fn advance_idle_ticks(
    prev_reqs: &mut u64,
    stale_ticks: &mut u32,
    cur_reqs: u64,
    max_stale_ticks: u32,
) -> bool {
    if cur_reqs != *prev_reqs {
        *prev_reqs = cur_reqs;
        *stale_ticks = 0;
        false
    } else {
        *stale_ticks = stale_ticks.saturating_add(1);
        *stale_ticks >= max_stale_ticks
    }
}

#[cfg(not(windows))]
fn run_sleep_safe_idle_monitor<F: FnOnce()>(
    req_count: Arc<AtomicU64>,
    audit: Option<Arc<AuditLogger>>,
    fire: F,
) {
    let mut prev_reqs = req_count.load(Ordering::Acquire);
    let mut stale_ticks = 0u32;
    loop {
        std::thread::sleep(Duration::from_secs(IDLE_TICK_SECS));
        let cur_reqs = req_count.load(Ordering::Acquire);
        if advance_idle_ticks(
            &mut prev_reqs,
            &mut stale_ticks,
            cur_reqs,
            IDLE_MAX_STALE_TICKS,
        ) {
            if let Some(ref log) = audit {
                log.info(
                    "gui",
                    &format!("shutdown_idle_timeout req_count={cur_reqs}"),
                );
            }
            fire();
            break;
        }
    }
}

fn main() -> Result<()> {
    let args = CliArgs::parse();
    let effective_dir = resolve_effective_zapret_dir(&args.zapret_dir);
    let gui_mutex = (!args.no_open).then(|| gui_mutex_name(&args.pipe));

    #[cfg(windows)]
    if let Some(ref mutex_name) = gui_mutex
        && !args.no_elevate
        && !is_elevated_admin()
        && is_gui_instance_running(mutex_name)
    {
        focus_existing_gui_window();
        return Ok(());
    }

    #[cfg(windows)]
    if !args.no_elevate
        && !args.no_open
        && !is_elevated_admin()
        && relaunch_elevated(&effective_dir, args.port, &args.pipe)
    {
        return Ok(());
    }

    #[cfg(windows)]
    let _single_instance = if let Some(ref mutex_name) = gui_mutex {
        match acquire_gui_single_instance(mutex_name) {
            Some(guard) => Some(guard),
            None => {
                focus_existing_gui_window();
                return Ok(());
            }
        }
    } else {
        None
    };

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), args.port);
    let config = GuiConfig::with_random_token(bind_addr, effective_dir.clone(), Some(args.pipe))?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;

    let server = rt.block_on(GuiServer::bind(config))?;
    let url = server.auth_url();
    let auth_token = server.auth_token().to_string();
    let port = server.local_addr().port();
    #[cfg(not(windows))]
    let req_count = server.request_count_handle();
    #[cfg(windows)]
    let _req_count = server.request_count_handle();
    let audit = server.audit_handle();
    println!("[zerodpi-gui] Tactical Deck UI: {url}");

    let (tx, rx) = oneshot::channel::<()>();
    let shutdown_slot = Arc::new(Mutex::new(Some(tx)));
    let trigger_shutdown = {
        let slot = Arc::clone(&shutdown_slot);
        move || {
            if let Ok(mut guard) = slot.lock()
                && let Some(sender) = guard.take()
            {
                let _ = sender.send(());
            }
        }
    };

    let server_task = rt.spawn(server.run_until_shutdown(rx));

    #[cfg(windows)]
    let native_hwnd_slot = Arc::new(AtomicIsize::new(0));

    let fire_ctrlc = trigger_shutdown.clone();
    #[cfg(windows)]
    let ctrlc_hwnd_slot = Arc::clone(&native_hwnd_slot);
    rt.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            fire_ctrlc();
            #[cfg(windows)]
            {
                let raw_hwnd = ctrlc_hwnd_slot.load(Ordering::SeqCst);
                if raw_hwnd != 0 {
                    use std::ffi::c_void;
                    #[link(name = "user32")]
                    unsafe extern "system" {
                        fn PostMessageW(
                            hwnd: *mut c_void,
                            msg: u32,
                            wparam: usize,
                            lparam: isize,
                        ) -> i32;
                    }
                    unsafe {
                        let _ = PostMessageW(
                            raw_hwnd as *mut c_void,
                            zerodpi_gui::native_ui::api_client::WM_APP_SHUTDOWN,
                            0,
                            0,
                        );
                    }
                }
            }
        }
    });

    if args.no_open {
        let _ = &auth_token;
        return match rt.block_on(server_task) {
            Ok(res) => res,
            Err(e) => Err(e.into()),
        };
    }

    #[cfg(windows)]
    {
        if let Some(ref root) = resolve_app_root() {
            cleanup_legacy_browser_profiles(root);
        }
        spawn_sibling_tray(&effective_dir);
        let code = zerodpi_gui::native_ui::run_native_win32_gui(
            port,
            &auth_token,
            &effective_dir,
            rt.handle().clone(),
            audit.clone(),
            Arc::clone(&native_hwnd_slot),
        )?;
        if let Some(ref log) = audit {
            log.info("gui", &format!("native_window_closed exit_code={code}"));
        }
        trigger_shutdown();
        let _ =
            rt.block_on(async { tokio::time::timeout(Duration::from_secs(3), server_task).await });
        Ok(())
    }

    #[cfg(not(windows))]
    {
        if let Some(ref log) = audit {
            log.info(
                "gui",
                &format!("webview_fallback mode=non_windows port={port}"),
            );
        }
        let fire_idle = trigger_shutdown.clone();
        let req_idle = Arc::clone(&req_count);
        let audit_idle = audit.clone();
        std::thread::spawn(move || {
            run_sleep_safe_idle_monitor(req_idle, audit_idle, fire_idle);
        });
        match rt.block_on(server_task) {
            Ok(res) => res,
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_tick_counter_resets_on_activity_and_triggers_at_threshold() {
        let mut prev_reqs = 5u64;
        let mut stale_ticks = 0u32;
        assert!(!advance_idle_ticks(&mut prev_reqs, &mut stale_ticks, 5, 3));
        assert_eq!(stale_ticks, 1);
        assert!(!advance_idle_ticks(&mut prev_reqs, &mut stale_ticks, 5, 3));
        assert_eq!(stale_ticks, 2);

        // Activity arrives -> resets stale tick streak
        assert!(!advance_idle_ticks(&mut prev_reqs, &mut stale_ticks, 6, 3));
        assert_eq!(prev_reqs, 6);
        assert_eq!(stale_ticks, 0);

        // Three stale ticks reach threshold
        assert!(!advance_idle_ticks(&mut prev_reqs, &mut stale_ticks, 6, 3));
        assert!(!advance_idle_ticks(&mut prev_reqs, &mut stale_ticks, 6, 3));
        assert!(advance_idle_ticks(&mut prev_reqs, &mut stale_ticks, 6, 3));
    }

    #[test]
    fn gui_mutex_name_uses_canonical_default_and_hashes_custom_pipes() {
        assert_eq!(
            gui_mutex_name(CONTROL_PIPE_NAME),
            r"Local\ZeroDPI_GUI_SingleInstance_v1"
        );
        let custom_a = gui_mutex_name(r"\\.\pipe\zerodpi_test_a");
        let custom_b = gui_mutex_name(r"\\.\pipe\zerodpi_test_b");
        assert!(custom_a.starts_with(r"Local\ZeroDPI_GUI_SingleInstance_v1_"));
        assert_ne!(custom_a, custom_b);
        assert_eq!(custom_a.matches('\\').count(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn gui_single_instance_mutex_blocks_second_acquire_until_dropped() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let name = format!(r"Local\ZeroDPI_GUI_Test_{}_{}", std::process::id(), nonce);
        assert!(!is_gui_instance_running(&name));
        let guard = acquire_gui_single_instance(&name).expect("first mutex acquire must succeed");
        assert!(is_gui_instance_running(&name));
        assert!(acquire_gui_single_instance(&name).is_none());
        drop(guard);
        assert!(!is_gui_instance_running(&name));
    }
}
