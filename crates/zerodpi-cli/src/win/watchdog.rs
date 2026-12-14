//! Triple-layer service safety:
//! 1. RAII ServicePauseGuard (Drop always restarts paused services and writes `"CLEAN"` only when all succeed)
//! 2. SetConsoleCtrlHandler catching Ctrl+C / console close cleanly
//! 3. Independent `__watchdog` child process watching parent PID/handle; rescues services on crash/SIGKILL.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{INFINITE, OpenProcess, WaitForSingleObject};
use zerodpi_core::AuditLogger;

const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_INVALID_PARAMETER: i32 = 87;

use super::scm::{ServiceApi, Win32ServiceApi, start_service};

static CTRL_CANCELLED: AtomicBool = AtomicBool::new(false);
static CTRL_HANDLER_REFS: AtomicUsize = AtomicUsize::new(0);
static SENTINEL_SEQ: AtomicU64 = AtomicU64::new(1);

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    CTRL_CANCELLED.store(true, Ordering::SeqCst);
    1 // Handled cleanly so Drop runs!
}

pub fn install_ctrl_handler() {
    CTRL_CANCELLED.store(false, Ordering::SeqCst);
    if CTRL_HANDLER_REFS.fetch_add(1, Ordering::SeqCst) == 0 {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
        }
    }
}

fn uninstall_ctrl_handler() {
    if CTRL_HANDLER_REFS
        .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            Some(v.saturating_sub(1))
        })
        .unwrap_or(0)
        == 1
    {
        unsafe {
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        }
    }
}

pub fn is_ctrl_cancelled() -> bool {
    CTRL_CANCELLED.load(Ordering::SeqCst)
}

fn is_pid_alive(pid: u32) -> bool {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return true; // Fail safe: assume alive if snapshot temporarily unavailable
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = false;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if entry.th32ProcessID == pid {
                    found = true;
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
        found
    }
}

pub fn run_watchdog_mode(parent_pid: u32, service_name: &str, sentinel_path: &Path) -> Result<()> {
    wait_for_parent_exit(parent_pid);

    let clean = fs::read_to_string(sentinel_path)
        .map(|s| s.trim() == "CLEAN")
        .unwrap_or(false);
    let _ = fs::remove_file(sentinel_path);

    if !clean {
        let mut errs = Vec::new();
        for svc in service_name
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let mut started = false;
            for attempt in 0..3 {
                match start_service(svc, Duration::from_secs(15)) {
                    Ok(()) => {
                        started = true;
                        break;
                    }
                    Err(e) => {
                        if attempt == 2 {
                            errs.push(format!("{svc}: {e:#}"));
                        } else {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    }
                }
            }
            let _ = started;
        }
        if !errs.is_empty() {
            bail!("watchdog rescue partial failure: {}", errs.join("; "));
        }
    }
    Ok(())
}

fn wait_for_parent_exit(parent_pid: u32) {
    let deadline = Instant::now() + Duration::from_secs(30 * 60);
    loop {
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, parent_pid) };
        if !handle.is_null() {
            unsafe {
                let _ = WaitForSingleObject(handle, INFINITE);
                let _ = CloseHandle(handle);
            }
            return;
        }
        let err = std::io::Error::last_os_error().raw_os_error();
        if err == Some(ERROR_INVALID_PARAMETER) {
            // PID is no longer active in Windows process table
            return;
        }
        // ERROR_ACCESS_DENIED (5) or transient issue: never immediately assume parent crashed!
        if !is_pid_alive(parent_pid) || Instant::now() >= deadline {
            return;
        }
        let sleep_ms = if err == Some(ERROR_ACCESS_DENIED) {
            250
        } else {
            150
        };
        std::thread::sleep(Duration::from_millis(sleep_ms));
    }
}

pub struct ServicePauseGuard {
    api: Arc<dyn ServiceApi>,
    paused_services: Vec<String>,
    sentinel_path: PathBuf,
    _watchdog: Option<Child>,
}

impl ServicePauseGuard {
    #[allow(dead_code)]
    pub fn pause_for_test(service_name: &str, audit: Option<&AuditLogger>) -> Result<Self> {
        Self::pause_active_services(&[service_name], audit)
    }

    pub fn pause_active_services(candidates: &[&str], audit: Option<&AuditLogger>) -> Result<Self> {
        Self::pause_active_services_with_api(
            Arc::new(Win32ServiceApi),
            candidates,
            audit,
            true,
            None,
        )
    }

    pub fn pause_active_services_with_api(
        api: Arc<dyn ServiceApi>,
        candidates: &[&str],
        audit: Option<&AuditLogger>,
        spawn_watchdog: bool,
        custom_sentinel: Option<PathBuf>,
    ) -> Result<Self> {
        install_ctrl_handler();
        let active: Vec<String> = candidates
            .iter()
            .copied()
            .filter(|svc| api.query_running(svc).unwrap_or(false))
            .map(str::to_string)
            .collect();

        let pid = std::process::id();
        let seq = SENTINEL_SEQ.fetch_add(1, Ordering::Relaxed);
        let sentinel_path = custom_sentinel.unwrap_or_else(|| {
            std::env::temp_dir().join(format!("zerodpi_wd_{pid}_{seq}.sentinel"))
        });
        let _ = fs::remove_file(&sentinel_path);

        let mut stopped: Vec<String> = Vec::new();
        let watchdog = if !active.is_empty() {
            let child = if spawn_watchdog {
                let joined = active.join(",");
                let exe = std::env::current_exe().context("resolve current_exe for watchdog")?;
                let mut cmd = Command::new(exe);
                cmd.arg("__watchdog")
                    .arg("--parent-pid")
                    .arg(pid.to_string())
                    .arg("--service")
                    .arg(&joined)
                    .arg("--sentinel")
                    .arg(&sentinel_path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x0800_0000);
                }
                let c = cmd.spawn().ok();
                if let Some(log) = audit {
                    log.info(
                        "watchdog",
                        &format!(
                            "spawned_watchdog services={} pid={pid} active={}",
                            joined,
                            c.is_some()
                        ),
                    );
                }
                c
            } else {
                None
            };

            for svc in &active {
                if let Err(err) = api.stop_service(svc, Duration::from_secs(15)) {
                    // Roll back already-paused services before propagating failure!
                    let mut rolled_ok = true;
                    for prev in stopped.iter().rev() {
                        if api.start_service(prev, Duration::from_secs(15)).is_err() {
                            rolled_ok = false;
                        }
                    }
                    if rolled_ok {
                        let _ = fs::write(&sentinel_path, "CLEAN");
                    }
                    return Err(err);
                }
                stopped.push(svc.clone());
                if let Some(log) = audit {
                    log.info("watchdog", &format!("service_paused service={svc}"));
                }
            }
            child
        } else {
            None
        };

        Ok(Self {
            api,
            paused_services: stopped,
            sentinel_path,
            _watchdog: watchdog,
        })
    }
}

impl Drop for ServicePauseGuard {
    fn drop(&mut self) {
        if !self.paused_services.is_empty() {
            let mut all_restored = true;
            for svc in self.paused_services.iter().rev() {
                if self
                    .api
                    .start_service(svc, Duration::from_secs(15))
                    .is_err()
                {
                    all_restored = false;
                }
            }
            if all_restored {
                let _ = fs::write(&self.sentinel_path, "CLEAN");
            }
        }
        if let Some(mut child) = self._watchdog.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        uninstall_ctrl_handler();
        let _ = WAIT_OBJECT_0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    struct MockPauseApi {
        running: Mutex<HashMap<String, bool>>,
        fail_stop: Mutex<HashSet<String>>,
        fail_start: Mutex<HashSet<String>>,
    }

    impl MockPauseApi {
        fn new(services: &[(&str, bool)]) -> Self {
            Self {
                running: Mutex::new(
                    services
                        .iter()
                        .map(|(k, v)| ((*k).to_string(), *v))
                        .collect(),
                ),
                fail_stop: Mutex::new(HashSet::new()),
                fail_start: Mutex::new(HashSet::new()),
            }
        }
    }

    impl ServiceApi for MockPauseApi {
        fn service_exists(&self, name: &str) -> bool {
            self.running.lock().unwrap().contains_key(name)
        }
        fn query_running(&self, name: &str) -> Result<bool> {
            Ok(*self.running.lock().unwrap().get(name).unwrap_or(&false))
        }
        fn read_start_type(&self, _name: &str) -> Option<u32> {
            Some(2)
        }
        fn start_service(&self, name: &str, _timeout: Duration) -> Result<()> {
            if self.fail_start.lock().unwrap().contains(name) {
                bail!("mock start failure for {name}");
            }
            self.running.lock().unwrap().insert(name.to_string(), true);
            Ok(())
        }
        fn stop_service(&self, name: &str, _timeout: Duration) -> Result<()> {
            if self.fail_stop.lock().unwrap().contains(name) {
                bail!("mock stop failure for {name}");
            }
            self.running.lock().unwrap().insert(name.to_string(), false);
            Ok(())
        }
        fn set_start_type(&self, _name: &str, _st: u32) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn test_pause_guard_writes_clean_only_when_all_restored() {
        let tmp = tempfile::tempdir().unwrap();
        let sentinel_ok = tmp.path().join("ok.sentinel");
        let sentinel_fail = tmp.path().join("fail.sentinel");

        let api = Arc::new(MockPauseApi::new(&[("ZeroDPI", true), ("zapret", true)]));
        {
            let _g = ServicePauseGuard::pause_active_services_with_api(
                api.clone(),
                &["ZeroDPI", "zapret"],
                None,
                false,
                Some(sentinel_ok.clone()),
            )
            .unwrap();
            assert!(!api.query_running("ZeroDPI").unwrap());
            assert!(!api.query_running("zapret").unwrap());
        }
        assert!(api.query_running("ZeroDPI").unwrap());
        assert!(api.query_running("zapret").unwrap());
        assert_eq!(fs::read_to_string(&sentinel_ok).unwrap(), "CLEAN");

        // Now fail restarting one service: CLEAN sentinel must NOT be written
        let api2 = Arc::new(MockPauseApi::new(&[("ZeroDPI", true), ("zapret", true)]));
        api2.fail_start.lock().unwrap().insert("zapret".to_string());
        {
            let _g = ServicePauseGuard::pause_active_services_with_api(
                api2.clone(),
                &["ZeroDPI", "zapret"],
                None,
                false,
                Some(sentinel_fail.clone()),
            )
            .unwrap();
        }
        assert!(api2.query_running("ZeroDPI").unwrap());
        assert!(
            !sentinel_fail.exists(),
            "CLEAN must not be written if restart failed"
        );
    }

    #[test]
    fn test_pause_guard_rolls_back_first_service_when_second_stop_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let sentinel = tmp.path().join("partial.sentinel");
        let api = Arc::new(MockPauseApi::new(&[("ZeroDPI", true), ("zapret", true)]));
        api.fail_stop.lock().unwrap().insert("zapret".to_string());

        let res = ServicePauseGuard::pause_active_services_with_api(
            api.clone(),
            &["ZeroDPI", "zapret"],
            None,
            false,
            Some(sentinel),
        );
        assert!(res.is_err());
        assert!(
            api.query_running("ZeroDPI").unwrap(),
            "ZeroDPI must be restarted on partial failure"
        );
    }
}
