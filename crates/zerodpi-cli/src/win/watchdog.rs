//! Triple-layer service safety:
//! 1. RAII ServicePauseGuard (Drop always restarts `zapret` if it was running)
//! 2. SetConsoleCtrlHandler catching Ctrl+C / console close cleanly
//! 3. Independent `__watchdog` child process watching parent handle; rescues `zapret` on crash/SIGKILL.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Threading::{INFINITE, OpenProcess, WaitForSingleObject};
use zerodpi_core::AuditLogger;

const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;

use super::scm::{query_service_running, start_service, stop_service};

static CTRL_CANCELLED: AtomicBool = AtomicBool::new(false);

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    CTRL_CANCELLED.store(true, Ordering::SeqCst);
    1 // Handled cleanly so Drop runs!
}

pub fn install_ctrl_handler() {
    CTRL_CANCELLED.store(false, Ordering::SeqCst);
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
}

pub fn is_ctrl_cancelled() -> bool {
    CTRL_CANCELLED.load(Ordering::SeqCst)
}

pub fn run_watchdog_mode(parent_pid: u32, service_name: &str, sentinel_path: &Path) -> Result<()> {
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, parent_pid);
        if !handle.is_null() {
            let _ = WaitForSingleObject(handle, INFINITE);
            let _ = CloseHandle(handle);
        }
    }

    let clean = fs::read_to_string(sentinel_path)
        .map(|s| s.trim() == "CLEAN")
        .unwrap_or(false);
    let _ = fs::remove_file(sentinel_path);

    if !clean {
        for svc in service_name.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let _ = start_service(svc, Duration::from_secs(15));
        }
    }
    Ok(())
}

pub struct ServicePauseGuard {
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
        install_ctrl_handler();
        let active: Vec<String> = candidates
            .iter()
            .copied()
            .filter(|svc| query_service_running(svc).unwrap_or(false))
            .map(str::to_string)
            .collect();

        let pid = std::process::id();
        let sentinel_path = std::env::temp_dir().join(format!("zerodpi_wd_{pid}.sentinel"));
        let _ = fs::remove_file(&sentinel_path);

        let watchdog = if !active.is_empty() {
            let joined = active.join(",");
            let exe = std::env::current_exe().context("resolve current_exe for watchdog")?;
            let child = Command::new(exe)
                .arg("__watchdog")
                .arg("--parent-pid")
                .arg(pid.to_string())
                .arg("--service")
                .arg(&joined)
                .arg("--sentinel")
                .arg(&sentinel_path)
                .spawn()
                .ok();
            if let Some(log) = audit {
                log.info(
                    "watchdog",
                    &format!(
                        "spawned_watchdog services={} pid={pid} active={}",
                        joined,
                        child.is_some()
                    ),
                );
            }
            for svc in &active {
                stop_service(svc, Duration::from_secs(15))?;
                if let Some(log) = audit {
                    log.info("watchdog", &format!("service_paused service={svc}"));
                }
            }
            child
        } else {
            None
        };

        Ok(Self {
            paused_services: active,
            sentinel_path,
            _watchdog: watchdog,
        })
    }
}

impl Drop for ServicePauseGuard {
    fn drop(&mut self) {
        if !self.paused_services.is_empty() {
            for svc in &self.paused_services {
                let _ = start_service(svc, Duration::from_secs(15));
            }
            let _ = fs::write(&self.sentinel_path, "CLEAN");
        }
        let _ = WAIT_OBJECT_0;
    }
}
