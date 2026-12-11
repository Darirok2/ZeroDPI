//! Win32 elevation check and Riot/Valorant process guard using CreateToolhelp32Snapshot.

use std::ffi::c_void;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zerodpi_core::AuditLogger;

pub fn is_elevated_admin() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn find_running_processes(targets: &[String]) -> Vec<String> {
    if targets.is_empty() {
        return Vec::new();
    }
    let lowered: Vec<String> = targets.iter().map(|s| s.to_ascii_lowercase()).collect();
    let mut found = Vec::new();

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return found;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
                let exe_l = exe.to_ascii_lowercase();
                if lowered.iter().any(|t| t == &exe_l) && !found.contains(&exe) {
                    found.push(exe);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }

    found
}

pub async fn wait_for_games_to_exit(
    blocked: &[String],
    poll: Duration,
    max_wait: Duration,
    skip_if_running: bool,
    audit: Option<&AuditLogger>,
) -> Result<bool> {
    let deadline = Instant::now() + max_wait;
    loop {
        let running = find_running_processes(blocked);
        if running.is_empty() {
            return Ok(true);
        }
        if skip_if_running {
            if let Some(log) = audit {
                log.info(
                    "guard",
                    &format!("skip_operation_game_active processes={}", running.join(",")),
                );
            }
            return Ok(false);
        }
        if Instant::now() >= deadline {
            if let Some(log) = audit {
                log.warn(
                    "guard",
                    &format!(
                        "game_exit_wait_timeout processes={} max_wait_ms={}",
                        running.join(","),
                        max_wait.as_millis()
                    ),
                );
            }
            return Ok(false);
        }
        if let Some(log) = audit {
            log.warn(
                "guard",
                &format!("waiting_for_game_exit processes={}", running.join(",")),
            );
        }
        println!(
            "[Guard] Blocked game process running ({}). Waiting before heavy DPI operation (Ctrl+C to abort)...",
            running.join(", ")
        );
        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = poll.min(remaining);
        tokio::select! {
            _ = tokio::time::sleep(step) => {}
            _ = tokio::signal::ctrl_c() => {
                bail!("aborted by Ctrl+C while waiting for game processes ({}) to exit", running.join(", "));
            }
        }
    }
}

pub const CONFLICTING_DESYNC_PROCESSES: &[&str] =
    &["winws.exe", "winws2.exe", "goodbyedpi.exe"];

pub fn detect_conflicting_desync_engines(service_running_fn: impl Fn(&str) -> bool) -> Vec<String> {
    let targets: Vec<String> = CONFLICTING_DESYNC_PROCESSES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut found = find_running_processes(&targets);
    if service_running_fn("zapret") {
        found.push("service:zapret".to_string());
    }
    found
}

pub fn check_conflicting_engines_live() -> Vec<String> {
    detect_conflicting_desync_engines(|svc| {
        crate::win::scm::query_service_running(svc).unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_wait_for_games_skip_and_timeout_for_running_process() {
        let self_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap();
        let blocked = vec![self_name];

        // skip_if_running returns false immediately
        let skipped = wait_for_games_to_exit(
            &blocked,
            Duration::from_millis(10),
            Duration::from_secs(1),
            true,
            None,
        )
        .await
        .unwrap();
        assert!(!skipped);

        // max_wait expires cleanly when process stays active
        let waited = wait_for_games_to_exit(
            &blocked,
            Duration::from_millis(10),
            Duration::from_millis(35),
            false,
            None,
        )
        .await
        .unwrap();
        assert!(!waited);

        // non-running process returns true immediately
        let clear = wait_for_games_to_exit(
            &["__nonexistent_zerodpi_game_12345.exe".to_string()],
            Duration::from_millis(10),
            Duration::from_millis(50),
            false,
            None,
        )
        .await
        .unwrap();
        assert!(clear);
    }

    #[test]
    fn test_detect_conflicting_desync_engines_flags_active_zapret_service() {
        let conflicts = detect_conflicting_desync_engines(|svc| svc == "zapret");
        assert!(conflicts.iter().any(|c| c == "service:zapret"));

        let no_svc = detect_conflicting_desync_engines(|_| false);
        assert!(!no_svc.iter().any(|c| c == "service:zapret"));
    }

    #[test]
    fn test_process_snapshot_runs_cleanly() {
        let matches = find_running_processes(&["__nonexistent_process_xyz_12345.exe".into()]);
        assert!(matches.is_empty());
        let _ = is_elevated_admin();
    }
}
