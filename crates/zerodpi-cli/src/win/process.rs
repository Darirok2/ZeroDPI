//! Win32 elevation check and Riot/Valorant process guard using CreateToolhelp32Snapshot.

use std::ffi::{OsStr, c_void};
#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};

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

#[cfg(windows)]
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

#[cfg(windows)]
fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Triggers a Windows UAC elevation prompt (`ShellExecuteW` with `"runas"`) for the current binary.
///
/// Returns `Ok(true)` if the elevated child launched, `Ok(false)` if the user declined UAC,
/// or `Err` on unexpected Win32 failure.
#[cfg(windows)]
pub fn elevate_self_runas(args: &str) -> Result<bool> {
    const SW_SHOWNORMAL: i32 = 1;
    const SE_ERR_ACCESSDENIED: isize = 5;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_CANCELLED: i32 = 1223;

    let exe = std::env::current_exe().context("resolve current_exe for UAC elevation")?;
    let cwd = std::env::current_dir().ok();

    let op_w = to_wide_null(OsStr::new("runas"));
    let exe_w = to_wide_null(exe.as_os_str());
    let args_trimmed = args.trim();
    let args_w = if args_trimmed.is_empty() {
        None
    } else {
        Some(to_wide_null(OsStr::new(args_trimmed)))
    };
    let cwd_w = cwd.as_deref().map(|p| to_wide_null(p.as_os_str()));

    let rc = unsafe {
        ShellExecuteW(
            null_mut(),
            op_w.as_ptr(),
            exe_w.as_ptr(),
            args_w.as_ref().map_or(null(), |v| v.as_ptr()),
            cwd_w.as_ref().map_or(null(), |v| v.as_ptr()),
            SW_SHOWNORMAL,
        )
    };

    if rc > 32 {
        return Ok(true);
    }

    let os_err = std::io::Error::last_os_error();
    if rc == SE_ERR_ACCESSDENIED
        || matches!(
            os_err.raw_os_error(),
            Some(ERROR_ACCESS_DENIED) | Some(ERROR_CANCELLED)
        )
    {
        return Ok(false);
    }

    bail!("ShellExecuteW(runas) failed (rc={rc}, os_err={os_err})");
}

#[cfg(not(windows))]
pub fn elevate_self_runas(_args: &str) -> Result<bool> {
    Ok(false)
}

/// Opens a validated URL or local report path using Win32 `ShellExecuteW("open")`
/// without invoking `cmd.exe`.
#[cfg(windows)]
pub fn open_shell_target(target: &OsStr) -> Result<()> {
    const SW_SHOWNORMAL: i32 = 1;
    let op_w = to_wide_null(OsStr::new("open"));
    let target_w = to_wide_null(target);
    let rc = unsafe {
        ShellExecuteW(
            null_mut(),
            op_w.as_ptr(),
            target_w.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    if rc > 32 {
        Ok(())
    } else {
        bail!(
            "ShellExecuteW(open) failed (rc={rc}, os_err={})",
            std::io::Error::last_os_error()
        )
    }
}

#[cfg(not(windows))]
pub fn open_shell_target(_target: &OsStr) -> Result<()> {
    Ok(())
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

pub const CONFLICTING_DESYNC_PROCESSES: &[&str] = &["winws.exe", "winws2.exe", "goodbyedpi.exe"];

pub const DEFAULT_TURBO_GAME_PROCESSES: &[&str] = &[
    "VALORANT.exe",
    "VALORANT-Win64-Shipping.exe",
    "League of Legends.exe",
    "LeagueClient.exe",
    "LeagueClientUx.exe",
    "cs2.exe",
    "dota2.exe",
    "r5apex.exe",
    "FortniteClient-Win64-Shipping.exe",
    "TslGame.exe",
    "Overwatch.exe",
    "EscapeFromTarkov.exe",
    "RustClient.exe",
    "RainbowSix.exe",
    "GTA5.exe",
    "RobloxPlayerBeta.exe",
    "EasyAntiCheat_EOS.exe",
    "faceitclient.exe",
];

fn merge_turbo_game_targets(extra_blocked: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut targets = Vec::with_capacity(DEFAULT_TURBO_GAME_PROCESSES.len() + extra_blocked.len());

    for candidate in DEFAULT_TURBO_GAME_PROCESSES
        .iter()
        .copied()
        .chain(extra_blocked.iter().map(String::as_str))
    {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_ascii_lowercase()) {
            targets.push(trimmed.to_string());
        }
    }

    targets
}

/// Detects active competitive games and anti-cheat processes by merging
/// `DEFAULT_TURBO_GAME_PROCESSES` with `extra_blocked` (case-insensitive deduplication)
/// and scanning running processes via `find_running_processes`.
pub fn detect_active_games(extra_blocked: &[String]) -> Vec<String> {
    let targets = merge_turbo_game_targets(extra_blocked);
    find_running_processes(&targets)
}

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

    #[test]
    fn test_default_turbo_game_processes_and_detect_active_games_dedup() {
        assert!(!DEFAULT_TURBO_GAME_PROCESSES.is_empty());
        for expected in [
            "VALORANT.exe",
            "cs2.exe",
            "EasyAntiCheat_EOS.exe",
            "faceitclient.exe",
        ] {
            assert!(
                DEFAULT_TURBO_GAME_PROCESSES
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(expected)),
                "missing {expected} from DEFAULT_TURBO_GAME_PROCESSES"
            );
        }
        for excluded in [
            "vgc.exe",
            "vgtray.exe",
            "BEService.exe",
            "RiotClientServices.exe",
            "RiotClientUx.exe",
        ] {
            assert!(
                !DEFAULT_TURBO_GAME_PROCESSES
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(excluded)),
                "always-on background process {excluded} must not trigger Game-Turbo"
            );
        }

        let extra = vec![
            "valorant.exe".to_string(),
            "CS2.EXE".to_string(),
            "  ".to_string(),
            "CustomCompetitiveGame.exe".to_string(),
            "customcompetitivegame.exe".to_string(),
        ];
        let merged = merge_turbo_game_targets(&extra);
        let valorant_count = merged
            .iter()
            .filter(|p| p.eq_ignore_ascii_case("VALORANT.exe"))
            .count();
        let custom_count = merged
            .iter()
            .filter(|p| p.eq_ignore_ascii_case("CustomCompetitiveGame.exe"))
            .count();
        assert_eq!(valorant_count, 1);
        assert_eq!(custom_count, 1);

        let self_name = std::env::current_exe()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap();
        let active = detect_active_games(std::slice::from_ref(&self_name));
        assert!(
            active.iter().any(|p| p.eq_ignore_ascii_case(&self_name)),
            "expected current test executable {self_name} in {active:?}"
        );
    }
}
