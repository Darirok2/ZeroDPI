//! Win32 elevation check and Riot/Valorant process guard using CreateToolhelp32Snapshot.

use std::ffi::c_void;
use std::time::Duration;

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
    audit: Option<&AuditLogger>,
) {
    loop {
        let running = find_running_processes(blocked);
        if running.is_empty() {
            return;
        }
        if let Some(log) = audit {
            log.warn(
                "guard",
                &format!("waiting_for_game_exit processes={}", running.join(",")),
            );
        }
        println!(
            "[Guard] Blocked game process running ({}). Waiting before heavy DPI operation...",
            running.join(", ")
        );
        tokio::time::sleep(poll).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_snapshot_runs_cleanly() {
        let matches = find_running_processes(&["__nonexistent_process_xyz_12345.exe".into()]);
        assert!(matches.is_empty());
        let _ = is_elevated_admin();
    }
}
