#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use zerodpi_setup_lib::install_ops::{perform_uninstall_with_options, silent_install};

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let no_elevate = raw_args.iter().any(|a| a == "--no-elevate");

    let mut args = raw_args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--no-elevate" => {}
            "--uninstall" => {
                #[cfg(windows)]
                if !no_elevate
                    && win_elevate::should_elevate_for_uninstall()
                    && !win_elevate::is_elevated_admin()
                    && win_elevate::relaunch_elevated(&raw_args)
                {
                    return;
                }
                if let Err(err) = perform_uninstall_with_options(true, None) {
                    eprintln!("Uninstall error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            "--silent-uninstall" => {
                #[cfg(windows)]
                if !no_elevate
                    && win_elevate::should_elevate_for_uninstall()
                    && !win_elevate::is_elevated_admin()
                    && win_elevate::relaunch_elevated(&raw_args)
                {
                    return;
                }
                if let Err(err) = perform_uninstall_with_options(false, None) {
                    eprintln!("Silent uninstall error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            "--silent-install" => {
                let Some(dir) = args.next() else {
                    eprintln!("Missing target directory after --silent-install");
                    std::process::exit(1);
                };
                if let Err(err) = silent_install(&PathBuf::from(dir)) {
                    eprintln!("Silent install error: {err}");
                    std::process::exit(1);
                }
                return;
            }
            _ => {}
        }
    }

    let launched_as_uninstaller = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_stem()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
        })
        .is_some_and(|stem| stem.contains("uninstall"));
    if launched_as_uninstaller {
        #[cfg(windows)]
        if !no_elevate
            && win_elevate::should_elevate_for_uninstall()
            && !win_elevate::is_elevated_admin()
            && win_elevate::relaunch_elevated(&raw_args)
        {
            return;
        }
        if let Err(err) = perform_uninstall_with_options(true, None) {
            eprintln!("Uninstall error: {err}");
            std::process::exit(1);
        }
        return;
    }

    zerodpi_setup_lib::run();
}

#[cfg(windows)]
mod win_elevate {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::ptr::{null, null_mut};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn should_elevate_for_uninstall() -> bool {
        let sc_path = std::env::var("SystemRoot")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|r| format!(r"{r}\System32\sc.exe"))
            .unwrap_or_else(|| r"C:\Windows\System32\sc.exe".to_string());
        if Command::new(sc_path)
            .args(["query", "ZeroDPI"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return true;
        }
        if let Ok(pf) = std::env::var("ProgramFiles")
            && !pf.trim().is_empty()
            && PathBuf::from(pf.trim()).join("ZeroDPI").exists()
        {
            return true;
        }
        if let Ok(pd) = std::env::var("ProgramData")
            && !pd.trim().is_empty()
            && PathBuf::from(pd.trim()).join("ZeroDPI").exists()
        {
            return true;
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
            && let Ok(pf) = std::env::var("ProgramFiles")
            && parent
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with(&pf.trim().to_ascii_lowercase())
        {
            return true;
        }
        false
    }

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;
    const SW_SHOWNORMAL: i32 = 1;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(proc_h: *mut c_void, access: u32, tok: *mut *mut c_void) -> i32;
        fn GetTokenInformation(
            tok: *mut c_void,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ShellExecuteW(
            hwnd: *mut c_void,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }

    fn wide_null(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn is_elevated_admin() -> bool {
        unsafe {
            let mut token: *mut c_void = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elev = TokenElevation {
                token_is_elevated: 0,
            };
            let mut ret_len = 0u32;
            let ok = GetTokenInformation(
                token,
                TOKEN_ELEVATION_CLASS,
                (&raw mut elev).cast::<c_void>(),
                std::mem::size_of::<TokenElevation>() as u32,
                &mut ret_len,
            );
            let _ = CloseHandle(token);
            ok != 0 && elev.token_is_elevated != 0
        }
    }

    pub fn relaunch_elevated(raw_args: &[String]) -> bool {
        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let cwd = std::env::current_dir().ok();
        let mut params = vec!["--no-elevate".to_string()];
        for a in raw_args {
            if a == "--no-elevate" {
                continue;
            }
            if a.contains(' ') {
                params.push(format!("\"{}\"", a.replace('"', "\\\"")));
            } else {
                params.push(a.clone());
            }
        }
        let param_str = params.join(" ");

        let op_w = wide_null(OsStr::new("runas"));
        let exe_w = wide_null(exe.as_os_str());
        let param_w = wide_null(OsStr::new(&param_str));
        let cwd_w = cwd.as_deref().map(|p| wide_null(p.as_os_str()));

        let rc = unsafe {
            ShellExecuteW(
                null_mut(),
                op_w.as_ptr(),
                exe_w.as_ptr(),
                param_w.as_ptr(),
                cwd_w.as_ref().map_or(null(), |v| v.as_ptr()),
                SW_SHOWNORMAL,
            )
        };
        rc > 32
    }
}
