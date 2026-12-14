#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! ZeroDPI system tray application (`zerodpi-tray`) with authenticated loopback HTTP bridge.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::oneshot;

use zerodpi_tray::ipc_client::CONTROL_PIPE_NAME;
use zerodpi_tray::local_bridge::{
    BridgeConfig, DEFAULT_BRIDGE_ADDR, LocalBridgeServer, generate_bearer_token, save_token_file,
    validate_loopback_addr,
};

#[derive(Debug, Parser)]
#[command(
    name = "zerodpi-tray",
    version,
    about = "ZeroDPI Win32 system tray status app and browser extension loopback bridge"
)]
struct CliArgs {
    /// Windows Named Pipe control endpoint.
    #[arg(long, default_value = CONTROL_PIPE_NAME)]
    pipe: String,

    /// Loopback HTTP bridge bind address.
    #[arg(long, default_value = DEFAULT_BRIDGE_ADDR)]
    bridge_addr: String,

    /// Root directory containing `lists/` (list-general-user.txt, list-exclude-user.txt).
    #[arg(long, default_value = ".")]
    zapret_dir: PathBuf,

    /// Run only the authenticated loopback HTTP bridge without creating a tray window.
    #[arg(long)]
    headless_bridge: bool,

    /// Optional path to save the generated 256-bit Bearer token.
    #[arg(long)]
    token_file: Option<PathBuf>,
}

fn strip_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

fn resolve_effective_zapret_dir(raw: &Path) -> PathBuf {
    let trimmed = raw.to_string_lossy().trim().to_string();
    if (trimmed.is_empty() || trimmed == ".")
        && let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        return strip_verbatim(parent);
    }
    strip_verbatim(raw)
}

fn default_token_file_path(zapret_dir: &Path) -> PathBuf {
    if let Ok(local_app) = std::env::var("LOCALAPPDATA")
        && !local_app.trim().is_empty()
    {
        return PathBuf::from(local_app.trim())
            .join("ZeroDPI")
            .join("tray-bridge.token");
    }
    zapret_dir.join("tray-bridge.token")
}

fn is_valid_hex_token(tok: &str) -> bool {
    tok.len() >= 32 && tok.bytes().all(|b| b.is_ascii_hexdigit())
}

fn load_or_create_bearer_token(token_path: &Path) -> Result<String> {
    if let Ok(existing) = fs::read_to_string(token_path) {
        let trimmed = existing.trim();
        if is_valid_hex_token(trimmed) {
            return Ok(trimmed.to_string());
        }
    }
    let fresh = generate_bearer_token()?;
    save_token_file(token_path, &fresh)?;
    Ok(fresh)
}

fn main() -> Result<()> {
    let args = CliArgs::parse();

    #[cfg(windows)]
    let _single_instance = if !args.headless_bridge {
        match acquire_tray_single_instance() {
            Some(guard) => Some(guard),
            None => return Ok(()),
        }
    } else {
        None
    };

    let zapret_dir = resolve_effective_zapret_dir(&args.zapret_dir);

    let bind_addr: SocketAddr = args
        .bridge_addr
        .parse()
        .with_context(|| format!("invalid --bridge-addr '{}'", args.bridge_addr))?;
    validate_loopback_addr(bind_addr)?;

    let token_path = args
        .token_file
        .clone()
        .unwrap_or_else(|| default_token_file_path(&zapret_dir));
    let bearer_token = if args.token_file.is_some() && args.headless_bridge {
        let fresh = generate_bearer_token()?;
        save_token_file(&token_path, &fresh)?;
        fresh
    } else {
        match load_or_create_bearer_token(&token_path) {
            Ok(t) => t,
            Err(_) => {
                let fallback_path = zapret_dir.join("tray-bridge.token");
                load_or_create_bearer_token(&fallback_path)
                    .unwrap_or_else(|_| generate_bearer_token().unwrap_or_default())
            }
        }
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("failed to build Tokio runtime")?;

    let bridge_cfg = BridgeConfig {
        bind_addr,
        zapret_dir: zapret_dir.clone(),
        pipe_name: Some(args.pipe.clone()),
        bearer_token: bearer_token.clone(),
    };

    #[cfg(windows)]
    let use_headless = args.headless_bridge;
    #[cfg(not(windows))]
    let use_headless = true;

    let server_res = rt.block_on(LocalBridgeServer::bind(bridge_cfg));
    let (shutdown_tx, bridge_task) = match server_res {
        Ok(server) => {
            let bound_addr = server.local_addr();
            eprintln!("[zerodpi-tray] loopback bridge listening on http://{bound_addr}");
            eprintln!(
                "[zerodpi-tray] bearer token saved to {}",
                token_path.display()
            );
            let (tx, rx) = oneshot::channel::<()>();
            let task = rt.spawn(async move { server.run_until_shutdown(rx).await });
            (Some(tx), Some(task))
        }
        Err(err) if !use_headless => {
            eprintln!("[zerodpi-tray] HTTP bridge unavailable ({err:#}); continuing tray UI only");
            (None, None)
        }
        Err(err) => return Err(err),
    };

    if use_headless {
        rt.block_on(async {
            let _ = tokio::signal::ctrl_c().await;
        });
        if let Some(tx) = shutdown_tx {
            let _ = tx.send(());
        }
        if let Some(task) = bridge_task {
            rt.block_on(task)??;
        }
        return Ok(());
    }

    #[cfg(windows)]
    {
        let tray_shutdown = zerodpi_tray::tray_win::TrayShutdownHandle::new();
        let tray_shutdown_ctrlc = tray_shutdown.clone();
        rt.spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                tray_shutdown_ctrlc.request_close();
            }
        });

        let tray_res = zerodpi_tray::tray_win::run_tray_loop(
            Some(args.pipe),
            Some(bearer_token),
            tray_shutdown,
        );
        if let Some(tx) = shutdown_tx {
            let _ = tx.send(());
        }
        if let Some(task) = bridge_task {
            let _ = rt.block_on(task)?;
        }
        tray_res?;
    }

    Ok(())
}

#[cfg(windows)]
struct TrayInstanceGuard(*mut std::ffi::c_void);

#[cfg(windows)]
impl Drop for TrayInstanceGuard {
    fn drop(&mut self) {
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
fn acquire_tray_single_instance() -> Option<TrayInstanceGuard> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    const ERROR_ALREADY_EXISTS: u32 = 183;
    unsafe extern "system" {
        fn CreateMutexW(
            attrs: *mut std::ffi::c_void,
            initial_owner: i32,
            name: *const u16,
        ) -> *mut std::ffi::c_void;
        fn GetLastError() -> u32;
        fn CloseHandle(h: *mut std::ffi::c_void) -> i32;
    }
    let name: Vec<u16> = OsStr::new(r"Local\ZeroDPI_Tray_SingleInstance_v1")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null_mut(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Some(TrayInstanceGuard(std::ptr::null_mut()));
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_ALREADY_EXISTS {
        unsafe {
            let _ = CloseHandle(handle);
        }
        return None;
    }
    Some(TrayInstanceGuard(handle))
}
