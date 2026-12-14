pub mod av_exclusions;
pub mod install_ops;
pub mod payload;

use install_ops::{
    InstallOptions, InstallResult, default_install_dir, normalize_picked_install_dir,
    perform_install, powershell_path,
};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State, Window};

#[derive(Default)]
struct InstallerState {
    installed_exe: Arc<Mutex<Option<PathBuf>>>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallerInfo {
    version: String,
    default_install_dir: String,
}

#[tauri::command]
fn get_installer_info() -> InstallerInfo {
    InstallerInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        default_install_dir: default_install_dir().to_string_lossy().to_string(),
    }
}

#[tauri::command]
async fn pick_install_dir(current_dir: String) -> Option<String> {
    #[cfg(windows)]
    {
        tauri::async_runtime::spawn_blocking(move || {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let ps = powershell_path();
            let script = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Add-Type -AssemblyName System.Windows.Forms; $owner = New-Object System.Windows.Forms.Form; $owner.TopMost = $true; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = 'Выберите папку установки ZeroDPI'; $d.UseDescriptionForTitle = $true; if ($env:ZDPI_DIR) { if (Test-Path -LiteralPath $env:ZDPI_DIR) { $d.SelectedPath = $env:ZDPI_DIR } else { $p = Split-Path -Path $env:ZDPI_DIR -Parent; if ($p -and (Test-Path -LiteralPath $p)) { $d.SelectedPath = $p } } }; try { if ($d.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath } } finally { $owner.Dispose() }";
            let out = Command::new(ps)
                .env("ZDPI_DIR", current_dir)
                .args(["-NoProfile", "-STA", "-Command", script])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if path.is_empty() {
                None
            } else {
                Some(normalize_picked_install_dir(&path))
            }
        })
        .await
        .ok()
        .flatten()
    }
    #[cfg(not(windows))]
    {
        let _ = current_dir;
        None
    }
}

#[tauri::command]
async fn start_install(
    app: AppHandle,
    state: State<'_, InstallerState>,
    options: InstallOptions,
) -> Result<InstallResult, String> {
    let res = tauri::async_runtime::spawn_blocking(move || {
        perform_install(&options, |progress| {
            let _ = app.emit("install-progress", progress);
        })
    })
    .await
    .map_err(|e| format!("Ошибка фонового потока установки: {e}"))??;

    if let Ok(mut guard) = state.installed_exe.lock() {
        *guard = Some(PathBuf::from(&res.executable_path));
    }
    Ok(res)
}

#[tauri::command]
fn launch_installed_app(
    state: State<'_, InstallerState>,
    executable_path: String,
) -> Result<(), String> {
    let recorded = state
        .installed_exe
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .ok_or_else(|| "Сначала завершите установку приложения".to_string())?;

    let canon_recorded = std::fs::canonicalize(&recorded)
        .map_err(|e| format!("Установленный файл недоступен: {e}"))?;
    let canon_requested = std::fs::canonicalize(&executable_path)
        .map_err(|e| format!("Исполняемый файл не найден: {e}"))?;
    if canon_requested != canon_recorded || !canon_recorded.is_file() {
        return Err("Разрешён запуск только установленного zerodpi-gui.exe".to_string());
    }

    let clean_exe = install_ops::strip_verbatim_path(&canon_recorded);
    if let Some(parent) = clean_exe.parent() {
        let tray_exe = parent.join("zerodpi-tray.exe");
        if tray_exe.is_file() {
            let mut tray_cmd = Command::new(&tray_exe);
            tray_cmd.arg("--zapret-dir").arg(parent).current_dir(parent);
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                tray_cmd.creation_flags(0x0800_0000);
            }
            let _ = tray_cmd.spawn();
        }
    }

    let mut cmd = Command::new(&clean_exe);
    if let Some(parent) = clean_exe.parent() {
        cmd.arg("--zapret-dir").arg(parent).current_dir(parent);
    }
    cmd.spawn()
        .map_err(|e| format!("Не удалось запустить ZeroDPI: {e}"))?;
    Ok(())
}

fn installer_av_candidates(install_dir: &str) -> Result<Vec<PathBuf>, String> {
    let dir = install_ops::validate_install_dir(std::path::Path::new(install_dir.trim()))?;
    let mut out = vec![dir];
    if let Ok(pf) = std::env::var("ProgramFiles")
        && !pf.trim().is_empty()
    {
        out.push(PathBuf::from(pf.trim()).join("ZeroDPI"));
    }
    if let Some(data) = av_exclusions::program_data_dir() {
        out.push(data);
    }
    Ok(out)
}

#[tauri::command]
fn get_av_exclusion_paths(install_dir: String) -> Result<Vec<String>, String> {
    let candidates = installer_av_candidates(&install_dir)?;
    av_exclusions::collect_paths(&candidates).map(|p| av_exclusions::paths_to_strings(&p))
}

#[tauri::command]
async fn add_av_exclusions(
    install_dir: String,
) -> Result<av_exclusions::AvExclusionOutcome, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let candidates = installer_av_candidates(&install_dir)?;
        av_exclusions::add_defender_exclusions(&candidates)
    })
    .await
    .map_err(|e| format!("Ошибка фонового запуска PowerShell: {e}"))?
}

#[tauri::command]
fn open_defender_settings() -> Result<(), String> {
    av_exclusions::open_defender_settings()
}

#[tauri::command]
fn relaunch_installer_elevated() -> bool {
    install_ops::relaunch_installer_elevated()
}

#[tauri::command]
fn window_minimize(window: Window) -> Result<(), String> {
    window.minimize().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_close(window: Window) -> Result<(), String> {
    window.close().map_err(|e| e.to_string())
}

#[tauri::command]
fn window_start_drag(window: Window) -> Result<(), String> {
    window.start_dragging().map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(InstallerState::default())
        .invoke_handler(tauri::generate_handler![
            get_installer_info,
            pick_install_dir,
            start_install,
            launch_installed_app,
            get_av_exclusion_paths,
            add_av_exclusions,
            open_defender_settings,
            relaunch_installer_elevated,
            window_minimize,
            window_close,
            window_start_drag
        ])
        .run(tauri::generate_context!())
        .expect("Ошибка запуска установщика ZeroDPI");
}
