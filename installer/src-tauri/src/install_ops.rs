use crate::payload::{peek_file_count, unpack_and_verify};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(feature = "embedded-payload")]
const EMBEDDED_PAYLOAD: &[u8] = include_bytes!("../../payload/payload.zdpak");

#[cfg(not(feature = "embedded-payload"))]
const EMBEDDED_PAYLOAD: &[u8] = &[];

const UNINSTALL_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ZeroDPI";
#[cfg(windows)]
const RUN_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_REG_VALUE_NAME: &str = "ZeroDPI-Tray";
const MANIFEST_FILENAME: &str = ".installed-manifest.json";

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallOptions {
    pub install_dir: String,
    pub create_desktop_shortcut: bool,
    pub create_start_menu_shortcut: bool,
    pub autostart_tray: bool,
    pub register_uninstaller: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallProgress {
    pub step: usize,
    pub percent: u8,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallResult {
    pub install_dir: String,
    pub executable_path: String,
    pub files_installed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstalledManifest {
    files: Vec<String>,
}

pub fn default_install_dir() -> PathBuf {
    if let Ok(local_app) = std::env::var("LOCALAPPDATA")
        && !local_app.trim().is_empty()
    {
        return PathBuf::from(local_app).join("Programs").join("ZeroDPI");
    }
    PathBuf::from(r"C:\ZeroDPI")
}

pub fn normalize_picked_install_dir(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let mut cleaned = trimmed.to_string();
    while cleaned.len() > 3 && (cleaned.ends_with('\\') || cleaned.ends_with('/')) {
        cleaned.pop();
    }
    if cleaned.len() == 2 && cleaned.as_bytes()[1] == b':' {
        cleaned.push('\\');
    }

    let already_named = Path::new(&cleaned)
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("ZeroDPI"));
    if already_named {
        cleaned
    } else {
        PathBuf::from(&cleaned)
            .join("ZeroDPI")
            .to_string_lossy()
            .to_string()
    }
}

pub fn validate_install_dir(dir: &Path) -> Result<PathBuf, String> {
    let raw = dir.to_string_lossy().trim().to_string();
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(
            "Путь установки не может быть пустым или содержать управляющие символы".to_string(),
        );
    }
    if raw.starts_with(r"\\") {
        return Err("Сетевые UNC-пути не поддерживаются для установки".to_string());
    }

    let cleaned_path = Path::new(&raw);
    let mut normal_segments: Vec<String> = Vec::new();
    for comp in cleaned_path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err("Нельзя использовать '..' в пути установки".to_string());
            }
            std::path::Component::Normal(seg) => {
                normal_segments.push(seg.to_string_lossy().to_ascii_lowercase());
            }
            _ => {}
        }
    }

    if normal_segments.is_empty() {
        return Err("Нельзя устанавливать приложение в корень диска".to_string());
    }

    let sys_root_name = std::env::var("SystemRoot")
        .ok()
        .and_then(|r| {
            PathBuf::from(r)
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
        })
        .unwrap_or_else(|| "windows".to_string());
    if normal_segments[0] == "windows" || normal_segments[0] == sys_root_name {
        return Err("Нельзя устанавливать приложение в папку Windows".to_string());
    }

    if let Ok(meta) = fs::symlink_metadata(cleaned_path)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err("Целевая папка установки не должна быть файлом или симлинком".to_string());
    }

    Ok(PathBuf::from(raw))
}

pub fn load_payload_bytes() -> Result<Vec<u8>, String> {
    if !EMBEDDED_PAYLOAD.is_empty() {
        return Ok(EMBEDDED_PAYLOAD.to_vec());
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("payload.zdpak");
        if sibling.is_file() {
            return fs::read(&sibling)
                .map_err(|e| format!("Не удалось прочитать {}: {e}", sibling.display()));
        }
        for anc in dir.ancestors().take(4) {
            let candidate = anc.join("installer").join("payload").join("payload.zdpak");
            if candidate.is_file() {
                return fs::read(&candidate)
                    .map_err(|e| format!("Не удалось прочитать {}: {e}", candidate.display()));
            }
        }
    }

    Err(
        "В установщике отсутствует встроенный пакет файлов (соберите с --features embedded-payload)"
            .to_string(),
    )
}

pub fn perform_install<F>(opts: &InstallOptions, mut emit: F) -> Result<InstallResult, String>
where
    F: FnMut(InstallProgress),
{
    let target_dir = validate_install_dir(Path::new(&opts.install_dir))?;

    emit(InstallProgress {
        step: 1,
        percent: 10,
        detail: "Проверка контрольных сумм SHA-256 пакета ZDPAK1…".to_string(),
    });
    let payload = load_payload_bytes()?;
    let _count = peek_file_count(&payload)?;

    #[cfg(windows)]
    stop_running_processes();

    let unpacked = unpack_and_verify(
        &payload,
        &target_dir,
        &["config.yaml"],
        |idx, total, name| {
            let pct = 20 + ((idx + 1) * 55 / total.max(1)) as u8;
            emit(InstallProgress {
                step: 2,
                percent: pct.min(75),
                detail: format!("Распаковка {name} ({}/{total})…", idx + 1),
            });
        },
    )?;

    let manifest = InstalledManifest {
        files: unpacked.iter().map(|u| u.name.clone()).collect(),
    };
    if let Ok(json) = serde_json::to_vec_pretty(&manifest) {
        let _ = crate::payload::atomic_write_relative(&target_dir, MANIFEST_FILENAME, &json);
    }

    emit(InstallProgress {
        step: 3,
        percent: 82,
        detail: "Подготовка модуля удаления…".to_string(),
    });
    if let Ok(self_exe) = std::env::current_exe() {
        let uninstaller_path = target_dir.join("ZeroDPI-Uninstall.exe");
        if self_exe != uninstaller_path {
            let _ = fs::copy(&self_exe, &uninstaller_path);
        }
    }

    let gui_exe = target_dir.join("zerodpi-gui.exe");
    let tray_exe = target_dir.join("zerodpi-tray.exe");
    let cli_exe = target_dir.join("zerodpi.exe");
    let ico_path = target_dir.join("zerodpi.ico");

    if opts.create_desktop_shortcut || opts.create_start_menu_shortcut {
        emit(InstallProgress {
            step: 3,
            percent: 90,
            detail: "Создание ярлыков Windows…".to_string(),
        });
        if opts.create_desktop_shortcut {
            let _ = create_windows_shortcut(
                &desktop_shortcut_path(),
                &gui_exe,
                &target_dir,
                Some(&ico_path),
            );
        }
        if opts.create_start_menu_shortcut {
            let start_dir = start_menu_dir();
            let _ = fs::create_dir_all(&start_dir);
            let _ = create_windows_shortcut(
                &start_dir.join("ZeroDPI.lnk"),
                &gui_exe,
                &target_dir,
                Some(&ico_path),
            );
            if tray_exe.is_file() {
                let _ = create_windows_shortcut(
                    &start_dir.join("ZeroDPI Tray.lnk"),
                    &tray_exe,
                    &target_dir,
                    Some(&ico_path),
                );
            }
            if cli_exe.is_file() {
                let _ = create_windows_shortcut(
                    &start_dir.join("ZeroDPI CLI.lnk"),
                    &cli_exe,
                    &target_dir,
                    Some(&ico_path),
                );
            }
        }
    }

    if opts.autostart_tray && tray_exe.is_file() {
        let _ = register_tray_autostart(&tray_exe);
    }

    if opts.register_uninstaller {
        emit(InstallProgress {
            step: 4,
            percent: 96,
            detail: "Регистрация в списке установленных программ…".to_string(),
        });
        register_in_windows_uninstall(&target_dir, &gui_exe, &ico_path)?;
    }

    emit(InstallProgress {
        step: 4,
        percent: 100,
        detail: "Установка успешно завершена!".to_string(),
    });

    Ok(InstallResult {
        install_dir: target_dir.to_string_lossy().to_string(),
        executable_path: gui_exe.to_string_lossy().to_string(),
        files_installed: unpacked.len(),
    })
}

pub fn silent_install(dest_dir: &Path) -> Result<InstallResult, String> {
    let opts = InstallOptions {
        install_dir: dest_dir.to_string_lossy().to_string(),
        create_desktop_shortcut: false,
        create_start_menu_shortcut: false,
        autostart_tray: false,
        register_uninstaller: false,
    };
    perform_install(&opts, |_| {})
}

pub fn perform_uninstall_with_options(
    interactive: bool,
    explicit_dir: Option<&Path>,
) -> Result<bool, String> {
    let result = perform_uninstall_inner(interactive, explicit_dir);
    #[cfg(windows)]
    if interactive && let Err(ref err) = result {
        show_message_box("Удаление ZeroDPI", err, MB_OK | MB_ICONERROR);
    }
    result
}

fn collect_uninstall_files(dir: &Path) -> Vec<String> {
    let manifest_path = dir.join(MANIFEST_FILENAME);
    if let Ok(raw) = fs::read(&manifest_path)
        && let Ok(manifest) = serde_json::from_slice::<InstalledManifest>(&raw)
        && !manifest.files.is_empty()
    {
        return manifest.files;
    }

    [
        "zerodpi.exe",
        "zerodpi-gui.exe",
        "zerodpi-tray.exe",
        "ZeroDPI.bat",
        "ZeroDPI-GUI.bat",
        "zerodpi.ico",
        "README.md",
        "CHANGELOG.md",
        "targets.yaml",
        "hub.txt",
        "config.yaml",
        "bin/WinDivert.dll",
        "bin/WinDivert64.sys",
        "extensions/browser/manifest.json",
        "extensions/browser/background.js",
        "extensions/browser/popup.html",
        "extensions/browser/popup.css",
        "extensions/browser/popup.js",
        "extensions/browser/README.md",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

fn perform_uninstall_inner(interactive: bool, explicit_dir: Option<&Path>) -> Result<bool, String> {
    #[cfg(windows)]
    {
        use std::time::Duration;
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let reg_install_loc: Option<PathBuf> = hkcu
            .open_subkey(UNINSTALL_REG_SUBKEY)
            .ok()
            .and_then(|k| k.get_value::<String, _>("InstallLocation").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        let uninstaller_exe_dir: Option<PathBuf> = std::env::current_exe()
            .ok()
            .filter(|exe| {
                exe.file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|stem| stem.to_ascii_lowercase().contains("uninstall"))
            })
            .and_then(|exe| exe.parent().map(Path::to_path_buf))
            .filter(|dir| {
                [
                    "zerodpi.exe",
                    "zerodpi-gui.exe",
                    "zerodpi-tray.exe",
                    "ZeroDPI-Uninstall.exe",
                ]
                .iter()
                .any(|name| dir.join(name).is_file())
            });

        let install_loc: Option<PathBuf> = explicit_dir
            .map(PathBuf::from)
            .or(uninstaller_exe_dir)
            .or_else(|| reg_install_loc.clone());

        let target_dir = match install_loc {
            Some(dir) => match validate_install_dir(&dir) {
                Ok(valid) => Some(valid),
                Err(_) if explicit_dir.is_none() => None,
                Err(err) => return Err(err),
            },
            None => None,
        };

        let matches_registered = match (&target_dir, &reg_install_loc) {
            (Some(t), Some(r)) => same_windows_path(t, r),
            (None, Some(_)) => true,
            (_, None) => true,
        };

        if interactive {
            let prompt = match &target_dir {
                Some(dir) => format!(
                    "Вы действительно хотите полностью удалить ZeroDPI из папки:\n{}\n\nБудут удалены программа, драйвер WinDivert, расширение и ярлыки.",
                    dir.display()
                ),
                None => {
                    "Удалить ярлыки и запись ZeroDPI из списка установленных программ?".to_string()
                }
            };
            if show_message_box("Удаление ZeroDPI", &prompt, MB_YESNO | MB_ICONQUESTION) != IDYES
            {
                return Ok(false);
            }
        }

        if let Some(ref dir) = target_dir {
            let mut stopped_processes = false;
            let mut files = collect_uninstall_files(dir);
            files.push(MANIFEST_FILENAME.to_string());

            for rel in files {
                if crate::payload::validate_relative_path(&rel).is_err() {
                    continue;
                }
                let p = rel.split('/').fold(dir.clone(), |acc, s| acc.join(s));
                if !p.is_file() {
                    continue;
                }
                let mut last_err = None;
                for attempt in 0..4 {
                    match fs::remove_file(&p) {
                        Ok(()) => {
                            last_err = None;
                            break;
                        }
                        Err(e) if attempt < 3 => {
                            last_err = Some(e);
                            if !stopped_processes {
                                stop_running_processes();
                                stopped_processes = true;
                            } else {
                                std::thread::sleep(Duration::from_millis(150));
                            }
                        }
                        Err(e) => {
                            last_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = last_err {
                    return Err(format!(
                        "Не удалось удалить {} (закройте ZeroDPI и повторите): {e}",
                        p.display()
                    ));
                }
            }

            for sub in ["extensions\\browser", "extensions", "bin"] {
                let _ = fs::remove_dir(dir.join(sub));
            }
        }

        if matches_registered {
            let _ = fs::remove_file(desktop_shortcut_path());
            let start_dir = start_menu_dir();
            for lnk in ["ZeroDPI.lnk", "ZeroDPI Tray.lnk", "ZeroDPI CLI.lnk"] {
                let _ = fs::remove_file(start_dir.join(lnk));
            }
            let _ = fs::remove_dir(&start_dir);
            let _ = hkcu.delete_subkey_all(UNINSTALL_REG_SUBKEY);
            if let Ok(run_key) =
                hkcu.open_subkey_with_flags(RUN_REG_SUBKEY, winreg::enums::KEY_WRITE)
            {
                let _ = run_key.delete_value(RUN_REG_VALUE_NAME);
            }
        }

        if interactive {
            show_message_box(
                "Удаление ZeroDPI",
                "ZeroDPI успешно удалён с компьютера.",
                MB_OK | MB_ICONINFORMATION,
            );
        }

        if let Some(ref dir) = target_dir {
            let self_uninstaller = dir.join("ZeroDPI-Uninstall.exe");
            let current_exe = std::env::current_exe().ok();
            let running_self = current_exe
                .as_ref()
                .is_some_and(|cur| same_windows_path(cur, &self_uninstaller));
            if self_uninstaller.is_file() {
                if running_self {
                    schedule_self_cleanup(&self_uninstaller, dir);
                } else {
                    let _ = fs::remove_file(&self_uninstaller);
                    let _ = fs::remove_dir(dir);
                }
            } else {
                let _ = fs::remove_dir(dir);
            }
        }
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        let _ = (
            interactive,
            explicit_dir,
            UNINSTALL_REG_SUBKEY,
            RUN_REG_VALUE_NAME,
        );
        let _ = collect_uninstall_files(Path::new("."));
        Ok(true)
    }
}

#[cfg(windows)]
const MB_OK: u32 = 0x0000_0000;
#[cfg(windows)]
const MB_YESNO: u32 = 0x0000_0004;
#[cfg(windows)]
const MB_ICONERROR: u32 = 0x0000_0010;
#[cfg(windows)]
const MB_ICONQUESTION: u32 = 0x0000_0020;
#[cfg(windows)]
const MB_ICONINFORMATION: u32 = 0x0000_0040;
#[cfg(windows)]
const IDYES: i32 = 6;

#[cfg(windows)]
fn show_message_box(title: &str, text: &str, flags: u32) -> i32 {
    unsafe extern "system" {
        fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, utype: u32) -> i32;
    }
    let w_title: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let w_text: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { MessageBoxW(0, w_text.as_ptr(), w_title.as_ptr(), flags) }
}

#[cfg(windows)]
fn system32_tool(name: &str) -> String {
    if let Ok(root) = std::env::var("SystemRoot")
        && !root.trim().is_empty()
    {
        return format!(r"{root}\System32\{name}");
    }
    format!(r"C:\Windows\System32\{name}")
}

#[cfg(windows)]
fn stop_running_processes() {
    let _ = Command::new(system32_tool("taskkill.exe"))
        .args([
            "/F",
            "/T",
            "/IM",
            "zerodpi-gui.exe",
            "/IM",
            "zerodpi-tray.exe",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    std::thread::sleep(std::time::Duration::from_millis(150));
}

#[cfg(windows)]
fn same_windows_path(a: &Path, b: &Path) -> bool {
    let canon_a = fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let canon_b = fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    canon_a
        .to_string_lossy()
        .eq_ignore_ascii_case(&canon_b.to_string_lossy())
}

#[cfg(windows)]
fn schedule_self_cleanup(self_exe: &Path, install_dir: &Path) {
    let _ = Command::new(system32_tool("cmd.exe"))
        .current_dir(std::env::temp_dir())
        .env("ZDPI_SELF", self_exe.to_string_lossy().as_ref())
        .env("ZDPI_DIR", install_dir.to_string_lossy().as_ref())
        .arg("/C")
        .raw_arg(
            r#"ping 127.0.0.1 -n 2 > nul & del /F /Q "%ZDPI_SELF%" > nul 2>&1 & rmdir "%ZDPI_DIR%" > nul 2>&1"#,
        )
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

fn register_tray_autostart(tray_exe: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(RUN_REG_SUBKEY)
            .map_err(|e| format!("Не удалось открыть ключ автозапуска: {e}"))?;
        let val = format!("\"{}\"", tray_exe.display());
        key.set_value(RUN_REG_VALUE_NAME, &val)
            .map_err(|e| format!("Не удалось записать автозапуск трея: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        let _ = (tray_exe, RUN_REG_VALUE_NAME);
    }
    Ok(())
}

fn register_in_windows_uninstall(
    install_dir: &Path,
    app_exe: &Path,
    ico_path: &Path,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(UNINSTALL_REG_SUBKEY)
            .map_err(|e| format!("Не удалось записать ключ удаления в реестр: {e}"))?;

        let uninstall_exe = install_dir.join("ZeroDPI-Uninstall.exe");
        let uninstall_cmd = format!("\"{}\" --uninstall", uninstall_exe.display());
        let icon_str = if ico_path.is_file() {
            ico_path.to_string_lossy().to_string()
        } else {
            app_exe.to_string_lossy().to_string()
        };

        let _ = key.set_value("DisplayName", &"ZeroDPI");
        let _ = key.set_value("DisplayVersion", &env!("CARGO_PKG_VERSION"));
        let _ = key.set_value("Publisher", &"ZeroDPI");
        let _ = key.set_value(
            "InstallLocation",
            &install_dir.to_string_lossy().to_string(),
        );
        let _ = key.set_value("DisplayIcon", &icon_str);
        let _ = key.set_value("UninstallString", &uninstall_cmd);
        let _ = key.set_value("NoModify", &1u32);
        let _ = key.set_value("NoRepair", &1u32);
    }
    #[cfg(not(windows))]
    {
        let _ = (install_dir, app_exe, ico_path);
    }
    Ok(())
}

fn desktop_shortcut_path() -> PathBuf {
    let profile = std::env::var("USERPROFILE").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(profile).join("Desktop").join("ZeroDPI.lnk")
}

fn start_menu_dir() -> PathBuf {
    let appdata = std::env::var("APPDATA").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(appdata)
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("ZeroDPI")
}

pub fn powershell_path() -> String {
    if let Ok(root) = std::env::var("SystemRoot")
        && !root.trim().is_empty()
    {
        return format!(r"{root}\System32\WindowsPowerShell\v1.0\powershell.exe");
    }
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".to_string()
}

fn create_windows_shortcut(
    lnk_path: &Path,
    target_exe: &Path,
    working_dir: &Path,
    ico_path: Option<&Path>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        let icon_loc = ico_path
            .filter(|p| p.is_file())
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| format!("{},0", target_exe.display()));
        let script = "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut($env:ZDPI_LNK); $s.TargetPath = $env:ZDPI_TGT; $s.WorkingDirectory = $env:ZDPI_WD; $s.IconLocation = $env:ZDPI_ICO; $s.Save()";
        let out = Command::new(powershell_path())
            .env("ZDPI_LNK", lnk_path.to_string_lossy().as_ref())
            .env("ZDPI_TGT", target_exe.to_string_lossy().as_ref())
            .env("ZDPI_WD", working_dir.to_string_lossy().as_ref())
            .env("ZDPI_ICO", &icon_loc)
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Ошибка создания ярлыка: {e}"))?;
        if !out.status.success() {
            return Err("Не удалось создать ярлык Windows".to_string());
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (lnk_path, target_exe, working_dir, ico_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_install_dirs() {
        assert!(validate_install_dir(Path::new("")).is_err());
        assert!(validate_install_dir(Path::new(r"C:\")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\")).is_err());
        assert!(validate_install_dir(Path::new(r"C:\Windows")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\Windows")).is_err());
        assert!(validate_install_dir(Path::new(r"C:\Windows\System32")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\Apps\..\ZeroDPI")).is_err());
        assert!(validate_install_dir(Path::new(r"\\server\share\ZeroDPI")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\Apps\ZeroDPI")).is_ok());
    }

    #[test]
    fn normalizes_picked_install_dir_with_zerodpi_suffix() {
        assert_eq!(normalize_picked_install_dir(r"D:\"), r"D:\ZeroDPI");
        assert_eq!(normalize_picked_install_dir(r"D:\Apps"), r"D:\Apps\ZeroDPI");
        assert_eq!(
            normalize_picked_install_dir(r"D:\Apps\"),
            r"D:\Apps\ZeroDPI"
        );
        assert_eq!(
            normalize_picked_install_dir(r"D:\Apps\ZeroDPI"),
            r"D:\Apps\ZeroDPI"
        );
        assert_eq!(
            normalize_picked_install_dir(r"D:\Apps\zerodpi\"),
            r"D:\Apps\zerodpi"
        );
    }

    #[test]
    fn silent_uninstall_removes_nested_files_in_explicit_dir() {
        let tmp = std::env::temp_dir().join(format!("zerodpi_uninst_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("bin")).unwrap();
        fs::create_dir_all(tmp.join("extensions").join("browser")).unwrap();

        fs::write(tmp.join("zerodpi.exe"), b"MZ_CLI").unwrap();
        fs::write(tmp.join("zerodpi-gui.exe"), b"MZ_GUI").unwrap();
        fs::write(tmp.join("zerodpi-tray.exe"), b"MZ_TRAY").unwrap();
        fs::write(tmp.join("bin").join("WinDivert.dll"), b"MZ_DLL").unwrap();
        fs::write(
            tmp.join("extensions").join("browser").join("manifest.json"),
            b"{}",
        )
        .unwrap();
        let manifest = InstalledManifest {
            files: vec![
                "zerodpi.exe".to_string(),
                "zerodpi-gui.exe".to_string(),
                "zerodpi-tray.exe".to_string(),
                "bin/WinDivert.dll".to_string(),
                "extensions/browser/manifest.json".to_string(),
            ],
        };
        fs::write(
            tmp.join(MANIFEST_FILENAME),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();

        let removed = perform_uninstall_with_options(false, Some(&tmp)).unwrap();
        assert!(removed);
        assert!(
            !tmp.exists(),
            "expected explicit install directory to be removed"
        );
    }
}
