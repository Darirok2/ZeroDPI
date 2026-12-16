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
    #[serde(default)]
    migrated_discord_udp_v1: bool,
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

pub fn strip_verbatim_path(p: &Path) -> PathBuf {
    let raw = p.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p.to_path_buf()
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
    if !cleaned_path.is_absolute() {
        return Err(
            "Укажите полный путь установки (с буквой диска, например D:\\Apps\\ZeroDPI)"
                .to_string(),
        );
    }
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

    #[cfg(windows)]
    check_install_privileges(&target_dir)?;

    emit(InstallProgress {
        step: 1,
        percent: 10,
        detail: "Проверка контрольных сумм SHA-256 пакета ZDPAK1…".to_string(),
    });
    let payload = load_payload_bytes()?;
    let _count = peek_file_count(&payload)?;

    #[cfg(windows)]
    let service_guard = ServiceRestartGuard::stop_if_running()?;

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

    for sub in ["lists", "logs", "data"] {
        let _ = fs::create_dir_all(target_dir.join(sub));
    }

    let prev_migrated = fs::read(target_dir.join(MANIFEST_FILENAME))
        .ok()
        .and_then(|b| serde_json::from_slice::<InstalledManifest>(&b).ok())
        .is_some_and(|m| m.migrated_discord_udp_v1);
    let migrated_discord_udp_v1 = migrate_discord_udp_default_once(&target_dir, prev_migrated);

    let manifest = InstalledManifest {
        files: unpacked.iter().map(|u| u.name.clone()).collect(),
        migrated_discord_udp_v1,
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
            fs::copy(&self_exe, &uninstaller_path).map_err(|e| {
                format!(
                    "Не удалось скопировать модуль удаления в {}: {e}",
                    uninstaller_path.display()
                )
            })?;
        }
    }

    let gui_exe = target_dir.join("zerodpi-gui.exe");
    let tray_exe = target_dir.join("zerodpi-tray.exe");
    let cli_exe = target_dir.join("zerodpi.exe");
    let ico_path = target_dir.join("zerodpi.ico");
    let clean_target_dir = strip_verbatim_path(&target_dir);

    #[cfg(windows)]
    upgrade_installed_service_files(&target_dir, &payload)?;

    let dir_arg = format!(
        "--zapret-dir \"{}\"",
        clean_target_dir.to_string_lossy().replace('"', "")
    );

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
                &clean_target_dir,
                Some(&dir_arg),
                Some(&ico_path),
            );
        }
        if opts.create_start_menu_shortcut {
            let start_dir = start_menu_dir();
            let _ = fs::create_dir_all(&start_dir);
            let _ = create_windows_shortcut(
                &start_dir.join("ZeroDPI.lnk"),
                &gui_exe,
                &clean_target_dir,
                Some(&dir_arg),
                Some(&ico_path),
            );
            if cli_exe.is_file() {
                let _ = create_windows_shortcut(
                    &start_dir.join("ZeroDPI CLI.lnk"),
                    &cli_exe,
                    &clean_target_dir,
                    None,
                    Some(&ico_path),
                );
            }
        }
    }

    cleanup_legacy_tray_shortcuts();

    if opts.autostart_tray && tray_exe.is_file() {
        let _ = register_tray_autostart(&tray_exe, &clean_target_dir);
    } else if !opts.autostart_tray {
        unregister_tray_autostart();
    }

    if opts.register_uninstaller {
        emit(InstallProgress {
            step: 4,
            percent: 96,
            detail: "Регистрация в списке установленных программ…".to_string(),
        });
        register_in_windows_uninstall(&target_dir, &gui_exe, &ico_path)?;
    }

    #[cfg(windows)]
    service_guard.restart_checked()?;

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
        "extensions/browser/icons/icon16.png",
        "extensions/browser/icons/icon48.png",
        "extensions/browser/icons/icon128.png",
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
                    MANIFEST_FILENAME,
                    "zerodpi.exe",
                    "zerodpi-gui.exe",
                    "zerodpi-tray.exe",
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

        if explicit_dir.is_none() {
            stop_and_delete_zerodpi_service();
        }
        stop_running_processes();

        if let Some(ref dir) = target_dir {
            let mut stopped_processes = false;
            let mut files = collect_uninstall_files(dir);
            files.push(MANIFEST_FILENAME.to_string());
            let canonical_dir = fs::canonicalize(dir).ok();

            for rel in files {
                if crate::payload::validate_relative_path(&rel).is_err() {
                    continue;
                }
                let Some(ref root) = canonical_dir else {
                    continue;
                };
                let Some(p) = resolve_safe_uninstall_file(dir, root, &rel) else {
                    continue;
                };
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

            if let Some(ref root) = canonical_dir {
                for sub in ["logs", "data", "lists", "backups"] {
                    let sub_path = dir.join(sub);
                    if is_safe_real_subdir(root, &sub_path) {
                        let _ = fs::remove_dir_all(&sub_path);
                    }
                }
                for sub in [
                    "extensions\\browser\\icons",
                    "extensions\\browser",
                    "extensions",
                    "bin",
                ] {
                    let sub_path = dir.join(sub);
                    if is_safe_real_subdir(root, &sub_path) {
                        let _ = fs::remove_dir(&sub_path);
                    }
                }
            }
        }

        if matches_registered && explicit_dir.is_none() {
            let _ = fs::remove_file(desktop_shortcut_path());
            let start_dir = start_menu_dir();
            for lnk in ["ZeroDPI.lnk", "ZeroDPI Tray.lnk", "ZeroDPI CLI.lnk"] {
                let _ = fs::remove_file(start_dir.join(lnk));
            }
            cleanup_legacy_tray_shortcuts();
            let _ = fs::remove_dir(&start_dir);
            let _ = hkcu.delete_subkey_all(UNINSTALL_REG_SUBKEY);
            let _ = hkcu.delete_subkey_all(r"Software\Classes\zerodpi");
            if let Ok(run_key) =
                hkcu.open_subkey_with_flags(RUN_REG_SUBKEY, winreg::enums::KEY_WRITE)
            {
                let _ = run_key.delete_value(RUN_REG_VALUE_NAME);
            }
            cleanup_host_zerodpi_artifacts();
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
fn is_elevated_admin() -> bool {
    use std::ffi::c_void;
    use std::ptr::null_mut;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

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

pub fn relaunch_installer_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::{OsStr, c_void};
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};

        const SW_SHOWNORMAL: i32 = 1;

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

        let Ok(exe) = std::env::current_exe() else {
            return false;
        };
        let cwd = std::env::current_dir().ok();
        let op_w = wide_null(OsStr::new("runas"));
        let exe_w = wide_null(exe.as_os_str());
        let param_w = wide_null(OsStr::new("--no-elevate"));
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
    #[cfg(not(windows))]
    {
        false
    }
}

#[cfg(windows)]
fn check_install_privileges(target_dir: &Path) -> Result<(), String> {
    if !is_elevated_admin() {
        let sc = system32_tool("sc.exe");
        let svc_active = Command::new(&sc)
            .args(["query", "ZeroDPI"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success());
        let pf_svc_exists = std::env::var("ProgramFiles")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_some_and(|pf| {
                PathBuf::from(pf.trim())
                    .join("ZeroDPI")
                    .join("zerodpi.exe")
                    .is_file()
            });
        if svc_active || pf_svc_exists {
            return Err(
                "NEEDS_ELEVATION: Для обновления службы ZeroDPI требуются права администратора."
                    .to_string(),
            );
        }

        // Probe directory writability on nearest existing ancestor.
        let mut probe_base = target_dir.to_path_buf();
        while !probe_base.exists() {
            let Some(parent) = probe_base.parent() else {
                break;
            };
            probe_base = parent.to_path_buf();
        }
        if probe_base.is_dir() {
            let probe_file =
                probe_base.join(format!(".zerodpi_write_probe_{}", std::process::id()));
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe_file)
            {
                Ok(_) => {
                    let _ = fs::remove_file(&probe_file);
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return Err(
                        "NEEDS_ELEVATION: Для установки в выбранную папку требуются права администратора."
                            .to_string(),
                    );
                }
                Err(_) => {}
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn wait_for_service_stopped(sc: &str, name: &str, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let out = Command::new(sc)
            .args(["query", name])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match out {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                if !o.status.success() || text.contains("STOPPED") {
                    return true;
                }
            }
            Err(_) => return true,
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[cfg(windows)]
fn stop_windivert_drivers(sc: &str) {
    for (driver, wait_secs) in [("WinDivert", 5), ("WinDivert1.4", 2), ("WinDivert14", 2)] {
        let _ = Command::new(sc)
            .args(["stop", driver])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = wait_for_service_stopped(sc, driver, std::time::Duration::from_secs(wait_secs));
    }
}

#[cfg(windows)]
struct ServiceRestartGuard {
    sc: String,
    should_restart: bool,
}

#[cfg(windows)]
impl ServiceRestartGuard {
    fn stop_if_running() -> Result<Self, String> {
        if !is_elevated_admin() {
            return Ok(Self {
                sc: String::new(),
                should_restart: false,
            });
        }
        let sc = system32_tool("sc.exe");
        let Ok(out) = Command::new(&sc)
            .args(["query", "ZeroDPI"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        else {
            return Ok(Self {
                sc,
                should_restart: false,
            });
        };
        if !out.status.success() {
            return Ok(Self {
                sc,
                should_restart: false,
            });
        }
        let text = String::from_utf8_lossy(&out.stdout);
        if text.contains("STOPPED") {
            return Ok(Self {
                sc,
                should_restart: false,
            });
        }
        let was_active = text.contains("RUNNING") || text.contains("START_PENDING");
        if was_running_stop(&sc, was_active)
            && !wait_for_service_stopped(&sc, "ZeroDPI", std::time::Duration::from_secs(10))
        {
            return Err(
                "Не удалось остановить службу ZeroDPI за 10 секунд для обновления файлов."
                    .to_string(),
            );
        }
        Ok(Self {
            sc,
            should_restart: was_active,
        })
    }

    fn restart_checked(mut self) -> Result<(), String> {
        if !self.should_restart {
            return Ok(());
        }
        self.should_restart = false;
        let st = Command::new(&self.sc)
            .args(["start", "ZeroDPI"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Не удалось запустить службу ZeroDPI после обновления: {e}"))?;
        if !st.status.success() {
            return Err(format!(
                "Служба ZeroDPI не запустилась после обновления ({})",
                String::from_utf8_lossy(&st.stderr).trim()
            ));
        }
        Ok(())
    }
}

#[cfg(windows)]
fn was_running_stop(sc: &str, was_active: bool) -> bool {
    if was_active {
        let _ = Command::new(sc)
            .args(["stop", "ZeroDPI"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
    true
}

#[cfg(windows)]
impl Drop for ServiceRestartGuard {
    fn drop(&mut self) {
        if self.should_restart && !self.sc.is_empty() {
            let _ = Command::new(&self.sc)
                .args(["start", "ZeroDPI"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
}

#[cfg(windows)]
fn stop_and_delete_zerodpi_service() {
    let sc = system32_tool("sc.exe");
    let _ = Command::new(&sc)
        .args(["stop", "ZeroDPI"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = wait_for_service_stopped(&sc, "ZeroDPI", std::time::Duration::from_secs(10));
    let _ = Command::new(&sc)
        .args(["delete", "ZeroDPI"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    stop_windivert_drivers(&sc);
}

#[cfg(windows)]
fn cleanup_host_zerodpi_artifacts() {
    if let Ok(pf) = std::env::var("ProgramFiles")
        && !pf.trim().is_empty()
    {
        let pf_dir = PathBuf::from(pf.trim()).join("ZeroDPI");
        if pf_dir.exists() {
            let _ = fs::remove_dir_all(&pf_dir);
        }
    }
    if let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        let pd_dir = PathBuf::from(pd.trim()).join("ZeroDPI");
        if pd_dir.exists() {
            let _ = fs::remove_dir_all(&pd_dir);
        }
    }
    if let Ok(la) = std::env::var("LOCALAPPDATA")
        && !la.trim().is_empty()
    {
        let la_dir = PathBuf::from(la.trim()).join("ZeroDPI");
        let _ = fs::remove_dir_all(la_dir.join("gui-profile"));
        let _ = fs::remove_dir_all(la_dir.join("gui-profile-v2"));
        let _ = fs::remove_dir_all(la_dir.join("webview2"));
        let _ = fs::remove_dir_all(la_dir.join("webview2-admin"));
        let _ = fs::remove_file(la_dir.join("zerodpi.ico"));
        let _ = fs::remove_file(la_dir.join("tray-bridge.token"));
        let _ = fs::remove_dir(&la_dir);
    }
}

#[cfg(test)]
fn sync_file_if_changed<F>(
    src: &Path,
    dst: &Path,
    max_retries: usize,
    retry_delay: std::time::Duration,
    mut on_first_lock: F,
) -> Result<(), std::io::Error>
where
    F: FnMut(),
{
    if crate::payload::files_have_same_sha256(src, dst) {
        return Ok(());
    }
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p)?;
    }
    match fs::copy(src, dst) {
        Ok(_) => return Ok(()),
        Err(e) if !crate::payload::is_transient_lock_error(&e) || max_retries == 0 => {
            return Err(e);
        }
        Err(_) => {}
    }

    on_first_lock();
    for attempt in 0..max_retries {
        if crate::payload::files_have_same_sha256(src, dst) {
            return Ok(());
        }
        match fs::copy(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) if crate::payload::is_transient_lock_error(&e) && attempt + 1 < max_retries => {
                std::thread::sleep(retry_delay);
            }
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(
        "Не удалось скопировать файл после повторных попыток",
    ))
}

fn resolve_safe_uninstall_file(dir: &Path, canonical_root: &Path, rel: &str) -> Option<PathBuf> {
    let mut cur = dir.to_path_buf();
    let mut parts = rel.split('/').peekable();
    while let Some(seg) = parts.next() {
        cur = cur.join(seg);
        let meta = fs::symlink_metadata(&cur).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        if parts.peek().is_some() {
            if !meta.is_dir() {
                return None;
            }
            let resolved = fs::canonicalize(&cur).ok()?;
            if !crate::payload::path_is_contained(&resolved, canonical_root) {
                return None;
            }
        } else if !meta.is_file() {
            return None;
        }
    }
    let parent = cur.parent()?;
    let canon_parent = fs::canonicalize(parent).ok()?;
    if !crate::payload::path_is_contained(&canon_parent, canonical_root) {
        return None;
    }
    Some(cur)
}

fn is_safe_real_subdir(canonical_root: &Path, sub_path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(sub_path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    fs::canonicalize(sub_path)
        .ok()
        .is_some_and(|resolved| crate::payload::path_is_contained(&resolved, canonical_root))
}

fn sync_bytes_if_changed<F>(
    bytes: &[u8],
    expected_sha: &[u8; 32],
    dst: &Path,
    max_retries: usize,
    retry_delay: std::time::Duration,
    mut on_first_lock: F,
) -> Result<(), std::io::Error>
where
    F: FnMut(),
{
    if crate::payload::file_matches_sha256(dst, expected_sha) {
        return Ok(());
    }
    let parent = dst.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "missing parent directory")
    })?;
    let file_name = dst.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid file name")
    })?;

    let mut called_unlock = false;
    for attempt in 0..=max_retries {
        if crate::payload::file_matches_sha256(dst, expected_sha) {
            return Ok(());
        }
        match crate::payload::atomic_write_relative(parent, file_name, bytes) {
            Ok(()) => return Ok(()),
            Err(msg) => {
                let err = std::io::Error::other(msg);
                if attempt == 0 {
                    on_first_lock();
                    called_unlock = true;
                }
                if attempt < max_retries {
                    let _ = called_unlock;
                    std::thread::sleep(retry_delay);
                } else {
                    return Err(err);
                }
            }
        }
    }
    Err(std::io::Error::other(
        "Не удалось записать файл службы после повторных попыток",
    ))
}

#[cfg(windows)]
fn upgrade_installed_service_files(target_dir: &Path, payload: &[u8]) -> Result<(), String> {
    let Ok(pf) = std::env::var("ProgramFiles") else {
        return Ok(());
    };
    if pf.trim().is_empty() {
        return Ok(());
    }
    let svc_dir = PathBuf::from(pf.trim()).join("ZeroDPI");
    let svc_exe = svc_dir.join("zerodpi.exe");
    if !svc_exe.is_file() || same_windows_path(target_dir, &svc_dir) {
        return Ok(());
    }

    let entries = crate::payload::extract_verified_entries(
        payload,
        &["zerodpi.exe", "bin/WinDivert.dll", "bin/WinDivert64.sys"],
    )?;
    let sc = system32_tool("sc.exe");

    for entry in entries {
        if entry.name.eq_ignore_ascii_case("zerodpi.exe") {
            sync_bytes_if_changed(
                &entry.bytes,
                &entry.sha256,
                &svc_exe,
                10,
                std::time::Duration::from_millis(200),
                || {},
            )
            .map_err(|e| {
                format!(
                    "Не удалось обновить бинарник службы {}: {e}",
                    svc_exe.display()
                )
            })?;
        } else {
            let dst = entry
                .name
                .split('/')
                .fold(svc_dir.clone(), |acc, seg| acc.join(seg));
            sync_bytes_if_changed(
                &entry.bytes,
                &entry.sha256,
                &dst,
                10,
                std::time::Duration::from_millis(250),
                || stop_windivert_drivers(&sc),
            )
            .map_err(|e| {
                if crate::payload::is_transient_lock_error(&e) {
                    format!(
                        "Не удалось обновить драйвер {}: файл занят (закройте ZeroDPI, Zapret/winws.exe или антивирус и повторите). ({e})",
                        dst.display()
                    )
                } else {
                    format!("Не удалось обновить драйвер {}: {e}", dst.display())
                }
            })?;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn stop_running_processes() {
    let _ = Command::new(system32_tool("taskkill.exe"))
        .args([
            "/F",
            "/T",
            "/IM",
            "zerodpi.exe",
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

fn is_yaml_section_header(line: &str, section: &str) -> bool {
    if line.is_empty() || line.starts_with(char::is_whitespace) || line.starts_with('#') {
        return false;
    }
    let code = line.split('#').next().unwrap_or("").trim();
    let Some(rest) = code.strip_prefix(section) else {
        return false;
    };
    rest.trim_start().starts_with(':')
        && rest
            .trim_start()
            .strip_prefix(':')
            .is_some_and(|after| after.trim().is_empty())
}

fn patch_safety_discord_udp_true(raw: &str) -> Option<String> {
    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let had_trailing_nl = raw.ends_with('\n');
    let mut in_safety = false;
    let mut changed = false;
    let mut out_lines = Vec::new();

    for line in raw.lines() {
        let mut next_line = line.to_string();
        if !line.is_empty() && !line.starts_with(char::is_whitespace) && !line.starts_with('#') {
            in_safety = is_yaml_section_header(line, "safety");
        } else if in_safety
            && (line.starts_with(' ') || line.starts_with('\t'))
            && !line.trim_start().starts_with('#')
        {
            let (code, comment) = match line.find('#') {
                Some(idx) => (&line[..idx], &line[idx..]),
                None => (line, ""),
            };
            if let Some((lhs, rhs)) = code.split_once(':')
                && lhs.trim() == "discord_any_udp_port"
                && rhs.trim() == "false"
                && let Some(rel_pos) = rhs.find("false")
            {
                let indent_and_key = &code[..lhs.len() + 1];
                let rhs_prefix = &rhs[..rel_pos];
                let rhs_suffix = &rhs[rel_pos + "false".len()..];
                next_line = format!("{indent_and_key}{rhs_prefix}true{rhs_suffix}{comment}");
                changed = true;
            }
        }
        out_lines.push(next_line);
    }

    if !changed {
        return None;
    }

    let mut result = out_lines.join(eol);
    if had_trailing_nl && !result.ends_with(eol) {
        result.push_str(eol);
    }
    Some(result)
}

fn migrate_discord_udp_default_once(target_dir: &Path, already_migrated: bool) -> bool {
    if already_migrated {
        return true;
    }

    let mut all_ok = true;
    let local_cfg = target_dir.join("config.yaml");
    if local_cfg.is_file() {
        match fs::read_to_string(&local_cfg) {
            Ok(raw) => {
                if let Some(updated) = patch_safety_discord_udp_true(&raw)
                    && crate::payload::atomic_write_relative(
                        target_dir,
                        "config.yaml",
                        updated.as_bytes(),
                    )
                    .is_err()
                {
                    all_ok = false;
                }
            }
            Err(_) => all_ok = false,
        }
    }

    #[cfg(windows)]
    if let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        let pd_dir = PathBuf::from(pd.trim()).join("ZeroDPI");
        let pd_cfg = pd_dir.join("config.yaml");
        if pd_cfg.is_file() {
            match fs::read_to_string(&pd_cfg) {
                Ok(raw) => {
                    if let Some(updated) = patch_safety_discord_udp_true(&raw)
                        && crate::payload::atomic_write_relative(
                            &pd_dir,
                            "config.yaml",
                            updated.as_bytes(),
                        )
                        .is_err()
                    {
                        all_ok = false;
                    }
                }
                Err(_) => all_ok = false,
            }
        }
    }

    all_ok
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

fn register_tray_autostart(tray_exe: &Path, zapret_dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(RUN_REG_SUBKEY)
            .map_err(|e| format!("Не удалось открыть ключ автозапуска: {e}"))?;
        let clean_exe = strip_verbatim_path(tray_exe);
        let clean_dir = strip_verbatim_path(zapret_dir);
        let val = format!(
            "\"{}\" --zapret-dir \"{}\"",
            clean_exe.display(),
            clean_dir.display()
        );
        key.set_value(RUN_REG_VALUE_NAME, &val)
            .map_err(|e| format!("Не удалось записать автозапуск трея: {e}"))?;
    }
    #[cfg(not(windows))]
    {
        let _ = (tray_exe, zapret_dir, RUN_REG_VALUE_NAME);
    }
    Ok(())
}

fn unregister_tray_autostart() {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey_with_flags(RUN_REG_SUBKEY, KEY_WRITE) {
            let _ = key.delete_value(RUN_REG_VALUE_NAME);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (RUN_REG_SUBKEY, RUN_REG_VALUE_NAME);
    }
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

        let clean_dir = strip_verbatim_path(install_dir);
        let uninstall_exe = clean_dir.join("ZeroDPI-Uninstall.exe");
        let uninstall_cmd = format!("\"{}\" --uninstall", uninstall_exe.display());
        let icon_str = if ico_path.is_file() {
            strip_verbatim_path(ico_path).to_string_lossy().to_string()
        } else {
            strip_verbatim_path(app_exe).to_string_lossy().to_string()
        };

        let _ = key.set_value("DisplayName", &"ZeroDPI");
        let _ = key.set_value("DisplayVersion", &env!("CARGO_PKG_VERSION"));
        let _ = key.set_value("Publisher", &"ZeroDPI");
        let _ = key.set_value("InstallLocation", &clean_dir.to_string_lossy().to_string());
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

#[cfg(windows)]
fn expand_windows_env_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '%'
            && let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%')
        {
            let name: String = chars[i + 1..i + 1 + rel_end].iter().collect();
            if !name.is_empty()
                && let Ok(val) = std::env::var(&name)
            {
                out.push_str(&val);
                i += rel_end + 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn desktop_shortcut_path() -> PathBuf {
    #[cfg(windows)]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu
            .open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders")
            && let Ok(raw) = key.get_value::<String, _>("Desktop")
        {
            let expanded = expand_windows_env_vars(raw.trim());
            if !expanded.is_empty() {
                return PathBuf::from(expanded).join("ZeroDPI.lnk");
            }
        }
    }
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

const SHCNE_DELETE: i32 = 0x0000_0004;
const SHCNE_UPDATEDIR: i32 = 0x0000_1000;

#[cfg(all(windows, not(test)))]
fn notify_shell_path_change(path: &Path, event_id: i32) {
    use std::ffi::c_void;
    const SHCNF_PATHW: u32 = 0x0005;
    const SHCNF_FLUSH: u32 = 0x1000;
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }
    let wide: Vec<u16> = strip_verbatim_path(path)
        .to_string_lossy()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        SHChangeNotify(
            event_id,
            SHCNF_PATHW | SHCNF_FLUSH,
            wide.as_ptr().cast(),
            std::ptr::null(),
        );
    }
}

#[cfg(any(not(windows), test))]
fn notify_shell_path_change(path: &Path, event_id: i32) {
    let _ = (path, event_id);
}

fn is_zerodpi_tray_shortcut_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".lnk") && lower.contains("zerodpi") && lower.contains("tray")
}

fn remove_tray_shortcuts_in_dirs(dirs: &[PathBuf]) {
    for dir in dirs {
        let mut removed_any = false;
        for name in ["ZeroDPI Tray.lnk", "ZeroDPI-Tray.lnk"] {
            let path = dir.join(name);
            if fs::remove_file(&path).is_ok() {
                notify_shell_path_change(&path, SHCNE_DELETE);
                removed_any = true;
            }
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                if let Some(name) = file_name.to_str()
                    && is_zerodpi_tray_shortcut_name(name)
                {
                    let path = entry.path();
                    if fs::remove_file(&path).is_ok() {
                        notify_shell_path_change(&path, SHCNE_DELETE);
                        removed_any = true;
                    }
                }
            }
        }
        if removed_any {
            notify_shell_path_change(dir, SHCNE_UPDATEDIR);
        }
    }
}

fn cleanup_legacy_tray_shortcuts() {
    let start_dir = start_menu_dir();
    let mut dirs = vec![start_dir.clone()];
    if let Some(programs_dir) = start_dir.parent() {
        dirs.push(programs_dir.to_path_buf());
        dirs.push(programs_dir.join("Startup"));
    }
    if let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        let pd_programs = PathBuf::from(pd.trim())
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs");
        dirs.push(pd_programs.join("ZeroDPI"));
        dirs.push(pd_programs.clone());
        dirs.push(pd_programs.join("Startup"));
    }
    let user_desktop = desktop_shortcut_path();
    if let Some(parent) = user_desktop.parent() {
        dirs.push(parent.to_path_buf());
    }
    if let Ok(public_dir) = std::env::var("PUBLIC")
        && !public_dir.trim().is_empty()
    {
        dirs.push(PathBuf::from(public_dir.trim()).join("Desktop"));
    }
    remove_tray_shortcuts_in_dirs(&dirs);
    notify_shell_path_change(&start_dir, SHCNE_UPDATEDIR);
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
    args: Option<&str>,
    ico_path: Option<&Path>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        let clean_target = strip_verbatim_path(target_exe);
        let clean_wd = strip_verbatim_path(working_dir);
        let icon_loc = ico_path
            .filter(|p| p.is_file())
            .map(|p| strip_verbatim_path(p).to_string_lossy().to_string())
            .unwrap_or_else(|| format!("{},0", clean_target.display()));
        let script = "$ws = New-Object -ComObject WScript.Shell; $s = $ws.CreateShortcut($env:ZDPI_LNK); $s.TargetPath = $env:ZDPI_TGT; if ($env:ZDPI_ARGS) { $s.Arguments = $env:ZDPI_ARGS }; $s.WorkingDirectory = $env:ZDPI_WD; $s.IconLocation = $env:ZDPI_ICO; $s.Save()";
        let out = Command::new(powershell_path())
            .env("ZDPI_LNK", lnk_path.to_string_lossy().as_ref())
            .env("ZDPI_TGT", clean_target.to_string_lossy().as_ref())
            .env("ZDPI_ARGS", args.unwrap_or(""))
            .env("ZDPI_WD", clean_wd.to_string_lossy().as_ref())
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
        let _ = (lnk_path, target_exe, working_dir, args, ico_path);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_install_dirs() {
        assert!(validate_install_dir(Path::new("")).is_err());
        assert!(validate_install_dir(Path::new("ZeroDPI")).is_err());
        assert!(validate_install_dir(Path::new(r".\ZeroDPI")).is_err());
        assert!(validate_install_dir(Path::new(r"C:\")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\")).is_err());
        assert!(validate_install_dir(Path::new(r"C:\Windows")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\Windows")).is_err());
        assert!(validate_install_dir(Path::new(r"C:\Windows\System32")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\Apps\..\ZeroDPI")).is_err());
        assert!(validate_install_dir(Path::new(r"\\server\share\ZeroDPI")).is_err());
        assert!(validate_install_dir(Path::new(r"D:\Apps\ZeroDPI")).is_ok());
        assert_eq!(
            strip_verbatim_path(Path::new(r"\\?\D:\Apps\ZeroDPI")),
            PathBuf::from(r"D:\Apps\ZeroDPI")
        );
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
            migrated_discord_udp_v1: false,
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

    #[cfg(windows)]
    #[test]
    fn sync_file_if_changed_skips_locked_identical_driver_without_callback() {
        use std::os::windows::fs::OpenOptionsExt;

        let tmp =
            std::env::temp_dir().join(format!("zerodpi_sync_same_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src = tmp.join("src_WinDivert64.sys");
        let dst = tmp.join("dst_WinDivert64.sys");
        let bytes = b"IDENTICAL_SYS_PAYLOAD";
        fs::write(&src, bytes).unwrap();
        fs::write(&dst, bytes).unwrap();

        let lock_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&dst)
            .unwrap();

        let mut called = 0usize;
        sync_file_if_changed(&src, &dst, 2, std::time::Duration::from_millis(10), || {
            called += 1;
        })
        .unwrap();
        assert_eq!(called, 0);

        drop(lock_handle);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn sync_file_if_changed_calls_unlock_hook_once_and_returns_lock_error() {
        use std::os::windows::fs::OpenOptionsExt;

        let tmp =
            std::env::temp_dir().join(format!("zerodpi_sync_diff_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src = tmp.join("src_WinDivert64.sys");
        let dst = tmp.join("dst_WinDivert64.sys");
        fs::write(&src, b"NEW_SYS_BYTES_V2").unwrap();
        fs::write(&dst, b"OLD_SYS_BYTES_V1").unwrap();

        let lock_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&dst)
            .unwrap();

        let mut called = 0usize;
        let err = sync_file_if_changed(&src, &dst, 2, std::time::Duration::from_millis(10), || {
            called += 1;
        })
        .unwrap_err();
        assert_eq!(called, 1);
        assert!(crate::payload::is_transient_lock_error(&err));

        drop(lock_handle);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_patch_safety_discord_udp_true() {
        let crlf_raw = "other:\r\n  discord_any_udp_port: false\r\nsafety:\r\n  auto_apply: false\r\n  discord_any_udp_port: false # keep comment\r\nhub:\r\n  auto_report: true\r\n";
        let updated = patch_safety_discord_udp_true(crlf_raw).expect("patches safety");
        assert_eq!(
            updated,
            "other:\r\n  discord_any_udp_port: false\r\nsafety:\r\n  auto_apply: false\r\n  discord_any_udp_port: true # keep comment\r\nhub:\r\n  auto_report: true\r\n"
        );

        let lf_raw = "safety: # section\n  discord_any_udp_port: false\n";
        assert_eq!(
            patch_safety_discord_udp_true(lf_raw).as_deref(),
            Some("safety: # section\n  discord_any_udp_port: true\n")
        );

        assert!(patch_safety_discord_udp_true("safety:\n  discord_any_udp_port: true\n").is_none());
        assert!(patch_safety_discord_udp_true("safety:\n  auto_apply: false\n").is_none());
    }

    #[test]
    fn test_remove_tray_shortcuts_in_dirs_keeps_app_shortcuts() {
        let tmp =
            std::env::temp_dir().join(format!("zerodpi_tray_lnk_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let keep_main = tmp.join("ZeroDPI.lnk");
        let keep_cli = tmp.join("ZeroDPI CLI.lnk");
        let keep_other_tray = tmp.join("Other Tray.lnk");
        let rm_space = tmp.join("ZeroDPI Tray.lnk");
        let rm_dash = tmp.join("ZeroDPI-Tray.lnk");
        let rm_copy = tmp.join("ZeroDPI Tray (2).lnk");
        for p in [
            &keep_main,
            &keep_cli,
            &keep_other_tray,
            &rm_space,
            &rm_dash,
            &rm_copy,
        ] {
            fs::write(p, b"LNK").unwrap();
        }

        remove_tray_shortcuts_in_dirs(std::slice::from_ref(&tmp));
        assert!(keep_main.is_file());
        assert!(keep_cli.is_file());
        assert!(keep_other_tray.is_file());
        assert!(!rm_space.exists());
        assert!(!rm_dash.exists());
        assert!(!rm_copy.exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn uninstall_path_check_rejects_escape_and_accepts_contained() {
        let tmp = std::env::temp_dir().join(format!("zerodpi_uninst_safe_{}", std::process::id()));
        let outside =
            std::env::temp_dir().join(format!("zerodpi_uninst_outside_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(tmp.join("bin")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(tmp.join("bin").join("WinDivert.dll"), b"ok").unwrap();
        fs::write(outside.join("victim.txt"), b"keep").unwrap();

        let root = fs::canonicalize(&tmp).unwrap();
        assert!(resolve_safe_uninstall_file(&tmp, &root, "bin/WinDivert.dll").is_some());
        assert!(resolve_safe_uninstall_file(&tmp, &root, "../victim.txt").is_none());
        assert!(!is_safe_real_subdir(&root, &outside));

        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&outside);
    }
}
