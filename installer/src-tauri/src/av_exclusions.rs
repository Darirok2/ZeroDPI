//! Opt-in Microsoft Defender folder exclusions for ZeroDPI.
//!
//! Never runs automatically: invoked only when the user explicitly clicks the
//! exclusion button. Uses standard UAC elevation (`Start-Process -Verb RunAs`)
//! and `Add-MpPreference -ExclusionPath` strictly on specific ZeroDPI folders.

use serde::Serialize;
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const EXIT_OK: i32 = 0;
const EXIT_NO_CMDLET: i32 = 10;
const EXIT_NO_STATUS: i32 = 11;
const EXIT_DEFENDER_OFF: i32 = 12;
const EXIT_ADD_FAILED: i32 = 13;
const EXIT_NOT_APPLIED: i32 = 14;
const EXIT_ELEVATION_FAILED: i32 = 20;
const EXIT_UAC_CANCELLED: i32 = 1223;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AvExclusionOutcome {
    pub paths: Vec<String>,
    pub message: String,
}

/// `%ProgramData%\ZeroDPI` service/config directory resolved at runtime.
pub fn program_data_dir() -> Option<PathBuf> {
    let base = std::env::var("ProgramData").ok()?;
    let trimmed = base.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(PathBuf::from(trimmed).join("ZeroDPI"))
}

fn strip_verbatim(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

fn normalize_text(raw: &str) -> String {
    let mut s = raw.trim().replace('/', r"\");
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    s
}

fn broad_roots() -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |p: String| {
        let n = normalize_text(&p).to_lowercase();
        if !n.is_empty() {
            out.push(n);
        }
    };
    for var in [
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
        "SystemRoot",
        "PUBLIC",
        "TEMP",
        "TMP",
    ] {
        if let Ok(v) = std::env::var(var) {
            push(v);
        }
    }
    if let Ok(home) = std::env::var("USERPROFILE") {
        for sub in ["Desktop", "Downloads", "Documents", "OneDrive"] {
            push(format!(r"{home}\{sub}"));
        }
        push(format!(r"{home}\AppData"));
        push(format!(r"{home}\AppData\Local\Programs"));
    }
    out
}

/// Validates a single folder for Microsoft Defender path exclusion.
pub fn validate_exclusion_dir(path: &Path) -> Result<PathBuf, String> {
    let text = normalize_text(&strip_verbatim(path));
    if text.is_empty() || text.chars().any(char::is_control) || text.contains('"') {
        return Err("Некорректный путь для исключения антивируса".to_string());
    }
    if text.starts_with(r"\\") {
        return Err(format!(
            "Сетевые пути не добавляются в исключения автоматически: {text}"
        ));
    }
    let bytes = text.as_bytes();
    let has_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if !has_drive {
        return Err(format!("Путь должен быть полным (с буквой диска): {text}"));
    }
    if text.len() <= 3 {
        return Err(format!("Нельзя исключать корень диска: {text}"));
    }
    let pb = PathBuf::from(&text);
    if pb.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("Путь не должен содержать «..»: {text}"));
    }
    let lower = text.to_lowercase();
    if broad_roots().iter().any(|r| r == &lower) {
        return Err(format!(
            "Папка {text} слишком общая для исключения. Выберите отдельную подпапку для ZeroDPI."
        ));
    }
    Ok(pb)
}

/// Validates and de-duplicates candidate folders (case-insensitive).
pub fn collect_paths(candidates: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for cand in candidates {
        let valid = validate_exclusion_dir(cand)?;
        let key = valid.to_string_lossy().to_lowercase();
        if !seen.contains(&key) {
            seen.push(key);
            out.push(valid);
        }
    }
    if out.is_empty() {
        return Err("Не удалось определить папки ZeroDPI для исключения".to_string());
    }
    Ok(out)
}

pub fn paths_to_strings(paths: &[PathBuf]) -> Vec<String> {
    paths
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect()
}

pub fn manual_hint(paths: &[PathBuf]) -> String {
    format!(
        "Добавьте вручную в исключения антивируса (Безопасность Windows → Защита от вирусов и угроз → Исключения): {}",
        paths_to_strings(paths).join("; ")
    )
}

pub fn build_elevated_script(paths: &[PathBuf]) -> String {
    let encoded_items = paths
        .iter()
        .map(|p| {
            let b64 = base64_std(p.to_string_lossy().as_bytes());
            format!("'{b64}'")
        })
        .collect::<Vec<_>>()
        .join(",");
    [
        "$ErrorActionPreference = 'Stop'".to_string(),
        format!("$encodedPaths = @({encoded_items})"),
        "$paths = @($encodedPaths | ForEach-Object { [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_)) })".to_string(),
        format!(
            "if (-not (Get-Command Add-MpPreference -ErrorAction SilentlyContinue)) {{ exit {EXIT_NO_CMDLET} }}"
        ),
        format!("try {{ $st = Get-MpComputerStatus }} catch {{ exit {EXIT_NO_STATUS} }}"),
        format!("if (-not $st.AntivirusEnabled) {{ exit {EXIT_DEFENDER_OFF} }}"),
        format!(
            "try {{ Add-MpPreference -ExclusionPath $paths }} catch {{ exit {EXIT_ADD_FAILED} }}"
        ),
        format!("try {{ $now = @((Get-MpPreference).ExclusionPath) }} catch {{ exit {EXIT_OK} }}"),
        format!(
            "foreach ($p in $paths) {{ if (-not ($now | Where-Object {{ $_ -ieq $p }})) {{ exit {EXIT_NOT_APPLIED} }} }}"
        ),
        format!("exit {EXIT_OK}"),
    ]
    .join("\r\n")
}

#[cfg(windows)]
fn build_wrapper_script() -> String {
    format!(
        "$ErrorActionPreference = 'Stop'; try {{ $p = Start-Process -FilePath $env:ZDPI_AV_PS -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',$env:ZDPI_AV_ENC); exit [int]$p.ExitCode }} catch {{ if ($_.Exception.Message -match 'cancel|отмен') {{ exit {EXIT_UAC_CANCELLED} }}; $e = $_.Exception; while ($e) {{ if ($e.NativeErrorCode -eq {EXIT_UAC_CANCELLED}) {{ exit {EXIT_UAC_CANCELLED} }}; $e = $e.InnerException }}; exit {EXIT_ELEVATION_FAILED} }}"
    )
}

fn base64_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn encode_ps_command(script: &str) -> String {
    let bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    base64_std(&bytes)
}

#[cfg(windows)]
fn powershell_exe() -> PathBuf {
    if let Ok(root) = std::env::var("SystemRoot") {
        let p = PathBuf::from(root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
}

#[cfg(windows)]
fn explorer_exe() -> PathBuf {
    if let Ok(root) = std::env::var("SystemRoot") {
        let p = PathBuf::from(root).join("explorer.exe");
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(r"C:\Windows\explorer.exe")
}

pub fn describe_exit_code(code: Option<i32>, paths: &[PathBuf]) -> Result<String, String> {
    let hint = manual_hint(paths);
    match code {
        Some(EXIT_OK) => Ok(format!(
            "Папки добавлены в исключения Защитника Windows: {}. Если используется другой антивирус, добавьте их и там.",
            paths_to_strings(paths).join("; ")
        )),
        Some(EXIT_UAC_CANCELLED) => Err(format!(
            "Запрос прав администратора отклонён — исключения не добавлены. {hint}"
        )),
        Some(EXIT_NO_CMDLET) | Some(EXIT_NO_STATUS) => Err(format!(
            "Защитник Windows недоступен (отключён или заменён другим антивирусом). {hint}"
        )),
        Some(EXIT_DEFENDER_OFF) => Err(format!(
            "Защитник Windows выключен — возможно, работает другой антивирус. {hint}"
        )),
        Some(EXIT_ADD_FAILED) | Some(EXIT_NOT_APPLIED) => Err(format!(
            "Защитник Windows не принял исключения (возможно, ограничено политикой). {hint}"
        )),
        Some(EXIT_ELEVATION_FAILED) => {
            Err(format!("Не удалось запросить права администратора. {hint}"))
        }
        Some(other) => Err(format!(
            "Команда Защитника завершилась с кодом {other}. {hint}"
        )),
        None => Err(format!("Процесс PowerShell был прерван. {hint}")),
    }
}

pub fn add_defender_exclusions(paths: &[PathBuf]) -> Result<AvExclusionOutcome, String> {
    let paths = collect_paths(paths)?;
    #[cfg(windows)]
    {
        let encoded = encode_ps_command(&build_elevated_script(&paths));
        let ps = powershell_exe();
        let status = std::process::Command::new(&ps)
            .env("ZDPI_AV_PS", &ps)
            .env("ZDPI_AV_ENC", &encoded)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                &build_wrapper_script(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| {
                format!(
                    "Не удалось запустить PowerShell для Защитника Windows: {e}. {}",
                    manual_hint(&paths)
                )
            })?;
        let message = describe_exit_code(status.code(), &paths)?;
        Ok(AvExclusionOutcome {
            paths: paths_to_strings(&paths),
            message,
        })
    }
    #[cfg(not(windows))]
    {
        Err(format!(
            "Исключения Защитника доступны только в Windows. {}",
            manual_hint(&paths)
        ))
    }
}

pub fn open_defender_settings() -> Result<(), String> {
    #[cfg(windows)]
    {
        std::process::Command::new(explorer_exe())
            .arg("windowsdefender://threatsettings")
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Не удалось открыть «Безопасность Windows»: {e}"))
    }
    #[cfg(not(windows))]
    {
        Err("Настройки Защитника доступны только в Windows".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_encoded_command_match_reference() {
        assert_eq!(base64_std(b"Man"), "TWFu");
        assert_eq!(base64_std(b"Ma"), "TWE=");
        assert_eq!(base64_std(b"M"), "TQ==");
        assert_eq!(encode_ps_command("a"), "YQA=");
    }

    #[test]
    fn rejects_unsafe_exclusion_dirs() {
        assert!(validate_exclusion_dir(Path::new("")).is_err());
        assert!(validate_exclusion_dir(Path::new(r"C:\")).is_err());
        assert!(validate_exclusion_dir(Path::new("relative\\dir")).is_err());
        assert!(validate_exclusion_dir(Path::new(r"\\server\share\ZeroDPI")).is_err());
        assert!(validate_exclusion_dir(Path::new(r"D:\Apps\..\ZeroDPI")).is_err());
        assert!(validate_exclusion_dir(Path::new("D:\\Bad\u{7}Dir")).is_err());
        assert!(validate_exclusion_dir(Path::new(r#"D:\Bad"Quote"#)).is_err());
        assert!(validate_exclusion_dir(Path::new(r"D:\Apps\ZeroDPI\")).is_ok());
        assert!(validate_exclusion_dir(Path::new(r"\\?\D:\Apps\ZeroDPI")).is_ok());
    }

    #[test]
    fn elevated_script_only_adds_path_exclusions() {
        let p1 = PathBuf::from(r"D:\Сеть\Zero DPI");
        let p2 = PathBuf::from(r"D:\It's’‘‚‛\ZeroDPI");
        let script = build_elevated_script(&[p1.clone(), p2.clone()]);
        assert!(script.contains("Add-MpPreference -ExclusionPath $paths"));
        assert!(script.contains("FromBase64String"));
        assert!(script.contains(&base64_std(p1.to_string_lossy().as_bytes())));
        assert!(script.contains(&base64_std(p2.to_string_lossy().as_bytes())));
        // Raw quote characters from paths must never be interpolated directly into PS source.
        assert!(!script.contains("It's"));
        assert!(!script.contains('\u{2019}'));
        assert!(!script.contains("ExclusionProcess"));
        assert!(!script.contains("DisableRealtime"));
    }

    #[test]
    fn maps_exit_codes_to_russian_messages() {
        let paths = vec![PathBuf::from(r"D:\Apps\ZeroDPI")];
        assert!(describe_exit_code(Some(0), &paths).is_ok());
        assert!(
            describe_exit_code(Some(1223), &paths)
                .unwrap_err()
                .contains("отклонён")
        );
        assert!(
            describe_exit_code(Some(12), &paths)
                .unwrap_err()
                .contains("другой антивирус")
        );
        assert!(describe_exit_code(None, &paths).is_err());
    }
}
