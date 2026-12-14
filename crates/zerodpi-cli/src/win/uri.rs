//! Windows `zerodpi://` custom URI protocol handler & HKCU registry registration.
//!
//! Supports `zerodpi://import/<zdpi1_share_code>` without requiring Administrator privileges
//! for registration (`HKEY_CURRENT_USER\Software\Classes\zerodpi`) or share-code import.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use zerodpi_engine::StrategyGenome;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriAction {
    ImportShareCode(String),
}

/// Parses and validates a `zerodpi://` URI (currently `zerodpi://import/<zdpi1_code>`).
pub fn parse_zerodpi_uri(raw: &str) -> Result<UriAction> {
    let trimmed = raw.trim();
    let prefix = trimmed
        .get(..10)
        .filter(|p| p.eq_ignore_ascii_case("zerodpi://"))
        .context("URI must start with 'zerodpi://'")?;
    let rest = &trimmed[prefix.len()..];
    let (action, raw_payload) = rest
        .split_once('/')
        .context("expected 'zerodpi://import/<code_or_encoded>'")?;

    if !action.eq_ignore_ascii_case("import") {
        bail!("unsupported zerodpi:// action '{action}' (expected 'import')");
    }

    let payload_trimmed = raw_payload.trim().trim_end_matches('/');
    if payload_trimmed.is_empty() {
        bail!("missing share code in zerodpi://import/ URI");
    }

    let decoded = percent_decode(payload_trimmed)?;
    let code: String = decoded.chars().filter(|c| !c.is_whitespace()).collect();
    if !code.starts_with("zdpi1:") {
        bail!("zerodpi://import payload must start with 'zdpi1:'");
    }

    StrategyGenome::from_share_code(&code)
        .map_err(|e| anyhow::anyhow!("invalid share code in URI: {e}"))?;

    Ok(UriAction::ImportShareCode(code))
}

fn percent_decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                bail!("truncated percent-escape in zerodpi:// URI");
            }
            let hi = from_hex_digit(bytes[i + 1])
                .context("invalid percent-escape hex digit in zerodpi:// URI")?;
            let lo = from_hex_digit(bytes[i + 2])
                .context("invalid percent-escape hex digit in zerodpi:// URI")?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).context("zerodpi:// URI payload is not valid UTF-8")
}

fn from_hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(windows)]
const ZERODPI_CLASSES_SUBKEY: &str = "Software\\Classes\\zerodpi";

/// Builds the command string stored in `shell\open\command` for `zerodpi://` links.
pub fn build_uri_open_command(exe_path: &Path) -> String {
    let clean = crate::win::service_host::strip_verbatim_prefix(exe_path);
    let base_dir = if let Some(parent) = clean.parent() {
        let lower = parent.to_string_lossy().to_ascii_lowercase();
        if lower.contains(r"\program files\") || lower.ends_with(r"\program files\zerodpi") {
            std::env::var_os("LOCALAPPDATA")
                .map(|p| PathBuf::from(p).join("ZeroDPI"))
                .unwrap_or_else(|| parent.to_path_buf())
        } else {
            parent.to_path_buf()
        }
    } else {
        PathBuf::from(".")
    };
    let logs_dir = base_dir.join("logs");
    let config_path = base_dir.join("config.yaml");
    format!(
        "\"{}\" --logs-dir \"{}\" handle-uri --config \"{}\" \"%1\"",
        clean.display(),
        logs_dir.display(),
        config_path.display()
    )
}

/// Registers `zerodpi://` under `HKCU\Software\Classes\zerodpi` (no admin required).
#[cfg(windows)]
pub fn register_zerodpi_uri_scheme_hkcu(exe_path: &Path) -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
        RegCloseKey, RegCreateKeyExW, RegSetValueExW,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    struct KeyGuard(HKEY);
    impl Drop for KeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn set_reg_sz(hkey: HKEY, name: Option<&str>, val: &str) -> Result<()> {
        let name_w = name.map(to_wide);
        let val_w = to_wide(val);
        let byte_len = (val_w.len() * std::mem::size_of::<u16>()) as u32;
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ref().map_or(null(), |v| v.as_ptr()),
                0,
                REG_SZ,
                val_w.as_ptr() as *const u8,
                byte_len,
            )
        };
        if rc != 0 {
            bail!("RegSetValueExW failed with code {rc}");
        }
        Ok(())
    }

    fn create_hkcu_key(subkey: &str) -> Result<KeyGuard> {
        let wide = to_wide(subkey);
        let mut hkey: HKEY = null_mut();
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE | KEY_SET_VALUE,
                null(),
                &mut hkey,
                null_mut(),
            )
        };
        if rc != 0 || hkey.is_null() {
            bail!("RegCreateKeyExW({subkey}) failed with code {rc}");
        }
        Ok(KeyGuard(hkey))
    }

    let root = create_hkcu_key(ZERODPI_CLASSES_SUBKEY)?;
    set_reg_sz(root.0, None, "URL:ZeroDPI Protocol")?;
    set_reg_sz(root.0, Some("URL Protocol"), "")?;

    let cmd_subkey = format!("{ZERODPI_CLASSES_SUBKEY}\\shell\\open\\command");
    let cmd_key = create_hkcu_key(&cmd_subkey)?;
    let cmd_val = build_uri_open_command(exe_path);
    set_reg_sz(cmd_key.0, None, &cmd_val)?;

    Ok(())
}

/// Removes `HKCU\Software\Classes\zerodpi` registration if present.
#[cfg(windows)]
pub fn unregister_zerodpi_uri_scheme_hkcu() -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};

    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_PATH_NOT_FOUND: u32 = 3;

    let wide: Vec<u16> = OsStr::new(ZERODPI_CLASSES_SUBKEY)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let rc = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide.as_ptr()) };
    if rc == 0 || rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
        return Ok(());
    }
    bail!("RegDeleteTreeW({ZERODPI_CLASSES_SUBKEY}) failed with code {rc}");
}

#[cfg(not(windows))]
pub fn register_zerodpi_uri_scheme_hkcu(_exe_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(windows))]
pub fn unregister_zerodpi_uri_scheme_hkcu() -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, SplitPos};

    fn sample_share_code() -> String {
        let g = StrategyGenome {
            id: "test-uri".to_string(),
            name: "Test URI Strategy".to_string(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Multidisorder],
                split_pos: vec![SplitPos::Abs(2)],
                ..Default::default()
            }],
        };
        g.to_share_code().unwrap()
    }

    #[test]
    fn parse_valid_and_percent_encoded_zerodpi_uri() {
        let code = sample_share_code();
        let uri = format!("zerodpi://import/{code}");
        assert_eq!(
            parse_zerodpi_uri(&uri).unwrap(),
            UriAction::ImportShareCode(code.clone())
        );

        let encoded = code.replace(':', "%3A");
        let uri_enc = format!("ZERODPI://IMPORT/{encoded}/");
        assert_eq!(
            parse_zerodpi_uri(&uri_enc).unwrap(),
            UriAction::ImportShareCode(code)
        );
    }

    #[test]
    fn reject_invalid_zerodpi_uris() {
        assert!(parse_zerodpi_uri("https://zerodpi.space/import/zdpi1:abc").is_err());
        assert!(parse_zerodpi_uri("zerodpi://export/zdpi1:abc").is_err());
        assert!(parse_zerodpi_uri("zerodpi://import/").is_err());
        assert!(parse_zerodpi_uri("zerodpi://import/not_a_share_code").is_err());
        assert!(parse_zerodpi_uri("zerodpi://import/zdpi1:invalid_base64!").is_err());
        assert!(parse_zerodpi_uri("zerodpi://import/zdpi1:%ZZ").is_err());
    }

    #[test]
    fn build_open_command_strips_verbatim_prefix() {
        let p = Path::new(r"\\?\C:\Tools\ZeroDPI\zerodpi.exe");
        let cmd = build_uri_open_command(p);
        assert_eq!(
            cmd,
            r#""C:\Tools\ZeroDPI\zerodpi.exe" --logs-dir "C:\Tools\ZeroDPI\logs" handle-uri --config "C:\Tools\ZeroDPI\config.yaml" "%1""#
        );
    }
}
