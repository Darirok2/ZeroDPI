//! Win32 file/directory DACL hardening and protected service staging (`%ProgramFiles%\ZeroDPI` & `%ProgramData%\ZeroDPI`).
//!
//! Ensures SYSTEM-privileged `ZeroDPI` binaries, drivers, configs, and policies cannot be tampered
//! with by unprivileged local users (closes LPE / DLL-planting vectors).

use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetSecurityDescriptorDacl, IsWellKnownSid,
    PSECURITY_DESCRIPTOR, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinInteractiveSid,
    WinWorldSid,
};
use zerodpi_core::{AppConfig, atomic_write};
use zerodpi_engine::StrategyGenome;
use zerodpi_engine::genome::validate_payload_ref;
use zerodpi_engine::windivert::verify_windivert_integrity;

const SE_FILE_OBJECT: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const SDDL_REVISION_1: u32 = 1;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

// File/directory write & permission-modification access mask bits:
// FILE_WRITE_DATA (0x2) | FILE_APPEND_DATA (0x4) | FILE_WRITE_EA (0x10) |
// FILE_DELETE_CHILD (0x40) | FILE_WRITE_ATTRIBUTES (0x100) |
// DELETE (0x10000) | WRITE_DAC (0x40000) | WRITE_OWNER (0x80000) |
// GENERIC_WRITE (0x40000000) | GENERIC_ALL (0x10000000)
const UNSAFE_USER_WRITE_MASK: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x4000_0000
    | 0x1000_0000;

#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        string_sd_revision: u32,
        sd: *mut PSECURITY_DESCRIPTOR,
        sd_size: *mut u32,
    ) -> i32;
    fn SetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        sid_owner: *mut c_void,
        sid_group: *mut c_void,
        dacl: *const ACL,
        sacl: *const ACL,
    ) -> u32;
    fn GetNamedSecurityInfoW(
        object_name: *const u16,
        object_type: u32,
        security_info: u32,
        sid_owner: *mut *mut c_void,
        sid_group: *mut *mut c_void,
        dacl: *mut *mut ACL,
        sacl: *mut *mut ACL,
        sd: *mut PSECURITY_DESCRIPTOR,
    ) -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
}

struct LocalAllocGuard(PSECURITY_DESCRIPTOR);
impl Drop for LocalAllocGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

fn to_wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub trait PathAclGuard: Send + Sync {
    fn verify_not_user_writable(&self, path: &Path) -> Result<()>;
    fn apply_admin_only_dacl(&self, path: &Path, executable: bool) -> Result<()>;
}

pub struct Win32AclGuard;

impl PathAclGuard for Win32AclGuard {
    fn verify_not_user_writable(&self, path: &Path) -> Result<()> {
        let wide_path = to_wide(path.as_os_str());
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            bail!(
                "GetNamedSecurityInfoW({}) failed with Win32 error {rc}",
                path.display()
            );
        }
        let _sd_guard = LocalAllocGuard(sd);

        if dacl.is_null() {
            bail!(
                "refusing NULL DACL (world-writable) on protected service path {}",
                path.display()
            );
        }

        let ace_count = unsafe { (*dacl).AceCount };
        for idx in 0..ace_count {
            let mut ace_ptr: *mut c_void = null_mut();
            let ok = unsafe { GetAce(dacl, idx as u32, &mut ace_ptr) };
            if ok == 0 || ace_ptr.is_null() {
                continue;
            }
            let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                continue;
            }
            let allowed = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
            if (allowed.Mask & UNSAFE_USER_WRITE_MASK) == 0 {
                continue;
            }
            let sid_ptr = (&raw const allowed.SidStart) as *mut c_void;
            let is_untrusted_sid = unsafe {
                IsWellKnownSid(sid_ptr, WinWorldSid) != 0
                    || IsWellKnownSid(sid_ptr, WinBuiltinUsersSid) != 0
                    || IsWellKnownSid(sid_ptr, WinAuthenticatedUserSid) != 0
                    || IsWellKnownSid(sid_ptr, WinInteractiveSid) != 0
            };
            if is_untrusted_sid {
                bail!(
                    "protected service path {} is writable by non-admin users (ACL mask=0x{:08x})",
                    path.display(),
                    allowed.Mask
                );
            }
        }

        Ok(())
    }

    fn apply_admin_only_dacl(&self, path: &Path, executable: bool) -> Result<()> {
        let is_dir = path.is_dir();
        let sddl = match (is_dir, executable) {
            (true, true) => "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)",
            (true, false) => "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
            (false, true) => "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;BU)",
            (false, false) => "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",
        };
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            bail!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let _sd_guard = LocalAllocGuard(sd);

        let mut dacl_present: i32 = 0;
        let mut dacl: *mut ACL = null_mut();
        let mut dacl_defaulted: i32 = 0;
        let got = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if got == 0 || dacl_present == 0 || dacl.is_null() {
            bail!("GetSecurityDescriptorDacl failed");
        }

        let wide_path = to_wide(path.as_os_str());
        let rc = unsafe {
            SetNamedSecurityInfoW(
                wide_path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            )
        };
        if rc != 0 {
            bail!(
                "SetNamedSecurityInfoW({}) failed with Win32 error {rc}",
                path.display()
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct StagedServicePaths {
    pub bin_root: PathBuf,
    pub data_root: PathBuf,
    pub exe_path: PathBuf,
    pub dll_path: PathBuf,
    pub sys_path: PathBuf,
    pub config_path: PathBuf,
    pub policy_path: PathBuf,
    pub logs_dir: PathBuf,
}

pub fn default_service_roots() -> (PathBuf, PathBuf) {
    let pf = std::env::var_os("ProgramFiles")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
    let pd = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    (pf.join("ZeroDPI"), pd.join("ZeroDPI"))
}

#[allow(clippy::too_many_arguments)]
pub fn stage_service_files_with_roots(
    program_files_app_dir: &Path,
    program_data_app_dir: &Path,
    src_exe: &Path,
    src_dll: &Path,
    src_zapret_dir: &Path,
    app_cfg: &AppConfig,
    genome: &StrategyGenome,
    acl: &dyn PathAclGuard,
) -> Result<StagedServicePaths> {
    let verified_dll = verify_windivert_integrity(src_dll)?;
    let src_sys = verified_dll
        .parent()
        .context("WinDivert.dll has no parent dir")?
        .join("WinDivert64.sys");

    let bin_dir = program_files_app_dir.join("bin");
    let lists_dir = program_files_app_dir.join("lists");
    let data_dir = program_data_app_dir.join("data");
    let logs_dir = program_data_app_dir.join("logs");

    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&lists_dir)?;
    fs::create_dir_all(&data_dir)?;
    fs::create_dir_all(&logs_dir)?;

    let dst_exe = program_files_app_dir.join("zerodpi.exe");
    if src_exe != dst_exe {
        let exe_bytes =
            fs::read(src_exe).with_context(|| format!("failed to read {}", src_exe.display()))?;
        atomic_write(&dst_exe, &exe_bytes)?;
    }

    let dst_dll = bin_dir.join("WinDivert.dll");
    if verified_dll != dst_dll {
        let dll_bytes = fs::read(&verified_dll)?;
        atomic_write(&dst_dll, &dll_bytes)?;
    }
    let dst_sys = bin_dir.join("WinDivert64.sys");
    if src_sys != dst_sys {
        let sys_bytes = fs::read(&src_sys)?;
        atomic_write(&dst_sys, &sys_bytes)?;
    }
    let _ = verify_windivert_integrity(&dst_dll)?;

    // Copy validated `.bin` payloads from source zapret_dir/bin or source WinDivert folder
    let mut payload_sources = vec![src_zapret_dir.join("bin")];
    if let Some(p) = verified_dll.parent() {
        payload_sources.push(p.to_path_buf());
    }
    for sdir in payload_sources {
        if !sdir.is_dir() {
            continue;
        }
        if let Ok(entries) = fs::read_dir(&sdir) {
            for entry in entries.flatten().take(256) {
                let p = entry.path();
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && validate_payload_ref(name).is_ok()
                    && !name.starts_with("0x")
                    && !name.starts_with('!')
                    && let Ok(meta) = fs::symlink_metadata(&p)
                    && meta.is_file()
                    && !meta.file_type().is_symlink()
                    && meta.len() <= 4096
                    && let Ok(bytes) = fs::read(&p)
                {
                    let _ = atomic_write(&bin_dir.join(name), &bytes);
                }
            }
        }
    }

    let src_lists = src_zapret_dir.join("lists");
    if src_lists.is_dir()
        && let Ok(entries) = fs::read_dir(&src_lists)
    {
        for entry in entries.flatten().take(128) {
            let p = entry.path();
            if let Some(name) = p.file_name().and_then(|n| n.to_str())
                && name.to_ascii_lowercase().ends_with(".txt")
                && let Ok(meta) = fs::symlink_metadata(&p)
                && meta.is_file()
                && !meta.file_type().is_symlink()
                && meta.len() <= 2 * 1024 * 1024
                && let Ok(bytes) = fs::read(&p)
            {
                let _ = atomic_write(&lists_dir.join(name), &bytes);
            }
        }
    }

    let mut svc_cfg = app_cfg.clone();
    svc_cfg.zapret_dir = program_files_app_dir.to_path_buf();
    svc_cfg.storage.cache_db_path = data_dir.join("cache.db");
    let cfg_path = program_data_app_dir.join("config.yaml");
    let policy_path = data_dir.join("active_policy.json");

    svc_cfg.save_yaml_atomic(&cfg_path)?;
    save_validated_policy_atomic(&policy_path, genome, program_files_app_dir)?;

    acl.apply_admin_only_dacl(program_files_app_dir, true)?;
    acl.apply_admin_only_dacl(&bin_dir, true)?;
    acl.apply_admin_only_dacl(&lists_dir, false)?;
    acl.apply_admin_only_dacl(&dst_exe, true)?;
    acl.apply_admin_only_dacl(&dst_dll, true)?;
    acl.apply_admin_only_dacl(&dst_sys, true)?;
    acl.apply_admin_only_dacl(program_data_app_dir, false)?;
    acl.apply_admin_only_dacl(&cfg_path, false)?;
    acl.apply_admin_only_dacl(&policy_path, false)?;

    acl.verify_not_user_writable(&bin_dir)?;
    acl.verify_not_user_writable(&lists_dir)?;
    acl.verify_not_user_writable(&dst_exe)?;
    acl.verify_not_user_writable(&dst_dll)?;
    acl.verify_not_user_writable(&dst_sys)?;
    acl.verify_not_user_writable(&cfg_path)?;
    acl.verify_not_user_writable(&policy_path)?;

    Ok(StagedServicePaths {
        bin_root: program_files_app_dir.to_path_buf(),
        data_root: program_data_app_dir.to_path_buf(),
        exe_path: dst_exe,
        dll_path: dst_dll,
        sys_path: dst_sys,
        config_path: cfg_path,
        policy_path,
        logs_dir,
    })
}

/// Validates and pre-compiles a policy genome before atomically writing `active_policy.json`.
pub fn save_validated_policy_atomic(
    policy_path: &Path,
    genome: &StrategyGenome,
    zapret_dir: &Path,
) -> Result<()> {
    if let Err(errs) = genome.validate(None) {
        bail!("policy validation failed: {}", errs.join("; "));
    }
    let _compiled = zerodpi_engine::CompiledPolicy::compile(genome, zapret_dir)?;
    let pol_json = serde_json::to_vec_pretty(genome)?;
    atomic_write(policy_path, &pol_json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockAclGuard {
        reject_writable: bool,
        applied: Mutex<Vec<(PathBuf, bool)>>,
        checked: Mutex<Vec<PathBuf>>,
    }

    impl MockAclGuard {
        fn new(reject_writable: bool) -> Self {
            Self {
                reject_writable,
                applied: Mutex::new(Vec::new()),
                checked: Mutex::new(Vec::new()),
            }
        }
    }

    impl PathAclGuard for MockAclGuard {
        fn verify_not_user_writable(&self, path: &Path) -> Result<()> {
            self.checked.lock().unwrap().push(path.to_path_buf());
            if self.reject_writable {
                bail!("mock: {} is user-writable", path.display());
            }
            Ok(())
        }

        fn apply_admin_only_dacl(&self, path: &Path, executable: bool) -> Result<()> {
            self.applied
                .lock()
                .unwrap()
                .push((path.to_path_buf(), executable));
            Ok(())
        }
    }

    #[test]
    fn test_win32_acl_check_accepts_system32_binary() {
        let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let kernel32 = PathBuf::from(sys_root)
            .join("System32")
            .join("kernel32.dll");
        if kernel32.exists() {
            Win32AclGuard
                .verify_not_user_writable(&kernel32)
                .expect("System32 kernel32.dll must not be user-writable");
        }
    }

    #[test]
    fn test_mock_acl_rejects_writable_service_path() {
        let guard = MockAclGuard::new(true);
        assert!(
            guard
                .verify_not_user_writable(Path::new(r"C:\Temp\zerodpi.exe"))
                .is_err()
        );
        assert_eq!(guard.checked.lock().unwrap().len(), 1);
        guard
            .apply_admin_only_dacl(Path::new(r"C:\Program Files\ZeroDPI"), true)
            .unwrap();
        assert_eq!(guard.applied.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_save_validated_policy_atomic_rejects_invalid_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let pol_path = dir.path().join("active_policy.json");
        let invalid = StrategyGenome {
            id: "bad-policy".into(),
            name: "Bad Policy".into(),
            branches: vec![zerodpi_engine::BranchPolicy {
                branch: zerodpi_engine::BranchKind::TcpGoogle,
                enabled: true,
                actions: vec![], // invalid: enabled branch with no actions
                ..Default::default()
            }],
        };
        assert!(save_validated_policy_atomic(&pol_path, &invalid, dir.path()).is_err());
        assert!(!pol_path.exists());
    }
}
