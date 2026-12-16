//! Win32 SCM & Registry manager for the `zapret` service.
//!
//! Reads `ImagePath` directly from `HKLM\SYSTEM\CurrentControlSet\Services\<name>`
//! to bypass the `sc qc` 1734 error on long (~3.6 KB) command lines.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_ACTION,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_STOP, SERVICE_DELAYED_AUTO_START_INFO,
    SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
    SERVICE_STOP, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};

pub const ZERODPI_SERVICE_NAME: &str = "ZeroDPI";
pub const ZERODPI_DISPLAY_NAME: &str = "ZeroDPI Packet Engine";
pub const ZAPRET_SERVICE_NAME: &str = "zapret";
pub const WINDIVERT_SERVICE_NAME: &str = "WinDivert";
pub const BFE_SERVICE_NAME: &str = "BFE";
pub const START_TYPE_AUTO: u32 = 2;
pub const START_TYPE_MANUAL: u32 = 3;
pub const START_TYPE_DISABLED: u32 = 4;
const ACCESS_DELETE: u32 = 0x0001_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZapretServiceSnapshot {
    pub service_name: String,
    pub display_name: String,
    pub image_path: String,
    pub start_type: u32,
    pub strategy_tag: Option<String>,
    pub was_running: bool,
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct RegKeyGuard(HKEY);
impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

struct ScHandleGuard(SC_HANDLE);
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

pub fn read_service_registry_snapshot(service_name: &str) -> Result<ZapretServiceSnapshot> {
    let subkey = format!("SYSTEM\\CurrentControlSet\\Services\\{service_name}");
    let wide_subkey = to_wide(&subkey);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if rc != 0 || hkey.is_null() {
        bail!("RegOpenKeyExW({subkey}) failed with code {rc}");
    }
    let _guard = RegKeyGuard(hkey);

    let image_path = reg_query_string(hkey, "ImagePath")?;
    let display_name =
        reg_query_string(hkey, "DisplayName").unwrap_or_else(|_| service_name.to_string());
    let start_type = reg_query_dword(hkey, "Start").unwrap_or(2);
    let strategy_tag = reg_query_string(hkey, "zerodpi-strategy")
        .or_else(|_| reg_query_string(hkey, "zapret-discord-youtube"))
        .ok();
    let was_running = query_service_running(service_name).unwrap_or(false);

    Ok(ZapretServiceSnapshot {
        service_name: service_name.to_string(),
        display_name,
        image_path,
        start_type,
        strategy_tag,
        was_running,
    })
}

pub fn service_exists(service_name: &str) -> bool {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return false;
    }
    let _scm_g = ScHandleGuard(scm);
    let wide_svc = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, wide_svc.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        return false;
    }
    let _svc_g = ScHandleGuard(svc);
    true
}

pub fn start_type_label_ru(start_type: u32) -> &'static str {
    match start_type {
        2 => "Автозапуск",
        3 => "Ручной",
        4 => "Отключена",
        _ => "Другой",
    }
}

pub fn is_zapret_hijacked_by_zerodpi() -> bool {
    read_service_registry_snapshot(ZAPRET_SERVICE_NAME)
        .map(|s| s.image_path.to_ascii_lowercase().contains("zerodpi.exe"))
        .unwrap_or(false)
}

fn reg_query_string(hkey: HKEY, value_name: &str) -> Result<String> {
    let wide_name = to_wide(value_name);
    let mut val_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            null_mut(),
            &mut val_type,
            null_mut(),
            &mut byte_len,
        )
    };
    if rc != 0 || byte_len == 0 {
        bail!("RegQueryValueExW({value_name}) size query failed: {rc}");
    }
    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr() as *mut u8,
            &mut byte_len,
        )
    };
    if rc2 != 0 {
        bail!("RegQueryValueExW({value_name}) read failed: {rc2}");
    }
    let u16_len = (byte_len as usize) / 2;
    let slice = &buf[..u16_len.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Ok(String::from_utf16_lossy(&slice[..end]))
}

fn reg_query_dword(hkey: HKEY, value_name: &str) -> Result<u32> {
    let wide_name = to_wide(value_name);
    let mut val_type: u32 = 0;
    let mut val: u32 = 0;
    let mut byte_len: u32 = 4;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wide_name.as_ptr(),
            null_mut(),
            &mut val_type,
            &mut val as *mut u32 as *mut u8,
            &mut byte_len,
        )
    };
    if rc != 0 {
        bail!("RegQueryValueExW({value_name}) dword failed: {rc}");
    }
    Ok(val)
}

pub fn query_service_running(service_name: &str) -> Result<bool> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        bail!("OpenSCManagerW failed: {}", std::io::Error::last_os_error());
    }
    let _scm_g = ScHandleGuard(scm);

    let wide_svc = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, wide_svc.as_ptr(), SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        bail!(
            "OpenServiceW({service_name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _svc_g = ScHandleGuard(svc);

    let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed: u32 = 0;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            &mut ssp as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        bail!(
            "QueryServiceStatusEx failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(ssp.dwCurrentState == SERVICE_RUNNING)
}

pub fn stop_service(service_name: &str, timeout: Duration) -> Result<()> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        bail!("OpenSCManagerW failed: {}", std::io::Error::last_os_error());
    }
    let _scm_g = ScHandleGuard(scm);

    let wide_svc = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, wide_svc.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        bail!(
            "OpenServiceW({service_name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _svc_g = ScHandleGuard(svc);

    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    let _ = unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) };

    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed: u32 = 0;
        let ok = unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok != 0 && ssp.dwCurrentState == SERVICE_STOPPED {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    bail!("timed out waiting for service {service_name} to stop");
}

pub fn start_service(service_name: &str, timeout: Duration) -> Result<()> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        bail!("OpenSCManagerW failed: {}", std::io::Error::last_os_error());
    }
    let _scm_g = ScHandleGuard(scm);

    let wide_svc = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, wide_svc.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS) };
    if svc.is_null() {
        bail!(
            "OpenServiceW({service_name}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _svc_g = ScHandleGuard(svc);

    if query_service_running(service_name).unwrap_or(false) {
        return Ok(());
    }

    let ok = unsafe { StartServiceW(svc, 0, null()) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(1056) {
            bail!("StartServiceW({service_name}) failed: {err}");
        }
    }

    let deadline = Instant::now() + timeout;
    let mut saw_pending = false;
    while Instant::now() < deadline {
        let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed: u32 = 0;
        let qok = unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                &mut ssp as *mut _ as *mut u8,
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if qok != 0 {
            if ssp.dwCurrentState == SERVICE_RUNNING {
                return Ok(());
            }
            if ssp.dwCurrentState == SERVICE_STOPPED
                && (saw_pending || ssp.dwWin32ExitCode != 0 || ssp.dwServiceSpecificExitCode != 0)
            {
                bail!(
                    "service {service_name} failed to start (state=STOPPED, win32_exit={}, service_exit={})",
                    ssp.dwWin32ExitCode,
                    ssp.dwServiceSpecificExitCode
                );
            }
            if ssp.dwCurrentState != SERVICE_STOPPED {
                saw_pending = true;
            }
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    bail!("timed out waiting for service {service_name} to start");
}

fn write_strategy_tag_value(service_name: &str, value_name: &str, tag: &str) {
    let subkey = format!("SYSTEM\\CurrentControlSet\\Services\\{service_name}");
    let wide_subkey = to_wide(&subkey);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if rc == 0 && !hkey.is_null() {
        let _g = RegKeyGuard(hkey);
        let val_name = to_wide(value_name);
        let val_data = to_wide(tag);
        let byte_len = (val_data.len() * 2) as u32;
        let _ = unsafe {
            RegSetValueExW(
                hkey,
                val_name.as_ptr(),
                0,
                REG_SZ,
                val_data.as_ptr() as *const u8,
                byte_len,
            )
        };
    }
}

pub fn install_or_update_service(
    service_name: &str,
    display_name: &str,
    image_path: &str,
    start_type: u32,
    strategy_tag: Option<&str>,
) -> Result<()> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        bail!(
            "OpenSCManagerW(ALL_ACCESS) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _scm_g = ScHandleGuard(scm);

    let wide_svc = to_wide(service_name);
    let wide_disp = to_wide(display_name);
    let wide_bin = to_wide(image_path);

    let wide_deps: Option<Vec<u16>> = if service_name.eq_ignore_ascii_case(ZERODPI_SERVICE_NAME) {
        Some("BFE\0\0".encode_utf16().collect())
    } else {
        None
    };
    let deps_ptr = wide_deps.as_ref().map_or(null(), |v| v.as_ptr());

    let svc = unsafe {
        OpenServiceW(
            scm,
            wide_svc.as_ptr(),
            SERVICE_CHANGE_CONFIG | SERVICE_START,
        )
    };
    if !svc.is_null() {
        let _svc_g = ScHandleGuard(svc);
        let ok = unsafe {
            ChangeServiceConfigW(
                svc,
                SERVICE_WIN32_OWN_PROCESS,
                start_type,
                SERVICE_ERROR_NORMAL,
                wide_bin.as_ptr(),
                null(),
                null_mut(),
                deps_ptr,
                null(),
                null(),
                wide_disp.as_ptr(),
            )
        };
        if ok == 0 {
            bail!(
                "ChangeServiceConfigW({service_name}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        configure_zerodpi_scm_metadata(svc, service_name, start_type);
    } else {
        let mut last_err = None;
        let mut created_handle: SC_HANDLE = null_mut();
        for attempt in 0..5 {
            let created = unsafe {
                CreateServiceW(
                    scm,
                    wide_svc.as_ptr(),
                    wide_disp.as_ptr(),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    start_type,
                    SERVICE_ERROR_NORMAL,
                    wide_bin.as_ptr(),
                    null(),
                    null_mut(),
                    deps_ptr,
                    null(),
                    null(),
                )
            };
            if !created.is_null() {
                created_handle = created;
                break;
            }
            let err = std::io::Error::last_os_error();
            let raw = err.raw_os_error();
            last_err = Some(err);
            // ERROR_SERVICE_MARKED_FOR_DELETE (1072): SCM finishes deletion once handles close
            if raw == Some(1072) && attempt < 4 {
                std::thread::sleep(Duration::from_millis(350));
                continue;
            }
            break;
        }
        if created_handle.is_null() {
            if let Some(err) = last_err {
                if err.raw_os_error() == Some(1072) {
                    bail!(
                        "Служба {service_name} помечена на удаление Windows (код 1072) — закройте services.msc (если открыт) и повторите попытку."
                    );
                }
                bail!("CreateServiceW({service_name}) failed: {err}");
            }
            bail!("CreateServiceW({service_name}) failed");
        }
        let _svc_g = ScHandleGuard(created_handle);
        configure_zerodpi_scm_metadata(created_handle, service_name, start_type);
    }

    if let Some(tag) = strategy_tag {
        write_strategy_tag_value(service_name, "zerodpi-strategy", tag);
    }
    Ok(())
}

fn configure_zerodpi_scm_metadata(svc: SC_HANDLE, service_name: &str, start_type: u32) {
    if !service_name.eq_ignore_ascii_case(ZERODPI_SERVICE_NAME) {
        return;
    }
    let mut wide_desc = to_wide("ZeroDPI WinDivert DPI bypass service");
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: wide_desc.as_mut_ptr(),
    };
    unsafe {
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_DESCRIPTION,
            &desc as *const _ as *const _,
        );
    }

    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 30_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 60_000,
        },
    ];
    let fa = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: 86_400,
        lpRebootMsg: null_mut(),
        lpCommand: null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    unsafe {
        let _ = ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            &fa as *const _ as *const _,
        );
    }

    if start_type == START_TYPE_AUTO {
        let delayed = SERVICE_DELAYED_AUTO_START_INFO {
            fDelayedAutostart: 1,
        };
        unsafe {
            let _ = ChangeServiceConfig2W(
                svc,
                SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
                &delayed as *const _ as *const _,
            );
        }
    }
}

pub fn set_service_start_type(service_name: &str, start_type: u32) -> Result<()> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        bail!(
            "OpenSCManagerW(ALL_ACCESS) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _scm_g = ScHandleGuard(scm);

    let wide_svc = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, wide_svc.as_ptr(), SERVICE_CHANGE_CONFIG) };
    if svc.is_null() {
        bail!(
            "OpenServiceW({service_name}, CHANGE_CONFIG) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _svc_g = ScHandleGuard(svc);

    let ok = unsafe {
        ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            start_type,
            SERVICE_NO_CHANGE,
            null(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    };
    if ok == 0 {
        bail!(
            "ChangeServiceConfigW({service_name}, start_type={start_type}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

pub fn delete_service(service_name: &str) -> Result<()> {
    if !service_exists(service_name) {
        return Ok(());
    }
    let _ = stop_service(service_name, Duration::from_secs(15));

    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        bail!(
            "OpenSCManagerW(ALL_ACCESS) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _scm_g = ScHandleGuard(scm);

    let wide_svc = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, wide_svc.as_ptr(), ACCESS_DELETE) };
    if svc.is_null() {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(1060) {
            return Ok(());
        }
        bail!("OpenServiceW({service_name}, DELETE) failed: {err}");
    }
    let _svc_g = ScHandleGuard(svc);

    let ok = unsafe { DeleteService(svc) };
    if ok == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(1072) {
            bail!("DeleteService({service_name}) failed: {err}");
        }
    }
    Ok(())
}

pub fn update_service_config(
    service_name: &str,
    new_image_path: &str,
    strategy_tag: Option<&str>,
    start_type: Option<u32>,
) -> Result<()> {
    let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ALL_ACCESS) };
    if scm.is_null() {
        bail!(
            "OpenSCManagerW(ALL_ACCESS) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _scm_g = ScHandleGuard(scm);

    let wide_svc = to_wide(service_name);
    let svc = unsafe { OpenServiceW(scm, wide_svc.as_ptr(), SERVICE_CHANGE_CONFIG) };
    if svc.is_null() {
        bail!(
            "OpenServiceW(CHANGE_CONFIG) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let _svc_g = ScHandleGuard(svc);

    let wide_bin = to_wide(new_image_path);
    let ok = unsafe {
        ChangeServiceConfigW(
            svc,
            SERVICE_NO_CHANGE,
            start_type.unwrap_or(SERVICE_NO_CHANGE),
            SERVICE_NO_CHANGE,
            wide_bin.as_ptr(),
            null(),
            null_mut(),
            null(),
            null(),
            null(),
            null(),
        )
    };
    if ok == 0 {
        bail!(
            "ChangeServiceConfigW failed: {}",
            std::io::Error::last_os_error()
        );
    }

    if let Some(tag) = strategy_tag {
        write_strategy_tag_value(service_name, "zapret-discord-youtube", tag);
    }

    Ok(())
}

/// Abstract service control interface enabling deterministic offline unit tests for restore/watchdog guards.
pub trait ServiceApi: Send + Sync {
    fn service_exists(&self, service_name: &str) -> bool;
    fn query_running(&self, service_name: &str) -> Result<bool>;
    fn read_start_type(&self, service_name: &str) -> Option<u32>;
    fn start_service(&self, service_name: &str, timeout: Duration) -> Result<()>;
    fn stop_service(&self, service_name: &str, timeout: Duration) -> Result<()>;
    fn set_start_type(&self, service_name: &str, start_type: u32) -> Result<()>;
}

pub struct Win32ServiceApi;

impl ServiceApi for Win32ServiceApi {
    fn service_exists(&self, service_name: &str) -> bool {
        service_exists(service_name)
    }

    fn query_running(&self, service_name: &str) -> Result<bool> {
        query_service_running(service_name)
    }

    fn read_start_type(&self, service_name: &str) -> Option<u32> {
        read_service_registry_snapshot(service_name)
            .ok()
            .map(|s| s.start_type)
    }

    fn start_service(&self, service_name: &str, timeout: Duration) -> Result<()> {
        start_service(service_name, timeout)
    }

    fn stop_service(&self, service_name: &str, timeout: Duration) -> Result<()> {
        stop_service(service_name, timeout)
    }

    fn set_start_type(&self, service_name: &str, start_type: u32) -> Result<()> {
        set_service_start_type(service_name, start_type)
    }
}

#[derive(Debug, Clone)]
struct SavedServiceState {
    name: String,
    was_running: bool,
    original_start_type: Option<u32>,
}

/// RAII rollback guard capturing initial service running state and start type before mutations,
/// automatically restoring captured services on early error/drop unless `.commit()` is called.
pub struct ServiceRestoreGuard {
    api: Arc<dyn ServiceApi>,
    entries: Vec<SavedServiceState>,
    committed: bool,
}

impl ServiceRestoreGuard {
    pub fn new(api: Arc<dyn ServiceApi>) -> Self {
        Self {
            api,
            entries: Vec::new(),
            committed: false,
        }
    }

    pub fn capture(&mut self, service_name: &str) {
        if self
            .entries
            .iter()
            .any(|e| e.name.eq_ignore_ascii_case(service_name))
        {
            return;
        }
        if !self.api.service_exists(service_name) {
            return;
        }
        let was_running = self.api.query_running(service_name).unwrap_or(false);
        let original_start_type = self.api.read_start_type(service_name);
        self.entries.push(SavedServiceState {
            name: service_name.to_string(),
            was_running,
            original_start_type,
        });
    }

    pub fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for ServiceRestoreGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        for entry in self.entries.iter().rev() {
            if let Some(st) = entry.original_start_type {
                let _ = self.api.set_start_type(&entry.name, st);
            }
            if entry.was_running {
                let _ = self.api.start_service(&entry.name, Duration::from_secs(15));
            } else if self.api.query_running(&entry.name).unwrap_or(false) {
                let _ = self.api.stop_service(&entry.name, Duration::from_secs(15));
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverServiceState {
    pub start_type: u32,
    pub delete_pending: bool,
    pub running: bool,
    pub image_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinDivertRecoveryOutcome {
    NotNeeded,
    Reenabled,
    StoppedAndCleared,
    MarkedForDeletePending,
    BfeDisabled,
    Failed(String),
}

pub fn normalize_driver_image_path(raw: &str) -> std::path::PathBuf {
    let trimmed = raw.trim().trim_matches('"').trim();
    let without_nt = trimmed.strip_prefix(r"\??\").unwrap_or(trimmed);
    let lower = without_nt.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        let orig_rest = &without_nt[r"\systemroot\".len()..];
        let _ = rest;
        let sys_root = std::env::var("SystemRoot")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| r"C:\Windows".to_string());
        return std::path::PathBuf::from(sys_root).join(orig_rest);
    }
    std::path::PathBuf::from(without_nt)
}

pub fn read_service_delete_flag(service_name: &str) -> bool {
    let subkey = format!("SYSTEM\\CurrentControlSet\\Services\\{service_name}");
    let wide_subkey = to_wide(&subkey);
    let mut hkey: HKEY = null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_subkey.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if rc != 0 || hkey.is_null() {
        return false;
    }
    let _guard = RegKeyGuard(hkey);
    reg_query_dword(hkey, "DeleteFlag").is_ok_and(|v| v != 0)
}

pub fn read_driver_service_state(service_name: &str) -> Option<DriverServiceState> {
    let snap = read_service_registry_snapshot(service_name).ok()?;
    Some(DriverServiceState {
        start_type: snap.start_type,
        delete_pending: read_service_delete_flag(service_name),
        running: snap.was_running,
        image_path: snap.image_path,
    })
}

fn wait_for_service_absent(service_name: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !service_exists(service_name) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

pub fn try_recover_windivert_service(
    raw_os_error: Option<i32>,
    wait_timeout: Duration,
) -> WinDivertRecoveryOutcome {
    if read_driver_service_state(BFE_SERVICE_NAME)
        .is_some_and(|s| s.start_type == START_TYPE_DISABLED)
    {
        return WinDivertRecoveryOutcome::BfeDisabled;
    }

    let exists = service_exists(WINDIVERT_SERVICE_NAME);
    let state = read_driver_service_state(WINDIVERT_SERVICE_NAME);
    if !exists && state.is_none() {
        return WinDivertRecoveryOutcome::NotNeeded;
    }

    let delete_pending = state.as_ref().is_some_and(|s| s.delete_pending)
        || read_service_delete_flag(WINDIVERT_SERVICE_NAME);
    if delete_pending || raw_os_error == Some(1072) {
        let _ = stop_service(WINDIVERT_SERVICE_NAME, Duration::from_secs(4));
        return if wait_for_service_absent(WINDIVERT_SERVICE_NAME, wait_timeout) {
            WinDivertRecoveryOutcome::StoppedAndCleared
        } else {
            WinDivertRecoveryOutcome::MarkedForDeletePending
        };
    }

    if let Some(ref st) = state
        && !st.running
        && !st.image_path.trim().is_empty()
        && !normalize_driver_image_path(&st.image_path).is_file()
        && matches!(raw_os_error, Some(2 | 3 | 1058))
    {
        let _ = delete_service(WINDIVERT_SERVICE_NAME);
        return if wait_for_service_absent(WINDIVERT_SERVICE_NAME, wait_timeout) {
            WinDivertRecoveryOutcome::StoppedAndCleared
        } else {
            WinDivertRecoveryOutcome::MarkedForDeletePending
        };
    }

    if state
        .as_ref()
        .is_some_and(|s| s.start_type == START_TYPE_DISABLED)
        || raw_os_error == Some(1058)
    {
        return match set_service_start_type(WINDIVERT_SERVICE_NAME, START_TYPE_MANUAL) {
            Ok(()) => WinDivertRecoveryOutcome::Reenabled,
            Err(err) => {
                if err.to_string().contains("1072")
                    || read_service_delete_flag(WINDIVERT_SERVICE_NAME)
                {
                    let _ = stop_service(WINDIVERT_SERVICE_NAME, Duration::from_secs(4));
                    if wait_for_service_absent(WINDIVERT_SERVICE_NAME, wait_timeout) {
                        WinDivertRecoveryOutcome::StoppedAndCleared
                    } else {
                        WinDivertRecoveryOutcome::MarkedForDeletePending
                    }
                } else {
                    WinDivertRecoveryOutcome::Failed(format!("{err:#}"))
                }
            }
        };
    }

    if matches!(raw_os_error, Some(2 | 3)) {
        let _ = delete_service(WINDIVERT_SERVICE_NAME);
        return if wait_for_service_absent(WINDIVERT_SERVICE_NAME, wait_timeout) {
            WinDivertRecoveryOutcome::StoppedAndCleared
        } else {
            WinDivertRecoveryOutcome::MarkedForDeletePending
        };
    }

    WinDivertRecoveryOutcome::NotNeeded
}

pub fn format_windivert_open_error(
    raw_code: Option<i32>,
    base_err: &str,
    outcome: &WinDivertRecoveryOutcome,
    conflicts: &[String],
) -> String {
    if !conflicts.is_empty() && matches!(raw_code, Some(5 | 1058 | 1072)) {
        return format!(
            "Драйвер WinDivert занят конфликтующим процессом ({}). Остановите его и повторите. ({base_err})",
            conflicts.join(", ")
        );
    }
    match outcome {
        WinDivertRecoveryOutcome::BfeDisabled => {
            format!(
                "Отключена системная служба Windows BFE (Базовая служба фильтрации), от которой зависит WinDivert. Включите её в services.msc или от администратора: sc config BFE start= auto & net start BFE. ({base_err})"
            )
        }
        WinDivertRecoveryOutcome::MarkedForDeletePending => {
            format!(
                "Драйвер WinDivert помечен Windows на удаление (DeleteFlag=1) и ещё удерживается системой. Закройте services.msc, другие копии ZeroDPI или Zapret (winws.exe), либо перезагрузите ПК и повторите. ({base_err})"
            )
        }
        WinDivertRecoveryOutcome::Failed(reason) if raw_code == Some(1058) => {
            format!(
                "Служба драйвера WinDivert отключена (os error 1058), автоисправление не удалось ({reason}). Выполните в cmd от администратора: sc config WinDivert start= demand & sc stop WinDivert & sc delete WinDivert (или перезагрузите ПК). ({base_err})"
            )
        }
        _ if raw_code == Some(1058) => {
            format!(
                "Служба драйвера WinDivert отключена (os error 1058). Выполните в cmd от администратора: sc config WinDivert start= demand & sc stop WinDivert & sc delete WinDivert (или перезагрузите ПК). ({base_err})"
            )
        }
        _ if raw_code == Some(5) => {
            format!(
                "Недостаточно прав для запуска драйвера WinDivert (os error 5) — запустите ZeroDPI от имени администратора. ({base_err})"
            )
        }
        _ if raw_code == Some(577) => {
            format!(
                "Windows заблокировала загрузку драйвера WinDivert (os error 577) — проверьте настройки изоляции ядра и антивируса. ({base_err})"
            )
        }
        _ => base_err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct MockSvcApi {
        states: Mutex<HashMap<String, (bool, u32)>>,
    }

    impl ServiceApi for MockSvcApi {
        fn service_exists(&self, name: &str) -> bool {
            self.states.lock().unwrap().contains_key(name)
        }
        fn query_running(&self, name: &str) -> Result<bool> {
            Ok(self
                .states
                .lock()
                .unwrap()
                .get(name)
                .map(|v| v.0)
                .unwrap_or(false))
        }
        fn read_start_type(&self, name: &str) -> Option<u32> {
            self.states.lock().unwrap().get(name).map(|v| v.1)
        }
        fn start_service(&self, name: &str, _timeout: Duration) -> Result<()> {
            if let Some(v) = self.states.lock().unwrap().get_mut(name) {
                v.0 = true;
            }
            Ok(())
        }
        fn stop_service(&self, name: &str, _timeout: Duration) -> Result<()> {
            if let Some(v) = self.states.lock().unwrap().get_mut(name) {
                v.0 = false;
            }
            Ok(())
        }
        fn set_start_type(&self, name: &str, st: u32) -> Result<()> {
            if let Some(v) = self.states.lock().unwrap().get_mut(name) {
                v.1 = st;
            }
            Ok(())
        }
    }

    #[test]
    fn test_service_restore_guard_restores_on_uncommitted_drop() {
        let mut init = HashMap::new();
        init.insert("zapret".to_string(), (true, START_TYPE_AUTO));
        init.insert("ZeroDPI".to_string(), (false, START_TYPE_MANUAL));
        let api = Arc::new(MockSvcApi {
            states: Mutex::new(init),
        });

        {
            let mut guard = ServiceRestoreGuard::new(api.clone());
            guard.capture("zapret");
            guard.capture("ZeroDPI");
            api.stop_service("zapret", Duration::from_secs(1)).unwrap();
            api.set_start_type("zapret", START_TYPE_MANUAL).unwrap();
            api.start_service("ZeroDPI", Duration::from_secs(1))
                .unwrap();
            // dropped without commit!
        }

        let st = api.states.lock().unwrap();
        assert_eq!(st.get("zapret"), Some(&(true, START_TYPE_AUTO)));
        assert_eq!(st.get("ZeroDPI"), Some(&(false, START_TYPE_MANUAL)));
    }

    #[test]
    fn test_start_type_label_ru() {
        assert_eq!(start_type_label_ru(START_TYPE_AUTO), "Автозапуск");
        assert_eq!(start_type_label_ru(START_TYPE_MANUAL), "Ручной");
        assert_eq!(start_type_label_ru(4), "Отключена");
    }

    #[test]
    fn test_read_real_zapret_service_registry_readonly() {
        if let Ok(snap) = read_service_registry_snapshot("zapret") {
            assert_eq!(snap.service_name, "zapret");
            assert!(
                !snap.image_path.is_empty(),
                "expected non-empty zapret ImagePath bypassing sc qc 1734"
            );
        }
    }

    #[test]
    fn test_normalize_driver_image_path() {
        assert_eq!(
            normalize_driver_image_path(r"\??\C:\Fix1\WinDivert64.sys"),
            std::path::PathBuf::from(r"C:\Fix1\WinDivert64.sys")
        );
        assert_eq!(
            normalize_driver_image_path(r#" "\??\D:\Apps\ZeroDPI\bin\WinDivert64.sys" "#),
            std::path::PathBuf::from(r"D:\Apps\ZeroDPI\bin\WinDivert64.sys")
        );
        let sys_root = std::env::var("SystemRoot")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| r"C:\Windows".to_string());
        assert_eq!(
            normalize_driver_image_path(r"\SystemRoot\System32\drivers\WinDivert64.sys"),
            std::path::PathBuf::from(sys_root).join(r"System32\drivers\WinDivert64.sys")
        );
    }

    #[test]
    fn test_format_windivert_open_error_messages() {
        let base = "WinDivertOpen failed: error 1058";
        let conflict_msg = format_windivert_open_error(
            Some(1058),
            base,
            &WinDivertRecoveryOutcome::NotNeeded,
            &["winws.exe".to_string()],
        );
        assert!(conflict_msg.contains("winws.exe"));

        let bfe_msg = format_windivert_open_error(
            Some(1058),
            base,
            &WinDivertRecoveryOutcome::BfeDisabled,
            &[],
        );
        assert!(bfe_msg.contains("sc config BFE start= auto"));

        let del_msg = format_windivert_open_error(
            Some(1072),
            "WinDivertOpen failed: error 1072",
            &WinDivertRecoveryOutcome::MarkedForDeletePending,
            &[],
        );
        assert!(del_msg.contains("DeleteFlag=1"));

        let err1058_failed = format_windivert_open_error(
            Some(1058),
            base,
            &WinDivertRecoveryOutcome::Failed("access denied".to_string()),
            &[],
        );
        assert!(err1058_failed.contains("sc config WinDivert start= demand"));
        assert!(err1058_failed.contains("access denied"));

        let err1058_plain = format_windivert_open_error(
            Some(1058),
            base,
            &WinDivertRecoveryOutcome::NotNeeded,
            &[],
        );
        assert!(err1058_plain.contains("sc config WinDivert start= demand"));

        let err5 = format_windivert_open_error(
            Some(5),
            "WinDivertOpen failed: access denied",
            &WinDivertRecoveryOutcome::NotNeeded,
            &[],
        );
        assert!(err5.contains("администратора"));

        let err577 = format_windivert_open_error(
            Some(577),
            "WinDivertOpen failed: signature",
            &WinDivertRecoveryOutcome::NotNeeded,
            &[],
        );
        assert!(err577.contains("изоляции ядра"));

        let fallback = format_windivert_open_error(
            Some(9999),
            "WinDivertOpen failed: other",
            &WinDivertRecoveryOutcome::NotNeeded,
            &[],
        );
        assert_eq!(fallback, "WinDivertOpen failed: other");
    }
}
