//! Panic-safe C-ABI exports (JNA/C-FFI ready) and optional Android JNI bindings.

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, OnceLock};

use serde::Serialize;

use crate::auto_probe::{
    MobileProbeMode, MobileProbeRequest, default_mobile_candidates, run_mobile_auto_probe,
};
use crate::modes::{
    AndroidCompatMode, DEFAULT_DISALLOWED_ANDROID_PACKAGES, MobileConfig,
    generate_happ_chain_config, parse_sync_bundle,
};
use crate::socket_desync::{MobileRuntime, MobileStatsSnapshot};

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

struct RuntimeHolder {
    runtime: Option<MobileRuntime>,
    last_stats: MobileStatsSnapshot,
}

impl Default for RuntimeHolder {
    fn default() -> Self {
        Self {
            runtime: None,
            last_stats: MobileStatsSnapshot {
                running: false,
                mode: AndroidCompatMode::ModeAStandaloneProxy,
                connections_total: 0,
                tg_ws_connections: 0,
                split_hellos_sent: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            },
        }
    }
}

static GLOBAL_RUNTIME: OnceLock<Mutex<RuntimeHolder>> = OnceLock::new();

fn runtime_lock() -> &'static Mutex<RuntimeHolder> {
    GLOBAL_RUNTIME.get_or_init(|| Mutex::new(RuntimeHolder::default()))
}

#[derive(Serialize)]
struct ErrorEnvelope<'a> {
    ok: bool,
    error: &'a str,
}

#[derive(Serialize)]
struct StatsEnvelope {
    ok: bool,
    #[serde(flatten)]
    snapshot: MobileStatsSnapshot,
}

fn json_error(msg: &str) -> String {
    serde_json::to_string(&ErrorEnvelope {
        ok: false,
        error: msg,
    })
    .unwrap_or_else(|_| r#"{"ok":false,"error":"serialization failure"}"#.to_string())
}

fn into_c_string_ptr(s: String) -> *mut c_char {
    let sanitized = if s.as_bytes().contains(&0) {
        s.replace('\0', " ")
    } else {
        s
    };
    match CString::new(sanitized) {
        Ok(cstr) => cstr.into_raw(),
        Err(_) => CString::new(r#"{"ok":false,"error":"interior nul byte"}"#)
            .expect("static error JSON has no NUL")
            .into_raw(),
    }
}

fn ffi_catch<F>(f: F) -> *mut c_char
where
    F: FnOnce() -> String,
{
    let result = catch_unwind(AssertUnwindSafe(f))
        .unwrap_or_else(|_| json_error("internal panic in zerodpi-mobile FFI"));
    into_c_string_ptr(result)
}

unsafe fn read_c_str<'a>(ptr: *const c_char, field: &str) -> Result<&'a str, String> {
    if ptr.is_null() {
        return Err(format!("{field} pointer must not be NULL"));
    }
    // SAFETY: Caller guarantees `ptr` is either NULL (checked above) or a valid NUL-terminated C string.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map_err(|e| format!("{field} is not valid UTF-8: {e}"))
}

pub(crate) fn validate_config_json_str(raw: &str) -> String {
    let cfg: MobileConfig = match serde_json::from_str(raw) {
        Ok(c) => c,
        Err(e) => return json_error(&format!("invalid config JSON: {e}")),
    };
    if let Err(e) = cfg.validate() {
        return json_error(&e.to_string());
    }
    serde_json::json!({
        "ok": true,
        "mode": cfg.mode,
        "listen_addr": cfg.listen_addr,
        "tg_proxy_addr": cfg.tg_proxy_addr,
        "disallowed_packages_count": cfg.disallowed_packages.len(),
    })
    .to_string()
}

pub(crate) fn start_json_str(raw: &str) -> String {
    let cfg: MobileConfig = match serde_json::from_str(raw) {
        Ok(c) => c,
        Err(e) => return json_error(&format!("invalid config JSON: {e}")),
    };
    let mut guard = match runtime_lock().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(mut previous) = guard.runtime.take() {
        previous.stop();
        let mut snap = previous.stats();
        snap.running = false;
        guard.last_stats = snap;
    }

    match MobileRuntime::start(cfg) {
        Ok(rt) => {
            let listen = rt.listen_addr().to_string();
            let tg = rt.tg_proxy_addr().map(|a| a.to_string());
            let mode = rt.config().mode;
            guard.last_stats = rt.stats();
            guard.runtime = Some(rt);
            serde_json::json!({
                "ok": true,
                "running": true,
                "mode": mode,
                "listen_addr": listen,
                "tg_proxy_addr": tg,
            })
            .to_string()
        }
        Err(e) => json_error(&e.to_string()),
    }
}

pub(crate) fn stop_json_str() -> String {
    let mut guard = match runtime_lock().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let was_running = if let Some(mut rt) = guard.runtime.take() {
        rt.stop();
        let mut snap = rt.stats();
        snap.running = false;
        guard.last_stats = snap;
        true
    } else {
        guard.last_stats.running = false;
        false
    };

    serde_json::json!({
        "ok": true,
        "running": false,
        "was_running": was_running,
    })
    .to_string()
}

pub(crate) fn stats_json_str() -> String {
    let guard = match runtime_lock().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let snapshot = match guard.runtime.as_ref() {
        Some(rt) => rt.stats(),
        None => guard.last_stats,
    };
    serde_json::to_string(&StatsEnvelope { ok: true, snapshot })
        .unwrap_or_else(|e| json_error(&e.to_string()))
}

pub(crate) fn export_happ_chain_json_str(raw: &str) -> String {
    let cfg: MobileConfig = match serde_json::from_str(raw) {
        Ok(c) => c,
        Err(e) => return json_error(&format!("invalid config JSON: {e}")),
    };
    match generate_happ_chain_config(&cfg) {
        Ok(happ_json) => {
            let parsed: serde_json::Value =
                serde_json::from_str(&happ_json).unwrap_or(serde_json::Value::Null);
            serde_json::json!({
                "ok": true,
                "config_json": happ_json,
                "config": parsed,
            })
            .to_string()
        }
        Err(e) => json_error(&e.to_string()),
    }
}

pub(crate) fn import_sync_bundle_json_str(raw: &str) -> String {
    match parse_sync_bundle(raw) {
        Ok(bundle) => serde_json::json!({
            "ok": true,
            "bundle": bundle,
        })
        .to_string(),
        Err(e) => json_error(&e.to_string()),
    }
}

pub(crate) fn default_disallowed_packages_json_str() -> String {
    serde_json::json!({
        "ok": true,
        "packages": DEFAULT_DISALLOWED_ANDROID_PACKAGES,
    })
    .to_string()
}

pub(crate) fn probe_candidates_json_str(raw: &str) -> String {
    let trimmed = raw.trim();
    let mode = if trimmed.is_empty() {
        MobileProbeMode::Fast
    } else if let Ok(m) = serde_json::from_str::<MobileProbeMode>(trimmed) {
        m
    } else if trimmed.eq_ignore_ascii_case("full") {
        MobileProbeMode::Full
    } else if trimmed.eq_ignore_ascii_case("fast") {
        MobileProbeMode::Fast
    } else {
        return json_error("invalid probe mode (expected 'fast' or 'full')");
    };
    serde_json::json!({
        "ok": true,
        "mode": mode,
        "candidates": default_mobile_candidates(mode),
    })
    .to_string()
}

pub(crate) fn auto_probe_json_str(raw: &str) -> String {
    let req: MobileProbeRequest = if raw.trim().is_empty() {
        MobileProbeRequest::default()
    } else {
        match serde_json::from_str(raw) {
            Ok(r) => r,
            Err(e) => return json_error(&format!("invalid auto-probe JSON: {e}")),
        }
    };
    match run_mobile_auto_probe(&req) {
        Ok(report) => serde_json::json!({
            "ok": true,
            "mode": report.mode,
            "targets_tested": report.targets_tested,
            "best_candidate_id": report.best_candidate_id,
            "candidates": report.candidates,
            "telegram_dcs": report.telegram_dcs,
        })
        .to_string(),
        Err(e) => json_error(&e.to_string()),
    }
}

/// Returns the static NUL-terminated `zerodpi-mobile` version string.
#[unsafe(no_mangle)]
pub extern "C" fn zerodpi_mobile_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// Validates a JSON-serialized [`MobileConfig`].
///
/// # Safety
/// `cfg_json` may be `NULL` (returns `{"ok":false,"error":...}`), or must point to a
/// valid NUL-terminated UTF-8 string. The returned pointer must be freed via
/// [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_validate_config_json(
    cfg_json: *const c_char,
) -> *mut c_char {
    ffi_catch(|| match unsafe { read_c_str(cfg_json, "cfg_json") } {
        Ok(raw) => validate_config_json_str(raw),
        Err(err) => json_error(&err),
    })
}

/// Starts the embedded mobile runtime from a JSON-serialized [`MobileConfig`].
///
/// # Safety
/// `cfg_json` may be `NULL`, or must point to a valid NUL-terminated UTF-8 string.
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_start_json(cfg_json: *const c_char) -> *mut c_char {
    ffi_catch(|| match unsafe { read_c_str(cfg_json, "cfg_json") } {
        Ok(raw) => start_json_str(raw),
        Err(err) => json_error(&err),
    })
}

/// Stops the currently running mobile runtime (idempotent).
///
/// # Safety
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn zerodpi_mobile_stop() -> *mut c_char {
    ffi_catch(stop_json_str)
}

/// Returns the current [`MobileStatsSnapshot`] wrapped with `"ok": true`.
///
/// # Safety
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn zerodpi_mobile_stats_json() -> *mut c_char {
    ffi_catch(stats_json_str)
}

/// Exports a Mode C `sing-box` / Happ outbound chain configuration as JSON.
///
/// # Safety
/// `cfg_json` may be `NULL`, or must point to a valid NUL-terminated UTF-8 string.
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_export_happ_chain_json(
    cfg_json: *const c_char,
) -> *mut c_char {
    ffi_catch(|| match unsafe { read_c_str(cfg_json, "cfg_json") } {
        Ok(raw) => export_happ_chain_json_str(raw),
        Err(err) => json_error(&err),
    })
}

/// Parses and validates a desktop sync bundle JSON (or `zdpi1:...` share code).
///
/// # Safety
/// `bundle_json` may be `NULL`, or must point to a valid NUL-terminated UTF-8 string.
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_import_sync_bundle_json(
    bundle_json: *const c_char,
) -> *mut c_char {
    ffi_catch(|| match unsafe { read_c_str(bundle_json, "bundle_json") } {
        Ok(raw) => import_sync_bundle_json_str(raw),
        Err(err) => json_error(&err),
    })
}

/// Returns the default Android disallowed package list JSON for Mode B VPN bypass.
///
/// # Safety
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn zerodpi_mobile_default_disallowed_packages_json() -> *mut c_char {
    ffi_catch(default_disallowed_packages_json_str)
}

/// Returns built-in mobile auto-probe candidates for `"fast"` or `"full"`.
///
/// # Safety
/// `mode_json` may be `NULL` (defaults to `"fast"`), or point to a valid NUL-terminated UTF-8 string.
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_probe_candidates_json(
    mode_json: *const c_char,
) -> *mut c_char {
    ffi_catch(|| {
        if mode_json.is_null() {
            return probe_candidates_json_str("fast");
        }
        match unsafe { read_c_str(mode_json, "mode_json") } {
            Ok(raw) => probe_candidates_json_str(raw),
            Err(err) => json_error(&err),
        }
    })
}

/// Runs the rootless mobile auto-probe from a JSON-serialized [`MobileProbeRequest`].
///
/// # Safety
/// `req_json` may be `NULL` (defaults to `Fast` mode and built-in targets), or point to a valid
/// NUL-terminated UTF-8 string. The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_auto_probe_json(req_json: *const c_char) -> *mut c_char {
    ffi_catch(|| {
        if req_json.is_null() {
            return auto_probe_json_str("");
        }
        match unsafe { read_c_str(req_json, "req_json") } {
            Ok(raw) => auto_probe_json_str(raw),
            Err(err) => json_error(&err),
        }
    })
}

/// Frees a C string previously allocated by `zerodpi_mobile_*`. Safely ignores `NULL`.
///
/// # Safety
/// `ptr` must be `NULL` or a pointer previously returned by this crate that has not
/// already been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_free_string(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` was created via `CString::into_raw` by this crate and is non-null.
        let _ = unsafe { CString::from_raw(ptr) };
    }));
}

#[cfg(target_os = "android")]
mod android_jni {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::{
        auto_probe_json_str, default_disallowed_packages_json_str, export_happ_chain_json_str,
        import_sync_bundle_json_str, json_error, probe_candidates_json_str, start_json_str,
        stats_json_str, stop_json_str, validate_config_json_str,
    };

    pub type JniEnv = *mut *const *const c_void;
    pub type JObject = *mut c_void;
    pub type JString = *mut c_void;
    type JBoolean = u8;

    const IDX_NEW_STRING_UTF: usize = 167;
    const IDX_GET_STRING_UTF_CHARS: usize = 169;
    const IDX_RELEASE_STRING_UTF_CHARS: usize = 170;

    unsafe fn new_jstring(env: JniEnv, s: &str) -> JString {
        if env.is_null() {
            return std::ptr::null_mut();
        }
        let cleaned = if s.as_bytes().contains(&0) {
            s.replace('\0', " ")
        } else {
            s.to_string()
        };
        let Ok(cstr) = CString::new(cleaned) else {
            return std::ptr::null_mut();
        };
        // SAFETY: Standard JNI 1.6 `JNINativeInterface` vtable slot 167 is `NewStringUTF`.
        unsafe {
            let vtable = *env;
            let func_ptr = *vtable.add(IDX_NEW_STRING_UTF);
            let func: unsafe extern "system" fn(JniEnv, *const c_char) -> JString =
                std::mem::transmute(func_ptr);
            func(env, cstr.as_ptr())
        }
    }

    unsafe fn jstring_to_string(env: JniEnv, jstr: JString) -> Result<String, String> {
        if env.is_null() || jstr.is_null() {
            return Err("JNI string argument must not be NULL".to_string());
        }
        // SAFETY: Standard JNI 1.6 `JNINativeInterface` slots 169/170 are Get/ReleaseStringUTFChars.
        unsafe {
            let vtable = *env;
            let get_ptr = *vtable.add(IDX_GET_STRING_UTF_CHARS);
            let release_ptr = *vtable.add(IDX_RELEASE_STRING_UTF_CHARS);
            let get_fn: unsafe extern "system" fn(JniEnv, JString, *mut JBoolean) -> *const c_char =
                std::mem::transmute(get_ptr);
            let release_fn: unsafe extern "system" fn(JniEnv, JString, *const c_char) =
                std::mem::transmute(release_ptr);

            let chars = get_fn(env, jstr, std::ptr::null_mut());
            if chars.is_null() {
                return Err("GetStringUTFChars returned NULL".to_string());
            }
            let res = CStr::from_ptr(chars)
                .to_str()
                .map(ToString::to_string)
                .map_err(|e| format!("invalid UTF-8 from JNI: {e}"));
            release_fn(env, jstr, chars);
            res
        }
    }

    fn jni_wrap<F>(env: JniEnv, f: F) -> JString
    where
        F: FnOnce() -> String,
    {
        let out = catch_unwind(AssertUnwindSafe(f))
            .unwrap_or_else(|_| json_error("internal panic in zerodpi-mobile JNI"));
        unsafe { new_jstring(env, &out) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeVersion(
        env: JniEnv,
        _obj: JObject,
    ) -> JString {
        jni_wrap(env, || env!("CARGO_PKG_VERSION").to_string())
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeValidateConfigJson(
        env: JniEnv,
        _obj: JObject,
        cfg_json: JString,
    ) -> JString {
        jni_wrap(env, || match unsafe { jstring_to_string(env, cfg_json) } {
            Ok(raw) => validate_config_json_str(&raw),
            Err(err) => json_error(&err),
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeStartJson(
        env: JniEnv,
        _obj: JObject,
        cfg_json: JString,
    ) -> JString {
        jni_wrap(env, || match unsafe { jstring_to_string(env, cfg_json) } {
            Ok(raw) => start_json_str(&raw),
            Err(err) => json_error(&err),
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeStop(
        env: JniEnv,
        _obj: JObject,
    ) -> JString {
        jni_wrap(env, stop_json_str)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeStatsJson(
        env: JniEnv,
        _obj: JObject,
    ) -> JString {
        jni_wrap(env, stats_json_str)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeExportHappChainJson(
        env: JniEnv,
        _obj: JObject,
        cfg_json: JString,
    ) -> JString {
        jni_wrap(env, || match unsafe { jstring_to_string(env, cfg_json) } {
            Ok(raw) => export_happ_chain_json_str(&raw),
            Err(err) => json_error(&err),
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeImportSyncBundleJson(
        env: JniEnv,
        _obj: JObject,
        bundle_json: JString,
    ) -> JString {
        jni_wrap(env, || {
            match unsafe { jstring_to_string(env, bundle_json) } {
                Ok(raw) => import_sync_bundle_json_str(&raw),
                Err(err) => json_error(&err),
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeDefaultDisallowedPackagesJson(
        env: JniEnv,
        _obj: JObject,
    ) -> JString {
        jni_wrap(env, default_disallowed_packages_json_str)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeProbeCandidatesJson(
        env: JniEnv,
        _obj: JObject,
        mode: JString,
    ) -> JString {
        jni_wrap(env, || match unsafe { jstring_to_string(env, mode) } {
            Ok(raw) => probe_candidates_json_str(&raw),
            Err(err) => json_error(&err),
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeAutoProbeJson(
        env: JniEnv,
        _obj: JObject,
        req_json: JString,
    ) -> JString {
        jni_wrap(env, || match unsafe { jstring_to_string(env, req_json) } {
            Ok(raw) => auto_probe_json_str(&raw),
            Err(err) => json_error(&err),
        })
    }
}
