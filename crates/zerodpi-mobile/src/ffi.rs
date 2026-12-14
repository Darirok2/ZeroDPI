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
    last_mtproto_link: Option<String>,
    last_error: Option<String>,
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
                mtproto_tunneled: 0,
                split_hellos_sent: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            },
            last_mtproto_link: None,
            last_error: None,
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
    mtproto_link: Option<String>,
    last_error: Option<String>,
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
        guard.last_mtproto_link = previous.mtproto_link();
        guard.last_error = previous.last_error();
    }

    match MobileRuntime::start(cfg) {
        Ok(rt) => {
            let listen = rt.listen_addr().to_string();
            let tg = rt.tg_proxy_addr().map(|a| a.to_string());
            let mtproto_link = rt.mtproto_link();
            let last_error = rt.last_error();
            let mode = rt.config().mode;
            guard.last_stats = rt.stats();
            guard.last_mtproto_link = mtproto_link.clone();
            guard.last_error = last_error;
            guard.runtime = Some(rt);
            serde_json::json!({
                "ok": true,
                "running": true,
                "mode": mode,
                "listen_addr": listen,
                "tg_proxy_addr": tg,
                "mtproto_link": mtproto_link,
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
        guard.last_mtproto_link = rt.mtproto_link();
        guard.last_error = rt.last_error();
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
    let (snapshot, mtproto_link, last_error) = match guard.runtime.as_ref() {
        Some(rt) => (rt.stats(), rt.mtproto_link(), rt.last_error()),
        None => (
            guard.last_stats,
            guard.last_mtproto_link.clone(),
            guard.last_error.clone(),
        ),
    };
    serde_json::to_string(&StatsEnvelope {
        ok: true,
        snapshot,
        mtproto_link,
        last_error,
    })
    .unwrap_or_else(|e| json_error(&e.to_string()))
}

pub(crate) fn validate_vpn_uri_json_str(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return serde_json::json!({
            "ok": true,
            "valid": false,
            "summary": "",
        })
        .to_string();
    }
    match zerodpi_router::PersonalVpnProfile::parse(trimmed) {
        Ok(profile) => serde_json::json!({
            "ok": true,
            "valid": true,
            "summary": profile.redacted_summary(),
        })
        .to_string(),
        Err(e) => json_error(&e.to_string()),
    }
}

pub(crate) fn parse_subscription_body_json_str(raw: &str) -> String {
    match zerodpi_router::parse_subscription_body(raw) {
        Ok(nodes) => {
            let out_nodes: Vec<serde_json::Value> = nodes
                .into_iter()
                .map(|(n, _profile)| {
                    serde_json::json!({
                        "name": n.name,
                        "uri": n.uri,
                        "protocol": n.protocol,
                        "summary": n.summary,
                    })
                })
                .collect();
            serde_json::json!({
                "ok": true,
                "nodes": out_nodes,
            })
            .to_string()
        }
        Err(e) => json_error(&e.to_string()),
    }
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
            "best_domain_results": report.best_domain_results,
        })
        .to_string(),
        Err(e) => json_error(&e.to_string()),
    }
}

/// Validates and redacts a personal VPN URI (`vless://`, `ss://`, `socks5://`, `http://`, `wg://`).
///
/// # Safety
/// `uri` may be `NULL`, or must point to a valid NUL-terminated UTF-8 string.
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_validate_vpn_uri_json(uri: *const c_char) -> *mut c_char {
    ffi_catch(|| {
        if uri.is_null() {
            return validate_vpn_uri_json_str("");
        }
        match unsafe { read_c_str(uri, "uri") } {
            Ok(raw) => validate_vpn_uri_json_str(raw),
            Err(err) => json_error(&err),
        }
    })
}

/// Parses a plaintext, base64, or sing-box JSON VPN subscription body into normalized nodes.
///
/// # Safety
/// `body` may be `NULL`, or must point to a valid NUL-terminated UTF-8 string.
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_parse_subscription_body_json(
    body: *const c_char,
) -> *mut c_char {
    ffi_catch(|| {
        if body.is_null() {
            return json_error("empty subscription body");
        }
        match unsafe { read_c_str(body, "body") } {
            Ok(raw) => parse_subscription_body_json_str(raw),
            Err(err) => json_error(&err),
        }
    })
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

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn utf16_from_str(s: &str) -> Vec<u16> {
    if s.as_bytes().contains(&0) {
        s.replace('\0', " ").encode_utf16().collect()
    } else {
        s.encode_utf16().collect()
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn str_from_utf16(units: &[u16]) -> Result<String, String> {
    String::from_utf16(units).map_err(|e| format!("invalid UTF-16 from JNI: {e}"))
}

#[cfg(target_os = "android")]
mod android_jni {
    use std::ffi::c_void;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::{
        auto_probe_json_str, default_disallowed_packages_json_str, export_happ_chain_json_str,
        import_sync_bundle_json_str, json_error, parse_subscription_body_json_str,
        probe_candidates_json_str, start_json_str, stats_json_str, stop_json_str, str_from_utf16,
        utf16_from_str, validate_config_json_str, validate_vpn_uri_json_str,
    };

    pub type JniEnv = *mut *const *const c_void;
    pub type JObject = *mut c_void;
    pub type JString = *mut c_void;
    type JBoolean = u8;
    type JChar = u16;
    type JSize = i32;

    const IDX_NEW_STRING: usize = 163;
    const IDX_GET_STRING_LENGTH: usize = 164;
    const IDX_GET_STRING_CHARS: usize = 165;
    const IDX_RELEASE_STRING_CHARS: usize = 166;

    unsafe fn new_jstring(env: JniEnv, s: &str) -> JString {
        if env.is_null() {
            return std::ptr::null_mut();
        }
        let units = utf16_from_str(s);
        let len = JSize::try_from(units.len()).unwrap_or(JSize::MAX);
        // SAFETY: Standard JNI 1.6 `JNINativeInterface` vtable slot 163 is `NewString`.
        unsafe {
            let vtable = *env;
            let func_ptr = *vtable.add(IDX_NEW_STRING);
            let func: unsafe extern "system" fn(JniEnv, *const JChar, JSize) -> JString =
                std::mem::transmute(func_ptr);
            func(env, units.as_ptr(), len)
        }
    }

    unsafe fn jstring_to_string(env: JniEnv, jstr: JString) -> Result<String, String> {
        if env.is_null() || jstr.is_null() {
            return Err("JNI string argument must not be NULL".to_string());
        }
        // SAFETY: Standard JNI 1.6 `JNINativeInterface` slots 164/165/166 are
        // `GetStringLength`, `GetStringChars`, and `ReleaseStringChars`.
        unsafe {
            let vtable = *env;
            let len_ptr = *vtable.add(IDX_GET_STRING_LENGTH);
            let get_ptr = *vtable.add(IDX_GET_STRING_CHARS);
            let release_ptr = *vtable.add(IDX_RELEASE_STRING_CHARS);
            let len_fn: unsafe extern "system" fn(JniEnv, JString) -> JSize =
                std::mem::transmute(len_ptr);
            let get_fn: unsafe extern "system" fn(JniEnv, JString, *mut JBoolean) -> *const JChar =
                std::mem::transmute(get_ptr);
            let release_fn: unsafe extern "system" fn(JniEnv, JString, *const JChar) =
                std::mem::transmute(release_ptr);

            let len = len_fn(env, jstr);
            if len < 0 {
                return Err("GetStringLength returned negative length".to_string());
            }
            if len == 0 {
                return Ok(String::new());
            }
            let chars = get_fn(env, jstr, std::ptr::null_mut());
            if chars.is_null() {
                return Err("GetStringChars returned NULL".to_string());
            }
            let slice = std::slice::from_raw_parts(chars, len as usize);
            let res = str_from_utf16(slice);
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

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeValidateVpnUriJson(
        env: JniEnv,
        _obj: JObject,
        uri: JString,
    ) -> JString {
        jni_wrap(env, || {
            if uri.is_null() {
                return validate_vpn_uri_json_str("");
            }
            match unsafe { jstring_to_string(env, uri) } {
                Ok(raw) => validate_vpn_uri_json_str(&raw),
                Err(err) => json_error(&err),
            }
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeParseSubscriptionBodyJson(
        env: JniEnv,
        _obj: JObject,
        body: JString,
    ) -> JString {
        jni_wrap(env, || {
            if body.is_null() {
                return json_error("empty subscription body");
            }
            match unsafe { jstring_to_string(env, body) } {
                Ok(raw) => parse_subscription_body_json_str(&raw),
                Err(err) => json_error(&err),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_subscription_body_json_str, str_from_utf16, utf16_from_str};

    #[test]
    fn utf16_jni_roundtrip_handles_emoji_flags_cyrillic_and_nul() {
        let original = "vless://uuid@vpn.example:443#🇩🇪 Германия OK";
        let units = utf16_from_str(original);
        assert_eq!(str_from_utf16(&units).unwrap(), original);

        let with_nul = "abc\0🇩🇪def";
        let clean_units = utf16_from_str(with_nul);
        assert_eq!(str_from_utf16(&clean_units).unwrap(), "abc 🇩🇪def");

        // Unpaired high surrogate must return Err rather than panicking or aborting.
        assert!(str_from_utf16(&[0xD83D]).is_err());
    }

    #[test]
    fn parse_subscription_body_json_handles_plaintext_base64_and_errors() {
        let plain = "vless://11111111-2222-3333-4444-555555555555@one.example:443#First\n\
                     trojan://secret-pass@two.example:443?sni=two.example#Second\n\
                     hy2://hy2-secret@three.example:443?sni=three.example#Third";
        let ok_json: serde_json::Value =
            serde_json::from_str(&parse_subscription_body_json_str(plain)).unwrap();
        assert_eq!(ok_json["ok"], true);
        let nodes = ok_json["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 3);
        assert_eq!(nodes[0]["name"], "First");
        assert_eq!(nodes[1]["protocol"], "trojan");
        assert_eq!(nodes[2]["protocol"], "hysteria2");

        let err_json: serde_json::Value =
            serde_json::from_str(&parse_subscription_body_json_str("   \n")).unwrap();
        assert_eq!(err_json["ok"], false);
    }
}
