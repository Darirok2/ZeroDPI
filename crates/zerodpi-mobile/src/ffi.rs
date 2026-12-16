//! Panic-safe C-ABI exports (JNA/C-FFI ready) and optional Android JNI bindings.

use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use zerodpi_core::{HttpsFetchOptions, fetch_https_text_ssrf_safe};
use zerodpi_engine::genome::StrategyGenome;

use crate::auto_probe::{
    MobileProbeMode, MobileProbeRequest, default_mobile_candidates, run_mobile_auto_probe,
};
use crate::modes::{
    AndroidCompatMode, DEFAULT_DISALLOWED_ANDROID_PACKAGES, MobileConfig,
    generate_happ_chain_config, parse_sync_bundle, translate_pc_genome_to_mobile,
};
use crate::socket_desync::{
    MobileRuntime, MobileStatsSnapshot, TunFdArg, push_mobile_log, recent_mobile_logs,
};

static VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();

struct RuntimeHolder {
    runtime: Option<MobileRuntime>,
    last_stats: MobileStatsSnapshot,
    last_mtproto_link: Option<String>,
    last_error: Option<String>,
    last_dc24_healthy: bool,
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
                doh_queries: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            },
            last_mtproto_link: None,
            last_error: None,
            last_dc24_healthy: false,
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
    dc24_healthy: bool,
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
    start_runtime_json_str(raw, None)
}

#[cfg(target_os = "android")]
pub(crate) fn start_vpn_tun_json_str(raw: &str, tun_fd: TunFdArg) -> String {
    start_runtime_json_str(raw, Some(tun_fd))
}

fn start_runtime_json_str(raw: &str, tun_fd: Option<TunFdArg>) -> String {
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
        guard.last_dc24_healthy = previous.dc24_healthy();
    }

    let tun_active = tun_fd.is_some();
    match MobileRuntime::start_with_tun(cfg, tun_fd) {
        Ok(rt) => {
            let listen = rt.listen_addr().to_string();
            let tg = rt.tg_proxy_addr().map(|a| a.to_string());
            let mtproto_link = rt.mtproto_link();
            let last_error = rt.last_error();
            let dc24_healthy = rt.dc24_healthy();
            let mode = rt.config().mode;
            guard.last_stats = rt.stats();
            guard.last_mtproto_link = mtproto_link.clone();
            guard.last_error = last_error;
            guard.last_dc24_healthy = dc24_healthy;
            guard.runtime = Some(rt);
            serde_json::json!({
                "ok": true,
                "running": true,
                "mode": mode,
                "listen_addr": listen,
                "tg_proxy_addr": tg,
                "mtproto_link": mtproto_link,
                "dc24_healthy": dc24_healthy,
                "tun_active": tun_active,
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
        guard.last_dc24_healthy = rt.dc24_healthy();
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
    let (snapshot, mtproto_link, last_error, dc24_healthy) = match guard.runtime.as_ref() {
        Some(rt) => (
            rt.stats(),
            rt.mtproto_link(),
            rt.last_error(),
            rt.dc24_healthy(),
        ),
        None => (
            guard.last_stats,
            guard.last_mtproto_link.clone(),
            guard.last_error.clone(),
            guard.last_dc24_healthy,
        ),
    };
    serde_json::to_string(&StatsEnvelope {
        ok: true,
        snapshot,
        mtproto_link,
        last_error,
        dc24_healthy,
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
                .map(|(n, profile)| {
                    let (host, port) = profile.endpoint();
                    serde_json::json!({
                        "name": n.name,
                        "uri": n.uri,
                        "protocol": n.protocol,
                        "summary": n.summary,
                        "host": host,
                        "port": port,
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

pub fn diagnostics_json_str() -> String {
    let guard = match runtime_lock().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    let (snapshot, mtproto_link, last_error, dc24_healthy) = match guard.runtime.as_ref() {
        Some(rt) => (
            rt.stats(),
            rt.mtproto_link(),
            rt.last_error(),
            rt.dc24_healthy(),
        ),
        None => (
            guard.last_stats,
            guard.last_mtproto_link.clone(),
            guard.last_error.clone(),
            guard.last_dc24_healthy,
        ),
    };
    drop(guard);
    let logs = recent_mobile_logs(100);
    serde_json::json!({
        "ok": true,
        "stats": snapshot,
        "mtproto_link": mtproto_link,
        "last_error": last_error,
        "dc24_healthy": dc24_healthy,
        "logs": logs,
    })
    .to_string()
}

#[derive(Debug, Deserialize)]
struct HubTopApiItem {
    #[serde(default)]
    rank: usize,
    #[serde(default)]
    short_hash: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    share_code: String,
    #[serde(default)]
    score: f64,
    #[serde(default)]
    median_latency_ms: u64,
    #[serde(default)]
    report_count: usize,
    #[serde(default)]
    works_reviews: usize,
    #[serde(default)]
    broken_reviews: usize,
}

pub fn parse_hub_top_response_json(base_url: &str, body: &str) -> String {
    let entries: Vec<HubTopApiItem> = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => return json_error(&format!("invalid Hub /api/top JSON: {e}")),
    };
    let mut items = Vec::with_capacity(entries.len());
    for e in entries {
        let Ok(genome) = StrategyGenome::from_share_code(e.share_code.trim()) else {
            continue;
        };
        let (rule, branch_map) = translate_pc_genome_to_mobile(&genome);
        items.push(serde_json::json!({
            "rank": e.rank,
            "short_hash": e.short_hash,
            "name": e.name,
            "share_code": e.share_code,
            "score": e.score,
            "median_latency_ms": e.median_latency_ms,
            "report_count": e.report_count,
            "works_reviews": e.works_reviews,
            "broken_reviews": e.broken_reviews,
            "desync_kind": rule.desync_kind,
            "split_chunk_len": rule.split_chunk_len,
            "fake_ttl": rule.fake_ttl,
            "branch_policies": (!branch_map.is_empty()).then_some(branch_map),
        }));
    }
    serde_json::json!({
        "ok": true,
        "hub_url": base_url,
        "items": items,
    })
    .to_string()
}

pub fn fetch_hub_top_json_str(hub_url: &str) -> String {
    let trimmed = hub_url.trim();
    let base = if trimmed.is_empty() {
        "https://zerodpi.space".to_string()
    } else {
        trimmed.trim_end_matches('/').to_string()
    };
    if !base.starts_with("https://") {
        return json_error("Hub URL must start with https://");
    }
    let endpoint = format!("{base}/api/top?limit=5");
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => return json_error(&format!("failed to build tokio runtime: {e}")),
    };
    let opts = HttpsFetchOptions {
        user_agent: "ZeroDPI-Mobile/1.0".to_string(),
        timeout: Duration::from_secs(6),
        ..Default::default()
    };
    match rt.block_on(fetch_https_text_ssrf_safe(&endpoint, &opts)) {
        Ok(resp) => {
            push_mobile_log(format!("Hub top loaded from {base} ({}B)", resp.body.len()));
            parse_hub_top_response_json(&base, &resp.body)
        }
        Err(e) => {
            let msg = format!("Hub fetch failed: {e}");
            push_mobile_log(&msg);
            json_error(&msg)
        }
    }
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
            "generations_run": report.generations_run,
            "early_stopped": report.early_stopped,
            "total_evaluated": report.total_evaluated,
            "generation_stats": report.generation_stats,
            "coevolved_super": report.coevolved_super,
            "coevolved_passed": report.coevolved_passed,
            "coevolved_domain_results": report.coevolved_domain_results,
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

/// Returns diagnostics snapshot + recent engine log ring buffer JSON.
///
/// # Safety
/// The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub extern "C" fn zerodpi_mobile_diagnostics_json() -> *mut c_char {
    ffi_catch(diagnostics_json_str)
}

/// Fetches top verified strategies from ZeroDPI Hub (`https://zerodpi.space/api/top?limit=5`)
/// and translates their `zdpi1:...` genomes into mobile branch policies.
///
/// # Safety
/// `hub_url` may be `NULL` (defaults to `https://zerodpi.space`), or point to a valid
/// NUL-terminated UTF-8 string. The returned pointer must be freed via [`zerodpi_mobile_free_string`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn zerodpi_mobile_fetch_hub_top_json(hub_url: *const c_char) -> *mut c_char {
    ffi_catch(|| {
        if hub_url.is_null() {
            return fetch_hub_top_json_str("");
        }
        match unsafe { read_c_str(hub_url, "hub_url") } {
            Ok(raw) => fetch_hub_top_json_str(raw),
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
    use std::ffi::{c_char, c_void};
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::{OnceLock, RwLock};

    use super::{
        auto_probe_json_str, default_disallowed_packages_json_str, diagnostics_json_str,
        export_happ_chain_json_str, fetch_hub_top_json_str, import_sync_bundle_json_str,
        json_error, parse_subscription_body_json_str, probe_candidates_json_str, start_json_str,
        start_vpn_tun_json_str, stats_json_str, stop_json_str, str_from_utf16, utf16_from_str,
        validate_config_json_str, validate_vpn_uri_json_str,
    };

    pub type JniEnv = *mut *const *const c_void;
    pub type JavaVm = *mut *const *const c_void;
    pub type JObject = *mut c_void;
    pub type JClass = *mut c_void;
    pub type JMethodId = *mut c_void;
    pub type JString = *mut c_void;
    type JBoolean = u8;
    type JChar = u16;
    type JSize = i32;
    type JInt = i32;

    #[repr(C)]
    #[derive(Clone, Copy)]
    union JValue {
        i: JInt,
        j: i64,
    }

    const JNI_VERSION_1_6: JInt = 0x0001_0006;
    const JNI_OK: JInt = 0;
    const JNI_EDETACHED: JInt = -2;

    const IDX_EXCEPTION_CLEAR: usize = 17;
    const IDX_NEW_GLOBAL_REF: usize = 21;
    const IDX_DELETE_GLOBAL_REF: usize = 22;
    const IDX_GET_OBJECT_CLASS: usize = 31;
    const IDX_GET_METHOD_ID: usize = 33;
    const IDX_CALL_BOOLEAN_METHOD_A: usize = 39;
    const IDX_NEW_STRING: usize = 163;
    const IDX_GET_STRING_LENGTH: usize = 164;
    const IDX_GET_STRING_CHARS: usize = 165;
    const IDX_RELEASE_STRING_CHARS: usize = 166;
    const IDX_GET_JAVA_VM: usize = 219;
    const IDX_EXCEPTION_CHECK: usize = 228;

    const VM_IDX_DETACH: usize = 5;
    const VM_IDX_GET_ENV: usize = 6;
    const VM_IDX_ATTACH_AS_DAEMON: usize = 7;

    struct VpnProtectCtx {
        vm: JavaVm,
        vpn_service_global: JObject,
        protect_mid: JMethodId,
    }

    // SAFETY: `JavaVM*` and JNI GlobalRef + `jmethodID` remain valid across threads until
    // `DeleteGlobalRef` is called under the write lock in `clear_vpn_protect_ctx`.
    unsafe impl Send for VpnProtectCtx {}
    unsafe impl Sync for VpnProtectCtx {}

    static VPN_PROTECT_CTX: OnceLock<RwLock<Option<VpnProtectCtx>>> = OnceLock::new();

    fn protect_lock() -> &'static RwLock<Option<VpnProtectCtx>> {
        VPN_PROTECT_CTX.get_or_init(|| RwLock::new(None))
    }

    unsafe fn clear_exception_if_pending(env: JniEnv) -> bool {
        if env.is_null() {
            return false;
        }
        unsafe {
            let vtable = *env;
            let check_fn: unsafe extern "system" fn(JniEnv) -> JBoolean =
                std::mem::transmute(*vtable.add(IDX_EXCEPTION_CHECK));
            if check_fn(env) != 0 {
                let clear_fn: unsafe extern "system" fn(JniEnv) =
                    std::mem::transmute(*vtable.add(IDX_EXCEPTION_CLEAR));
                clear_fn(env);
                true
            } else {
                false
            }
        }
    }

    fn clear_vpn_protect_ctx(env: JniEnv) {
        crate::socket_desync::set_android_protect_callback(None);
        let prev = {
            let mut guard = match protect_lock().write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.take()
        };
        if let Some(ctx) = prev
            && !env.is_null()
            && !ctx.vpn_service_global.is_null()
        {
            unsafe {
                let vtable = *env;
                let del_fn: unsafe extern "system" fn(JniEnv, JObject) =
                    std::mem::transmute(*vtable.add(IDX_DELETE_GLOBAL_REF));
                del_fn(env, ctx.vpn_service_global);
                let _ = clear_exception_if_pending(env);
            }
        }
    }

    fn register_vpn_protect_ctx(env: JniEnv, vpn_service: JObject) -> Result<(), String> {
        if env.is_null() || vpn_service.is_null() {
            return Err("vpn_service object must not be NULL".to_string());
        }
        unsafe {
            let vtable = *env;
            let get_vm_fn: unsafe extern "system" fn(JniEnv, *mut JavaVm) -> JInt =
                std::mem::transmute(*vtable.add(IDX_GET_JAVA_VM));
            let mut vm: JavaVm = std::ptr::null_mut();
            if get_vm_fn(env, &mut vm) != JNI_OK || vm.is_null() {
                return Err("JNI GetJavaVM failed".to_string());
            }

            let get_cls_fn: unsafe extern "system" fn(JniEnv, JObject) -> JClass =
                std::mem::transmute(*vtable.add(IDX_GET_OBJECT_CLASS));
            let cls = get_cls_fn(env, vpn_service);
            if clear_exception_if_pending(env) || cls.is_null() {
                return Err("JNI GetObjectClass(VpnService) failed".to_string());
            }

            let get_mid_fn: unsafe extern "system" fn(
                JniEnv,
                JClass,
                *const c_char,
                *const c_char,
            ) -> JMethodId = std::mem::transmute(*vtable.add(IDX_GET_METHOD_ID));
            let protect_mid = get_mid_fn(env, cls, c"protect".as_ptr(), c"(I)Z".as_ptr());
            if clear_exception_if_pending(env) || protect_mid.is_null() {
                return Err("JNI GetMethodID(protect(I)Z) failed".to_string());
            }

            let new_gref_fn: unsafe extern "system" fn(JniEnv, JObject) -> JObject =
                std::mem::transmute(*vtable.add(IDX_NEW_GLOBAL_REF));
            let global_ref = new_gref_fn(env, vpn_service);
            if clear_exception_if_pending(env) || global_ref.is_null() {
                return Err("JNI NewGlobalRef(VpnService) failed".to_string());
            }

            let old = {
                let mut guard = match protect_lock().write() {
                    Ok(g) => g,
                    Err(p) => p.into_inner(),
                };
                guard.replace(VpnProtectCtx {
                    vm,
                    vpn_service_global: global_ref,
                    protect_mid,
                })
            };
            if let Some(prev) = old
                && !prev.vpn_service_global.is_null()
            {
                let del_fn: unsafe extern "system" fn(JniEnv, JObject) =
                    std::mem::transmute(*vtable.add(IDX_DELETE_GLOBAL_REF));
                del_fn(env, prev.vpn_service_global);
                let _ = clear_exception_if_pending(env);
            }
        }
        crate::socket_desync::set_android_protect_callback(Some(jni_vpn_protect_fd));
        Ok(())
    }

    struct DetachGuard(JavaVm);
    impl Drop for DetachGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vm_vtable = *self.0;
                    let detach_fn: unsafe extern "system" fn(JavaVm) -> JInt =
                        std::mem::transmute(*vm_vtable.add(VM_IDX_DETACH));
                    let _ = detach_fn(self.0);
                }
            }
        }
    }

    extern "C" fn jni_vpn_protect_fd(fd: i32) -> bool {
        catch_unwind(AssertUnwindSafe(|| {
            if fd < 0 {
                return false;
            }
            let guard = match protect_lock().read() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            let Some(ctx) = guard.as_ref() else {
                return false;
            };
            if ctx.vm.is_null() || ctx.vpn_service_global.is_null() || ctx.protect_mid.is_null() {
                return false;
            }
            unsafe {
                let vm_vtable = *ctx.vm;
                let get_env_fn: unsafe extern "system" fn(JavaVm, *mut *mut c_void, JInt) -> JInt =
                    std::mem::transmute(*vm_vtable.add(VM_IDX_GET_ENV));
                let mut raw_env: *mut c_void = std::ptr::null_mut();
                let rc = get_env_fn(ctx.vm, &mut raw_env, JNI_VERSION_1_6);
                let mut _detach_guard: Option<DetachGuard> = None;
                let env: JniEnv = if rc == JNI_OK && !raw_env.is_null() {
                    raw_env as JniEnv
                } else if rc == JNI_EDETACHED {
                    let attach_fn: unsafe extern "system" fn(
                        JavaVm,
                        *mut JniEnv,
                        *mut c_void,
                    ) -> JInt = std::mem::transmute(*vm_vtable.add(VM_IDX_ATTACH_AS_DAEMON));
                    let mut attached: JniEnv = std::ptr::null_mut();
                    if attach_fn(ctx.vm, &mut attached, std::ptr::null_mut()) != JNI_OK
                        || attached.is_null()
                    {
                        return false;
                    }
                    _detach_guard = Some(DetachGuard(ctx.vm));
                    attached
                } else {
                    return false;
                };

                let vtable = *env;
                let call_fn: unsafe extern "system" fn(
                    JniEnv,
                    JObject,
                    JMethodId,
                    *const JValue,
                ) -> JBoolean = std::mem::transmute(*vtable.add(IDX_CALL_BOOLEAN_METHOD_A));
                let arg = JValue { i: fd };
                let ok = call_fn(env, ctx.vpn_service_global, ctx.protect_mid, &arg);
                if clear_exception_if_pending(env) {
                    return false;
                }
                ok != 0
            }
        }))
        .unwrap_or(false)
    }

    unsafe fn new_jstring(env: JniEnv, s: &str) -> JString {
        if env.is_null() {
            return std::ptr::null_mut();
        }
        unsafe {
            let _ = clear_exception_if_pending(env);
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
                let _ = clear_exception_if_pending(env);
                return Err("GetStringLength returned negative length".to_string());
            }
            if len == 0 {
                return Ok(String::new());
            }
            let chars = get_fn(env, jstr, std::ptr::null_mut());
            if chars.is_null() {
                let _ = clear_exception_if_pending(env);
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
            Ok(raw) => {
                clear_vpn_protect_ctx(env);
                start_json_str(&raw)
            }
            Err(err) => json_error(&err),
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeStartVpnTunJson(
        env: JniEnv,
        _obj: JObject,
        vpn_service: JObject,
        tun_fd: JInt,
        cfg_json: JString,
    ) -> JString {
        jni_wrap(env, || {
            // Immediately take exclusive ownership of `tun_fd` so any error/panic closes it once.
            let Some(owned_tun) = (tun_fd >= 0).then(|| {
                // SAFETY: Android `VpnService.Builder.establish().detachFd()` transferred exclusive ownership.
                unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(tun_fd) }
            }) else {
                return json_error("Mode B TUN file descriptor must be >= 0");
            };
            let raw = match unsafe { jstring_to_string(env, cfg_json) } {
                Ok(r) => r,
                Err(err) => return json_error(&err),
            };
            if let Err(err) = register_vpn_protect_ctx(env, vpn_service) {
                return json_error(&err);
            }
            let out = start_vpn_tun_json_str(&raw, owned_tun);
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&out)
                && !v["ok"].as_bool().unwrap_or(false)
            {
                clear_vpn_protect_ctx(env);
            }
            out
        })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeStop(
        env: JniEnv,
        _obj: JObject,
    ) -> JString {
        jni_wrap(env, || {
            let out = stop_json_str();
            clear_vpn_protect_ctx(env);
            out
        })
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

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeDiagnosticsJson(
        env: JniEnv,
        _obj: JObject,
    ) -> JString {
        jni_wrap(env, diagnostics_json_str)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "system" fn Java_com_zerodpi_mobile_NativeBridge_nativeFetchHubTopJson(
        env: JniEnv,
        _obj: JObject,
        hub_url: JString,
    ) -> JString {
        jni_wrap(env, || {
            if hub_url.is_null() {
                return fetch_hub_top_json_str("");
            }
            match unsafe { jstring_to_string(env, hub_url) } {
                Ok(raw) => fetch_hub_top_json_str(&raw),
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

        let xray_sub = r#"[{"remarks":"📱 Mobile Node","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"192.0.2.10","port":443,"users":[{"id":"11111111-2222-3333-4444-555555555555","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"cdn.example.com"}}},{"tag":"direct","protocol":"freedom"}]}]"#;
        let xray_json: serde_json::Value =
            serde_json::from_str(&parse_subscription_body_json_str(xray_sub)).unwrap();
        assert_eq!(xray_json["ok"], true);
        let xray_nodes = xray_json["nodes"].as_array().unwrap();
        assert_eq!(xray_nodes.len(), 1);
        assert_eq!(xray_nodes[0]["name"], "📱 Mobile Node");
        assert_eq!(xray_nodes[0]["protocol"], "vless");
        assert_eq!(xray_nodes[0]["host"], "192.0.2.10");
        assert_eq!(xray_nodes[0]["port"], 443);
    }
}
