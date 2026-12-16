//! Pure-Tokio authenticated loopback-only HTTP/1.1 backend for `zerodpi-gui` (Z-903).

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader as StdBufReader, Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Semaphore, oneshot, watch};
use zerodpi_core::{
    AppConfig, AuditLogger, CacheStore, QrEcLevel, RankedStrategy, SyncBundleV1, SyncTgProxyConfig,
    atomic_write, encode_compact_qr_code, encode_qr, encode_sync_code, patch_yaml_section_key,
    render_qr_svg, summarize_techniques,
};
use zerodpi_engine::{
    BranchKind, StrategyGenome, builtin_fallback_seeds, is_hard_protected_domain,
};
use zerodpi_router::{
    PersonalVpnProfile, SubscriptionNode, build_hybrid_policy_from_scan,
    export_singbox_hybrid_json, resolve_subscription_url,
};
use zerodpi_tgproxy::{
    DEFAULT_LOCAL_MTPROTO_SECRET_HEX, DEFAULT_TG_PROXY_PORT, TgProxyConfig, TgProxyStats,
    build_tg_mtproto_links, build_tg_socks_links, run_tg_proxy_on_listener,
};
use zerodpi_tray::ipc_client::{
    IpcRequest, IpcResponse, append_domain_and_reload, format_pipe_error_ru, is_pipe_offline_error,
    normalize_user_domain, query_service_snapshot, remove_domain_and_reload, send_ipc_request,
};
use zerodpi_tray::local_bridge::{
    constant_time_xor_eq, generate_bearer_token, validate_loopback_addr,
};

use crate::ui::{APP_JS, FAVICON_ICO, FAVICON_SVG, ICON_256_PNG, INDEX_HTML, WEB_MANIFEST};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

const EXTRA_PROTECTED_RU_DOMAINS: &[&str] = &[
    "sberbank.ru",
    "online.sberbank.ru",
    "tbank.ru",
    "tinkoff.ru",
    "vtb.ru",
    "alfabank.ru",
    "gazprombank.ru",
    "raiffeisen.ru",
    "gosuslugi.ru",
    "esia.gosuslugi.ru",
    "nalog.ru",
    "lkfl2.nalog.ru",
    "mos.ru",
    "cbr.ru",
    "rkn.gov.ru",
];

#[derive(Debug, Clone)]
pub struct GuiConfig {
    pub bind_addr: SocketAddr,
    pub zapret_dir: PathBuf,
    pub pipe_name: Option<String>,
    pub auth_token: String,
}

impl GuiConfig {
    pub fn with_random_token(
        bind_addr: SocketAddr,
        zapret_dir: PathBuf,
        pipe_name: Option<String>,
    ) -> Result<Self> {
        validate_loopback_addr(bind_addr)?;
        let auth_token = generate_bearer_token()?;
        Ok(Self {
            bind_addr,
            zapret_dir,
            pipe_name,
            auth_token,
        })
    }
}

#[derive(Debug, Clone, Serialize)]
struct DiscoveredStrategy {
    name: String,
    hash: String,
    fitness: String,
    success: String,
    techniques: String,
}

#[derive(Debug, Clone, Default, Serialize)]
struct ProbeState {
    probe_id: u64,
    running: bool,
    finished: bool,
    success: bool,
    cancelled: bool,
    from_cache: bool,
    auto_applied: bool,
    applied_strategy: Option<String>,
    applied_hash: Option<String>,
    auto_apply_error: Option<String>,
    mode: String,
    progress: u8,
    status_line: String,
    lines: Vec<String>,
    discovered: Vec<DiscoveredStrategy>,
    domain_matrix: Vec<String>,
}

fn local_cache_db_candidates(zapret_dir: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let cfg_path = zapret_dir.join("config.yaml");
    if let Ok(cfg) = AppConfig::load(&cfg_path) {
        let p = &cfg.storage.cache_db_path;
        let resolved = if p.is_absolute() {
            p.clone()
        } else {
            zapret_dir.join(p)
        };
        candidates.push(resolved);
    }
    let default_db = zapret_dir.join("data").join("cache.db");
    if !candidates.iter().any(|p| p == &default_db) {
        candidates.push(default_db);
    }
    candidates
}

fn ranked_to_discovered(item: &RankedStrategy) -> DiscoveredStrategy {
    DiscoveredStrategy {
        name: item.genome.name.clone(),
        hash: item.genome_hash.chars().take(12).collect(),
        fitness: format!("{:.4}", item.fitness),
        success: format!("{:.1}%", (item.success_ratio * 100.0).clamp(0.0, 100.0)),
        techniques: summarize_techniques(&item.genome),
    }
}

fn load_cached_discovered_strategies(zapret_dir: &Path, limit: usize) -> Vec<DiscoveredStrategy> {
    if limit == 0 {
        return Vec::new();
    }
    for db_path in local_cache_db_candidates(zapret_dir) {
        if !db_path.is_file() {
            continue;
        }
        let Ok(store) = CacheStore::open(&db_path) else {
            continue;
        };
        let Some(isp_key) = store.latest_real_isp_key().ok().flatten() else {
            continue;
        };
        let Ok(rows) = store.top_strategies_for_profile(&isp_key, limit) else {
            continue;
        };
        let mut out = Vec::with_capacity(rows.len());
        let mut seen_hashes = Vec::with_capacity(rows.len());
        for item in &rows {
            let entry = ranked_to_discovered(item);
            let h_low = entry.hash.to_ascii_lowercase();
            if !h_low.is_empty() && seen_hashes.iter().any(|x| x == &h_low) {
                continue;
            }
            seen_hashes.push(h_low);
            out.push(entry);
        }
        if !out.is_empty() {
            return out;
        }
    }
    Vec::new()
}

fn select_best_discovered_strategy(
    discovered: &[DiscoveredStrategy],
) -> Option<&DiscoveredStrategy> {
    let mut best: Option<(&DiscoveredStrategy, f64, f64)> = None;
    for cand in discovered {
        let fit = cand.fitness.trim().parse::<f64>().unwrap_or(0.0);
        let succ = cand
            .success
            .trim()
            .trim_end_matches('%')
            .trim()
            .parse::<f64>()
            .unwrap_or(0.0);
        if !fit.is_finite() || !succ.is_finite() {
            continue;
        }
        match best {
            None => best = Some((cand, fit, succ)),
            Some((_, bf, bs)) => {
                if fit > bf + 1e-9 || ((fit - bf).abs() <= 1e-9 && succ > bs + 1e-9) {
                    best = Some((cand, fit, succ));
                }
            }
        }
    }
    best.and_then(|(cand, fit, succ)| {
        if fit <= 0.0 && succ <= 0.0 {
            None
        } else {
            Some(cand)
        }
    })
}

fn restore_cached_discovered_if_empty(st: &Arc<GuiState>, dir: &Path, expected_gen: u64) {
    let needs_restore = st
        .probe
        .lock()
        .ok()
        .is_some_and(|g| !g.running && g.discovered.is_empty());
    if !needs_restore {
        return;
    }
    let cached = load_cached_discovered_strategies(dir, 5);
    if cached.is_empty() || st.probe_gen.load(Ordering::SeqCst) != expected_gen {
        return;
    }
    if let Ok(mut g) = st.probe.lock()
        && !g.running
        && g.discovered.is_empty()
    {
        g.discovered = cached;
        g.from_cache = true;
    }
}

fn run_apply_strategy_cli(zapret_dir: &Path, id: &str) -> std::result::Result<(), String> {
    let exe = resolve_cli_exe(zapret_dir);
    let out = hidden_command(&exe)
        .args(["apply", id, "--apply", "--stop-zapret"])
        .current_dir(zapret_dir)
        .output()
        .map_err(|e| format!("Ошибка запуска: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let combined = format!("{stderr}\n{stdout}").trim().to_string();
        if combined.is_empty() {
            Err(format!(
                "Ошибка применения стратегии (код {:?})",
                out.status.code()
            ))
        } else {
            Err(combined)
        }
    }
}

static TGWS_GEN: AtomicU64 = AtomicU64::new(1);

struct TgWsHandle {
    id: u64,
    bind_addr: SocketAddr,
    secret_hex: String,
    relay_url: Option<String>,
    stats: Arc<TgProxyStats>,
    shutdown_tx: watch::Sender<bool>,
}

fn validate_tg_relay_url(raw: &str) -> std::result::Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 512 {
        return Err("WSS-релей / CF-Proxy URL слишком длинный (максимум 512 символов)".to_string());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(
            "WSS-релей / CF-Proxy не должен содержать пробелы или управляющие символы".to_string(),
        );
    }

    let (rest, normalized) = if let Some(r) = trimmed.strip_prefix("wss://") {
        (r, trimmed.to_string())
    } else if let Some(r) = trimmed.strip_prefix("cfproxy://") {
        (r, trimmed.to_string())
    } else if !trimmed.contains("://") {
        let clean = trimmed.trim_end_matches('/');
        if clean.contains('/') || clean.contains('?') || !clean.contains('.') {
            return Err(
                "Укажите wss://worker.workers.dev, cfproxy://domain.tld или домен CF-Proxy"
                    .to_string(),
            );
        }
        (clean, format!("cfproxy://{clean}"))
    } else {
        return Err("WSS-релей должен начинаться с wss:// или cfproxy://".to_string());
    };

    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let host = if let Some(after) = authority.strip_prefix('[') {
        let Some(end) = after.find(']') else {
            return Err("Некорректный IPv6 хост в WSS-релей URL".to_string());
        };
        let port_part = &after[end + 1..];
        if !port_part.is_empty() {
            let Some(p) = port_part.strip_prefix(':') else {
                return Err("Некорректный порт в WSS-релей URL".to_string());
            };
            if p.parse::<u16>().is_err() {
                return Err("Некорректный порт в WSS-релей URL".to_string());
            }
        }
        &after[..end]
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.parse::<u16>().is_err() {
            return Err("Некорректный порт в WSS-релей URL".to_string());
        }
        h
    } else {
        authority
    };
    if host.is_empty() || host.contains('@') {
        return Err("Некорректный хост в WSS-релей URL".to_string());
    }
    Ok(Some(normalized))
}

fn load_saved_tg_relay_url(zapret_dir: &Path) -> Option<String> {
    let cfg_path = zapret_dir.join("config.yaml");
    AppConfig::load_or_default(&cfg_path)
        .ok()
        .and_then(|c| c.routing.tg_relay_url)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn load_saved_tg_proxy_enabled(zapret_dir: &Path) -> bool {
    let cfg_path = zapret_dir.join("config.yaml");
    AppConfig::load(&cfg_path)
        .map(|c| c.routing.tg_proxy_enabled)
        .unwrap_or(false)
}

fn persist_user_tg_proxy_enabled(zapret_dir: &Path, enabled: bool) {
    let cfg_path = zapret_dir.join("config.yaml");
    let _ = patch_yaml_section_key(
        &cfg_path,
        "routing",
        "tg_proxy_enabled",
        if enabled { "true" } else { "false" },
    );
}

fn query_service_tg_proxy_status(pipe_name: Option<&str>) -> Option<IpcResponse> {
    match send_ipc_request(
        pipe_name,
        &IpcRequest::GetTgProxyStatus,
        Duration::from_secs(1),
    ) {
        Ok(resp @ IpcResponse::TgProxyStatus { .. }) => Some(resp),
        _ => None,
    }
}

fn stop_local_tgws(state: &Arc<GuiState>) -> bool {
    let handle = state.tgws.lock().ok().and_then(|mut g| g.take());
    if let Some(h) = handle {
        let _ = h.shutdown_tx.send(true);
        true
    } else {
        false
    }
}

fn spawn_tgws_listener(
    state: &Arc<GuiState>,
    listener: TcpListener,
    relay_url: Option<String>,
) -> (TgWsHandle, SocketAddr, String) {
    let actual_addr = listener.local_addr().unwrap_or_else(|_| {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT)
    });
    let secret_hex = DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string();
    let cfg = TgProxyConfig {
        bind_addr: actual_addr,
        split_client_hello: true,
        relay_url: relay_url.clone(),
        relay_fallback_only: true,
        mtproto_secret: Some(secret_hex.clone()),
        ..TgProxyConfig::default()
    };
    let stats = Arc::new(TgProxyStats::default());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle_id = TGWS_GEN.fetch_add(1, Ordering::Relaxed);
    let stats_srv = Arc::clone(&stats);
    let state_for_cleanup = Arc::clone(state);
    tokio::spawn(async move {
        if let Err(err) =
            run_tg_proxy_on_listener(listener, cfg, stats_srv.clone(), shutdown_rx).await
        {
            stats_srv.record_error(format!("proxy stopped: {err}"));
        }
        if let Ok(mut g) = state_for_cleanup.tgws.lock()
            && g.as_ref().is_some_and(|h| h.id == handle_id)
        {
            *g = None;
        }
    });
    let handle = TgWsHandle {
        id: handle_id,
        bind_addr: actual_addr,
        secret_hex: secret_hex.clone(),
        relay_url,
        stats,
        shutdown_tx,
    };
    (handle, actual_addr, secret_hex)
}

struct GuiState {
    bind_port: u16,
    zapret_dir: PathBuf,
    pipe_name: Option<String>,
    auth_token: String,
    csrf_token: String,
    exchange_code: Arc<Mutex<Option<String>>>,
    last_activity_epoch_secs: Arc<AtomicU64>,
    request_count: Arc<AtomicU64>,
    probe: Mutex<ProbeState>,
    probe_gen: Arc<AtomicU64>,
    probe_pid: Arc<AtomicU32>,
    probe_cancel: Arc<AtomicBool>,
    tgws: Mutex<Option<TgWsHandle>>,
    subscription_nodes: Mutex<Vec<SubscriptionNode>>,
    subscription_title: Mutex<Option<String>>,
    subscription_pings: Mutex<HashMap<usize, Option<u32>>>,
    audit: Option<Arc<AuditLogger>>,
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn session_cookie_name_for_port(port: u16) -> String {
    format!("zdpi_gui_session_{port}")
}

/// Checks whether the current process holds an elevated Administrator token on Windows.
pub fn is_elevated_admin() -> bool {
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast::<c_void>(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            let _ = CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn hidden_command(exe: &Path) -> Command {
    let mut cmd = Command::new(exe);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

fn short_dir_label(dir: &Path) -> String {
    let raw = dir.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if trimmed.chars().count() <= 24 {
        return trimmed.to_string();
    }
    let parts: Vec<&str> = trimmed
        .split(['\\', '/'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() >= 2 {
        format!(
            "...\\{}\\{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        )
    } else {
        trimmed.to_string()
    }
}

fn parse_evolve_top5_line(line: &str) -> Option<DiscoveredStrategy> {
    let trimmed = line.trim();
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() < 6 {
        return None;
    }
    let rank: usize = tokens[0].parse().ok()?;
    if !(1..=5).contains(&rank) {
        return None;
    }
    let pct_idx = tokens.iter().position(|t| t.ends_with('%'))?;
    if pct_idx < 3 || pct_idx + 2 >= tokens.len() {
        return None;
    }
    let fitness_str = tokens[pct_idx - 1];
    let _fitness_val: f64 = fitness_str.parse().ok()?;
    let name = tokens[1..pct_idx - 1].join(" ");
    if name.is_empty() {
        return None;
    }
    let success = tokens[pct_idx].to_string();
    let hash = tokens[pct_idx + 2].to_string();
    let techniques = if pct_idx + 3 < tokens.len() {
        tokens[pct_idx + 3..].join(" ")
    } else {
        "adaptive".to_string()
    };
    Some(DiscoveredStrategy {
        name,
        hash,
        fitness: fitness_str.to_string(),
        success,
        techniques,
    })
}

fn strip_ansi_csi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for seq_c in chars.by_ref() {
                    if ('@'..='~').contains(&seq_c) {
                        break;
                    }
                }
            }
            continue;
        }
        if c == '\r' {
            continue;
        }
        out.push(c);
    }
    out.trim_end().to_string()
}

fn parse_slash_pair(tok: &str) -> Option<(usize, usize)> {
    let clean = tok.trim_matches(|c: char| !c.is_ascii_digit() && c != '/');
    let (a, b) = clean.split_once('/')?;
    if a.is_empty()
        || b.is_empty()
        || !a.bytes().all(|c| c.is_ascii_digit())
        || !b.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let idx: usize = a.parse().ok()?;
    let pop: usize = b.parse().ok()?;
    if pop == 0 || idx > pop {
        return None;
    }
    Some((idx, pop))
}

fn parse_probe_progress(clean_line: &str, cur_gen: &mut usize, max_gens: &mut usize) -> Option<u8> {
    let is_evo_line = clean_line.contains("Поколение ")
        || clean_line.contains("Пок. ")
        || clean_line.contains("Итог пок.")
        || clean_line.contains("Проверка:")
        || clean_line.contains("| LIVE")
        || clean_line.contains("| CACHE");
    if !is_evo_line {
        return None;
    }

    let mut skip_gen_tok: Option<usize> = None;
    let tokens: Vec<&str> = clean_line.split_whitespace().collect();
    for (idx_tok, raw_tok) in tokens.iter().enumerate() {
        let lower = raw_tok.to_lowercase();
        if (lower == "поколение" || lower == "пок.")
            && let Some(next_tok) = tokens.get(idx_tok + 1)
            && let Some((g, m)) = parse_slash_pair(next_tok)
            && g >= 1
            && m >= 1
        {
            *cur_gen = g;
            *max_gens = m;
            skip_gen_tok = Some(idx_tok + 1);
        }
    }

    if clean_line.contains("Итог пок.") {
        let pct = 10 + (*cur_gen * 85) / (*max_gens).max(1);
        return Some(pct.clamp(10, 95) as u8);
    }

    for (idx_tok, tok) in tokens.iter().enumerate() {
        if skip_gen_tok == Some(idx_tok) {
            continue;
        }
        if let Some((idx, pop)) = parse_slash_pair(tok)
            && idx >= 1
            && pop >= 2
        {
            let g_idx = cur_gen.saturating_sub(1);
            let done = g_idx * pop + idx;
            let total = (*max_gens).max(1) * pop;
            let pct = 10 + (done * 85) / total.max(1);
            return Some(pct.clamp(10, 95) as u8);
        }
    }

    if skip_gen_tok.is_some() {
        let g_idx = cur_gen.saturating_sub(1);
        let pct = 10 + (g_idx * 85) / (*max_gens).max(1);
        return Some(pct.clamp(10, 95) as u8);
    }

    None
}

fn terminate_process_by_pid(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_TERMINATE, TerminateProcess,
        };
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if handle.is_null() {
                return false;
            }
            let ok = TerminateProcess(handle, 1) != 0;
            let _ = CloseHandle(handle);
            ok
        }
    }
    #[cfg(not(windows))]
    {
        Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    }
}

fn build_explorer_uri_cmdline(explorer_path: &str, uri: &str) -> Option<String> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c == '"' || c.is_control()) {
        return None;
    }
    Some(format!("\"{explorer_path}\" \"{trimmed}\""))
}

#[cfg(windows)]
fn open_uri_via_shell_token(explorer_path: &str, uri: &str) -> bool {
    use std::ffi::{OsStr, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
    const TOKEN_DUPLICATE: u32 = 0x0002;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
    const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
    const SECURITY_IMPERSONATION: u32 = 2;
    const TOKEN_PRIMARY: u32 = 1;
    const LOGON_WITH_PROFILE: u32 = 0x0000_0001;
    const STARTF_USESHOWWINDOW: u32 = 0x0000_0001;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct StartupInfoW {
        cb: u32,
        lpReserved: *mut u16,
        lpDesktop: *mut u16,
        lpTitle: *mut u16,
        dwX: u32,
        dwY: u32,
        dwXSize: u32,
        dwYSize: u32,
        dwXCountChars: u32,
        dwYCountChars: u32,
        dwFillAttribute: u32,
        dwFlags: u32,
        wShowWindow: u16,
        cbReserved2: u16,
        lpReserved2: *mut u8,
        hStdInput: *mut c_void,
        hStdOutput: *mut c_void,
        hStdError: *mut c_void,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct ProcessInformation {
        hProcess: *mut c_void,
        hThread: *mut c_void,
        dwProcessId: u32,
        dwThreadId: u32,
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn GetShellWindow() -> *mut c_void;
        fn GetWindowThreadProcessId(hwnd: *mut c_void, process_id: *mut u32) -> u32;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn CloseHandle(object: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn DuplicateTokenEx(
            existing_token: *mut c_void,
            desired_access: u32,
            token_attributes: *const c_void,
            impersonation_level: u32,
            token_type: u32,
            new_token: *mut *mut c_void,
        ) -> i32;
        fn CreateProcessWithTokenW(
            token: *mut c_void,
            logon_flags: u32,
            application_name: *const u16,
            command_line: *mut u16,
            creation_flags: u32,
            environment: *mut c_void,
            current_directory: *const u16,
            startup_info: *const StartupInfoW,
            process_info: *mut ProcessInformation,
        ) -> i32;
    }

    let Some(cmdline) = build_explorer_uri_cmdline(explorer_path, uri) else {
        return false;
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let shell_hwnd = unsafe { GetShellWindow() };
    if shell_hwnd.is_null() {
        return false;
    }
    let mut shell_pid: u32 = 0;
    unsafe { GetWindowThreadProcessId(shell_hwnd, &mut shell_pid) };
    if shell_pid == 0 {
        return false;
    }

    let hproc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid) };
    if hproc.is_null() {
        return false;
    }

    let mut htok: *mut c_void = null_mut();
    let tok_ok = unsafe { OpenProcessToken(hproc, TOKEN_DUPLICATE, &mut htok) } != 0;
    unsafe { CloseHandle(hproc) };
    if !tok_ok || htok.is_null() {
        return false;
    }

    let desired = TOKEN_ASSIGN_PRIMARY
        | TOKEN_DUPLICATE
        | TOKEN_QUERY
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_SESSIONID;
    let mut hprimary: *mut c_void = null_mut();
    let dup_ok = unsafe {
        DuplicateTokenEx(
            htok,
            desired,
            null(),
            SECURITY_IMPERSONATION,
            TOKEN_PRIMARY,
            &mut hprimary,
        )
    } != 0;
    unsafe { CloseHandle(htok) };
    if !dup_ok || hprimary.is_null() {
        return false;
    }

    let app_w = to_wide(explorer_path);
    let mut cmd_w = to_wide(&cmdline);
    let si = StartupInfoW {
        cb: std::mem::size_of::<StartupInfoW>() as u32,
        lpReserved: null_mut(),
        lpDesktop: null_mut(),
        lpTitle: null_mut(),
        dwX: 0,
        dwY: 0,
        dwXSize: 0,
        dwYSize: 0,
        dwXCountChars: 0,
        dwYCountChars: 0,
        dwFillAttribute: 0,
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: 1,
        cbReserved2: 0,
        lpReserved2: null_mut(),
        hStdInput: null_mut(),
        hStdOutput: null_mut(),
        hStdError: null_mut(),
    };
    let mut pi = ProcessInformation {
        hProcess: null_mut(),
        hThread: null_mut(),
        dwProcessId: 0,
        dwThreadId: 0,
    };

    let created = unsafe {
        CreateProcessWithTokenW(
            hprimary,
            LOGON_WITH_PROFILE,
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            0,
            null_mut(),
            null(),
            &si,
            &mut pi,
        )
    } != 0;

    if !pi.hThread.is_null() {
        unsafe { CloseHandle(pi.hThread) };
    }
    if !pi.hProcess.is_null() {
        unsafe { CloseHandle(pi.hProcess) };
    }
    unsafe { CloseHandle(hprimary) };

    created
}

fn open_uri_via_shell_execute(uri: &str) -> bool {
    #[cfg(windows)]
    {
        use std::ffi::{OsStr, c_void};
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};

        let explorer = std::env::var("SystemRoot")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|root| format!(r"{}\explorer.exe", root.trim_end_matches(['\\', '/'])))
            .unwrap_or_else(|| r"C:\Windows\explorer.exe".to_string());

        if open_uri_via_shell_token(&explorer, uri) {
            return true;
        }
        if std::process::Command::new(&explorer)
            .arg(uri)
            .spawn()
            .is_ok()
        {
            return true;
        }

        const SW_SHOWNORMAL: i32 = 1;

        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ShellExecuteW(
                hwnd: *mut c_void,
                lp_operation: *const u16,
                lp_file: *const u16,
                lp_parameters: *const u16,
                lp_directory: *const u16,
                n_show_cmd: i32,
            ) -> isize;
        }

        fn to_wide(s: &str) -> Vec<u16> {
            OsStr::new(s)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect()
        }

        let op_w = to_wide("open");
        let uri_w = to_wide(uri);
        let rc = unsafe {
            ShellExecuteW(
                null_mut(),
                op_w.as_ptr(),
                uri_w.as_ptr(),
                null(),
                null(),
                SW_SHOWNORMAL,
            )
        };
        rc > 32
    }
    #[cfg(not(windows))]
    {
        let _ = uri;
        false
    }
}

pub struct GuiServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<GuiState>,
}

/// Handle for minting fresh one-time `/auth?code=...` URLs when recreating an embedded WebView2.
#[derive(Clone)]
pub struct GuiAuthUrlMinter {
    local_addr: SocketAddr,
    exchange_code: Arc<Mutex<Option<String>>>,
}

impl GuiAuthUrlMinter {
    /// Generates and arms a new one-time exchange code for `/auth?code=...`.
    pub fn mint_fresh_auth_url(&self) -> Result<String> {
        let code = generate_bearer_token()?;
        let mut guard = match self.exchange_code.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = Some(code.clone());
        Ok(format!("http://{}/auth?code={code}", self.local_addr))
    }
}

impl GuiServer {
    pub async fn bind(config: GuiConfig) -> Result<Self> {
        validate_loopback_addr(config.bind_addr)?;
        if config.auth_token.is_empty() {
            bail!("GUI auth_token must not be empty");
        }
        let _ = fs::create_dir_all(config.zapret_dir.join("lists"));
        let listener = TcpListener::bind(config.bind_addr)
            .await
            .with_context(|| format!("failed to bind zerodpi-gui on {}", config.bind_addr))?;
        let local_addr = listener.local_addr()?;
        validate_loopback_addr(local_addr)?;
        let csrf_token = generate_bearer_token()?;
        let exchange_code = generate_bearer_token()?;
        let dir_for_cache = config.zapret_dir.clone();
        let cached_discovered = tokio::task::spawn_blocking(move || {
            load_cached_discovered_strategies(&dir_for_cache, 5)
        })
        .await
        .unwrap_or_default();
        let audit = AuditLogger::new(&config.zapret_dir.join("logs"), "gui")
            .ok()
            .or_else(|| {
                std::env::var("LOCALAPPDATA")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|la| {
                        AuditLogger::new(
                            &PathBuf::from(la.trim()).join("ZeroDPI").join("logs"),
                            "gui",
                        )
                        .ok()
                    })
            })
            .map(Arc::new);
        if let Some(ref log) = audit {
            log.info(
                "gui",
                &format!(
                    "gui_started zapret_dir={} is_admin={}",
                    config.zapret_dir.display(),
                    is_elevated_admin()
                ),
            );
        }
        let initial_probe = if cached_discovered.is_empty() {
            ProbeState::default()
        } else {
            let n = cached_discovered.len();
            ProbeState {
                from_cache: true,
                status_line: format!("Загружены сохранённые стратегии прошлого подбора (топ-{n})"),
                discovered: cached_discovered,
                ..ProbeState::default()
            }
        };
        let state = Arc::new(GuiState {
            bind_port: local_addr.port(),
            zapret_dir: config.zapret_dir,
            pipe_name: config.pipe_name,
            auth_token: config.auth_token,
            csrf_token,
            exchange_code: Arc::new(Mutex::new(Some(exchange_code))),
            last_activity_epoch_secs: Arc::new(AtomicU64::new(current_epoch_secs())),
            request_count: Arc::new(AtomicU64::new(0)),
            probe: Mutex::new(initial_probe),
            probe_gen: Arc::new(AtomicU64::new(0)),
            probe_pid: Arc::new(AtomicU32::new(0)),
            probe_cancel: Arc::new(AtomicBool::new(false)),
            tgws: Mutex::new(None),
            subscription_nodes: Mutex::new(Vec::new()),
            subscription_title: Mutex::new(None),
            subscription_pings: Mutex::new(HashMap::new()),
            audit,
        });
        Ok(Self {
            listener,
            local_addr,
            state,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn last_activity_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.state.last_activity_epoch_secs)
    }

    pub fn request_count_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.state.request_count)
    }

    pub fn audit_handle(&self) -> Option<Arc<AuditLogger>> {
        self.state.audit.as_ref().map(Arc::clone)
    }

    pub fn session_cookie_name(&self) -> String {
        session_cookie_name_for_port(self.local_addr.port())
    }

    pub fn auth_token(&self) -> &str {
        &self.state.auth_token
    }

    pub fn auth_url_minter(&self) -> GuiAuthUrlMinter {
        GuiAuthUrlMinter {
            local_addr: self.local_addr,
            exchange_code: Arc::clone(&self.state.exchange_code),
        }
    }

    pub fn auth_url(&self) -> String {
        let code = self
            .state
            .exchange_code
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_default();
        if code.is_empty() {
            format!("http://{}/", self.local_addr)
        } else {
            format!("http://{}/auth?code={code}", self.local_addr)
        }
    }

    pub async fn run_until_shutdown(self, mut shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
        let slots = Arc::new(tokio::sync::Semaphore::new(64));
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                            let state = Arc::clone(&self.state);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = handle_connection(stream, state).await;
                            });
                        }
                        Err(e) => {
                            if let Some(ref log) = self.state.audit {
                                log.warn("gui", &format!("accept_error err={e}"));
                            }
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
        if let Some(ref log) = self.state.audit {
            log.info("gui", "gui_stopping");
        }
        self.state.probe_cancel.store(true, Ordering::SeqCst);
        let pid = self.state.probe_pid.swap(0, Ordering::SeqCst);
        if pid != 0 {
            let _ = tokio::task::spawn_blocking(move || terminate_process_by_pid(pid)).await;
        }
        Ok(())
    }
}

/// Checks whether `host` is a protected Bank, Gov, or Gaming domain under Bank LOCK.
pub fn is_protected_bank_or_gov_domain(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    if is_hard_protected_domain(&norm) {
        return true;
    }
    EXTRA_PROTECTED_RU_DOMAINS
        .iter()
        .any(|d| norm == *d || norm.ends_with(&format!(".{d}")))
}

fn validate_strategy_id(id: &str) -> Result<&str> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.len() > 64
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b' ' | b'(' | b')')
        })
    {
        bail!("invalid strategy id");
    }
    Ok(trimmed)
}

fn resolve_cli_exe(zapret_dir: &Path) -> PathBuf {
    let exe_name = if cfg!(windows) {
        "zerodpi.exe"
    } else {
        "zerodpi"
    };
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            return sibling;
        }
    }
    let local = zapret_dir.join(exe_name);
    if local.is_file() {
        return local;
    }
    PathBuf::from(exe_name)
}

fn read_hostlist(
    zapret_dir: &Path,
    filename: &str,
    include_global_service_lists: bool,
) -> Vec<String> {
    let mut out = Vec::new();
    let mut dirs = vec![zapret_dir.join("lists")];
    if include_global_service_lists
        && let Ok(pf) = std::env::var("ProgramFiles")
        && !pf.trim().is_empty()
    {
        let svc_lists = PathBuf::from(pf.trim()).join("ZeroDPI").join("lists");
        let canon_svc = fs::canonicalize(&svc_lists).unwrap_or_else(|_| svc_lists.clone());
        let canon_local = fs::canonicalize(&dirs[0]).unwrap_or_else(|_| dirs[0].clone());
        if !canon_svc
            .to_string_lossy()
            .eq_ignore_ascii_case(&canon_local.to_string_lossy())
        {
            dirs.push(svc_lists);
        }
    }
    for dir in dirs {
        let path = dir.join(filename);
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !out
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
            {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn probe_tcp_loopback(port: u16) -> bool {
    StdTcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(120),
    )
    .is_ok()
}

struct ParsedRequest {
    method: String,
    path: String,
    query: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest> {
    let mut buffered = BufReader::new(stream);
    // Keep prefetched body bytes when the header budget expires.
    let mut reader = (&mut buffered).take(MAX_HEADER_BYTES as u64 + 1);
    let mut head_bytes = 0usize;
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            bail!("eof");
        }
        head_bytes += n;
        if head_bytes > MAX_HEADER_BYTES {
            bail!("headers too large");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        lines.push(trimmed.to_string());
    }
    let req_line = lines.first().context("empty request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("/");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));

    const SINGLETON_HEADERS: &[&str] = &[
        "content-length",
        "host",
        "authorization",
        "origin",
        "cookie",
        "x-zerodpi-csrf",
        "x-zerodpi-token",
        "x-requested-with",
    ];
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines.iter().skip(1) {
        let (k, v) = line.split_once(':').context("invalid header")?;
        let key = k.to_ascii_lowercase();
        if key.is_empty() || k.trim() != k || key == "transfer-encoding" {
            bail!("unsupported header");
        }
        let val = v.trim();
        if SINGLETON_HEADERS.contains(&key.as_str()) {
            if headers.insert(key, val.to_string()).is_some() {
                bail!("duplicate singleton header");
            }
        } else {
            headers
                .entry(key)
                .and_modify(|existing| {
                    existing.push_str(", ");
                    existing.push_str(val);
                })
                .or_insert_with(|| val.to_string());
        }
    }
    let content_len = match headers.get("content-length") {
        Some(v) if v.bytes().all(|b| b.is_ascii_digit()) => v.parse::<usize>()?,
        Some(_) => bail!("invalid content length"),
        None => 0,
    };
    if content_len > MAX_BODY_BYTES {
        bail!("body too large");
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        buffered.read_exact(&mut body).await?;
    }
    Ok(ParsedRequest {
        method,
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body,
    })
}

fn is_allowed_origin(origin: &str, bind_port: u16) -> bool {
    let lower = origin.trim().trim_end_matches('/').to_ascii_lowercase();
    lower == format!("http://127.0.0.1:{bind_port}")
        || lower == format!("http://localhost:{bind_port}")
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find_map(|(k, v)| if k == key { Some(v) } else { None })
}

fn extract_api_token(headers: &HashMap<String, String>) -> Option<&str> {
    if let Some(tok) = headers.get("x-zerodpi-token") {
        return Some(tok.trim());
    }
    if let Some(auth) = headers.get("authorization")
        && let Some((scheme, rest)) = auth.trim().split_once(' ')
        && scheme.eq_ignore_ascii_case("bearer")
    {
        return Some(rest.trim());
    }
    None
}

fn extract_cookie<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    let raw = headers.get("cookie")?;
    for part in raw.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        if k.trim() == name {
            return Some(v.trim());
        }
    }
    None
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    is_html: bool,
) -> Result<()> {
    let csp = if is_html {
        "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'\r\n"
    } else {
        ""
    };
    let hdr = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         {csp}Connection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(hdr.as_bytes()).await?;
        stream.write_all(body).await
    })
    .await??;
    Ok(())
}

async fn write_text_download_response(
    stream: &mut TcpStream,
    filename: &str,
    body: &[u8],
) -> Result<()> {
    let hdr = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Disposition: attachment; filename=\"{filename}\"\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    tokio::time::timeout(IO_TIMEOUT, async {
        stream.write_all(hdr.as_bytes()).await?;
        stream.write_all(body).await
    })
    .await??;
    Ok(())
}

async fn write_auth_cookie_redirect(
    stream: &mut TcpStream,
    cookie_name: &str,
    session_token: &str,
) -> Result<()> {
    let hdr = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: /\r\n\
         Set-Cookie: {cookie_name}={session_token}; HttpOnly; SameSite=Strict; Path=/\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\r\n"
    );
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(hdr.as_bytes())).await??;
    Ok(())
}

async fn write_json<T: Serialize>(stream: &mut TcpStream, code: u16, val: &T) -> Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let bytes = serde_json::to_vec(val)?;
    write_http_response(
        stream,
        code,
        reason,
        "application/json; charset=utf-8",
        &bytes,
        false,
    )
    .await
}

#[derive(Serialize)]
struct ErrJson {
    ok: bool,
    error: String,
}

async fn write_err(stream: &mut TcpStream, code: u16, msg: &str) -> Result<()> {
    write_json(
        stream,
        code,
        &ErrJson {
            ok: false,
            error: msg.to_string(),
        },
    )
    .await
}

#[derive(Deserialize)]
struct ServiceActionReq {
    action: String,
    #[serde(default)]
    confirm: bool,
}

#[derive(Deserialize)]
struct ProbeStartReq {
    mode: String,
}

#[derive(Deserialize)]
struct ApplyStrategyReq {
    id: String,
}

#[derive(Deserialize)]
struct AddRouteReq {
    domain: String,
    lane: String,
}

#[derive(Deserialize)]
struct RemoveRouteReq {
    domain: String,
    lane: String,
}

#[derive(Deserialize)]
struct UpdateSettingsReq {
    auto_report: Option<bool>,
    check_updates: Option<bool>,
    discord_any_udp_port: Option<bool>,
}

#[derive(Deserialize)]
struct SaveVpnReq {
    vpn_uri: String,
}

#[derive(Deserialize)]
struct SelectVpnNodeReq {
    index: usize,
}

async fn handle_connection(mut stream: TcpStream, state: Arc<GuiState>) -> Result<()> {
    let req = match tokio::time::timeout(IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => return write_err(&mut stream, 400, "invalid request").await,
        Err(_) => return Ok(()),
    };
    if !req.headers.get("host").is_some_and(|host| {
        host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1"
            || host.eq_ignore_ascii_case(&format!("localhost:{}", state.bind_port))
            || host == &format!("127.0.0.1:{}", state.bind_port)
    }) {
        return write_err(&mut stream, 403, "invalid host").await;
    };

    if let Err(err) = dispatch_request(&mut stream, &req, &state).await {
        let _ = write_err(&mut stream, 500, &err.to_string()).await;
    }
    Ok(())
}

async fn dispatch_request(
    stream: &mut TcpStream,
    req: &ParsedRequest,
    state: &Arc<GuiState>,
) -> Result<()> {
    state
        .last_activity_epoch_secs
        .store(current_epoch_secs(), Ordering::Release);
    state.request_count.fetch_add(1, Ordering::AcqRel);
    if let Some(origin) = req.headers.get("origin")
        && !is_allowed_origin(origin, state.bind_port)
    {
        write_err(stream, 403, "cross-origin request denied").await?;
        return Ok(());
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/favicon.svg") => {
            write_http_response(
                stream,
                200,
                "OK",
                "image/svg+xml; charset=utf-8",
                FAVICON_SVG.as_bytes(),
                false,
            )
            .await?;
            return Ok(());
        }
        ("GET", "/favicon.ico") => {
            write_http_response(stream, 200, "OK", "image/x-icon", FAVICON_ICO, false).await?;
            return Ok(());
        }
        ("GET", "/icon-256.png") => {
            write_http_response(stream, 200, "OK", "image/png", ICON_256_PNG, false).await?;
            return Ok(());
        }
        ("GET", "/manifest.webmanifest") => {
            write_http_response(
                stream,
                200,
                "OK",
                "application/manifest+json; charset=utf-8",
                WEB_MANIFEST.as_bytes(),
                false,
            )
            .await?;
            return Ok(());
        }
        ("GET", "/auth") => {
            let cookie_name = session_cookie_name_for_port(state.bind_port);
            let already_cookie = extract_cookie(&req.headers, &cookie_name)
                .is_some_and(|c| constant_time_xor_eq(state.auth_token.as_bytes(), c.as_bytes()));
            if already_cookie {
                write_auth_cookie_redirect(stream, &cookie_name, &state.auth_token).await?;
                return Ok(());
            }
            let supplied = query_param(&req.query, "code").unwrap_or("");
            let matched = {
                let mut guard = state.exchange_code.lock().unwrap();
                let ok = guard
                    .as_deref()
                    .is_some_and(|exp| constant_time_xor_eq(exp.as_bytes(), supplied.as_bytes()));
                if ok {
                    *guard = None;
                }
                ok
            };
            if !matched {
                write_err(stream, 403, "missing or invalid GUI exchange code").await?;
                return Ok(());
            }
            write_auth_cookie_redirect(stream, &cookie_name, &state.auth_token).await?;
            return Ok(());
        }
        ("GET", "/") | ("GET", "/index.html") => {
            let cookie_name = session_cookie_name_for_port(state.bind_port);
            let cookie_tok = extract_cookie(&req.headers, &cookie_name).unwrap_or("");
            if !constant_time_xor_eq(state.auth_token.as_bytes(), cookie_tok.as_bytes()) {
                write_err(stream, 403, "missing or invalid GUI session cookie").await?;
                return Ok(());
            }
            write_http_response(
                stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                INDEX_HTML.as_bytes(),
                true,
            )
            .await?;
            return Ok(());
        }
        ("GET", "/app.js") => {
            let cookie_name = session_cookie_name_for_port(state.bind_port);
            let cookie_ok = extract_cookie(&req.headers, &cookie_name)
                .is_some_and(|c| constant_time_xor_eq(state.auth_token.as_bytes(), c.as_bytes()));
            let hdr_ok = extract_api_token(&req.headers)
                .is_some_and(|t| constant_time_xor_eq(state.auth_token.as_bytes(), t.as_bytes()));
            if !cookie_ok && !hdr_ok {
                write_err(stream, 403, "missing or invalid GUI session").await?;
                return Ok(());
            }
            write_http_response(
                stream,
                200,
                "OK",
                "application/javascript; charset=utf-8",
                APP_JS.as_bytes(),
                false,
            )
            .await?;
            return Ok(());
        }
        _ => {}
    }

    if req.path.starts_with("/api/") {
        let hdr_ok = extract_api_token(&req.headers)
            .is_some_and(|t| constant_time_xor_eq(state.auth_token.as_bytes(), t.as_bytes()));
        let cookie_name = session_cookie_name_for_port(state.bind_port);
        let cookie_ok = extract_cookie(&req.headers, &cookie_name)
            .is_some_and(|c| constant_time_xor_eq(state.auth_token.as_bytes(), c.as_bytes()));
        if !hdr_ok {
            if !cookie_ok {
                write_err(stream, 401, "unauthorized API request").await?;
                return Ok(());
            }
            if req.method != "GET" {
                let csrf = req
                    .headers
                    .get("x-zerodpi-csrf")
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !constant_time_xor_eq(state.csrf_token.as_bytes(), csrf.as_bytes()) {
                    write_err(stream, 403, "missing or invalid CSRF token").await?;
                    return Ok(());
                }
            }
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/csrf") => {
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "csrf_token": state.csrf_token }),
            )
            .await?;
        }
        ("GET", "/api/status") => {
            let pipe = state.pipe_name.clone();
            let include_global = pipe.as_deref().is_none_or(|p| {
                p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
            });
            let dir = state.zapret_dir.clone();
            let (mut service, tcp_tg_listening, active_fallback) =
                tokio::task::spawn_blocking(move || {
                    (
                        query_service_snapshot(pipe.as_deref()),
                        probe_tcp_loopback(DEFAULT_TG_PROXY_PORT),
                        load_active_or_fallback_genome(&dir, include_global),
                    )
                })
                .await?;
            let active_strategy_hash: String =
                active_fallback.canonical_hash().chars().take(12).collect();
            let active_strategy_techniques = summarize_techniques(&active_fallback);
            if service.running && service.genome_hash.as_deref().is_none_or(str::is_empty) {
                service.genome_hash = Some(active_strategy_hash.clone());
            }
            let seeds = builtin_fallback_seeds(&[])
                .into_iter()
                .map(|g| {
                    let hash12: String = g.canonical_hash().chars().take(12).collect();
                    serde_json::json!({
                        "id": g.id,
                        "hash": hash12,
                        "name": g.name,
                        "branches": g.branches.len()
                    })
                })
                .collect::<Vec<_>>();
            let default_strategy = active_fallback.name;
            let tgws_listening =
                state.tgws.lock().ok().is_some_and(|g| g.is_some()) || tcp_tg_listening;
            let (discovered_strategies, discovered_from_cache) = state
                .probe
                .lock()
                .ok()
                .map(|g| (g.discovered.clone(), g.from_cache))
                .unwrap_or_default();
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "is_admin": is_elevated_admin(),
                    "zapret_dir": state.zapret_dir.display().to_string(),
                    "zapret_dir_short": short_dir_label(&state.zapret_dir),
                    "default_strategy": default_strategy,
                    "active_strategy_hash": active_strategy_hash,
                    "active_strategy_techniques": active_strategy_techniques,
                    "service": service,
                    "tgws_listening": tgws_listening,
                    "builtin_strategies": seeds,
                    "discovered_strategies": discovered_strategies,
                    "discovered_from_cache": discovered_from_cache,
                }),
            )
            .await?;
        }
        ("POST", "/api/service/reload") => {
            let pipe = state.pipe_name.clone();
            let ipc_res = tokio::task::spawn_blocking(move || {
                send_ipc_request(
                    pipe.as_deref(),
                    &IpcRequest::ReloadLists,
                    Duration::from_secs(2),
                )
            })
            .await?;
            match ipc_res {
                Ok(zerodpi_tray::ipc_client::IpcResponse::Reloaded {
                    strategy_name,
                    generation,
                    ..
                }) => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "message": format!("Списки службы обновлены (поколение #{generation}, {strategy_name})")
                        }),
                    )
                    .await?;
                }
                Ok(zerodpi_tray::ipc_client::IpcResponse::Error { message }) => {
                    write_err(
                        stream,
                        502,
                        &format!("Ошибка службы при обновлении списков: {message}"),
                    )
                    .await?;
                }
                Ok(other) => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "message": format!("Ответ службы: {other:?}") }),
                    )
                    .await?;
                }
                Err(e) => {
                    let status = if is_pipe_offline_error(&e) { 409 } else { 502 };
                    write_err(stream, status, &format_pipe_error_ru(&e)).await?;
                }
            }
        }
        ("POST", "/api/service/action") => {
            let parsed: ServiceActionReq = serde_json::from_slice(&req.body)?;
            let exe = resolve_cli_exe(&state.zapret_dir);
            let include_global = state.pipe_name.as_deref().is_none_or(|p| {
                p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
            });
            let backups_dir_str = state.zapret_dir.join("backups").display().to_string();
            let owned_args: Vec<String> = match parsed.action.as_str() {
                "stop" => vec!["stop-service".to_string()],
                "rollback_preview" => {
                    vec![
                        "rollback".to_string(),
                        "--dry-run".to_string(),
                        "--dir".to_string(),
                        backups_dir_str.clone(),
                    ]
                }
                "rollback" => {
                    if !parsed.confirm {
                        write_err(stream, 400, "rollback requires explicit confirm=true").await?;
                        return Ok(());
                    }
                    vec![
                        "rollback".to_string(),
                        "--remove-zerodpi".to_string(),
                        "--dir".to_string(),
                        backups_dir_str.clone(),
                    ]
                }
                "uninstall" => {
                    if !parsed.confirm {
                        write_err(stream, 400, "uninstall requires explicit confirm=true").await?;
                        return Ok(());
                    }
                    vec![
                        "uninstall-service".to_string(),
                        "--backups-dir".to_string(),
                        backups_dir_str.clone(),
                    ]
                }
                "start" => {
                    let dir = state.zapret_dir.clone();
                    let active_genome = load_active_or_fallback_genome(&dir, include_global);
                    let start_res =
                        tokio::task::spawn_blocking(move || -> std::io::Result<(bool, String)> {
                            #[cfg(windows)]
                            {
                                let sc = PathBuf::from(
                                    std::env::var("SystemRoot")
                                        .unwrap_or_else(|_| r"C:\Windows".to_string()),
                                )
                                .join("System32")
                                .join("sc.exe");
                                if let Ok(q) =
                                    hidden_command(&sc).args(["query", "ZeroDPI"]).output()
                                    && q.status.success()
                                {
                                    let q_out = String::from_utf8_lossy(&q.stdout);
                                    if q_out.contains("RUNNING") {
                                        return Ok((
                                            true,
                                            "Служба ZeroDPI уже запущена".to_string(),
                                        ));
                                    }
                                    let st =
                                        hidden_command(&sc).args(["start", "ZeroDPI"]).output()?;
                                    if st.status.success() {
                                        return Ok((
                                            true,
                                            "Служба ZeroDPI запущена (сохранена текущая стратегия)"
                                                .to_string(),
                                        ));
                                    }
                                }
                            }
                            let strat_hash: String =
                                active_genome.canonical_hash().chars().take(12).collect();
                            let mut o = hidden_command(&exe)
                                .args(["apply", &strat_hash, "--apply", "--stop-zapret"])
                                .current_dir(&dir)
                                .output()?;
                            if !o.status.success() {
                                o = hidden_command(&exe)
                                    .args(["apply", &active_genome.id, "--apply", "--stop-zapret"])
                                    .current_dir(&dir)
                                    .output()?;
                            }
                            if o.status.success() {
                                Ok((true, format!("Служба запущена ({})", active_genome.name)))
                            } else {
                                let stdout = String::from_utf8_lossy(&o.stdout);
                                let stderr = String::from_utf8_lossy(&o.stderr);
                                let combined = format!("{stderr}\n{stdout}").trim().to_string();
                                let err_msg = if combined.is_empty() {
                                    format!("Код выхода {:?}", o.status.code())
                                } else {
                                    combined
                                };
                                Ok((false, err_msg))
                            }
                        })
                        .await?;
                    match start_res {
                        Ok((true, msg)) => {
                            write_json(
                                stream,
                                200,
                                &serde_json::json!({ "ok": true, "message": msg }),
                            )
                            .await?;
                        }
                        Ok((false, err_msg)) => {
                            write_err(stream, 500, &err_msg).await?;
                        }
                        Err(e) => {
                            write_err(stream, 500, &format!("Ошибка запуска: {e}")).await?;
                        }
                    }
                    return Ok(());
                }
                _ => {
                    write_err(stream, 400, "unknown service action").await?;
                    return Ok(());
                }
            };
            let dir = state.zapret_dir.clone();
            let out = tokio::task::spawn_blocking(move || {
                hidden_command(&exe)
                    .args(&owned_args)
                    .current_dir(dir)
                    .output()
            })
            .await?;
            match out {
                Ok(o) if o.status.success() => {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    let msg = format!("{stdout}\n{stderr}").trim().to_string();
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "message": msg }),
                    )
                    .await?;
                }
                Ok(o) => {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    let combined = format!("{stderr}\n{stdout}").trim().to_string();
                    if parsed.action == "rollback_preview"
                        && combined
                            .to_ascii_lowercase()
                            .contains("no backups available")
                    {
                        write_json(
                            stream,
                            200,
                            &serde_json::json!({
                                "ok": true,
                                "no_backups": true,
                                "message": "Резервные копии исходного zapret не найдены — установка чистая, откат не требуется."
                            }),
                        )
                        .await?;
                    } else {
                        let err_msg = if combined.is_empty() {
                            format!("Ошибка выполнения команды (код {:?})", o.status.code())
                        } else {
                            combined
                        };
                        write_err(stream, 500, &err_msg).await?;
                    }
                }
                Err(e) => {
                    write_err(stream, 500, &format!("Ошибка запуска zerodpi: {e}")).await?;
                }
            }
        }
        ("POST", "/api/probe/start") => {
            let parsed: ProbeStartReq = serde_json::from_slice(&req.body)?;
            let is_full = parsed.mode == "full";
            let app_cfg = AppConfig::load_or_default(&state.zapret_dir.join("config.yaml"))
                .unwrap_or_default();
            let (pop_num, gens_num) = if is_full {
                (
                    app_cfg.evolution.population_size.clamp(16, 40),
                    app_cfg.evolution.generations.clamp(5, 16),
                )
            } else {
                (12usize, 3usize)
            };
            let pop = pop_num.to_string();
            let gens = gens_num.to_string();
            let init_max_gens: usize = gens_num;
            state.probe_cancel.store(false, Ordering::SeqCst);
            let mut admin_denied = false;
            let maybe_gen = {
                let mut guard = state.probe.lock().unwrap();
                if guard.running {
                    None
                } else {
                    #[cfg(windows)]
                    let elevated = is_elevated_admin();
                    #[cfg(not(windows))]
                    let elevated = true;
                    if !elevated {
                        guard.running = false;
                        guard.finished = true;
                        guard.success = false;
                        guard.cancelled = false;
                        guard.auto_applied = false;
                        guard.auto_apply_error = None;
                        guard.progress = 0;
                        guard.status_line = "Требуются права администратора".to_string();
                        guard.lines.push(
                            "Ошибка: реальный подбор стратегий (WinDivert) требует прав администратора. Перезапустите ZeroDPI от имени администратора."
                                .to_string(),
                        );
                        admin_denied = true;
                        None
                    } else {
                        let g = state.probe_gen.fetch_add(1, Ordering::SeqCst) + 1;
                        guard.probe_id = g;
                        guard.running = true;
                        guard.finished = false;
                        guard.success = false;
                        guard.cancelled = false;
                        guard.from_cache = false;
                        guard.auto_applied = false;
                        guard.applied_strategy = None;
                        guard.applied_hash = None;
                        guard.auto_apply_error = None;
                        guard.mode = parsed.mode.clone();
                        guard.progress = 10;
                        guard.status_line = "Запуск zerodpi evolve...".to_string();
                        guard.discovered.clear();
                        guard.domain_matrix.clear();
                        guard.lines = vec![format!(
                            "[ZeroDPI] Запуск реального автоподбора ({}, pop={}, gens={})...",
                            if is_full {
                                "Полный"
                            } else {
                                "Быстрый"
                            },
                            pop,
                            gens
                        )];
                        Some(g)
                    }
                }
            };
            if admin_denied {
                if let Some(ref log) = state.audit {
                    log.warn("probe", "probe_start_denied reason=not_admin");
                }
                write_json(stream, 200, &serde_json::json!({ "ok": true })).await?;
                return Ok(());
            }
            let Some(my_gen) = maybe_gen else {
                write_err(stream, 400, "автоподбор уже выполняется").await?;
                return Ok(());
            };
            if let Some(ref log) = state.audit {
                log.info(
                    "probe",
                    &format!(
                        "probe_started gen={my_gen} mode={} pop={pop} gens={gens}",
                        parsed.mode
                    ),
                );
            }

            let st_clone = Arc::clone(state);
            let exe = resolve_cli_exe(&state.zapret_dir);
            let dir = state.zapret_dir.clone();
            std::thread::spawn(move || {
                if st_clone.probe_cancel.load(Ordering::SeqCst)
                    || st_clone.probe_gen.load(Ordering::SeqCst) != my_gen
                {
                    return;
                }
                let spawned = hidden_command(&exe)
                    .args(["evolve", "--pop", &pop, "--gens", &gens])
                    .current_dir(&dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn();
                match spawned {
                    Ok(mut child) => {
                        let pid = child.id();
                        st_clone.probe_pid.store(pid, Ordering::SeqCst);
                        if st_clone.probe_cancel.load(Ordering::SeqCst)
                            || st_clone.probe_gen.load(Ordering::SeqCst) != my_gen
                        {
                            st_clone
                                .probe_pid
                                .compare_exchange(pid, 0, Ordering::SeqCst, Ordering::SeqCst)
                                .ok();
                            terminate_process_by_pid(pid);
                            let _ = child.wait();
                            return;
                        }
                        let stderr_handle = child.stderr.take().map(|mut err| {
                            let st_err = Arc::clone(&st_clone);
                            std::thread::spawn(move || {
                                let mut buf = [0u8; 1024];
                                let mut pending = Vec::new();
                                let mut cur_gen = 1usize;
                                let mut max_gens = init_max_gens;
                                while let Ok(n) = err.read(&mut buf) {
                                    if n == 0 {
                                        break;
                                    }
                                    for &b in &buf[..n] {
                                        if b == b'\r' {
                                            let raw = String::from_utf8_lossy(&pending);
                                            let clean = strip_ansi_csi(&raw);
                                            pending.clear();
                                            if !clean.is_empty() {
                                                let pct = parse_probe_progress(
                                                    &clean,
                                                    &mut cur_gen,
                                                    &mut max_gens,
                                                );
                                                let mut g = st_err.probe.lock().unwrap();
                                                g.status_line = clean;
                                                if let Some(p) = pct {
                                                    g.progress = g.progress.max(p);
                                                }
                                            }
                                        } else if b == b'\n' {
                                            let raw = String::from_utf8_lossy(&pending);
                                            let clean = strip_ansi_csi(&raw);
                                            pending.clear();
                                            if !clean.is_empty() {
                                                let pct = parse_probe_progress(
                                                    &clean,
                                                    &mut cur_gen,
                                                    &mut max_gens,
                                                );
                                                let mut g = st_err.probe.lock().unwrap();
                                                g.status_line = clean.clone();
                                                if let Some(p) = pct {
                                                    g.progress = g.progress.max(p);
                                                }
                                                g.lines.push(clean);
                                                if g.lines.len() > 200 {
                                                    let excess = g.lines.len() - 200;
                                                    g.lines.drain(0..excess);
                                                }
                                            }
                                        } else {
                                            pending.push(b);
                                        }
                                    }
                                }
                                if !pending.is_empty() {
                                    let clean = strip_ansi_csi(&String::from_utf8_lossy(&pending));
                                    if !clean.is_empty() {
                                        let mut g = st_err.probe.lock().unwrap();
                                        g.status_line = clean.clone();
                                        g.lines.push(clean);
                                        if g.lines.len() > 200 {
                                            let excess = g.lines.len() - 200;
                                            g.lines.drain(0..excess);
                                        }
                                    }
                                }
                            })
                        });

                        let mut in_top5 = false;
                        let mut in_matrix = false;
                        if let Some(out) = child.stdout.take() {
                            let reader = StdBufReader::new(out);
                            for line in reader.lines().map_while(Result::ok) {
                                let clean = strip_ansi_csi(&line);
                                let trimmed = clean.trim();
                                if trimmed.is_empty() {
                                    continue;
                                }
                                if trimmed.contains("=== TOP-5 STRATEGIES ===") {
                                    in_top5 = true;
                                    in_matrix = false;
                                } else if trimmed.contains("=== TOP-5 PER-DOMAIN") {
                                    in_top5 = false;
                                    in_matrix = true;
                                } else if in_matrix
                                    && (trimmed.starts_with("Audit log:")
                                        || trimmed.starts_with("NSGA-II")
                                        || trimmed.starts_with("==="))
                                {
                                    in_matrix = false;
                                }

                                let parsed_row = if in_top5 {
                                    parse_evolve_top5_line(trimmed)
                                } else {
                                    None
                                };
                                let is_matrix_row = in_matrix
                                    && !trimmed.contains("=== TOP-5 PER-DOMAIN")
                                    && !trimmed.chars().all(|c| c == '-' || c.is_whitespace());

                                let mut g = st_clone.probe.lock().unwrap();
                                g.lines.push(trimmed.to_string());
                                if g.lines.len() > 200 {
                                    let excess = g.lines.len() - 200;
                                    g.lines.drain(0..excess);
                                }
                                if is_matrix_row && g.domain_matrix.len() < 40 {
                                    g.domain_matrix.push(trimmed.to_string());
                                }
                                if let Some(row) = parsed_row {
                                    g.discovered.push(row);
                                }
                            }
                        }

                        if let Some(h) = stderr_handle {
                            let _ = h.join();
                        }
                        let ok = child.wait().is_ok_and(|s| s.success());
                        st_clone.probe_pid.store(0, Ordering::SeqCst);
                        if st_clone.probe_gen.load(Ordering::SeqCst) != my_gen {
                            return;
                        }
                        let was_cancelled = st_clone.probe_cancel.load(Ordering::SeqCst);
                        let auto_apply_target = if !was_cancelled && ok {
                            let mut g = st_clone.probe.lock().unwrap();
                            if let Some(best) =
                                select_best_discovered_strategy(&g.discovered).cloned()
                            {
                                let raw_id = if !best.hash.trim().is_empty() {
                                    best.hash.clone()
                                } else {
                                    best.name.clone()
                                };
                                match validate_strategy_id(&raw_id) {
                                    Ok(valid_id) => {
                                        let target_id = valid_id.to_string();
                                        g.progress = 96;
                                        g.status_line = format!(
                                            "Применение лучшей стратегии #1: {}...",
                                            best.name
                                        );
                                        g.lines.push(format!(
                                            "[ZeroDPI] Автоприменение лучшей стратегии #1: {} ({}, hash={})...",
                                            best.name, best.success, target_id
                                        ));
                                        Some(Ok((best, target_id)))
                                    }
                                    Err(_) => Some(Err(
                                        "Некорректный идентификатор стратегии #1".to_string()
                                    )),
                                }
                            } else {
                                g.running = false;
                                g.finished = true;
                                g.success = true;
                                g.progress = 100;
                                g.status_line = if g.discovered.is_empty() {
                                    "Подбор завершён".to_string()
                                } else {
                                    "Подбор завершён · рабочих стратегий (0%) не найдено, активная не изменена"
                                        .to_string()
                                };
                                None
                            }
                        } else {
                            let mut g = st_clone.probe.lock().unwrap();
                            g.running = false;
                            g.finished = true;
                            if was_cancelled {
                                g.success = false;
                                g.cancelled = true;
                                g.progress = 0;
                            } else {
                                g.success = false;
                                g.progress = 0;
                                if !g.status_line.starts_with("Ошибка") {
                                    g.status_line = "Подбор завершился с ошибкой".to_string();
                                }
                            }
                            None
                        };

                        if let Some(target_res) = auto_apply_target {
                            match target_res {
                                Ok((best, target_id)) => {
                                    let apply_res = run_apply_strategy_cli(&dir, &target_id);
                                    if st_clone.probe_gen.load(Ordering::SeqCst) != my_gen {
                                        return;
                                    }
                                    let cancelled_now =
                                        st_clone.probe_cancel.load(Ordering::SeqCst);
                                    let mut g = st_clone.probe.lock().unwrap();
                                    g.running = false;
                                    g.finished = true;
                                    if cancelled_now {
                                        g.success = false;
                                        g.cancelled = true;
                                        g.progress = 0;
                                        g.auto_applied = false;
                                        g.auto_apply_error = None;
                                    } else {
                                        g.success = true;
                                        g.progress = 100;
                                        match apply_res {
                                            Ok(()) => {
                                                g.auto_applied = true;
                                                g.applied_strategy = Some(best.name.clone());
                                                g.applied_hash = Some(best.hash.clone());
                                                g.auto_apply_error = None;
                                                g.status_line = format!(
                                                    "Автоматически применена #1: {} ({})",
                                                    best.name, best.success
                                                );
                                                g.lines.push(format!(
                                                    "[ZeroDPI] Готово: лучшая стратегия {} применена автоматически.",
                                                    best.name
                                                ));
                                                if let Some(ref log) = st_clone.audit {
                                                    log.info(
                                                        "probe",
                                                        &format!(
                                                            "probe_auto_applied gen={my_gen} strategy={} hash={}",
                                                            best.name, best.hash
                                                        ),
                                                    );
                                                }
                                            }
                                            Err(err_msg) => {
                                                g.auto_applied = false;
                                                g.auto_apply_error = Some(err_msg.clone());
                                                g.status_line = format!(
                                                    "Подбор завершён, не удалось применить #1: {}",
                                                    best.name
                                                );
                                                g.lines.push(format!(
                                                    "[ZeroDPI] Предупреждение: не удалось автоматически применить стратегию #1: {err_msg}"
                                                ));
                                                if let Some(ref log) = st_clone.audit {
                                                    log.warn(
                                                        "probe",
                                                        &format!(
                                                            "probe_auto_apply_failed gen={my_gen} strategy={} err={err_msg}",
                                                            best.name
                                                        ),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(bad_id_err) => {
                                    let mut g = st_clone.probe.lock().unwrap();
                                    g.running = false;
                                    g.finished = true;
                                    g.success = true;
                                    g.progress = 100;
                                    g.auto_applied = false;
                                    g.auto_apply_error = Some(bad_id_err);
                                    g.status_line = "Подбор завершён".to_string();
                                }
                            }
                        } else {
                            restore_cached_discovered_if_empty(&st_clone, &dir, my_gen);
                        }
                    }
                    Err(e) => {
                        st_clone.probe_pid.store(0, Ordering::SeqCst);
                        if st_clone.probe_gen.load(Ordering::SeqCst) != my_gen {
                            return;
                        }
                        {
                            let mut g = st_clone.probe.lock().unwrap();
                            g.running = false;
                            g.finished = true;
                            g.success = false;
                            g.cancelled = false;
                            g.progress = 0;
                            g.status_line = format!("Ошибка запуска zerodpi.exe: {e}");
                            g.lines.push(format!("Ошибка запуска zerodpi.exe: {e}"));
                        }
                        restore_cached_discovered_if_empty(&st_clone, &dir, my_gen);
                    }
                }
            });
            write_json(stream, 200, &serde_json::json!({ "ok": true })).await?;
        }
        ("GET", "/api/probe/status") => {
            let snap = state.probe.lock().unwrap().clone();
            write_json(stream, 200, &snap).await?;
        }
        ("POST", "/api/probe/stop") => {
            state.probe_cancel.store(true, Ordering::SeqCst);
            let stop_gen = state.probe_gen.fetch_add(1, Ordering::SeqCst) + 1;
            let pid = state.probe_pid.swap(0, Ordering::SeqCst);
            if pid != 0 {
                let _ = tokio::task::spawn_blocking(move || terminate_process_by_pid(pid)).await;
            }
            let need_restore = {
                let mut g = state.probe.lock().unwrap();
                g.running = false;
                g.finished = true;
                g.success = false;
                g.cancelled = true;
                g.auto_applied = false;
                g.auto_apply_error = None;
                g.progress = 0;
                g.status_line = "Подбор остановлен пользователем".to_string();
                if pid != 0 {
                    g.lines.push(
                        "[ZeroDPI] Подбор остановлен пользователем. Если служба ZeroDPI была на паузе, сторож восстановит её автоматически."
                            .to_string(),
                    );
                }
                g.discovered.is_empty()
            };
            if need_restore {
                let st_c = Arc::clone(state);
                let dir_c = state.zapret_dir.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    restore_cached_discovered_if_empty(&st_c, &dir_c, stop_gen)
                })
                .await;
            }
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "stopped": pid != 0,
                    "message": if pid != 0 { "Подбор остановлен" } else { "Активный подбор не найден" }
                }),
            )
            .await?;
        }
        ("POST", "/api/strategy/apply") => {
            let parsed: ApplyStrategyReq = serde_json::from_slice(&req.body)?;
            let id = match validate_strategy_id(&parsed.id) {
                Ok(v) => v.to_string(),
                Err(e) => {
                    write_err(stream, 400, &e.to_string()).await?;
                    return Ok(());
                }
            };
            let dir = state.zapret_dir.clone();
            let id_cmd = id.clone();
            let res =
                tokio::task::spawn_blocking(move || run_apply_strategy_cli(&dir, &id_cmd)).await?;
            match res {
                Ok(()) => {
                    if let Some(ref log) = state.audit {
                        log.info("strategy", &format!("strategy_applied id={id}"));
                    }
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "message": format!("Стратегия {id} применена") }),
                    )
                    .await?;
                }
                Err(err_msg) => {
                    if let Some(ref log) = state.audit {
                        log.warn(
                            "strategy",
                            &format!("strategy_apply_failed id={id} err={err_msg}"),
                        );
                    }
                    write_err(stream, 500, &err_msg).await?;
                }
            }
        }
        ("GET", "/api/routes") => {
            let include_global = state.pipe_name.as_deref().is_none_or(|p| {
                p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
            });
            let split = read_hostlist(&state.zapret_dir, "list-general-user.txt", include_global);
            let direct = read_hostlist(&state.zapret_dir, "list-exclude-user.txt", include_global);
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "split": split, "direct": direct }),
            )
            .await?;
        }
        ("POST", "/api/routes/add") => {
            let parsed: AddRouteReq = serde_json::from_slice(&req.body)?;
            let raw_dom = parsed.domain.trim();
            let stripped_dom = raw_dom
                .strip_prefix("https://")
                .or_else(|| raw_dom.strip_prefix("http://"))
                .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or(rest))
                .unwrap_or(raw_dom);
            let norm = match normalize_user_domain(stripped_dom) {
                Ok(d) => d,
                Err(_) => {
                    write_err(
                        stream,
                        400,
                        "Введите только домен (например example.com), без пути и пробелов",
                    )
                    .await?;
                    return Ok(());
                }
            };
            let list_file = match parsed.lane.as_str() {
                "split" => {
                    if is_protected_bank_or_gov_domain(&norm) {
                        write_err(
                            stream,
                            400,
                            "Банк/Гос LOCK: защищённый домен нельзя направлять в обход DPI",
                        )
                        .await?;
                        return Ok(());
                    }
                    "list-general-user.txt"
                }
                "direct" => "list-exclude-user.txt",
                _ => {
                    write_err(stream, 400, "unsupported lane (use split or direct)").await?;
                    return Ok(());
                }
            };
            let dir = state.zapret_dir.clone();
            let pipe = state.pipe_name.clone();
            let out = tokio::task::spawn_blocking(move || {
                append_domain_and_reload(&dir, list_file, &norm, pipe.as_deref())
            })
            .await??;
            write_json(stream, 200, &out).await?;
        }
        ("POST", "/api/routes/remove") => {
            let parsed: RemoveRouteReq = serde_json::from_slice(&req.body)?;
            let norm = match normalize_user_domain(&parsed.domain) {
                Ok(d) => d,
                Err(_) => {
                    write_err(stream, 400, "Некорректный домен для удаления").await?;
                    return Ok(());
                }
            };
            let list_file = match parsed.lane.as_str() {
                "split" => "list-general-user.txt",
                "direct" => "list-exclude-user.txt",
                _ => {
                    write_err(stream, 400, "unsupported lane (use split or direct)").await?;
                    return Ok(());
                }
            };
            let dir = state.zapret_dir.clone();
            let pipe = state.pipe_name.clone();
            let out = tokio::task::spawn_blocking(move || {
                remove_domain_and_reload(&dir, list_file, &norm, pipe.as_deref())
            })
            .await??;
            write_json(stream, 200, &out).await?;
        }
        ("GET", "/api/routes/vpn") => {
            let cfg_path = state.zapret_dir.join("config.yaml");
            let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
            write_json(stream, 200, &build_vpn_status_json(&cfg, state)).await?;
        }
        ("POST", "/api/routes/vpn") => {
            let parsed: SaveVpnReq = serde_json::from_slice(&req.body)?;
            let trimmed = parsed.vpn_uri.trim();
            let cfg_path = state.zapret_dir.join("config.yaml");
            if trimmed.is_empty() {
                patch_yaml_section_key(&cfg_path, "routing", "personal_vpn_uri", "null")?;
                patch_yaml_section_key(
                    &cfg_path,
                    "routing",
                    "personal_vpn_subscription_url",
                    "null",
                )?;
                patch_yaml_section_key(&cfg_path, "routing", "personal_vpn_node_name", "null")?;
                *state.subscription_nodes.lock().unwrap() = Vec::new();
                *state.subscription_title.lock().unwrap() = None;
                state.subscription_pings.lock().unwrap().clear();
                let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
                write_json(stream, 200, &build_vpn_status_json(&cfg, state)).await?;
                return Ok(());
            }
            let profile = match PersonalVpnProfile::parse(trimmed) {
                Ok(p) => p,
                Err(_) => {
                    write_err(
                        stream,
                        400,
                        "Некорректный формат VPN-ключа или подписки. Поддерживаются: https://, vless://, trojan://, hy2://, ss://, socks5://, wg://",
                    )
                    .await?;
                    return Ok(());
                }
            };
            match profile {
                PersonalVpnProfile::Subscription(sub) => {
                    let resolved = match resolve_subscription_url(&sub.url).await {
                        Ok(r) => r,
                        Err(e) => {
                            write_err(stream, 400, &format!("Не удалось загрузить подписку: {e}"))
                                .await?;
                            return Ok(());
                        }
                    };
                    let nodes: Vec<SubscriptionNode> =
                        resolved.nodes.into_iter().map(|(n, _)| n).collect();
                    let first = &nodes[0];
                    patch_yaml_section_key(
                        &cfg_path,
                        "routing",
                        "personal_vpn_subscription_url",
                        &serde_json::to_string(&sub.url)?,
                    )?;
                    patch_yaml_section_key(
                        &cfg_path,
                        "routing",
                        "personal_vpn_uri",
                        &serde_json::to_string(&first.uri)?,
                    )?;
                    patch_yaml_section_key(
                        &cfg_path,
                        "routing",
                        "personal_vpn_node_name",
                        &serde_json::to_string(&first.name)?,
                    )?;
                    *state.subscription_nodes.lock().unwrap() = nodes;
                    *state.subscription_title.lock().unwrap() = resolved.title;
                    state.subscription_pings.lock().unwrap().clear();
                }
                _ => {
                    let yaml_quoted = serde_json::to_string(trimmed)?;
                    patch_yaml_section_key(&cfg_path, "routing", "personal_vpn_uri", &yaml_quoted)?;
                    patch_yaml_section_key(
                        &cfg_path,
                        "routing",
                        "personal_vpn_subscription_url",
                        "null",
                    )?;
                    patch_yaml_section_key(&cfg_path, "routing", "personal_vpn_node_name", "null")?;
                    *state.subscription_nodes.lock().unwrap() = Vec::new();
                    *state.subscription_title.lock().unwrap() = None;
                    state.subscription_pings.lock().unwrap().clear();
                }
            }
            let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
            write_json(stream, 200, &build_vpn_status_json(&cfg, state)).await?;
        }
        ("POST", "/api/routes/vpn/refresh") => {
            let cfg_path = state.zapret_dir.join("config.yaml");
            let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
            let Some(sub_url) = cfg
                .routing
                .personal_vpn_subscription_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
            else {
                write_err(stream, 400, "Ссылка подписки не настроена").await?;
                return Ok(());
            };
            let resolved = match resolve_subscription_url(&sub_url).await {
                Ok(r) => r,
                Err(e) => {
                    write_err(stream, 502, &format!("Ошибка обновления подписки: {e}")).await?;
                    return Ok(());
                }
            };
            let nodes: Vec<SubscriptionNode> = resolved.nodes.into_iter().map(|(n, _)| n).collect();
            let prev_name = cfg.routing.personal_vpn_node_name.as_deref().unwrap_or("");
            let chosen = nodes
                .iter()
                .find(|n| !prev_name.is_empty() && n.name == prev_name)
                .unwrap_or(&nodes[0]);
            patch_yaml_section_key(
                &cfg_path,
                "routing",
                "personal_vpn_uri",
                &serde_json::to_string(&chosen.uri)?,
            )?;
            patch_yaml_section_key(
                &cfg_path,
                "routing",
                "personal_vpn_node_name",
                &serde_json::to_string(&chosen.name)?,
            )?;
            *state.subscription_nodes.lock().unwrap() = nodes;
            *state.subscription_title.lock().unwrap() = resolved.title;
            state.subscription_pings.lock().unwrap().clear();
            let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
            write_json(stream, 200, &build_vpn_status_json(&cfg, state)).await?;
        }
        ("POST", "/api/routes/vpn/ping") => {
            let nodes_snapshot = { state.subscription_nodes.lock().unwrap().clone() };
            if nodes_snapshot.is_empty() {
                write_err(stream, 400, "Нет узлов для пинга — нажмите «Обновить»").await?;
                return Ok(());
            }
            let endpoints: Vec<(String, u16)> = nodes_snapshot
                .iter()
                .map(|n| {
                    PersonalVpnProfile::parse(&n.uri)
                        .map(|p| {
                            let (h, port) = p.endpoint();
                            (h.to_string(), port)
                        })
                        .unwrap_or_default()
                })
                .collect();
            let results = ping_vpn_endpoints_dedup(&endpoints, Duration::from_millis(2500)).await;
            {
                let cur_len = state.subscription_nodes.lock().unwrap().len();
                let mut pings = state.subscription_pings.lock().unwrap();
                pings.clear();
                for (idx, rtt) in results.into_iter().enumerate() {
                    if idx < cur_len {
                        pings.insert(idx, rtt);
                    }
                }
            }
            let cfg_path = state.zapret_dir.join("config.yaml");
            let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
            write_json(stream, 200, &build_vpn_status_json(&cfg, state)).await?;
        }
        ("POST", "/api/routes/vpn/select") => {
            let parsed: SelectVpnNodeReq = serde_json::from_slice(&req.body)?;
            let cfg_path = state.zapret_dir.join("config.yaml");
            let chosen = {
                let guard = state.subscription_nodes.lock().unwrap();
                guard.get(parsed.index).cloned()
            };
            let Some(node) = chosen else {
                write_err(stream, 400, "Узел не найден — нажмите «Обновить подписку»").await?;
                return Ok(());
            };
            patch_yaml_section_key(
                &cfg_path,
                "routing",
                "personal_vpn_uri",
                &serde_json::to_string(&node.uri)?,
            )?;
            patch_yaml_section_key(
                &cfg_path,
                "routing",
                "personal_vpn_node_name",
                &serde_json::to_string(&node.name)?,
            )?;
            let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
            write_json(stream, 200, &build_vpn_status_json(&cfg, state)).await?;
        }
        ("POST", "/api/routes/export-singbox") => {
            let dir = state.zapret_dir.clone();
            let include_global = state.pipe_name.as_deref().is_none_or(|p| {
                p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
            });
            let res = tokio::task::spawn_blocking(move || {
                build_singbox_export_json(&dir, include_global)
            })
            .await?;
            match res {
                Ok(output) => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "output": output }),
                    )
                    .await?;
                }
                Err(err) => {
                    write_err(stream, 400, &format!("Ошибка экспорта sing-box: {err}")).await?;
                }
            }
        }
        ("GET", "/api/tgws/status") => {
            let pipe = state.pipe_name.clone();
            let svc_resp =
                tokio::task::spawn_blocking(move || query_service_tg_proxy_status(pipe.as_deref()))
                    .await?;

            if let Some(IpcResponse::TgProxyStatus {
                enabled,
                running,
                port_busy,
                addr: svc_addr,
                relay_url,
                active_connections,
                tg_ws_tunneled,
                mtproto_tunneled,
                ws_errors,
                dc_stats,
                last_error,
            }) = svc_resp
            {
                let addr: SocketAddr = svc_addr.parse().unwrap_or_else(|_| {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT)
                });
                let saved_relay = relay_url.or_else(|| load_saved_tg_relay_url(&state.zapret_dir));
                let external = if running {
                    false
                } else {
                    port_busy
                        || tokio::task::spawn_blocking(|| probe_tcp_loopback(DEFAULT_TG_PROXY_PORT))
                            .await?
                };
                let listening = running || external;
                let secret = DEFAULT_LOCAL_MTPROTO_SECRET_HEX;
                let (mtproto_link, mtproto_https) = build_tg_mtproto_links(addr, secret);
                let (socks_link, _) = build_tg_socks_links(addr);
                let dc24_healthy = dc_stats
                    .iter()
                    .filter(|d| d.dc == 2 || d.dc == 4)
                    .map(|d| d.ok)
                    .sum::<u64>()
                    > 0;
                write_json(
                    stream,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "listening": listening,
                        "managed": running,
                        "managed_by_service": true,
                        "enabled_saved": enabled,
                        "external": external,
                        "addr": addr.to_string(),
                        "relay_url": saved_relay,
                        "mtproto_link": mtproto_link,
                        "mtproto_https": mtproto_https,
                        "socks_link": socks_link,
                        "secret": secret,
                        "tg_ws_tunneled": tg_ws_tunneled,
                        "mtproto_tunneled": mtproto_tunneled,
                        "active_connections": active_connections,
                        "ws_errors": ws_errors,
                        "dc_stats": dc_stats,
                        "dc24_healthy": dc24_healthy,
                        "last_error": last_error,
                    }),
                )
                .await?;
                return Ok(());
            }

            let (managed, addr, secret, active_relay, snap, dc_stats, last_error) = {
                let guard = state.tgws.lock().unwrap();
                if let Some(ref h) = *guard {
                    (
                        true,
                        h.bind_addr,
                        h.secret_hex.clone(),
                        h.relay_url.clone(),
                        Some(h.stats.snapshot()),
                        Some(h.stats.dc_snapshot()),
                        h.stats.last_error(),
                    )
                } else {
                    (
                        false,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT),
                        DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string(),
                        None,
                        None,
                        None,
                        None,
                    )
                }
            };
            let saved_relay = if managed {
                active_relay
            } else {
                load_saved_tg_relay_url(&state.zapret_dir)
            };
            let enabled_saved = load_saved_tg_proxy_enabled(&state.zapret_dir);
            let external = if managed {
                false
            } else {
                tokio::task::spawn_blocking(|| probe_tcp_loopback(DEFAULT_TG_PROXY_PORT)).await?
            };
            let listening = managed || external;
            let (mtproto_link, mtproto_https) = build_tg_mtproto_links(addr, &secret);
            let (socks_link, _) = build_tg_socks_links(addr);
            let dc_stats =
                dc_stats.unwrap_or_else(|| zerodpi_tgproxy::TgProxyStats::default().dc_snapshot());
            let dc24_healthy = dc_stats
                .iter()
                .filter(|d| d.dc == 2 || d.dc == 4)
                .map(|d| d.ok)
                .sum::<u64>()
                > 0;
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "listening": listening,
                    "managed": managed,
                    "managed_by_service": false,
                    "enabled_saved": enabled_saved,
                    "external": external,
                    "addr": addr.to_string(),
                    "relay_url": saved_relay,
                    "mtproto_link": mtproto_link,
                    "mtproto_https": mtproto_https,
                    "socks_link": socks_link,
                    "secret": secret,
                    "tg_ws_tunneled": snap.map_or(0, |s| s.tg_ws_tunneled),
                    "mtproto_tunneled": snap.map_or(0, |s| s.mtproto_tunneled),
                    "active_connections": snap.map_or(0, |s| s.active_connections),
                    "ws_errors": snap.map_or(0, |s| s.ws_errors),
                    "dc_stats": dc_stats,
                    "dc24_healthy": dc24_healthy,
                    "last_error": last_error,
                }),
            )
            .await?;
        }
        ("POST", "/api/tgws/start") => {
            #[derive(Deserialize, Default)]
            struct TgWsStartReq {
                relay_url: Option<String>,
            }
            let start_req: TgWsStartReq = serde_json::from_slice(&req.body).unwrap_or_default();
            let update_relay = start_req.relay_url.is_some();
            let relay_url = match start_req.relay_url {
                Some(raw) => match validate_tg_relay_url(&raw) {
                    Ok(v) => {
                        let cfg_path = state.zapret_dir.join("config.yaml");
                        let yaml_val = match &v {
                            Some(u) => serde_json::to_string(u)?,
                            None => "null".to_string(),
                        };
                        patch_yaml_section_key(&cfg_path, "routing", "tg_relay_url", &yaml_val)?;
                        v
                    }
                    Err(msg) => {
                        write_err(stream, 400, &msg).await?;
                        return Ok(());
                    }
                },
                None => load_saved_tg_relay_url(&state.zapret_dir),
            };
            persist_user_tg_proxy_enabled(&state.zapret_dir, true);

            if stop_local_tgws(state) {
                tokio::time::sleep(Duration::from_millis(60)).await;
            }

            let pipe = state.pipe_name.clone();
            let relay_for_ipc = if update_relay {
                relay_url.clone()
            } else {
                load_saved_tg_relay_url(&state.zapret_dir)
            };
            let ipc_req = IpcRequest::SetTgProxy {
                enabled: true,
                update_relay: update_relay || relay_for_ipc.is_some(),
                relay_url: relay_for_ipc,
            };
            let ipc_res = tokio::task::spawn_blocking(move || {
                send_ipc_request(pipe.as_deref(), &ipc_req, Duration::from_secs(3))
            })
            .await?;

            match ipc_res {
                Ok(IpcResponse::TgProxyStatus {
                    running: true,
                    addr,
                    ..
                }) => {
                    let parsed_addr: SocketAddr = addr.parse().unwrap_or_else(|_| {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT)
                    });
                    let (mtproto_link, _) =
                        build_tg_mtproto_links(parsed_addr, DEFAULT_LOCAL_MTPROTO_SECRET_HEX);
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "external": false,
                            "managed_by_service": true,
                            "message": format!("TG MTProto/WS-Proxy запущен в фоне на {addr} (автозапуск после перезагрузки включён)"),
                            "mtproto_link": mtproto_link
                        }),
                    )
                    .await?;
                    return Ok(());
                }
                Ok(IpcResponse::TgProxyStatus {
                    running: false,
                    port_busy: true,
                    last_error,
                    ..
                }) => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "external": true,
                            "managed_by_service": true,
                            "message": format!("Порт {DEFAULT_TG_PROXY_PORT} уже занят другим процессом ({})", last_error.unwrap_or_default())
                        }),
                    )
                    .await?;
                    return Ok(());
                }
                Ok(IpcResponse::TgProxyStatus {
                    running: false,
                    last_error,
                    ..
                }) => {
                    write_err(
                        stream,
                        500,
                        &format!(
                            "Не удалось запустить фоновый прокси: {}",
                            last_error.unwrap_or_else(|| "неизвестная ошибка".to_string())
                        ),
                    )
                    .await?;
                    return Ok(());
                }
                Ok(IpcResponse::Error { message }) if !message.contains("unknown variant") => {
                    write_err(stream, 502, &message).await?;
                    return Ok(());
                }
                _ => {}
            }

            let req_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT);
            let listener = match TcpListener::bind(req_addr).await {
                Ok(l) => l,
                Err(e) if probe_tcp_loopback(DEFAULT_TG_PROXY_PORT) => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "external": true,
                            "managed_by_service": false,
                            "message": format!("Порт {DEFAULT_TG_PROXY_PORT} уже занят другим процессом ({e})")
                        }),
                    )
                    .await?;
                    return Ok(());
                }
                Err(e) => {
                    write_err(
                        stream,
                        500,
                        &format!("Не удалось открыть 127.0.0.1:{DEFAULT_TG_PROXY_PORT}: {e}"),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let (handle, actual_addr, secret_hex) = spawn_tgws_listener(state, listener, relay_url);
            *state.tgws.lock().unwrap() = Some(handle);
            let (mtproto_link, _) = build_tg_mtproto_links(actual_addr, &secret_hex);
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "external": false,
                    "managed_by_service": false,
                    "message": format!("TG MTProto/WS-Proxy запущен в окне на {actual_addr}"),
                    "mtproto_link": mtproto_link
                }),
            )
            .await?;
        }
        ("POST", "/api/tgws/stop") => {
            persist_user_tg_proxy_enabled(&state.zapret_dir, false);
            let stopped_local = stop_local_tgws(state);
            if stopped_local {
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            let pipe = state.pipe_name.clone();
            let ipc_res = tokio::task::spawn_blocking(move || {
                send_ipc_request(
                    pipe.as_deref(),
                    &IpcRequest::SetTgProxy {
                        enabled: false,
                        update_relay: false,
                        relay_url: None,
                    },
                    Duration::from_secs(3),
                )
            })
            .await?;

            if matches!(ipc_res, Ok(IpcResponse::TgProxyStatus { .. })) {
                write_json(
                    stream,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "message": "TG WS-Proxy остановлен (автозапуск отключён)"
                    }),
                )
                .await?;
            } else if stopped_local {
                write_json(
                    stream,
                    200,
                    &serde_json::json!({ "ok": true, "message": "TG WS-Proxy остановлен" }),
                )
                .await?;
            } else {
                write_json(
                    stream,
                    200,
                    &serde_json::json!({ "ok": true, "message": "TG WS-Proxy уже выключен" }),
                )
                .await?;
            }
        }
        ("POST", "/api/tgws/open-telegram") => {
            persist_user_tg_proxy_enabled(&state.zapret_dir, true);
            let pipe = state.pipe_name.clone();
            let svc_status =
                tokio::task::spawn_blocking(move || query_service_tg_proxy_status(pipe.as_deref()))
                    .await?;

            let (addr, secret_hex) = match svc_status {
                Some(IpcResponse::TgProxyStatus {
                    running: true,
                    addr,
                    ..
                }) => {
                    let parsed_addr: SocketAddr = addr.parse().unwrap_or_else(|_| {
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT)
                    });
                    (parsed_addr, DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string())
                }
                Some(IpcResponse::TgProxyStatus { running: false, .. }) => {
                    if stop_local_tgws(state) {
                        tokio::time::sleep(Duration::from_millis(60)).await;
                    }
                    let pipe2 = state.pipe_name.clone();
                    let relay = load_saved_tg_relay_url(&state.zapret_dir);
                    let start_resp = tokio::task::spawn_blocking(move || {
                        send_ipc_request(
                            pipe2.as_deref(),
                            &IpcRequest::SetTgProxy {
                                enabled: true,
                                update_relay: relay.is_some(),
                                relay_url: relay,
                            },
                            Duration::from_secs(3),
                        )
                    })
                    .await?;
                    match start_resp {
                        Ok(IpcResponse::TgProxyStatus {
                            running: true,
                            addr,
                            ..
                        }) => {
                            let parsed_addr: SocketAddr = addr.parse().unwrap_or_else(|_| {
                                SocketAddr::new(
                                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                                    DEFAULT_TG_PROXY_PORT,
                                )
                            });
                            (parsed_addr, DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string())
                        }
                        Ok(IpcResponse::TgProxyStatus {
                            port_busy: true, ..
                        }) => {
                            write_err(
                                stream,
                                409,
                                &format!(
                                    "Порт 127.0.0.1:{DEFAULT_TG_PROXY_PORT} занят другим процессом — ссылка встроенного прокси недоступна"
                                ),
                            )
                            .await?;
                            return Ok(());
                        }
                        Ok(IpcResponse::TgProxyStatus { last_error, .. }) => {
                            write_err(
                                stream,
                                500,
                                &format!(
                                    "Не удалось запустить 127.0.0.1:{DEFAULT_TG_PROXY_PORT}: {}",
                                    last_error.unwrap_or_else(|| "неизвестная ошибка".to_string())
                                ),
                            )
                            .await?;
                            return Ok(());
                        }
                        Ok(IpcResponse::Error { message }) => {
                            write_err(stream, 502, &message).await?;
                            return Ok(());
                        }
                        Err(e) => {
                            write_err(stream, 502, &format_pipe_error_ru(&e)).await?;
                            return Ok(());
                        }
                        _ => {
                            write_err(stream, 502, "Неожиданный ответ службы ZeroDPI").await?;
                            return Ok(());
                        }
                    }
                }
                _ => {
                    let existing = {
                        let guard = state.tgws.lock().unwrap();
                        guard.as_ref().map(|h| (h.bind_addr, h.secret_hex.clone()))
                    };
                    if let Some((a, s)) = existing {
                        (a, s)
                    } else {
                        let req_addr =
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_TG_PROXY_PORT);
                        match TcpListener::bind(req_addr).await {
                            Ok(listener) => {
                                let relay_url = load_saved_tg_relay_url(&state.zapret_dir);
                                let (handle, actual_addr, secret_hex) =
                                    spawn_tgws_listener(state, listener, relay_url);
                                *state.tgws.lock().unwrap() = Some(handle);
                                (actual_addr, secret_hex)
                            }
                            Err(e) if probe_tcp_loopback(DEFAULT_TG_PROXY_PORT) => {
                                write_err(
                                    stream,
                                    409,
                                    &format!(
                                        "Порт 127.0.0.1:{DEFAULT_TG_PROXY_PORT} занят другим процессом ({e}) — ссылка встроенного прокси недоступна"
                                    ),
                                )
                                .await?;
                                return Ok(());
                            }
                            Err(e) => {
                                write_err(
                                    stream,
                                    500,
                                    &format!(
                                        "Не удалось открыть 127.0.0.1:{DEFAULT_TG_PROXY_PORT}: {e}"
                                    ),
                                )
                                .await?;
                                return Ok(());
                            }
                        }
                    }
                }
            };
            let (mtproto_link, _) = build_tg_mtproto_links(addr, &secret_hex);
            let link_clone = mtproto_link.clone();
            let launched =
                tokio::task::spawn_blocking(move || open_uri_via_shell_execute(&link_clone))
                    .await
                    .unwrap_or(false);
            let msg = if launched {
                format!("Открыт Telegram (MTProto): {mtproto_link}")
            } else {
                "Клиент Telegram не обнаружен в системе — используйте скопированную ссылку вручную."
                    .to_string()
            };
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "launched": launched,
                    "mtproto_link": mtproto_link,
                    "message": msg,
                }),
            )
            .await?;
        }
        ("POST", "/api/tgws/config") => {
            #[derive(Deserialize)]
            struct TgWsConfigReq {
                relay_url: String,
            }
            let parsed: TgWsConfigReq = serde_json::from_slice(&req.body)?;
            let relay_url = match validate_tg_relay_url(&parsed.relay_url) {
                Ok(v) => v,
                Err(msg) => {
                    write_err(stream, 400, &msg).await?;
                    return Ok(());
                }
            };
            let cfg_path = state.zapret_dir.join("config.yaml");
            let yaml_val = match &relay_url {
                Some(u) => serde_json::to_string(u)?,
                None => "null".to_string(),
            };
            patch_yaml_section_key(&cfg_path, "routing", "tg_relay_url", &yaml_val)?;

            let pipe = state.pipe_name.clone();
            let svc_status =
                tokio::task::spawn_blocking(move || query_service_tg_proxy_status(pipe.as_deref()))
                    .await?;

            let restarted = if let Some(IpcResponse::TgProxyStatus {
                enabled,
                running: was_running,
                ..
            }) = svc_status
            {
                let pipe2 = state.pipe_name.clone();
                let relay_for_ipc = relay_url.clone();
                let res = tokio::task::spawn_blocking(move || {
                    send_ipc_request(
                        pipe2.as_deref(),
                        &IpcRequest::SetTgProxy {
                            enabled,
                            update_relay: true,
                            relay_url: relay_for_ipc,
                        },
                        Duration::from_secs(3),
                    )
                })
                .await?;
                match res {
                    Ok(IpcResponse::TgProxyStatus { .. }) => was_running,
                    Ok(IpcResponse::Error { message }) => {
                        write_err(stream, 502, &message).await?;
                        return Ok(());
                    }
                    Err(e) => {
                        write_err(stream, 502, &format_pipe_error_ru(&e)).await?;
                        return Ok(());
                    }
                    _ => was_running,
                }
            } else {
                let running = state.tgws.lock().unwrap().take();
                if let Some(old) = running {
                    let _ = old.shutdown_tx.send(true);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    let listener = match TcpListener::bind(old.bind_addr).await {
                        Ok(l) => l,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                            TcpListener::bind(old.bind_addr).await?
                        }
                    };
                    let (handle, _, _) = spawn_tgws_listener(state, listener, relay_url.clone());
                    *state.tgws.lock().unwrap() = Some(handle);
                    true
                } else {
                    false
                }
            };
            let msg = match (&relay_url, restarted) {
                (Some(_), true) => "WSS-релей сохранён, прокси перезапущен",
                (Some(_), false) => "WSS-релей сохранён",
                (None, true) => "WSS-релей очищен, прокси перезапущен в прямом режиме DC2/DC4",
                (None, false) => "WSS-релей очищен",
            };
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "restarted": restarted,
                    "relay_url": relay_url,
                    "message": msg,
                }),
            )
            .await?;
        }
        ("GET", "/api/tgws/probe") => {
            let relay_url = {
                let guard = state.tgws.lock().unwrap();
                guard.as_ref().and_then(|h| h.relay_url.clone())
            }
            .or_else(|| load_saved_tg_relay_url(&state.zapret_dir));
            let dcs = zerodpi_tgproxy::check_all_telegram_dcs(3500, relay_url.as_deref()).await;
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "relay_url": relay_url,
                    "dcs": dcs,
                }),
            )
            .await?;
        }
        ("GET", "/api/diag/logs") => {
            let dir = state.zapret_dir.clone();
            let include_global = state.pipe_name.as_deref().is_none_or(|p| {
                p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
            });
            let (file, lines, log_dirs) = tokio::task::spawn_blocking(move || {
                let (file, lines) = read_latest_log_lines(&dir, include_global);
                let dirs: Vec<String> = diag_log_roots_for_scope(&dir, include_global)
                    .into_iter()
                    .map(|p| p.display().to_string())
                    .collect();
                (file, lines, dirs)
            })
            .await?;
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "file": file,
                    "lines": lines,
                    "log_dirs": log_dirs
                }),
            )
            .await?;
        }
        ("GET", "/api/diag/trace") => {
            let pipe = state.pipe_name.clone();
            let ipc_res = tokio::task::spawn_blocking(move || {
                send_ipc_request(
                    pipe.as_deref(),
                    &IpcRequest::GetTraceStatus,
                    Duration::from_secs(2),
                )
            })
            .await?;
            let payload = match ipc_res {
                Ok(IpcResponse::TraceStatus {
                    enabled,
                    remaining_secs,
                    captured,
                    dropped,
                    trace_file,
                    ..
                }) => serde_json::json!({
                    "ok": true,
                    "service_online": true,
                    "enabled": enabled,
                    "remaining_secs": remaining_secs,
                    "captured": captured,
                    "dropped": dropped,
                    "trace_file": trace_file,
                    "error": serde_json::Value::Null,
                }),
                Ok(IpcResponse::Error { message }) => {
                    let mapped = map_ipc_trace_error(&message);
                    let unsupported = message.contains("invalid IPC request")
                        || message.contains("unknown variant");
                    serde_json::json!({
                        "ok": true,
                        "service_online": !unsupported,
                        "enabled": false,
                        "remaining_secs": 0,
                        "captured": 0,
                        "dropped": 0,
                        "trace_file": serde_json::Value::Null,
                        "error": mapped,
                    })
                }
                Ok(_) => serde_json::json!({
                    "ok": true,
                    "service_online": true,
                    "enabled": false,
                    "remaining_secs": 0,
                    "captured": 0,
                    "dropped": 0,
                    "trace_file": serde_json::Value::Null,
                    "error": "неожиданный ответ службы",
                }),
                Err(e) => {
                    let raw = format!("{e:#}");
                    let msg = if is_pipe_offline_error(&e) {
                        format_pipe_error_ru(&e)
                    } else {
                        map_ipc_trace_error(&raw)
                    };
                    serde_json::json!({
                        "ok": true,
                        "service_online": false,
                        "enabled": false,
                        "remaining_secs": 0,
                        "captured": 0,
                        "dropped": 0,
                        "trace_file": serde_json::Value::Null,
                        "error": msg,
                    })
                }
            };
            write_json(stream, 200, &payload).await?;
        }
        ("POST", "/api/diag/trace") => {
            #[derive(Deserialize)]
            struct SetTraceReq {
                enabled: bool,
                #[serde(default)]
                duration_secs: u32,
            }
            let parsed: SetTraceReq = serde_json::from_slice(&req.body)?;
            let pipe = state.pipe_name.clone();
            let enabled = parsed.enabled;
            let duration_secs = parsed.duration_secs;
            let ipc_res = tokio::task::spawn_blocking(move || {
                send_ipc_request(
                    pipe.as_deref(),
                    &IpcRequest::SetTrace {
                        enabled,
                        duration_secs,
                    },
                    Duration::from_secs(3),
                )
            })
            .await?;
            match ipc_res {
                Ok(IpcResponse::TraceStatus {
                    enabled,
                    remaining_secs,
                    captured,
                    dropped,
                    trace_file,
                    tail,
                }) => {
                    if let Some(ref log) = state.audit {
                        log.info(
                            "diag",
                            &format!(
                                "trace_ipc_set enabled={enabled} remaining={remaining_secs} captured={captured} dropped={dropped}"
                            ),
                        );
                    }
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "enabled": enabled,
                            "remaining_secs": remaining_secs,
                            "captured": captured,
                            "dropped": dropped,
                            "trace_file": trace_file,
                            "tail": tail,
                        }),
                    )
                    .await?;
                }
                Ok(IpcResponse::Error { message }) => {
                    write_err(stream, 502, &map_ipc_trace_error(&message)).await?;
                }
                Ok(_) => {
                    write_err(stream, 502, "Неожиданный ответ службы на SetTrace").await?;
                }
                Err(e) => {
                    let raw = format!("{e:#}");
                    let msg = if is_pipe_offline_error(&e) {
                        format!("Служба ZeroDPI не запущена ({})", format_pipe_error_ru(&e))
                    } else {
                        map_ipc_trace_error(&raw)
                    };
                    write_err(stream, 502, &msg).await?;
                }
            }
        }
        ("POST", "/api/diag/export") => {
            let local_tgws_summary = {
                let guard = state.tgws.lock().unwrap();
                guard.as_ref().map(|h| {
                    let s = h.stats.snapshot();
                    let relay = h
                        .relay_url
                        .as_deref()
                        .map(redact_sensitive_text)
                        .unwrap_or_else(|| "none".to_string());
                    let last_err = h
                        .stats
                        .last_error()
                        .map(|e| redact_sensitive_text(&e))
                        .unwrap_or_else(|| "none".to_string());
                    let dc_json = serde_json::to_string_pretty(&h.stats.dc_snapshot())
                        .unwrap_or_else(|_| "[]".to_string());
                    format!(
                        "source=gui bind={} relay={} active={} tg_ws_tunneled={} mtproto_tunneled={} ws_errors={} last_error={}\ndc_stats={dc_json}",
                        h.bind_addr,
                        relay,
                        s.active_connections,
                        s.tg_ws_tunneled,
                        s.mtproto_tunneled,
                        s.ws_errors,
                        last_err
                    )
                })
            };
            let dir = state.zapret_dir.clone();
            let pipe = state.pipe_name.clone();
            let include_global = pipe.as_deref().is_none_or(|p| {
                p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
            });
            let (report_text, trace_lines) = tokio::task::spawn_blocking(move || {
                let tgws_summary = local_tgws_summary.or_else(|| {
                    match query_service_tg_proxy_status(pipe.as_deref()) {
                        Some(IpcResponse::TgProxyStatus {
                            enabled,
                            running,
                            port_busy,
                            addr,
                            relay_url,
                            active_connections,
                            tg_ws_tunneled,
                            mtproto_tunneled,
                            ws_errors,
                            dc_stats,
                            last_error,
                        }) => {
                            let relay = relay_url
                                .as_deref()
                                .map(redact_sensitive_text)
                                .unwrap_or_else(|| "none".to_string());
                            let last_err = last_error
                                .as_deref()
                                .map(redact_sensitive_text)
                                .unwrap_or_else(|| "none".to_string());
                            let dc_json = serde_json::to_string_pretty(&dc_stats)
                                .unwrap_or_else(|_| "[]".to_string());
                            Some(format!(
                                "source=service enabled={enabled} running={running} port_busy={port_busy} bind={addr} relay={relay} active={active_connections} tg_ws_tunneled={tg_ws_tunneled} mtproto_tunneled={mtproto_tunneled} ws_errors={ws_errors} last_error={last_err}\ndc_stats={dc_json}"
                            ))
                        }
                        _ => None,
                    }
                });
                build_diagnostic_report_text(&dir, pipe.as_deref(), include_global, tgws_summary)
            })
            .await?;

            let filename = format!(
                "zerodpi-diag-{}.txt",
                chrono::Utc::now().format("%Y%m%d-%H%M%S")
            );
            let dir_for_save = state.zapret_dir.clone();
            let filename_c = filename.clone();
            let bytes = report_text.into_bytes();
            let size_bytes = bytes.len();
            let saved_path = tokio::task::spawn_blocking(move || -> Result<PathBuf> {
                let out_dir = resolve_diag_export_dir(&dir_for_save);
                fs::create_dir_all(&out_dir)?;
                let target = out_dir.join(&filename_c);
                atomic_write(&target, &bytes)?;
                Ok(target)
            })
            .await??;

            if let Some(ref log) = state.audit {
                log.info(
                    "diag",
                    &format!(
                        "diag_exported file={filename} bytes={size_bytes} trace_lines={trace_lines}"
                    ),
                );
            }
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "filename": filename,
                    "saved_path": saved_path.display().to_string(),
                    "size_bytes": size_bytes,
                    "trace_lines": trace_lines,
                }),
            )
            .await?;
        }
        ("GET", "/api/diag/download") => {
            let file_param = query_param(&req.query, "file").unwrap_or("");
            let Some(valid_name) = validate_diag_filename(file_param) else {
                write_err(stream, 400, "Некорректное имя файла отчёта").await?;
                return Ok(());
            };
            let path = resolve_diag_export_dir(&state.zapret_dir).join(valid_name);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    write_err(stream, 404, "Файл отчёта не найден").await?;
                    return Ok(());
                }
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                write_err(stream, 403, "Недопустимый тип файла отчёта").await?;
                return Ok(());
            }
            let bytes = fs::read(&path)?;
            write_text_download_response(stream, valid_name, &bytes).await?;
        }
        ("POST", "/api/diag/open-logs") => {
            #[derive(Deserialize, Default)]
            struct OpenLogsReq {
                filename: Option<String>,
            }
            let parsed: OpenLogsReq = serde_json::from_slice(&req.body).unwrap_or_default();
            let export_dir = resolve_diag_export_dir(&state.zapret_dir);
            let select_file = parsed
                .filename
                .as_deref()
                .and_then(validate_diag_filename)
                .map(|name| export_dir.join(name))
                .filter(|p| p.is_file());
            let open_target = if export_dir.is_dir() {
                export_dir.clone()
            } else {
                diag_log_roots(&state.zapret_dir)
                    .into_iter()
                    .find(|d| d.is_dir())
                    .unwrap_or_else(|| state.zapret_dir.clone())
            };
            #[cfg(windows)]
            {
                if let Some(ref fpath) = select_file {
                    let arg = format!("/select,{}", fpath.display());
                    let _ = Command::new("explorer.exe").arg(arg).spawn();
                } else {
                    let _ = Command::new("explorer.exe").arg(&open_target).spawn();
                }
            }
            let shown_path = select_file.unwrap_or(open_target);
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "path": shown_path.display().to_string(),
                }),
            )
            .await?;
        }
        ("POST", "/api/diag/run") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let dir = state.zapret_dir.clone();
            let dir_arg = dir.display().to_string();
            let out = tokio::task::spawn_blocking(move || {
                hidden_command(&exe)
                    .args(["doctor", "--zapret-dir", &dir_arg])
                    .current_dir(dir)
                    .output()
            })
            .await?;
            match out {
                Ok(o) if o.status.success() => {
                    let output = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    )
                    .trim()
                    .to_string();
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "output": output }),
                    )
                    .await?;
                }
                Ok(o) => {
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&o.stderr),
                        String::from_utf8_lossy(&o.stdout)
                    )
                    .trim()
                    .to_string();
                    write_err(
                        stream,
                        500,
                        if combined.is_empty() {
                            "zerodpi doctor завершился с ошибкой"
                        } else {
                            &combined
                        },
                    )
                    .await?;
                }
                Err(e) => {
                    write_err(stream, 500, &format!("Не удалось запустить doctor: {e}")).await?;
                }
            }
        }
        ("GET", "/api/qr") => {
            let dir = state.zapret_dir.clone();
            let include_global = state.pipe_name.as_deref().is_none_or(|p| {
                p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
            });
            let tg_managed = state.tgws.lock().ok().is_some_and(|g| g.is_some());
            let qr_res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
                let genome = load_active_or_fallback_genome(&dir, include_global);
                let needs_tunnel = load_needs_tunnel_hosts(&dir, include_global);
                let tg_enabled = tg_managed || probe_tcp_loopback(DEFAULT_TG_PROXY_PORT);
                let tg = SyncTgProxyConfig {
                    enabled: tg_enabled,
                    listen_addr: format!("127.0.0.1:{DEFAULT_TG_PROXY_PORT}"),
                    relay_url: load_saved_tg_relay_url(&dir),
                    split_client_hello: true,
                };
                let (bundle, full_code) = build_qr_sync_bundle(&genome, tg.clone(), &needs_tunnel)?;
                let compact_code = encode_compact_qr_code(&genome, &tg, &needs_tunnel)?;
                let qr = encode_qr(compact_code.as_bytes(), QrEcLevel::M)
                    .or_else(|_| encode_qr(compact_code.as_bytes(), QrEcLevel::L))?;
                let svg = render_qr_svg(&qr, 4);
                Ok(serde_json::json!({
                    "ok": true,
                    "code": compact_code,
                    "full_code": full_code,
                    "svg": svg,
                    "strategy": bundle.strategy_name,
                    "redacted": bundle.redacted,
                    "needs_tunnel_count": needs_tunnel.len()
                }))
            })
            .await??;
            write_json(stream, 200, &qr_res).await?;
        }
        ("GET", "/api/settings") => {
            let cfg_path = state.zapret_dir.join("config.yaml");
            let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "auto_report": cfg.hub.auto_report,
                    "check_updates": cfg.hub.check_updates,
                    "discord_any_udp_port": cfg.safety.discord_any_udp_port
                }),
            )
            .await?;
        }
        ("POST", "/api/settings") => {
            let parsed: UpdateSettingsReq = serde_json::from_slice(&req.body)?;
            let cfg_path = state.zapret_dir.join("config.yaml");
            let mut restart_required = false;
            let mut changed_keys = Vec::new();
            if let Some(v) = parsed.auto_report {
                patch_yaml_section_key(
                    &cfg_path,
                    "hub",
                    "auto_report",
                    if v { "true" } else { "false" },
                )?;
                changed_keys.push(format!("auto_report={v}"));
            }
            if let Some(v) = parsed.check_updates {
                patch_yaml_section_key(
                    &cfg_path,
                    "hub",
                    "check_updates",
                    if v { "true" } else { "false" },
                )?;
                changed_keys.push(format!("check_updates={v}"));
            }
            if let Some(v) = parsed.discord_any_udp_port {
                let val_str = if v { "true" } else { "false" };
                patch_yaml_section_key(&cfg_path, "safety", "discord_any_udp_port", val_str)?;
                let include_global = state.pipe_name.as_deref().is_none_or(|p| {
                    p.eq_ignore_ascii_case(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
                });
                if include_global
                    && is_elevated_admin()
                    && let Ok(pd) = std::env::var("ProgramData")
                    && !pd.trim().is_empty()
                {
                    let pd_cfg = PathBuf::from(pd.trim()).join("ZeroDPI").join("config.yaml");
                    if pd_cfg.is_file() && pd_cfg != cfg_path {
                        let _ = patch_yaml_section_key(
                            &pd_cfg,
                            "safety",
                            "discord_any_udp_port",
                            val_str,
                        );
                    }
                }
                changed_keys.push(format!("discord_any_udp_port={v}"));
                restart_required = true;
            }
            if !changed_keys.is_empty()
                && let Some(ref log) = state.audit
            {
                log.info(
                    "settings",
                    &format!("settings_updated {}", changed_keys.join(" ")),
                );
            }
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "restart_required": restart_required }),
            )
            .await?;
        }
        ("POST", "/api/update/check") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let dir = state.zapret_dir.clone();
            let out = tokio::task::spawn_blocking(move || {
                hidden_command(&exe)
                    .args(["check-update", "--json"])
                    .current_dir(dir)
                    .output()
            })
            .await?;
            match out {
                Ok(o) if o.status.success() => {
                    let raw = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    let friendly = format_update_status_ru(&raw);
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "output": friendly }),
                    )
                    .await?;
                }
                Ok(o) => {
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&o.stderr),
                        String::from_utf8_lossy(&o.stdout)
                    )
                    .trim()
                    .to_string();
                    write_err(
                        stream,
                        500,
                        if combined.is_empty() {
                            "Не удалось проверить обновления"
                        } else {
                            &combined
                        },
                    )
                    .await?;
                }
                Err(e) => {
                    write_err(
                        stream,
                        500,
                        &format!("Не удалось проверить обновления: {e}"),
                    )
                    .await?;
                }
            }
        }
        ("POST", "/api/hub/fetch") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let dir = state.zapret_dir.clone();
            let out = tokio::task::spawn_blocking(move || {
                hidden_command(&exe)
                    .args(["hub", "top"])
                    .current_dir(dir)
                    .output()
            })
            .await?;
            match out {
                Ok(o) if o.status.success() => {
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&o.stdout),
                        String::from_utf8_lossy(&o.stderr)
                    )
                    .trim()
                    .to_string();
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "output": combined }),
                    )
                    .await?;
                }
                Ok(o) => {
                    let combined = format!(
                        "{}\n{}",
                        String::from_utf8_lossy(&o.stderr),
                        String::from_utf8_lossy(&o.stdout)
                    )
                    .trim()
                    .to_string();
                    write_err(
                        stream,
                        500,
                        if combined.is_empty() {
                            "Не удалось получить топ-стратегии с zerodpi.space"
                        } else {
                            &combined
                        },
                    )
                    .await?;
                }
                Err(e) => {
                    write_err(stream, 500, &format!("Ошибка запуска hub top: {e}")).await?;
                }
            }
        }
        ("GET", "/api/tray/token") => {
            let dir = state.zapret_dir.clone();
            let found = tokio::task::spawn_blocking(move || read_tray_bridge_token(&dir)).await?;
            if let Some((token, path)) = found {
                write_json(
                    stream,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "token": token,
                        "path": path.display().to_string()
                    }),
                )
                .await?;
            } else {
                write_err(
                    stream,
                    404,
                    "Токен трея ещё не создан. Запустите ZeroDPI Tray, чтобы сгенерировать %LOCALAPPDATA%\\ZeroDPI\\tray-bridge.token.",
                )
                .await?;
            }
        }
        _ => {
            write_err(stream, 404, "not found").await?;
        }
    }
    Ok(())
}

async fn ping_single_public_endpoint(host: &str, port: u16, timeout_dur: Duration) -> Option<u32> {
    let host_trimmed = host.trim();
    if host_trimmed.is_empty() || port == 0 {
        return None;
    }
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let addrs: Vec<SocketAddr> =
        tokio::time::timeout_at(deadline, lookup_host((host_trimmed, port)))
            .await
            .ok()?
            .ok()?
            .collect();
    let target = addrs
        .into_iter()
        .find(|a| zerodpi_core::https_fetch::is_public_routable_ip(a.ip()))?;
    let started = Instant::now();
    let res = tokio::time::timeout_at(deadline, TcpStream::connect(target)).await;
    if matches!(res, Ok(Ok(_))) {
        let ms = started.elapsed().as_millis().clamp(1, 9999) as u32;
        Some(ms)
    } else {
        None
    }
}

async fn ping_vpn_endpoints_dedup(
    endpoints: &[(String, u16)],
    timeout_dur: Duration,
) -> Vec<Option<u32>> {
    let mut unique: Vec<(String, u16)> = Vec::new();
    let mut index_of: HashMap<(String, u16), usize> = HashMap::new();
    let mut mapping: Vec<Option<usize>> = Vec::with_capacity(endpoints.len());

    for (host, port) in endpoints {
        let h = host.trim().to_ascii_lowercase();
        if h.is_empty() || *port == 0 {
            mapping.push(None);
            continue;
        }
        let key = (h.clone(), *port);
        let uid = if let Some(&existing) = index_of.get(&key) {
            existing
        } else {
            let next = unique.len();
            index_of.insert(key, next);
            unique.push((h, *port));
            next
        };
        mapping.push(Some(uid));
    }

    let sem = Arc::new(Semaphore::new(32));
    let mut handles = Vec::with_capacity(unique.len());
    for (host, port) in unique {
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire_owned().await.ok();
            ping_single_public_endpoint(&host, port, timeout_dur).await
        }));
    }

    let mut unique_rtts = Vec::with_capacity(handles.len());
    for h in handles {
        unique_rtts.push(h.await.ok().flatten());
    }

    mapping
        .into_iter()
        .map(|opt_id| opt_id.and_then(|id| unique_rtts[id]))
        .collect()
}

fn build_vpn_status_json(cfg: &AppConfig, state: &GuiState) -> serde_json::Value {
    let raw_uri = cfg
        .routing
        .personal_vpn_uri
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let raw_sub = cfg
        .routing
        .personal_vpn_subscription_url
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let node_name = cfg
        .routing
        .personal_vpn_node_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let is_subscription = !raw_sub.is_empty()
        || matches!(
            PersonalVpnProfile::parse(raw_uri),
            Ok(PersonalVpnProfile::Subscription(_))
        );
    let subscription_summary = if !raw_sub.is_empty() {
        PersonalVpnProfile::parse(raw_sub)
            .ok()
            .map(|p| p.redacted_summary())
    } else if let Ok(PersonalVpnProfile::Subscription(s)) = PersonalVpnProfile::parse(raw_uri) {
        Some(s.redacted_summary())
    } else {
        None
    };

    let nodes_json = {
        let guard = state.subscription_nodes.lock().unwrap();
        let pings = state.subscription_pings.lock().unwrap();
        guard
            .iter()
            .enumerate()
            .map(|(idx, n)| {
                let ping_entry = pings.get(&idx);
                let ping_tested = ping_entry.is_some();
                let ping_ms = ping_entry.copied().flatten();
                serde_json::json!({
                    "index": idx,
                    "name": n.name,
                    "protocol": n.protocol,
                    "summary": n.summary,
                    "selected": node_name.as_deref() == Some(n.name.as_str()),
                    "ping_ms": ping_ms,
                    "ping_tested": ping_tested,
                })
            })
            .collect::<Vec<_>>()
    };
    let title = state.subscription_title.lock().unwrap().clone();

    if raw_uri.is_empty() && raw_sub.is_empty() {
        return serde_json::json!({
            "ok": true,
            "configured": false,
            "summary": serde_json::Value::Null,
            "is_subscription": false,
            "subscription_summary": serde_json::Value::Null,
            "node_name": serde_json::Value::Null,
            "title": serde_json::Value::Null,
            "nodes": [],
        });
    }

    let summary = if !raw_uri.is_empty() {
        match PersonalVpnProfile::parse(raw_uri) {
            Ok(prof) => prof.redacted_summary(),
            Err(_) => "ключ сохранён (неверный формат URI)".to_string(),
        }
    } else {
        subscription_summary
            .clone()
            .unwrap_or_else(|| "подписка настроена".to_string())
    };

    serde_json::json!({
        "ok": true,
        "configured": true,
        "summary": summary,
        "is_subscription": is_subscription,
        "subscription_summary": subscription_summary,
        "node_name": node_name,
        "title": title,
        "nodes": nodes_json,
    })
}

fn load_active_or_fallback_genome(zapret_dir: &Path, include_global: bool) -> StrategyGenome {
    let mut candidates = vec![zapret_dir.join("data").join("active_policy.json")];
    if include_global
        && let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(pd.trim())
                .join("ZeroDPI")
                .join("data")
                .join("active_policy.json"),
        );
    }
    let mut best: Option<(SystemTime, StrategyGenome)> = None;
    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(genome) = serde_json::from_str::<StrategyGenome>(&raw)
            && genome.validate(None).is_ok()
        {
            let mtime = fs::metadata(&path)
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            let replace = best.as_ref().is_none_or(|(prev_t, _)| mtime > *prev_t);
            if replace {
                best = Some((mtime, genome));
            }
        }
    }
    if let Some((_, genome)) = best {
        return genome;
    }
    builtin_fallback_seeds(&[])
        .into_iter()
        .next()
        .unwrap_or_else(|| StrategyGenome {
            id: "general".to_string(),
            name: "general".to_string(),
            branches: Vec::new(),
        })
}

fn load_needs_tunnel_hosts(zapret_dir: &Path, include_global: bool) -> Vec<String> {
    let mut candidates = vec![zapret_dir.join("data").join("cache.db")];
    if include_global
        && let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(pd.trim())
                .join("ZeroDPI")
                .join("data")
                .join("cache.db"),
        );
    }
    let mut domains = Vec::<String>::new();
    for db_path in candidates {
        if !db_path.is_file() {
            continue;
        }
        let Ok(store) = CacheStore::open(&db_path) else {
            continue;
        };
        let isp_key = store
            .latest_real_isp_key()
            .ok()
            .flatten()
            .unwrap_or_else(|| "dryrun-sim".to_string());
        if let Ok(top) = store.top_strategies_for_profile(&isp_key, 5) {
            for item in top {
                for h in item.report.needs_tunnel {
                    if !domains.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                        domains.push(h);
                    }
                }
            }
        }
        if !domains.is_empty() {
            break;
        }
    }
    domains
}

fn build_singbox_export_json(
    zapret_dir: &Path,
    include_global_service_lists: bool,
) -> Result<String> {
    let cfg_path = zapret_dir.join("config.yaml");
    let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
    let vpn_profile = cfg
        .routing
        .personal_vpn_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PersonalVpnProfile::parse)
        .transpose()?;
    let extra_vpn_hosts = load_needs_tunnel_hosts(zapret_dir, include_global_service_lists);
    let tg_addr = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        DEFAULT_TG_PROXY_PORT,
    ));
    let mut policy = build_hybrid_policy_from_scan(None, tg_addr, None, &extra_vpn_hosts);
    policy.extra_direct_suffixes.extend(read_hostlist(
        zapret_dir,
        "list-exclude-user.txt",
        include_global_service_lists,
    ));
    for dom in read_hostlist(
        zapret_dir,
        "list-general-user.txt",
        include_global_service_lists,
    ) {
        let low = dom.trim().to_ascii_lowercase();
        if !low.is_empty() {
            policy.dpi_bypass_hints.insert(low);
        }
    }
    Ok(export_singbox_hybrid_json(&policy, vpn_profile.as_ref())?)
}

fn read_tray_bridge_token(zapret_dir: &Path) -> Option<(String, PathBuf)> {
    let mut candidates = Vec::new();
    if let Ok(local_app) = std::env::var("LOCALAPPDATA")
        && !local_app.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(local_app.trim())
                .join("ZeroDPI")
                .join("tray-bridge.token"),
        );
    }
    candidates.push(zapret_dir.join("tray-bridge.token"));
    for path in candidates {
        if let Ok(raw) = fs::read_to_string(&path) {
            let tok = raw.trim().to_string();
            if !tok.is_empty() {
                return Some((tok, path));
            }
        }
    }
    None
}

fn format_update_status_ru(raw: &str) -> String {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return raw.to_string();
    };
    if let Some(obj) = val.get("UpdateAvailable") {
        let cur = obj.get("current").and_then(|v| v.as_str()).unwrap_or("?");
        let lat = obj.get("latest").and_then(|v| v.as_str()).unwrap_or("?");
        let url = obj
            .get("release_url")
            .and_then(|v| v.as_str())
            .unwrap_or("https://zerodpi.space");
        return format!("Доступно обновление: v{lat} (установлена v{cur})\n{url}");
    }
    if let Some(obj) = val.get("UpToDate") {
        let cur = obj.get("current").and_then(|v| v.as_str()).unwrap_or("?");
        return format!("Установлена актуальная версия v{cur}");
    }
    if let Some(obj) = val.get("Failed") {
        let err = obj
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("ошибка сети");
        return format!("Ошибка проверки обновлений: {err}");
    }
    raw.to_string()
}

/// Builds a redacted `SyncBundleV1` and encoded `zdpi-sync1:...` code.
/// Falls back to core TCP branches when the full genome exceeds QR capacity.
fn build_qr_sync_bundle(
    genome: &StrategyGenome,
    tg: SyncTgProxyConfig,
    needs_tunnel: &[String],
) -> Result<(SyncBundleV1, String)> {
    let mut candidates = vec![genome.clone()];
    for subset in [
        &[
            BranchKind::TcpGoogle,
            BranchKind::TcpGeneral443,
            BranchKind::TcpCloudflare,
        ][..],
        &[BranchKind::TcpGeneral443, BranchKind::TcpGoogle][..],
    ] {
        let filtered: Vec<_> = genome
            .branches
            .iter()
            .filter(|b| subset.contains(&b.branch))
            .cloned()
            .collect();
        if !filtered.is_empty() && filtered.len() < genome.branches.len() {
            candidates.push(StrategyGenome {
                id: genome.id.clone(),
                name: genome.name.clone(),
                branches: filtered,
            });
        }
    }
    if genome.branches.len() > 1 {
        candidates.push(StrategyGenome {
            id: genome.id.clone(),
            name: genome.name.clone(),
            branches: genome.branches.iter().take(1).cloned().collect(),
        });
    }

    let mut last_err = None;
    for candidate in candidates {
        let bundle = SyncBundleV1::from_genome(
            &candidate,
            "windows",
            tg.clone(),
            needs_tunnel.to_vec(),
            Vec::new(),
        )?
        .into_redacted();
        match encode_sync_code(&bundle, true) {
            Ok(code) => return Ok((bundle, code)),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("strategy has no branches for QR export")))
}

fn collect_log_files_recursive(dir: &Path, depth: usize, out: &mut Vec<(SystemTime, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if depth < 2 {
                collect_log_files_recursive(&path, depth + 1, out);
            }
        } else if path.is_file() {
            let is_log = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("log") || e.eq_ignore_ascii_case("jsonl"));
            if is_log {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                out.push((mtime, path));
            }
        }
    }
}

fn validate_diag_filename(raw: &str) -> Option<&str> {
    if raw.len() != 32
        || !raw.is_ascii()
        || !raw.starts_with("zerodpi-diag-")
        || !raw.ends_with(".txt")
    {
        return None;
    }
    let date_part = &raw[13..21];
    let sep = &raw[21..22];
    let time_part = &raw[22..28];
    if sep == "-"
        && date_part.bytes().all(|b| b.is_ascii_digit())
        && time_part.bytes().all(|b| b.is_ascii_digit())
    {
        Some(raw)
    } else {
        None
    }
}

fn map_ipc_trace_error(raw: &str) -> String {
    if raw.contains("invalid IPC request") || raw.contains("unknown variant") {
        "Служба ZeroDPI запущена в старой версии и не поддерживает запись трафика — обновите и перезапустите службу.".to_string()
    } else {
        format!("Ошибка IPC службы: {}", raw.trim())
    }
}

fn push_unique_diag_dir(out: &mut Vec<PathBuf>, dir: PathBuf) {
    let key = dir.to_string_lossy().to_string();
    let dup = out.iter().any(|existing| {
        #[cfg(windows)]
        {
            existing.to_string_lossy().eq_ignore_ascii_case(&key)
        }
        #[cfg(not(windows))]
        {
            existing.to_string_lossy() == key
        }
    });
    if !dup {
        out.push(dir);
    }
}

fn diag_log_roots_for_scope(zapret_dir: &Path, include_global: bool) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    push_unique_diag_dir(&mut roots, zapret_dir.join("logs"));
    if include_global {
        if let Ok(pd) = std::env::var("ProgramData")
            && !pd.trim().is_empty()
        {
            push_unique_diag_dir(
                &mut roots,
                PathBuf::from(pd.trim()).join("ZeroDPI").join("logs"),
            );
        }
        if let Ok(la) = std::env::var("LOCALAPPDATA")
            && !la.trim().is_empty()
        {
            push_unique_diag_dir(
                &mut roots,
                PathBuf::from(la.trim()).join("ZeroDPI").join("logs"),
            );
        }
    }
    roots
}

fn diag_log_roots(zapret_dir: &Path) -> Vec<PathBuf> {
    diag_log_roots_for_scope(zapret_dir, true)
}

fn is_dir_writable(dir: &Path) -> bool {
    if fs::create_dir_all(dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".zdpi_write_probe_{}", std::process::id()));
    let ok = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
        .is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

fn resolve_diag_export_dir(zapret_dir: &Path) -> PathBuf {
    let local = zapret_dir.join("logs");
    if is_dir_writable(&local) {
        return local;
    }
    if let Ok(la) = std::env::var("LOCALAPPDATA")
        && !la.trim().is_empty()
    {
        return PathBuf::from(la.trim()).join("ZeroDPI").join("logs");
    }
    local
}

fn read_tail_text(path: &Path, max_bytes: usize) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len == 0 {
        return Some(String::new());
    }
    let max_u64 = max_bytes as u64;
    let truncated = len > max_u64;
    if truncated {
        file.seek(SeekFrom::Start(len - max_u64)).ok()?;
    }
    let mut buf = Vec::new();
    file.take(max_u64).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    if truncated && let Some(pos) = text.find('\n') {
        return Some(text[pos + 1..].to_string());
    }
    Some(text.into_owned())
}

fn is_uri_delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}' | ';' | '<' | '>')
}

fn redact_inline_uris(line: &str) -> String {
    const VPN_SCHEMES: &[&str] = &[
        "hysteria2://",
        "socks5://",
        "vless://",
        "vmess://",
        "trojan://",
        "tuic://",
        "hy2://",
        "ssr://",
        "ss://",
        "wg://",
    ];
    const WS_SCHEMES: &[&str] = &["wss://", "ws://"];
    const WEB_SCHEMES: &[&str] = &["https://", "http://", "tg://"];

    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    let bytes = line.as_bytes();

    while cursor < line.len() {
        let rest = &line[cursor..];
        let prev_ok = if cursor == 0 {
            true
        } else {
            line[..cursor]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_')
        };

        if prev_ok {
            let mut matched_vpn = None;
            for scheme in VPN_SCHEMES {
                if rest.len() >= scheme.len()
                    && rest.is_char_boundary(scheme.len())
                    && rest[..scheme.len()].eq_ignore_ascii_case(scheme)
                {
                    matched_vpn = Some(*scheme);
                    break;
                }
            }
            if let Some(scheme) = matched_vpn {
                let uri_end = rest.find(is_uri_delimiter).unwrap_or(rest.len());
                out.push_str(&rest[..scheme.len()]);
                out.push_str("<REDACTED>");
                cursor += uri_end.max(scheme.len());
                continue;
            }

            let mut matched_ws = None;
            for scheme in WS_SCHEMES {
                if rest.len() >= scheme.len()
                    && rest.is_char_boundary(scheme.len())
                    && rest[..scheme.len()].eq_ignore_ascii_case(scheme)
                {
                    matched_ws = Some(*scheme);
                    break;
                }
            }
            if let Some(scheme) = matched_ws {
                let uri_end = rest.find(is_uri_delimiter).unwrap_or(rest.len());
                let full_uri = &rest[..uri_end];
                let after_scheme = &full_uri[scheme.len()..];
                let auth_end = after_scheme
                    .find(['/', '?', '#'])
                    .unwrap_or(after_scheme.len());
                let authority = &after_scheme[..auth_end];
                let tail = &after_scheme[auth_end..];
                let (had_userinfo, host_port) = match authority.rsplit_once('@') {
                    Some((_, hp)) => (true, hp),
                    None => (false, authority),
                };
                let has_secret_tail = !tail.is_empty() && tail != "/";
                if had_userinfo || has_secret_tail {
                    out.push_str(&full_uri[..scheme.len()]);
                    out.push_str(host_port);
                    out.push_str("/<REDACTED>");
                } else {
                    out.push_str(full_uri);
                }
                cursor += uri_end.max(scheme.len());
                continue;
            }

            let mut matched_web = None;
            for scheme in WEB_SCHEMES {
                if rest.len() >= scheme.len()
                    && rest.is_char_boundary(scheme.len())
                    && rest[..scheme.len()].eq_ignore_ascii_case(scheme)
                {
                    matched_web = Some(*scheme);
                    break;
                }
            }
            if let Some(scheme) = matched_web {
                let uri_end = rest.find(is_uri_delimiter).unwrap_or(rest.len());
                let full_uri = &rest[..uri_end];
                let after_scheme = &full_uri[scheme.len()..];
                let auth_end = after_scheme
                    .find(['/', '?', '#'])
                    .unwrap_or(after_scheme.len());
                let authority = &after_scheme[..auth_end];
                if let Some((_, host_port)) = authority.rsplit_once('@') {
                    out.push_str(&full_uri[..scheme.len()]);
                    out.push_str("<REDACTED>@");
                    out.push_str(host_port);
                    out.push_str(&after_scheme[auth_end..]);
                    cursor += uri_end.max(scheme.len());
                    continue;
                }
            }
        }

        let ch = line[cursor..].chars().next().unwrap_or('\0');
        let next_pos = cursor + ch.len_utf8();
        // Fast forward across plain runs where no ASCII char could start a scheme
        let _ = bytes;
        out.push(ch);
        cursor = next_pos;
    }

    out
}

fn is_unredacted_placeholder(val: &str) -> bool {
    let trimmed = val.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            trimmed
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(trimmed)
        .trim();
    unquoted.is_empty()
        || unquoted.eq_ignore_ascii_case("null")
        || unquoted.eq_ignore_ascii_case("none")
        || unquoted == "~"
        || unquoted.eq_ignore_ascii_case("<redacted>")
}

fn redact_kv_line(line: &str) -> String {
    const SECRET_KEYS: &[&str] = &[
        "personal_vpn_subscription_url",
        "personal_vpn_uri",
        "x-zerodpi-token",
        "x-zerodpi-csrf",
        "exchange_code",
        "access_token",
        "refresh_token",
        "tg_relay_url",
        "authorization",
        "set-cookie",
        "auth_token",
        "csrf_token",
        "password",
        "api_key",
        "passwd",
        "cookie",
        "secret",
        "token",
    ];
    const QUERY_ONLY_KEYS: &[&str] = &["code", "pass"];

    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;

    while cursor < line.len() {
        let prev_char = if cursor == 0 {
            None
        } else {
            line[..cursor].chars().next_back()
        };
        let boundary_ok = match prev_char {
            None => true,
            Some(c) => {
                c.is_whitespace()
                    || matches!(c, '"' | '\'' | '{' | '[' | ',' | '(' | '&' | '?' | ';')
            }
        };

        if boundary_ok {
            let rest = &line[cursor..];
            let mut matched_key: Option<&str> = None;
            for k in SECRET_KEYS {
                if rest.len() >= k.len()
                    && rest.is_char_boundary(k.len())
                    && rest[..k.len()].eq_ignore_ascii_case(k)
                {
                    matched_key = Some(*k);
                    break;
                }
            }
            if matched_key.is_none() && matches!(prev_char, Some('?' | '&')) {
                for k in QUERY_ONLY_KEYS {
                    if rest.len() >= k.len()
                        && rest.is_char_boundary(k.len())
                        && rest[..k.len()].eq_ignore_ascii_case(k)
                    {
                        matched_key = Some(*k);
                        break;
                    }
                }
            }

            if let Some(key) = matched_key {
                let mut pos = cursor + key.len();
                let key_quoted = prev_char.is_some_and(|c| c == '"' || c == '\'');
                if line[pos..].starts_with('"') || line[pos..].starts_with('\'') {
                    pos += 1;
                } else if key_quoted {
                    // Reject partial match inside a longer quoted string key
                    let ch = line[cursor..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    cursor += ch.len_utf8();
                    continue;
                }
                while let Some(c) = line[pos..].chars().next() {
                    if c == ' ' || c == '\t' {
                        pos += 1;
                    } else {
                        break;
                    }
                }
                let sep = line[pos..].chars().next();
                if matches!(sep, Some(':' | '=')) && !line[pos..].starts_with("://") {
                    let sep_char = sep.unwrap();
                    pos += 1;
                    while let Some(c) = line[pos..].chars().next() {
                        if c == ' ' || c == '\t' {
                            pos += 1;
                        } else {
                            break;
                        }
                    }

                    let before_key = line[..cursor].trim_start();
                    let is_yaml_or_header = sep_char == ':'
                        && (before_key.is_empty() || before_key == "-" || before_key == "- ");

                    let val_start = pos;
                    let (replace_start, replace_end, replacement_owned) = if is_yaml_or_header {
                        let raw_val = &line[val_start..];
                        let trimmed = raw_val.trim_end();
                        if trimmed.is_empty() {
                            (val_start, val_start, String::new())
                        } else if (trimmed.starts_with('"')
                            && trimmed.ends_with('"')
                            && trimmed.len() >= 2)
                            || (trimmed.starts_with('\'')
                                && trimmed.ends_with('\'')
                                && trimmed.len() >= 2)
                        {
                            let q = trimmed.chars().next().unwrap();
                            if is_unredacted_placeholder(trimmed) {
                                (val_start, val_start + trimmed.len(), trimmed.to_string())
                            } else {
                                (
                                    val_start,
                                    val_start + trimmed.len(),
                                    format!("{q}<REDACTED>{q}"),
                                )
                            }
                        } else if is_unredacted_placeholder(trimmed)
                            || trimmed
                                .split_once('#')
                                .is_some_and(|(v, _)| is_unredacted_placeholder(v))
                        {
                            (val_start, val_start + trimmed.len(), trimmed.to_string())
                        } else {
                            (val_start, line.len(), "<REDACTED>".to_string())
                        }
                    } else if line[val_start..].starts_with('"')
                        || line[val_start..].starts_with('\'')
                    {
                        let q = line[val_start..].chars().next().unwrap();
                        let inner_start = val_start + 1;
                        let mut end_rel = line[inner_start..].len();
                        let mut escaped = false;
                        for (idx, c) in line[inner_start..].char_indices() {
                            if escaped {
                                escaped = false;
                                continue;
                            }
                            if c == '\\' {
                                escaped = true;
                                continue;
                            }
                            if c == q {
                                end_rel = idx;
                                break;
                            }
                        }
                        let inner_end = inner_start + end_rel;
                        let inner = &line[inner_start..inner_end];
                        if is_unredacted_placeholder(inner) {
                            (inner_start, inner_end, inner.to_string())
                        } else {
                            (inner_start, inner_end, "<REDACTED>".to_string())
                        }
                    } else {
                        let end_rel = line[val_start..]
                            .find(|c: char| {
                                c.is_whitespace()
                                    || matches!(
                                        c,
                                        '&' | '"' | '\'' | ',' | '}' | ']' | ')' | ';' | '#'
                                    )
                            })
                            .unwrap_or(line[val_start..].len());
                        let val_end = val_start + end_rel;
                        let raw_val = &line[val_start..val_end];
                        if is_unredacted_placeholder(raw_val) {
                            (val_start, val_end, raw_val.to_string())
                        } else {
                            (val_start, val_end, "<REDACTED>".to_string())
                        }
                    };

                    out.push_str(&line[cursor..replace_start]);
                    out.push_str(&replacement_owned);
                    cursor = replace_end;
                    continue;
                }
            }
        }

        let ch = line[cursor..].chars().next().unwrap_or('\0');
        out.push(ch);
        cursor += ch.len_utf8();
    }

    out
}

fn redact_sensitive_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, segment) in input.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let had_cr = segment.ends_with('\r');
        let line = segment.strip_suffix('\r').unwrap_or(segment);
        let pass1 = redact_inline_uris(line);
        let pass2 = redact_kv_line(&pass1);
        out.push_str(&pass2);
        if had_cr {
            out.push('\r');
        }
    }
    out
}

fn read_latest_log_lines_from_roots(
    roots: &[PathBuf],
    max_lines: usize,
) -> (Option<String>, Vec<String>) {
    let now = SystemTime::now();
    let mut best_recent_trace: Option<(SystemTime, PathBuf)> = None;
    for root in roots {
        let trace_path = root.join("trace_latest.log");
        if let Ok(meta) = fs::metadata(&trace_path)
            && meta.is_file()
            && meta.len() > 0
            && let Ok(mtime) = meta.modified()
            && now
                .duration_since(mtime)
                .is_ok_and(|age| age.as_secs() <= 600)
        {
            let replace = best_recent_trace
                .as_ref()
                .is_none_or(|(prev_t, _)| mtime > *prev_t);
            if replace {
                best_recent_trace = Some((mtime, trace_path));
            }
        }
    }

    let chosen = if let Some((_, path)) = best_recent_trace {
        path
    } else {
        let mut files = Vec::new();
        for root in roots {
            collect_log_files_recursive(root, 0, &mut files);
        }
        files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let non_update = files.iter().rev().find(|(_, p)| {
            !p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.to_ascii_lowercase().starts_with("check-update_"))
        });
        let Some((_, selected)) = non_update.or_else(|| files.last()) else {
            return (None, vec!["Логи диагностики пока не созданы.".to_string()]);
        };
        selected.clone()
    };

    let display_path = chosen.display().to_string();
    let Some(raw_tail) = read_tail_text(&chosen, 64 * 1024) else {
        return (
            Some(display_path),
            vec!["Не удалось прочитать файл логов.".to_string()],
        );
    };
    let clean = redact_sensitive_text(&raw_tail);
    let lines: Vec<String> = clean.lines().map(ToString::to_string).collect();
    let skip = lines.len().saturating_sub(max_lines);
    let trimmed: Vec<String> = lines.into_iter().skip(skip).collect();
    if trimmed.is_empty() {
        (Some(display_path), vec!["Файл логов пуст.".to_string()])
    } else {
        (Some(display_path), trimmed)
    }
}

fn read_latest_log_lines(zapret_dir: &Path, include_global: bool) -> (Option<String>, Vec<String>) {
    let roots = diag_log_roots_for_scope(zapret_dir, include_global);
    read_latest_log_lines_from_roots(&roots, 120)
}

fn run_doctor_with_timeout(zapret_dir: &Path, timeout: Duration) -> String {
    let exe = resolve_cli_exe(zapret_dir);
    let cfg_path = zapret_dir.join("config.yaml");
    let mut child = match hidden_command(&exe)
        .args([
            "doctor",
            "--config",
            &cfg_path.display().to_string(),
            "--zapret-dir",
            &zapret_dir.display().to_string(),
        ])
        .current_dir(zapret_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return format!("doctor_spawn_error: {e}"),
    };

    let stdout_handle = child.stdout.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.take(32 * 1024).read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });
    let stderr_handle = child.stderr.take().map(|pipe| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.take(16 * 1024).read_to_end(&mut buf);
            String::from_utf8_lossy(&buf).into_owned()
        })
    });

    let deadline = std::time::Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(80));
            }
            Err(_) => break None,
        }
    };

    let stdout_s = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_s = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let combined = format!("{stdout_s}\n{stderr_s}").trim().to_string();
    let status_line = if timed_out {
        "exit=timeout(10s)".to_string()
    } else if let Some(st) = status {
        format!("exit={:?}", st.code())
    } else {
        "exit=unknown".to_string()
    };
    if combined.is_empty() {
        status_line
    } else {
        redact_sensitive_text(&format!("{status_line}\n{combined}"))
    }
}

fn append_dir_inventory(out: &mut String, label: &str, dir: &Path, count_txt_lines: bool) {
    out.push_str(&format!("[{label}] {}\n", dir.display()));
    let Ok(entries) = fs::read_dir(dir) else {
        out.push_str("  <недоступно или не существует>\n");
        return;
    };
    let mut items = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            let lines_note = if count_txt_lines
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
            {
                let cnt = fs::File::open(&p)
                    .map(|f| StdBufReader::new(f).lines().count())
                    .unwrap_or(0);
                format!(", lines={cnt}")
            } else {
                String::new()
            };
            items.push(format!("  - {name} ({size} B{lines_note})"));
        }
    }
    items.sort();
    if items.is_empty() {
        out.push_str("  <пусто>\n");
    } else {
        for item in items {
            out.push_str(&item);
            out.push('\n');
        }
    }
}

fn is_trusted_trace_file(candidate: &Path, roots: &[PathBuf]) -> bool {
    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let valid_name = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| {
            let lower = n.to_ascii_lowercase();
            lower.starts_with("trace_") && lower.ends_with(".log")
        });
    if !valid_name {
        return false;
    }
    let Ok(canon_file) = fs::canonicalize(candidate) else {
        return false;
    };
    roots.iter().any(|r| {
        fs::canonicalize(r).ok().is_some_and(|canon_root| {
            #[cfg(windows)]
            {
                let f_norm = canon_file
                    .to_string_lossy()
                    .replace('/', "\\")
                    .to_ascii_lowercase();
                let r_norm = canon_root
                    .to_string_lossy()
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_ascii_lowercase();
                f_norm
                    .strip_prefix(&r_norm)
                    .is_some_and(|rest| rest.starts_with('\\'))
            }
            #[cfg(not(windows))]
            {
                canon_file.starts_with(&canon_root)
            }
        })
    })
}

fn build_diagnostic_report_text(
    zapret_dir: &Path,
    pipe_name: Option<&str>,
    include_global: bool,
    tgws_summary: Option<String>,
) -> (String, usize) {
    let mut report = String::with_capacity(16 * 1024);

    let mut roots = Vec::new();
    push_unique_diag_dir(&mut roots, zapret_dir.join("logs"));
    if include_global
        && let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        push_unique_diag_dir(
            &mut roots,
            PathBuf::from(pd.trim()).join("ZeroDPI").join("logs"),
        );
    }
    if let Ok(la) = std::env::var("LOCALAPPDATA")
        && !la.trim().is_empty()
    {
        push_unique_diag_dir(
            &mut roots,
            PathBuf::from(la.trim()).join("ZeroDPI").join("logs"),
        );
    }

    // 01 HEADER
    report.push_str("=== 01 HEADER ===\n");
    report.push_str(&format!(
        "timestamp_utc={}\n",
        chrono::Utc::now().to_rfc3339()
    ));
    report.push_str(&format!("version={}\n", env!("CARGO_PKG_VERSION")));
    report.push_str(&format!(
        "os={} arch={} is_admin={}\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        is_elevated_admin()
    ));
    report.push_str(&format!(
        "zapret_dir={} include_global={} pipe={}\n",
        zapret_dir.display(),
        include_global,
        pipe_name.unwrap_or(zerodpi_tray::ipc_client::CONTROL_PIPE_NAME)
    ));
    report.push_str(&format!(
        "log_roots={}\n\n",
        roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join("; ")
    ));

    // 02 LIVE SERVICE IPC
    report.push_str("=== 02 LIVE SERVICE IPC ===\n");
    let snap = query_service_snapshot(pipe_name);
    report.push_str(&format!(
        "running={} light={:?} strategy={} hash={} packets_seen={} packets_desynced={} reflex_promoted={} uptime_secs={}\n",
        snap.running,
        snap.light,
        snap.strategy_name.as_deref().unwrap_or("none"),
        snap.genome_hash.as_deref().unwrap_or("none"),
        snap.packets_seen,
        snap.packets_desynced,
        snap.reflex_promoted_hosts,
        snap.uptime_secs
    ));
    if let Some(ref err) = snap.error {
        report.push_str(&format!("service_error={}\n", redact_sensitive_text(err)));
    }
    let mut ipc_trace_file: Option<String> = None;
    let mut ipc_trace_tail: Vec<String> = Vec::new();
    match send_ipc_request(pipe_name, &IpcRequest::DumpTrace, Duration::from_secs(2)) {
        Ok(IpcResponse::TraceStatus {
            enabled,
            remaining_secs,
            captured,
            dropped,
            trace_file,
            tail,
        }) => {
            report.push_str(&format!(
                "trace_ipc enabled={} remaining_secs={} captured={} dropped={} file={}\n",
                enabled,
                remaining_secs,
                captured,
                dropped,
                trace_file.as_deref().unwrap_or("none")
            ));
            ipc_trace_file = trace_file;
            ipc_trace_tail = tail;
        }
        Ok(IpcResponse::Error { message }) => {
            report.push_str(&format!(
                "trace_ipc_error={}\n",
                map_ipc_trace_error(&message)
            ));
        }
        Ok(_) => {
            report.push_str("trace_ipc_error=unexpected IPC response\n");
        }
        Err(e) => {
            let raw = format!("{e:#}");
            let msg = if is_pipe_offline_error(&e) {
                format_pipe_error_ru(&e)
            } else {
                map_ipc_trace_error(&raw)
            };
            report.push_str(&format!("trace_ipc_offline={msg}\n"));
        }
    }
    report.push('\n');

    // 03 ZERODPI DOCTOR
    report.push_str("=== 03 ZERODPI DOCTOR ===\n");
    report.push_str(&run_doctor_with_timeout(
        zapret_dir,
        Duration::from_secs(10),
    ));
    report.push_str("\n\n");

    // 04 CONFIG (REDACTED)
    report.push_str("=== 04 CONFIG (REDACTED) ===\n");
    let mut cfg_paths = vec![zapret_dir.join("config.yaml")];
    if include_global
        && let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        let pd_cfg = PathBuf::from(pd.trim()).join("ZeroDPI").join("config.yaml");
        if !cfg_paths.iter().any(|p| p == &pd_cfg) {
            cfg_paths.push(pd_cfg);
        }
    }
    for path in cfg_paths {
        report.push_str(&format!("[config] {}\n", path.display()));
        match read_tail_text(&path, 32 * 1024) {
            Some(raw) => {
                report.push_str(&redact_sensitive_text(&raw));
                if !raw.ends_with('\n') {
                    report.push('\n');
                }
            }
            None => report.push_str("<не найден или недоступен>\n"),
        }
    }
    report.push('\n');

    // 05 ACTIVE POLICY
    report.push_str("=== 05 ACTIVE POLICY ===\n");
    let mut pol_paths = vec![zapret_dir.join("data").join("active_policy.json")];
    if include_global
        && let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        let pd_pol = PathBuf::from(pd.trim())
            .join("ZeroDPI")
            .join("data")
            .join("active_policy.json");
        if !pol_paths.iter().any(|p| p == &pd_pol) {
            pol_paths.push(pd_pol);
        }
    }
    for path in pol_paths {
        let meta_note = fs::metadata(&path)
            .map(|m| format!("{} B", m.len()))
            .unwrap_or_else(|_| "missing".to_string());
        report.push_str(&format!(
            "[active_policy] {} ({meta_note})\n",
            path.display()
        ));
        if let Some(raw) = read_tail_text(&path, 32 * 1024) {
            report.push_str(&redact_sensitive_text(&raw));
            if !raw.ends_with('\n') {
                report.push('\n');
            }
        }
    }
    report.push('\n');

    // 06 BIN & LISTS INVENTORY
    report.push_str("=== 06 BIN & LISTS INVENTORY ===\n");
    let mut bin_dirs = Vec::new();
    push_unique_diag_dir(&mut bin_dirs, zapret_dir.join("bin"));
    let mut list_dirs = Vec::new();
    push_unique_diag_dir(&mut list_dirs, zapret_dir.join("lists"));
    if include_global
        && let Ok(pf) = std::env::var("ProgramFiles")
        && !pf.trim().is_empty()
    {
        let pf_root = PathBuf::from(pf.trim()).join("ZeroDPI");
        push_unique_diag_dir(&mut bin_dirs, pf_root.join("bin"));
        push_unique_diag_dir(&mut list_dirs, pf_root.join("lists"));
    }
    for d in bin_dirs {
        append_dir_inventory(&mut report, "bin", &d, false);
    }
    for d in list_dirs {
        append_dir_inventory(&mut report, "lists", &d, true);
    }
    report.push('\n');

    // 07 TG-WS-PROXY (GUI)
    report.push_str("=== 07 TG-WS-PROXY (GUI) ===\n");
    if let Some(summary) = tgws_summary {
        report.push_str(&redact_sensitive_text(&summary));
        report.push('\n');
    } else {
        report.push_str(&format!(
            "stopped (tcp 127.0.0.1:{DEFAULT_TG_PROXY_PORT} listening={})\n",
            probe_tcp_loopback(DEFAULT_TG_PROXY_PORT)
        ));
    }
    report.push('\n');

    // 08 SERVICE LOGS
    report.push_str("=== 08 SERVICE LOGS ===\n");
    if include_global
        && let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        let last_err_path = PathBuf::from(pd.trim())
            .join("ZeroDPI")
            .join("logs")
            .join("service_last_error.txt");
        if let Some(raw) = read_tail_text(&last_err_path, 8 * 1024) {
            report.push_str(&format!("[file] {}\n", last_err_path.display()));
            report.push_str(&redact_sensitive_text(&raw));
            if !raw.ends_with('\n') {
                report.push('\n');
            }
        }
    }
    let mut svc_logs = Vec::new();
    for r in &roots {
        collect_log_files_recursive(r, 0, &mut svc_logs);
    }
    svc_logs.retain(|(_, p)| {
        p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.to_ascii_lowercase().starts_with("run-policy_"))
    });
    svc_logs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    svc_logs.truncate(2);
    if svc_logs.is_empty() {
        report.push_str("run-policy_*.log не найдены.\n");
    } else {
        for (_, p) in svc_logs {
            report.push_str(&format!("[file] {}\n", p.display()));
            if let Some(raw) = read_tail_text(&p, 24 * 1024) {
                report.push_str(&redact_sensitive_text(&raw));
                if !raw.ends_with('\n') {
                    report.push('\n');
                }
            }
        }
    }
    report.push('\n');

    // 09 LIVE PACKET TRACE
    report.push_str("=== 09 LIVE PACKET TRACE ===\n");
    let mut trace_candidates = Vec::new();
    if let Some(ref f) = ipc_trace_file
        && !f.trim().is_empty()
    {
        let candidate = PathBuf::from(f.trim());
        if is_trusted_trace_file(&candidate, &roots) {
            trace_candidates.push(candidate);
        }
    }
    for r in &roots {
        let p = r.join("trace_latest.log");
        if !trace_candidates.iter().any(|x| x == &p) {
            trace_candidates.push(p);
        }
    }
    let mut trace_content: Option<(String, String)> = None;
    for candidate in trace_candidates {
        if let Some(raw) = read_tail_text(&candidate, 256 * 1024)
            && !raw.trim().is_empty()
        {
            trace_content = Some((candidate.display().to_string(), redact_sensitive_text(&raw)));
            break;
        }
    }
    let trace_lines = if let Some((path_s, body)) = trace_content {
        report.push_str(&format!("[trace_file] {path_s}\n"));
        let count = body
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#') && !t.starts_with("ZeroDPI Packet Trace |")
            })
            .count();
        report.push_str(&body);
        if !body.ends_with('\n') {
            report.push('\n');
        }
        count
    } else if !ipc_trace_tail.is_empty() {
        report.push_str("[trace_ipc_tail]\n");
        let joined = redact_sensitive_text(&ipc_trace_tail.join("\n"));
        let count = joined
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .count();
        report.push_str(&joined);
        report.push('\n');
        count
    } else {
        report.push_str(
            "trace_latest.log отсутствует (запись трафика не включалась или служба устарела)\n",
        );
        0
    };
    report.push('\n');

    // 10 RECENT CLI & GUI LOGS
    report.push_str("=== 10 RECENT CLI & GUI LOGS ===\n");
    let mut other_logs = Vec::new();
    for r in &roots {
        collect_log_files_recursive(r, 0, &mut other_logs);
    }
    other_logs.retain(|(_, p)| {
        p.file_name().and_then(|n| n.to_str()).is_none_or(|n| {
            let low = n.to_ascii_lowercase();
            !low.starts_with("check-update_")
                && low != "trace_latest.log"
                && !low.starts_with("run-policy_")
        })
    });
    other_logs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    other_logs.truncate(6);
    if other_logs.is_empty() {
        report.push_str("Дополнительные CLI/GUI логи пока отсутствуют.\n");
    } else {
        for (_, p) in other_logs {
            report.push_str(&format!("[file] {}\n", p.display()));
            if let Some(raw) = read_tail_text(&p, 12 * 1024) {
                report.push_str(&redact_sensitive_text(&raw));
                if !raw.ends_with('\n') {
                    report.push('\n');
                }
            }
        }
    }

    (report, trace_lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_evolve_top5_rows() {
        let r1 = parse_evolve_top5_line(
            "1   Coevolved Super (5 branches)         0.9510   100.0%         22 8a0a36556118  hostfakesplit (r=1)",
        )
        .expect("parses row 1");
        assert_eq!(r1.name, "Coevolved Super (5 branches)");
        assert_eq!(r1.hash, "8a0a36556118");
        assert_eq!(r1.fitness, "0.9510");
        assert_eq!(r1.success, "100.0%");
        assert_eq!(r1.techniques, "hostfakesplit (r=1)");

        let r5 = parse_evolve_top5_line(
            "5   general (ALT)                        0.8746    94.2%         31 cca985d8ea45  fake+fakedsplit (r=6)",
        )
        .expect("parses row 5");
        assert_eq!(r5.name, "general (ALT)");
        assert_eq!(r5.hash, "cca985d8ea45");
        assert_eq!(r5.success, "94.2%");
    }

    #[test]
    fn strips_ansi_csi_and_computes_live_progress() {
        assert_eq!(
            strip_ansi_csi("\r\x1b[2K  [>]  4/16 Проверка: general (abcd1234)...\r\x1b[0m"),
            "  [>]  4/16 Проверка: general (abcd1234)..."
        );

        let mut cur_gen = 1usize;
        let mut max_gens = 4usize;

        let p_gen = parse_probe_progress(
            "=== Поколение 2/4 (стратегий: 16) ===",
            &mut cur_gen,
            &mut max_gens,
        )
        .expect("gen start progress");
        assert_eq!(cur_gen, 2);
        assert_eq!(max_gens, 4);
        assert!(p_gen > 20 && p_gen < 40);

        let p_eval = parse_probe_progress(
            "  [>]  4/16 Проверка: Coevolved Super (8a0a36556118)...",
            &mut cur_gen,
            &mut max_gens,
        )
        .expect("eval progress");
        assert!(p_eval >= p_gen);

        let p_cand = parse_probe_progress(
            "  [#####-----]  8/16 | LIVE  | fit=0.9510 ok=100% |  4.2с | best=0.9510 | general (1234567890ab)",
            &mut cur_gen,
            &mut max_gens,
        )
        .expect("candidate done progress");
        assert!(p_cand >= p_eval);

        let p_done = parse_probe_progress(
            "--- Итог пок. 2/4: лучший=0.9510 (Coevolved Super), средний=0.9000 | кэш=2, новых=14 | прошло 35с ---",
            &mut cur_gen,
            &mut max_gens,
        )
        .expect("gen done progress");
        assert!(p_done >= p_cand && p_done <= 95);
    }

    #[test]
    fn selects_best_discovered_strategy_respecting_fitness_ties_and_zero_guard() {
        assert!(select_best_discovered_strategy(&[]).is_none());

        let zero_only = vec![DiscoveredStrategy {
            name: "dead-1".to_string(),
            hash: "000000000000".to_string(),
            fitness: "0.0000".to_string(),
            success: "0.0%".to_string(),
            techniques: "fake".to_string(),
        }];
        assert!(select_best_discovered_strategy(&zero_only).is_none());

        let mixed = vec![
            DiscoveredStrategy {
                name: "first-tie".to_string(),
                hash: "111111111111".to_string(),
                fitness: "0.9510".to_string(),
                success: "100.0%".to_string(),
                techniques: "hostfakesplit".to_string(),
            },
            DiscoveredStrategy {
                name: "higher-fit".to_string(),
                hash: "222222222222".to_string(),
                fitness: "0.9620".to_string(),
                success: "100.0%".to_string(),
                techniques: "fake+multisplit".to_string(),
            },
            DiscoveredStrategy {
                name: "same-fit-lower-rank".to_string(),
                hash: "333333333333".to_string(),
                fitness: "0.9620".to_string(),
                success: "100.0%".to_string(),
                techniques: "multisplit".to_string(),
            },
        ];
        let winner = select_best_discovered_strategy(&mixed).expect("winner");
        assert_eq!(winner.hash, "222222222222");
    }

    #[test]
    fn loads_cached_discovered_strategies_and_ignores_dryrun() {
        use zerodpi_core::{EvalSource, ScanReport};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "zdpi_gui_cached_strat_{}_{}",
            std::process::id(),
            nonce
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Missing DB must return empty without creating data/cache.db
        assert!(load_cached_discovered_strategies(&dir, 5).is_empty());
        assert!(!dir.join("data").join("cache.db").exists());

        let db_path = dir.join("data").join("cache.db");
        let store = CacheStore::open(&db_path).expect("open cache db");
        let seeds = builtin_fallback_seeds(&[]);
        assert!(seeds.len() >= 3);

        let make_report = |fitness: f64, success_ratio: f64| ScanReport {
            timestamp: "2026-12-15T12:00:00Z".to_string(),
            interface_mode: "system".to_string(),
            direct_if_index: None,
            fitness,
            raw_success_ratio: success_ratio,
            latency_penalty: 0.0,
            complexity_penalty: 0.0,
            domains: Vec::new(),
            needs_tunnel: Vec::new(),
            invalid_policy: false,
            network_down: false,
            avg_throughput_mbps: None,
            throughput_penalty: 0.0,
            broken_ipv6_detected: false,
            whitelist_suspected: false,
            diagnosis_summary: Vec::new(),
        };

        store
            .save_evaluation_with_source(
                &seeds[0],
                "dryrun-sim",
                &make_report(0.9900, 1.0),
                EvalSource::Sim,
            )
            .unwrap();
        // Also ensure only dryrun does not load
        assert!(load_cached_discovered_strategies(&dir, 5).is_empty());

        store
            .save_evaluation_with_source(
                &seeds[1],
                "AS12345",
                &make_report(0.8421, 0.85),
                EvalSource::Live,
            )
            .unwrap();
        store
            .save_evaluation_with_source(
                &seeds[2],
                "AS12345",
                &make_report(0.9512, 1.0),
                EvalSource::Live,
            )
            .unwrap();
        drop(store);

        let loaded = load_cached_discovered_strategies(&dir, 5);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].name, seeds[2].name);
        assert_eq!(loaded[0].hash.len(), 12);
        assert_eq!(loaded[0].fitness, "0.9512");
        assert_eq!(loaded[0].success, "100.0%");
        assert!(!loaded[0].techniques.is_empty());

        assert_eq!(loaded[1].name, seeds[1].name);
        assert_eq!(loaded[1].fitness, "0.8421");
        assert_eq!(loaded[1].success, "85.0%");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn redact_sensitive_text_masks_vpn_keys_subscriptions_tokens_and_relay_secrets() {
        let sample = concat!(
            "routing:\n",
            "  personal_vpn_uri: \"vless://11112222-3333@198.51.100.1:443?security=reality#MyNode\"\n",
            "  personal_vpn_subscription_url: https://sub.tokervpn.com/MUzMeoqUBhRW_c4Y\n",
            "  tg_relay_url: wss://worker.dev/my-secret?k=1\n",
            "  personal_vpn_uri_empty: null\n",
            "inline vless://uuid@example.org:443?pbk=xyz#Tag ok\n",
            "tg://proxy?server=127.0.0.1&port=1080&secret=deadbeef01234567\n",
            "relay_ok=wss://clean.workers.dev\n",
            "relay_secret=wss://worker.dev/my-secret?k=1\n",
            "Authorization: Bearer tok123456789\n",
            "url=http://127.0.0.1:9999/auth?code=abc123def\n",
            "packets_seen=42 tokens=7 time=12:34:56 personal_vpn_uri: null\n",
        );

        let redacted = redact_sensitive_text(sample);
        assert!(!redacted.contains("11112222-3333"), "{redacted}");
        assert!(!redacted.contains("MUzMeoqUBhRW_c4Y"), "{redacted}");
        assert!(!redacted.contains("my-secret"), "{redacted}");
        assert!(!redacted.contains("uuid@example.org"), "{redacted}");
        assert!(!redacted.contains("deadbeef01234567"), "{redacted}");
        assert!(!redacted.contains("tok123456789"), "{redacted}");
        assert!(!redacted.contains("abc123def"), "{redacted}");

        assert!(redacted.contains("wss://clean.workers.dev"), "{redacted}");
        assert!(
            redacted.contains("wss://worker.dev/<REDACTED>"),
            "{redacted}"
        );
        assert!(redacted.contains("Authorization: <REDACTED>"), "{redacted}");
        assert!(redacted.contains("code=<REDACTED>"), "{redacted}");
        assert!(redacted.contains("secret=<REDACTED>"), "{redacted}");
        assert!(
            redacted.contains("packets_seen=42 tokens=7 time=12:34:56"),
            "{redacted}"
        );
        assert!(redacted.contains("personal_vpn_uri: null"), "{redacted}");
    }

    #[test]
    fn validate_diag_filename_blocks_traversal_and_accepts_expected_pattern() {
        assert_eq!(
            validate_diag_filename("zerodpi-diag-20261215-213000.txt"),
            Some("zerodpi-diag-20261215-213000.txt")
        );
        for bad in [
            "",
            "../secret.txt",
            "zerodpi-diag-20261215-213000.log",
            "zerodpi-diag-20261215-21300.txt",
            "a/zerodpi-diag-20261215-213000.txt",
            "zerodpi-diag-20261215\\213000.txt",
            "zerodpi-diag-abcdefgh-123456.txt",
            "zerodpi-diag-20261215-213000.txt ",
        ] {
            assert_eq!(validate_diag_filename(bad), None, "should reject {bad:?}");
        }
    }

    #[test]
    fn read_latest_log_lines_skips_check_update_when_service_log_exists() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "zdpi_gui_log_pick_{}_{}",
            std::process::id(),
            nonce
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let svc_log = dir.join("run-policy_1.log");
        let upd_log = dir.join("check-update_2.log");
        {
            let mut f = fs::File::create(&svc_log).unwrap();
            use std::io::Write;
            writeln!(f, "service line 1").unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_100))
                .unwrap();
        }
        {
            let mut f = fs::File::create(&upd_log).unwrap();
            use std::io::Write;
            writeln!(f, "update line 1").unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_200))
                .unwrap();
        }

        let (chosen, lines) = read_latest_log_lines_from_roots(std::slice::from_ref(&dir), 50);
        assert!(
            chosen
                .as_deref()
                .is_some_and(|p| p.ends_with("run-policy_1.log")),
            "chosen={chosen:?}"
        );
        assert_eq!(lines, vec!["service line 1".to_string()]);

        // When only check-update logs exist, fall back to check-update_2.log
        fs::remove_file(&svc_log).unwrap();
        let (chosen2, lines2) = read_latest_log_lines_from_roots(std::slice::from_ref(&dir), 50);
        assert!(
            chosen2
                .as_deref()
                .is_some_and(|p| p.ends_with("check-update_2.log")),
            "chosen2={chosen2:?}"
        );
        assert_eq!(lines2, vec!["update line 1".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_user_tg_proxy_enabled_roundtrips_and_preserves_relay_url() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("zdpi_gui_tg_cfg_{}_{}", std::process::id(), nonce));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg_path = dir.join("config.yaml");
        fs::write(
            &cfg_path,
            "zapret_dir: \"auto\"\nrouting:\n  tg_relay_url: \"wss://worker.dev/relay\"\n",
        )
        .unwrap();

        assert!(!load_saved_tg_proxy_enabled(&dir));
        persist_user_tg_proxy_enabled(&dir, true);
        assert!(load_saved_tg_proxy_enabled(&dir));
        assert_eq!(
            load_saved_tg_relay_url(&dir).as_deref(),
            Some("wss://worker.dev/relay")
        );

        persist_user_tg_proxy_enabled(&dir, false);
        assert!(!load_saved_tg_proxy_enabled(&dir));
        assert_eq!(
            load_saved_tg_relay_url(&dir).as_deref(),
            Some("wss://worker.dev/relay")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn auth_url_minter_rotates_one_time_exchange_code_after_redemption() {
        async fn send_get(addr: SocketAddr, path: &str) -> (u16, String) {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
            s.write_all(req.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let hdr = String::from_utf8_lossy(&buf[..sep]).to_string();
            let code = hdr
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap();
            (code, hdr)
        }

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("zdpi_gui_minter_{}_{}", std::process::id(), nonce));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let cfg = GuiConfig::with_random_token(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            dir.clone(),
            Some(r"\\.\pipe\zerodpi_gui_minter_nonexistent".to_string()),
        )
        .unwrap();
        let srv = GuiServer::bind(cfg).await.unwrap();
        let addr = srv.local_addr();
        let initial_url = srv.auth_url();
        let initial_path = initial_url
            .split_once(&addr.to_string())
            .map(|(_, p)| p.to_string())
            .unwrap();
        let minter = srv.auth_url_minter();

        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = srv.run_until_shutdown(rx).await;
        });

        let (code1, hdr1) = send_get(addr, &initial_path).await;
        assert_eq!(code1, 302);
        assert!(hdr1.to_ascii_lowercase().contains("set-cookie:"), "{hdr1}");

        // Reusing the one-time initial exchange code must fail with 403.
        let (code_reuse, _) = send_get(addr, &initial_path).await;
        assert_eq!(code_reuse, 403);

        // Minting a fresh URL enables exactly one more redemption on a clean incognito WebView.
        let fresh_url = minter.mint_fresh_auth_url().unwrap();
        assert_ne!(fresh_url, initial_url);
        let fresh_path = fresh_url
            .split_once(&addr.to_string())
            .map(|(_, p)| p.to_string())
            .unwrap();

        let (code2, hdr2) = send_get(addr, &fresh_path).await;
        assert_eq!(code2, 302);
        assert!(hdr2.to_ascii_lowercase().contains("set-cookie:"), "{hdr2}");

        let (code_reuse2, _) = send_get(addr, &fresh_path).await;
        assert_eq!(code_reuse2, 403);

        let _ = tx.send(());
        let _ = task.await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_tg_relay_url_accepts_wss_cfproxy_and_bare_domains() {
        assert_eq!(validate_tg_relay_url("").unwrap(), None);
        assert!(validate_tg_relay_url("https://bad.example.com").is_err());
        assert_eq!(
            validate_tg_relay_url("wss://my-worker.workers.dev/ws").unwrap(),
            Some("wss://my-worker.workers.dev/ws".to_string())
        );
        assert_eq!(
            validate_tg_relay_url("cfproxy://proxy.example.com").unwrap(),
            Some("cfproxy://proxy.example.com".to_string())
        );
        assert_eq!(
            validate_tg_relay_url("proxy.example.com").unwrap(),
            Some("cfproxy://proxy.example.com".to_string())
        );
    }

    #[test]
    fn build_explorer_uri_cmdline_validates_and_quotes_tg_uri() {
        let ok = build_explorer_uri_cmdline(
            r"C:\Windows\explorer.exe",
            "tg://proxy?server=127.0.0.1&port=14443&secret=dd7a65726f6470697467777370726f7879",
        )
        .unwrap();
        assert_eq!(
            ok,
            r#""C:\Windows\explorer.exe" "tg://proxy?server=127.0.0.1&port=14443&secret=dd7a65726f6470697467777370726f7879""#
        );
        assert!(build_explorer_uri_cmdline("explorer.exe", "").is_none());
        assert!(build_explorer_uri_cmdline("explorer.exe", "tg://bad\"quote").is_none());
        assert!(build_explorer_uri_cmdline("explorer.exe", "tg://bad\ncrlf").is_none());
    }

    #[tokio::test]
    async fn ping_vpn_endpoints_dedup_rejects_private_and_measures_public_order() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let endpoints = vec![
            ("127.0.0.1".to_string(), port),
            ("0.0.0.0".to_string(), 1),
            ("10.0.0.1".to_string(), 443),
            ("127.0.0.1".to_string(), port),
            (String::new(), 443),
        ];
        let rtts = ping_vpn_endpoints_dedup(&endpoints, Duration::from_millis(300)).await;
        assert_eq!(rtts, vec![None, None, None, None, None]);
        drop(listener);
    }
}
