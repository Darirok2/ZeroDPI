//! Pure-Tokio authenticated loopback-only HTTP/1.1 backend for `zerodpi-gui` (Z-903).

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader as StdBufReader, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use zerodpi_core::{
    AppConfig, CacheStore, QrEcLevel, SyncBundleV1, SyncTgProxyConfig, encode_compact_qr_code,
    encode_qr, encode_sync_code, patch_yaml_section_key, render_qr_svg,
};
use zerodpi_engine::{
    BranchKind, StrategyGenome, builtin_fallback_seeds, is_hard_protected_domain,
};
use zerodpi_router::{
    PersonalVpnProfile, SubscriptionNode, build_hybrid_policy_from_scan,
    export_singbox_hybrid_json, resolve_subscription_url,
};
use zerodpi_tgproxy::{
    DEFAULT_LOCAL_MTPROTO_SECRET_HEX, TgProxyConfig, TgProxyStats, build_tg_mtproto_links,
    build_tg_socks_links, run_tg_proxy_on_listener,
};
use zerodpi_tray::ipc_client::{
    IpcRequest, append_domain_and_reload, normalize_user_domain, query_service_snapshot,
    remove_domain_and_reload, send_ipc_request,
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
    running: bool,
    finished: bool,
    success: bool,
    cancelled: bool,
    mode: String,
    progress: u8,
    status_line: String,
    lines: Vec<String>,
    discovered: Vec<DiscoveredStrategy>,
    domain_matrix: Vec<String>,
}

static TGWS_GEN: AtomicU64 = AtomicU64::new(1);

struct TgWsHandle {
    id: u64,
    bind_addr: SocketAddr,
    secret_hex: String,
    stats: Arc<TgProxyStats>,
    shutdown_tx: watch::Sender<bool>,
}

struct GuiState {
    bind_port: u16,
    zapret_dir: PathBuf,
    pipe_name: Option<String>,
    auth_token: String,
    csrf_token: String,
    exchange_code: Mutex<Option<String>>,
    last_activity_epoch_secs: Arc<AtomicU64>,
    probe: Mutex<ProbeState>,
    probe_gen: Arc<AtomicU64>,
    probe_pid: Arc<AtomicU32>,
    probe_cancel: Arc<AtomicBool>,
    tgws: Mutex<Option<TgWsHandle>>,
    subscription_nodes: Mutex<Vec<SubscriptionNode>>,
    subscription_title: Mutex<Option<String>>,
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

pub struct GuiServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<GuiState>,
}

impl GuiServer {
    pub async fn bind(config: GuiConfig) -> Result<Self> {
        validate_loopback_addr(config.bind_addr)?;
        if config.auth_token.is_empty() {
            bail!("GUI auth_token must not be empty");
        }
        let listener = TcpListener::bind(config.bind_addr)
            .await
            .with_context(|| format!("failed to bind zerodpi-gui on {}", config.bind_addr))?;
        let local_addr = listener.local_addr()?;
        validate_loopback_addr(local_addr)?;
        let csrf_token = generate_bearer_token()?;
        let exchange_code = generate_bearer_token()?;
        let state = Arc::new(GuiState {
            bind_port: local_addr.port(),
            zapret_dir: config.zapret_dir,
            pipe_name: config.pipe_name,
            auth_token: config.auth_token,
            csrf_token,
            exchange_code: Mutex::new(Some(exchange_code)),
            last_activity_epoch_secs: Arc::new(AtomicU64::new(current_epoch_secs())),
            probe: Mutex::new(ProbeState::default()),
            probe_gen: Arc::new(AtomicU64::new(0)),
            probe_pid: Arc::new(AtomicU32::new(0)),
            probe_cancel: Arc::new(AtomicBool::new(false)),
            tgws: Mutex::new(None),
            subscription_nodes: Mutex::new(Vec::new()),
            subscription_title: Mutex::new(None),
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

    pub fn session_cookie_name(&self) -> String {
        session_cookie_name_for_port(self.local_addr.port())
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
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let state = Arc::clone(&self.state);
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, state).await;
                            });
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            }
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
    if let Ok(cur) = std::env::current_exe()
        && let Some(dir) = cur.parent()
    {
        let sibling = dir.join(if cfg!(windows) {
            "zerodpi.exe"
        } else {
            "zerodpi"
        });
        if sibling.is_file() {
            return sibling;
        }
    }
    let local = zapret_dir.join(if cfg!(windows) {
        "zerodpi.exe"
    } else {
        "zerodpi"
    });
    if local.is_file() {
        return local;
    }
    PathBuf::from("zerodpi")
}

fn read_hostlist(zapret_dir: &Path, filename: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut dirs = vec![zapret_dir.join("lists")];
    if let Ok(pf) = std::env::var("ProgramFiles")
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
    let mut reader = BufReader::new(stream);
    let mut head_bytes = 0usize;
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(IO_TIMEOUT, reader.read_line(&mut line)).await??;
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

    let mut headers = HashMap::new();
    for line in lines.iter().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        bail!("body too large");
    }
    let mut body = vec![0u8; content_len];
    if content_len > 0 {
        tokio::time::timeout(IO_TIMEOUT, reader.read_exact(&mut body)).await??;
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
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(body).await?;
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
    stream.write_all(hdr.as_bytes()).await?;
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
    let req = match read_http_request(&mut stream).await {
        Ok(r) => r,
        Err(_) => return Ok(()),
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
            let (service, tcp_1080_listening) = tokio::task::spawn_blocking(move || {
                (
                    query_service_snapshot(pipe.as_deref()),
                    probe_tcp_loopback(1080),
                )
            })
            .await?;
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
            let default_strategy = seeds
                .first()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .unwrap_or("builtin")
                .to_string();
            let tgws_listening =
                state.tgws.lock().ok().is_some_and(|g| g.is_some()) || tcp_1080_listening;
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
                    "service": service,
                    "tgws_listening": tgws_listening,
                    "builtin_strategies": seeds,
                }),
            )
            .await?;
        }
        ("POST", "/api/service/reload") => {
            let pipe = state.pipe_name.clone();
            let res = tokio::task::spawn_blocking(move || {
                send_ipc_request(
                    pipe.as_deref(),
                    &IpcRequest::ReloadLists,
                    Duration::from_secs(2),
                )
            })
            .await??;
            match res {
                zerodpi_tray::ipc_client::IpcResponse::Reloaded {
                    strategy_name,
                    generation,
                    ..
                } => {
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
                zerodpi_tray::ipc_client::IpcResponse::Error { message } => {
                    write_err(
                        stream,
                        502,
                        &format!("Ошибка службы при обновлении списков: {message}"),
                    )
                    .await?;
                }
                other => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "message": format!("Ответ службы: {other:?}") }),
                    )
                    .await?;
                }
            }
        }
        ("POST", "/api/service/action") => {
            let parsed: ServiceActionReq = serde_json::from_slice(&req.body)?;
            let exe = resolve_cli_exe(&state.zapret_dir);
            let args: Vec<&str> = match parsed.action.as_str() {
                "stop" => vec!["stop-service"],
                "rollback_preview" => vec!["rollback", "--dry-run"],
                "rollback" => {
                    if !parsed.confirm {
                        write_err(stream, 400, "rollback requires explicit confirm=true").await?;
                        return Ok(());
                    }
                    vec!["rollback", "--remove-zerodpi"]
                }
                "uninstall" => {
                    if !parsed.confirm {
                        write_err(stream, 400, "uninstall requires explicit confirm=true").await?;
                        return Ok(());
                    }
                    vec!["uninstall-service"]
                }
                "start" => {
                    let dir = state.zapret_dir.clone();
                    let active_genome = load_active_or_fallback_genome(&dir);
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
            let owned_args: Vec<String> = args.into_iter().map(str::to_string).collect();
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
                    let err_msg = if combined.is_empty() {
                        format!("Ошибка выполнения команды (код {:?})", o.status.code())
                    } else {
                        combined
                    };
                    write_err(stream, 500, &err_msg).await?;
                }
                Err(e) => {
                    write_err(stream, 500, &format!("Ошибка запуска zerodpi: {e}")).await?;
                }
            }
        }
        ("POST", "/api/probe/start") => {
            let parsed: ProbeStartReq = serde_json::from_slice(&req.body)?;
            let is_full = parsed.mode == "full";
            let (pop, gens) = if is_full { ("16", "4") } else { ("8", "2") };
            let init_max_gens: usize = if is_full { 4 } else { 2 };
            let already_running = {
                let mut guard = state.probe.lock().unwrap();
                if guard.running {
                    true
                } else {
                    guard.running = true;
                    guard.finished = false;
                    guard.success = false;
                    guard.cancelled = false;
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
                    false
                }
            };
            if already_running {
                write_err(stream, 400, "автоподбор уже выполняется").await?;
                return Ok(());
            }

            #[cfg(windows)]
            if !is_elevated_admin() {
                {
                    let mut guard = state.probe.lock().unwrap();
                    guard.running = false;
                    guard.finished = true;
                    guard.success = false;
                    guard.cancelled = false;
                    guard.progress = 0;
                    guard.status_line = "Требуются права администратора".to_string();
                    guard.lines.push(
                        "Ошибка: реальный подбор стратегий (WinDivert) требует прав администратора. Перезапустите ZeroDPI от имени администратора."
                            .to_string(),
                    );
                }
                write_json(stream, 200, &serde_json::json!({ "ok": true })).await?;
                return Ok(());
            }

            state.probe_cancel.store(false, Ordering::SeqCst);
            let my_gen = state.probe_gen.fetch_add(1, Ordering::SeqCst) + 1;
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
                    .args(["evolve", "--pop", pop, "--gens", gens])
                    .current_dir(dir)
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
                        let mut g = st_clone.probe.lock().unwrap();
                        if was_cancelled {
                            g.running = false;
                            g.finished = true;
                            g.success = false;
                            g.cancelled = true;
                            g.progress = 0;
                        } else {
                            g.running = false;
                            g.finished = true;
                            g.success = ok;
                            g.progress = if ok { 100 } else { 0 };
                            if ok {
                                g.status_line = "Подбор завершён".to_string();
                            } else if !g.status_line.starts_with("Ошибка") {
                                g.status_line = "Подбор завершился с ошибкой".to_string();
                            }
                        }
                    }
                    Err(e) => {
                        st_clone.probe_pid.store(0, Ordering::SeqCst);
                        if st_clone.probe_gen.load(Ordering::SeqCst) != my_gen {
                            return;
                        }
                        let mut g = st_clone.probe.lock().unwrap();
                        g.running = false;
                        g.finished = true;
                        g.success = false;
                        g.cancelled = false;
                        g.progress = 0;
                        g.status_line = format!("Ошибка запуска zerodpi.exe: {e}");
                        g.lines.push(format!("Ошибка запуска zerodpi.exe: {e}"));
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
            state.probe_gen.fetch_add(1, Ordering::SeqCst);
            let pid = state.probe_pid.swap(0, Ordering::SeqCst);
            if pid != 0 {
                let _ = tokio::task::spawn_blocking(move || terminate_process_by_pid(pid)).await;
            }
            {
                let mut g = state.probe.lock().unwrap();
                g.running = false;
                g.finished = true;
                g.success = false;
                g.cancelled = true;
                g.progress = 0;
                g.status_line = "Подбор остановлен пользователем".to_string();
                if pid != 0 {
                    g.lines.push(
                        "[ZeroDPI] Подбор остановлен пользователем. Если служба ZeroDPI была на паузе, сторож восстановит её автоматически."
                            .to_string(),
                    );
                }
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
            let exe = resolve_cli_exe(&state.zapret_dir);
            let dir = state.zapret_dir.clone();
            let id_cmd = id.clone();
            let out = tokio::task::spawn_blocking(move || {
                hidden_command(&exe)
                    .args(["apply", &id_cmd, "--apply", "--stop-zapret"])
                    .current_dir(dir)
                    .output()
            })
            .await?;
            match out {
                Ok(o) if o.status.success() => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "message": format!("Стратегия {id} применена") }),
                    )
                    .await?;
                }
                Ok(o) => {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    let combined = format!("{stderr}\n{stdout}").trim().to_string();
                    let err_msg = if combined.is_empty() {
                        format!("Ошибка применения стратегии (код {:?})", o.status.code())
                    } else {
                        combined
                    };
                    write_err(stream, 500, &err_msg).await?;
                }
                Err(e) => {
                    write_err(stream, 500, &format!("Ошибка запуска: {e}")).await?;
                }
            }
        }
        ("GET", "/api/routes") => {
            let split = read_hostlist(&state.zapret_dir, "list-general-user.txt");
            let direct = read_hostlist(&state.zapret_dir, "list-exclude-user.txt");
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
                let cfg = AppConfig::load_or_default(&cfg_path).unwrap_or_default();
                write_json(stream, 200, &build_vpn_status_json(&cfg, state)).await?;
                return Ok(());
            }
            let profile = match PersonalVpnProfile::parse(trimmed) {
                Ok(p) => p,
                Err(e) => {
                    write_err(stream, 400, &format!("Некорректный VPN-ключ: {e}")).await?;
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
            let res = tokio::task::spawn_blocking(move || build_singbox_export_json(&dir)).await?;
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
            let (managed, addr, secret, snap, last_error) = {
                let guard = state.tgws.lock().unwrap();
                if let Some(ref h) = *guard {
                    (
                        true,
                        h.bind_addr,
                        h.secret_hex.clone(),
                        Some(h.stats.snapshot()),
                        h.stats.last_error(),
                    )
                } else {
                    (
                        false,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080),
                        DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string(),
                        None,
                        None,
                    )
                }
            };
            let external = if managed {
                false
            } else {
                tokio::task::spawn_blocking(|| probe_tcp_loopback(1080)).await?
            };
            let listening = managed || external;
            let (mtproto_link, mtproto_https) = build_tg_mtproto_links(addr, &secret);
            let (socks_link, _) = build_tg_socks_links(addr);
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "listening": listening,
                    "managed": managed,
                    "external": external,
                    "addr": addr.to_string(),
                    "mtproto_link": mtproto_link,
                    "mtproto_https": mtproto_https,
                    "socks_link": socks_link,
                    "secret": secret,
                    "tg_ws_tunneled": snap.map_or(0, |s| s.tg_ws_tunneled),
                    "mtproto_tunneled": snap.map_or(0, |s| s.mtproto_tunneled),
                    "active_connections": snap.map_or(0, |s| s.active_connections),
                    "ws_errors": snap.map_or(0, |s| s.ws_errors),
                    "last_error": last_error,
                }),
            )
            .await?;
        }
        ("POST", "/api/tgws/start") => {
            let already = state.tgws.lock().unwrap().is_some();
            if already {
                write_json(
                    stream,
                    200,
                    &serde_json::json!({ "ok": true, "external": false, "message": "TG WS-Proxy уже запущен на 127.0.0.1:1080" }),
                )
                .await?;
                return Ok(());
            }
            let req_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080);
            let listener = match TcpListener::bind(req_addr).await {
                Ok(l) => l,
                Err(e) if probe_tcp_loopback(1080) => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "external": true,
                            "message": format!("Порт 1080 уже занят другим процессом ({e})")
                        }),
                    )
                    .await?;
                    return Ok(());
                }
                Err(e) => {
                    write_err(
                        stream,
                        500,
                        &format!("Не удалось открыть 127.0.0.1:1080: {e}"),
                    )
                    .await?;
                    return Ok(());
                }
            };
            let actual_addr = listener.local_addr().unwrap_or(req_addr);
            let secret_hex = DEFAULT_LOCAL_MTPROTO_SECRET_HEX.to_string();
            let cfg = TgProxyConfig {
                bind_addr: actual_addr,
                split_client_hello: true,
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
            *state.tgws.lock().unwrap() = Some(TgWsHandle {
                id: handle_id,
                bind_addr: actual_addr,
                secret_hex: secret_hex.clone(),
                stats,
                shutdown_tx,
            });
            let (mtproto_link, _) = build_tg_mtproto_links(actual_addr, &secret_hex);
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "external": false,
                    "message": format!("TG MTProto/WS-Proxy запущен на {actual_addr}"),
                    "mtproto_link": mtproto_link
                }),
            )
            .await?;
        }
        ("POST", "/api/tgws/stop") => {
            let handle = state.tgws.lock().unwrap().take();
            if let Some(h) = handle {
                let _ = h.shutdown_tx.send(true);
                tokio::time::sleep(Duration::from_millis(60)).await;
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
                    &serde_json::json!({ "ok": true, "message": "TG WS-Proxy не запущен в окне Desktop" }),
                )
                .await?;
            }
        }
        ("GET", "/api/diag/logs") => {
            let dir = state.zapret_dir.clone();
            let lines = tokio::task::spawn_blocking(move || read_latest_log_lines(&dir)).await?;
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "lines": lines }),
            )
            .await?;
        }
        ("POST", "/api/diag/run") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let dir = state.zapret_dir.clone();
            let out = tokio::task::spawn_blocking(move || {
                hidden_command(&exe)
                    .args(["doctor"])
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
            let qr_res = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
                let genome = load_active_or_fallback_genome(&dir);
                let needs_tunnel = load_needs_tunnel_hosts(&dir);
                let tg = SyncTgProxyConfig {
                    enabled: true,
                    listen_addr: "127.0.0.1:1080".to_string(),
                    relay_url: None,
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
                    "check_updates": cfg.hub.check_updates
                }),
            )
            .await?;
        }
        ("POST", "/api/settings") => {
            let parsed: UpdateSettingsReq = serde_json::from_slice(&req.body)?;
            let cfg_path = state.zapret_dir.join("config.yaml");
            if let Some(v) = parsed.auto_report {
                patch_yaml_section_key(
                    &cfg_path,
                    "hub",
                    "auto_report",
                    if v { "true" } else { "false" },
                )?;
            }
            if let Some(v) = parsed.check_updates {
                patch_yaml_section_key(
                    &cfg_path,
                    "hub",
                    "check_updates",
                    if v { "true" } else { "false" },
                )?;
            }
            write_json(stream, 200, &serde_json::json!({ "ok": true })).await?;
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
        guard
            .iter()
            .enumerate()
            .map(|(idx, n)| {
                serde_json::json!({
                    "index": idx,
                    "name": n.name,
                    "protocol": n.protocol,
                    "summary": n.summary,
                    "selected": node_name.as_deref() == Some(n.name.as_str()),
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

fn load_active_or_fallback_genome(zapret_dir: &Path) -> StrategyGenome {
    let mut candidates = vec![zapret_dir.join("data").join("active_policy.json")];
    if let Ok(pd) = std::env::var("ProgramData")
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

fn load_needs_tunnel_hosts(zapret_dir: &Path) -> Vec<String> {
    let mut candidates = vec![zapret_dir.join("data").join("cache.db")];
    if let Ok(pd) = std::env::var("ProgramData")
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

fn build_singbox_export_json(zapret_dir: &Path) -> Result<String> {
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
    let extra_vpn_hosts = load_needs_tunnel_hosts(zapret_dir);
    let tg_addr = Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080));
    let mut policy = build_hybrid_policy_from_scan(None, tg_addr, None, &extra_vpn_hosts);
    policy
        .extra_direct_suffixes
        .extend(read_hostlist(zapret_dir, "list-exclude-user.txt"));
    for dom in read_hostlist(zapret_dir, "list-general-user.txt") {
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

fn read_latest_log_lines(zapret_dir: &Path) -> Vec<String> {
    let mut roots = vec![zapret_dir.join("logs")];
    if let Ok(pd) = std::env::var("ProgramData")
        && !pd.trim().is_empty()
    {
        roots.push(PathBuf::from(pd.trim()).join("ZeroDPI").join("logs"));
    }
    if let Ok(la) = std::env::var("LOCALAPPDATA")
        && !la.trim().is_empty()
    {
        roots.push(PathBuf::from(la.trim()).join("ZeroDPI").join("logs"));
    }

    let mut files = Vec::new();
    for root in roots {
        collect_log_files_recursive(&root, 0, &mut files);
    }
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let Some((_, latest)) = files.last() else {
        return vec!["Логи диагностики пока не созданы.".to_string()];
    };
    let Ok(raw) = fs::read_to_string(latest) else {
        return vec!["Не удалось прочитать файл логов.".to_string()];
    };
    let lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
    let skip = lines.len().saturating_sub(60);
    lines.into_iter().skip(skip).collect()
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
}
