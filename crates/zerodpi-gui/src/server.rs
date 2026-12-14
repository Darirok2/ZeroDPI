//! Pure-Tokio authenticated loopback-only HTTP/1.1 backend for `zerodpi-gui` (Z-903).

use std::collections::HashMap;
use std::fs;
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use zerodpi_core::{
    AppConfig, QrEcLevel, QrMatrix, SyncBundleV1, SyncTgProxyConfig, encode_qr, encode_sync_code,
    render_qr_svg,
};
use zerodpi_engine::{
    BranchKind, StrategyGenome, builtin_fallback_seeds, is_hard_protected_domain,
};
use zerodpi_tray::ipc_client::{
    IpcRequest, append_domain_and_reload, normalize_user_domain, query_service_snapshot,
    send_ipc_request,
};
use zerodpi_tray::local_bridge::{
    constant_time_xor_eq, generate_bearer_token, validate_loopback_addr,
};

use crate::ui::{APP_JS, FAVICON_ICO, FAVICON_SVG, INDEX_HTML};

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

#[derive(Debug, Clone, Default, Serialize)]
struct ProbeState {
    running: bool,
    finished: bool,
    success: bool,
    mode: String,
    lines: Vec<String>,
}

struct GuiState {
    zapret_dir: PathBuf,
    pipe_name: Option<String>,
    auth_token: String,
    csrf_token: String,
    exchange_code: Mutex<Option<String>>,
    probe: Mutex<ProbeState>,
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
            zapret_dir: config.zapret_dir,
            pipe_name: config.pipe_name,
            auth_token: config.auth_token,
            csrf_token,
            exchange_code: Mutex::new(Some(exchange_code)),
            probe: Mutex::new(ProbeState::default()),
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
    let path = zapret_dir.join("lists").join(filename);
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(ToString::to_string)
        .collect()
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

fn is_allowed_origin(origin: &str) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    lower.starts_with("http://127.0.0.1:")
        || lower == "http://127.0.0.1"
        || lower.starts_with("http://localhost:")
        || lower == "http://localhost"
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

async fn write_auth_cookie_redirect(stream: &mut TcpStream, session_token: &str) -> Result<()> {
    let hdr = format!(
        "HTTP/1.1 302 Found\r\n\
         Location: /\r\n\
         Set-Cookie: zdpi_gui_session={session_token}; HttpOnly; SameSite=Strict; Path=/\r\n\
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
struct UpdateSettingsReq {
    auto_report: Option<bool>,
    check_updates: Option<bool>,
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
    if let Some(origin) = req.headers.get("origin")
        && !is_allowed_origin(origin)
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
        ("GET", "/auth") => {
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
            write_auth_cookie_redirect(stream, &state.auth_token).await?;
            return Ok(());
        }
        ("GET", "/") | ("GET", "/index.html") => {
            let cookie_tok = extract_cookie(&req.headers, "zdpi_gui_session").unwrap_or("");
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
            let cookie_ok = extract_cookie(&req.headers, "zdpi_gui_session")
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
        let cookie_ok = extract_cookie(&req.headers, "zdpi_gui_session")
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
            let service = query_service_snapshot(state.pipe_name.as_deref());
            let seeds = builtin_fallback_seeds(&[])
                .into_iter()
                .map(|g| serde_json::json!({ "name": g.name, "branches": g.branches.len() }))
                .collect::<Vec<_>>();
            let default_strategy = seeds
                .first()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()))
                .unwrap_or("builtin")
                .to_string();
            let tgws_listening = probe_tcp_loopback(1080);
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "zapret_dir": state.zapret_dir.display().to_string(),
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
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "message": format!("Служба: {res:?}") }),
            )
            .await?;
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
                    let strat = builtin_fallback_seeds(&[])
                        .into_iter()
                        .next()
                        .map(|g| g.name)
                        .unwrap_or_else(|| "general".to_string());
                    let out = Command::new(&exe)
                        .args(["apply", &strat, "--apply"])
                        .current_dir(&state.zapret_dir)
                        .output();
                    let msg = match out {
                        Ok(o) if o.status.success() => "Служба запущена".to_string(),
                        Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
                        Err(e) => format!("{e}"),
                    };
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "message": msg }),
                    )
                    .await?;
                    return Ok(());
                }
                _ => {
                    write_err(stream, 400, "unknown service action").await?;
                    return Ok(());
                }
            };
            let out = Command::new(&exe)
                .args(&args)
                .current_dir(&state.zapret_dir)
                .output();
            let msg = match out {
                Ok(o) => {
                    let stdout = String::from_utf8_lossy(&o.stdout);
                    let stderr = String::from_utf8_lossy(&o.stderr);
                    format!("{stdout} {stderr}").trim().to_string()
                }
                Err(e) => format!("{e}"),
            };
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "message": msg }),
            )
            .await?;
        }
        ("POST", "/api/probe/start") => {
            let parsed: ProbeStartReq = serde_json::from_slice(&req.body)?;
            let is_full = parsed.mode == "full";
            let (pop, gens) = if is_full { ("24", "6") } else { ("12", "3") };
            let already_running = {
                let mut guard = state.probe.lock().unwrap();
                if guard.running {
                    true
                } else {
                    guard.running = true;
                    guard.finished = false;
                    guard.success = false;
                    guard.mode = parsed.mode.clone();
                    guard.lines = vec![format!(
                        "[ZeroDPI] Запуск автоподбора ({})...",
                        if is_full {
                            "Полный"
                        } else {
                            "Быстрый"
                        }
                    )];
                    false
                }
            };
            if already_running {
                write_err(stream, 400, "автоподбор уже выполняется").await?;
                return Ok(());
            }
            let st_clone = Arc::clone(state);
            let exe = resolve_cli_exe(&state.zapret_dir);
            let dir = state.zapret_dir.clone();
            std::thread::spawn(move || {
                let res = Command::new(exe)
                    .args(["evolve", "--pop", pop, "--gens", gens, "--dry-run"])
                    .current_dir(dir)
                    .output();
                let mut guard = st_clone.probe.lock().unwrap();
                guard.running = false;
                guard.finished = true;
                match res {
                    Ok(o) => {
                        guard.success = o.status.success();
                        let combined = format!(
                            "{}\n{}",
                            String::from_utf8_lossy(&o.stdout),
                            String::from_utf8_lossy(&o.stderr)
                        );
                        for l in combined.lines().filter(|s| !s.trim().is_empty()).take(30) {
                            guard.lines.push(l.to_string());
                        }
                    }
                    Err(e) => {
                        guard.success = false;
                        guard.lines.push(format!("Ошибка запуска zerodpi.exe: {e}"));
                    }
                }
            });
            write_json(stream, 200, &serde_json::json!({ "ok": true })).await?;
        }
        ("GET", "/api/probe/status") => {
            let snap = state.probe.lock().unwrap().clone();
            write_json(stream, 200, &snap).await?;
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
            let out = Command::new(&exe)
                .args(["apply", &id, "--apply"])
                .current_dir(&state.zapret_dir)
                .output();
            let msg = match out {
                Ok(o) if o.status.success() => format!("Стратегия {id} применена"),
                Ok(o) => format!("Ошибка: {}", String::from_utf8_lossy(&o.stderr).trim()),
                Err(e) => format!("Ошибка запуска: {e}"),
            };
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "message": msg }),
            )
            .await?;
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
            let norm = match normalize_user_domain(&parsed.domain) {
                Ok(d) => d,
                Err(e) => {
                    write_err(stream, 400, &e.to_string()).await?;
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
        ("POST", "/api/routes/export-singbox") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let out = Command::new(&exe)
                .args(["export-tunnel", "--format", "singbox"])
                .current_dir(&state.zapret_dir)
                .output();
            let text = match out {
                Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
                Err(e) => format!("Не удалось вызвать export-tunnel: {e}"),
            };
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "output": text }),
            )
            .await?;
        }
        ("GET", "/api/tgws/status") => {
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "listening": probe_tcp_loopback(1080) }),
            )
            .await?;
        }
        ("POST", "/api/tgws/start") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let child = Command::new(&exe)
                .args(["tg-proxy", "--listen", "127.0.0.1:1080"])
                .current_dir(&state.zapret_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            match child {
                Ok(_) => {
                    write_json(
                        stream,
                        200,
                        &serde_json::json!({ "ok": true, "message": "TG WS-Proxy запускается на 127.0.0.1:1080" }),
                    )
                    .await?;
                }
                Err(e) => {
                    write_err(stream, 500, &format!("Не удалось запустить tg-proxy: {e}")).await?;
                }
            }
        }
        ("GET", "/api/diag/logs") => {
            let lines = read_latest_log_lines(&state.zapret_dir);
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "lines": lines }),
            )
            .await?;
        }
        ("POST", "/api/diag/run") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let out = Command::new(&exe)
                .args(["doctor"])
                .current_dir(&state.zapret_dir)
                .output();
            let output = match out {
                Ok(o) => format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )
                .trim()
                .to_string(),
                Err(e) => format!("Не удалось запустить doctor: {e}"),
            };
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "output": output }),
            )
            .await?;
        }
        ("GET", "/api/qr") => {
            let genome = builtin_fallback_seeds(&[])
                .into_iter()
                .next()
                .context("no fallback strategy available")?;
            let tg = SyncTgProxyConfig {
                enabled: true,
                listen_addr: "127.0.0.1:1080".to_string(),
                relay_url: None,
                split_client_hello: true,
            };
            let (bundle, code, qr) = build_qr_sync_bundle(&genome, tg)?;
            let svg = render_qr_svg(&qr, 2);
            write_json(
                stream,
                200,
                &serde_json::json!({
                    "ok": true,
                    "code": code,
                    "svg": svg,
                    "strategy": bundle.strategy_name,
                    "redacted": bundle.redacted
                }),
            )
            .await?;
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
            let mut cfg = AppConfig::load_or_default(&cfg_path)?;
            if let Some(v) = parsed.auto_report {
                cfg.hub.auto_report = v;
            }
            if let Some(v) = parsed.check_updates {
                cfg.hub.check_updates = v;
            }
            cfg.save_yaml_atomic(&cfg_path)?;
            write_json(stream, 200, &serde_json::json!({ "ok": true })).await?;
        }
        ("POST", "/api/update/check") => {
            let exe = resolve_cli_exe(&state.zapret_dir);
            let out = Command::new(&exe)
                .args(["check-update", "--json"])
                .current_dir(&state.zapret_dir)
                .output();
            let output = match out {
                Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
                Err(e) => format!("Не удалось проверить обновления: {e}"),
            };
            write_json(
                stream,
                200,
                &serde_json::json!({ "ok": true, "output": output }),
            )
            .await?;
        }
        _ => {
            write_err(stream, 404, "not found").await?;
        }
    }
    Ok(())
}

/// Builds a redacted `SyncBundleV1`, encoded `zdpi-sync1:...` code, and fitting QR matrix.
/// Falls back to core TCP branches when the full genome exceeds QR Version 40-L byte capacity.
fn build_qr_sync_bundle(
    genome: &StrategyGenome,
    tg: SyncTgProxyConfig,
) -> Result<(SyncBundleV1, String, QrMatrix)> {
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
        let bundle =
            SyncBundleV1::from_genome(&candidate, "windows", tg.clone(), Vec::new(), Vec::new())?
                .into_redacted();
        let code = encode_sync_code(&bundle, true)?;
        match encode_qr(code.as_bytes(), QrEcLevel::L) {
            Ok(qr) => return Ok((bundle, code, qr)),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("strategy has no branches for QR export")))
}

fn read_latest_log_lines(zapret_dir: &Path) -> Vec<String> {
    let logs_dir = zapret_dir.join("logs");
    let Ok(entries) = fs::read_dir(&logs_dir) else {
        return vec!["Логи диагностики пока не созданы.".to_string()];
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    let Some(latest) = files.last() else {
        return vec!["Логи диагностики пока не созданы.".to_string()];
    };
    let Ok(raw) = fs::read_to_string(latest) else {
        return vec!["Не удалось прочитать файл логов.".to_string()];
    };
    let lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
    let skip = lines.len().saturating_sub(40);
    lines.into_iter().skip(skip).collect()
}
