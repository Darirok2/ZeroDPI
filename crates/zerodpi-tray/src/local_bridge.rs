//! Pure-Tokio authenticated loopback-only HTTP/1.1 local bridge (`127.0.0.1:18499`)
//! connecting the browser extension to ZeroDPI hostlists and Named Pipe IPC.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::ipc_client::{
    IpcRequest, IpcResponse, append_domain_and_reload, normalize_user_domain,
    query_service_snapshot, send_ipc_request,
};
use zerodpi_engine::is_hard_protected_domain;

pub const DEFAULT_BRIDGE_ADDR: &str = "127.0.0.1:18499";
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct BridgeConfig {
    pub bind_addr: SocketAddr,
    pub zapret_dir: PathBuf,
    pub pipe_name: Option<String>,
    pub bearer_token: String,
}

/// Validates that `addr` is strictly a loopback address (`127.0.0.0/8` or `::1`).
pub fn validate_loopback_addr(addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!(
            "refusing non-loopback bridge bind address {addr}; only loopback addresses are allowed"
        );
    }
    Ok(())
}

/// Generates a random 256-bit (32-byte, 64 lowercase hex chars) Bearer token using `ring::rand::SystemRandom`.
pub fn generate_bearer_token() -> Result<String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("SystemRandom failed generating 256-bit token"))?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Persists the Bearer token to `path` atomically with strict owner-only permissions.
pub fn save_token_file(path: &Path, token: &str) -> Result<()> {
    use std::io::Write as _;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create token dir {}", parent.display()))?;
    }

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("token"),
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("failed to create temp token file {}", tmp_path.display()))?;
        file.write_all(format!("{token}\n").as_bytes())
            .with_context(|| format!("failed to write temp token file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed to sync temp token file {}", tmp_path.display()))?;
    }

    if let Err(err) = apply_owner_only_file_permissions(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("failed to persist token file {}", path.display()));
    }

    Ok(())
}

#[cfg(unix)]
fn apply_owner_only_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to set 0600 on {}", path.display()))
}

#[cfg(windows)]
fn apply_owner_only_file_permissions(path: &Path) -> Result<()> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::{ACL, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR};

    const SE_FILE_OBJECT: u32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SDDL_REVISION_1: u32 = 1;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: i32 = 1;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: i32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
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
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    struct LocalSdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSdGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(self.0);
                }
            }
        }
    }

    fn current_user_sid_string() -> Option<String> {
        unsafe {
            let mut token: *mut c_void = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
                || token.is_null()
            {
                return None;
            }
            let mut needed: u32 = 0;
            let _ = GetTokenInformation(token, TOKEN_USER_CLASS, null_mut(), 0, &mut needed);
            if needed == 0 {
                let _ = CloseHandle(token);
                return None;
            }
            let mut buf = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
            let ok = GetTokenInformation(
                token,
                TOKEN_USER_CLASS,
                buf.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            );
            let _ = CloseHandle(token);
            if ok == 0 || (needed as usize) < std::mem::size_of::<TokenUser>() {
                return None;
            }
            let tu = &*(buf.as_ptr().cast::<TokenUser>());
            if tu.user.sid.is_null() {
                return None;
            }
            let mut raw_str: *mut u16 = null_mut();
            if ConvertSidToStringSidW(tu.user.sid, &mut raw_str) == 0 || raw_str.is_null() {
                return None;
            }
            let mut len = 0usize;
            while *raw_str.add(len) != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(raw_str, len));
            let _ = LocalFree(raw_str.cast::<c_void>());
            Some(s)
        }
    }

    // Protected DACL: Owner + Current User SID + SYSTEM + Builtin Admins Full Control (no Users/Everyone).
    let sddl = if let Some(sid) = current_user_sid_string() {
        format!("D:P(A;;FA;;;OW)(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)")
    } else {
        "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)".to_string()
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
    let _sd_guard = LocalSdGuard(sd);

    let mut dacl_present: i32 = 0;
    let mut dacl: *mut ACL = null_mut();
    let mut dacl_defaulted: i32 = 0;
    let got =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    if got == 0 || dacl_present == 0 || dacl.is_null() {
        bail!("GetSecurityDescriptorDacl failed");
    }

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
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
        bail!("SetNamedSecurityInfoW({}) failed: {rc}", path.display());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn apply_owner_only_file_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Constant-time byte-slice equality using XOR accumulation across the full length.
pub fn constant_time_xor_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Validates an HTTP `Authorization: Bearer <token>` header in constant time.
pub fn verify_bearer_token(expected_token: &str, auth_header: Option<&str>) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let Some((scheme, supplied)) = raw.trim().split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let supplied_token = supplied.trim();
    if expected_token.is_empty() || supplied_token.is_empty() {
        return false;
    }
    constant_time_xor_eq(expected_token.as_bytes(), supplied_token.as_bytes())
}

#[derive(Debug, Deserialize)]
struct DomainPayload {
    domain: String,
}

#[derive(Debug, Serialize)]
struct HealthBody {
    ok: bool,
    version: &'static str,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    ok: bool,
    error: String,
}

struct BridgeState {
    zapret_dir: PathBuf,
    pipe_name: Option<String>,
    bearer_token: String,
}

pub struct LocalBridgeServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    state: Arc<BridgeState>,
}

impl LocalBridgeServer {
    pub async fn bind(config: BridgeConfig) -> Result<Self> {
        validate_loopback_addr(config.bind_addr)?;
        if config.bearer_token.is_empty() {
            bail!("bridge bearer token must not be empty");
        }
        let listener = TcpListener::bind(config.bind_addr)
            .await
            .with_context(|| format!("failed to bind local bridge on {}", config.bind_addr))?;
        let local_addr = listener.local_addr()?;
        validate_loopback_addr(local_addr)?;

        let state = Arc::new(BridgeState {
            zapret_dir: config.zapret_dir,
            pipe_name: config.pipe_name,
            bearer_token: config.bearer_token,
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

    pub async fn run_until_shutdown(self, mut shutdown_rx: oneshot::Receiver<()>) -> Result<()> {
        let slots = Arc::new(tokio::sync::Semaphore::new(64));
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            if !peer_addr.ip().is_loopback() {
                                continue;
                            }
                            let Ok(permit) = slots.clone().try_acquire_owned() else { continue; };
                            let state = Arc::clone(&self.state);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = handle_connection(stream, state).await;
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

struct HttpRequest {
    method: String,
    path: String,
    origin: Option<String>,
    authorization: Option<String>,
    private_network_preflight: bool,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest> {
    let mut buffered = BufReader::new(stream);
    // Keep prefetched body bytes when the header budget expires.
    let mut reader = (&mut buffered).take(MAX_HEADER_BYTES as u64 + 1);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        bail!("connection closed before request line");
    }
    if request_line.len() > MAX_HEADER_BYTES {
        bail!("request line too large");
    }

    let parts: Vec<&str> = request_line
        .trim_end_matches(['\r', '\n'])
        .split(' ')
        .collect();
    if parts.len() != 3 {
        bail!("malformed HTTP request line");
    }
    let method = parts[0].to_ascii_uppercase();
    let raw_target = parts[1];
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    const SINGLETON_HEADERS: &[&str] = &[
        "content-length",
        "host",
        "authorization",
        "origin",
        "cookie",
        "x-zerodpi-token",
        "access-control-request-private-network",
    ];
    let mut total_header_bytes = request_line.len();
    let mut seen_singletons = std::collections::HashSet::new();
    let mut content_length: usize = 0;
    let mut origin = None;
    let mut authorization = None;
    let mut private_network_preflight = false;

    loop {
        let mut line = String::new();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            bail!("unexpected EOF in HTTP headers");
        }
        total_header_bytes += bytes_read;
        if total_header_bytes > MAX_HEADER_BYTES {
            bail!("HTTP headers exceed limit");
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        {
            let (name, val) = trimmed.split_once(':').context("invalid header")?;
            let name_lower = name.to_ascii_lowercase();
            if name.is_empty()
                || name.trim() != name
                || name_lower == "transfer-encoding"
                || (SINGLETON_HEADERS.contains(&name_lower.as_str())
                    && !seen_singletons.insert(name_lower.clone()))
            {
                bail!("unsupported or duplicate header");
            }
            let val_trimmed = val.trim();
            match name_lower.as_str() {
                "content-length" => {
                    if !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        bail!("invalid Content-Length");
                    }
                    content_length = val_trimmed
                        .parse::<usize>()
                        .context("invalid Content-Length")?;
                    if content_length > MAX_BODY_BYTES {
                        bail!("Content-Length exceeds {MAX_BODY_BYTES} byte limit");
                    }
                }
                "origin" => origin = Some(val_trimmed.to_string()),
                "authorization" => authorization = Some(val_trimmed.to_string()),
                "access-control-request-private-network" => {
                    private_network_preflight = val_trimmed.eq_ignore_ascii_case("true");
                }
                _ => {}
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        buffered.read_exact(&mut body).await?;
    }

    Ok(HttpRequest {
        method,
        path,
        origin,
        authorization,
        private_network_preflight,
        body,
    })
}

fn is_allowed_cors_origin(origin: &str) -> bool {
    if origin.contains(['\r', '\n']) {
        return false;
    }
    let lower = origin.trim().to_ascii_lowercase();
    if lower.starts_with("chrome-extension://")
        || lower.starts_with("extension://")
        || lower.starts_with("moz-extension://")
        || lower.starts_with("safari-extension://")
    {
        return true;
    }
    let rest = if let Some(r) = lower.strip_prefix("http://127.0.0.1") {
        r
    } else if let Some(r) = lower.strip_prefix("http://localhost") {
        r
    } else {
        return false;
    };
    if rest.is_empty() {
        return true;
    }
    let Some(port) = rest.strip_prefix(':') else {
        return false;
    };
    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
}

async fn write_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    origin: Option<&str>,
    private_network_preflight: bool,
    extra_headers: &[(&str, &str)],
    json_body: Option<&[u8]>,
) -> Result<()> {
    let body = json_body.unwrap_or(&[]);
    let mut head = format!(
        "HTTP/1.1 {status_code} {reason}\r\nConnection: close\r\nCache-Control: no-store\r\n"
    );
    if let Some(orig) = origin
        && is_allowed_cors_origin(orig)
    {
        head.push_str(&format!("Access-Control-Allow-Origin: {orig}\r\n"));
        head.push_str("Vary: Origin\r\n");
        head.push_str("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n");
        head.push_str("Access-Control-Allow-Headers: Authorization, Content-Type\r\n");
        head.push_str("Access-Control-Max-Age: 600\r\n");
        if private_network_preflight {
            head.push_str("Access-Control-Allow-Private-Network: true\r\n");
        }
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if json_body.is_some() {
        head.push_str("Content-Type: application/json; charset=utf-8\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));

    stream.write_all(head.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn write_json<T: Serialize>(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    req: &HttpRequest,
    extra_headers: &[(&str, &str)],
    payload: &T,
) -> Result<()> {
    let body = serde_json::to_vec(payload)?;
    write_response(
        stream,
        status_code,
        reason,
        req.origin.as_deref(),
        req.private_network_preflight,
        extra_headers,
        Some(&body),
    )
    .await
}

async fn handle_connection(mut stream: TcpStream, state: Arc<BridgeState>) -> Result<()> {
    let req = match tokio::time::timeout(IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            let body = serde_json::to_vec(&ErrorBody {
                ok: false,
                error: format!("{err:#}"),
            })?;
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                write_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    None,
                    false,
                    &[],
                    Some(&body),
                ),
            )
            .await;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    if req.method == "OPTIONS" {
        let _ = tokio::time::timeout(
            IO_TIMEOUT,
            write_response(
                &mut stream,
                204,
                "No Content",
                req.origin.as_deref(),
                req.private_network_preflight,
                &[],
                None,
            ),
        )
        .await;
        return Ok(());
    }

    if req.method == "GET" && req.path == "/health" {
        let payload = HealthBody {
            ok: true,
            version: env!("CARGO_PKG_VERSION"),
        };
        let _ = tokio::time::timeout(
            IO_TIMEOUT,
            write_json(&mut stream, 200, "OK", &req, &[], &payload),
        )
        .await;
        return Ok(());
    }

    if !verify_bearer_token(&state.bearer_token, req.authorization.as_deref()) {
        let payload = ErrorBody {
            ok: false,
            error: "unauthorized".to_string(),
        };
        let _ = tokio::time::timeout(
            IO_TIMEOUT,
            write_json(
                &mut stream,
                401,
                "Unauthorized",
                &req,
                &[("WWW-Authenticate", "Bearer")],
                &payload,
            ),
        )
        .await;
        return Ok(());
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/status") => {
            let pipe = state.pipe_name.clone();
            let snapshot =
                tokio::task::spawn_blocking(move || query_service_snapshot(pipe.as_deref()))
                    .await
                    .unwrap_or_else(|e| {
                        crate::ipc_client::ServiceSnapshot::offline(Some(format!(
                            "status worker failed: {e}"
                        )))
                    });
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                write_json(&mut stream, 200, "OK", &req, &[], &snapshot),
            )
            .await;
        }
        ("POST", "/add-bypass") => {
            handle_add_domain(&mut stream, &req, &state, "list-general-user.txt").await?;
        }
        ("POST", "/add-exclude") => {
            handle_add_domain(&mut stream, &req, &state, "list-exclude-user.txt").await?;
        }
        ("POST", "/reload") => {
            let pipe = state.pipe_name.clone();
            let ipc_res = tokio::task::spawn_blocking(move || {
                send_ipc_request(
                    pipe.as_deref(),
                    &IpcRequest::ReloadLists,
                    Duration::from_secs(3),
                )
            })
            .await;

            match ipc_res {
                Ok(Ok(IpcResponse::Reloaded {
                    strategy_name,
                    genome_hash,
                    generation,
                    reloaded_at_unix,
                })) => {
                    #[derive(Serialize)]
                    struct ReloadOk {
                        ok: bool,
                        reloaded: bool,
                        strategy_name: String,
                        genome_hash: String,
                        generation: u64,
                        reloaded_at_unix: i64,
                    }
                    let payload = ReloadOk {
                        ok: true,
                        reloaded: true,
                        strategy_name,
                        genome_hash,
                        generation,
                        reloaded_at_unix,
                    };
                    let _ = tokio::time::timeout(
                        IO_TIMEOUT,
                        write_json(&mut stream, 200, "OK", &req, &[], &payload),
                    )
                    .await;
                }
                Ok(Ok(IpcResponse::Error { message })) => {
                    let payload = ErrorBody {
                        ok: false,
                        error: message,
                    };
                    let _ = tokio::time::timeout(
                        IO_TIMEOUT,
                        write_json(&mut stream, 502, "Bad Gateway", &req, &[], &payload),
                    )
                    .await;
                }
                Ok(Ok(other)) => {
                    let payload = ErrorBody {
                        ok: false,
                        error: format!("unexpected IPC response: {other:?}"),
                    };
                    let _ = tokio::time::timeout(
                        IO_TIMEOUT,
                        write_json(&mut stream, 502, "Bad Gateway", &req, &[], &payload),
                    )
                    .await;
                }
                Ok(Err(err)) => {
                    let payload = ErrorBody {
                        ok: false,
                        error: format!("{err:#}"),
                    };
                    let _ = tokio::time::timeout(
                        IO_TIMEOUT,
                        write_json(&mut stream, 503, "Service Unavailable", &req, &[], &payload),
                    )
                    .await;
                }
                Err(err) => {
                    let payload = ErrorBody {
                        ok: false,
                        error: format!("reload worker panicked: {err}"),
                    };
                    let _ = tokio::time::timeout(
                        IO_TIMEOUT,
                        write_json(
                            &mut stream,
                            500,
                            "Internal Server Error",
                            &req,
                            &[],
                            &payload,
                        ),
                    )
                    .await;
                }
            }
        }
        _ => {
            let payload = ErrorBody {
                ok: false,
                error: "not found".to_string(),
            };
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                write_json(&mut stream, 404, "Not Found", &req, &[], &payload),
            )
            .await;
        }
    }

    Ok(())
}

async fn handle_add_domain(
    stream: &mut TcpStream,
    req: &HttpRequest,
    state: &Arc<BridgeState>,
    list_filename: &'static str,
) -> Result<()> {
    let parsed: DomainPayload = match serde_json::from_slice(&req.body) {
        Ok(p) => p,
        Err(err) => {
            let payload = ErrorBody {
                ok: false,
                error: format!("invalid JSON payload: {err}"),
            };
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                write_json(stream, 400, "Bad Request", req, &[], &payload),
            )
            .await;
            return Ok(());
        }
    };

    let zapret_dir = state.zapret_dir.clone();
    let pipe = state.pipe_name.clone();
    let domain = parsed.domain;
    if list_filename == "list-general-user.txt" {
        match normalize_user_domain(&domain) {
            Ok(norm) if is_hard_protected_domain(&norm) => {
                let payload = ErrorBody {
                    ok: false,
                    error: "Банк/Гос LOCK: защищённый домен нельзя направлять в обход DPI"
                        .to_string(),
                };
                let _ = tokio::time::timeout(
                    IO_TIMEOUT,
                    write_json(stream, 403, "Forbidden", req, &[], &payload),
                )
                .await;
                return Ok(());
            }
            Ok(_) => {}
            Err(err) => {
                let payload = ErrorBody {
                    ok: false,
                    error: format!("{err:#}"),
                };
                let _ = tokio::time::timeout(
                    IO_TIMEOUT,
                    write_json(stream, 400, "Bad Request", req, &[], &payload),
                )
                .await;
                return Ok(());
            }
        }
    }
    let res = tokio::task::spawn_blocking(move || {
        append_domain_and_reload(&zapret_dir, list_filename, &domain, pipe.as_deref())
    })
    .await;

    match res {
        Ok(Ok(outcome)) => {
            #[derive(Serialize)]
            struct AddOk {
                ok: bool,
                domain: String,
                list_file: String,
                added: bool,
                reloaded: bool,
                generation: Option<u64>,
                reload_error: Option<String>,
            }
            let payload = AddOk {
                ok: true,
                domain: outcome.domain,
                list_file: outcome.list_file,
                added: outcome.added,
                reloaded: outcome.reloaded,
                generation: outcome.generation,
                reload_error: outcome.reload_error,
            };
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                write_json(stream, 200, "OK", req, &[], &payload),
            )
            .await;
        }
        Ok(Err(err)) => {
            let payload = ErrorBody {
                ok: false,
                error: format!("{err:#}"),
            };
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                write_json(stream, 400, "Bad Request", req, &[], &payload),
            )
            .await;
        }
        Err(err) => {
            let payload = ErrorBody {
                ok: false,
                error: format!("hostlist worker failed: {err}"),
            };
            let _ = tokio::time::timeout(
                IO_TIMEOUT,
                write_json(stream, 500, "Internal Server Error", req, &[], &payload),
            )
            .await;
        }
    }

    Ok(())
}
