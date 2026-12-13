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
    IpcRequest, IpcResponse, append_domain_and_reload, query_service_snapshot, send_ipc_request,
};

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

/// Persists the Bearer token to `path`, creating parent directories if needed.
pub fn save_token_file(path: &Path, token: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create token dir {}", parent.display()))?;
    }
    fs::write(path, format!("{token}\n"))
        .with_context(|| format!("failed to write token file {}", path.display()))?;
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
                            let state = Arc::clone(&self.state);
                            tokio::spawn(async move {
                                let _ = handle_connection(stream, state).await;
                            });
                        }
                        Err(err) => {
                            return Err(err).context("local bridge accept failed");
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
    let mut reader = BufReader::new(stream);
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

    let mut total_header_bytes = request_line.len();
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
        if let Some((name, val)) = trimmed.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trimmed = val.trim();
            match name_lower.as_str() {
                "content-length" => {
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
        reader.read_exact(&mut body).await?;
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
    origin.starts_with("chrome-extension://")
        || origin.starts_with("extension://")
        || origin.starts_with("moz-extension://")
        || origin.starts_with("safari-extension://")
        || origin.starts_with("http://127.0.0.1")
        || origin.starts_with("http://localhost")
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
