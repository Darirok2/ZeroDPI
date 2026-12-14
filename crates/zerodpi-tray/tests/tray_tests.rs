use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use zerodpi_engine::DesyncStats;
use zerodpi_tray::ipc_client::{
    IpcResponse, LiveServiceStats, TrafficLightState, append_domain_and_reload,
    compute_traffic_light, normalize_user_domain,
};
use zerodpi_tray::local_bridge::{
    BridgeConfig, LocalBridgeServer, constant_time_xor_eq, generate_bearer_token,
    validate_loopback_addr, verify_bearer_token,
};
use zerodpi_tray::tray_win::{build_status_icon_buffers, format_tray_tooltip};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zerodpi_tray_test_{prefix}_{}_{}",
            std::process::id(),
            seq
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

async fn send_raw_http(addr: SocketAddr, req_raw: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr)
        .await
        .expect("connect to loopback bridge");
    stream
        .write_all(req_raw.as_bytes())
        .await
        .expect("write HTTP request");
    stream.flush().await.expect("flush HTTP request");

    let mut raw_resp = Vec::new();
    stream
        .read_to_end(&mut raw_resp)
        .await
        .expect("read HTTP response");
    let text = String::from_utf8(raw_resp).expect("UTF-8 HTTP response");
    let (head, body) = text
        .split_once("\r\n\r\n")
        .expect("HTTP response separator");
    let status_line = head.lines().next().expect("status line");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status code");
    (code, head.to_string(), body.to_string())
}

#[test]
fn test_normalize_user_domain_valid_and_rejected() {
    assert_eq!(normalize_user_domain("Example.COM").unwrap(), "example.com");
    assert_eq!(
        normalize_user_domain("  sub.domain-1.org:443  ").unwrap(),
        "sub.domain-1.org"
    );
    assert_eq!(
        normalize_user_domain("xn--d1acpjx3f.xn--p1ai:8443").unwrap(),
        "xn--d1acpjx3f.xn--p1ai"
    );

    for bad in [
        "",
        "   ",
        "bad domain.com",
        "example.com/path",
        "https://example.com",
        r"example.com\share",
        "example.com?q=1",
        "example.com#hash",
        "user@example.com",
        "example.com:0",
        "example.com:99999",
        "example.com:abc",
        "example.com:",
        ".example.com",
        "example.com.",
        "example..com",
        "-bad.com",
        "bad-.com",
        "bad_host.com",
        "singlelabel",
        "127.0.0.1",
    ] {
        assert!(
            normalize_user_domain(bad).is_err(),
            "expected '{bad}' to be rejected"
        );
    }
}

#[test]
fn test_append_domain_and_reload_deduplicates_and_preserves_existing() {
    let tmp = TempDir::new("hostlist");
    let lists_dir = tmp.path().join("lists");
    fs::create_dir_all(&lists_dir).unwrap();
    let list_path = lists_dir.join("list-general-user.txt");
    // Deliberately omit trailing newline to test safe newline insertion.
    fs::write(&list_path, "existing.example").unwrap();

    let first = append_domain_and_reload(
        tmp.path(),
        "list-general-user.txt",
        "NewSite.ORG:443",
        Some(r"\\.\pipe\zerodpi_nonexistent_test_pipe"),
    )
    .expect("first append");
    assert_eq!(first.domain, "newsite.org");
    assert!(first.added);

    let dup = append_domain_and_reload(
        tmp.path(),
        "list-general-user.txt",
        "newsite.org",
        Some(r"\\.\pipe\zerodpi_nonexistent_test_pipe"),
    )
    .expect("duplicate append");
    assert!(!dup.added);

    let content = fs::read_to_string(&list_path).unwrap();
    assert_eq!(content, "existing.example\nnewsite.org\n");
}

#[test]
fn test_compute_traffic_light_states() {
    assert_eq!(TrafficLightState::Green.as_str(), "green");
    assert_eq!(TrafficLightState::Yellow.as_str(), "yellow");
    assert_eq!(TrafficLightState::Red.as_str(), "red");

    // Pipe unreachable / stopped -> Red
    assert_eq!(compute_traffic_light(None, None), TrafficLightState::Red);
    let stopped = IpcResponse::Status {
        running: false,
        mode: "service".to_string(),
        strategy_name: "alt1".to_string(),
        genome_hash: "abc".to_string(),
        uptime_secs: 0,
    };
    assert_eq!(
        compute_traffic_light(Some(&stopped), None),
        TrafficLightState::Red
    );

    let running = IpcResponse::Status {
        running: true,
        mode: "service".to_string(),
        strategy_name: "alt1".to_string(),
        genome_hash: "abc".to_string(),
        uptime_secs: 100,
    };

    // Running without stats yet -> Yellow
    assert_eq!(
        compute_traffic_light(Some(&running), None),
        TrafficLightState::Yellow
    );

    // Running with 0 packets yet -> Yellow
    let idle_stats = LiveServiceStats {
        pid: 1234,
        uptime_secs: 5,
        strategy_name: "alt1".to_string(),
        genome_hash: "abc".to_string(),
        policy_generation: 1,
        memory_rss_mb: 10.0,
        memory_private_mb: 5.0,
        cpu_percent: 0.5,
        stats: DesyncStats::default(),
    };
    assert_eq!(
        compute_traffic_light(Some(&running), Some(&idle_stats)),
        TrafficLightState::Yellow
    );

    // Running with minor errors -> Yellow
    let minor_err_stats = LiveServiceStats {
        stats: DesyncStats {
            packets_seen: 1000,
            packets_desynced: 50,
            recv_errors: 2,
            ..DesyncStats::default()
        },
        ..idle_stats.clone()
    };
    assert_eq!(
        compute_traffic_light(Some(&running), Some(&minor_err_stats)),
        TrafficLightState::Yellow
    );

    // Running with high errors -> Red
    let high_err_stats = LiveServiceStats {
        stats: DesyncStats {
            packets_seen: 100,
            packets_desynced: 10,
            send_errors: 55,
            ..DesyncStats::default()
        },
        ..idle_stats.clone()
    };
    assert_eq!(
        compute_traffic_light(Some(&running), Some(&high_err_stats)),
        TrafficLightState::Red
    );

    // Running & healthy active desync -> Green
    let healthy_stats = LiveServiceStats {
        stats: DesyncStats {
            packets_seen: 500,
            packets_desynced: 42,
            reflex_promoted_hosts: 3,
            ..DesyncStats::default()
        },
        ..idle_stats
    };
    assert_eq!(
        compute_traffic_light(Some(&running), Some(&healthy_stats)),
        TrafficLightState::Green
    );
}

#[test]
fn test_bearer_token_generation_and_constant_time_check() {
    let t1 = generate_bearer_token().expect("token 1");
    let t2 = generate_bearer_token().expect("token 2");
    assert_eq!(t1.len(), 64);
    assert_eq!(t2.len(), 64);
    assert!(t1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(t1, t2);

    assert!(constant_time_xor_eq(t1.as_bytes(), t1.as_bytes()));
    assert!(!constant_time_xor_eq(t1.as_bytes(), t2.as_bytes()));
    assert!(!constant_time_xor_eq(t1.as_bytes(), b"short"));

    assert!(verify_bearer_token(&t1, Some(&format!("Bearer {t1}"))));
    assert!(!verify_bearer_token(&t1, Some(&format!("Bearer {t2}"))));
    assert!(!verify_bearer_token(&t1, Some(&format!("Basic {t1}"))));
    assert!(!verify_bearer_token(&t1, None));

    assert!(validate_loopback_addr("127.0.0.1:18499".parse().unwrap()).is_ok());
    assert!(validate_loopback_addr("[::1]:18499".parse().unwrap()).is_ok());
    assert!(validate_loopback_addr("0.0.0.0:18499".parse().unwrap()).is_err());
    assert!(validate_loopback_addr("192.168.1.5:18499".parse().unwrap()).is_err());
}

#[test]
fn test_icon_buffers_and_tooltip_formatting() {
    for state in [
        TrafficLightState::Green,
        TrafficLightState::Yellow,
        TrafficLightState::Red,
    ] {
        let (and_mask, xor_bgra) = build_status_icon_buffers(state);
        assert_eq!(and_mask.len(), 32);
        assert_eq!(xor_bgra.len(), 1024);
        // Corner pixel (0, 0) must be transparent in AND mask.
        assert_ne!(and_mask[0] & 0x80, 0);
        // Center pixel (8, 8) must be opaque in AND mask and have alpha = 255.
        assert_eq!(and_mask[8 * 2 + 1] & 0x80, 0);
        assert_eq!(xor_bgra[(8 * 16 + 8) * 4 + 3], 0xFF);
    }

    let offline_tip =
        format_tray_tooltip(&zerodpi_tray::ipc_client::ServiceSnapshot::offline(None));
    assert!(offline_tip.contains("красный"));
}

#[tokio::test]
async fn test_loopback_bridge_http_routes_and_auth() {
    let tmp = TempDir::new("bridge");
    let token = generate_bearer_token().expect("generate token");

    let server = LocalBridgeServer::bind(BridgeConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        zapret_dir: tmp.path().to_path_buf(),
        pipe_name: Some(r"\\.\pipe\zerodpi_nonexistent_test_pipe".to_string()),
        bearer_token: token.clone(),
    })
    .await
    .expect("bind loopback bridge");

    let addr = server.local_addr();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let handle = tokio::spawn(async move { server.run_until_shutdown(shutdown_rx).await });

    // 1. GET /health (public liveness)
    let (code, _, body) = send_raw_http(
        addr,
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 200);
    let health_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(health_json["ok"], Value::Bool(true));

    // 2. CORS preflight for extension origin + strict rejection of evil localhost subdomains
    let (code, head, _) = send_raw_http(
        addr,
        "OPTIONS /add-bypass HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: chrome-extension://testext\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 204);
    assert!(head.contains("Access-Control-Allow-Origin: chrome-extension://testext"));

    let (code, head_evil, _) = send_raw_http(
        addr,
        "OPTIONS /add-bypass HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost.evil.com\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 204);
    assert!(!head_evil.contains("Access-Control-Allow-Origin"));

    // 3. Unauthorized rejection -> 401
    let (code, _, _) = send_raw_http(
        addr,
        "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(code, 401);

    let (code, _, _) = send_raw_http(
        addr,
        "POST /add-bypass HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer wrongtoken\r\nContent-Length: 24\r\nConnection: close\r\n\r\n{\"domain\":\"example.com\"}",
    )
    .await;
    assert_eq!(code, 401);

    // 4. Authorized GET /status
    let (code, _, body) = send_raw_http(
        addr,
        &format!(
            "GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(code, 200);
    let status_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(status_json["light"], Value::String("red".to_string()));
    assert_eq!(status_json["running"], Value::Bool(false));

    // 5. Authorized POST /add-bypass
    let bypass_body = r#"{"domain":"Video.Example.COM:443"}"#;
    let (code, _, body) = send_raw_http(
        addr,
        &format!(
            "POST /add-bypass HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bypass_body}",
            bypass_body.len()
        ),
    )
    .await;
    assert_eq!(code, 200);
    let bypass_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(bypass_json["ok"], Value::Bool(true));
    assert_eq!(
        bypass_json["domain"],
        Value::String("video.example.com".to_string())
    );
    assert_eq!(bypass_json["added"], Value::Bool(true));

    let bypass_file = fs::read_to_string(tmp.path().join("lists/list-general-user.txt")).unwrap();
    assert_eq!(bypass_file, "video.example.com\n");

    // 6. Authorized POST /add-exclude
    let exclude_body = r#"{"domain":"intranet.example"}"#;
    let (code, _, body) = send_raw_http(
        addr,
        &format!(
            "POST /add-exclude HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{exclude_body}",
            exclude_body.len()
        ),
    )
    .await;
    assert_eq!(code, 200);
    let exclude_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(exclude_json["ok"], Value::Bool(true));
    assert_eq!(exclude_json["added"], Value::Bool(true));

    let exclude_file = fs::read_to_string(tmp.path().join("lists/list-exclude-user.txt")).unwrap();
    assert_eq!(exclude_file, "intranet.example\n");

    // 7. Invalid domain rejected with 400; Bank/Gov domain rejected with 403
    let bad_body = r#"{"domain":"bad domain/path"}"#;
    let (code, _, _) = send_raw_http(
        addr,
        &format!(
            "POST /add-bypass HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
            bad_body.len()
        ),
    )
    .await;
    assert_eq!(code, 400);

    let bank_body = r#"{"domain":"online.sberbank.ru"}"#;
    let (code, _, body_bank) = send_raw_http(
        addr,
        &format!(
            "POST /add-bypass HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bank_body}",
            bank_body.len()
        ),
    )
    .await;
    assert_eq!(code, 403);
    assert!(body_bank.contains("LOCK"));

    let _ = shutdown_tx.send(());
    handle
        .await
        .expect("join bridge")
        .expect("bridge clean exit");
}

#[test]
fn test_browser_extension_manifest_and_files_valid() {
    let ext_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("extensions")
        .join("browser");

    let manifest_raw =
        fs::read_to_string(ext_dir.join("manifest.json")).expect("read manifest.json");
    let manifest: Value = serde_json::from_str(&manifest_raw).expect("parse manifest.json");

    assert_eq!(manifest["manifest_version"], Value::from(3));
    assert_eq!(
        manifest["name"],
        Value::String("ZeroDPI Quick Bypass".to_string())
    );

    let perms = manifest["permissions"]
        .as_array()
        .expect("permissions array");
    assert!(perms.contains(&Value::String("activeTab".to_string())));
    assert!(perms.contains(&Value::String("storage".to_string())));

    let host_perms = manifest["host_permissions"]
        .as_array()
        .expect("host_permissions array");
    assert!(host_perms.contains(&Value::String("http://127.0.0.1/*".to_string())));

    assert_eq!(
        manifest["action"]["default_popup"],
        Value::String("popup.html".to_string())
    );
    assert_eq!(
        manifest["background"]["service_worker"],
        Value::String("background.js".to_string())
    );

    for file in [
        "popup.html",
        "popup.css",
        "popup.js",
        "background.js",
        "README.md",
        "icons/icon16.png",
        "icons/icon48.png",
        "icons/icon128.png",
    ] {
        assert!(ext_dir.join(file).is_file(), "missing {file}");
    }
    for sz in ["16", "48", "128"] {
        let icon_bytes = fs::read(ext_dir.join(format!("icons/icon{sz}.png"))).unwrap();
        assert!(icon_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert_eq!(
            manifest["icons"][sz],
            Value::String(format!("icons/icon{sz}.png"))
        );
    }

    let popup_html = fs::read_to_string(ext_dir.join("popup.html")).unwrap();
    assert!(popup_html.contains("popup.css"));
    assert!(popup_html.contains("popup.js"));
    assert!(popup_html.contains("Сайт не грузится — добавить в обход"));

    let popup_js = fs::read_to_string(ext_dir.join("popup.js")).unwrap();
    assert!(popup_js.contains("/status"));
    assert!(popup_js.contains("/add-bypass"));
    assert!(popup_js.contains("/add-exclude"));
    assert!(popup_js.contains("/reload"));
    assert!(popup_js.contains("chrome.storage.local"));
}

#[test]
fn test_save_token_file_atomic_and_owner_only_permissions() {
    let tmp = TempDir::new("token_acl");
    let tok_path = tmp.path().join("bridge.token");
    zerodpi_tray::local_bridge::save_token_file(&tok_path, "secret-token-1").unwrap();
    assert_eq!(fs::read_to_string(&tok_path).unwrap(), "secret-token-1\n");

    // Overwrite atomically
    zerodpi_tray::local_bridge::save_token_file(&tok_path, "secret-token-2").unwrap();
    assert_eq!(fs::read_to_string(&tok_path).unwrap(), "secret-token-2\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::null_mut;
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, GetAce, GetSecurityDescriptorDacl, IsWellKnownSid,
            PSECURITY_DESCRIPTOR, WinAuthenticatedUserSid, WinBuiltinUsersSid, WinWorldSid,
        };

        #[link(name = "advapi32")]
        unsafe extern "system" {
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

        let wide: Vec<u16> = tok_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut dacl: *mut ACL = null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        let rc = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                1,
                0x0000_0004,
                null_mut(),
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        assert_eq!(rc, 0);
        let mut present = 0;
        let mut defaulted = 0;
        let ok = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) };
        assert_ne!(ok, 0);
        assert_ne!(present, 0);
        let ace_count = unsafe { (*dacl).AceCount };
        for idx in 0..ace_count {
            let mut ace_ptr: *mut c_void = null_mut();
            let got = unsafe { GetAce(dacl, idx as u32, &mut ace_ptr) };
            assert_ne!(got, 0);
            let hdr = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            if hdr.AceType == 0 {
                let allowed = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                let sid_ptr = (&allowed.SidStart as *const u32) as *mut c_void;
                unsafe {
                    assert_eq!(IsWellKnownSid(sid_ptr, WinWorldSid), 0);
                    assert_eq!(IsWellKnownSid(sid_ptr, WinBuiltinUsersSid), 0);
                    assert_eq!(IsWellKnownSid(sid_ptr, WinAuthenticatedUserSid), 0);
                }
            }
        }
        unsafe {
            let _ = LocalFree(sd);
        }
    }
}
