use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use zerodpi_gui::server::{GuiConfig, GuiServer};

async fn send_http(addr: SocketAddr, req: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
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
    (code, hdr, buf[sep + 4..].to_vec())
}

fn extract_set_cookie_pair(hdr: &str, cookie_name: &str) -> Option<String> {
    for line in hdr.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let first = v.split(';').next()?.trim();
        if first.starts_with(&format!("{cookie_name}=")) {
            return Some(first.to_string());
        }
    }
    None
}

#[tokio::test]
async fn gui_security_routes_qr_and_bank_lock() {
    let tmp = std::env::temp_dir().join(format!("zdpi_gui_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // Non-loopback bind must be rejected
    let bad_cfg = GuiConfig::with_random_token(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        tmp.clone(),
        None,
    );
    assert!(bad_cfg.is_err());

    let token = "test_secret_token_0123456789abcdef0123456789abcdef".to_string();
    let cfg = GuiConfig {
        bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        zapret_dir: tmp.clone(),
        pipe_name: None,
        auth_token: token.clone(),
    };
    let srv = GuiServer::bind(cfg).await.unwrap();
    let addr = srv.local_addr();
    let auth_url = srv.auth_url();
    assert!(auth_url.contains("/auth?code="));
    assert!(!auth_url.contains(&token));
    let exchange_code = auth_url.split("code=").nth(1).unwrap().to_string();

    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = srv.run_until_shutdown(rx).await;
    });

    // 1. Root without cookie (and legacy ?token= URL) returns 403
    let (st_no_tok, _, _) = send_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_no_tok, 403);
    let (st_url_tok, _, _) = send_http(
        addr,
        &format!("GET /?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )
    .await;
    assert_eq!(st_url_tok, 403);

    // Wrong exchange code -> 403; valid single-use exchange code -> 302 HttpOnly cookie redirect
    let (st_bad_code, _, _) = send_http(
        addr,
        "GET /auth?code=wrong_code HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;
    assert_eq!(st_bad_code, 403);

    let (st_auth, hdr_auth, _) = send_http(
        addr,
        &format!("GET /auth?code={exchange_code} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )
    .await;
    assert_eq!(st_auth, 302);
    assert!(hdr_auth.contains("HttpOnly"));
    assert!(hdr_auth.contains("SameSite=Strict"));
    let cookie = extract_set_cookie_pair(&hdr_auth, "zdpi_gui_session").unwrap();

    // Replay of single-use exchange code must fail
    let (st_replay, _, _) = send_http(
        addr,
        &format!("GET /auth?code={exchange_code} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )
    .await;
    assert_eq!(st_replay, 403);

    // Authenticated GET / via cookie returns Tactical Deck without secret token or inline JS
    let (st_ok, hdr_ok, body_ok) = send_http(
        addr,
        &format!("GET / HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_ok, 200);
    assert!(hdr_ok.contains("X-Frame-Options: DENY"));
    assert!(hdr_ok.contains("script-src 'self';"));
    let html = String::from_utf8_lossy(&body_ok);
    assert!(html.contains("ПУЛЬТ"));
    assert!(html.contains("ПОДБОР"));
    assert!(html.contains("МАРШРУТЫ"));
    assert!(html.contains("TG-WS"));
    assert!(html.contains("ДИАГНОСТИКА"));
    assert!(html.contains("QR"));
    assert!(html.contains("НАСТРОЙКИ"));
    assert!(!html.contains(&token));
    assert!(!html.contains("zdpi-token"));
    assert!(!html.contains("onclick="));
    assert!(!html.contains("<script>"));

    // /app.js serves external script with session cookie
    let (st_js, hdr_js, body_js) = send_http(
        addr,
        &format!("GET /app.js HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_js, 200);
    assert!(
        hdr_js
            .to_ascii_lowercase()
            .contains("application/javascript")
    );
    assert!(String::from_utf8_lossy(&body_js).contains("/api/csrf"));

    // /api/csrf returns CSRF token for authenticated cookie session
    let (st_csrf, _, body_csrf) = send_http(
        addr,
        &format!("GET /api/csrf HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_csrf, 200);
    let csrf_json: serde_json::Value = serde_json::from_slice(&body_csrf).unwrap();
    let csrf = csrf_json["csrf_token"].as_str().unwrap().to_string();
    assert!(!csrf.is_empty());

    // 2. Favicons serve without cookie
    let (st_svg, hdr_svg, body_svg) =
        send_http(addr, "GET /favicon.svg HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_svg, 200);
    assert!(hdr_svg.to_ascii_lowercase().contains("image/svg+xml"));
    assert!(String::from_utf8_lossy(&body_svg).contains("<svg"));

    let (st_ico, hdr_ico, body_ico) =
        send_http(addr, "GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_ico, 200);
    assert!(hdr_ico.to_ascii_lowercase().contains("image/x-icon"));
    assert!(!body_ico.is_empty());

    // 3. /api/qr enforces auth and returns redacted zdpi-sync1 + SVG
    let (st_qr_unauth, _, _) =
        send_http(addr, "GET /api/qr HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_qr_unauth, 401);

    let (st_qr, _, body_qr) = send_http(
        addr,
        &format!("GET /api/qr HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_qr, 200);
    let qr_json: serde_json::Value = serde_json::from_slice(&body_qr).unwrap();
    assert_eq!(qr_json["redacted"], true);
    assert!(qr_json["code"].as_str().unwrap().starts_with("zdpi-sync1:"));
    assert!(qr_json["svg"].as_str().unwrap().contains("<svg"));

    // 4. Cookie POST without CSRF header is blocked (403); with CSRF enforces Bank/Gov LOCK
    let good_route = serde_json::json!({ "domain": "example.org", "lane": "split" }).to_string();
    let (st_no_csrf, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/add HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{}",
            good_route.len(),
            good_route
        ),
    )
    .await;
    assert_eq!(st_no_csrf, 403);

    let bad_route = serde_json::json!({ "domain": "sberbank.ru", "lane": "split" }).to_string();
    let (st_bank, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/add HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            bad_route.len(),
            bad_route
        ),
    )
    .await;
    assert_eq!(st_bank, 400);

    let (st_good, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/add HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            good_route.len(),
            good_route
        ),
    )
    .await;
    assert_eq!(st_good, 200);

    // 5. Destructive rollback/uninstall actions require confirm=true
    for act in ["rollback", "uninstall"] {
        let req_body = serde_json::json!({ "action": act }).to_string();
        let (st_unconf, _, _) = send_http(
            addr,
            &format!(
                "POST /api/service/action HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
                req_body.len(),
                req_body
            ),
        )
        .await;
        assert_eq!(st_unconf, 400);
    }

    // 6. Export sing-box works cleanly via programmatic header auth
    let (st_sb, _, body_sb) = send_http(
        addr,
        &format!(
            "POST /api/routes/export-singbox HTTP/1.1\r\nHost: localhost\r\nX-ZeroDPI-Token: {token}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert_eq!(st_sb, 200);
    let sb_json: serde_json::Value = serde_json::from_slice(&body_sb).unwrap();
    assert_eq!(sb_json["ok"], true);
    assert!(sb_json["output"].is_string());

    let _ = tx.send(());
    let _ = fs::remove_dir_all(&tmp);
}
