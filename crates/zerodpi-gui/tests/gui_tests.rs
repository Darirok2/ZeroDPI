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
        pipe_name: Some(r"\\.\pipe\zerodpi_gui_nonexistent_test_pipe".to_string()),
        auth_token: token.clone(),
    };
    let srv = GuiServer::bind(cfg).await.unwrap();
    let addr = srv.local_addr();
    let cookie_name = srv.session_cookie_name();
    let auth_url = srv.auth_url();
    assert!(auth_url.contains("/auth?code="));
    assert!(!auth_url.contains(&token));
    let exchange_code = auth_url.split("code=").nth(1).unwrap().to_string();

    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = srv.run_until_shutdown(rx).await;
    });

    for header in [
        "Content-Length: invalid",
        "Content-Length: 0\r\ncontent-length: 1",
        "Cookie: a=b\r\nCookie: c=d",
        "Transfer-Encoding: chunked",
        "Host: localhost",
    ] {
        let req = format!("GET / HTTP/1.1\r\nHost: localhost\r\n{header}\r\n\r\n");
        assert_eq!(send_http(addr, &req).await.0, 400, "{header}");
    }
    let foreign = "GET /favicon.svg HTTP/1.1\r\nHost: example.org\r\n\r\n";
    assert_eq!(send_http(addr, foreign).await.0, 403);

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
    let cookie = extract_set_cookie_pair(&hdr_auth, &cookie_name).unwrap();

    // Replay of single-use exchange code without cookie must fail; refresh WITH valid cookie -> 302
    let (st_replay, _, _) = send_http(
        addr,
        &format!("GET /auth?code={exchange_code} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )
    .await;
    assert_eq!(st_replay, 403);

    let (st_refresh, _, _) = send_http(
        addr,
        &format!(
            "GET /auth?code={exchange_code} HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(st_refresh, 302);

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
    assert!(!html.contains("type=\"password\""));
    assert!(html.contains("Расширение для Chrome / Edge"));
    assert!(html.contains("12×3"));
    assert!(html.contains("24×8"));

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

    // 3. /api/qr enforces auth and returns redacted compact zdpi-qr1 + full zdpi-sync1 + SVG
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
    assert!(qr_json["code"].as_str().unwrap().starts_with("zdpi-qr1:"));
    assert!(
        qr_json["full_code"]
            .as_str()
            .unwrap()
            .starts_with("zdpi-sync1:")
    );
    assert!(qr_json["svg"].as_str().unwrap().contains("<svg"));

    // Personal VPN key endpoint validates, redacts secret, and clears cleanly
    let bad_vpn = serde_json::json!({ "vpn_uri": "not-a-valid-vpn" }).to_string();
    let (st_bad_vpn, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/vpn HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            bad_vpn.len(),
            bad_vpn
        ),
    )
    .await;
    assert_eq!(st_bad_vpn, 400);

    let good_vpn = serde_json::json!({
        "vpn_uri": "vless://11111111-2222-3333-4444-555555555555@relay.example.invalid:443?security=reality#Main"
    })
    .to_string();
    let (st_good_vpn, _, body_vpn) = send_http(
        addr,
        &format!(
            "POST /api/routes/vpn HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            good_vpn.len(),
            good_vpn
        ),
    )
    .await;
    assert_eq!(st_good_vpn, 200);
    let vpn_json: serde_json::Value = serde_json::from_slice(&body_vpn).unwrap();
    assert_eq!(vpn_json["configured"], true);
    let summary = vpn_json["summary"].as_str().unwrap();
    assert!(!summary.contains("11111111-2222"));
    assert!(summary.contains("relay.example.invalid:443"));

    // Trojan / Hysteria2 supported and secret-redacted; loopback/http subscription rejected (SSRF) + wrong Origin port blocked (403)
    let hy2_vpn = serde_json::json!({
        "vpn_uri": "hy2://hy2-secret-tok@quic.example.invalid:443?sni=quic.example.invalid#Hy2"
    })
    .to_string();
    let (st_hy2, _, body_hy2) = send_http(
        addr,
        &format!(
            "POST /api/routes/vpn HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            hy2_vpn.len(),
            hy2_vpn
        ),
    )
    .await;
    assert_eq!(st_hy2, 200);
    let hy2_json: serde_json::Value = serde_json::from_slice(&body_hy2).unwrap();
    assert!(
        !hy2_json["summary"]
            .as_str()
            .unwrap()
            .contains("hy2-secret-tok")
    );

    let ssrf_vpn = serde_json::json!({
        "vpn_uri": "https://127.0.0.1/secret-sub"
    })
    .to_string();
    let (st_ssrf, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/vpn HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            ssrf_vpn.len(),
            ssrf_vpn
        ),
    )
    .await;
    assert_eq!(st_ssrf, 400);

    let (st_bad_origin, _, _) = send_http(
        addr,
        &format!(
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:{}\r\nCookie: {cookie}\r\n\r\n",
            addr.port().saturating_add(1)
        ),
    )
    .await;
    assert_eq!(st_bad_origin, 403);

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

    let (st_good, _, body_good) = send_http(
        addr,
        &format!(
            "POST /api/routes/add HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            good_route.len(),
            good_route
        ),
    )
    .await;
    assert_eq!(st_good, 200);
    let good_json: serde_json::Value = serde_json::from_slice(&body_good).unwrap();
    let reload_err = good_json["reload_error"].as_str().unwrap_or("");
    assert!(reload_err.contains("Служба ZeroDPI остановлена"));
    assert!(!reload_err.contains("os error 2"));

    // 4b. Offline /api/service/reload returns friendly 409 Russian error (never raw os error 2)
    let (st_rel, _, body_rel) = send_http(
        addr,
        &format!(
            "POST /api/service/reload HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert_eq!(st_rel, 409);
    let rel_str = String::from_utf8_lossy(&body_rel);
    assert!(rel_str.contains("Служба ZeroDPI сейчас не запущена"));
    assert!(!rel_str.contains("os error 2"));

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

    // 6. Export sing-box works cleanly in-process via programmatic header auth (includes personal-vpn)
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
    let sb_out: serde_json::Value =
        serde_json::from_str(sb_json["output"].as_str().unwrap()).expect("valid sing-box JSON");
    assert!(
        sb_out["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "personal-vpn" && o["type"] == "hysteria2")
    );

    // 6b. Remove route works and deletes domain from user list
    let (st_rm, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/remove HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            good_route.len(),
            good_route
        ),
    )
    .await;
    assert_eq!(st_rm, 200);
    let (_, _, body_routes_after) = send_http(
        addr,
        &format!("GET /api/routes HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    let routes_after: serde_json::Value = serde_json::from_slice(&body_routes_after).unwrap();
    assert!(routes_after["split"].as_array().unwrap().is_empty());

    // 6c. Nested logs/YYYY-MM-DD/*.log is discovered by /api/diag/logs
    let nested_log_dir = tmp.join("logs").join("2026-12-14");
    fs::create_dir_all(&nested_log_dir).unwrap();
    fs::write(nested_log_dir.join("doctor.log"), "line1\nnested-diag-ok\n").unwrap();
    let (st_logs, _, body_logs) = send_http(
        addr,
        &format!("GET /api/diag/logs HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_logs, 200);
    let logs_json: serde_json::Value = serde_json::from_slice(&body_logs).unwrap();
    assert!(
        logs_json["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l.as_str() == Some("nested-diag-ok"))
    );

    // 7. /api/probe/stop enforces CSRF for cookie session and returns clean idle result when valid
    let (st_stop_nocsrf, _, _) = send_http(
        addr,
        &format!(
            "POST /api/probe/stop HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert_eq!(st_stop_nocsrf, 403);

    let (st_stop_ok, _, body_stop_ok) = send_http(
        addr,
        &format!(
            "POST /api/probe/stop HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .await;
    assert_eq!(st_stop_ok, 200);
    let stop_json: serde_json::Value = serde_json::from_slice(&body_stop_ok).unwrap();
    assert_eq!(stop_json["ok"], true);
    assert_eq!(stop_json["stopped"], false);

    // 8. /api/tgws/status includes 5-element dc_stats, and /api/tgws/config validates + persists wss:// relay_url
    let (st_tg, _, body_tg) = send_http(
        addr,
        &format!("GET /api/tgws/status HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_tg, 200);
    let tg_json: serde_json::Value = serde_json::from_slice(&body_tg).unwrap();
    assert_eq!(tg_json["dc_stats"].as_array().unwrap().len(), 5);

    let bad_relay = serde_json::json!({ "relay_url": "https://not-wss.example.com" }).to_string();
    let (st_bad_relay, _, _) = send_http(
        addr,
        &format!(
            "POST /api/tgws/config HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            bad_relay.len(),
            bad_relay
        ),
    )
    .await;
    assert_eq!(st_bad_relay, 400);

    let good_relay =
        serde_json::json!({ "relay_url": "wss://tg-relay.example.com/ws" }).to_string();
    let (st_good_relay, _, body_good_relay) = send_http(
        addr,
        &format!(
            "POST /api/tgws/config HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nX-ZeroDPI-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            good_relay.len(),
            good_relay
        ),
    )
    .await;
    assert_eq!(st_good_relay, 200);
    let good_relay_json: serde_json::Value = serde_json::from_slice(&body_good_relay).unwrap();
    assert_eq!(
        good_relay_json["relay_url"].as_str(),
        Some("wss://tg-relay.example.com/ws")
    );

    let (_, _, body_tg_after) = send_http(
        addr,
        &format!("GET /api/tgws/status HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n\r\n"),
    )
    .await;
    let tg_after: serde_json::Value = serde_json::from_slice(&body_tg_after).unwrap();
    assert_eq!(
        tg_after["relay_url"].as_str(),
        Some("wss://tg-relay.example.com/ws")
    );

    let _ = tx.send(());
    let _ = fs::remove_dir_all(&tmp);
}
