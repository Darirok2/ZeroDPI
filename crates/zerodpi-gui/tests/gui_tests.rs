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
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = srv.run_until_shutdown(rx).await;
    });

    // 1. Root without or with wrong token returns 403; valid token returns 200 Tactical Deck
    let (st_no_tok, _, _) = send_http(addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_no_tok, 403);

    let (st_ok, hdr_ok, body_ok) = send_http(
        addr,
        &format!("GET /?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    )
    .await;
    assert_eq!(st_ok, 200);
    assert!(hdr_ok.contains("X-Frame-Options: DENY"));
    let html = String::from_utf8_lossy(&body_ok);
    assert!(html.contains("ПУЛЬТ"));
    assert!(html.contains("ПОДБОР"));
    assert!(html.contains("МАРШРУТЫ"));
    assert!(html.contains("TG-WS"));
    assert!(html.contains("ДИАГНОСТИКА"));
    assert!(html.contains("QR"));
    assert!(html.contains("НАСТРОЙКИ"));
    assert!(html.contains(&token));

    // 2. Favicons serve without token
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

    // 3. /api/qr enforces token and returns redacted zdpi-sync1 + SVG
    let (st_qr_unauth, _, _) =
        send_http(addr, "GET /api/qr HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert_eq!(st_qr_unauth, 401);

    let (st_qr, _, body_qr) = send_http(
        addr,
        &format!("GET /api/qr HTTP/1.1\r\nHost: localhost\r\nX-ZeroDPI-Token: {token}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_qr, 200);
    let qr_json: serde_json::Value = serde_json::from_slice(&body_qr).unwrap();
    assert_eq!(qr_json["redacted"], true);
    assert!(qr_json["code"].as_str().unwrap().starts_with("zdpi-sync1:"));
    assert!(qr_json["svg"].as_str().unwrap().contains("<svg"));

    // 4. Bank/Gov LOCK rejects protected domain on split lane, allows normal domain
    let bad_route = serde_json::json!({ "domain": "sberbank.ru", "lane": "split" }).to_string();
    let (st_bank, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/add HTTP/1.1\r\nHost: localhost\r\nX-ZeroDPI-Token: {token}\r\nContent-Length: {}\r\n\r\n{}",
            bad_route.len(),
            bad_route
        ),
    )
    .await;
    assert_eq!(st_bank, 400);

    let good_route = serde_json::json!({ "domain": "example.org", "lane": "split" }).to_string();
    let (st_good, _, _) = send_http(
        addr,
        &format!(
            "POST /api/routes/add HTTP/1.1\r\nHost: localhost\r\nX-ZeroDPI-Token: {token}\r\nContent-Length: {}\r\n\r\n{}",
            good_route.len(),
            good_route
        ),
    )
    .await;
    assert_eq!(st_good, 200);
    let saved = fs::read_to_string(tmp.join("lists").join("list-general-user.txt")).unwrap();
    assert!(saved.contains("example.org"));

    // 5. Offline status & settings work cleanly
    let (st_status, _, _) = send_http(
        addr,
        &format!("GET /api/status HTTP/1.1\r\nHost: localhost\r\nX-ZeroDPI-Token: {token}\r\n\r\n"),
    )
    .await;
    assert_eq!(st_status, 200);

    let (st_set, _, _) = send_http(
        addr,
        &format!(
            "GET /api/settings HTTP/1.1\r\nHost: localhost\r\nX-ZeroDPI-Token: {token}\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(st_set, 200);

    let _ = tx.send(());
    let _ = fs::remove_dir_all(&tmp);
}
