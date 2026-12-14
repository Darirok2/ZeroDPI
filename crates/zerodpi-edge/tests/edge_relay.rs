use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use zerodpi_core::probe::{
    AggregatedProbeResult, DomainReport, DomainStatus, ProbeProtocol, ProbeVerdict, ScanReport,
};
use zerodpi_edge::ws_relay::{
    OPCODE_BINARY, OPCODE_CLOSE, OPCODE_PING, OPCODE_PONG, base64_encode, try_decode_frame,
};
use zerodpi_edge::{
    EdgeProxyConfig, EdgeProxyServer, RELAY_ROUTE_LABEL, RelayEligibilityDecision, RelayEndpoint,
    RelayEndpointKind, build_relay_plan_from_scan, compute_accept_key, connect_with_failover,
    is_private_or_loopback_ip, parse_relay_endpoint_url,
};

fn make_probe(verdict: ProbeVerdict) -> AggregatedProbeResult {
    AggregatedProbeResult {
        protocol: ProbeProtocol::Tls13,
        verdict,
        median_latency_ms: 50,
        median_bytes_read: 0,
        attempts: 1,
        successes: usize::from(verdict.is_ok()),
        alpn: None,
        http_status: None,
        median_throughput_kbps: None,
    }
}

fn make_domain(host: &str, status: DomainStatus, verdicts: &[ProbeVerdict]) -> DomainReport {
    DomainReport {
        name: host.to_string(),
        host: host.to_string(),
        weight: 1.0,
        status,
        probes: verdicts.iter().copied().map(make_probe).collect(),
        domain_score: if status == DomainStatus::Ok { 1.0 } else { 0.0 },
        median_latency_ms: 100,
        throughput_mbps: None,
    }
}

fn make_scan_report(domains: Vec<DomainReport>, whitelist_suspected: bool) -> ScanReport {
    ScanReport {
        timestamp: "2026-12-13T11:00:00Z".into(),
        interface_mode: "system".into(),
        direct_if_index: None,
        fitness: 0.5,
        raw_success_ratio: 0.5,
        latency_penalty: 0.0,
        complexity_penalty: 0.0,
        domains,
        needs_tunnel: Vec::new(),
        invalid_policy: false,
        network_down: false,
        avg_throughput_mbps: None,
        throughput_penalty: 0.0,
        broken_ipv6_detected: false,
        whitelist_suspected,
        diagnosis_summary: Vec::new(),
    }
}

#[test]
fn z823_gate_admits_only_ip_blocked_and_needs_tunnel() {
    let report = make_scan_report(
        vec![
            make_domain("ok.example", DomainStatus::Ok, &[ProbeVerdict::Ok]),
            make_domain(
                "rst.example",
                DomainStatus::DpiBlocked,
                &[ProbeVerdict::DpiRst],
            ),
            make_domain(
                "tls-tmo.example",
                DomainStatus::DpiBlocked,
                &[ProbeVerdict::DpiTlsTimeout],
            ),
            make_domain(
                "freeze16k.example",
                DomainStatus::Freeze16Kb,
                &[ProbeVerdict::Dpi16KbFreeze],
            ),
            make_domain(
                "dns-err.example",
                DomainStatus::DnsError,
                &[ProbeVerdict::DnsError],
            ),
            make_domain(
                "dns-spoof.example",
                DomainStatus::DnsSpoofed,
                &[ProbeVerdict::DnsSpoofed],
            ),
            make_domain(
                "conn-ref.example",
                DomainStatus::ConnRefused,
                &[ProbeVerdict::ConnRefused],
            ),
            make_domain(
                "broken-v6.example",
                DomainStatus::BrokenIpv6,
                &[ProbeVerdict::BrokenIpv6],
            ),
            make_domain(
                "mtu-drop.example",
                DomainStatus::MtuBlackhole,
                &[ProbeVerdict::MtuBlackhole],
            ),
            make_domain(
                "unsup.example",
                DomainStatus::DpiBlocked,
                &[ProbeVerdict::ProtocolUnsupported],
            ),
            make_domain(
                "other.example",
                DomainStatus::DpiBlocked,
                &[ProbeVerdict::OtherError],
            ),
            make_domain(
                "ip-blocked.example",
                DomainStatus::IpBlocked,
                &[ProbeVerdict::IpBlocked],
            ),
            make_domain(
                "needs-tunnel.example",
                DomainStatus::NeedsTunnel,
                &[ProbeVerdict::NeedsTunnel],
            ),
        ],
        false,
    );

    let plan = build_relay_plan_from_scan(&report);
    assert_eq!(plan.mode_label, RELAY_ROUTE_LABEL);
    assert_eq!(plan.mode_label, "relay");
    assert!(plan.whitelist_warning.is_none());
    assert_eq!(
        plan.eligible_hosts,
        vec![
            "ip-blocked.example".to_string(),
            "needs-tunnel.example".to_string(),
        ]
    );

    assert_eq!(plan.decisions.len(), 13);
    for decision in &plan.decisions {
        match decision {
            RelayEligibilityDecision::EligibleIpBlocked { host, route_label } => {
                assert_eq!(*route_label, "relay");
                assert_ne!(*route_label, "dpi_bypass");
                assert!(host == "ip-blocked.example" || host == "needs-tunnel.example");
            }
            RelayEligibilityDecision::SkippedNotIpBlocked { host, verdict, .. } => {
                assert_ne!(host, "ip-blocked.example");
                assert_ne!(host, "needs-tunnel.example");
                assert!(!matches!(
                    verdict,
                    ProbeVerdict::IpBlocked | ProbeVerdict::NeedsTunnel
                ));
            }
            RelayEligibilityDecision::BlockedByWhitelist { .. } => {
                panic!("unexpected whitelist block");
            }
        }
    }
}

#[test]
fn z823_gate_blocks_silent_relay_when_whitelist_suspected() {
    let report_flag = make_scan_report(
        vec![make_domain(
            "blocked.example",
            DomainStatus::IpBlocked,
            &[ProbeVerdict::IpBlocked],
        )],
        true,
    );

    let plan_flag = build_relay_plan_from_scan(&report_flag);
    assert_eq!(plan_flag.mode_label, "relay");
    assert!(plan_flag.eligible_hosts.is_empty());
    let warning = plan_flag
        .whitelist_warning
        .as_deref()
        .expect("whitelist warning must be populated");
    assert!(warning.contains("whitelist") || warning.contains("белые списки"));
    assert!(matches!(
        plan_flag.decisions.as_slice(),
        [RelayEligibilityDecision::BlockedByWhitelist { host, .. }] if host == "blocked.example"
    ));

    let report_verdict = make_scan_report(
        vec![
            make_domain(
                "wl.example",
                DomainStatus::DpiBlocked,
                &[ProbeVerdict::WhitelistSuspected],
            ),
            make_domain(
                "ip-blocked.example",
                DomainStatus::IpBlocked,
                &[ProbeVerdict::IpBlocked],
            ),
        ],
        false,
    );

    let plan_verdict = build_relay_plan_from_scan(&report_verdict);
    assert!(plan_verdict.eligible_hosts.is_empty());
    assert!(plan_verdict.whitelist_warning.is_some());
    assert!(
        plan_verdict
            .decisions
            .iter()
            .all(|d| matches!(d, RelayEligibilityDecision::BlockedByWhitelist { .. }))
    );
}

#[test]
fn private_and_loopback_ip_acl_checks() {
    let allowed = [
        "127.0.0.1",
        "127.10.20.30",
        "10.0.0.1",
        "10.255.255.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.42",
        "169.254.12.34",
        "::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "::ffff:172.16.10.10",
        "::ffff:192.168.0.100",
        "::ffff:169.254.1.2",
    ];
    for ip_str in allowed {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(is_private_or_loopback_ip(ip), "{ip_str} should be allowed");
    }

    let denied = [
        "1.1.1.1",
        "8.8.8.8",
        "172.15.255.255",
        "172.32.0.1",
        "192.167.1.1",
        "203.0.113.5",
        "2001:4860:4860::8888",
        "::ffff:1.1.1.1",
        "::ffff:203.0.113.5",
    ];
    for ip_str in denied {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(!is_private_or_loopback_ip(ip), "{ip_str} should be denied");
    }

    let lan_cfg = EdgeProxyConfig {
        lan_mode: true,
        lan_allow_private_only: true,
        ..Default::default()
    };
    assert!(EdgeProxyServer::is_peer_allowed(
        &lan_cfg,
        "192.168.1.50".parse().unwrap()
    ));
    assert!(!EdgeProxyServer::is_peer_allowed(
        &lan_cfg,
        "203.0.113.5".parse().unwrap()
    ));

    let local_cfg = EdgeProxyConfig {
        lan_mode: false,
        lan_allow_private_only: true,
        ..Default::default()
    };
    assert!(EdgeProxyServer::is_peer_allowed(
        &local_cfg,
        "203.0.113.5".parse().unwrap()
    ));
}

#[test]
fn parses_ws_urls_and_computes_rfc6455_accept_key() {
    assert_eq!(
        compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );

    let wss =
        parse_relay_endpoint_url("wss://edge.example/tunnel", "blocked.example", 443).unwrap();
    assert!(wss.use_tls);
    assert_eq!(wss.host, "edge.example");
    assert_eq!(wss.port, 443);
    assert_eq!(wss.host_header, "edge.example");
    assert_eq!(wss.target_authority, "blocked.example:443");
    assert_eq!(wss.path_and_query, "/tunnel?target=blocked.example:443");

    let ws_custom =
        parse_relay_endpoint_url("ws://127.0.0.1:9001/ws?region=eu", "2001:db8::1", 8443).unwrap();
    assert!(!ws_custom.use_tls);
    assert_eq!(ws_custom.port, 9001);
    assert_eq!(ws_custom.host_header, "127.0.0.1:9001");
    assert_eq!(ws_custom.target_authority, "[2001:db8::1]:8443");
    assert_eq!(
        ws_custom.path_and_query,
        "/ws?region=eu&target=%5B2001:db8::1%5D:8443"
    );
}

fn encode_server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | opcode);
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

async fn spawn_mock_ws_relay(
    expected_target: &'static str,
    expected_token: Option<&'static str>,
    expected_sessions: usize,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        for _ in 0..expected_sessions {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = BytesMut::with_capacity(4096);
            let header_end = loop {
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let n = sock.read_buf(&mut req_buf).await.unwrap();
                assert!(n > 0);
            };
            let req = std::str::from_utf8(&req_buf[..header_end]).unwrap();
            assert!(
                req.contains(&format!("target={expected_target}")),
                "missing target query param in request: {req}"
            );
            assert!(
                req.lines().any(
                    |l| l.eq_ignore_ascii_case(&format!("X-ZeroDPI-Target: {expected_target}"))
                ),
                "missing X-ZeroDPI-Target header in request: {req}"
            );
            if let Some(token) = expected_token {
                assert!(
                    req.lines()
                        .any(|l| l == format!("Authorization: Bearer {token}")),
                    "missing Bearer Authorization header in request: {req}"
                );
            }

            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .unwrap();

            let accept = compute_accept_key(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 \r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();

            let mut frame_buf = req_buf.split_off(header_end);
            'session: loop {
                while let Some(frame) = try_decode_frame(&mut frame_buf).unwrap() {
                    match frame.opcode {
                        OPCODE_PING => {
                            sock.write_all(&encode_server_frame(OPCODE_PONG, &frame.payload))
                                .await
                                .unwrap();
                            sock.flush().await.unwrap();
                        }
                        OPCODE_CLOSE => {
                            let _ = sock
                                .write_all(&encode_server_frame(OPCODE_CLOSE, &[]))
                                .await;
                            let _ = sock.flush().await;
                            break 'session;
                        }
                        OPCODE_BINARY => {
                            sock.write_all(&encode_server_frame(OPCODE_BINARY, &frame.payload))
                                .await
                                .unwrap();
                            sock.flush().await.unwrap();
                        }
                        _ => {}
                    }
                }
                let n = sock.read_buf(&mut frame_buf).await.unwrap();
                if n == 0 {
                    break;
                }
            }
        }
    });

    (addr, handle)
}

async fn allocate_unreachable_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test]
async fn direct_failover_switches_from_cf_to_custom_ws_relay() {
    let dead_cf_addr = allocate_unreachable_loopback_addr().await;
    let (mock_addr, mock_task) =
        spawn_mock_ws_relay("blocked.example:443", Some("tok-123"), 1).await;

    let endpoints = vec![
        RelayEndpoint {
            name: "secondary-custom".into(),
            url: format!("ws://{mock_addr}/relay"),
            kind: RelayEndpointKind::CustomWsRelay,
            auth_token: Some("tok-123".into()),
            priority: 20,
        },
        RelayEndpoint {
            name: "primary-cf".into(),
            url: format!("ws://{dead_cf_addr}/cf"),
            kind: RelayEndpointKind::CloudflareWorker,
            auth_token: None,
            priority: 10,
        },
    ];

    let mut connected = connect_with_failover(&endpoints, "blocked.example", 443, 1500)
        .await
        .expect("failover to secondary WS relay must succeed");

    assert!(connected.used_fallback);
    assert_eq!(connected.endpoint_kind, RelayEndpointKind::CustomWsRelay);
    assert_eq!(connected.endpoint_name, "secondary-custom");
    assert_eq!(connected.attempts, 2);

    connected.stream.send_binary(b"ping-relay").await.unwrap();
    let reply = connected.stream.recv_frame().await.unwrap().unwrap();
    assert_eq!(reply.opcode, OPCODE_BINARY);
    assert_eq!(reply.payload, b"ping-relay");
    connected.stream.send_close().await.unwrap();

    mock_task.await.unwrap();
}

#[tokio::test]
async fn loopback_failover_e2e_socks5_and_http_connect() {
    let dead_cf_addr = allocate_unreachable_loopback_addr().await;
    let (mock_ws_addr, mock_ws_task) =
        spawn_mock_ws_relay("blocked.example:443", Some("edge-secret"), 2).await;

    let endpoints = vec![
        RelayEndpoint {
            name: "cf-primary".into(),
            url: format!("ws://{dead_cf_addr}/worker"),
            kind: RelayEndpointKind::CloudflareWorker,
            auth_token: None,
            priority: 1,
        },
        RelayEndpoint {
            name: "custom-backup".into(),
            url: format!("ws://{mock_ws_addr}/ws"),
            kind: RelayEndpointKind::CustomWsRelay,
            auth_token: Some("edge-secret".into()),
            priority: 2,
        },
    ];

    let mut relay_hosts = HashSet::new();
    relay_hosts.insert("blocked.example".to_string());

    let cfg = EdgeProxyConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        lan_mode: false,
        lan_allow_private_only: true,
        lan_auth: None,
        relay_hosts,
        allow_direct_passthrough: false,
        endpoints,
        whitelist_suspected: false,
        connect_timeout_ms: 2000,
    };

    let server = EdgeProxyServer::bind(cfg).await.unwrap();
    let proxy_addr = server.local_addr().unwrap();
    let stats = server.stats();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { server.run(shutdown_rx).await.unwrap() });

    // 1. SOCKS5 CONNECT domain -> blocked.example:443
    let mut socks = TcpStream::connect(proxy_addr).await.unwrap();
    socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut method_resp = [0u8; 2];
    socks.read_exact(&mut method_resp).await.unwrap();
    assert_eq!(method_resp, [0x05, 0x00]);

    let domain = b"blocked.example";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain);
    req.extend_from_slice(&443u16.to_be_bytes());
    socks.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    socks.read_exact(&mut rep).await.unwrap();
    assert_eq!(&rep[..2], &[0x05, 0x00]);

    let payload_socks = b"hello-via-socks5-relay";
    socks.write_all(payload_socks).await.unwrap();
    let mut echo_socks = vec![0u8; payload_socks.len()];
    socks.read_exact(&mut echo_socks).await.unwrap();
    assert_eq!(&echo_socks, payload_socks);
    drop(socks);

    // 2. HTTP CONNECT -> blocked.example:443
    let mut http_client = TcpStream::connect(proxy_addr).await.unwrap();
    http_client
        .write_all(b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = vec![0u8; 128];
    let n = http_client.read(&mut http_resp).await.unwrap();
    let resp_str = std::str::from_utf8(&http_resp[..n]).unwrap();
    assert!(resp_str.starts_with("HTTP/1.1 200 Connection Established"));

    let payload_http = b"hello-via-http-connect-relay";
    http_client.write_all(payload_http).await.unwrap();
    let mut echo_http = vec![0u8; payload_http.len()];
    http_client.read_exact(&mut echo_http).await.unwrap();
    assert_eq!(&echo_http, payload_http);
    drop(http_client);

    mock_ws_task.await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let snap = stats.snapshot();
    assert_eq!(snap.route_mode, "relay");
    assert_eq!(snap.connections_total, 2);
    assert_eq!(snap.relay_connections, 2);
    assert_eq!(snap.relay_fallback_used, 2);
    assert_eq!(snap.direct_passthrough_connections, 0);
    assert_eq!(
        snap.bytes_tx,
        (payload_socks.len() + payload_http.len()) as u64
    );
    assert_eq!(
        snap.bytes_rx,
        (payload_socks.len() + payload_http.len()) as u64
    );

    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
}

#[tokio::test]
async fn lan_mode_and_non_loopback_require_auth() {
    let lan_no_auth = EdgeProxyConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        lan_mode: true,
        lan_auth: None,
        ..Default::default()
    };
    assert!(EdgeProxyServer::bind(lan_no_auth).await.is_err());

    let lan_empty_user = EdgeProxyConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        lan_mode: true,
        lan_auth: Some(("".into(), "secret".into())),
        ..Default::default()
    };
    assert!(EdgeProxyServer::bind(lan_empty_user).await.is_err());

    let unspec_no_auth = EdgeProxyConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        lan_mode: false,
        lan_auth: None,
        ..Default::default()
    };
    assert!(EdgeProxyServer::bind(unspec_no_auth).await.is_err());
}

#[tokio::test]
async fn lan_proxy_enforces_auth_and_whitelist_refusal() {
    // Local direct echo server for authenticated direct passthrough check
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_task = tokio::spawn(async move {
        let (mut sock, _) = echo_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
    });

    let mut relay_hosts = HashSet::new();
    relay_hosts.insert("blocked.example".to_string());

    let cfg = EdgeProxyConfig {
        listen_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        lan_mode: true,
        lan_allow_private_only: true,
        lan_auth: Some(("lan-user".into(), "lan-pass".into())),
        relay_hosts,
        allow_direct_passthrough: true,
        endpoints: vec![RelayEndpoint {
            name: "unreachable".into(),
            url: "ws://127.0.0.1:1/ws".into(),
            kind: RelayEndpointKind::CustomWsRelay,
            auth_token: None,
            priority: 1,
        }],
        whitelist_suspected: true,
        connect_timeout_ms: 1500,
    };

    let server = EdgeProxyServer::bind(cfg).await.unwrap();
    let proxy_addr = server.local_addr().unwrap();
    let stats = server.stats();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let server_task = tokio::spawn(async move { server.run(shutdown_rx).await.unwrap() });

    // 1. SOCKS5 wrong password rejected
    let mut s1 = TcpStream::connect(proxy_addr).await.unwrap();
    s1.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
    let mut m1 = [0u8; 2];
    s1.read_exact(&mut m1).await.unwrap();
    assert_eq!(m1, [0x05, 0x02]);
    let mut bad_auth = vec![0x01, 8];
    bad_auth.extend_from_slice(b"lan-user");
    bad_auth.push(5);
    bad_auth.extend_from_slice(b"wrong");
    s1.write_all(&bad_auth).await.unwrap();
    let mut r1 = [0u8; 2];
    s1.read_exact(&mut r1).await.unwrap();
    assert_eq!(r1, [0x01, 0x01]);
    drop(s1);

    // 2. HTTP CONNECT missing Proxy-Authorization rejected with 407
    let mut h1 = TcpStream::connect(proxy_addr).await.unwrap();
    h1.write_all(b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 256];
    let n = h1.read(&mut buf).await.unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap()
            .starts_with("HTTP/1.1 407 Proxy Authentication Required")
    );
    drop(h1);

    // 3. Authenticated HTTP CONNECT to relay host blocked by whitelist_suspected -> 403
    let token = base64_encode(b"lan-user:lan-pass");
    let mut h2 = TcpStream::connect(proxy_addr).await.unwrap();
    let req_wl = format!(
        "CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\nProxy-Authorization: Basic {token}\r\n\r\n"
    );
    h2.write_all(req_wl.as_bytes()).await.unwrap();
    let n2 = h2.read(&mut buf).await.unwrap();
    assert!(
        std::str::from_utf8(&buf[..n2])
            .unwrap()
            .starts_with("HTTP/1.1 403 Forbidden")
    );
    drop(h2);

    // 4. Authenticated HTTP CONNECT to non-relay host uses direct passthrough
    let mut h3 = TcpStream::connect(proxy_addr).await.unwrap();
    let req_ok = format!(
        "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic {token}\r\n\r\n"
    );
    h3.write_all(req_ok.as_bytes()).await.unwrap();
    let n3 = h3.read(&mut buf).await.unwrap();
    assert!(
        std::str::from_utf8(&buf[..n3])
            .unwrap()
            .starts_with("HTTP/1.1 200 Connection Established")
    );
    h3.write_all(b"direct-lan").await.unwrap();
    let mut echo = [0u8; 10];
    h3.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"direct-lan");
    drop(h3);

    echo_task.await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let snap = stats.snapshot();
    assert_eq!(snap.route_mode, "relay");
    assert_eq!(snap.rejected_unauthorized, 2);
    assert_eq!(snap.rejected_not_eligible, 1);
    assert_eq!(snap.direct_passthrough_connections, 1);
    assert_eq!(snap.relay_connections, 0);

    let _ = shutdown_tx.send(true);
    server_task.await.unwrap();
}
