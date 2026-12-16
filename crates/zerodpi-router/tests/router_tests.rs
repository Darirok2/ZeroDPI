use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};
use zerodpi_core::probe::{
    AggregatedProbeResult, DomainReport, DomainStatus, ProbeProtocol, ProbeVerdict, ScanReport,
};
use zerodpi_router::{
    HybridAutopilotServer, PersonalVpnProfile, RouteDecision, RouterPolicyConfig,
    ShadowsocksConfig, UpstreamProxyConfig, UpstreamProxyKind, VlessConfig, WireGuardConfig,
    build_hybrid_policy_from_scan, export_singbox_hybrid_json,
};

fn make_probe(verdict: ProbeVerdict) -> AggregatedProbeResult {
    AggregatedProbeResult {
        protocol: ProbeProtocol::Tls13,
        verdict,
        median_latency_ms: 40,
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
        median_latency_ms: 80,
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
fn parses_vless_uri_and_redacts_uuid() {
    let uuid = "12345678-1234-4abc-8def-1234567890ab";
    let uri = format!(
        "vless://{uuid}@vpn.example.com:443?security=reality&flow=xtls-rprx-vision&sni=cdn.example.com&pbk=TEST_PUBLIC_KEY_BASE64&sid=a1b2c3&type=tcp&fp=chrome#Edge%20Node"
    );

    let cfg = VlessConfig::parse(&uri).expect("valid vless URI");
    assert_eq!(cfg.uuid, uuid);
    assert_eq!(cfg.server, "vpn.example.com");
    assert_eq!(cfg.port, 443);
    assert_eq!(cfg.security.as_deref(), Some("reality"));
    assert_eq!(cfg.flow.as_deref(), Some("xtls-rprx-vision"));
    assert_eq!(cfg.sni.as_deref(), Some("cdn.example.com"));
    assert_eq!(cfg.pbk.as_deref(), Some("TEST_PUBLIC_KEY_BASE64"));
    assert_eq!(cfg.sid.as_deref(), Some("a1b2c3"));
    assert_eq!(cfg.network.as_deref(), Some("tcp"));
    assert_eq!(cfg.fp.as_deref(), Some("chrome"));
    assert_eq!(cfg.remark.as_deref(), Some("Edge Node"));

    let profile = PersonalVpnProfile::parse(&uri).expect("auto-detect vless");
    let summary = profile.redacted_summary();
    assert!(!summary.contains(uuid));
    assert!(summary.contains("vpn.example.com:443"));
    assert!(summary.contains("Edge Node"));

    // Invalid UUID and port 0 must be rejected.
    assert!(VlessConfig::parse("vless://not-a-uuid@vpn.example.com:443").is_err());
    assert!(VlessConfig::parse(&format!("vless://{uuid}@vpn.example.com:0")).is_err());
}

#[test]
fn parses_shadowsocks_legacy_sip002_and_urlencoded_and_redacts_password() {
    // 1. Legacy full base64: aes-256-gcm:secret-alpha-pass@203.0.113.10:8388
    // base64("aes-256-gcm:secret-alpha-pass@203.0.113.10:8388")
    // = "YWVzLTI1Ni1nY206c2VjcmV0LWFscGhhLXBhc3NAMjAzLjAuMTEzLjEwOjgzODg"
    let legacy = "ss://YWVzLTI1Ni1nY206c2VjcmV0LWFscGhhLXBhc3NAMjAzLjAuMTEzLjEwOjgzODg#Legacy%20SS";
    let cfg_legacy = ShadowsocksConfig::parse(legacy).expect("legacy full base64 ss://");
    assert_eq!(cfg_legacy.method, "aes-256-gcm");
    assert_eq!(cfg_legacy.password, "secret-alpha-pass");
    assert_eq!(cfg_legacy.server, "203.0.113.10");
    assert_eq!(cfg_legacy.port, 8388);
    assert_eq!(cfg_legacy.remark.as_deref(), Some("Legacy SS"));
    assert!(!cfg_legacy.redacted_summary().contains("secret-alpha-pass"));

    // 2. SIP002 base64url (unpadded, uses '-' / '_'):
    // "chacha20-ietf-poly1305:my_secret~pass?" -> base64url without padding
    // base64url("chacha20-ietf-poly1305:my_secret~pass?") =
    // "Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpteV9zZWNyZXR-cGFzcz8"
    let sip002 = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpteV9zZWNyZXR-cGFzcz8@ss.example.net:8443/?plugin=v2ray-plugin%3Btls#SIP002%20Node";
    let cfg_sip = ShadowsocksConfig::parse(sip002).expect("SIP002 base64url ss://");
    assert_eq!(cfg_sip.method, "chacha20-ietf-poly1305");
    assert_eq!(cfg_sip.password, "my_secret~pass?");
    assert_eq!(cfg_sip.server, "ss.example.net");
    assert_eq!(cfg_sip.port, 8443);
    assert_eq!(cfg_sip.plugin.as_deref(), Some("v2ray-plugin;tls"));
    assert_eq!(cfg_sip.remark.as_deref(), Some("SIP002 Node"));
    assert!(!cfg_sip.redacted_summary().contains("my_secret~pass?"));

    // 3. URL-encoded method:password
    let urlenc = "ss://aes-128-gcm:pass%20with%20space@ss.example.net:9000#Plain";
    let cfg_enc = ShadowsocksConfig::parse(urlenc).expect("URL-encoded ss://");
    assert_eq!(cfg_enc.method, "aes-128-gcm");
    assert_eq!(cfg_enc.password, "pass with space");
    assert_eq!(cfg_enc.server, "ss.example.net");
    assert_eq!(cfg_enc.port, 9000);
    assert!(!cfg_enc.redacted_summary().contains("pass with space"));
}

#[test]
fn parses_wireguard_ini_and_uri_and_redacts_private_key() {
    let priv_key = "cHJpdmF0ZS1rZXktMDAwMDAwMDAwMDAwMDAwMDAwMDA=";
    let pub_key = "cHVibGljLWtleS0wMDAwMDAwMDAwMDAwMDAwMDAwMDAw=";
    let psk = "cHNrLWtleS0wMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAw=";

    let ini = format!(
        "[Interface]\n\
         PrivateKey = {priv_key}\n\
         Address = 10.7.0.2/32, fd00::2/128\n\
         DNS = 1.1.1.1\n\
         MTU = 1420\n\
         \n\
         [Peer]\n\
         PublicKey = {pub_key}\n\
         PresharedKey = {psk}\n\
         Endpoint = 198.51.100.20:51820\n\
         AllowedIPs = 0.0.0.0/0, ::/0\n\
         PersistentKeepalive = 25\n"
    );

    let wg_ini = WireGuardConfig::parse(&ini).expect("valid WireGuard INI");
    assert_eq!(wg_ini.private_key, priv_key);
    assert_eq!(wg_ini.addresses, vec!["10.7.0.2/32", "fd00::2/128"]);
    assert_eq!(wg_ini.dns, vec!["1.1.1.1"]);
    assert_eq!(wg_ini.mtu, Some(1420));
    assert_eq!(wg_ini.public_key, pub_key);
    assert_eq!(wg_ini.preshared_key.as_deref(), Some(psk));
    assert_eq!(wg_ini.endpoint_host, "198.51.100.20");
    assert_eq!(wg_ini.endpoint_port, 51820);
    assert_eq!(wg_ini.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
    assert_eq!(wg_ini.persistent_keepalive, Some(25));

    let profile = PersonalVpnProfile::parse(&ini).expect("auto-detect WG INI");
    let summary = profile.redacted_summary();
    assert!(!summary.contains(priv_key));
    assert!(!summary.contains(psk));
    assert!(summary.contains("198.51.100.20:51820"));

    let wg_uri = format!(
        "wg://198.51.100.20:51820?private_key={priv_key}&public_key={pub_key}&address=10.7.0.2/32&allowed_ips=0.0.0.0/0#WG%20Tunnel"
    );
    let parsed_uri = WireGuardConfig::parse(&wg_uri).expect("valid wg:// URI");
    assert_eq!(parsed_uri.private_key, priv_key);
    assert_eq!(parsed_uri.public_key, pub_key);
    assert_eq!(parsed_uri.remark.as_deref(), Some("WG Tunnel"));
    assert!(!parsed_uri.redacted_summary().contains(priv_key));
}

#[test]
fn parses_upstream_proxy_uris_and_redacts_credentials() {
    let socks = UpstreamProxyConfig::parse("socks5://proxyuser:proxypass@127.0.0.1:10808")
        .expect("socks5 upstream");
    assert_eq!(socks.kind, UpstreamProxyKind::Socks5);
    assert_eq!(socks.host, "127.0.0.1");
    assert_eq!(socks.port, 10808);
    assert_eq!(socks.username.as_deref(), Some("proxyuser"));
    assert_eq!(socks.password.as_deref(), Some("proxypass"));
    assert!(!socks.redacted_summary().contains("proxypass"));
    assert!(!socks.redacted_summary().contains("proxyuser"));

    let http = UpstreamProxyConfig::parse("http://[::1]:3128").expect("http upstream");
    assert_eq!(http.kind, UpstreamProxyKind::HttpConnect);
    assert_eq!(http.host, "::1");
    assert_eq!(http.port, 3128);
    assert!(http.username.is_none());
}

#[test]
fn four_lane_routing_enforces_direct_exclusions_tgws_vpn_and_dpi_bypass() {
    let mut vpn_hosts = HashSet::new();
    vpn_hosts.insert("ipblocked.example".into());
    // Intentionally attempt to poison vpn_hosts with hard-protected/domestic hosts:
    vpn_hosts.insert("online.sberbank.ru".into());
    vpn_hosts.insert("gosuslugi.ru".into());
    vpn_hosts.insert("steampowered.com".into());
    vpn_hosts.insert("custom-direct.example".into());

    let policy = RouterPolicyConfig {
        tg_ws_socks_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080)),
        upstream_vpn_proxy: Some(UpstreamProxyConfig::parse("socks5://127.0.0.1:10808").unwrap()),
        vpn_hosts,
        whitelist_suspected: false,
        whitelist_warning: None,
        extra_direct_suffixes: vec!["custom-direct.example".into()],
        dpi_bypass_hints: HashSet::new(),
    };

    // Priority 1: Direct (banking, gov, games, domestic TLDs, private/loopback IPs, extra suffixes)
    for direct_host in [
        "online.sberbank.ru",
        "gosuslugi.ru",
        "steampowered.com",
        "example.ru",
        "portal.su",
        "xn--d1acpjx3f.xn--p1ai",
        "192.168.1.10",
        "10.20.30.40",
        "172.16.0.1",
        "127.0.0.1",
        "169.254.10.1",
        "::1",
        "sub.custom-direct.example",
    ] {
        let res = policy.classify_host(direct_host, 443);
        assert_eq!(
            res.decision,
            RouteDecision::Direct,
            "host {direct_host} MUST be Direct, got {:?} ({})",
            res.decision,
            res.reason
        );
    }

    // Priority 2: TgWsProxy routes Telegram DC IPs only; web domains stay on DpiBypass.
    for tg_ip in ["149.154.167.51", "91.108.56.100"] {
        let res = policy.classify_host(tg_ip, 443);
        assert_eq!(
            res.decision,
            RouteDecision::TgWsProxy,
            "Telegram DC IP {tg_ip} should route to TgWsProxy"
        );
    }
    for tg_web in [
        "kws4.web.telegram.org",
        "web.telegram.org",
        "t.me",
        "telegram.org",
        "tdesktop.com",
    ] {
        let res = policy.classify_host(tg_web, 443);
        assert_eq!(
            res.decision,
            RouteDecision::DpiBypass,
            "Telegram web domain {tg_web} must stay on DpiBypass (never TgWsProxy loop)"
        );
    }

    // Priority 3: PersonalVpn
    assert_eq!(
        policy.classify_host("ipblocked.example", 443).decision,
        RouteDecision::PersonalVpn
    );
    assert_eq!(
        policy.classify_host("sub.ipblocked.example", 443).decision,
        RouteDecision::PersonalVpn
    );

    // Priority 4: DpiBypass (general web, YouTube, Discord, Cloudflare)
    for bypass_host in [
        "www.youtube.com",
        "discord.com",
        "cloudflare.com",
        "twitch.tv",
    ] {
        assert_eq!(
            policy.classify_host(bypass_host, 443).decision,
            RouteDecision::DpiBypass,
            "host {bypass_host} should route to DpiBypass"
        );
    }
}

#[test]
fn z823_gate_admits_only_ip_blocked_and_blocks_whitelist_promotion() {
    let report = make_scan_report(
        vec![
            make_domain("ok.example", DomainStatus::Ok, &[ProbeVerdict::Ok]),
            make_domain(
                "youtube.com",
                DomainStatus::DpiBlocked,
                &[ProbeVerdict::DpiRst],
            ),
            make_domain(
                "discord.com",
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
                "ipblocked.example",
                DomainStatus::IpBlocked,
                &[ProbeVerdict::IpBlocked],
            ),
            make_domain(
                "needstunnel.example",
                DomainStatus::NeedsTunnel,
                &[ProbeVerdict::NeedsTunnel],
            ),
        ],
        false,
    );

    let policy = build_hybrid_policy_from_scan(Some(&report), None, None, &[]);
    assert!(!policy.whitelist_suspected);
    assert!(policy.whitelist_warning.is_none());
    assert!(policy.vpn_hosts.contains("ipblocked.example"));
    assert!(policy.vpn_hosts.contains("needstunnel.example"));
    assert_eq!(policy.vpn_hosts.len(), 2);

    assert_eq!(
        policy.classify_host("ipblocked.example", 443).decision,
        RouteDecision::PersonalVpn
    );
    assert_eq!(
        policy.classify_host("needstunnel.example", 443).decision,
        RouteDecision::PersonalVpn
    );
    for not_vpn in [
        "ok.example",
        "youtube.com",
        "discord.com",
        "dns-err.example",
        "dns-spoof.example",
        "conn-ref.example",
        "broken-v6.example",
        "mtu-drop.example",
    ] {
        assert_eq!(
            policy.classify_host(not_vpn, 443).decision,
            RouteDecision::DpiBypass,
            "{not_vpn} must NOT be promoted to PersonalVpn"
        );
    }

    // Whitelist suspected gate: refuses silent VPN promotion and emits warning.
    let wl_report = make_scan_report(
        vec![
            make_domain(
                "ipblocked.example",
                DomainStatus::IpBlocked,
                &[ProbeVerdict::IpBlocked],
            ),
            make_domain(
                "cf.example",
                DomainStatus::WhitelistSuspected,
                &[ProbeVerdict::WhitelistSuspected],
            ),
        ],
        true,
    );
    let wl_policy = build_hybrid_policy_from_scan(Some(&wl_report), None, None, &[]);
    assert!(wl_policy.whitelist_suspected);
    assert!(wl_policy.whitelist_warning.is_some());
    assert!(wl_policy.vpn_hosts.is_empty());
    assert_eq!(
        wl_policy.classify_host("ipblocked.example", 443).decision,
        RouteDecision::DpiBypass
    );
}

#[test]
fn exports_valid_singbox_json_with_four_lanes_and_optional_profile() {
    let mut vpn_hosts = HashSet::new();
    vpn_hosts.insert("ipblocked.example".into());
    vpn_hosts.insert("online.sberbank.ru".into());

    let mut dpi_hints = HashSet::new();
    dpi_hints.insert("www.youtube.com".into());

    let policy = RouterPolicyConfig {
        tg_ws_socks_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1080)),
        upstream_vpn_proxy: None,
        vpn_hosts,
        whitelist_suspected: false,
        whitelist_warning: None,
        extra_direct_suffixes: vec!["corp.example".into()],
        dpi_bypass_hints: dpi_hints,
    };

    let vless = PersonalVpnProfile::parse(
        "vless://12345678-1234-4abc-8def-1234567890ab@vpn.example.com:443?security=reality&sni=cdn.example.com&pbk=PUBKEY&sid=01ab&type=tcp&fp=chrome#VLESS",
    )
    .unwrap();
    let json_str = export_singbox_hybrid_json(&policy, Some(&vless)).expect("sing-box export");
    let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("valid JSON");

    let outbounds = parsed["outbounds"].as_array().expect("outbounds array");
    let tags: Vec<&str> = outbounds.iter().filter_map(|o| o["tag"].as_str()).collect();
    assert!(tags.contains(&"direct"));
    assert!(tags.contains(&"personal-vpn"));
    assert!(tags.contains(&"tg-ws"));

    let vpn_outbound = outbounds
        .iter()
        .find(|o| o["tag"] == "personal-vpn")
        .unwrap();
    assert_eq!(vpn_outbound["type"], "vless");
    assert_eq!(vpn_outbound["server"], "vpn.example.com");
    assert_eq!(vpn_outbound["tls"]["reality"]["enabled"], true);

    let rules = parsed["route"]["rules"].as_array().expect("rules array");
    let rule_outbounds: Vec<&str> = rules
        .iter()
        .filter_map(|r| r["outbound"].as_str())
        .collect();
    assert!(rule_outbounds.contains(&"direct"));
    assert!(rule_outbounds.contains(&"tg-ws"));
    assert!(rule_outbounds.contains(&"personal-vpn"));

    // Hard-protected domains must NOT appear in personal-vpn rules.
    let vpn_rule = rules
        .iter()
        .find(|r| r["outbound"] == "personal-vpn")
        .unwrap();
    let vpn_suffixes = vpn_rule["domain_suffix"].as_array().unwrap();
    assert!(vpn_suffixes.iter().any(|v| v == "ipblocked.example"));
    assert!(!vpn_suffixes.iter().any(|v| v == "online.sberbank.ru"));

    // Absent vpn_profile and absent tg_ws_socks_addr must not crash.
    let minimal_policy = RouterPolicyConfig::default();
    let minimal_json =
        export_singbox_hybrid_json(&minimal_policy, None).expect("minimal sing-box export");
    let minimal_val: serde_json::Value = serde_json::from_str(&minimal_json).unwrap();
    let minimal_tags: Vec<&str> = minimal_val["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|o| o["tag"].as_str())
        .collect();
    assert!(minimal_tags.contains(&"direct"));
    assert!(minimal_tags.contains(&"personal-vpn"));
    assert!(!minimal_tags.contains(&"tg-ws"));
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_mock_socks5_upstream(
    echo_addr: SocketAddr,
) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_targets = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_targets);

    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let targets = Arc::clone(&seen_clone);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;

                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() {
                    return;
                }
                let host = match req[3] {
                    0x01 => {
                        let mut b = [0u8; 6];
                        if client.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
                    }
                    0x03 => {
                        let len = match client.read_u8().await {
                            Ok(l) => l as usize,
                            Err(_) => return,
                        };
                        let mut b = vec![0u8; len + 2];
                        if client.read_exact(&mut b).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&b[..len]).into_owned()
                    }
                    _ => return,
                };
                targets.lock().await.push(host);

                let Ok(mut upstream) = TcpStream::connect(echo_addr).await else {
                    let _ = client
                        .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return;
                };
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    (addr, seen_targets)
}

async fn socks5_roundtrip(proxy_addr: SocketAddr, target_host: &str, target_port: u16, msg: &[u8]) {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting_resp = [0u8; 2];
    stream.read_exact(&mut greeting_resp).await.unwrap();
    assert_eq!(greeting_resp, [0x05, 0x00]);

    let host_bytes = target_host.as_bytes();
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await.unwrap();

    let mut rep = [0u8; 10];
    stream.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 0x05);
    assert_eq!(rep[1], 0x00);

    stream.write_all(msg).await.unwrap();
    let mut echoed = vec![0u8; msg.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, msg);
}

async fn http_connect_roundtrip(
    proxy_addr: SocketAddr,
    target_host: &str,
    target_port: u16,
    msg: &[u8],
) {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    let mut tmp = [0u8; 256];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(
            n > 0,
            "unexpected EOF waiting for 200 Connection Established"
        );
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let header = std::str::from_utf8(&buf[..pos]).unwrap();
            assert!(header.contains("200"), "unexpected HTTP status: {header}");
            break;
        }
    }

    stream.write_all(msg).await.unwrap();
    let mut echoed = vec![0u8; msg.len()];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, msg);
}

#[tokio::test]
async fn e2e_loopback_socks5_and_http_connect_route_counters_and_upstream_isolation() {
    let echo_addr = spawn_echo_server().await;
    let (mock_vpn_addr, vpn_seen_targets) = spawn_mock_socks5_upstream(echo_addr).await;
    let (mock_tg_addr, tg_seen_targets) = spawn_mock_socks5_upstream(echo_addr).await;

    let mut vpn_hosts = HashSet::new();
    vpn_hosts.insert("ipblocked.example".into());

    let policy = RouterPolicyConfig {
        tg_ws_socks_addr: Some(mock_tg_addr),
        upstream_vpn_proxy: Some(
            UpstreamProxyConfig::parse(&format!("socks5://{mock_vpn_addr}")).unwrap(),
        ),
        vpn_hosts,
        whitelist_suspected: false,
        whitelist_warning: None,
        extra_direct_suffixes: Vec::new(),
        dpi_bypass_hints: HashSet::new(),
    };

    let server = HybridAutopilotServer::bind("127.0.0.1:0".parse().unwrap(), policy)
        .await
        .unwrap()
        .with_direct_dial_override(echo_addr);
    let proxy_addr = server.local_addr().unwrap();
    let stats = server.stats();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let handle = tokio::spawn(async move { server.run(shutdown_rx).await });

    // 1. Direct via SOCKS5 (hard-protected bank + loopback IP)
    socks5_roundtrip(proxy_addr, "online.sberbank.ru", 443, b"hello-sber").await;
    socks5_roundtrip(proxy_addr, "127.0.0.1", echo_addr.port(), b"hello-lo").await;

    // 2. DpiBypass via HTTP CONNECT and SOCKS5
    http_connect_roundtrip(proxy_addr, "www.youtube.com", 443, b"hello-yt-http").await;
    socks5_roundtrip(proxy_addr, "discord.com", 443, b"hello-discord-socks").await;

    // 3. PersonalVpn via SOCKS5 and HTTP CONNECT
    socks5_roundtrip(proxy_addr, "ipblocked.example", 443, b"hello-vpn-socks").await;
    http_connect_roundtrip(proxy_addr, "ipblocked.example", 443, b"hello-vpn-http").await;

    // 4. TgWsProxy via SOCKS5 (Telegram DC IP)
    socks5_roundtrip(proxy_addr, "149.154.167.51", 443, b"hello-tg").await;

    let snap = stats.snapshot();
    assert_eq!(snap.connections_total, 7);
    assert_eq!(snap.direct_hits, 2);
    assert_eq!(snap.dpi_bypass_hits, 2);
    assert_eq!(snap.personal_vpn_hits, 2);
    assert_eq!(snap.tg_ws_hits, 1);
    assert_eq!(snap.errors, 0);
    assert!(snap.bytes_tx > 0);
    assert!(snap.bytes_rx > 0);

    let vpn_targets = vpn_seen_targets.lock().await.clone();
    assert_eq!(vpn_targets, vec!["ipblocked.example", "ipblocked.example"]);

    let tg_targets = tg_seen_targets.lock().await.clone();
    assert_eq!(tg_targets, vec!["149.154.167.51"]);

    let _ = shutdown_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[test]
fn exports_singbox_for_shadowsocks_wireguard_socks5_and_http() {
    let policy = RouterPolicyConfig::default();

    let ss = PersonalVpnProfile::parse(
        "ss://aes-256-gcm:secret-pass@ss.example.net:8388/?plugin=obfs-local%3Bobfs%3Dtls#SS",
    )
    .unwrap();
    let ss_json: serde_json::Value =
        serde_json::from_str(&export_singbox_hybrid_json(&policy, Some(&ss)).unwrap()).unwrap();
    let ss_out = ss_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "personal-vpn")
        .unwrap();
    assert_eq!(ss_out["type"], "shadowsocks");
    assert_eq!(ss_out["method"], "aes-256-gcm");
    assert_eq!(ss_out["plugin"], "obfs-local");

    let wg = PersonalVpnProfile::parse(
        "wg://198.51.100.20:51820?private_key=PRIVKEY&public_key=PUBKEY&address=10.7.0.2/32&mtu=1420",
    )
    .unwrap();
    let wg_json: serde_json::Value =
        serde_json::from_str(&export_singbox_hybrid_json(&policy, Some(&wg)).unwrap()).unwrap();
    let wg_out = wg_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "personal-vpn")
        .unwrap();
    assert_eq!(wg_out["type"], "wireguard");
    assert_eq!(wg_out["mtu"], 1420);

    let socks = PersonalVpnProfile::parse("socks5://user1:pass1@127.0.0.1:10808").unwrap();
    let socks_json: serde_json::Value =
        serde_json::from_str(&export_singbox_hybrid_json(&policy, Some(&socks)).unwrap()).unwrap();
    let socks_out = socks_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "personal-vpn")
        .unwrap();
    assert_eq!(socks_out["type"], "socks");
    assert_eq!(socks_out["version"], "5");

    let http = PersonalVpnProfile::parse("http://127.0.0.1:3128").unwrap();
    let http_json: serde_json::Value =
        serde_json::from_str(&export_singbox_hybrid_json(&policy, Some(&http)).unwrap()).unwrap();
    let http_out = http_json["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "personal-vpn")
        .unwrap();
    assert_eq!(http_out["type"], "http");
}

#[tokio::test]
async fn e2e_http_upstream_and_missing_upstream_error_tracking() {
    let echo_addr = spawn_echo_server().await;

    // Mock upstream HTTP CONNECT proxy verifying Basic auth.
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let seen_auth = Arc::new(Mutex::new(false));
    let seen_auth_clone = Arc::clone(&seen_auth);

    tokio::spawn(async move {
        while let Ok((mut client, _)) = upstream_listener.accept().await {
            let auth_flag = Arc::clone(&seen_auth_clone);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                loop {
                    let n = client.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let req = String::from_utf8_lossy(&buf[..pos]);
                        if req.contains("Proxy-Authorization: Basic ") {
                            *auth_flag.lock().await = true;
                        }
                        let leftover = buf[pos + 4..].to_vec();
                        let Ok(mut target) = TcpStream::connect(echo_addr).await else {
                            return;
                        };
                        let _ = client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await;
                        if !leftover.is_empty() {
                            let _ = target.write_all(&leftover).await;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                        return;
                    }
                }
            });
        }
    });

    let mut vpn_hosts = HashSet::new();
    vpn_hosts.insert("ipblocked.example".into());

    let policy = RouterPolicyConfig {
        tg_ws_socks_addr: None,
        upstream_vpn_proxy: Some(
            UpstreamProxyConfig::parse(&format!("http://u1:p1@{upstream_addr}")).unwrap(),
        ),
        vpn_hosts: vpn_hosts.clone(),
        whitelist_suspected: false,
        whitelist_warning: None,
        extra_direct_suffixes: Vec::new(),
        dpi_bypass_hints: HashSet::new(),
    };

    let server = HybridAutopilotServer::bind("127.0.0.1:0".parse().unwrap(), policy)
        .await
        .unwrap();
    let proxy_addr = server.local_addr().unwrap();
    let stats = server.stats();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handle = tokio::spawn(async move { server.run(shutdown_rx).await });

    socks5_roundtrip(proxy_addr, "ipblocked.example", 443, b"via-http-upstream").await;
    assert!(*seen_auth.lock().await);
    assert_eq!(stats.snapshot().personal_vpn_hits, 1);

    let _ = shutdown_tx.send(true);
    handle.await.unwrap().unwrap();

    // Missing upstream_vpn_proxy increments errors and returns non-zero SOCKS5 reply.
    let no_upstream_policy = RouterPolicyConfig {
        vpn_hosts,
        ..Default::default()
    };
    let err_server =
        HybridAutopilotServer::bind("127.0.0.1:0".parse().unwrap(), no_upstream_policy)
            .await
            .unwrap();
    let err_addr = err_server.local_addr().unwrap();
    let err_stats = err_server.stats();
    let (err_tx, err_rx) = watch::channel(false);
    let err_handle = tokio::spawn(async move { err_server.run(err_rx).await });

    let mut client = TcpStream::connect(err_addr).await.unwrap();
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut g = [0u8; 2];
    client.read_exact(&mut g).await.unwrap();
    let host = b"ipblocked.example";
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    req.extend_from_slice(host);
    req.extend_from_slice(&443u16.to_be_bytes());
    client.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    client.read_exact(&mut rep).await.unwrap();
    assert_ne!(rep[1], 0x00);

    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
    assert_eq!(err_stats.snapshot().errors, 1);
    assert_eq!(err_stats.snapshot().personal_vpn_hits, 0);

    let _ = err_tx.send(true);
    err_handle.await.unwrap().unwrap();
}

#[test]
fn parses_trojan_hy2_vless_ws_and_redacts_https_subscription_urls() {
    use zerodpi_router::{
        Hysteria2Config, TrojanConfig, VpnSubscriptionConfig, try_build_profile_outbound,
    };

    let trojan_uri = "trojan://super-secret-pw@edge.example.com:443?sni=cdn.example.com&type=ws&path=%2Fws-tun&host=ws.example.com&alpn=h2,http/1.1&fp=firefox#Trojan%20EU";
    let tr = TrojanConfig::parse(trojan_uri).expect("trojan URI");
    assert_eq!(tr.password, "super-secret-pw");
    assert_eq!(tr.server, "edge.example.com");
    assert_eq!(tr.port, 443);
    assert_eq!(tr.path.as_deref(), Some("/ws-tun"));
    assert_eq!(tr.host.as_deref(), Some("ws.example.com"));
    assert_eq!(tr.alpn, vec!["h2", "http/1.1"]);
    assert!(!tr.redacted_summary().contains("super-secret-pw"));

    let tr_prof = PersonalVpnProfile::parse(trojan_uri).expect("trojan profile");
    let tr_out = try_build_profile_outbound("personal-vpn", &tr_prof).unwrap();
    assert_eq!(tr_out["type"], "trojan");
    assert_eq!(tr_out["password"], "super-secret-pw");
    assert_eq!(tr_out["transport"]["type"], "ws");
    assert_eq!(tr_out["transport"]["path"], "/ws-tun");
    assert_eq!(tr_out["transport"]["headers"]["Host"], "ws.example.com");

    let hy2_uri = "hy2://hy2-secret-pass@quic.example.net:443,20000-25000?sni=quic.example.net&obfs=salamander&obfs-password=obfs-secret&alpn=h3&insecure=1#Hy2%20Fast";
    let hy2 = Hysteria2Config::parse(hy2_uri).expect("hy2 URI");
    assert_eq!(hy2.password, "hy2-secret-pass");
    assert_eq!(hy2.port, 443);
    assert_eq!(hy2.obfs.as_deref(), Some("salamander"));
    assert_eq!(hy2.obfs_password.as_deref(), Some("obfs-secret"));
    assert!(hy2.insecure);
    assert!(!hy2.redacted_summary().contains("hy2-secret-pass"));
    assert!(!hy2.redacted_summary().contains("obfs-secret"));

    let hy2_prof = PersonalVpnProfile::parse(hy2_uri).expect("hy2 profile");
    let hy2_out = try_build_profile_outbound("personal-vpn", &hy2_prof).unwrap();
    assert_eq!(hy2_out["type"], "hysteria2");
    assert_eq!(hy2_out["obfs"]["type"], "salamander");
    assert_eq!(hy2_out["tls"]["insecure"], true);

    let sub_url = "https://sub.tokervpn.com/MUzMeoqUBhRW_c4Y#Toker";
    let sub = VpnSubscriptionConfig::parse(sub_url).expect("https subscription URL");
    assert_eq!(sub.host, "sub.tokervpn.com");
    assert_eq!(sub.url, "https://sub.tokervpn.com/MUzMeoqUBhRW_c4Y");
    let sub_prof = PersonalVpnProfile::parse(sub_url).expect("subscription profile");
    let summary = sub_prof.redacted_summary();
    assert!(!summary.contains("MUzMeoqUBhRW_c4Y"));
    assert!(summary.contains("sub.tokervpn.com/<redacted>"));
    assert!(try_build_profile_outbound("personal-vpn", &sub_prof).is_err());

    assert!(PersonalVpnProfile::parse("https://127.0.0.1/secret").is_err());
    assert!(PersonalVpnProfile::parse("https://localhost/secret").is_err());
}

#[test]
fn parses_subscription_bodies_plaintext_base64_and_singbox_json() {
    use zerodpi_router::parse_subscription_body;

    let uuid = "12345678-1234-4abc-8def-1234567890ab";
    let lines = format!(
        "# comment line\n\
         vmess://ignored-unsupported-scheme\n\
         vless://{uuid}@nl1.example.com:443?security=reality&pbk=PUB&sni=cdn.example.com&type=grpc&serviceName=tun#NL%20Reality\n\
         trojan://pw123@de1.example.com:443?sni=de1.example.com#DE%20Trojan\n\
         hy2://hy999@fi1.example.com:8443?sni=fi1.example.com#FI%20Hy2\n"
    );

    // 1. Plaintext URI list
    let plain_nodes = parse_subscription_body(&lines).expect("plaintext subscription");
    assert_eq!(plain_nodes.len(), 3);
    assert_eq!(plain_nodes[0].0.name, "NL Reality");
    assert_eq!(plain_nodes[0].0.protocol, "vless");
    assert!(!plain_nodes[0].0.summary.contains(uuid));
    assert_eq!(plain_nodes[1].0.protocol, "trojan");
    assert_eq!(plain_nodes[2].0.protocol, "hysteria2");

    // 2. Unpadded Base64URL list with UTF-8 BOM + whitespace
    let b64: String = encode_b64_url_unpadded(lines.as_bytes());
    let b64_with_bom = format!("\u{feff}  {b64}\n");
    let b64_nodes = parse_subscription_body(&b64_with_bom).expect("base64url subscription");
    assert_eq!(b64_nodes.len(), 3);
    assert_eq!(b64_nodes[1].0.name, "DE Trojan");

    // 3. sing-box JSON outbounds format
    let sb_json = serde_json::json!({
        "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "selector", "tag": "auto" },
            {
                "type": "vless",
                "tag": "SG Edge",
                "server": "sg.example.com",
                "server_port": 443,
                "uuid": uuid,
                "tls": { "enabled": true, "server_name": "sg.example.com" },
                "transport": { "type": "ws", "path": "/vless", "headers": { "Host": "cdn.sg.example.com" } }
            },
            {
                "type": "hysteria2",
                "tag": "TR Hy2",
                "server": "tr.example.com",
                "server_port": 443,
                "password": "secret",
                "tls": { "enabled": true, "server_name": "tr.example.com" }
            }
        ]
    })
    .to_string();
    let json_nodes = parse_subscription_body(&sb_json).expect("sing-box JSON subscription");
    assert_eq!(json_nodes.len(), 2);
    assert_eq!(json_nodes[0].0.name, "SG Edge");
    assert_eq!(json_nodes[1].0.name, "TR Hy2");
    assert!(!json_nodes[0].0.summary.contains(uuid));
    assert!(!json_nodes[1].0.summary.contains("secret"));
}

#[test]
fn parses_xray_json_array_and_single_config_subscriptions() {
    use zerodpi_router::parse_subscription_body;

    let uuid = "3e5ac0ea-ced7-4212-bc7a-3ad14c275e88";
    let xray_array = serde_json::json!([
        {
            "remarks": "▶️ YouTube без рекламы | Авто",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "192.0.2.10",
                            "port": 443,
                            "users": [{
                                "id": uuid,
                                "encryption": "mlkem768x25519plus.native.0rtt.TEST",
                                "flow": "xtls-rprx-vision"
                            }]
                        }]
                    },
                    "streamSettings": {
                        "network": "tcp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "cdn.example.com",
                            "fingerprint": "firefox",
                            "alpn": ["h2", "http/1.1"],
                            "pinnedPeerCertSha256": "0123456789ABCDEF"
                        }
                    }
                },
                {
                    "tag": "proxy-2",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "203.0.113.20",
                            "port": 443,
                            "users": [{ "id": uuid, "encryption": "none", "flow": "" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "grpc",
                        "grpcSettings": { "serviceName": "grpc-svc-a" },
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "edge.example.com",
                            "publicKey": "PUBKEY123",
                            "shortId": "abcd",
                            "fingerprint": "firefox"
                        }
                    }
                },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "BLOCK", "protocol": "blackhole" },
                { "tag": "dns-out", "protocol": "dns" }
            ]
        },
        {
            "remarks": "🇩🇪 Reality gRPC",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "203.0.113.20",
                            "port": "443",
                            "users": [{ "id": uuid, "encryption": "none" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "grpc",
                        "grpcSettings": { "serviceName": "grpc-svc-b" },
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "edge.example.com",
                            "publicKey": "REALITY_PUB",
                            "shortId": "12ab",
                            "fingerprint": "firefox"
                        }
                    }
                }
            ]
        },
        {
            "remarks": "Plain TCP None",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "198.51.100.10",
                            "port": 8080,
                            "users": [{ "id": uuid, "encryption": "none" }]
                        }]
                    },
                    "streamSettings": { "network": "raw", "security": "none" }
                }
            ]
        }
    ])
    .to_string();

    let nodes = parse_subscription_body(&xray_array).expect("xray JSON array subscription");
    assert_eq!(nodes.len(), 3);
    assert_eq!(nodes[0].0.name, "▶️ YouTube без рекламы | Авто");
    assert_eq!(nodes[0].0.protocol, "vless");
    assert!(!nodes[0].0.summary.contains(uuid));
    assert_eq!(nodes[1].0.name, "🇩🇪 Reality gRPC");
    assert_eq!(nodes[2].0.name, "Plain TCP None");

    let mut vpn_hosts = HashSet::new();
    vpn_hosts.insert("youtube.com".into());
    let policy = RouterPolicyConfig {
        tg_ws_socks_addr: None,
        upstream_vpn_proxy: None,
        vpn_hosts,
        whitelist_suspected: false,
        whitelist_warning: None,
        extra_direct_suffixes: vec![],
        dpi_bypass_hints: HashSet::new(),
    };
    for (node, profile) in &nodes {
        let reparsed = PersonalVpnProfile::parse(&node.uri).expect("node URI must re-parse");
        assert_eq!(&reparsed, profile);
        let exported = export_singbox_hybrid_json(&policy, Some(profile))
            .expect("sing-box hybrid export must succeed");
        assert!(exported.contains("\"type\": \"vless\""));
    }

    let xray_single = serde_json::json!({
        "remarks": "Single Xray Config",
        "outbounds": [
            { "tag": "direct", "protocol": "freedom" },
            {
                "tag": "NL VLESS",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "nl.example.com",
                        "port": 443,
                        "users": [{ "id": uuid, "flow": "xtls-rprx-vision" }]
                    }]
                },
                "streamSettings": {
                    "network": "ws",
                    "wsSettings": { "path": "/ws", "headers": { "Host": "cdn.nl.example.com" } },
                    "security": "tls",
                    "tlsSettings": { "serverName": "nl.example.com" }
                }
            },
            {
                "tag": "DE Trojan",
                "protocol": "trojan",
                "settings": {
                    "servers": [{ "address": "de.example.com", "port": 443, "password": "tr-pw" }]
                },
                "streamSettings": {
                    "network": "tcp",
                    "security": "tls",
                    "tlsSettings": { "serverName": "de.example.com" }
                }
            },
            {
                "tag": "FI SS",
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": "fi.example.com",
                        "port": 8388,
                        "method": "chacha20-ietf-poly1305",
                        "password": "ss-pw"
                    }]
                }
            }
        ]
    })
    .to_string();

    let single_nodes = parse_subscription_body(&xray_single).expect("single Xray config");
    assert_eq!(single_nodes.len(), 3);
    assert_eq!(single_nodes[0].0.name, "NL VLESS");
    assert_eq!(single_nodes[1].0.name, "DE Trojan");
    assert_eq!(single_nodes[2].0.name, "FI SS");
    assert!(!single_nodes[1].0.summary.contains("tr-pw"));
    assert!(!single_nodes[2].0.summary.contains("ss-pw"));
}

fn encode_b64_url_unpadded(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}
