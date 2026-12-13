use std::net::{IpAddr, Ipv4Addr};

use zerodpi_engine::conntrack::ConntrackTable;
use zerodpi_engine::desync::{
    DesyncStats, PacketAction, process_packet, process_packet_with_reflex,
};
use zerodpi_engine::matcher::{HostMatcher, IpMatcher, RuleMatcher};
use zerodpi_engine::packet::{
    FlowKey, IPPROTO_TCP, ParsedPacket, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
    recalc_ipv4_checksum, recalc_tcp_checksum,
};
use zerodpi_engine::policy::CompiledPolicy;
use zerodpi_engine::reflex::{LiveReflexTable, ReflexReason};
use zerodpi_engine::{
    BranchKind, BranchPolicy, DesyncAction, FoolingMode, SplitPos, StrategyGenome,
};

#[allow(clippy::too_many_arguments)]
fn build_ipv4_tcp_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_hdr_len = 20usize;
    let total_len = 20 + tcp_hdr_len + payload.len();
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1020u16.to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    recalc_ipv4_checksum(&mut pkt);

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
    pkt[40..].copy_from_slice(payload);
    recalc_tcp_checksum(&mut pkt);
    pkt
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let list_len = 3 + sni_bytes.len();
    let ext_len = 2 + list_len;
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_bytes);
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let hs_len = body.len();
    let mut hs = vec![
        0x01,
        ((hs_len >> 16) & 0xff) as u8,
        ((hs_len >> 8) & 0xff) as u8,
        (hs_len & 0xff) as u8,
    ];
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn make_stage4_policy(excluded_hosts: &[&str]) -> CompiledPolicy {
    let mut inc = HostMatcher::new();
    inc.insert("youtube.com");

    let mut exc = HostMatcher::new();
    for h in excluded_hosts {
        exc.insert(h);
    }

    let rm = RuleMatcher {
        include_hosts: inc,
        exclude_hosts: exc,
        include_ips: IpMatcher::new(),
        exclude_ips: IpMatcher::new(),
    };
    let genome = StrategyGenome {
        id: "stage4-reflex".into(),
        name: "Stage 4 Reflex Test".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![
                DesyncAction::Fake,
                DesyncAction::Multisplit,
                DesyncAction::InboundRstShield,
            ],
            fooling: vec![FoolingMode::BadSeq],
            split_pos: vec![SplitPos::Abs(1)],
            rst_ttl_threshold: Some(6),
            repeats: 1,
            ..Default::default()
        }],
    };
    CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm)
}

#[test]
fn test_e2e_early_rst_and_spoofed_ttl_promote_unlisted_domain_to_hot_autobypass() {
    let policy = make_stage4_policy(&[]);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();
    let client = [192, 168, 0, 10];
    let server = [93, 184, 216, 40];
    let tls = build_tls_client_hello("blocked-news.example");

    // Connection 1: SYN-ACK (TTL 54) -> ClientHello (unlisted -> Pass) -> Spoofed-TTL RST (TTL 64)
    let synack1 = build_ipv4_tcp_packet(
        server,
        client,
        443,
        55001,
        9000,
        1000,
        TCP_SYN | TCP_ACK,
        54,
        &[],
    );
    assert_eq!(
        process_packet(&synack1, false, 10, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );

    let ch1 = build_ipv4_tcp_packet(
        client,
        server,
        55001,
        443,
        1000,
        9001,
        TCP_ACK | TCP_PSH,
        64,
        &tls,
    );
    assert_eq!(
        process_packet(&ch1, true, 20, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );

    let spoofed_rst1 = build_ipv4_tcp_packet(
        server,
        client,
        443,
        55001,
        9001,
        1000 + tls.len() as u32,
        TCP_RST | TCP_ACK,
        64,
        &[],
    );
    assert_eq!(
        process_packet(&spoofed_rst1, false, 30, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(stats.reflex_promoted_hosts, 1);

    let entry = ct
        .reflex()
        .get("blocked-news.example", 40)
        .expect("promoted entry");
    assert_eq!(entry.reason, ReflexReason::SpoofedTtlRst);

    // Connection 2: subsequent ClientHello hits hot auto-bypass and gets desynced + RST-shielded
    let synack2 = build_ipv4_tcp_packet(
        server,
        client,
        443,
        55002,
        12000,
        2000,
        TCP_SYN | TCP_ACK,
        54,
        &[],
    );
    assert_eq!(
        process_packet(&synack2, false, 50, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );

    let ch2 = build_ipv4_tcp_packet(
        client,
        server,
        55002,
        443,
        2000,
        12001,
        TCP_ACK | TCP_PSH,
        64,
        &tls,
    );
    match process_packet(&ch2, true, 60, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => assert!(pkts.len() >= 2),
        other => panic!("expected promoted Replace on second ClientHello, got {other:?}"),
    }
    assert_eq!(stats.reflex_hits, 1);

    // Spoofed RST on the now-included flow is dropped by InboundRstShield
    let spoofed_rst2 = build_ipv4_tcp_packet(
        server,
        client,
        443,
        55002,
        12001,
        2000 + tls.len() as u32,
        TCP_RST | TCP_ACK,
        64,
        &[],
    );
    assert_eq!(
        process_packet(&spoofed_rst2, false, 70, &mut ct, &policy, &mut stats),
        PacketAction::Drop
    );
    assert_eq!(stats.fake_rsts_dropped, 1);
}

#[test]
fn test_e2e_16kb_freeze_promotes_unlisted_domain_into_hot_autobypass() {
    let policy = make_stage4_policy(&[]);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();
    let client = [192, 168, 0, 10];
    let server = [203, 0, 113, 55];
    let tls = build_tls_client_hello("throttled-stream.example");

    let ch1 = build_ipv4_tcp_packet(
        client,
        server,
        56001,
        443,
        1000,
        5000,
        TCP_ACK | TCP_PSH,
        64,
        &tls,
    );
    assert_eq!(
        process_packet(&ch1, true, 100, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );

    // Inbound chunks totaling 16,384 bytes (inside 12,000..=24,576 window) followed by FIN
    let chunk = vec![0x17u8; 4096];
    for i in 0..4u32 {
        let data_pkt = build_ipv4_tcp_packet(
            server,
            client,
            443,
            56001,
            5000 + i * 4096,
            1000 + tls.len() as u32,
            TCP_ACK | TCP_PSH,
            54,
            &chunk,
        );
        assert_eq!(
            process_packet(
                &data_pkt,
                false,
                110 + (i as u64) * 10,
                &mut ct,
                &policy,
                &mut stats
            ),
            PacketAction::Pass
        );
    }

    let freeze_fin = build_ipv4_tcp_packet(
        server,
        client,
        443,
        56001,
        5000 + 16_384,
        1000 + tls.len() as u32,
        TCP_FIN | TCP_ACK,
        54,
        &[],
    );
    assert_eq!(
        process_packet(&freeze_fin, false, 200, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(stats.reflex_promoted_hosts, 1);
    assert_eq!(
        ct.reflex()
            .get("throttled-stream.example", 210)
            .unwrap()
            .reason,
        ReflexReason::FreezeAt16Kb
    );

    // Subsequent connection to same SNI hits hot auto-bypass
    let ch2 = build_ipv4_tcp_packet(
        client,
        server,
        56002,
        443,
        3000,
        7000,
        TCP_ACK | TCP_PSH,
        64,
        &tls,
    );
    match process_packet(&ch2, true, 250, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert!(pkts.len() >= 2);
            assert!(ParsedPacket::parse(&pkts[0]).is_some());
        }
        other => panic!("expected Replace after 16KB freeze promotion, got {other:?}"),
    }
    assert_eq!(stats.reflex_hits, 1);
}

#[test]
fn test_e2e_hard_protected_domains_never_promoted_under_rst_or_16kb_freeze() {
    let policy = make_stage4_policy(&[]);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();
    let client = [192, 168, 0, 10];

    for (idx, domain) in [
        "online.sberbank.ru",
        "gosuslugi.ru",
        "nalog.gov.ru",
        "vanguard.riotgames.com",
        "tbank.ru",
    ]
    .iter()
    .enumerate()
    {
        let server = [198, 51, 100, (10 + idx) as u8];
        let port = 57000 + (idx as u16) * 2;
        let tls = build_tls_client_hello(domain);

        let synack = build_ipv4_tcp_packet(
            server,
            client,
            443,
            port,
            8000,
            1000,
            TCP_SYN | TCP_ACK,
            54,
            &[],
        );
        assert_eq!(
            process_packet(&synack, false, 10, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );

        let ch1 = build_ipv4_tcp_packet(
            client,
            server,
            port,
            443,
            1000,
            8001,
            TCP_ACK | TCP_PSH,
            64,
            &tls,
        );
        assert_eq!(
            process_packet(&ch1, true, 20, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );

        let rst = build_ipv4_tcp_packet(
            server,
            client,
            443,
            port,
            8001,
            1000 + tls.len() as u32,
            TCP_RST | TCP_ACK,
            64,
            &[],
        );
        assert_eq!(
            process_packet(&rst, false, 30, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );

        // Next ClientHello MUST still Pass untouched
        let ch2 = build_ipv4_tcp_packet(
            client,
            server,
            port + 1,
            443,
            2000,
            9001,
            TCP_ACK | TCP_PSH,
            64,
            &tls,
        );
        assert_eq!(
            process_packet(&ch2, true, 40, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
    }

    assert_eq!(stats.reflex_promoted_hosts, 0);
    assert_eq!(stats.reflex_hits, 0);
    assert_eq!(stats.reflex_protected_skips, 5);
    assert!(ct.reflex().is_empty());
}

#[test]
fn test_e2e_reflex_ttl_expiry_and_tls_alert_promotion() {
    let policy = make_stage4_policy(&[]);
    let mut ct = ConntrackTable::new();
    let mut reflex = LiveReflexTable::with_config(500, 64);
    let mut stats = DesyncStats::default();
    let client = [192, 168, 0, 10];
    let server = [203, 0, 113, 88];
    let tls = build_tls_client_hello("alert-blocked.example");

    let ch1 = build_ipv4_tcp_packet(
        client,
        server,
        58001,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        &tls,
    );
    assert_eq!(
        process_packet_with_reflex(
            &ch1,
            true,
            100,
            &mut ct,
            &policy,
            &mut stats,
            None,
            &mut reflex
        ),
        PacketAction::Pass
    );

    // Fatal TLS Alert (ContentType=0x15, TLS1.2=0x0303, len=2, level=0x02 fatal, desc=40 handshake_failure)
    let fatal_alert = [0x15u8, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
    let alert_pkt = build_ipv4_tcp_packet(
        server,
        client,
        443,
        58001,
        2000,
        1000 + tls.len() as u32,
        TCP_ACK | TCP_PSH,
        54,
        &fatal_alert,
    );
    assert_eq!(
        process_packet_with_reflex(
            &alert_pkt,
            false,
            120,
            &mut ct,
            &policy,
            &mut stats,
            None,
            &mut reflex
        ),
        PacketAction::Pass
    );
    assert_eq!(stats.reflex_promoted_hosts, 1);
    assert_eq!(
        reflex.get("alert-blocked.example", 120).unwrap().reason,
        ReflexReason::TlsAlertAfterHello
    );

    // Active before TTL expiry
    let ch2 = build_ipv4_tcp_packet(
        client,
        server,
        58002,
        443,
        3000,
        4000,
        TCP_ACK | TCP_PSH,
        64,
        &tls,
    );
    match process_packet_with_reflex(
        &ch2,
        true,
        300,
        &mut ct,
        &policy,
        &mut stats,
        None,
        &mut reflex,
    ) {
        PacketAction::Replace(pkts) => assert!(pkts.len() >= 2),
        other => panic!("expected Replace before TTL expiry, got {other:?}"),
    }
    assert_eq!(stats.reflex_hits, 1);

    // Expired after 500ms TTL (promoted at 120, expires at >= 620)
    let ch3 = build_ipv4_tcp_packet(
        client,
        server,
        58003,
        443,
        5000,
        6000,
        TCP_ACK | TCP_PSH,
        64,
        &tls,
    );
    assert_eq!(
        process_packet_with_reflex(
            &ch3,
            true,
            700,
            &mut ct,
            &policy,
            &mut stats,
            None,
            &mut reflex
        ),
        PacketAction::Pass
    );
    assert_eq!(stats.reflex_hits, 1);
    assert!(reflex.is_empty());

    // Sanity check FlowKey recorded observed_host
    let fk = FlowKey {
        proto: IPPROTO_TCP,
        local_ip: IpAddr::V4(Ipv4Addr::from(client)),
        local_port: 58003,
        remote_ip: IpAddr::V4(Ipv4Addr::from(server)),
        remote_port: 443,
    };
    assert_eq!(
        ct.get(&fk).unwrap().observed_host.as_deref(),
        Some("alert-blocked.example")
    );
}
