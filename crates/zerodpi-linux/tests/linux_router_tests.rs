use std::net::SocketAddr;

use clap::Parser;
use zerodpi_core::TargetSpec;
use zerodpi_engine::packet::{
    IPPROTO_TCP, TCP_ACK, TCP_PSH, recalc_ipv4_checksum, recalc_tcp_checksum,
};
use zerodpi_engine::{
    BranchKind, BranchPolicy, ConntrackTable, DesyncAction, DesyncStats, FoolingMode, SplitPos,
    StrategyGenome,
};
use zerodpi_linux::nfqueue::{
    NF_ACCEPT, NF_DROP, NFQA_CFG_CMD, NFQA_CFG_PARAMS, NFQA_PACKET_HDR, NFQA_PAYLOAD,
    NFQA_VERDICT_HDR, NLA_HDR_LEN, NLMSG_HDR_LEN, NLMSG_TYPE_CONFIG, NLMSG_TYPE_PACKET,
    NLMSG_TYPE_VERDICT,
};
use zerodpi_linux::{
    Cli, NfqueueVerdict, NftablesConfig, SyncBundle, build_nfq_config_bind_msg,
    build_nfq_verdict_msg, compile_router_policy, generate_entware_init_script,
    generate_nftables_rules, generate_openwrt_init_script, parse_nfq_packet_msg,
    parse_policy_or_sync, process_nfqueue_packet, run_cli, validate_policy_bundle,
};

fn build_netlink_nfq_packet(
    queue_num: u16,
    packet_id: u32,
    hw_proto: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt_hdr = [0u8; 7];
    pkt_hdr[0..4].copy_from_slice(&packet_id.to_be_bytes());
    pkt_hdr[4..6].copy_from_slice(&hw_proto.to_be_bytes());
    pkt_hdr[6] = 4; // NF_INET_POST_ROUTING

    let align4 = |n: usize| (n + 3) & !3;
    let total_len =
        NLMSG_HDR_LEN + 4 + align4(NLA_HDR_LEN + 7) + align4(NLA_HDR_LEN + payload.len());
    let mut buf = Vec::with_capacity(total_len);

    buf.extend_from_slice(&(total_len as u32).to_ne_bytes());
    buf.extend_from_slice(&NLMSG_TYPE_PACKET.to_ne_bytes());
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&1u32.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());

    buf.push(2); // AF_INET
    buf.push(0); // NFNETLINK_V0
    buf.extend_from_slice(&queue_num.to_be_bytes());

    buf.extend_from_slice(&((NLA_HDR_LEN + 7) as u16).to_ne_bytes());
    buf.extend_from_slice(&NFQA_PACKET_HDR.to_ne_bytes());
    buf.extend_from_slice(&pkt_hdr);
    buf.push(0); // pad to 4

    buf.extend_from_slice(&((NLA_HDR_LEN + payload.len()) as u16).to_ne_bytes());
    buf.extend_from_slice(&NFQA_PAYLOAD.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(payload.len()) - payload.len();
    buf.resize(buf.len() + pad, 0);
    buf
}

fn make_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_b = sni.as_bytes();
    let list_len = 3 + sni_b.len();
    let ext_len = 2 + list_len;
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_b);
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x33; 32]);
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

fn make_ipv4_tcp_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    recalc_ipv4_checksum(&mut pkt);

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&2000u32.to_be_bytes());
    pkt[32] = 5 << 4;
    pkt[33] = TCP_ACK | TCP_PSH;
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
    pkt[40..].copy_from_slice(payload);
    recalc_tcp_checksum(&mut pkt);
    pkt
}

#[test]
fn test_netlink_nfq_roundtrip_verdict_and_bind() {
    let payload = vec![0x45, 0x00, 0x00, 0x34, 0xab, 0xcd, 0xef];
    let frame = build_netlink_nfq_packet(200, 987654, 0x0800, &payload);
    let parsed = parse_nfq_packet_msg(&frame).expect("parse crafted NFQUEUE packet");
    assert_eq!(parsed.queue_num, 200);
    assert_eq!(parsed.packet_id, 987654);
    assert_eq!(parsed.hw_protocol, 0x0800);
    assert_eq!(parsed.hook, 4);
    assert_eq!(parsed.payload, payload);

    let accept = build_nfq_verdict_msg(200, parsed.packet_id, NfqueueVerdict::Accept, 11);
    assert_eq!(
        u16::from_ne_bytes([accept[4], accept[5]]),
        NLMSG_TYPE_VERDICT
    );
    assert_eq!(
        u16::from_ne_bytes([accept[22], accept[23]]),
        NFQA_VERDICT_HDR
    );
    assert_eq!(
        u32::from_be_bytes([accept[24], accept[25], accept[26], accept[27]]),
        NF_ACCEPT
    );
    assert_eq!(
        u32::from_be_bytes([accept[28], accept[29], accept[30], accept[31]]),
        987654
    );

    let drop_msg = build_nfq_verdict_msg(200, parsed.packet_id, NfqueueVerdict::Drop, 12);
    assert_eq!(
        u32::from_be_bytes([drop_msg[24], drop_msg[25], drop_msg[26], drop_msg[27]]),
        NF_DROP
    );

    let bind = build_nfq_config_bind_msg(200, 0xffff, 1);
    assert_eq!(u16::from_ne_bytes([bind[4], bind[5]]), NLMSG_TYPE_CONFIG);
    assert_eq!(u16::from_ne_bytes([bind[22], bind[23]]), NFQA_CFG_CMD);
    assert_eq!(u16::from_ne_bytes([bind[30], bind[31]]), NFQA_CFG_PARAMS);
}

#[test]
fn test_e2e_tls_client_hello_through_nfqueue_bridge() {
    let genome = StrategyGenome {
        id: "router-test".into(),
        name: "Router TLS Split".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
            fooling: vec![FoolingMode::BadSeq],
            split_pos: vec![SplitPos::Abs(1)],
            repeats: 1,
            ttl: Some(4),
            ..Default::default()
        }],
    };
    let policy = compile_router_policy(&genome, &[]).expect("compile router policy");

    let tls_ch = make_tls_client_hello("www.youtube.com");
    let raw_ip = make_ipv4_tcp_packet([192, 168, 1, 50], [142, 250, 74, 14], 54321, 443, &tls_ch);
    let nl_frame = build_netlink_nfq_packet(200, 42, 0x0800, &raw_ip);
    let nfq_pkt = parse_nfq_packet_msg(&nl_frame).expect("parse NFQUEUE frame");

    let mut conntrack = ConntrackTable::new();
    let mut stats = DesyncStats::default();
    let result = process_nfqueue_packet(&nfq_pkt, 1_000, &mut conntrack, &policy, &mut stats);

    assert_eq!(result.verdict, NfqueueVerdict::Drop);
    assert!(
        result.reinject_packets.len() >= 2,
        "expected >= 2 reinjection packets, got {}",
        result.reinject_packets.len()
    );
    assert!(
        stats.packets_desynced >= 1,
        "expected packets_desynced >= 1, got {}",
        stats.packets_desynced
    );
}

#[test]
fn test_nftables_rules_and_init_scripts() {
    let rules = generate_nftables_rules(&NftablesConfig::default());
    assert!(rules.contains("table inet zerodpi"));
    assert!(rules.contains("queue num 200 bypass"));
    assert!(rules.contains("oifname \"lo\" return"));
    assert!(rules.contains("10.0.0.0/8"));
    assert!(rules.contains("172.16.0.0/12"));
    assert!(rules.contains("192.168.0.0/16"));
    assert!(rules.contains("fc00::/7"));
    assert!(rules.contains("fe80::/10"));
    assert!(rules.contains("meta mark & 0x1000 != 0 return"));
    assert!(rules.contains("udp dport 27000-27100 return"));
    assert!(rules.contains("udp dport { 5000-5500, 7000-8500 } return"));
    assert!(rules.contains("tcp flags & (syn|ack) == (syn|ack)"));
    assert!(rules.contains("tcp flags & (rst|fin) != 0"));

    let openwrt = generate_openwrt_init_script("/usr/bin/zerodpi-linux", "/etc/zerodpi.json", 200);
    assert!(openwrt.contains("/etc/rc.common"));
    assert!(openwrt.contains("USE_PROCD=1"));
    assert!(openwrt.contains("procd_open_instance"));
    assert!(openwrt.contains("QUEUE_NUM=200"));
    assert!(openwrt.contains("PROG='/usr/bin/zerodpi-linux'"));

    let injected = generate_openwrt_init_script("/tmp/$(id)'\"`echo pwn`", "/etc/c.json\nid", 200);
    assert!(injected.contains("PROG='/tmp/$(id)'\\''\"`echo pwn`'"));
    assert!(!injected.contains("\nid'"));

    let entware =
        generate_entware_init_script("/opt/bin/zerodpi-linux", "/opt/etc/zerodpi.json", 200);
    assert!(entware.contains("#!/bin/sh"));
    assert!(entware.contains("PROCS=zerodpi-linux"));
    assert!(entware.contains("QUEUE_NUM=200"));
    assert!(entware.contains("case \"$1\" in"));
}

#[test]
fn test_inbound_nfqueue_hook_routes_synack_to_inbound_pipeline() {
    use zerodpi_engine::packet::{ParsedPacket, TCP_SYN};

    let genome = StrategyGenome {
        id: "inbound-test".into(),
        name: "Inbound Wssize".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Wssize {
                window: 1,
                scale: 0,
            }],
            ..Default::default()
        }],
    };
    let policy = compile_router_policy(
        &genome,
        &[TargetSpec {
            name: "Blocked".into(),
            host: "blocked.example".into(),
            port: 443,
            path: "/".into(),
            weight: 1.0,
            tls12: true,
            tls13: true,
            http2: false,
            bulk_64kb: false,
            quic: false,
            discord_udp: false,
        }],
    )
    .expect("compile router policy");

    let mut conntrack = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. Outbound ClientHello on NF_INET_POST_ROUTING (hook = 4) learns the server IP in conntrack
    let tls_ch = make_tls_client_hello("blocked.example");
    let ch_ip = make_ipv4_tcp_packet([192, 168, 1, 50], [198, 51, 100, 10], 54321, 443, &tls_ch);
    let ch_pkt = zerodpi_linux::NfqueuePacket {
        packet_id: 76,
        hw_protocol: 0x0800,
        hook: 4, // POST_ROUTING (outbound)
        queue_num: 200,
        payload: ch_ip,
    };
    let _ = process_nfqueue_packet(&ch_pkt, 900, &mut conntrack, &policy, &mut stats);

    // 2. Server -> Client SYN-ACK on NF_INET_PRE_ROUTING (hook = 0)
    let mut synack = make_ipv4_tcp_packet([198, 51, 100, 10], [192, 168, 1, 50], 443, 54322, &[]);
    synack[33] = TCP_SYN | TCP_ACK;
    recalc_tcp_checksum(&mut synack);

    let pkt = zerodpi_linux::NfqueuePacket {
        packet_id: 77,
        hw_protocol: 0x0800,
        hook: 0, // PRE_ROUTING (inbound)
        queue_num: 200,
        payload: synack,
    };
    let res = process_nfqueue_packet(&pkt, 1_000, &mut conntrack, &policy, &mut stats);

    assert_eq!(res.verdict, NfqueueVerdict::Accept);
    let modified = res
        .modified_payload
        .expect("expected clamped SYN-ACK payload");
    let parsed = ParsedPacket::parse(&modified).unwrap();
    assert_eq!(parsed.window, 1);
}

#[tokio::test]
async fn test_sync_bundle_import_and_cli_dry_run() {
    let genome = StrategyGenome {
        id: "sync-test".into(),
        name: "Sync Test".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
            fooling: vec![FoolingMode::BadSeq],
            split_pos: vec![SplitPos::Abs(1)],
            repeats: 1,
            ..Default::default()
        }],
    };
    let bundle = SyncBundle {
        version: 1,
        strategy_code: Some(genome.to_share_code().unwrap()),
        genome: Some(genome),
        targets: vec![TargetSpec {
            name: "Example".into(),
            host: "example.org".into(),
            port: 443,
            path: "/".into(),
            weight: 1.0,
            tls12: true,
            tls13: true,
            http2: true,
            bulk_64kb: false,
            quic: false,
            discord_udp: false,
        }],
        tg_proxy: Some(zerodpi_linux::build_tg_proxy_config(
            "127.0.0.1:1080".parse::<SocketAddr>().unwrap(),
        )),
    };

    let json = serde_json::to_string(&bundle).expect("serialize SyncBundle");
    let parsed = parse_policy_or_sync(&json).expect("parse SyncBundle");
    let compiled = validate_policy_bundle(&parsed).expect("validate SyncBundle");
    assert_eq!(compiled.genome_id, "sync-test");
    assert!(compiled.is_host_included("example.org"));

    let cli = Cli::try_parse_from([
        "zerodpi-linux",
        "run",
        "--queue-num",
        "200",
        "--tg-listen",
        "127.0.0.1:1080",
        "--dry-run",
    ])
    .expect("parse dry-run CLI");
    run_cli(cli).await.expect("dry-run succeeds on all OSes");
}
