use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Arc;

use zerodpi_engine::conntrack::{
    ConntrackTable, MAX_FLOWS, compute_autottl, is_likely_spoofed_rst,
};
use zerodpi_engine::desync::{
    DesyncStats, PacketAction, process_packet, process_packet_with_process,
};
use zerodpi_engine::matcher::{HostMatcher, IpMatcher, RuleMatcher};
use zerodpi_engine::packet::{
    FlowKey, IPPROTO_TCP, IPPROTO_UDP, ParsedPacket, TCP_ACK, TCP_PSH, TCP_RST, TCP_SYN,
    build_tcp_packet, clamp_tcp_window_and_scale, ipv4_checksum, recalc_ipv4_checksum,
    recalc_tcp_checksum, recalc_udp_checksum, split_tls_into_two_records,
};
use zerodpi_engine::parser::tls::parse_tls_client_hello;
use zerodpi_engine::policy::{CompiledPolicy, LocalPolicyCache, PolicyHotSwap};
use zerodpi_engine::process_map::{ProcessPolicyConfig, ProcessRole, ProcessSocketMap};
#[cfg(windows)]
use zerodpi_engine::windivert::WinDivertApi;
use zerodpi_engine::windivert::{
    SocketEventData, WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_LAYER_SOCKET, WinDivertAddress,
    build_safe_filter, build_safe_filter_with_process_mode, build_socket_tracker_filter,
};
use zerodpi_engine::{
    BranchKind, BranchPolicy, DesyncAction, FoolingMode, IpIdMode, SplitPos, StrategyGenome,
};

#[allow(clippy::too_many_arguments)]
fn build_synthetic_ipv4_tcp_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    ttl: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    // 20B IPv4 + 32B TCP (20B base + 12B NOP+NOP+TSopt)
    let tcp_hdr_len = 32usize;
    let total_len = 20 + tcp_hdr_len + payload.len();
    let mut pkt = vec![0u8; total_len];

    // IPv4
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    recalc_ipv4_checksum(&mut pkt);

    // TCP
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&window.to_be_bytes());
    // TCP options: NOP, NOP, Timestamp (kind=8, len=10, tsval=1000000, tsecr=0)
    pkt[40] = 1;
    pkt[41] = 1;
    pkt[42] = 8;
    pkt[43] = 10;
    pkt[44..48].copy_from_slice(&1_000_000u32.to_be_bytes());
    pkt[52..].copy_from_slice(payload);
    recalc_tcp_checksum(&mut pkt);
    pkt
}

fn build_synthetic_tls_payload(sni: &str) -> Vec<u8> {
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
    // Trailing extension (supported_versions 0x002b) so seg2 after SNI is non-empty
    ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x22; 32]);
    body.push(0x00);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn make_in_memory_policy(branches: Vec<BranchPolicy>, included_host: &str) -> CompiledPolicy {
    let mut inc = HostMatcher::new();
    inc.insert(included_host);
    let rm = RuleMatcher {
        include_hosts: inc,
        exclude_hosts: HostMatcher::new(),
        include_ips: IpMatcher::new(),
        exclude_ips: IpMatcher::new(),
    };
    let genome = StrategyGenome {
        id: "test".into(),
        name: "test".into(),
        branches,
    };
    CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm)
}

#[test]
fn test_windivert_address_abi_size_80() {
    assert_eq!(std::mem::size_of::<WinDivertAddress>(), 80);
    let mut addr = WinDivertAddress {
        flags: (1 << 17) | (1 << 22),
        ..Default::default()
    };
    addr.data[0..4].copy_from_slice(&22u32.to_le_bytes());
    assert!(addr.is_outbound());
    assert_eq!(addr.if_idx(), 22);
    addr.clear_checksum_flags();
    assert_eq!(addr.flags & (1 << 22), 0);
    assert!(addr.is_outbound());
}

#[test]
fn test_real_windivert_dll_compiles_safe_ifidx_filter() {
    let f_phys = build_safe_filter(Some(22), false);
    assert!(f_phys.contains("!loopback"));
    let f_all = build_safe_filter(None, true);
    assert!(f_all.contains("!loopback"));

    #[cfg(windows)]
    {
        let Ok(zdir) = std::env::var("ZERODPI_TEST_ZAPRET_DIR") else {
            return;
        };
        let dll_path = Path::new(&zdir).join("bin").join("WinDivert.dll");
        if !dll_path.exists() {
            return;
        }
        let api = WinDivertApi::load(&dll_path).expect("load real WinDivert.dll");
        api.compile_filter_dry_run(&f_phys)
            .expect("compile ifIdx=22 filter");

        api.compile_filter_dry_run(&f_all)
            .expect("compile discord-voice filter");
    }
}

#[test]
fn test_ipv4_tcp_checksum_and_badsum_corruption() {
    let tls = build_synthetic_tls_payload("www.youtube.com");
    let pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        54321,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );
    assert_eq!(ipv4_checksum(&pkt[..20]), 0);
    let parsed = ParsedPacket::parse(&pkt).expect("parse pkt");
    assert_eq!(parsed.ttl, 64);
    assert!(parsed.ts_val_offset.is_some());

    let bad = build_tcp_packet(
        &pkt,
        &parsed,
        &tls,
        zerodpi_engine::packet::TcpCraftOpts {
            bad_sum: true,
            ..Default::default()
        },
    )
    .expect("badsum pkt");
    let orig_csum = u16::from_be_bytes([pkt[36], pkt[37]]);
    let bad_csum = u16::from_be_bytes([bad[36], bad[37]]);
    assert_eq!(orig_csum ^ 0xffff, bad_csum);
}

#[test]
fn test_tls_record_split_preserves_exact_handshake_bytes() {
    let tls = build_synthetic_tls_payload("www.youtube.com");
    let info = parse_tls_client_hello(&tls).expect("parse tls");
    let split = split_tls_into_two_records(&tls, info.midsld_offset).expect("split records");

    assert_eq!(split.len(), tls.len() + 5);
    assert_eq!(split[0], 0x16);
    let len1 = u16::from_be_bytes([split[3], split[4]]) as usize;
    let rec2_off = 5 + len1;
    assert_eq!(split[rec2_off], 0x16);
    let len2 = u16::from_be_bytes([split[rec2_off + 3], split[rec2_off + 4]]) as usize;
    assert_eq!(len1 + len2, tls.len() - 5);

    let mut recombined = Vec::new();
    recombined.extend_from_slice(&split[5..rec2_off]);
    recombined.extend_from_slice(&split[rec2_off + 5..]);
    assert_eq!(recombined, &tls[5..]);
}

#[test]
fn test_multisplit_seqovl_and_multidisorder_reverse_order() {
    let tls = build_synthetic_tls_payload("www.youtube.com");
    let pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        54321,
        443,
        5000,
        10,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );

    let branch = BranchPolicy {
        branch: BranchKind::TcpGoogle,
        enabled: true,
        actions: vec![DesyncAction::Multidisorder],
        split_pos: vec![
            SplitPos::Abs(1),
            SplitPos::MarkerOffset {
                marker: "midsld".into(),
                offset: 0,
            },
        ],
        seqovl: Some(4),
        repeats: 1,
        ..Default::default()
    };
    let policy = make_in_memory_policy(vec![branch], "youtube.com");
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    match process_packet(&pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 3);
            let p0 = ParsedPacket::parse(&pkts[0]).unwrap();
            let p1 = ParsedPacket::parse(&pkts[1]).unwrap();
            let p2 = ParsedPacket::parse(&pkts[2]).unwrap();
            // Multidisorder emits highest sequence first, down to base seq 5000 (shifted by seqovl=4) last
            assert!(p0.seq > p1.seq);
            assert!(p1.seq > p2.seq);
            assert_eq!(p2.seq, 5000 - 4);
            assert_eq!(p2.payload(&pkts[2]).len(), 1 + 4);
        }
        other => panic!("expected Replace, got {other:?}"),
    }
}

#[test]
fn test_hostfakesplit_and_fake_with_autottl_ts_md5sig() {
    let tls = build_synthetic_tls_payload("www.youtube.com");
    let synack = build_synthetic_ipv4_tcp_packet(
        [142, 250, 74, 14],
        [192, 168, 0, 10],
        443,
        54321,
        9000,
        5000,
        TCP_SYN | TCP_ACK,
        54, // 64 - 54 = 10 hops
        65535,
        &[],
    );
    let client_hello = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        54321,
        443,
        5000,
        9001,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );

    let branch = BranchPolicy {
        branch: BranchKind::TcpGoogle,
        enabled: true,
        actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
        fooling: vec![FoolingMode::Ts, FoolingMode::Md5Sig],
        autottl: Some("2:3-20".into()),
        hostfakesplit_mod: Some("host=mail.ru,altorder=1".into()),
        ip_id: Some(IpIdMode::Zero),
        repeats: 1,
        ..Default::default()
    };
    let policy = make_in_memory_policy(vec![branch], "youtube.com");
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    assert_eq!(
        process_packet(&synack, false, 10, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(compute_autottl(54, "2:3-20"), 8);

    match process_packet(&client_hello, true, 20, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            // 1 fake + 5 hostfakesplit segments (seg0, fake_host, real_host, fake_host, seg2)
            assert_eq!(pkts.len(), 6);
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.ttl, 8);
            assert_eq!(fake.ip_id, 0);
            // MD5Sig adds 20 bytes to TCP header (32 -> 52)
            assert_eq!(fake.l4_header_len, 52);
        }
        other => panic!("expected Replace, got {other:?}"),
    }
}

#[test]
fn test_wssize_clamps_inbound_synack_and_inbound_rst_shield_drops_forged_rst() {
    let synack = build_synthetic_ipv4_tcp_packet(
        [142, 250, 74, 14],
        [192, 168, 0, 10],
        443,
        54321,
        9000,
        5000,
        TCP_SYN | TCP_ACK,
        54,
        65535,
        &[],
    );
    let forged_rst = build_synthetic_ipv4_tcp_packet(
        [142, 250, 74, 14],
        [192, 168, 0, 10],
        443,
        54321,
        9001,
        5000,
        TCP_RST | TCP_ACK,
        62, // Spoofed nearby DPI TTL (diff=8 >= 3)
        0,
        &[],
    );
    let legit_rst = build_synthetic_ipv4_tcp_packet(
        [142, 250, 74, 14],
        [192, 168, 0, 10],
        443,
        54321,
        9001,
        5000,
        TCP_RST | TCP_ACK,
        54, // Same path TTL as SYN-ACK
        0,
        &[],
    );

    let branch = BranchPolicy {
        branch: BranchKind::TcpGoogle,
        enabled: true,
        actions: vec![
            DesyncAction::Wssize {
                window: 1024,
                scale: 0,
            },
            DesyncAction::InboundRstShield,
        ],
        ..Default::default()
    };
    let mut inc_ips = IpMatcher::new();
    inc_ips.insert_cidr("142.250.74.14/32");
    inc_ips.finalize();
    let mut inc_hosts = HostMatcher::new();
    inc_hosts.insert("youtube.com");
    let rm = RuleMatcher {
        include_hosts: inc_hosts,
        exclude_hosts: HostMatcher::new(),
        include_ips: inc_ips,
        exclude_ips: IpMatcher::new(),
    };
    let genome = StrategyGenome {
        id: "wssize-rst-included".into(),
        name: "wssize-rst-included".into(),
        branches: vec![branch],
    };
    let policy = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    match process_packet(&synack, false, 10, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            let clamped = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(clamped.window, 1024);
        }
        other => panic!("expected wssize Replace, got {other:?}"),
    }

    assert!(is_likely_spoofed_rst(54, 62, 6));
    assert_eq!(
        process_packet(&forged_rst, false, 20, &mut ct, &policy, &mut stats),
        PacketAction::Drop
    );
    assert_eq!(stats.fake_rsts_dropped, 1);

    assert_eq!(
        process_packet(&legit_rst, false, 30, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
}

#[test]
fn test_policy_hotswap_and_conntrack_bounded_capacity() {
    let p1 = Arc::new(make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Multisplit],
            ..Default::default()
        }],
        "youtube.com",
    ));
    let p2 = Arc::new(make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Hostfakesplit],
            ..Default::default()
        }],
        "discord.com",
    ));

    let slot = PolicyHotSwap::new(p1);
    let mut cache = LocalPolicyCache::new(&slot);
    assert_eq!(
        cache.get(&slot).branches[&BranchKind::TcpGoogle]
            .policy
            .actions,
        vec![DesyncAction::Multisplit]
    );

    slot.swap(p2);
    assert_eq!(
        cache.get(&slot).branches[&BranchKind::TcpGoogle]
            .policy
            .actions,
        vec![DesyncAction::Hostfakesplit]
    );

    let mut ct = ConntrackTable::new();
    for i in 0..(MAX_FLOWS + 250) {
        let key = FlowKey {
            proto: IPPROTO_TCP,
            local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)),
            local_port: (1000 + (i % 50000)) as u16,
            remote_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, (i / 50000) as u8)),
            remote_port: 443,
        };
        ct.get_or_insert(key, i as u64);
    }
    assert!(ct.len() <= MAX_FLOWS);
}

fn build_synthetic_ipv4_udp_packet(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IPPROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    recalc_ipv4_checksum(&mut pkt);
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    recalc_udp_checksum(&mut pkt);
    pkt
}

#[test]
fn test_discord_voice_udp_ip_discovery_and_stun_desync() {
    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::UdpDiscordVoice,
            enabled: true,
            actions: vec![DesyncAction::Fake],
            repeats: 5,
            ..Default::default()
        }],
        "discord.com",
    );
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. Discord 74-byte IP Discovery request on voice port 50015
    let mut disc_payload = vec![0u8; 74];
    disc_payload[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
    let disc_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [66, 22, 200, 1],
        51234,
        50015,
        &disc_payload,
    );
    match process_packet(&disc_pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 6); // 5 fakes + 1 real
            assert_eq!(pkts.last().unwrap(), &disc_pkt);
        }
        other => panic!("expected Replace for Discord IP discovery, got {other:?}"),
    }
    assert_eq!(stats.discord_voice_desynced, 1);

    // 2. STUN Binding Request on ICE port 19302
    let mut stun_payload = vec![0u8; 20];
    stun_payload[0..2].copy_from_slice(&[0x00, 0x01]);
    stun_payload[2..4].copy_from_slice(&[0x00, 0x00]);
    stun_payload[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    let stun_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [66, 22, 200, 1],
        51235,
        19302,
        &stun_payload,
    );
    match process_packet(&stun_pkt, true, 200, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 6);
            assert_eq!(pkts.last().unwrap(), &stun_pkt);
        }
        other => panic!("expected Replace for STUN binding request, got {other:?}"),
    }
    assert_eq!(stats.discord_voice_desynced, 2);

    // 3. Regular encrypted RTP voice frame on port 50015 must pass untouched
    let rtp_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [66, 22, 200, 1],
        51234,
        50015,
        &[
            0x80, 0x78, 0x12, 0x34, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44,
        ],
    );
    assert_eq!(
        process_packet(&rtp_pkt, true, 300, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );

    // 4. Valorant/gaming UDP port 7500 must NEVER be touched
    let game_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [162, 249, 72, 1],
        51236,
        7500,
        &stun_payload,
    );
    assert_eq!(
        process_packet(&game_pkt, true, 400, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_ipv4_tcp_packet_no_opts(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    ttl: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_hdr_len = 20usize;
    let total_len = 20 + tcp_hdr_len + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x5678u16.to_be_bytes());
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
    pkt[34..36].copy_from_slice(&window.to_be_bytes());
    pkt[40..].copy_from_slice(payload);
    recalc_tcp_checksum(&mut pkt);
    pkt
}

#[test]
fn test_quic_short_header_passes_while_initial_desyncs() {
    let mut inc_ips = IpMatcher::new();
    assert!(inc_ips.insert_cidr("104.16.0.0/16"));
    inc_ips.finalize();

    let rm = RuleMatcher {
        include_hosts: HostMatcher::new(),
        exclude_hosts: HostMatcher::new(),
        include_ips: inc_ips,
        exclude_ips: IpMatcher::new(),
    };
    let genome = StrategyGenome {
        id: "quic-test".into(),
        name: "quic-test".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::UdpQuic,
            enabled: true,
            actions: vec![DesyncAction::Fake],
            repeats: 6,
            ..Default::default()
        }],
    };
    let policy = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. 1-RTT QUIC short-header data packet (bit 7 = 0) must Pass without fake storm
    let short_hdr_payload = vec![0x43; 128];
    let short_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [104, 16, 1, 1],
        54000,
        443,
        &short_hdr_payload,
    );
    assert_eq!(
        process_packet(&short_pkt, true, 100, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(stats.quic_desynced, 0);

    // 2. QUIC v1 Initial Long Header packet must be desynced (6 fakes + 1 real = 7)
    let mut initial_payload = vec![0u8; 64];
    initial_payload[0] = 0xc0; // Long header + QUIC v1 Initial (type=0)
    initial_payload[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
    let initial_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [104, 16, 1, 1],
        54000,
        443,
        &initial_payload,
    );
    match process_packet(&initial_pkt, true, 110, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 7);
            assert_eq!(pkts.last().unwrap(), &initial_pkt);
        }
        other => panic!("expected Replace for QUIC Initial, got {other:?}"),
    }
    assert_eq!(stats.quic_desynced, 1);
}

#[test]
fn test_tcp_post_clienthello_app_data_passes_untouched() {
    let tls = build_synthetic_tls_payload("www.youtube.com");
    let ch_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        54321,
        443,
        5000,
        9001,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );
    let app_data = [
        0x17, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    let app_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        54321,
        443,
        5000 + tls.len() as u32,
        9001,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &app_data,
    );

    let branch = BranchPolicy {
        branch: BranchKind::TcpGoogle,
        enabled: true,
        actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
        fooling: vec![FoolingMode::BadSeq],
        split_pos: vec![SplitPos::Abs(1)],
        repeats: 2,
        ..Default::default()
    };
    let policy = make_in_memory_policy(vec![branch], "youtube.com");
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    match process_packet(&ch_pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => assert!(pkts.len() >= 3),
        other => panic!("expected Replace for ClientHello, got {other:?}"),
    }
    assert_eq!(
        process_packet(&app_pkt, true, 110, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
}

#[test]
fn test_windows_no_ts_option_and_fakedsplit_badseq_never_emit_unfooled_fakes() {
    let tls = build_synthetic_tls_payload("discord.com");
    let info = parse_tls_client_hello(&tls).expect("tls sni");
    let orig_seq = 5000u32;

    let no_ts_pkt = build_synthetic_ipv4_tcp_packet_no_opts(
        [192, 168, 0, 10],
        [162, 159, 135, 232],
        55555,
        443,
        orig_seq,
        1000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );
    assert!(
        ParsedPacket::parse(&no_ts_pkt)
            .unwrap()
            .ts_val_offset
            .is_none()
    );

    // 1. Hostfakesplit + Fake with FoolingMode::Ts when TCP TS option is absent on Windows
    let hf_policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
            fooling: vec![FoolingMode::Ts],
            hostfakesplit_mod: Some("host=mail.ru,altorder=1".into()),
            repeats: 1,
            ..Default::default()
        }],
        "discord.com",
    );
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    match process_packet(&no_ts_pkt, true, 100, &mut ct, &hf_policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            // [0] = Fake ClientHello, [1] = seg0, [2] = fake host, [3] = real host, [4] = fake host, [5] = seg2
            assert_eq!(pkts.len(), 6);
            let p_fake = ParsedPacket::parse(&pkts[0]).unwrap();
            let p_fh1 = ParsedPacket::parse(&pkts[2]).unwrap();
            let p_fh2 = ParsedPacket::parse(&pkts[4]).unwrap();
            let expected_host_seq = orig_seq.wrapping_add(info.sni_offset as u32);
            assert_ne!(p_fake.seq, orig_seq);
            assert_ne!(p_fh1.seq, expected_host_seq);
            assert_ne!(p_fh2.seq, expected_host_seq);
        }
        other => panic!("expected Replace for Hostfakesplit fallback, got {other:?}"),
    }

    // 2. Fakedsplit with FoolingMode::BadSeq must preserve -10000 seq_delta on every fake segment
    let fs_policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fakedsplit],
            fooling: vec![FoolingMode::BadSeq],
            split_pos: vec![SplitPos::Abs(5)],
            repeats: 1,
            ..Default::default()
        }],
        "discord.com",
    );
    let mut ct2 = ConntrackTable::new();
    let mut stats2 = DesyncStats::default();
    match process_packet(&no_ts_pkt, true, 200, &mut ct2, &fs_policy, &mut stats2) {
        PacketAction::Replace(pkts) => {
            // [0] fake seg0, [1] real seg0, [2] fake seg1, [3] real seg1
            assert_eq!(pkts.len(), 4);
            let fake0 = ParsedPacket::parse(&pkts[0]).unwrap();
            let real0 = ParsedPacket::parse(&pkts[1]).unwrap();
            let fake1 = ParsedPacket::parse(&pkts[2]).unwrap();
            let real1 = ParsedPacket::parse(&pkts[3]).unwrap();
            assert_eq!(real0.seq, orig_seq);
            assert_eq!(fake0.seq, orig_seq.wrapping_sub(10_000));
            assert_eq!(real1.seq, orig_seq + 5);
            assert_eq!(fake1.seq, (orig_seq + 5).wrapping_sub(10_000));
        }
        other => panic!("expected Replace for Fakedsplit, got {other:?}"),
    }
}

#[test]
fn test_http_port_80_desync_and_dtls_voice_desync() {
    let policy = make_in_memory_policy(
        vec![
            BranchPolicy {
                branch: BranchKind::TcpGeneral80,
                enabled: true,
                actions: vec![DesyncAction::Hostfakesplit],
                fooling: vec![FoolingMode::BadSeq],
                hostfakesplit_mod: Some("host=www.google.com".into()),
                repeats: 1,
                ..Default::default()
            },
            BranchPolicy {
                branch: BranchKind::UdpDiscordVoice,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                repeats: 5,
                ..Default::default()
            },
        ],
        "discord.com",
    );
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    let http_req = b"GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n";
    let http_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [162, 159, 135, 232],
        52345,
        80,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        http_req,
    );
    match process_packet(&http_pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => assert_eq!(pkts.len(), 5),
        other => panic!("expected Replace for HTTP port 80, got {other:?}"),
    }

    // TcpGeneral443 must NOT intercept HTTP port 80 when TcpGeneral80 is absent
    let policy_443_only = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Multisplit],
            split_pos: vec![SplitPos::Abs(1)],
            repeats: 1,
            ..Default::default()
        }],
        "discord.com",
    );
    let mut ct_443 = ConntrackTable::new();
    let mut stats_443 = DesyncStats::default();
    assert_eq!(
        process_packet(
            &http_pkt,
            true,
            150,
            &mut ct_443,
            &policy_443_only,
            &mut stats_443
        ),
        PacketAction::Pass
    );

    // DTLS 1.2 ClientHello on voice port 50020
    let mut dtls = vec![0u8; 32];
    dtls[0] = 0x16;
    dtls[1] = 0xfe;
    dtls[2] = 0xfd;
    dtls[13] = 0x01;
    let dtls_pkt =
        build_synthetic_ipv4_udp_packet([192, 168, 0, 10], [66, 22, 200, 1], 51234, 50020, &dtls);
    match process_packet(&dtls_pkt, true, 200, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => assert_eq!(pkts.len(), 6),
        other => panic!("expected Replace for DTLS ClientHello, got {other:?}"),
    }

    // Encrypted RTP on port 50020 must still Pass
    let rtp_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [66, 22, 200, 1],
        51234,
        50020,
        &[0x80, 0x78, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44],
    );
    assert_eq!(
        process_packet(&rtp_pkt, true, 300, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
}

#[test]
fn test_ip_matcher_finalized_binary_search_v4_and_v6() {
    use std::net::Ipv6Addr;

    let matcher = IpMatcher::from_lines([
        "# comment",
        "104.16.0.0/24",
        "104.16.1.0/24",   // adjacent to previous -> merges to 104.16.0.0/23
        "104.16.0.128/25", // overlapping inside first range
        "203.0.113.42",    // single IPv4 host
        "2606:4700::/32",
        "2606:4700:4700::/48", // overlapping IPv6
        "2001:db8::1",         // single IPv6 host
    ]);

    assert!(matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(104, 16, 0, 0))));
    assert!(matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(104, 16, 0, 255))));
    assert!(matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(104, 16, 1, 0))));
    assert!(matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(104, 16, 1, 255))));
    assert!(!matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(104, 15, 255, 255))));
    assert!(!matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(104, 16, 2, 0))));

    assert!(matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));
    assert!(!matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41))));
    assert!(!matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 43))));

    assert!(matcher.matches_ip(IpAddr::V6("2606:4700::1111".parse::<Ipv6Addr>().unwrap())));
    assert!(matcher.matches_ip(IpAddr::V6(
        "2606:4700:4700::64".parse::<Ipv6Addr>().unwrap()
    )));
    assert!(!matcher.matches_ip(IpAddr::V6("2606:4701::1".parse::<Ipv6Addr>().unwrap())));
    assert!(matcher.matches_ip(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())));
    assert!(!matcher.matches_ip(IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap())));

    if let Ok(zdir) = std::env::var("ZERODPI_TEST_ZAPRET_DIR") {
        let ipset_all = Path::new(&zdir).join("lists").join("ipset-all.txt");
        if ipset_all.exists() {
            let raw = std::fs::read_to_string(&ipset_all).expect("read ipset-all.txt");
            let real_matcher = IpMatcher::from_lines(raw.lines());
            assert!(!real_matcher.is_empty());
            assert!(real_matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
            assert!(real_matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
            assert!(!real_matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
            assert!(!real_matcher.matches_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        }
    }
}

fn build_padded_tls_client_hello(sni: &str, pad_before_sni: usize) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let list_len = 3 + sni_bytes.len();
    let ext_sni_len = 2 + list_len;
    let mut ext = Vec::new();
    // Extension 0x0015 (padding) BEFORE SNI so a 1460B split pushes SNI into packet #2
    ext.extend_from_slice(&0x0015u16.to_be_bytes());
    ext.extend_from_slice(&(pad_before_sni as u16).to_be_bytes());
    ext.resize(ext.len() + pad_before_sni, 0x00);

    // Extension 0x0000 (SNI)
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(ext_sni_len as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_bytes);

    // Trailing extension so seg2 after SNI is non-empty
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
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn test_badseq_sets_zapret_ack_delta_and_windows_no_ts_fallback_uses_safe_negative_seq_and_ack() {
    let tls = build_synthetic_tls_payload("rr1---sn-test.googlevideo.com");
    let orig_seq = 10_000_000u32;
    let orig_ack = 20_000_000u32;

    let pkt = build_synthetic_ipv4_tcp_packet_no_opts(
        [192, 168, 0, 10],
        [84, 47, 178, 12],
        55000,
        443,
        orig_seq,
        orig_ack,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );

    // 1. FoolingMode::BadSeq with positive increment=+1000 must ALSO shift ack by -66000
    let pol_badseq = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
            fooling: vec![FoolingMode::BadSeq],
            split_pos: vec![SplitPos::Abs(1)],
            badseq_increment: Some(1000),
            repeats: 1,
            ..Default::default()
        }],
        "googlevideo.com",
    );
    let mut ct1 = ConntrackTable::new();
    let mut stats1 = DesyncStats::default();
    match process_packet(&pkt, true, 100, &mut ct1, &pol_badseq, &mut stats1) {
        PacketAction::Replace(pkts) => {
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.seq, orig_seq.wrapping_add(1000));
            assert_eq!(fake.ack, orig_ack.wrapping_sub(66_000));
        }
        other => panic!("expected Replace for BadSeq, got {other:?}"),
    }

    // 2. FoolingMode::Ts with stale positive badseq_increment=1000 on no-TS packet must fall back to (-10000, -66000)
    let pol_ts_stale = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
            fooling: vec![FoolingMode::Ts],
            split_pos: vec![SplitPos::Abs(1)],
            badseq_increment: Some(1000),
            repeats: 1,
            ..Default::default()
        }],
        "googlevideo.com",
    );
    let mut ct2 = ConntrackTable::new();
    let mut stats2 = DesyncStats::default();
    match process_packet(&pkt, true, 200, &mut ct2, &pol_ts_stale, &mut stats2) {
        PacketAction::Replace(pkts) => {
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.seq, orig_seq.wrapping_sub(10_000));
            assert_eq!(fake.ack, orig_ack.wrapping_sub(66_000));
        }
        other => panic!("expected Replace for Ts fallback, got {other:?}"),
    }
}

#[test]
fn test_kyber_two_packet_clienthello_rebases_sni_on_second_chunk() {
    let sni = "rr1---sn-test.googlevideo.com";
    let full_ch = build_padded_tls_client_hello(sni, 1460);
    assert!(full_ch.len() > 1520);

    let split_at = 1460usize;
    let chunk1 = &full_ch[..split_at];
    let chunk2 = &full_ch[split_at..];

    let base_seq = 500_000u32;
    let pkt1 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [84, 47, 178, 12],
        55123,
        443,
        base_seq,
        9001,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        chunk1,
    );
    let pkt2 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [84, 47, 178, 12],
        55123,
        443,
        base_seq + split_at as u32,
        9001,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        chunk2,
    );

    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
            fooling: vec![FoolingMode::BadSeq],
            hostfakesplit_mod: Some("host=www.google.com".into()),
            repeats: 2,
            ..Default::default()
        }],
        "googlevideo.com",
    );
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // Packet #1 must Pass cleanly while ClientHelloReassembler buffers it
    assert_eq!(
        process_packet(&pkt1, true, 100, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );

    // Packet #2 triggers reassembly + rebased Hostfakesplit across SNI (5 segments, NO mid-stream Fake ClientHello)
    match process_packet(&pkt2, true, 110, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 5);
            let p_real_host = ParsedPacket::parse(&pkts[2]).unwrap();
            assert_eq!(p_real_host.payload(&pkts[2]), sni.as_bytes());
        }
        other => panic!("expected Replace on chunk #2 of Kyber ClientHello, got {other:?}"),
    }
}

#[test]
fn test_seqovl_preserves_full_681_byte_pattern_within_mss() {
    let tls = build_synthetic_tls_payload("discord.media");
    let orig_seq = 2_000_000u32;
    let pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [162, 159, 130, 235],
        54000,
        2053,
        orig_seq,
        10,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );

    let pattern_hex = format!("0x{}", "ab".repeat(681));
    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpDiscordMedia,
            enabled: true,
            actions: vec![DesyncAction::Multisplit],
            split_pos: vec![SplitPos::Abs(1)],
            seqovl: Some(681),
            seqovl_pattern: Some(pattern_hex),
            repeats: 1,
            ..Default::default()
        }],
        "discord.media",
    );
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    match process_packet(&pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 2);
            let first = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(first.seq, orig_seq.wrapping_sub(681));
            assert_eq!(first.payload(&pkts[0]).len(), 681 + 1);
            assert!(first.payload(&pkts[0])[..681].iter().all(|&b| b == 0xab));
        }
        other => panic!("expected Replace with full 681B seqovl, got {other:?}"),
    }
}

#[test]
fn test_inbound_wssize_and_rst_shield_skip_excluded_ips() {
    let mut exc_ips = IpMatcher::new();
    exc_ips.insert_cidr("192.168.0.0/16");
    exc_ips.finalize();

    let mut inc_hosts = HostMatcher::new();
    inc_hosts.insert("youtube.com");

    let rm = RuleMatcher {
        include_hosts: inc_hosts,
        exclude_hosts: HostMatcher::new(),
        include_ips: IpMatcher::new(),
        exclude_ips: exc_ips,
    };
    let genome = StrategyGenome {
        id: "inbound-guard".into(),
        name: "inbound-guard".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![
                DesyncAction::Wssize {
                    window: 1024,
                    scale: 0,
                },
                DesyncAction::InboundRstShield,
            ],
            repeats: 1,
            ..Default::default()
        }],
    };
    let policy = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // SYN-ACK & forged-looking RST from excluded LAN IP 192.168.1.1 must Pass untouched
    let lan_synack = build_synthetic_ipv4_tcp_packet(
        [192, 168, 1, 1],
        [192, 168, 0, 10],
        443,
        55000,
        1000,
        2000,
        TCP_SYN | TCP_ACK,
        64,
        65535,
        &[],
    );
    let lan_rst = build_synthetic_ipv4_tcp_packet(
        [192, 168, 1, 1],
        [192, 168, 0, 10],
        443,
        55000,
        1001,
        2000,
        TCP_RST | TCP_ACK,
        40,
        0,
        &[],
    );

    assert_eq!(
        process_packet(&lan_synack, false, 10, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(
        process_packet(&lan_rst, false, 20, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(stats.wssize_clamped, 0);
    assert_eq!(stats.fake_rsts_dropped, 0);
}

#[test]
fn test_inbound_rst_shield_and_wssize_skip_uncategorized_flows_and_honor_custom_threshold() {
    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![
                DesyncAction::Multisplit,
                DesyncAction::Wssize {
                    window: 1024,
                    scale: 0,
                },
                DesyncAction::InboundRstShield,
            ],
            split_pos: vec![SplitPos::Abs(1)],
            rst_ttl_threshold: Some(12),
            repeats: 1,
            ..Default::default()
        }],
        "youtube.com",
    );
    assert_eq!(policy.rst_ttl_threshold, 12);

    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. Uncategorized IP (neither in include_ips nor included via ClientHello)
    // must NOT be clamped by wssize or dropped by InboundRstShield.
    let uncat_synack = build_synthetic_ipv4_tcp_packet(
        [8, 8, 8, 8],
        [192, 168, 0, 10],
        443,
        56000,
        1000,
        2000,
        TCP_SYN | TCP_ACK,
        54,
        65535,
        &[],
    );
    let uncat_rst = build_synthetic_ipv4_tcp_packet(
        [8, 8, 8, 8],
        [192, 168, 0, 10],
        443,
        56000,
        1001,
        2000,
        TCP_RST | TCP_ACK,
        120,
        0,
        &[],
    );
    assert_eq!(
        process_packet(&uncat_synack, false, 10, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(
        process_packet(&uncat_rst, false, 20, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(stats.wssize_clamped, 0);
    assert_eq!(stats.fake_rsts_dropped, 0);

    // 2. Outbound ClientHello for youtube.com caches flow as Included;
    // then TTL diff=8 (< threshold 12) passes, while diff=15 (>= 12) drops.
    let tls = build_synthetic_tls_payload("www.youtube.com");
    let ch_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 99],
        56001,
        443,
        3000,
        4000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );
    match process_packet(&ch_pkt, true, 30, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(_) => {}
        other => panic!("expected ClientHello desync, got {other:?}"),
    }
    let inc_synack = build_synthetic_ipv4_tcp_packet(
        [142, 250, 74, 99],
        [192, 168, 0, 10],
        443,
        56001,
        4000,
        3001,
        TCP_SYN | TCP_ACK,
        54,
        65535,
        &[],
    );
    let _ = process_packet(&inc_synack, false, 40, &mut ct, &policy, &mut stats);
    let small_jitter_rst = build_synthetic_ipv4_tcp_packet(
        [142, 250, 74, 99],
        [192, 168, 0, 10],
        443,
        56001,
        4001,
        3001,
        TCP_RST | TCP_ACK,
        62, // diff=8 < 12
        0,
        &[],
    );
    assert_eq!(
        process_packet(&small_jitter_rst, false, 50, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    let spoofed_rst = build_synthetic_ipv4_tcp_packet(
        [142, 250, 74, 99],
        [192, 168, 0, 10],
        443,
        56001,
        4002,
        3001,
        TCP_RST | TCP_ACK,
        69, // diff=15 >= 12
        0,
        &[],
    );
    assert_eq!(
        process_packet(&spoofed_rst, false, 60, &mut ct, &policy, &mut stats),
        PacketAction::Drop
    );
    assert_eq!(stats.fake_rsts_dropped, 1);
}

#[test]
fn test_share_code_roundtrip_and_invalid_rejection() {
    let genome = StrategyGenome {
        id: "share-test".into(),
        name: "Share Test Strategy".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
            fooling: vec![FoolingMode::BadSeq],
            badseq_increment: Some(-10_000),
            hostfakesplit_mod: Some("host=www.google.com".into()),
            repeats: 3,
            ..Default::default()
        }],
    };

    let code = genome.to_share_code().expect("encode share code");
    assert!(code.starts_with("zdpi1:"));
    let decoded =
        StrategyGenome::from_share_code(&format!("  {code}\n")).expect("decode share code");
    assert_eq!(decoded.canonical_hash(), genome.canonical_hash());
    assert_eq!(decoded.name, genome.name);

    assert!(StrategyGenome::from_share_code("invalid:abc").is_err());
    assert!(StrategyGenome::from_share_code("zdpi1:").is_err());
    assert!(StrategyGenome::from_share_code("zdpi1:!!!").is_err());
}

#[test]
fn test_process_excluded_game_bypasses_tls_and_udp_desync() {
    let policy = make_in_memory_policy(
        vec![
            BranchPolicy {
                branch: BranchKind::TcpGoogle,
                enabled: true,
                actions: vec![DesyncAction::Multisplit],
                split_pos: vec![SplitPos::Abs(1)],
                repeats: 1,
                ..Default::default()
            },
            BranchPolicy {
                branch: BranchKind::UdpDiscordVoice,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                repeats: 5,
                ..Default::default()
            },
        ],
        "youtube.com",
    );

    let mut pcfg = ProcessPolicyConfig::default();
    assert!(!pcfg.discord_wide_udp);
    pcfg.discord_wide_udp = true;
    let policy = policy.with_process_policy(pcfg.clone());
    let pmap = ProcessSocketMap::new(pcfg);
    let game_role = pmap.insert_test_binding(
        IPPROTO_TCP,
        false,
        [0u8; 16],
        51000,
        4001,
        "VALORANT-Win64-Shipping.exe",
    );
    assert_eq!(game_role, ProcessRole::Excluded);
    let browser_role =
        pmap.insert_test_binding(IPPROTO_TCP, false, [0u8; 16], 51001, 4002, "Chrome.exe");
    assert_eq!(browser_role, ProcessRole::Bypassed);

    let tls = build_synthetic_tls_payload("www.youtube.com");
    let game_tls_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        51000,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );

    let mut stun_payload = vec![0u8; 20];
    stun_payload[0..2].copy_from_slice(&[0x00, 0x01]);
    stun_payload[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    let game_udp_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [66, 22, 200, 1],
        51000,
        50015,
        &stun_payload,
    );

    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    let resolved_game = pmap.classify_outbound(IPPROTO_TCP, false, &[192, 168, 0, 10], 51000);
    assert_eq!(resolved_game, Some(ProcessRole::Excluded));

    assert_eq!(
        process_packet_with_process(
            &game_tls_pkt,
            true,
            100,
            &mut ct,
            &policy,
            &mut stats,
            resolved_game,
        ),
        PacketAction::Pass
    );
    assert_eq!(
        process_packet_with_process(
            &game_udp_pkt,
            true,
            110,
            &mut ct,
            &policy,
            &mut stats,
            resolved_game,
        ),
        PacketAction::Pass
    );
    assert_eq!(stats.process_excluded, 2);
    assert_eq!(stats.packets_passed, 2);
    assert_eq!(stats.packets_desynced, 0);
    assert_eq!(stats.discord_voice_desynced, 0);

    // Non-excluded browser traffic still desyncs normally
    let browser_tls_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        51001,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );
    let resolved_browser = pmap.classify_outbound(IPPROTO_TCP, false, &[192, 168, 0, 10], 51001);
    match process_packet_with_process(
        &browser_tls_pkt,
        true,
        120,
        &mut ct,
        &policy,
        &mut stats,
        resolved_browser,
    ) {
        PacketAction::Replace(_) => {}
        other => panic!("expected Replace for Chrome TLS ClientHello, got {other:?}"),
    }
    assert_eq!(stats.packets_desynced, 1);
}

#[test]
fn test_discord_process_arbitrary_udp_port_desync_and_guards() {
    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::UdpDiscordVoice,
            enabled: true,
            actions: vec![DesyncAction::Fake],
            repeats: 5,
            ..Default::default()
        }],
        "discord.com",
    );

    let mut pcfg = ProcessPolicyConfig::default();
    assert!(!pcfg.discord_wide_udp);
    pcfg.discord_wide_udp = true;
    let policy = policy.with_process_policy(pcfg.clone());
    let pmap = ProcessSocketMap::new(pcfg);
    let discord_role =
        pmap.insert_test_binding(IPPROTO_UDP, false, [0u8; 16], 52000, 5001, "Discord.exe");
    assert_eq!(discord_role, ProcessRole::Discord);

    let mut stun_payload = vec![0u8; 20];
    stun_payload[0..2].copy_from_slice(&[0x00, 0x01]);
    stun_payload[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);

    // Arbitrary non-standard UDP dst port 54321 from Discord -> desyncs
    let discord_arb_pkt = build_synthetic_ipv4_udp_packet(
        [192, 168, 0, 10],
        [66, 22, 200, 1],
        52000,
        54321,
        &stun_payload,
    );

    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();
    let role = pmap.classify_outbound(IPPROTO_UDP, false, &[192, 168, 0, 10], 52000);
    assert_eq!(role, Some(ProcessRole::Discord));

    match process_packet_with_process(
        &discord_arb_pkt,
        true,
        100,
        &mut ct,
        &policy,
        &mut stats,
        role,
    ) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 6);
            assert_eq!(pkts.last().unwrap(), &discord_arb_pkt);
        }
        other => panic!("expected Replace for Discord arbitrary UDP port, got {other:?}"),
    }
    assert_eq!(stats.discord_process_udp_desynced, 1);
    assert_eq!(stats.discord_voice_desynced, 1);
    assert_eq!(stats.packets_desynced, 1);

    // Neutral, Bypassed, or None on arbitrary port 54321 must Pass untouched
    for non_discord in [
        Some(ProcessRole::Neutral),
        Some(ProcessRole::Bypassed),
        None,
    ] {
        assert_eq!(
            process_packet_with_process(
                &discord_arb_pkt,
                true,
                110,
                &mut ct,
                &policy,
                &mut stats,
                non_discord,
            ),
            PacketAction::Pass
        );
    }

    // Even for Discord, Riot ports (5200, 7500), DNS (53), mDNS (5353), broadcast, and multicast must Pass
    for (dst_ip, dst_port) in [
        ([66, 22, 200, 1], 5200),
        ([66, 22, 200, 1], 7500),
        ([66, 22, 200, 1], 53),
        ([66, 22, 200, 1], 5353),
        ([255, 255, 255, 255], 54321),
        ([224, 0, 0, 1], 54321),
    ] {
        let guarded = build_synthetic_ipv4_udp_packet(
            [192, 168, 0, 10],
            dst_ip,
            52000,
            dst_port,
            &stun_payload,
        );
        assert_eq!(
            process_packet_with_process(
                &guarded,
                true,
                120,
                &mut ct,
                &policy,
                &mut stats,
                Some(ProcessRole::Discord),
            ),
            PacketAction::Pass,
            "expected Pass for guarded UDP dst {dst_ip:?}:{dst_port}"
        );
    }
}

#[test]
fn test_real_windivert_dll_process_filters_and_socket_eval_filter() {
    let f_wide = build_safe_filter_with_process_mode(Some(22), true);
    let f_sock = build_socket_tracker_filter(Some(22));
    assert!(f_wide.contains("!loopback"));
    assert!(f_sock.contains("protocol == 6"));
    assert!(f_sock.contains("protocol == 17"));
    assert!(!f_sock.contains("socket."));

    #[cfg(windows)]
    {
        let dll_path = std::env::var("ZERODPI_TEST_ZAPRET_DIR")
            .ok()
            .map(|d| Path::new(&d).join("bin").join("WinDivert.dll"))
            .filter(|p| p.is_file())
            .or_else(|| {
                [
                    r"C:\Fix1\zapret-discord-youtube-1.10.2\bin\WinDivert.dll",
                    r"bin\WinDivert.dll",
                ]
                .into_iter()
                .map(std::path::PathBuf::from)
                .find(|p| p.is_file())
            });
        let Some(dll_path) = dll_path else {
            return;
        };
        let api = WinDivertApi::load(&dll_path).expect("load real WinDivert.dll");
        api.compile_filter_dry_run(&f_wide)
            .expect("compile wide-UDP process filter");
        api.compile_filter_dry_run_layer(&f_sock, WINDIVERT_LAYER_SOCKET)
            .expect("compile socket tracker filter");

        let mut local_v4 = [0u8; 16];
        local_v4[..4].copy_from_slice(&[192, 168, 1, 25]);
        let mut remote_v4 = [0u8; 16];
        remote_v4[..4].copy_from_slice(&[162, 159, 130, 234]);
        let ev = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CONNECT,
            endpoint_id: 99,
            parent_endpoint_id: 0,
            pid: 4242,
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: local_v4,
            remote_addr: remote_v4,
            local_port: 54321,
            remote_port: 50001,
        };
        let addr = WinDivertAddress::from_socket_event(&ev);
        assert!(
            api.eval_filter(&f_sock, &[], &addr)
                .expect("eval socket tracker filter")
        );
        assert!(
            api.eval_filter(
                "processId == 4242 and localPort == 54321 and localAddr == 192.168.1.25 and protocol == 17",
                &[],
                &addr,
            )
            .expect("eval socket ABI fields against real WinDivert.dll")
        );
    }
}

fn build_synack_with_wscale(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    window: u16,
    wscale: u8,
) -> Vec<u8> {
    // 20B IPv4 + 24B TCP (20B base + 4B WScale(kind=3,len=3,shift)+NOP)
    let tcp_hdr_len = 24usize;
    let total_len = 20 + tcp_hdr_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x2222u16.to_be_bytes());
    pkt[8] = 54;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    recalc_ipv4_checksum(&mut pkt);

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&9000u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&5000u32.to_be_bytes());
    pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[33] = TCP_SYN | TCP_ACK;
    pkt[34..36].copy_from_slice(&window.to_be_bytes());
    pkt[40] = 3; // Kind = Window Scale
    pkt[41] = 3; // Length = 3
    pkt[42] = wscale;
    pkt[43] = 1; // NOP
    recalc_tcp_checksum(&mut pkt);
    pkt
}

#[test]
fn test_youtube_ws_clamps_synack_scale_and_releases_after_cutoff() {
    let mut inc_ips = IpMatcher::new();
    inc_ips.insert_cidr("142.250.74.14/32");
    inc_ips.finalize();
    let mut inc_hosts = HostMatcher::new();
    inc_hosts.insert("youtube.com");
    let rm = RuleMatcher {
        include_hosts: inc_hosts,
        exclude_hosts: HostMatcher::new(),
        include_ips: inc_ips,
        exclude_ips: IpMatcher::new(),
    };
    let genome = StrategyGenome {
        id: "yt-ws-test".into(),
        name: "yt-ws-test".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::YoutubeWs {
                window: 1,
                scale: 6,
                cutoff_pkts: 4,
            }],
            ..Default::default()
        }],
    };
    let policy = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. Inbound SYN-ACK with window=65535 and wscale=8 -> clamped to window=1, wscale=6
    let synack =
        build_synack_with_wscale([142, 250, 74, 14], [192, 168, 0, 10], 443, 54321, 65535, 8);
    match process_packet(&synack, false, 10, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 1);
            let p = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(p.window, 1);
            assert_eq!(pkts[0][42], 6);
            let mut verify = pkts[0].clone();
            assert!(recalc_tcp_checksum(&mut verify));
            assert_eq!(verify, pkts[0], "TCP checksum must be valid");
        }
        other => panic!("expected Replace on SYN-ACK, got {other:?}"),
    }
    assert_eq!(stats.youtube_ws_clamped, 1);

    // 2..4. Outbound ACKs #1, #2, #3 within cutoff_pkts=4 -> clamped to window=1
    for seq_n in 0..3u32 {
        let ack_pkt = build_synthetic_ipv4_tcp_packet(
            [192, 168, 0, 10],
            [142, 250, 74, 14],
            54321,
            443,
            5000 + seq_n,
            9001,
            TCP_ACK,
            64,
            65535,
            &[],
        );
        match process_packet(
            &ack_pkt,
            true,
            20 + seq_n as u64,
            &mut ct,
            &policy,
            &mut stats,
        ) {
            PacketAction::Replace(pkts) => {
                assert_eq!(pkts.len(), 1);
                let p = ParsedPacket::parse(&pkts[0]).unwrap();
                assert_eq!(p.window, 1);
                let mut verify = pkts[0].clone();
                assert!(recalc_tcp_checksum(&mut verify));
                assert_eq!(verify, pkts[0]);
            }
            other => panic!("expected Replace on early ACK #{seq_n}, got {other:?}"),
        }
    }
    assert_eq!(stats.youtube_ws_clamped, 4);

    // 5. Outbound ACK & data after cutoff_pkts=4 -> Pass untouched (uncapped streaming)
    let uncapped_ack = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        54321,
        443,
        5003,
        9001,
        TCP_ACK,
        64,
        65535,
        &[],
    );
    assert_eq!(
        process_packet(&uncapped_ack, true, 30, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    let uncapped_data = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        54321,
        443,
        5003,
        9001,
        TCP_ACK | TCP_PSH,
        64,
        65535,
        &[0x17; 1400],
    );
    assert_eq!(
        process_packet(&uncapped_data, true, 40, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(stats.youtube_ws_clamped, 4);
}

#[test]
fn test_stream_throttle_bypass_segments_before_cutoff_and_passes_after() {
    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![
                DesyncAction::Fake,
                DesyncAction::Multisplit,
                DesyncAction::StreamThrottleBypass {
                    max_segment: 512,
                    cutoff_bytes: 2500,
                },
            ],
            fooling: vec![FoolingMode::BadSeq],
            split_pos: vec![SplitPos::Abs(1)],
            repeats: 1,
            ..Default::default()
        }],
        "youtube.com",
    );

    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. Packet 1: TLS ClientHello must still undergo normal initial desync
    let tls_ch = build_synthetic_tls_payload("www.youtube.com");
    let ch_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 99],
        56100,
        443,
        1000,
        8000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls_ch,
    );
    match process_packet(&ch_pkt, true, 10, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert!(pkts.len() >= 2, "ClientHello desync must emit fake+split");
        }
        other => panic!("expected ClientHello desync Replace, got {other:?}"),
    }
    assert_eq!(stats.stream_anti16kb_applied, 0);

    // 2. Post-ClientHello oversized payload (1500B > 512B, prior_outbound_bytes < 2500B)
    let stream1: Vec<u8> = (0..1500u32).map(|i| (i % 251) as u8).collect();
    let pkt1 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 99],
        56100,
        443,
        2000,
        8000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &stream1,
    );
    match process_packet(&pkt1, true, 20, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(chunks) => {
            assert_eq!(chunks.len(), 3);
            let mut reassembled = Vec::new();
            let expected_lens = [512usize, 512, 476];
            let mut expected_seq = 2000u32;
            for (idx, chunk) in chunks.iter().enumerate() {
                let p = ParsedPacket::parse(chunk).unwrap();
                assert_eq!(p.seq, expected_seq);
                assert_eq!(p.payload_len, expected_lens[idx]);
                if idx + 1 < chunks.len() {
                    assert_eq!(p.tcp_flags & TCP_PSH, 0);
                } else {
                    assert_ne!(p.tcp_flags & TCP_PSH, 0);
                }
                let mut verify = chunk.clone();
                assert!(recalc_ipv4_checksum(&mut verify));
                assert!(recalc_tcp_checksum(&mut verify));
                assert_eq!(verify, *chunk, "invalid checksum on chunk {idx}");
                reassembled.extend_from_slice(p.payload(chunk));
                expected_seq = expected_seq.wrapping_add(expected_lens[idx] as u32);
            }
            assert_eq!(reassembled, stream1);
        }
        other => panic!("expected segmented Replace, got {other:?}"),
    }
    assert_eq!(stats.stream_anti16kb_applied, 1);

    // 3. Second post-ClientHello payload (1000B, prior_outbound_bytes ~ 1560 < 2500)
    let stream2: Vec<u8> = (0..1000u32).map(|i| ((i * 7) % 253) as u8).collect();
    let pkt2 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 99],
        56100,
        443,
        3500,
        8000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &stream2,
    );
    match process_packet(&pkt2, true, 30, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(chunks) => {
            assert_eq!(chunks.len(), 2);
            let mut reassembled = Vec::new();
            for chunk in &chunks {
                let p = ParsedPacket::parse(chunk).unwrap();
                assert!(p.payload_len <= 512);
                reassembled.extend_from_slice(p.payload(chunk));
            }
            assert_eq!(reassembled, stream2);
        }
        other => panic!("expected segmented Replace on pkt2, got {other:?}"),
    }
    assert_eq!(stats.stream_anti16kb_applied, 2);

    // 4. Third post-ClientHello payload (1200B, prior_outbound_bytes >= 2500) -> Pass untouched
    let stream3 = vec![0x5Au8; 1200];
    let pkt3 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [142, 250, 74, 99],
        56100,
        443,
        4500,
        8000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &stream3,
    );
    assert_eq!(
        process_packet(&pkt3, true, 40, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(stats.stream_anti16kb_applied, 2);
}

#[test]
fn test_youtube_ws_and_stream_throttle_validation_and_share_code_roundtrip() {
    let valid = StrategyGenome {
        id: "z913-roundtrip".into(),
        name: "Z913 Roundtrip".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![
                DesyncAction::YoutubeWs {
                    window: 1,
                    scale: 6,
                    cutoff_pkts: 4,
                },
                DesyncAction::StreamThrottleBypass {
                    max_segment: 1200,
                    cutoff_bytes: 65_536,
                },
            ],
            ..Default::default()
        }],
    };
    assert!(valid.validate(None).is_ok());
    let code = valid.to_share_code().expect("encode share code");
    let decoded = StrategyGenome::from_share_code(&code).expect("decode share code");
    assert_eq!(decoded, valid);
    assert_eq!(decoded.canonical_hash(), valid.canonical_hash());
    assert!(valid.complexity_score() >= 3);

    for bad_action in [
        DesyncAction::YoutubeWs {
            window: 0,
            scale: 6,
            cutoff_pkts: 4,
        },
        DesyncAction::YoutubeWs {
            window: 1,
            scale: 15,
            cutoff_pkts: 4,
        },
        DesyncAction::YoutubeWs {
            window: 1,
            scale: 6,
            cutoff_pkts: 0,
        },
        DesyncAction::YoutubeWs {
            window: 1,
            scale: 6,
            cutoff_pkts: 65,
        },
        DesyncAction::StreamThrottleBypass {
            max_segment: 255,
            cutoff_bytes: 65_536,
        },
        DesyncAction::StreamThrottleBypass {
            max_segment: 1461,
            cutoff_bytes: 65_536,
        },
        DesyncAction::StreamThrottleBypass {
            max_segment: 1200,
            cutoff_bytes: 1023,
        },
        DesyncAction::StreamThrottleBypass {
            max_segment: 1200,
            cutoff_bytes: 1_048_577,
        },
    ] {
        let bad = StrategyGenome {
            id: "bad".into(),
            name: "Bad".into(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![bad_action],
                ..Default::default()
            }],
        };
        assert!(bad.validate(None).is_err());
    }
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_ipv6_tcp_packet(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    hop_limit: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_hdr_len = 32usize;
    let l3_payload_len = tcp_hdr_len + payload.len();
    let total_len = 40 + l3_payload_len;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(l3_payload_len as u16).to_be_bytes());
    pkt[6] = IPPROTO_TCP;
    pkt[7] = hop_limit;
    pkt[8..24].copy_from_slice(&src_ip);
    pkt[24..40].copy_from_slice(&dst_ip);

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..48].copy_from_slice(&seq.to_be_bytes());
    pkt[48..52].copy_from_slice(&ack.to_be_bytes());
    pkt[52] = ((tcp_hdr_len / 4) as u8) << 4;
    pkt[53] = flags;
    pkt[54..56].copy_from_slice(&window.to_be_bytes());
    // NOP, NOP, Timestamp (kind=8, len=10, tsval=1_000_000, tsecr=0)
    pkt[60] = 1;
    pkt[61] = 1;
    pkt[62] = 8;
    pkt[63] = 10;
    pkt[64..68].copy_from_slice(&1_000_000u32.to_be_bytes());
    pkt[72..].copy_from_slice(payload);
    assert!(recalc_tcp_checksum(&mut pkt));
    pkt
}

fn build_synthetic_ipv6_udp_packet(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 40 + udp_len;
    let mut pkt = vec![0u8; total_len];

    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = IPPROTO_UDP;
    pkt[7] = hop_limit;
    pkt[8..24].copy_from_slice(&src_ip);
    pkt[24..40].copy_from_slice(&dst_ip);

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    assert!(recalc_udp_checksum(&mut pkt));
    pkt
}

#[test]
fn test_ipv6_tcp_clienthello_desync_with_hop_by_hop_and_ts_shift() {
    let src_v6 = "2001:db8::10".parse::<Ipv6Addr>().unwrap().octets();
    let dst_v6 = "2606:4700::6810:84e5".parse::<Ipv6Addr>().unwrap().octets();
    let tls = build_synthetic_tls_payload("cloudflare.com");
    let pkt = build_synthetic_ipv6_tcp_packet(
        src_v6,
        dst_v6,
        54321,
        443,
        9000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );

    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpCloudflare,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
            fooling: vec![FoolingMode::HopByHop, FoolingMode::Ts],
            split_pos: vec![SplitPos::Abs(2)],
            ttl: Some(4),
            repeats: 1,
            ..Default::default()
        }],
        "cloudflare.com",
    );

    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();
    match process_packet(&pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 3); // 1 fake + 2 split segments
            let fake = &pkts[0];
            assert_eq!(fake[0] >> 4, 6);
            assert_eq!(fake[6], 0); // IPPROTO_HOPOPTS
            assert_eq!(fake[7], 4); // Hop Limit rewritten
            assert_eq!(&fake[40..48], &[IPPROTO_TCP, 0, 0x01, 0x04, 0, 0, 0, 0]);

            let p_fake = ParsedPacket::parse(fake).unwrap();
            assert!(p_fake.is_ipv6);
            assert_eq!(p_fake.l4_offset, 48);
            assert_eq!(p_fake.l4_proto, IPPROTO_TCP);
            let declared_l3_payload = u16::from_be_bytes([fake[4], fake[5]]) as usize;
            assert_eq!(40 + declared_l3_payload, fake.len());

            // Verify TSval shifted by +8 bytes and decremented by 600_000
            let ts_off = p_fake.ts_val_offset.expect("ts_val_offset present");
            assert_eq!(ts_off, 64 + 8);
            let ts_val = u32::from_be_bytes(fake[ts_off..ts_off + 4].try_into().unwrap());
            assert_eq!(ts_val, 1_000_000u32.wrapping_sub(600_000));

            // Verify valid IPv6 TCP checksum
            let mut verify = fake.clone();
            assert!(recalc_tcp_checksum(&mut verify));
            assert_eq!(verify, *fake, "IPv6 HopByHop TCP checksum must be valid");

            // Non-HopByHop real segments must keep Next Header = TCP (6) and no HopOpts
            for real_seg in &pkts[1..] {
                assert_eq!(real_seg[6], IPPROTO_TCP);
                let p_real = ParsedPacket::parse(real_seg).unwrap();
                assert_eq!(p_real.l4_offset, 40);
                let mut v = real_seg.clone();
                assert!(recalc_tcp_checksum(&mut v));
                assert_eq!(v, *real_seg);
            }
        }
        other => panic!("expected Replace for IPv6 HopByHop, got {other:?}"),
    }
    assert_eq!(stats.ipv6_packets_desynced, 1);
    assert_eq!(stats.packets_desynced, 1);

    // Also verify IPv6 SYN-ACK window+wscale clamping preserves valid IPv6 TCP checksum
    let mut synack6 = build_synthetic_ipv6_tcp_packet(
        dst_v6,
        src_v6,
        443,
        54321,
        1000,
        9000,
        TCP_SYN | TCP_ACK,
        56,
        65535,
        &[],
    );
    // Replace TS opt with WScale (kind=3, len=3, shift=8) + NOPs
    synack6[60..64].copy_from_slice(&[3, 3, 8, 1]);
    synack6[64..72].fill(1);
    assert!(recalc_tcp_checksum(&mut synack6));
    let p_synack6 = ParsedPacket::parse(&synack6).unwrap();
    let clamped = clamp_tcp_window_and_scale(&synack6, &p_synack6, 1024, Some(4)).unwrap();
    let p_clamped = ParsedPacket::parse(&clamped).unwrap();
    assert_eq!(p_clamped.window, 1024);
    assert_eq!(clamped[62], 4);
    let mut verify_clamped = clamped.clone();
    assert!(recalc_tcp_checksum(&mut verify_clamped));
    assert_eq!(verify_clamped, clamped);
}

#[test]
fn test_ipv6_udp_quic_initial_desync_valid_checksum() {
    let src_v6 = "2001:db8::10".parse::<Ipv6Addr>().unwrap().octets();
    let dst_v6 = "2606:4700::6810:84e5".parse::<Ipv6Addr>().unwrap().octets();

    let mut inc_ips = IpMatcher::new();
    inc_ips.insert_cidr("2606:4700::/32");
    inc_ips.finalize();
    let rm = RuleMatcher {
        include_hosts: HostMatcher::new(),
        exclude_hosts: HostMatcher::new(),
        include_ips: inc_ips,
        exclude_ips: IpMatcher::new(),
    };
    let genome = StrategyGenome {
        id: "ipv6-quic".into(),
        name: "IPv6 QUIC".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::UdpQuic,
            enabled: true,
            actions: vec![DesyncAction::Fake],
            ttl: Some(5),
            repeats: 3,
            ..Default::default()
        }],
    };
    let policy = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    let mut initial_payload = vec![0u8; 64];
    initial_payload[0] = 0xc0;
    initial_payload[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
    let quic_pkt =
        build_synthetic_ipv6_udp_packet(src_v6, dst_v6, 55000, 443, 64, &initial_payload);

    match process_packet(&quic_pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 4); // 3 fakes + 1 real
            for (idx, p) in pkts.iter().take(3).enumerate() {
                assert_eq!(p[0] >> 4, 6);
                assert_eq!(p[7], 5);
                let mut verify = p.clone();
                assert!(recalc_udp_checksum(&mut verify));
                assert_eq!(verify, *p, "invalid IPv6 UDP checksum on fake {idx}");
            }
            assert_eq!(pkts.last().unwrap(), &quic_pkt);
        }
        other => panic!("expected Replace for IPv6 QUIC, got {other:?}"),
    }
    assert_eq!(stats.quic_desynced, 1);
    assert_eq!(stats.ipv6_packets_desynced, 1);
}

#[test]
fn test_tcp_cloudflare_routing_v4_v6_and_exclude_precedence() {
    let mut inc_all_ips = IpMatcher::new();
    inc_all_ips.insert_cidr("0.0.0.0/0");
    inc_all_ips.insert_cidr("::/0");
    inc_all_ips.finalize();

    let mut exc_hosts = HostMatcher::new();
    exc_hosts.insert("riotgames.com");
    exc_hosts.insert("vk.com");

    let mut exc_ips = IpMatcher::new();
    exc_ips.insert_cidr("104.16.132.250/32");
    exc_ips.finalize();

    let general_rm = RuleMatcher {
        include_hosts: HostMatcher::new(),
        exclude_hosts: exc_hosts,
        include_ips: inc_all_ips,
        exclude_ips: exc_ips,
    };
    let empty_rm = RuleMatcher::default();

    let genome = StrategyGenome {
        id: "cf-routing".into(),
        name: "Cloudflare Routing".into(),
        branches: vec![
            BranchPolicy {
                branch: BranchKind::TcpCloudflare,
                enabled: true,
                actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
                fooling: vec![FoolingMode::BadSeq],
                split_pos: vec![SplitPos::Abs(1)],
                ttl: Some(7),
                repeats: 1,
                ..Default::default()
            },
            BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
                fooling: vec![FoolingMode::BadSeq],
                split_pos: vec![SplitPos::Abs(1)],
                ttl: Some(12),
                repeats: 1,
                ..Default::default()
            },
        ],
    };
    let policy =
        CompiledPolicy::from_genome_in_memory(&genome, empty_rm.clone(), general_rm, empty_rm);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. Cloudflare IPv4 (104.16.132.229) routes to TcpCloudflare (ttl=7)
    let tls_example = build_synthetic_tls_payload("example.org");
    let cf_v4 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [104, 16, 132, 229],
        51001,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls_example,
    );
    match process_packet(&cf_v4, true, 10, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.ttl, 7, "must use TcpCloudflare ttl=7");
        }
        other => panic!("expected Replace for Cloudflare IPv4, got {other:?}"),
    }

    // 2. Cloudflare IPv6 (2606:4700::6810:84e5) routes to TcpCloudflare (ttl=7)
    let src_v6 = "2001:db8::10".parse::<Ipv6Addr>().unwrap().octets();
    let cf_v6_ip = "2606:4700::6810:84e5".parse::<Ipv6Addr>().unwrap().octets();
    let cf_v6 = build_synthetic_ipv6_tcp_packet(
        src_v6,
        cf_v6_ip,
        51002,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls_example,
    );
    match process_packet(&cf_v6, true, 20, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.ttl, 7, "must use TcpCloudflare ttl=7 on IPv6");
        }
        other => panic!("expected Replace for Cloudflare IPv6, got {other:?}"),
    }

    // 3. Non-Cloudflare IP (93.184.216.34) routes to TcpGeneral443 (ttl=12)
    let non_cf = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [93, 184, 216, 34],
        51003,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls_example,
    );
    match process_packet(&non_cf, true, 30, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.ttl, 12, "non-Cloudflare must use TcpGeneral443 ttl=12");
        }
        other => panic!("expected Replace for non-Cloudflare, got {other:?}"),
    }

    // 4. Excluded host on Cloudflare IPv4 CIDR must Pass untouched
    let tls_riot = build_synthetic_tls_payload("auth.riotgames.com");
    let exc_host_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [104, 16, 132, 229],
        51004,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls_riot,
    );
    assert_eq!(
        process_packet(&exc_host_pkt, true, 40, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );

    // 5. Excluded IP inside Cloudflare CIDR must Pass untouched
    let exc_ip_pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [104, 16, 132, 250],
        51005,
        443,
        1000,
        2000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls_example,
    );
    assert_eq!(
        process_packet(&exc_ip_pkt, true, 50, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
}

#[test]
fn test_subnet_autottl_fallback_hits_for_sibling_ip() {
    let policy = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpCloudflare,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
            fooling: vec![FoolingMode::BadSeq],
            split_pos: vec![SplitPos::Abs(1)],
            autottl: Some("2:3-20".into()),
            repeats: 1,
            ..Default::default()
        }],
        "workers.dev",
    );
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    // 1. Inbound SYN-ACK from 104.16.132.10 with ttl=56 (64-56=8 hops -> autottl=6)
    let synack = build_synthetic_ipv4_tcp_packet(
        [104, 16, 132, 10],
        [192, 168, 0, 10],
        443,
        52000,
        9000,
        1000,
        TCP_SYN | TCP_ACK,
        56,
        65535,
        &[],
    );
    assert_eq!(
        process_packet(&synack, false, 100, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    assert_eq!(ct.subnet_ttl_len(), 1);
    assert_eq!(stats.subnet_autottl_hits, 0);

    // 2. New outbound flow to sibling 104.16.132.99 without prior SYN-ACK on that flow
    let tls = build_synthetic_tls_payload("my-app.workers.dev");
    let sibling_ch = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [104, 16, 132, 99],
        52001,
        443,
        3000,
        4000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );
    match process_packet(&sibling_ch, true, 200, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.ttl, compute_autottl(56, "2:3-20"));
            assert_eq!(fake.ttl, 6);
        }
        other => panic!("expected Replace with subnet autottl, got {other:?}"),
    }
    assert_eq!(stats.subnet_autottl_hits, 1);

    // 3. IPv6 /48 sibling subnet autottl
    let v6_a = "2606:4700:3030::10".parse::<Ipv6Addr>().unwrap().octets();
    let v6_b = "2606:4700:3030:ffff::99"
        .parse::<Ipv6Addr>()
        .unwrap()
        .octets();
    let local_v6 = "2001:db8::10".parse::<Ipv6Addr>().unwrap().octets();
    let synack6 = build_synthetic_ipv6_tcp_packet(
        v6_a,
        local_v6,
        443,
        52002,
        7000,
        1000,
        TCP_SYN | TCP_ACK,
        52, // 64-52=12 hops -> autottl=10
        65535,
        &[],
    );
    assert_eq!(
        process_packet(&synack6, false, 300, &mut ct, &policy, &mut stats),
        PacketAction::Pass
    );
    let sibling_v6 = build_synthetic_ipv6_tcp_packet(
        local_v6,
        v6_b,
        52003,
        443,
        4000,
        5000,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls,
    );
    match process_packet(&sibling_v6, true, 400, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            let fake = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(fake.ttl, compute_autottl(52, "2:3-20"));
            assert_eq!(fake.ttl, 10);
        }
        other => panic!("expected Replace with IPv6 subnet autottl, got {other:?}"),
    }
    assert_eq!(stats.subnet_autottl_hits, 2);
    assert_eq!(stats.ipv6_packets_desynced, 1);
}

#[test]
fn test_windows_ts_fallback_badseq_caps_fake_repeats_below_fast_retransmit() {
    let tls = build_synthetic_tls_payload("discord.com");
    let no_ts_pkt = build_synthetic_ipv4_tcp_packet_no_opts(
        [192, 168, 0, 10],
        [162, 159, 138, 232],
        51263,
        443,
        1_000_000,
        2_000_000,
        TCP_ACK | TCP_PSH,
        128,
        64240,
        &tls,
    );

    // 1. Fake-only + Ts on Windows (no TS opt) with repeats=6 -> 2 fakes + 1 real = 3 (not 7)
    let pol_fake_ts = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fake],
            fooling: vec![FoolingMode::Ts],
            repeats: 6,
            ..Default::default()
        }],
        "discord.com",
    );
    let mut ct1 = ConntrackTable::new();
    let mut s1 = DesyncStats::default();
    match process_packet(&no_ts_pkt, true, 100, &mut ct1, &pol_fake_ts, &mut s1) {
        PacketAction::Replace(pkts) => {
            assert_eq!(
                pkts.len(),
                3,
                "2 badseq fakes + 1 real avoids 3-dupACK fast retransmit"
            );
            assert_eq!(
                ParsedPacket::parse(&pkts[2]).unwrap().seq,
                1_000_000,
                "final packet must be real ClientHello"
            );
        }
        other => panic!("expected Replace, got {other:?}"),
    }

    // 2. Fake+Fakedsplit + Ts on Windows (no TS opt) with repeats=5 -> 1 pre-fake + 4 fakedsplit segs = 5
    let pol_fs_ts = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Fakedsplit],
            fooling: vec![FoolingMode::Ts],
            split_pos: vec![SplitPos::Abs(1)],
            repeats: 5,
            ..Default::default()
        }],
        "discord.com",
    );
    let mut ct2 = ConntrackTable::new();
    let mut s2 = DesyncStats::default();
    match process_packet(&no_ts_pkt, true, 200, &mut ct2, &pol_fs_ts, &mut s2) {
        PacketAction::Replace(pkts) => assert_eq!(pkts.len(), 5),
        other => panic!("expected Replace for Fake+Fakedsplit, got {other:?}"),
    }

    // 3. Explicit ttl=5 + repeats=6 does NOT rely on badseq alone, so all 6 fakes + 1 real (7) remain
    let pol_ttl = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fake],
            ttl: Some(5),
            repeats: 6,
            ..Default::default()
        }],
        "discord.com",
    );
    let mut ct3 = ConntrackTable::new();
    let mut s3 = DesyncStats::default();
    match process_packet(&no_ts_pkt, true, 300, &mut ct3, &pol_ttl, &mut s3) {
        PacketAction::Replace(pkts) => assert_eq!(pkts.len(), 7),
        other => panic!("expected Replace with ttl=5, got {other:?}"),
    }
}

#[test]
fn test_kyber_two_packet_clienthello_fake_only_splits_chunk2_and_skips_seqovl() {
    let sni = "discord.com";
    let full_ch = build_padded_tls_client_hello(sni, 1400);
    let split_at = 1388usize;
    assert!(full_ch.len() > split_at + 40);
    let chunk1 = &full_ch[..split_at];
    let chunk2 = &full_ch[split_at..];
    let base_seq = 700_000u32;

    let pkt1 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [162, 159, 135, 234],
        51265,
        443,
        base_seq,
        9001,
        TCP_ACK | TCP_PSH,
        128,
        64240,
        chunk1,
    );
    let pkt2 = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [162, 159, 135, 234],
        51265,
        443,
        base_seq + split_at as u32,
        9001,
        TCP_ACK | TCP_PSH,
        128,
        64240,
        chunk2,
    );

    // 1. Fake-only branch splits chunk 2 across SNI instead of emitting unmodified REPLACE(1)
    let pol_fake_only = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Fake],
            fooling: vec![FoolingMode::Ts],
            repeats: 6,
            ..Default::default()
        }],
        sni,
    );
    let mut ct1 = ConntrackTable::new();
    let mut s1 = DesyncStats::default();
    assert_eq!(
        process_packet(&pkt1, true, 100, &mut ct1, &pol_fake_only, &mut s1),
        PacketAction::Pass
    );
    match process_packet(&pkt2, true, 105, &mut ct1, &pol_fake_only, &mut s1) {
        PacketAction::Replace(pkts) => {
            assert_eq!(
                pkts.len(),
                2,
                "Fake-only chunk2 fallback must split, not REPLACE(1)"
            );
            let p0 = ParsedPacket::parse(&pkts[0]).unwrap();
            let p1 = ParsedPacket::parse(&pkts[1]).unwrap();
            assert_eq!(p0.seq, base_seq + split_at as u32);
            let mut reassembled = Vec::new();
            reassembled.extend_from_slice(p0.payload(&pkts[0]));
            reassembled.extend_from_slice(p1.payload(&pkts[1]));
            assert_eq!(reassembled, chunk2);
        }
        other => panic!("expected Replace on chunk #2, got {other:?}"),
    }

    // 2. Multisplit + seqovl must skip seqovl on chunk 2 (never overlap chunk 1 bytes)
    let pol_seqovl = make_in_memory_policy(
        vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Multisplit],
            split_pos: vec![SplitPos::Abs(1)],
            seqovl: Some(681),
            seqovl_pattern: Some(format!("0x{}", "cd".repeat(681))),
            repeats: 1,
            ..Default::default()
        }],
        sni,
    );
    let mut ct2 = ConntrackTable::new();
    let mut s2 = DesyncStats::default();
    assert_eq!(
        process_packet(&pkt1, true, 200, &mut ct2, &pol_seqovl, &mut s2),
        PacketAction::Pass
    );
    match process_packet(&pkt2, true, 205, &mut ct2, &pol_seqovl, &mut s2) {
        PacketAction::Replace(pkts) => {
            assert_eq!(pkts.len(), 2);
            let p0 = ParsedPacket::parse(&pkts[0]).unwrap();
            assert_eq!(
                p0.seq,
                base_seq + split_at as u32,
                "chunk 2 must not shift seq backward with seqovl"
            );
            assert_eq!(p0.payload(&pkts[0]).len(), 1);
        }
        other => panic!("expected Replace for Multisplit chunk #2, got {other:?}"),
    }
}

#[test]
fn test_discord_media_port_443_routes_to_tcp_discord_media_branch() {
    let mut dm_hosts = HostMatcher::new();
    dm_hosts.insert("discord.media");
    let dm_rm = RuleMatcher {
        include_hosts: dm_hosts,
        exclude_hosts: HostMatcher::new(),
        include_ips: IpMatcher::new(),
        exclude_ips: IpMatcher::new(),
    };
    let mut gen_hosts = HostMatcher::new();
    gen_hosts.insert("discord.com");
    gen_hosts.insert("discord.media");
    let gen_rm = RuleMatcher {
        include_hosts: gen_hosts,
        exclude_hosts: HostMatcher::new(),
        include_ips: IpMatcher::new(),
        exclude_ips: IpMatcher::new(),
    };

    let genome = StrategyGenome {
        id: "dm-443".into(),
        name: "dm-443".into(),
        branches: vec![
            BranchPolicy {
                branch: BranchKind::TcpDiscordMedia,
                enabled: true,
                actions: vec![DesyncAction::Multisplit],
                split_pos: vec![SplitPos::Abs(2)],
                repeats: 1,
                ..Default::default()
            },
            BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                ttl: Some(5),
                repeats: 4,
                ..Default::default()
            },
        ],
    };
    let policy = CompiledPolicy::from_genome_in_memory(&genome, gen_rm.clone(), gen_rm, dm_rm);
    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();

    let tls = build_synthetic_tls_payload("eeu.discord.media");
    let pkt = build_synthetic_ipv4_tcp_packet(
        [192, 168, 0, 10],
        [34, 50, 152, 96],
        51282,
        443,
        10_000,
        20_000,
        TCP_ACK | TCP_PSH,
        128,
        64240,
        &tls,
    );
    match process_packet(&pkt, true, 100, &mut ct, &policy, &mut stats) {
        PacketAction::Replace(pkts) => {
            assert_eq!(
                pkts.len(),
                2,
                "eeu.discord.media:443 must use TcpDiscordMedia Multisplit (2), not TcpGeneral443 Fake (5)"
            );
            assert_eq!(
                ParsedPacket::parse(&pkts[0])
                    .unwrap()
                    .payload(&pkts[0])
                    .len(),
                2
            );
        }
        other => panic!("expected Replace for eeu.discord.media:443, got {other:?}"),
    }
}
