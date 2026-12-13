use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use zerodpi_engine::matcher::{HostMatcher, IpMatcher, MatchDecision, RuleMatcher};
use zerodpi_engine::parser::http::parse_http_request;
use zerodpi_engine::parser::quic::parse_quic_initial_sni;
use zerodpi_engine::parser::tls::{
    ClientHelloReassembler, ReasmFeed, parse_tls_client_hello, resolve_tls_marker,
};
use zerodpi_engine::{
    BranchKind, DesyncAction, FoolingMode, SplitPos, builtin_fallback_seeds, import_zapret_seeds,
};

fn build_synthetic_client_hello(sni: &str, padding_ext_len: usize) -> Vec<u8> {
    let mut extensions = Vec::new();

    // SNI extension (0x0000)
    let sni_bytes = sni.as_bytes();
    let list_len = 3 + sni_bytes.len();
    let ext_len = 2 + list_len;
    extensions.extend_from_slice(&0x0000u16.to_be_bytes());
    extensions.extend_from_slice(&(ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(list_len as u16).to_be_bytes());
    extensions.push(0x00); // host_name
    extensions.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(sni_bytes);

    // Optional large padding / Kyber key_share-like extension BEFORE or AFTER SNI
    if padding_ext_len > 0 {
        let mut big_ext = Vec::new();
        big_ext.extend_from_slice(&0x0033u16.to_be_bytes()); // key_share
        big_ext.extend_from_slice(&(padding_ext_len as u16).to_be_bytes());
        big_ext.resize(big_ext.len() + padding_ext_len, 0xAA);
        // Put key_share BEFORE SNI to test scanning large Kyber packets
        big_ext.extend_from_slice(&extensions);
        extensions = big_ext;
    }

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0x11; 32]); // random
    body.push(0x00); // session id len = 0
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
    body.extend_from_slice(&[0x01, 0x00]); // 1 compression method (null)
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let rec_len = hs.len();
    let mut rec = Vec::with_capacity(5 + rec_len);
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(rec_len as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn test_parse_real_tls_clienthello_bins() {
    let Ok(zdir) = std::env::var("ZERODPI_TEST_ZAPRET_DIR") else {
        return;
    };
    let bin_dir = Path::new(&zdir).join("bin");
    if !bin_dir.is_dir() {
        return;
    }
    let expected = [
        ("tls_clienthello_www_google_com.bin", "www.google.com"),
        ("tls_clienthello_4pda_to.bin", "4pda.to"),
        ("tls_clienthello_5ka_ru.bin", "5ka.ru"),
        ("tls_clienthello_max_ru.bin", "www.onetrust.com"),
    ];
    for (file, host) in expected {
        let p = bin_dir.join(file);
        if p.exists() {
            let data = fs::read(&p).expect("read tls bin");
            let info =
                parse_tls_client_hello(&data).unwrap_or_else(|| panic!("failed to parse {file}"));
            assert_eq!(info.sni, host, "file {file}");
            let mid = resolve_tls_marker(&info, "midsld", 0).expect("midsld");
            assert!(mid >= info.sni_offset && mid <= info.sni_offset + info.sni_len);
        }
    }
}

#[test]
fn test_kyber_multipacket_clienthello_reassembly() {
    let pkt = build_synthetic_client_hello("www.youtube.com", 2100);
    assert!(
        pkt.len() > 2000,
        "Kyber-sized ClientHello must exceed 1400B MTU"
    );
    assert!(parse_tls_client_hello(&pkt[..1400]).is_none());

    let mut reasm = ClientHelloReassembler::new();
    assert_eq!(reasm.push_chunk(&pkt[..1400]), ReasmFeed::NeedMore);
    assert_eq!(reasm.push_chunk(&pkt[1400..]), ReasmFeed::Ready);

    let info = reasm.parsed().expect("parsed after reassembly");
    assert_eq!(info.sni, "www.youtube.com");
}

#[test]
fn test_parse_http_request_markers() {
    let req = b"GET /watch?v=123 HTTP/1.1\r\nUser-Agent: test\r\nHost: www.youtube.com:80\r\n\r\n";
    let info = parse_http_request(req).expect("parse http");
    assert_eq!(info.method, "GET");
    assert_eq!(info.host, "www.youtube.com");
    assert_eq!(
        &req[info.sld_offset..info.sld_offset + info.sld_len],
        b"youtube"
    );
    assert!(parse_http_request(b"\x16\x03\x01\x00\x10").is_none());
}

#[test]
fn test_parse_real_quic_initial_bins() {
    let Ok(zdir) = std::env::var("ZERODPI_TEST_ZAPRET_DIR") else {
        return;
    };
    let bin_dir = Path::new(&zdir).join("bin");
    if !bin_dir.is_dir() {
        return;
    }
    let cases = [
        ("quic_initial_www_google_com.bin", "www.google.com"),
        ("quic_initial_4pda_to.bin", "4pda.to"),
        ("quic_initial_5ka_ru.bin", "5ka.ru"),
        ("quic_initial_rutube_ru.bin", "rutube.ru"),
        ("quic_initial_steamcommunity_com.bin", "steamcommunity.com"),
    ];
    let mut checked = 0usize;
    for (file, expected_sni) in cases {
        let p = bin_dir.join(file);
        if p.exists() {
            let data = fs::read(&p).expect("read quic bin");
            let info = parse_quic_initial_sni(&data)
                .unwrap_or_else(|| panic!("failed to decrypt QUIC initial {file}"));
            assert_eq!(
                info.sni.as_deref(),
                Some(expected_sni),
                "unexpected QUIC SNI for {file}"
            );
            checked += 1;
        }
    }
    assert!(checked > 0);
    // Greased/non-RFC QUIC fake payload must safely return None without panicking
    let tencent = bin_dir.join("quic_initial_tencent_com.bin");
    if tencent.exists() {
        let data = fs::read(&tencent).expect("read tencent bin");
        assert!(parse_quic_initial_sni(&data).is_none());
    }
}

#[test]
fn test_parse_truncated_and_malformed_packets_no_panic() {
    let fuzz_inputs: &[&[u8]] = &[
        &[],
        &[0x16],
        &[0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0xff, 0xff, 0xff],
        &[0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 1, 2, 3],
        &[0xff; 64],
    ];
    for inp in fuzz_inputs {
        let _ = parse_tls_client_hello(inp);
        let _ = parse_http_request(inp);
        let _ = parse_quic_initial_sni(inp);
    }
}

#[test]
fn test_host_and_ip_matcher_exclude_priority() {
    let mut inc_h = HostMatcher::new();
    inc_h.insert("^youtube.com");
    inc_h.insert("googlevideo.com");
    inc_h.insert("riotgames.com");

    let mut exc_h = HostMatcher::new();
    exc_h.insert("riotgames.com");
    exc_h.insert("playvalorant.com");

    let mut exc_ip = IpMatcher::new();
    assert!(exc_ip.insert_cidr("26.0.0.0/8"));

    let rm = RuleMatcher {
        include_hosts: inc_h,
        exclude_hosts: exc_h,
        include_ips: IpMatcher::new(),
        exclude_ips: exc_ip,
    };

    assert_eq!(
        rm.evaluate(Some("rr3---sn-test.googlevideo.com"), None),
        MatchDecision::Included
    );
    assert_eq!(
        rm.evaluate(
            Some("auth.riotgames.com"),
            Some(IpAddr::V4(Ipv4Addr::new(104, 18, 0, 1)))
        ),
        MatchDecision::Excluded
    );
    assert_eq!(
        rm.evaluate(
            Some("www.youtube.com"),
            Some(IpAddr::V4(Ipv4Addr::new(26, 10, 20, 30)))
        ),
        MatchDecision::Excluded
    );
    assert_eq!(
        rm.evaluate(Some("example.org"), None),
        MatchDecision::NoMatch
    );
}

#[test]
fn test_import_and_validate_all_22_zapret_bats() {
    let Ok(zdir) = std::env::var("ZERODPI_TEST_ZAPRET_DIR") else {
        return;
    };
    let zapret_dir = Path::new(&zdir);
    if !zapret_dir.is_dir() {
        return;
    }
    let bin_dir = zapret_dir.join("bin");
    let lib = import_zapret_seeds(zapret_dir).expect("import zapret seeds");
    assert!(
        lib.genomes.len() >= 20,
        "expected >=20 bat strategies, got {}",
        lib.genomes.len()
    );
    assert!(
        lib.payloads.len() >= 10,
        "expected >=10 .bin payloads, got {}",
        lib.payloads.len()
    );

    for g in &lib.genomes {
        let v = g.validate(Some(&bin_dir));
        assert!(
            v.is_ok(),
            "strategy {} failed validation: {:?}",
            g.name,
            v.err()
        );
        assert_eq!(g.canonical_hash().len(), 64);
        assert!(
            g.branches
                .iter()
                .any(|b| b.branch == BranchKind::TcpGeneral443)
        );
    }
}

#[test]
fn test_import_seeds_fallback_without_bats() {
    let dir = std::env::temp_dir().join("zerodpi_empty_seeds_test");
    let _ = std::fs::remove_dir_all(&dir);
    let lib = import_zapret_seeds(&dir).expect("fallback seeds must not fail on missing dir");
    assert!(
        lib.genomes.len() >= 5,
        "expected >=5 builtin fallback seeds"
    );
    for g in &lib.genomes {
        assert!(g.validate(None).is_ok(), "builtin seed {} invalid", g.name);
        assert!(
            g.branches
                .iter()
                .any(|b| b.branch == BranchKind::TcpGeneral443)
        );
    }
}

#[test]
fn test_parse_winws2_bat_strategy() {
    let dir = std::env::temp_dir().join("zerodpi_winws2_bat_test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bat = r#"@echo off
start "zapret2" /min "%~dp0bin\winws2.exe" --filter-tcp=443 --hostlist="%~dp0lists\list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-split-pos=1 --dpi-desync-fooling=badseq --dpi-desync-repeats=4
"#;
    std::fs::write(dir.join("general (W2).bat"), bat).unwrap();
    let lib = import_zapret_seeds(&dir).expect("parse winws2.exe bat");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(lib.genomes.len(), 1);
    assert_eq!(lib.genomes[0].name, "general (W2)");
    assert!(lib.genomes[0].validate(None).is_ok());
}

#[test]
fn test_parse_winws2_lua_desync_and_wssize_cutoff() {
    let dir = std::env::temp_dir().join("zerodpi_winws2_lua_desync_test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bat = r#"@echo off
start "zapret2" /min "%~dp0bin\winws2.exe" ^
--filter-tcp=443 --hostlist="%~dp0lists\list-google.txt" --lua-desync=fake:blob=fake_default_tls:ip_autottl=2:3-20:repeats=4:tcp_md5 --lua-desync=multisplit:pos=1,midsld:seqovl=681 --wssize=1:6 --wssize-cutoff=n4 ^
--new ^
--filter-tcp=443 --hostlist="%~dp0lists\list-general.txt" --lua-desync=tlsrec --lua-desync=hostfakesplit:host=www.google.com:altorder=1:badsum:tcp_seq=1000 --lua-desync=wssize:wsize=2:scale=5:cutoff=n6 ^
--new ^
--filter-tcp=80 --lua-desync=fakeddisorder:pos=method+2:tcp_ts
"#;
    std::fs::write(dir.join("winws2_lua.bat"), bat).unwrap();
    let lib = import_zapret_seeds(&dir).expect("parse winws2 lua-desync bat");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(lib.genomes.len(), 1);
    let g = &lib.genomes[0];
    assert!(
        g.validate(None).is_ok(),
        "validation failed: {:?}",
        g.validate(None).err()
    );
    assert_eq!(g.branches.len(), 3);

    let google = g
        .branches
        .iter()
        .find(|b| b.branch == BranchKind::TcpGoogle)
        .expect("TcpGoogle branch");
    assert!(google.actions.contains(&DesyncAction::Fake));
    assert!(google.actions.contains(&DesyncAction::Multisplit));
    assert!(google.actions.contains(&DesyncAction::YoutubeWs {
        window: 1,
        scale: 6,
        cutoff_pkts: 4,
    }));
    assert_eq!(google.autottl.as_deref(), Some("2:3-20"));
    assert_eq!(google.repeats, 4);
    assert_eq!(google.seqovl, Some(681));
    assert!(google.fooling.contains(&FoolingMode::Md5Sig));
    assert_eq!(
        google.split_pos,
        vec![
            SplitPos::Abs(1),
            SplitPos::MarkerOffset {
                marker: "midsld".into(),
                offset: 0
            }
        ]
    );

    let gen443 = g
        .branches
        .iter()
        .find(|b| b.branch == BranchKind::TcpGeneral443)
        .expect("TcpGeneral443 branch");
    assert!(gen443.actions.contains(&DesyncAction::TlsRecordSplit));
    assert!(gen443.actions.contains(&DesyncAction::Hostfakesplit));
    assert!(gen443.actions.contains(&DesyncAction::YoutubeWs {
        window: 2,
        scale: 5,
        cutoff_pkts: 6,
    }));
    assert!(gen443.fooling.contains(&FoolingMode::BadSum));
    assert!(gen443.fooling.contains(&FoolingMode::BadSeq));
    assert_eq!(gen443.badseq_increment, Some(1000));
    assert_eq!(
        gen443.hostfakesplit_mod.as_deref(),
        Some("host=www.google.com,altorder=1")
    );

    let gen80 = g
        .branches
        .iter()
        .find(|b| b.branch == BranchKind::TcpGeneral80)
        .expect("TcpGeneral80 branch");
    assert!(gen80.actions.contains(&DesyncAction::Fakeddisorder));
    assert!(gen80.fooling.contains(&FoolingMode::Ts));
}

#[test]
fn test_builtin_fallback_seeds_count_and_validation() {
    let seeds = builtin_fallback_seeds(&[]);
    assert!(
        seeds.len() >= 6,
        "expected >= 6 builtin fallback seeds, got {}",
        seeds.len()
    );
    let mut ids = std::collections::HashSet::new();
    let mut has_yt_ws_anti16kb = false;
    for g in &seeds {
        assert!(
            g.validate(None).is_ok(),
            "builtin seed {} failed validate(None): {:?}",
            g.id,
            g.validate(None).err()
        );
        assert!(ids.insert(g.id.clone()), "duplicate seed id {}", g.id);
        assert!(
            g.branches
                .iter()
                .any(|b| b.branch == BranchKind::TcpGeneral443)
        );
        if g.id.contains("youtube-ws-anti16kb") {
            let google = g
                .branches
                .iter()
                .find(|b| b.branch == BranchKind::TcpGoogle)
                .expect("TcpGoogle in youtube-ws-anti16kb");
            let has_yt = google
                .actions
                .iter()
                .any(|a| matches!(a, DesyncAction::YoutubeWs { .. }));
            let has_anti16 = google
                .actions
                .iter()
                .any(|a| matches!(a, DesyncAction::StreamThrottleBypass { .. }));
            assert!(has_yt && has_anti16);
            has_yt_ws_anti16kb = true;
        }
        assert!(
            g.branches
                .iter()
                .any(|b| b.branch == BranchKind::TcpCloudflare),
            "builtin seed {} missing TcpCloudflare branch",
            g.id
        );
    }
    assert!(has_yt_ws_anti16kb);

    let cf_json = serde_json::to_string(&BranchKind::TcpCloudflare).unwrap();
    assert_eq!(cf_json, "\"tcp_cloudflare\"");
}

#[test]
fn test_import_zapret_bat_maps_cloudflare_ipset_and_hostlist() {
    let dir = std::env::temp_dir().join("zerodpi_cf_bat_test");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let bat = r#"@echo off
start "zapret" /min "%~dp0bin\winws.exe" ^
--filter-tcp=443 --ipset="%~dp0lists\ipset-cloudflare.txt" --dpi-desync=fake,multisplit --dpi-desync-fooling=badseq,hopbyhop --dpi-desync-autottl=2:3-20 ^
--new ^
--filter-tcp=443 --hostlist="%~dp0lists\list-general.txt" --dpi-desync=fake,multisplit --dpi-desync-fooling=badseq --dpi-desync-repeats=4
"#;
    std::fs::write(dir.join("cf_split.bat"), bat).unwrap();
    let lib = import_zapret_seeds(&dir).expect("import cf bat");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(lib.genomes.len(), 1);
    let g = &lib.genomes[0];
    assert!(g.validate(None).is_ok());
    let cf = g
        .branches
        .iter()
        .find(|b| b.branch == BranchKind::TcpCloudflare)
        .expect("TcpCloudflare branch");
    assert!(cf.fooling.contains(&FoolingMode::HopByHop));
    assert_eq!(cf.autottl.as_deref(), Some("2:3-20"));
    assert!(
        g.branches
            .iter()
            .any(|b| b.branch == BranchKind::TcpGeneral443)
    );
}
