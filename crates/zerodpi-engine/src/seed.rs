//! Read-only importer converting all existing zapret `.bat` strategies and `.bin` fake
//! payloads into typed [`StrategyGenome`] instances (seed population).
//!
//! Safety invariant: any branch referencing `%GameFilterTCP%`, `%GameFilterUDP%`, or port `12`
//! is NEVER imported as an active gaming-port rule.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use crate::genome::{
    BranchKind, BranchPolicy, DesyncAction, FoolingMode, IpIdMode, SplitPos, StrategyGenome,
};

#[derive(Debug, Clone)]
pub struct SeedLibrary {
    pub genomes: Vec<StrategyGenome>,
    pub payloads: Vec<String>,
    pub skipped_files: Vec<String>,
}

pub fn import_zapret_seeds(zapret_dir: &Path) -> Result<SeedLibrary> {
    let mut payloads = Vec::new();
    if zapret_dir.is_dir() {
        let bin_dir = zapret_dir.join("bin");
        if bin_dir.is_dir()
            && let Ok(entries) = fs::read_dir(&bin_dir)
        {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("bin"))
                    && let Some(name) = path.file_name().and_then(|n| n.to_str())
                {
                    payloads.push(name.to_string());
                }
            }
            payloads.sort();
        }
    }

    let mut bat_files = Vec::new();
    if zapret_dir.is_dir()
        && let Ok(entries) = fs::read_dir(zapret_dir)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("bat"))
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
            {
                if name.to_ascii_lowercase().starts_with("service") {
                    continue;
                }
                bat_files.push(path);
            }
        }
        bat_files.sort();
    }

    let mut genomes = Vec::new();
    let mut skipped_files = Vec::new();

    for path in bat_files {
        let file_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown")
            .to_string();
        match parse_bat_file(&path, &file_name) {
            Ok(Some(g)) => genomes.push(g),
            Ok(None) => skipped_files.push(file_name),
            Err(_) => skipped_files.push(file_name),
        }
    }

    if genomes.is_empty() {
        genomes = builtin_fallback_seeds(&payloads);
    }

    Ok(SeedLibrary {
        genomes,
        payloads,
        skipped_files,
    })
}

fn find_payload_pref(payloads: &[String], candidates: &[&str]) -> Option<String> {
    for cand in candidates {
        if let Some(found) = payloads.iter().find(|p| p.eq_ignore_ascii_case(cand)) {
            return Some(found.clone());
        }
    }
    None
}

pub fn builtin_fallback_seeds(payloads: &[String]) -> Vec<StrategyGenome> {
    let quic_bin = find_payload_pref(
        payloads,
        &[
            "quic_initial_www_google_com.bin",
            "quic_initial_rutube_ru.bin",
        ],
    );
    let tls_google = find_payload_pref(
        payloads,
        &[
            "tls_clienthello_www_google_com.bin",
            "tls_clienthello_max_ru.bin",
        ],
    );
    let tls_alt = find_payload_pref(
        payloads,
        &[
            "tls_clienthello_sochi_park.bin",
            "tls_clienthello_4pda_to.bin",
            "tls_clienthello_www_google_com.bin",
        ],
    );
    let discord_udp = find_payload_pref(payloads, &["ACTIVE_DISCORD_UDP.bin", "stun2.bin"]);

    let make_quic = |repeats: u8| BranchPolicy {
        branch: BranchKind::UdpQuic,
        enabled: true,
        actions: vec![DesyncAction::Fake],
        repeats,
        fake_payload: quic_bin.clone(),
        ..Default::default()
    };

    let make_voice = || BranchPolicy {
        branch: BranchKind::UdpDiscordVoice,
        enabled: true,
        actions: vec![DesyncAction::Fake],
        repeats: 4,
        fake_payload: discord_udp.clone(),
        ..Default::default()
    };

    let make_media = |seqovl: Option<u16>| BranchPolicy {
        branch: BranchKind::TcpDiscordMedia,
        enabled: true,
        actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
        fooling: vec![FoolingMode::BadSeq],
        split_pos: vec![SplitPos::Abs(1)],
        repeats: 2,
        autottl: Some("2:3-20".into()),
        seqovl,
        fake_payload: tls_alt.clone(),
        badseq_increment: Some(1000),
        ..Default::default()
    };

    let make_cloudflare = |seqovl: Option<u16>| BranchPolicy {
        branch: BranchKind::TcpCloudflare,
        enabled: true,
        actions: vec![
            DesyncAction::Fake,
            DesyncAction::Multisplit,
            DesyncAction::InboundRstShield,
        ],
        fooling: vec![FoolingMode::BadSeq, FoolingMode::HopByHop],
        split_pos: vec![
            SplitPos::Abs(1),
            SplitPos::MarkerOffset {
                marker: "midsld".into(),
                offset: 0,
            },
        ],
        repeats: 4,
        autottl: Some("2:3-20".into()),
        seqovl,
        fake_payload: tls_alt.clone(),
        badseq_increment: Some(1000),
        ..Default::default()
    };

    vec![
        StrategyGenome {
            id: "zerodpi-builtin-general-alt".into(),
            name: "ZeroDPI (General Alt)".into(),
            branches: vec![
                make_quic(6),
                make_voice(),
                make_media(None),
                make_cloudflare(None),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multisplit,
                        DesyncAction::InboundRstShield,
                    ],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 6,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_google.clone(),
                    badseq_increment: Some(1000),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multisplit,
                        DesyncAction::InboundRstShield,
                    ],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 6,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_alt.clone(),
                    badseq_increment: Some(1000),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral80,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::MarkerOffset {
                        marker: "method".into(),
                        offset: 2,
                    }],
                    repeats: 4,
                    autottl: Some("2:3-20".into()),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-multisplit-sni".into(),
            name: "ZeroDPI (MultiSplit SNI)".into(),
            branches: vec![
                make_quic(6),
                make_voice(),
                make_media(Some(681)),
                make_cloudflare(Some(568)),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multisplit,
                        DesyncAction::InboundRstShield,
                    ],
                    fooling: vec![FoolingMode::BadSeq, FoolingMode::Md5Sig],
                    split_pos: vec![
                        SplitPos::Abs(1),
                        SplitPos::MarkerOffset {
                            marker: "sniext".into(),
                            offset: 1,
                        },
                    ],
                    repeats: 4,
                    seqovl: Some(681),
                    fake_payload: tls_google.clone(),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multisplit,
                        DesyncAction::InboundRstShield,
                    ],
                    fooling: vec![FoolingMode::BadSeq, FoolingMode::Md5Sig],
                    split_pos: vec![
                        SplitPos::Abs(1),
                        SplitPos::MarkerOffset {
                            marker: "midsld".into(),
                            offset: 0,
                        },
                    ],
                    repeats: 4,
                    seqovl: Some(568),
                    fake_payload: tls_alt.clone(),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-fakedsplit-autottl".into(),
            name: "ZeroDPI (FakedSplit AutoTTL)".into(),
            branches: vec![
                make_quic(4),
                make_voice(),
                make_media(None),
                make_cloudflare(None),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![DesyncAction::Fakedsplit, DesyncAction::InboundRstShield],
                    fooling: vec![FoolingMode::Ts, FoolingMode::Md5Sig],
                    split_pos: vec![SplitPos::Abs(2)],
                    repeats: 2,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_google.clone(),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![DesyncAction::Fakedsplit, DesyncAction::InboundRstShield],
                    fooling: vec![FoolingMode::Ts, FoolingMode::Md5Sig],
                    split_pos: vec![SplitPos::Abs(2)],
                    repeats: 2,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_alt.clone(),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-youtube-ws-anti16kb".into(),
            name: "ZeroDPI (YouTube WS + Anti-16KB)".into(),
            branches: vec![
                make_quic(6),
                make_voice(),
                make_media(None),
                make_cloudflare(None),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multisplit,
                        DesyncAction::TlsRecordSplit,
                        DesyncAction::InboundRstShield,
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
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::MarkerOffset {
                        marker: "midsld".into(),
                        offset: 0,
                    }],
                    repeats: 4,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_google.clone(),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multisplit,
                        DesyncAction::InboundRstShield,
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
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 4,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_alt.clone(),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-hostfakesplit-badseq".into(),
            name: "ZeroDPI (HostFakeSplit BadSeq)".into(),
            branches: vec![
                make_quic(8),
                make_voice(),
                make_media(Some(681)),
                make_cloudflare(None),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::MarkerOffset {
                        marker: "midsld".into(),
                        offset: 0,
                    }],
                    repeats: 5,
                    badseq_increment: Some(1000),
                    hostfakesplit_mod: Some("host=www.google.com".into()),
                    fake_payload: tls_google.clone(),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 5,
                    badseq_increment: Some(1000),
                    hostfakesplit_mod: Some("host=mail.ru,altorder=1".into()),
                    fake_payload: tls_alt.clone(),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-tlsrec-disorder".into(),
            name: "ZeroDPI (TlsRec+MultiDisorder)".into(),
            branches: vec![
                make_quic(6),
                make_voice(),
                make_media(Some(681)),
                make_cloudflare(Some(568)),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multidisorder,
                        DesyncAction::TlsRecordSplit,
                        DesyncAction::InboundRstShield,
                    ],
                    fooling: vec![FoolingMode::Ts],
                    split_pos: vec![
                        SplitPos::Abs(1),
                        SplitPos::MarkerOffset {
                            marker: "midsld".into(),
                            offset: 0,
                        },
                    ],
                    repeats: 4,
                    seqovl: Some(681),
                    fake_payload: tls_google,
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Fake,
                        DesyncAction::Multidisorder,
                        DesyncAction::TlsRecordSplit,
                        DesyncAction::InboundRstShield,
                    ],
                    fooling: vec![FoolingMode::Ts],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 4,
                    seqovl: Some(568),
                    fake_payload: tls_alt,
                    ..Default::default()
                },
            ],
        },
    ]
}

fn parse_bat_file(path: &Path, name: &str) -> Result<Option<StrategyGenome>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read bat {}", path.display()))?;

    // Join `^` Windows batch line continuations
    let joined = raw.replace("^\r\n", " ").replace("^\n", " ");
    let lowered = joined.to_ascii_lowercase();
    let idx = if let Some(p) = lowered.find("winws2.exe") {
        p + "winws2.exe".len()
    } else if let Some(p) = lowered.find("winws.exe") {
        p + "winws.exe".len()
    } else {
        return Ok(None);
    };
    let mut args_str = &joined[idx..];
    if let Some(rest) = args_str.strip_prefix('"') {
        args_str = rest;
    }
    let tokens = tokenize_args(args_str);

    let mut branches = Vec::new();
    let mut seen_kinds = HashSet::new();

    for raw_branch in args_str_split_new(&tokens) {
        if let Some(policy) = parse_branch_tokens(&raw_branch)
            && seen_kinds.insert(policy.branch)
        {
            branches.push(policy);
        }
    }

    if branches.is_empty() {
        return Ok(None);
    }

    let id = slugify(name);
    Ok(Some(StrategyGenome {
        id,
        name: name.to_string(),
        branches,
    }))
}

fn tokenize_args(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;

    for ch in input.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            '^' => {
                // Batch escape character (e.g. ^!)
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn args_str_split_new(tokens: &[String]) -> Vec<Vec<String>> {
    let mut groups = Vec::new();
    let mut current = Vec::new();
    for tok in tokens {
        if tok == "--new" {
            if !current.is_empty() {
                groups.push(std::mem::take(&mut current));
            }
        } else {
            current.push(tok.clone());
        }
    }
    if !current.is_empty() {
        groups.push(current);
    }
    groups
}

fn parse_branch_tokens(tokens: &[String]) -> Option<BranchPolicy> {
    let mut filter_tcp: Option<String> = None;
    let mut filter_udp: Option<String> = None;
    let mut filter_l7: Option<String> = None;
    let mut hostlists: Vec<String> = Vec::new();
    let mut ipsets: Vec<String> = Vec::new();
    let mut hostlist_domains: Option<String> = None;
    let mut wssize_opts: Option<(u16, u8)> = None;
    let mut wssize_cutoff: Option<u8> = None;

    let mut policy = BranchPolicy {
        enabled: true,
        repeats: 1,
        ..Default::default()
    };

    for tok in tokens {
        let Some((flag, val)) = tok.split_once('=') else {
            continue;
        };
        match flag {
            "--filter-tcp" => filter_tcp = Some(val.to_string()),
            "--filter-udp" => filter_udp = Some(val.to_string()),
            "--filter-l7" => filter_l7 = Some(val.to_string()),
            "--hostlist" => hostlists.push(val.to_string()),
            "--ipset" => ipsets.push(val.to_string()),
            "--hostlist-domains" => hostlist_domains = Some(val.to_string()),
            "--ip-id" => {
                policy.ip_id = parse_ip_id_mode(val);
            }
            "--dpi-desync" => {
                for part in val.split(',') {
                    let act = match part.trim() {
                        "fake" => Some(DesyncAction::Fake),
                        "multisplit" => Some(DesyncAction::Multisplit),
                        "multidisorder" => Some(DesyncAction::Multidisorder),
                        "fakedsplit" => Some(DesyncAction::Fakedsplit),
                        "fakeddisorder" => Some(DesyncAction::Fakeddisorder),
                        "hostfakesplit" => Some(DesyncAction::Hostfakesplit),
                        "syndata" => Some(DesyncAction::Syndata),
                        "tlsrec" => Some(DesyncAction::TlsRecordSplit),
                        _ => None,
                    };
                    if let Some(a) = act {
                        push_action_unique(&mut policy, a);
                    }
                }
            }
            "--lua-desync" => {
                parse_lua_desync_directive(val, &mut policy);
            }
            "--wssize" => {
                wssize_opts = parse_wssize_spec(val);
            }
            "--wssize-cutoff" => {
                wssize_cutoff = parse_cutoff_u8(val);
            }
            "--dpi-desync-fooling" => {
                for part in val.split(',') {
                    if let Some(f) = parse_fooling_mode(part.trim()) {
                        push_fooling_unique(&mut policy, f);
                    }
                }
            }
            "--dpi-desync-split-pos" => {
                for part in val.split(',') {
                    if let Some(sp) = parse_split_pos(part.trim()) {
                        policy.split_pos.push(sp);
                    }
                }
            }
            "--dpi-desync-repeats" => {
                if let Ok(r) = val.parse::<u8>() {
                    policy.repeats = r.clamp(1, 20);
                }
            }
            "--dpi-desync-ttl" => {
                if let Ok(t) = val.parse::<u8>()
                    && t >= 1
                {
                    policy.ttl = Some(t);
                }
            }
            "--dpi-desync-autottl" => {
                policy.autottl = Some(val.to_string());
            }
            "--dpi-desync-split-seqovl" => {
                if let Ok(ovl) = val.parse::<u16>() {
                    policy.seqovl = Some(ovl);
                }
            }
            "--dpi-desync-split-seqovl-pattern" => {
                policy.seqovl_pattern = Some(extract_bin_basename(val));
            }
            "--dpi-desync-fake-tls" | "--dpi-desync-fake-quic" | "--dpi-desync-fake-discord" => {
                let cleaned = extract_bin_basename(val);
                if policy.fake_payload.is_none() || is_bin_name(&cleaned) {
                    policy.fake_payload = Some(cleaned);
                }
            }
            "--dpi-desync-fake-tls-mod" => {
                policy.fake_tls_mod = Some(val.to_string());
            }
            "--dpi-desync-hostfakesplit-mod" => {
                policy.hostfakesplit_mod = Some(val.to_string());
            }
            "--dpi-desync-cutoff" => {
                policy.cutoff = Some(val.to_string());
            }
            "--dpi-desync-badseq-increment" => {
                if let Ok(inc) = val.parse::<i64>() {
                    policy.badseq_increment = Some(inc);
                }
            }
            _ => {}
        }
    }

    if let Some((win, scale)) = wssize_opts {
        let act = if let Some(cutoff_pkts) = wssize_cutoff {
            DesyncAction::YoutubeWs {
                window: win.max(1),
                scale: scale.min(14),
                cutoff_pkts: cutoff_pkts.clamp(1, 64),
            }
        } else {
            DesyncAction::Wssize { window: win, scale }
        };
        push_action_unique(&mut policy, act);
    }

    if policy.actions.is_empty() {
        return None;
    }

    // Hard safety: never import GameFilter branches!
    if filter_tcp
        .as_deref()
        .is_some_and(|s| s.contains("GameFilter") || s == "12")
        || filter_udp
            .as_deref()
            .is_some_and(|s| s.contains("GameFilter") || s == "12")
    {
        return None;
    }

    let branch = classify_branch(
        filter_tcp.as_deref(),
        filter_udp.as_deref(),
        filter_l7.as_deref(),
        &hostlists,
        &ipsets,
        hostlist_domains.as_deref(),
    )?;

    policy.branch = branch;
    Some(policy)
}

fn push_action_unique(policy: &mut BranchPolicy, act: DesyncAction) {
    if !policy.actions.contains(&act) {
        policy.actions.push(act);
    }
}

fn push_fooling_unique(policy: &mut BranchPolicy, fm: FoolingMode) {
    if !policy.fooling.contains(&fm) {
        policy.fooling.push(fm);
    }
}

fn parse_ip_id_mode(val: &str) -> Option<IpIdMode> {
    match val {
        "zero" => Some(IpIdMode::Zero),
        "seq" => Some(IpIdMode::Seq),
        "seqgroup" => Some(IpIdMode::SeqGroup),
        "rnd" => Some(IpIdMode::Rnd),
        _ => None,
    }
}

fn parse_fooling_mode(val: &str) -> Option<FoolingMode> {
    match val {
        "none" => Some(FoolingMode::None),
        "md5sig" => Some(FoolingMode::Md5Sig),
        "badseq" => Some(FoolingMode::BadSeq),
        "badsum" => Some(FoolingMode::BadSum),
        "datanoack" => Some(FoolingMode::DataNoAck),
        "ts" => Some(FoolingMode::Ts),
        "hopbyhop" => Some(FoolingMode::HopByHop),
        _ => None,
    }
}

fn parse_wssize_spec(val: &str) -> Option<(u16, u8)> {
    let trimmed = val.trim();
    if let Some((w_str, s_str)) = trimmed.split_once(':') {
        let win = w_str.trim().parse::<u16>().ok()?;
        let scale = s_str.trim().parse::<u8>().ok()?;
        Some((win, scale))
    } else {
        let win = trimmed.parse::<u16>().ok()?;
        Some((win, 0))
    }
}

fn parse_cutoff_u8(val: &str) -> Option<u8> {
    let digits = val.trim().trim_start_matches(|c: char| !c.is_ascii_digit());
    digits.parse::<u8>().ok()
}

fn split_lua_desync_args(rest: &str) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    for part in rest.split(':') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if !p.contains('=')
            && let Some(prev) = args.last_mut()
            && prev.starts_with("ip_autottl=")
            && p.contains('-')
            && p.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        {
            prev.push(':');
            prev.push_str(p);
            continue;
        }
        args.push(p.to_string());
    }
    args
}

fn parse_lua_desync_directive(val: &str, policy: &mut BranchPolicy) {
    let (func_raw, rest) = match val.split_once(':') {
        Some((f, r)) => (f, r),
        None => (val, ""),
    };
    let func = func_raw.trim().to_ascii_lowercase();
    let args = split_lua_desync_args(rest);

    if func == "wssize" {
        let mut wsize: Option<u16> = None;
        let mut scale: Option<u8> = None;
        let mut cutoff: Option<u8> = None;
        for arg in &args {
            if let Some((k, v)) = arg.split_once('=') {
                match k.trim() {
                    "wsize" | "window" => {
                        if let Ok(w) = v.trim().parse::<u16>() {
                            wsize = Some(w);
                        }
                    }
                    "scale" | "wscale" => {
                        if let Ok(s) = v.trim().parse::<u8>() {
                            scale = Some(s);
                        }
                    }
                    "cutoff" => {
                        cutoff = parse_cutoff_u8(v);
                    }
                    _ => {}
                }
            }
        }
        let act = if let Some(cutoff_pkts) = cutoff {
            DesyncAction::YoutubeWs {
                window: wsize.unwrap_or(1).max(1),
                scale: scale.unwrap_or(6).min(14),
                cutoff_pkts: cutoff_pkts.clamp(1, 64),
            }
        } else {
            DesyncAction::Wssize {
                window: wsize.unwrap_or(1),
                scale: scale.unwrap_or(0),
            }
        };
        push_action_unique(policy, act);
        return;
    }

    let action = match func.as_str() {
        "fake" => Some(DesyncAction::Fake),
        "multisplit" | "split2" => Some(DesyncAction::Multisplit),
        "multidisorder" | "disorder2" => Some(DesyncAction::Multidisorder),
        "fakedsplit" => Some(DesyncAction::Fakedsplit),
        "fakeddisorder" => Some(DesyncAction::Fakeddisorder),
        "hostfakesplit" => Some(DesyncAction::Hostfakesplit),
        "tlsrec" => Some(DesyncAction::TlsRecordSplit),
        "syndata" => Some(DesyncAction::Syndata),
        _ => None,
    };
    let Some(act) = action else {
        return;
    };
    push_action_unique(policy, act);

    let mut hostfake_parts: Vec<String> = Vec::new();
    for arg in &args {
        if let Some((k, v)) = arg.split_once('=') {
            let key = k.trim();
            let v = v.trim();
            match key {
                "ip_ttl" | "ttl" => {
                    if let Ok(t) = v.parse::<u8>()
                        && t >= 1
                    {
                        policy.ttl = Some(t);
                    }
                }
                "ip_autottl" | "autottl" => {
                    let normalized = if !v.contains(':') && v.contains(',') {
                        v.replacen(',', ":", 1)
                    } else {
                        v.to_string()
                    };
                    policy.autottl = Some(normalized);
                }
                "repeats" => {
                    if let Ok(r) = v.parse::<u8>() {
                        policy.repeats = r.clamp(1, 20);
                    }
                }
                "blob" => {
                    let cleaned = extract_bin_basename(v);
                    if (cleaned.starts_with("0x")
                        || cleaned.starts_with("0X")
                        || is_bin_name(&cleaned))
                        && (policy.fake_payload.is_none() || is_bin_name(&cleaned))
                    {
                        policy.fake_payload = Some(cleaned);
                    }
                }
                "pos" | "midhost" => {
                    for part in v.split(',') {
                        if let Some(sp) = parse_split_pos(part.trim()) {
                            policy.split_pos.push(sp);
                        }
                    }
                }
                "seqovl" => {
                    if let Ok(ovl) = v.parse::<u16>() {
                        policy.seqovl = Some(ovl);
                    }
                }
                "seqovl_pattern" => {
                    let cleaned = extract_bin_basename(v);
                    if cleaned.starts_with("0x")
                        || cleaned.starts_with("0X")
                        || is_bin_name(&cleaned)
                    {
                        policy.seqovl_pattern = Some(cleaned);
                    }
                }
                "tcp_md5" => {
                    if v != "0" {
                        push_fooling_unique(policy, FoolingMode::Md5Sig);
                    }
                }
                "badsum" => {
                    if v != "0" {
                        push_fooling_unique(policy, FoolingMode::BadSum);
                    }
                }
                "tcp_seq" => {
                    push_fooling_unique(policy, FoolingMode::BadSeq);
                    if let Ok(inc) = v.parse::<i64>() {
                        policy.badseq_increment = Some(inc);
                    }
                }
                "tcp_ts" => {
                    push_fooling_unique(policy, FoolingMode::Ts);
                }
                "tcp_flags_unset" => {
                    if v.eq_ignore_ascii_case("ack") {
                        push_fooling_unique(policy, FoolingMode::DataNoAck);
                    }
                }
                "fooling" => {
                    for part in v.split(',') {
                        if let Some(f) = parse_fooling_mode(part.trim()) {
                            push_fooling_unique(policy, f);
                        }
                    }
                }
                "ip_id" => {
                    policy.ip_id = parse_ip_id_mode(v);
                }
                "tls_mod" => {
                    policy.fake_tls_mod = Some(v.to_string());
                }
                "host" | "altorder" => {
                    hostfake_parts.push(format!("{key}={v}"));
                }
                _ => {}
            }
        } else {
            match arg.as_str() {
                "tcp_md5" => push_fooling_unique(policy, FoolingMode::Md5Sig),
                "badsum" => push_fooling_unique(policy, FoolingMode::BadSum),
                "tcp_seq" => push_fooling_unique(policy, FoolingMode::BadSeq),
                "tcp_ts" => push_fooling_unique(policy, FoolingMode::Ts),
                "datanoack" => push_fooling_unique(policy, FoolingMode::DataNoAck),
                _ => {}
            }
        }
    }

    if !hostfake_parts.is_empty() {
        let joined = hostfake_parts.join(",");
        match policy.hostfakesplit_mod {
            Some(ref mut existing) => {
                existing.push(',');
                existing.push_str(&joined);
            }
            None => policy.hostfakesplit_mod = Some(joined),
        }
    }
}

fn classify_branch(
    filter_tcp: Option<&str>,
    filter_udp: Option<&str>,
    filter_l7: Option<&str>,
    hostlists: &[String],
    ipsets: &[String],
    hostlist_domains: Option<&str>,
) -> Option<BranchKind> {
    if filter_udp == Some("443") || filter_l7.is_some_and(|l| l.contains("quic")) {
        return Some(BranchKind::UdpQuic);
    }
    if filter_udp.is_some_and(|u| u.contains("19294") || u.contains("50000"))
        || filter_l7.is_some_and(|l| l.contains("discord"))
    {
        return Some(BranchKind::UdpDiscordVoice);
    }
    if hostlist_domains.is_some_and(|d| d.contains("discord.media"))
        || (filter_tcp.is_some_and(|p| p.contains("2053"))
            && !filter_tcp.is_some_and(|p| p.contains("80,443")))
    {
        return Some(BranchKind::TcpDiscordMedia);
    }
    if hostlists.iter().any(|h| h.contains("list-google.txt")) {
        return Some(BranchKind::TcpGoogle);
    }
    let has_general_list = hostlists
        .iter()
        .any(|h| h.to_ascii_lowercase().contains("list-general"))
        || ipsets
            .iter()
            .any(|ip| ip.to_ascii_lowercase().contains("ipset-all"));
    let is_cloudflare = !has_general_list
        && (hostlists
            .iter()
            .any(|h| h.to_ascii_lowercase().contains("cloudflare"))
            || ipsets
                .iter()
                .any(|ip| ip.to_ascii_lowercase().contains("cloudflare"))
            || hostlist_domains.is_some_and(|d| d.to_ascii_lowercase().contains("cloudflare")));
    if is_cloudflare
        && filter_tcp != Some("80")
        && (filter_tcp.is_some_and(|p| p.contains("443"))
            || filter_l7.is_some_and(|l| l.contains("tls")))
    {
        return Some(BranchKind::TcpCloudflare);
    }
    if filter_tcp.is_some_and(|p| p.contains("443")) {
        return Some(BranchKind::TcpGeneral443);
    }
    if filter_tcp == Some("80") {
        return Some(BranchKind::TcpGeneral80);
    }
    if filter_l7.is_some_and(|l| l.contains("tls")) {
        return Some(BranchKind::TcpGeneral443);
    }
    None
}

fn parse_split_pos(raw: &str) -> Option<SplitPos> {
    if raw.is_empty() {
        return None;
    }
    if let Ok(n) = raw.parse::<i32>() {
        return Some(SplitPos::Abs(n));
    }
    if let Some((marker, rest)) = raw.split_once('+') {
        let offset = rest.parse::<i32>().ok()?;
        return Some(SplitPos::MarkerOffset {
            marker: marker.to_string(),
            offset,
        });
    }
    if let Some((marker, rest)) = raw.split_once('-')
        && !marker.is_empty()
    {
        let offset = rest.parse::<i32>().ok()?;
        return Some(SplitPos::MarkerOffset {
            marker: marker.to_string(),
            offset: -offset,
        });
    }
    Some(SplitPos::MarkerOffset {
        marker: raw.to_string(),
        offset: 0,
    })
}

fn extract_bin_basename(val: &str) -> String {
    let cleaned = val.trim_matches('"').replace("%BIN%", "");
    if let Some((_, tail)) = cleaned.rsplit_once(['\\', '/']) {
        tail.to_string()
    } else {
        cleaned
    }
}

fn is_bin_name(s: &str) -> bool {
    s.ends_with(".bin")
}

fn slugify(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    out.trim_end_matches('-').to_string()
}
