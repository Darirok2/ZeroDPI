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

    vec![
        StrategyGenome {
            id: "zerodpi-builtin-multisplit-badseq".into(),
            name: "ZeroDPI (MultiSplit+BadSeq)".into(),
            branches: vec![
                make_quic(6),
                make_voice(),
                make_media(None),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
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
                    actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 6,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_alt.clone(),
                    badseq_increment: Some(1000),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-hostfake-ts".into(),
            name: "ZeroDPI (HostFake+TS)".into(),
            branches: vec![
                make_quic(8),
                make_voice(),
                make_media(Some(681)),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
                    fooling: vec![FoolingMode::Ts],
                    split_pos: vec![SplitPos::MarkerOffset {
                        marker: "midsld".into(),
                        offset: 0,
                    }],
                    repeats: 5,
                    hostfakesplit_mod: Some("host=www.google.com".into()),
                    fake_payload: tls_google.clone(),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
                    fooling: vec![FoolingMode::Ts],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 5,
                    hostfakesplit_mod: Some("host=mail.ru,altorder=1".into()),
                    fake_payload: tls_alt.clone(),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-tlsrec-shield".into(),
            name: "ZeroDPI (TlsRec+Wssize+RstShield)".into(),
            branches: vec![
                make_quic(6),
                make_voice(),
                make_media(None),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Hostfakesplit,
                        DesyncAction::TlsRecordSplit,
                        DesyncAction::InboundRstShield,
                        DesyncAction::Wssize {
                            window: 1024,
                            scale: 0,
                        },
                    ],
                    fooling: vec![FoolingMode::Ts],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 4,
                    hostfakesplit_mod: Some("host=www.google.com".into()),
                    fake_payload: tls_google.clone(),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![
                        DesyncAction::Hostfakesplit,
                        DesyncAction::TlsRecordSplit,
                        DesyncAction::InboundRstShield,
                        DesyncAction::Wssize {
                            window: 1024,
                            scale: 0,
                        },
                    ],
                    fooling: vec![FoolingMode::Ts],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 4,
                    hostfakesplit_mod: Some("host=mail.ru,altorder=1".into()),
                    fake_payload: tls_alt.clone(),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-multidisorder-seqovl".into(),
            name: "ZeroDPI (MultiDisorder+SeqOvl)".into(),
            branches: vec![
                make_quic(6),
                make_voice(),
                make_media(Some(681)),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Multidisorder],
                    fooling: vec![FoolingMode::BadSeq],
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
                    actions: vec![DesyncAction::Fake, DesyncAction::Multidisorder],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 4,
                    seqovl: Some(568),
                    fake_payload: tls_alt.clone(),
                    ..Default::default()
                },
            ],
        },
        StrategyGenome {
            id: "zerodpi-builtin-lean-fakedsplit".into(),
            name: "ZeroDPI (Lean AutoTTL+FakedSplit)".into(),
            branches: vec![
                make_quic(4),
                make_voice(),
                make_media(None),
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![DesyncAction::Fakedsplit, DesyncAction::InboundRstShield],
                    fooling: vec![FoolingMode::Ts, FoolingMode::Md5Sig],
                    split_pos: vec![SplitPos::Abs(2)],
                    repeats: 2,
                    autottl: Some("2:3-20".into()),
                    fake_payload: tls_google,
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
        if let Some(policy) = parse_branch_tokens(&raw_branch) {
            if seen_kinds.insert(policy.branch) {
                branches.push(policy);
            }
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
    let mut hostlist_domains: Option<String> = None;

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
            "--hostlist-domains" => hostlist_domains = Some(val.to_string()),
            "--ip-id" => {
                policy.ip_id = match val {
                    "zero" => Some(IpIdMode::Zero),
                    "seq" => Some(IpIdMode::Seq),
                    "seqgroup" => Some(IpIdMode::SeqGroup),
                    "rnd" => Some(IpIdMode::Rnd),
                    _ => None,
                };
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
                        _ => None,
                    };
                    if let Some(a) = act
                        && !policy.actions.contains(&a)
                    {
                        policy.actions.push(a);
                    }
                }
            }
            "--dpi-desync-fooling" => {
                for part in val.split(',') {
                    let fm = match part.trim() {
                        "none" => Some(FoolingMode::None),
                        "md5sig" => Some(FoolingMode::Md5Sig),
                        "badseq" => Some(FoolingMode::BadSeq),
                        "badsum" => Some(FoolingMode::BadSum),
                        "datanoack" => Some(FoolingMode::DataNoAck),
                        "ts" => Some(FoolingMode::Ts),
                        "hopbyhop" => Some(FoolingMode::HopByHop),
                        _ => None,
                    };
                    if let Some(f) = fm
                        && !policy.fooling.contains(&f)
                    {
                        policy.fooling.push(f);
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
                if let Ok(t) = val.parse::<u8>() {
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
        hostlist_domains.as_deref(),
    )?;

    policy.branch = branch;
    Some(policy)
}

fn classify_branch(
    filter_tcp: Option<&str>,
    filter_udp: Option<&str>,
    filter_l7: Option<&str>,
    hostlists: &[String],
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
    if filter_tcp.is_some_and(|p| p.contains("443")) {
        return Some(BranchKind::TcpGeneral443);
    }
    if filter_tcp == Some("80") {
        return Some(BranchKind::TcpGeneral80);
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
