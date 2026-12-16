//! Geneva-style Genetic Algorithm engine for evolving DPI bypass strategies.
//!
//! Operates on typed [`StrategyGenome`] branches (`UdpQuic`, `UdpDiscordVoice`,
//! `TcpDiscordMedia`, `TcpGoogle`, `TcpGeneral443`, `TcpGeneral80`), caches results
//! in [`CacheStore`] by `(canonical_hash, isp_key)`, and guarantees 100% valid genotypes
//! without touching gaming UDP ports.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use zerodpi_engine::{
    BranchKind, BranchPolicy, DesyncAction, FoolingMode, IpIdMode, SplitPos, StrategyGenome,
    import_zapret_seeds,
};

use crate::config::{AppConfig, InterfaceMode, TargetSpec};
use crate::logging::AuditLogger;
use crate::nsga2::{
    OptimizationProfile, ParetoRankedCandidate, pick_winner_from_pareto, select_nsga2_pareto_front,
};
use crate::probe::fingerprint::{DpiFingerprint, DpiType};
use crate::probe::model::{
    AggregatedProbeResult, DomainReport, DomainStatus, ProbeProtocol, ProbeVerdict, ScanReport,
};
use crate::probe::{compute_scan_report, summarize_domain};
use crate::store::{CacheStore, EvalSource, RankedStrategy};

/// Compact zero-dependency deterministic PRNG (SplitMix64 + Xoshiro256**).
#[derive(Debug, Clone)]
pub struct Rng64 {
    s: [u64; 4],
}

impl Rng64 {
    pub fn from_seed(mut seed: u64) -> Self {
        let mut next_sm = || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        Self {
            s: [next_sm(), next_sm(), next_sm(), next_sm()],
        }
    }

    pub fn from_time() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xCAFE_BABE_1234_5678);
        Self::from_seed(nanos)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let result = (self.s[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.s[1] << 17;
        self.s[2] ^= self.s[0];
        self.s[3] ^= self.s[1];
        self.s[1] ^= self.s[2];
        self.s[0] ^= self.s[3];
        self.s[2] ^= t;
        self.s[3] = self.s[3].rotate_left(45);
        result
    }

    #[inline]
    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    #[inline]
    pub fn gen_f64(&mut self) -> f64 {
        let bits = self.next_u64() >> 11;
        (bits as f64) * (1.0 / ((1u64 << 53) as f64))
    }

    #[inline]
    pub fn gen_bool(&mut self, prob: f64) -> bool {
        self.gen_f64() < prob
    }
}

pub trait StrategyEvaluator {
    fn eval_source(&self) -> EvalSource {
        EvalSource::Live
    }

    fn evaluate(&mut self, genome: &StrategyGenome, targets: &[TargetSpec]) -> ScanReport;

    /// Optional fast canary evaluation (e.g. 1 repeat on 2-3 key domains) for Successive Halving.
    fn evaluate_canary(
        &mut self,
        _genome: &StrategyGenome,
        _canary_targets: &[TargetSpec],
    ) -> Option<ScanReport> {
        None
    }
}

/// Offline / dry-run evaluator modeling realistic DPI & 16KB freeze responses
/// per branch policy + real `compute_scan_report` latency and complexity penalties.
pub struct DryRunEvaluator {
    pub app_cfg: AppConfig,
}

impl DryRunEvaluator {
    pub fn new(app_cfg: AppConfig) -> Self {
        Self { app_cfg }
    }
}

impl StrategyEvaluator for DryRunEvaluator {
    fn eval_source(&self) -> EvalSource {
        EvalSource::Sim
    }

    fn evaluate(&mut self, genome: &StrategyGenome, targets: &[TargetSpec]) -> ScanReport {
        let branch_map: HashMap<BranchKind, &BranchPolicy> = genome
            .branches
            .iter()
            .filter(|b| b.enabled)
            .map(|b| (b.branch, b))
            .collect();

        let google_bp = branch_map
            .get(&BranchKind::TcpGoogle)
            .copied()
            .or_else(|| branch_map.get(&BranchKind::TcpGeneral443).copied());
        let general_bp = branch_map.get(&BranchKind::TcpGeneral443).copied();
        let cloudflare_bp = branch_map
            .get(&BranchKind::TcpCloudflare)
            .copied()
            .or(general_bp);
        let discord_media_bp = branch_map
            .get(&BranchKind::TcpDiscordMedia)
            .copied()
            .or(general_bp);
        let quic_bp = branch_map.get(&BranchKind::UdpQuic).copied();
        let voice_bp = branch_map.get(&BranchKind::UdpDiscordVoice).copied();

        let mut domain_reports: Vec<DomainReport> = Vec::with_capacity(targets.len());

        for target in targets {
            let host_l = target.host.to_ascii_lowercase();
            let tcp_bp = if host_l.contains("youtube")
                || host_l.contains("ytimg")
                || host_l.contains("googlevideo")
                || host_l.contains("google.")
            {
                google_bp
            } else if host_l.contains("cloudflare")
                || host_l.contains("workers.dev")
                || host_l.contains("pages.dev")
            {
                cloudflare_bp
            } else if host_l.contains("discord.media")
                && matches!(target.port, 2053 | 2083 | 2087 | 2096 | 8443)
            {
                discord_media_bp
            } else {
                general_bp
            };

            let mut probes = Vec::new();
            let tls_verdict = eval_tcp_tls_verdict(tcp_bp, &host_l);
            let h2_verdict = eval_h2_bulk_verdict(tcp_bp, target.bulk_64kb, &host_l);
            let quic_verdict = eval_quic_verdict(quic_bp);

            let base_lat = estimate_branch_latency_ms(tcp_bp);
            if target.tls12 {
                probes.push(AggregatedProbeResult {
                    protocol: ProbeProtocol::Tls12,
                    verdict: if tcp_bp.is_some() {
                        ProbeVerdict::Ok
                    } else {
                        ProbeVerdict::DpiRst
                    },
                    median_latency_ms: base_lat,
                    median_bytes_read: 0,
                    attempts: 3,
                    successes: if tcp_bp.is_some() { 3 } else { 0 },
                    alpn: Some("http/1.1".into()),
                    http_status: None,
                    median_throughput_kbps: None,
                });
            }
            if target.tls13 {
                probes.push(AggregatedProbeResult {
                    protocol: ProbeProtocol::Tls13,
                    verdict: tls_verdict,
                    median_latency_ms: base_lat + 25,
                    median_bytes_read: 0,
                    attempts: 3,
                    successes: if tls_verdict.is_ok() { 3 } else { 0 },
                    alpn: Some("http/1.1".into()),
                    http_status: None,
                    median_throughput_kbps: None,
                });
            }
            if target.http2 {
                probes.push(AggregatedProbeResult {
                    protocol: ProbeProtocol::Http2Bulk,
                    verdict: h2_verdict,
                    median_latency_ms: base_lat + 55,
                    median_bytes_read: if h2_verdict.is_ok() {
                        if target.bulk_64kb { 73727 } else { 8192 }
                    } else if h2_verdict == ProbeVerdict::Dpi16KbFreeze {
                        16384
                    } else {
                        0
                    },
                    attempts: 3,
                    successes: if h2_verdict.is_ok() { 3 } else { 0 },
                    alpn: if h2_verdict.is_ok() {
                        Some("h2".into())
                    } else {
                        None
                    },
                    http_status: if h2_verdict.is_ok() { Some(200) } else { None },
                    median_throughput_kbps: None,
                });
            }
            if target.quic {
                probes.push(AggregatedProbeResult {
                    protocol: ProbeProtocol::Quic,
                    verdict: quic_verdict,
                    median_latency_ms: base_lat.saturating_sub(15).max(40),
                    median_bytes_read: 0,
                    attempts: 3,
                    successes: if quic_verdict.is_ok() { 3 } else { 0 },
                    alpn: if quic_verdict.is_ok() {
                        Some("h3".into())
                    } else {
                        None
                    },
                    http_status: None,
                    median_throughput_kbps: None,
                });
            }
            if target.discord_udp {
                let udp_verdict = if voice_bp.is_some() {
                    ProbeVerdict::Ok
                } else {
                    ProbeVerdict::DpiTlsTimeout
                };
                probes.push(AggregatedProbeResult {
                    protocol: ProbeProtocol::DiscordUdp,
                    verdict: udp_verdict,
                    median_latency_ms: 45,
                    median_bytes_read: if udp_verdict.is_ok() { 32 } else { 0 },
                    attempts: 3,
                    successes: if udp_verdict.is_ok() { 3 } else { 0 },
                    alpn: if udp_verdict.is_ok() {
                        Some("stun".into())
                    } else {
                        None
                    },
                    http_status: None,
                    median_throughput_kbps: None,
                });
            }
            domain_reports.push(summarize_domain(target, probes));
        }

        compute_scan_report(
            domain_reports,
            InterfaceMode::System,
            self.app_cfg.probe.direct_if_index,
            genome.complexity_score(),
            self.app_cfg.fitness.latency_penalty_per_sec,
            self.app_cfg.fitness.complexity_penalty_per_unit,
        )
    }
}

fn eval_tcp_tls_verdict(bp: Option<&BranchPolicy>, host: &str) -> ProbeVerdict {
    let Some(b) = bp else {
        return ProbeVerdict::DpiTlsTimeout;
    };
    let has_split = b.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Hostfakesplit
                | DesyncAction::Multisplit
                | DesyncAction::Multidisorder
                | DesyncAction::Fakedsplit
                | DesyncAction::Fakeddisorder
                | DesyncAction::TlsRecordSplit
        )
    });
    let has_fooling =
        b.fooling.iter().any(|f| *f != FoolingMode::None) || b.ttl.is_some() || b.autottl.is_some();

    if host.contains("youtube") || host.contains("googlevideo") {
        // Simulates harder TSPU on YouTube TLS 1.3: requires split + (fooling or Multidisorder+seqovl)
        let strong = b.actions.contains(&DesyncAction::Hostfakesplit)
            || (has_split && has_fooling)
            || (b.actions.contains(&DesyncAction::Multidisorder) && b.seqovl.unwrap_or(0) > 0);
        if strong {
            ProbeVerdict::Ok
        } else {
            ProbeVerdict::DpiTlsTimeout
        }
    } else if has_split {
        ProbeVerdict::Ok
    } else {
        ProbeVerdict::DpiRst
    }
}

fn eval_h2_bulk_verdict(bp: Option<&BranchPolicy>, bulk_64kb: bool, host: &str) -> ProbeVerdict {
    let tls = eval_tcp_tls_verdict(bp, host);
    if !tls.is_ok() {
        return tls;
    }
    let Some(b) = bp else {
        return ProbeVerdict::Dpi16KbFreeze;
    };
    if !bulk_64kb {
        return ProbeVerdict::Ok;
    }
    // Against 16KB freeze: Wssize / YoutubeWs / StreamThrottleBypass / InboundRstShield / Hostfakesplit+Fake / Multisplit+seqovl
    let defeats_16kb = b.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Wssize { .. }
                | DesyncAction::YoutubeWs { .. }
                | DesyncAction::StreamThrottleBypass { .. }
                | DesyncAction::InboundRstShield
                | DesyncAction::Hostfakesplit
        )
    }) || (b.actions.contains(&DesyncAction::Fake)
        && b.seqovl.unwrap_or(0) >= 400);

    if defeats_16kb {
        ProbeVerdict::Ok
    } else {
        ProbeVerdict::Dpi16KbFreeze
    }
}

fn eval_quic_verdict(bp: Option<&BranchPolicy>) -> ProbeVerdict {
    match bp {
        Some(b) if b.actions.contains(&DesyncAction::Fake) && b.repeats >= 4 => ProbeVerdict::Ok,
        _ => ProbeVerdict::DpiTlsTimeout,
    }
}

fn estimate_branch_latency_ms(bp: Option<&BranchPolicy>) -> u64 {
    let Some(b) = bp else {
        return 250;
    };
    let mut ms = 85u64;
    ms += (b.repeats as u64) * 3;
    if b.actions.contains(&DesyncAction::Syndata) {
        ms += 15;
    }
    ms
}

/// Builds initial seed population from all `.bat` files in `zapret_dir`,
/// injects ZeroDPI-native Geneva presets, and pads/trims to `target_pop`.
pub fn build_initial_population(
    zapret_dir: &Path,
    target_pop: usize,
    rng: &mut Rng64,
) -> Result<(Vec<StrategyGenome>, Vec<String>)> {
    build_initial_population_with_seeds(zapret_dir, target_pop, rng, &[])
}

/// Same as [`build_initial_population`], prepending validated `extra_seeds` (e.g. Hub warm-start).
pub fn build_initial_population_with_seeds(
    zapret_dir: &Path,
    target_pop: usize,
    rng: &mut Rng64,
    extra_seeds: &[StrategyGenome],
) -> Result<(Vec<StrategyGenome>, Vec<String>)> {
    build_initial_population_with_fingerprint(zapret_dir, target_pop, rng, extra_seeds, None)
}

/// Builds an initial population biased by an optional [`DpiFingerprint`] (TTL, fooling, split hints)
/// while still guaranteeing 100% valid genomes and retaining diverse `.bat` fallback seeds.
pub fn build_initial_population_with_fingerprint(
    zapret_dir: &Path,
    target_pop: usize,
    rng: &mut Rng64,
    extra_seeds: &[StrategyGenome],
    fingerprint: Option<&DpiFingerprint>,
) -> Result<(Vec<StrategyGenome>, Vec<String>)> {
    let lib = import_zapret_seeds(zapret_dir)?;
    let bin_dir = zapret_dir.join("bin");
    let payloads = lib.payloads;

    let mut seen_hashes = HashSet::new();
    let mut pop = Vec::new();

    // 0. Prepend validated Hub warm-start seeds
    for g in extra_seeds {
        let mut repaired = g.clone();
        for b in &mut repaired.branches {
            repair_branch(b);
        }
        if repaired.validate(Some(&bin_dir)).is_ok()
            && seen_hashes.insert(repaired.canonical_hash())
        {
            pop.push(repaired);
        }
    }

    // 1. Prepend fingerprint-biased seeds when an active DPI fingerprint is provided
    let base_seed = lib
        .genomes
        .iter()
        .find(|g| g.name.contains("ALT13"))
        .or_else(|| lib.genomes.first());

    if let Some(fp) = fingerprint
        && fp.dpi_type != DpiType::Clean
        && let Some(base) = base_seed
    {
        for fp_seed in synthesize_fingerprint_seeds(base, fp) {
            if fp_seed.validate(Some(&bin_dir)).is_ok()
                && seen_hashes.insert(fp_seed.canonical_hash())
            {
                pop.push(fp_seed);
            }
        }
    }

    // 2. Add ZeroDPI native preset genomes derived from best seed + native actions
    if let Some(base) = base_seed {
        for native in synthesize_native_presets(base) {
            if native.validate(Some(&bin_dir)).is_ok()
                && seen_hashes.insert(native.canonical_hash())
            {
                pop.push(native);
            }
        }
    }

    // 3. Add all imported .bat seeds
    for g in lib.genomes {
        if g.validate(Some(&bin_dir)).is_ok() && seen_hashes.insert(g.canonical_hash()) {
            pop.push(g);
        }
    }

    // 4. Pad up to target_pop via valid mutations if needed
    let mut idx = 0usize;
    while pop.len() < target_pop && !pop.is_empty() && idx < target_pop * 4 {
        let parent = &pop[rng.gen_range(pop.len())];
        let child = mutate_genome_with_fingerprint(
            parent,
            &payloads,
            Some(&bin_dir),
            rng,
            idx,
            fingerprint,
        );
        if child.validate(Some(&bin_dir)).is_ok() && seen_hashes.insert(child.canonical_hash()) {
            pop.push(child);
        }
        idx += 1;
    }

    if pop.len() > target_pop {
        pop.truncate(target_pop);
    }

    Ok((pop, payloads))
}

fn preferred_split_positions(fp: &DpiFingerprint) -> Vec<SplitPos> {
    match fp.recommended_split.as_deref().map(str::trim) {
        Some("1") => vec![SplitPos::Abs(1)],
        Some("2") => vec![SplitPos::Abs(2)],
        _ => vec![
            SplitPos::Abs(1),
            SplitPos::MarkerOffset {
                marker: "midsld".into(),
                offset: 0,
            },
        ],
    }
}

fn preferred_fooling_list(fp: &DpiFingerprint) -> Vec<FoolingMode> {
    let modes = fp.preferred_fooling_modes();
    if modes.is_empty() {
        vec![FoolingMode::BadSeq, FoolingMode::Ts]
    } else {
        modes
    }
}

fn is_tcp_desync_branch(kind: BranchKind) -> bool {
    matches!(
        kind,
        BranchKind::TcpGoogle | BranchKind::TcpGeneral443 | BranchKind::TcpDiscordMedia
    )
}

fn synthesize_fingerprint_seeds(base: &StrategyGenome, fp: &DpiFingerprint) -> Vec<StrategyGenome> {
    let mut seeds = Vec::new();
    let split_pos = preferred_split_positions(fp);
    let foolings = preferred_fooling_list(fp);

    let ttl_candidates: Vec<Option<u8>> = match fp.recommended_fake_ttl {
        Some(ttl) if ttl >= 1 => vec![
            Some(ttl),
            Some(ttl.saturating_sub(1).max(1)),
            Some(ttl.saturating_add(1).min(64)),
        ],
        _ => vec![None],
    };

    if fp.client_split_passes {
        let mut split_only = base.clone();
        split_only.id = "fp-split-clean".into();
        split_only.name = "Fingerprint (Split-Bypass)".into();
        for b in &mut split_only.branches {
            if is_tcp_desync_branch(b.branch) {
                b.enabled = true;
                b.actions = vec![DesyncAction::Multisplit];
                if fp.resets_on_16kb {
                    b.actions.push(DesyncAction::InboundRstShield);
                    b.actions.push(DesyncAction::Wssize {
                        window: 1024,
                        scale: 0,
                    });
                }
                b.split_pos = split_pos.clone();
                b.fooling.clear();
                b.badseq_increment = None;
                repair_branch(b);
            }
        }
        seeds.push(split_only);
    }

    for (idx, cand_ttl) in ttl_candidates.iter().enumerate() {
        let fool = foolings[idx % foolings.len()];
        let mut fake_split = base.clone();
        fake_split.id = format!(
            "fp-fake-ttl-{}",
            cand_ttl.map_or_else(|| "auto".into(), |t| t.to_string())
        );
        fake_split.name = format!(
            "Fingerprint (Fake+Split ttl={})",
            cand_ttl.map_or_else(|| "auto".into(), |t| t.to_string())
        );
        for b in &mut fake_split.branches {
            if is_tcp_desync_branch(b.branch) {
                b.enabled = true;
                b.actions = if fp.client_split_passes {
                    vec![DesyncAction::Fake, DesyncAction::Multisplit]
                } else {
                    vec![DesyncAction::Fake, DesyncAction::Hostfakesplit]
                };
                if fp.resets_on_16kb {
                    b.actions.push(DesyncAction::InboundRstShield);
                    b.actions.push(DesyncAction::Wssize {
                        window: 1024,
                        scale: 0,
                    });
                }
                b.split_pos = split_pos.clone();
                b.fooling = vec![fool];
                b.badseq_increment = if fool == FoolingMode::BadSeq {
                    Some(-10000)
                } else {
                    None
                };
                if let Some(ttl) = cand_ttl {
                    b.autottl = None;
                    b.ttl = Some(*ttl);
                }
                repair_branch(b);
            }
        }
        seeds.push(fake_split);
    }

    if fp.blocks_direct_client_hello && !fp.client_split_passes {
        let mut faked = base.clone();
        faked.id = "fp-tspu-fakedsplit".into();
        faked.name = "Fingerprint (TSPU Fakedsplit)".into();
        let primary_fool = foolings[0];
        let primary_ttl = ttl_candidates[0];
        for b in &mut faked.branches {
            if is_tcp_desync_branch(b.branch) {
                b.enabled = true;
                b.actions = vec![
                    DesyncAction::Fake,
                    DesyncAction::Fakedsplit,
                    DesyncAction::InboundRstShield,
                ];
                b.split_pos = split_pos.clone();
                b.fooling = vec![primary_fool];
                b.badseq_increment = if primary_fool == FoolingMode::BadSeq {
                    Some(-10000)
                } else {
                    None
                };
                if let Some(ttl) = primary_ttl {
                    b.autottl = None;
                    b.ttl = Some(ttl);
                }
                repair_branch(b);
            }
        }
        seeds.push(faked);
    }

    seeds
}

fn synthesize_native_presets(base: &StrategyGenome) -> Vec<StrategyGenome> {
    let mut v1 = base.clone();
    v1.id = "zerodpi-native-shield".into();
    v1.name = "ZeroDPI (Multisplit+Wssize+RstShield)".into();
    for b in &mut v1.branches {
        if b.branch == BranchKind::TcpGoogle || b.branch == BranchKind::TcpGeneral443 {
            if !b.actions.contains(&DesyncAction::Multisplit)
                && !b.actions.contains(&DesyncAction::Multidisorder)
                && !b.actions.contains(&DesyncAction::Hostfakesplit)
            {
                b.actions.push(DesyncAction::Multisplit);
            }
            if !b.actions.contains(&DesyncAction::InboundRstShield) {
                b.actions.push(DesyncAction::InboundRstShield);
            }
            if !b
                .actions
                .iter()
                .any(|a| matches!(a, DesyncAction::Wssize { .. }))
            {
                b.actions.push(DesyncAction::Wssize {
                    window: 1024,
                    scale: 0,
                });
            }
        }
    }

    let mut v2 = base.clone();
    v2.id = "zerodpi-lean-autottl".into();
    v2.name = "ZeroDPI (Lean AutoTTL+Hostfake)".into();
    for b in &mut v2.branches {
        if matches!(b.branch, BranchKind::TcpGoogle | BranchKind::TcpGeneral443) {
            b.repeats = 2;
            b.ttl = None;
            b.autottl = Some("2:3-20".into());
            if !b.actions.contains(&DesyncAction::InboundRstShield) {
                b.actions.push(DesyncAction::InboundRstShield);
            }
        }
    }

    vec![v1, v2]
}

pub fn tournament_select<'a>(
    pop: &'a [RankedStrategy],
    k: usize,
    rng: &mut Rng64,
) -> &'a RankedStrategy {
    let mut best = &pop[rng.gen_range(pop.len())];
    for _ in 1..k.max(1) {
        let cand = &pop[rng.gen_range(pop.len())];
        if cand.fitness > best.fitness {
            best = cand;
        }
    }
    best
}

/// Branch-by-branch uniform crossover between two parent genomes.
pub fn crossover_genomes(
    a: &StrategyGenome,
    b: &StrategyGenome,
    rng: &mut Rng64,
    child_idx: usize,
) -> StrategyGenome {
    let all_kinds = [
        BranchKind::UdpQuic,
        BranchKind::UdpDiscordVoice,
        BranchKind::TcpDiscordMedia,
        BranchKind::TcpGoogle,
        BranchKind::TcpCloudflare,
        BranchKind::TcpGeneral443,
        BranchKind::TcpGeneral80,
    ];

    let mut branches = Vec::new();
    for kind in all_kinds {
        let ba = a.branches.iter().find(|x| x.branch == kind);
        let bb = b.branches.iter().find(|x| x.branch == kind);
        let chosen = match (ba, bb) {
            (Some(x), Some(y)) => {
                if rng.gen_bool(0.5) {
                    Some(x.clone())
                } else {
                    Some(y.clone())
                }
            }
            (Some(x), None) => Some(x.clone()),
            (None, Some(y)) => Some(y.clone()),
            (None, None) => None,
        };
        if let Some(mut bp) = chosen {
            repair_branch(&mut bp);
            branches.push(bp);
        }
    }

    StrategyGenome {
        id: format!("evo-x-{child_idx:03}"),
        name: format!("evo-x-{child_idx:03}"),
        branches,
    }
}

/// Mutates 1-2 branches while repairing flag compatibility invariants.
pub fn mutate_genome(
    genome: &StrategyGenome,
    payloads: &[String],
    bin_dir: Option<&Path>,
    rng: &mut Rng64,
    child_idx: usize,
) -> StrategyGenome {
    mutate_genome_with_fingerprint(genome, payloads, bin_dir, rng, child_idx, None)
}

/// Mutates 1-2 branches while biasing TTL, fooling, and split actions toward `fingerprint`.
pub fn mutate_genome_with_fingerprint(
    genome: &StrategyGenome,
    payloads: &[String],
    bin_dir: Option<&Path>,
    rng: &mut Rng64,
    child_idx: usize,
    fingerprint: Option<&DpiFingerprint>,
) -> StrategyGenome {
    let mut out = genome.clone();
    out.id = format!("evo-m-{child_idx:03}");
    out.name = format!("evo-m-{child_idx:03}");

    if out.branches.is_empty() {
        return out;
    }

    let mutations = if rng.gen_bool(0.35) { 2 } else { 1 };
    for _ in 0..mutations {
        let b_idx = rng.gen_range(out.branches.len());
        let bp = &mut out.branches[b_idx];
        mutate_branch(bp, payloads, bin_dir, rng, fingerprint);
        repair_branch(bp);
    }

    out
}

fn mutate_branch(
    bp: &mut BranchPolicy,
    payloads: &[String],
    bin_dir: Option<&Path>,
    rng: &mut Rng64,
    fingerprint: Option<&DpiFingerprint>,
) {
    if bp.branch == BranchKind::UdpDiscordVoice {
        bp.ttl = None;
        bp.autottl = None;
        match rng.gen_range(2) {
            0 => bp.repeats = [3, 4, 6, 8, 11][rng.gen_range(5)],
            _ => {
                let voice_bins: Vec<&String> = payloads
                    .iter()
                    .filter(|p| {
                        (*p == "ACTIVE_DISCORD_UDP.bin" || p.starts_with("stun"))
                            && bin_exists(bin_dir, p)
                    })
                    .collect();
                if !voice_bins.is_empty() {
                    bp.fake_payload = Some(voice_bins[rng.gen_range(voice_bins.len())].clone());
                }
            }
        }
        return;
    }

    if bp.branch == BranchKind::UdpQuic {
        match rng.gen_range(3) {
            0 => bp.repeats = [3, 4, 6, 8, 11][rng.gen_range(5)],
            1 => {
                let quic_bins: Vec<&String> = payloads
                    .iter()
                    .filter(|p| p.starts_with("quic_initial_") && bin_exists(bin_dir, p))
                    .collect();
                if !quic_bins.is_empty() {
                    bp.fake_payload = Some(quic_bins[rng.gen_range(quic_bins.len())].clone());
                }
            }
            _ => {
                bp.ttl = None;
                bp.autottl = if rng.gen_bool(0.5) {
                    Some("2:3-20".into())
                } else {
                    None
                };
            }
        }
        return;
    }

    let fp = fingerprint.filter(|f| f.dpi_type != DpiType::Clean);

    match rng.gen_range(7) {
        0 => {
            // Mutate primary TCP split/fake action (biased by DPI fingerprint when present)
            let mut next_actions = if let Some(f) = fp
                && rng.gen_bool(0.75)
            {
                if f.client_split_passes {
                    let split_choices = [
                        vec![DesyncAction::Multisplit],
                        vec![DesyncAction::Multidisorder],
                        vec![DesyncAction::Hostfakesplit],
                        vec![DesyncAction::Fake, DesyncAction::Multisplit],
                        vec![DesyncAction::Fake, DesyncAction::Multidisorder],
                    ];
                    split_choices[rng.gen_range(split_choices.len())].clone()
                } else {
                    let fake_choices = [
                        vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
                        vec![DesyncAction::Fake, DesyncAction::Multisplit],
                        vec![DesyncAction::Fake, DesyncAction::Fakedsplit],
                        vec![DesyncAction::Fake, DesyncAction::Multidisorder],
                    ];
                    fake_choices[rng.gen_range(fake_choices.len())].clone()
                }
            } else {
                let choices = [
                    vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
                    vec![DesyncAction::Fake, DesyncAction::Multidisorder],
                    vec![DesyncAction::Fake, DesyncAction::Multisplit],
                    vec![DesyncAction::Fake, DesyncAction::Fakedsplit],
                    vec![DesyncAction::Hostfakesplit],
                    vec![DesyncAction::Multidisorder],
                ];
                choices[rng.gen_range(choices.len())].clone()
            };

            let add_shield = fp.is_some_and(|f| f.resets_on_16kb) || rng.gen_bool(0.5);
            if add_shield && !next_actions.contains(&DesyncAction::InboundRstShield) {
                next_actions.push(DesyncAction::InboundRstShield);
            }
            if (fp.is_some_and(|f| f.resets_on_16kb) || rng.gen_bool(0.4))
                && !next_actions.iter().any(|a| {
                    matches!(
                        a,
                        DesyncAction::Wssize { .. }
                            | DesyncAction::YoutubeWs { .. }
                            | DesyncAction::StreamThrottleBypass { .. }
                    )
                })
            {
                match rng.gen_range(3) {
                    0 => next_actions.push(DesyncAction::YoutubeWs {
                        window: if rng.gen_bool(0.5) { 1 } else { 2 },
                        scale: 6,
                        cutoff_pkts: 4,
                    }),
                    1 => next_actions.push(DesyncAction::StreamThrottleBypass {
                        max_segment: if rng.gen_bool(0.5) { 1024 } else { 1200 },
                        cutoff_bytes: 65_536,
                    }),
                    _ => next_actions.push(DesyncAction::Wssize {
                        window: if rng.gen_bool(0.5) { 1024 } else { 512 },
                        scale: 0,
                    }),
                }
            }
            bp.actions = next_actions;
        }
        1 => {
            // Mutate fooling mode (prefer fingerprint fooling hints when available)
            let fp_modes = fp.map(|f| f.preferred_fooling_modes()).unwrap_or_default();
            if !fp_modes.is_empty() && rng.gen_bool(0.8) {
                let chosen = fp_modes[rng.gen_range(fp_modes.len())];
                bp.fooling = vec![chosen];
            } else {
                let f_choices = [
                    vec![FoolingMode::Ts],
                    vec![FoolingMode::BadSeq],
                    vec![FoolingMode::Ts, FoolingMode::Md5Sig],
                    vec![FoolingMode::BadSum],
                    vec![FoolingMode::DataNoAck],
                ];
                bp.fooling = f_choices[rng.gen_range(f_choices.len())].clone();
            }
            if bp.fooling.contains(&FoolingMode::BadSeq) {
                bp.badseq_increment = Some([-10000, -66000, 1_000_000][rng.gen_range(3)]);
            }
        }
        2 => {
            // Mutate split positions
            if let Some(f) = fp
                && f.recommended_split.is_some()
                && rng.gen_bool(0.75)
            {
                bp.split_pos = preferred_split_positions(f);
            } else {
                let sp_choices = [
                    vec![SplitPos::Abs(1)],
                    vec![
                        SplitPos::Abs(1),
                        SplitPos::MarkerOffset {
                            marker: "midsld".into(),
                            offset: 0,
                        },
                    ],
                    vec![
                        SplitPos::Abs(2),
                        SplitPos::MarkerOffset {
                            marker: "sniext".into(),
                            offset: 1,
                        },
                    ],
                ];
                bp.split_pos = sp_choices[rng.gen_range(sp_choices.len())].clone();
            }
        }
        3 => {
            // Mutate repeats (favor smaller/cleaner counts)
            bp.repeats = [1, 2, 3, 5, 7][rng.gen_range(5)];
        }
        4 => {
            // Mutate TTL / AutoTTL (center around recommended_fake_ttl when known)
            if let Some(f) = fp
                && let Some(rec_ttl) = f.recommended_fake_ttl.filter(|&t| t >= 1)
                && rng.gen_bool(0.85)
            {
                let ttls = [
                    rec_ttl.saturating_sub(1).max(1),
                    rec_ttl,
                    rec_ttl.saturating_add(1).min(64),
                ];
                bp.autottl = None;
                bp.ttl = Some(ttls[rng.gen_range(ttls.len())]);
            } else if rng.gen_bool(0.5) {
                bp.ttl = None;
                bp.autottl = Some("2:3-20".into());
            } else {
                bp.autottl = None;
                bp.ttl = Some([4, 5, 6, 8][rng.gen_range(4)]);
            }
        }
        5 => {
            // Mutate fake TLS .bin payload
            let tls_bins: Vec<&String> = payloads
                .iter()
                .filter(|p| p.starts_with("tls_clienthello_") && bin_exists(bin_dir, p))
                .collect();
            if !tls_bins.is_empty() {
                bp.fake_payload = Some(tls_bins[rng.gen_range(tls_bins.len())].clone());
            }
        }
        _ => {
            // Mutate IP ID / seqovl / hostfakesplit mod
            bp.ip_id = [None, Some(IpIdMode::Zero), Some(IpIdMode::Rnd)][rng.gen_range(3)];
            bp.seqovl = [None, Some(336), Some(568), Some(681)][rng.gen_range(4)];
            bp.hostfakesplit_mod = Some(if rng.gen_bool(0.5) {
                "host=mail.ru,altorder=1".into()
            } else {
                "host=www.google.com".into()
            });
        }
    }
}

fn bin_exists(bin_dir: Option<&Path>, name: &str) -> bool {
    match bin_dir {
        Some(d) => d.join(name).exists(),
        None => true,
    }
}

/// Repairs parameter invariants so every evolved branch always passes `BranchPolicy::validate`.
pub fn repair_branch(bp: &mut BranchPolicy) {
    if bp.actions.is_empty() {
        bp.actions.push(DesyncAction::Multisplit);
    }
    if bp.ttl.is_some() && bp.autottl.is_some() {
        bp.ttl = None;
    }
    bp.repeats = bp.repeats.clamp(1, 20);

    let supports_seqovl = bp.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Multisplit
                | DesyncAction::Multidisorder
                | DesyncAction::Fakedsplit
                | DesyncAction::Fakeddisorder
        )
    });
    if !supports_seqovl {
        bp.seqovl = None;
    }

    let consumes_fooling = bp.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Fake
                | DesyncAction::Fakedsplit
                | DesyncAction::Fakeddisorder
                | DesyncAction::Hostfakesplit
                | DesyncAction::Syndata
        )
    });
    if !consumes_fooling {
        bp.fooling.clear();
    }
    if !bp.fooling.contains(&FoolingMode::BadSeq) {
        bp.badseq_increment = None;
    } else if bp.badseq_increment.is_some_and(|v| v.abs() < 1000) {
        bp.badseq_increment = Some(-10000);
    }

    let is_split_branch = bp.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Multisplit
                | DesyncAction::Multidisorder
                | DesyncAction::Fakedsplit
                | DesyncAction::Fakeddisorder
        )
    });
    if is_split_branch && bp.split_pos.is_empty() {
        bp.split_pos = vec![
            SplitPos::Abs(1),
            SplitPos::MarkerOffset {
                marker: "midsld".into(),
                offset: 0,
            },
        ];
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenerationStat {
    pub generation: usize,
    pub best_fitness: f64,
    pub mean_fitness: f64,
    pub best_name: String,
    pub cache_hits: usize,
    pub new_evals: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvolutionSummary {
    pub isp_key: String,
    pub generations_run: usize,
    pub early_stopped: bool,
    pub total_cache_hits: usize,
    pub total_new_evals: usize,
    pub history: Vec<GenerationStat>,
    pub top5: Vec<RankedStrategy>,
    pub needs_tunnel: Vec<String>,
    #[serde(default)]
    pub pareto_front: Vec<ParetoRankedCandidate>,
}

/// Selects the winning [`RankedStrategy`] from `summary` for the requested
/// [`OptimizationProfile`], falling back to `summary.top5.first()` when `pareto_front` is empty.
pub fn pick_winner_for_profile(
    summary: &EvolutionSummary,
    profile: OptimizationProfile,
) -> Option<&RankedStrategy> {
    pick_winner_from_pareto(&summary.pareto_front, profile).or_else(|| summary.top5.first())
}

#[derive(Debug, Clone)]
pub enum EvolutionProgressEvent<'a> {
    Started {
        isp_key: &'a str,
        pop_size: usize,
        max_gens: usize,
    },
    GenerationStart {
        generation: usize,
        max_gens: usize,
        pop_size: usize,
    },
    Evaluating {
        generation: usize,
        max_gens: usize,
        idx: usize,
        pop_size: usize,
        genome_name: &'a str,
        hash12: &'a str,
    },
    CandidateDone {
        generation: usize,
        max_gens: usize,
        idx: usize,
        pop_size: usize,
        genome_name: &'a str,
        hash12: &'a str,
        fitness: f64,
        success_ratio: f64,
        from_cache: bool,
        elapsed_ms: u64,
        best_so_far: f64,
    },
    GenerationDone {
        stat: &'a GenerationStat,
        max_gens: usize,
        elapsed_secs: u64,
    },
    Cancelled {
        generation: usize,
    },
}

/// Selects up to 3 representative high-weight targets (YouTube/GGC, Discord, Cloudflare)
/// for fast Successive Halving canary screening when evaluating >= 6 total targets.
pub fn select_canary_targets(targets: &[TargetSpec]) -> Vec<TargetSpec> {
    if targets.len() < 6 {
        return Vec::new();
    }
    let mut picked: Vec<TargetSpec> = Vec::with_capacity(3);
    let mut used = HashSet::new();

    let pick_best = |pred: &dyn Fn(&TargetSpec) -> bool,
                     picked: &mut Vec<TargetSpec>,
                     used: &mut HashSet<String>| {
        if let Some(t) = targets
            .iter()
            .filter(|t| !used.contains(&format!("{}:{}", t.host, t.port)) && pred(t))
            .max_by(|a, b| a.weight.total_cmp(&b.weight))
        {
            used.insert(format!("{}:{}", t.host, t.port));
            picked.push(t.clone());
        }
    };

    pick_best(
        &|t| {
            let h = t.host.to_ascii_lowercase();
            h.contains("googlevideo") || h.contains("youtube")
        },
        &mut picked,
        &mut used,
    );
    pick_best(
        &|t| t.host.to_ascii_lowercase().contains("discord"),
        &mut picked,
        &mut used,
    );
    pick_best(
        &|t| t.host.to_ascii_lowercase().contains("cloudflare"),
        &mut picked,
        &mut used,
    );

    if picked.len() < 3 {
        let mut rem: Vec<&TargetSpec> = targets
            .iter()
            .filter(|t| !used.contains(&format!("{}:{}", t.host, t.port)))
            .collect();
        rem.sort_by(|a, b| b.weight.total_cmp(&a.weight));
        for t in rem {
            if picked.len() >= 3 {
                break;
            }
            used.insert(format!("{}:{}", t.host, t.port));
            picked.push(t.clone());
        }
    }
    picked
}

/// Classifies a genome into a structural technique niche for MAP-Elites diversity preservation.
pub fn classify_strategy_niche(genome: &StrategyGenome) -> &'static str {
    let bp = genome
        .branches
        .iter()
        .find(|b| b.enabled && b.branch == BranchKind::TcpGoogle)
        .or_else(|| {
            genome
                .branches
                .iter()
                .find(|b| b.enabled && b.branch == BranchKind::TcpGeneral443)
        })
        .or_else(|| genome.branches.iter().find(|b| b.enabled));

    let Some(b) = bp else {
        return "multisplit";
    };
    if b.actions.contains(&DesyncAction::Hostfakesplit) {
        "hostfakesplit"
    } else if b.actions.contains(&DesyncAction::Multidisorder) {
        "multidisorder"
    } else if b.actions.contains(&DesyncAction::TlsRecordSplit) {
        "tlsrec_split"
    } else if b.seqovl.unwrap_or(0) > 0 {
        "seqovl"
    } else if b.actions.contains(&DesyncAction::Fakedsplit)
        || b.actions.contains(&DesyncAction::Fakeddisorder)
    {
        "fakedsplit"
    } else {
        "multisplit"
    }
}

fn select_diverse_top5(mut pool: Vec<RankedStrategy>) -> Vec<RankedStrategy> {
    pool.sort_by(|a, b| {
        b.fitness
            .total_cmp(&a.fitness)
            .then_with(|| a.complexity.cmp(&b.complexity))
    });
    if pool.len() <= 1 {
        return pool;
    }

    let mut chosen = Vec::with_capacity(5);
    let mut used_hashes = HashSet::new();
    let mut used_niches = HashSet::new();

    if let Some(first) = pool.first() {
        used_hashes.insert(first.genome_hash.clone());
        used_niches.insert(classify_strategy_niche(&first.genome));
        chosen.push(first.clone());
    }

    for cand in &pool {
        if chosen.len() >= 4 {
            break;
        }
        let niche = classify_strategy_niche(&cand.genome);
        if !used_hashes.contains(&cand.genome_hash) && used_niches.insert(niche) {
            used_hashes.insert(cand.genome_hash.clone());
            chosen.push(cand.clone());
        }
    }

    for cand in pool {
        if chosen.len() >= 5 {
            break;
        }
        if used_hashes.insert(cand.genome_hash.clone()) {
            chosen.push(cand);
        }
    }

    chosen.sort_by(|a, b| {
        b.fitness
            .total_cmp(&a.fitness)
            .then_with(|| a.complexity.cmp(&b.complexity))
    });
    chosen
}

const COEVOLUTION_BRANCH_ORDER: [BranchKind; 7] = [
    BranchKind::TcpGoogle,
    BranchKind::TcpDiscordMedia,
    BranchKind::TcpCloudflare,
    BranchKind::UdpDiscordVoice,
    BranchKind::UdpQuic,
    BranchKind::TcpGeneral443,
    BranchKind::TcpGeneral80,
];

fn split_report_host_port(host: &str) -> (&str, Option<u16>) {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((h, port_str)) = rest.split_once("]:") {
            return (h, port_str.parse::<u16>().ok());
        }
        return (trimmed, None);
    }
    if let Some((h, port_str)) = trimmed.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (h, Some(port));
    }
    (trimmed, None)
}

/// Maps an evaluated [`DomainReport`] to the responsible [`BranchKind`] in ZeroDPI's policy tree.
pub fn branch_for_domain_report(report: &DomainReport) -> BranchKind {
    let (host_part, port_opt) = split_report_host_port(&report.host);
    let host_l = host_part.to_ascii_lowercase();
    let name_l = report.name.to_ascii_lowercase();

    let has_tcp_probe = report.probes.iter().any(|p| {
        matches!(
            p.protocol,
            ProbeProtocol::Tls12 | ProbeProtocol::Tls13 | ProbeProtocol::Http2Bulk
        )
    });
    let has_discord_udp = report
        .probes
        .iter()
        .any(|p| p.protocol == ProbeProtocol::DiscordUdp);
    let has_quic = report
        .probes
        .iter()
        .any(|p| p.protocol == ProbeProtocol::Quic);

    if (has_discord_udp && !has_tcp_probe)
        || (!has_tcp_probe
            && report.probes.is_empty()
            && (port_opt == Some(19302)
                || port_opt.is_some_and(|p| (50000..=65535).contains(&p))
                || host_l.contains("stun")
                || name_l.contains("voice")
                || name_l.contains("discord udp")))
    {
        return BranchKind::UdpDiscordVoice;
    }

    if (has_quic && !has_tcp_probe)
        || (!has_tcp_probe
            && report.probes.is_empty()
            && (host_l.starts_with("quic.")
                || name_l == "quic"
                || name_l.contains("quic udp")
                || name_l.contains("udp quic")))
    {
        return BranchKind::UdpQuic;
    }

    if port_opt == Some(80) {
        return BranchKind::TcpGeneral80;
    }

    if host_l.contains("discord.media")
        || host_l.contains("cdn.discordapp")
        || host_l.contains("media.discordapp")
    {
        return BranchKind::TcpDiscordMedia;
    }

    if host_l.contains("youtube")
        || host_l.contains("ytimg")
        || host_l.contains("googlevideo")
        || host_l.contains("youtu.be")
        || host_l.contains("ggpht")
        || host_l.contains("google.")
        || host_l.contains("googleapis.com")
    {
        return BranchKind::TcpGoogle;
    }

    if host_l.contains("cloudflare")
        || host_l.contains("workers.dev")
        || host_l.contains("pages.dev")
    {
        return BranchKind::TcpCloudflare;
    }

    BranchKind::TcpGeneral443
}

/// Scores how well an enabled [`BranchPolicy`] performed on targets belonging to `branch`
/// in the given [`ScanReport`].
///
/// Rewards pass rate, anti-16KB bulk completion, high throughput, and low latency,
/// returning `0.0` when `policy` is absent/disabled, no targets match `branch`,
/// or no probes pass (avoiding false positives on untested branches).
pub fn score_branch_on_report(
    branch: BranchKind,
    policy: Option<&BranchPolicy>,
    report: &ScanReport,
) -> f64 {
    let Some(bp) = policy.filter(|b| b.enabled) else {
        return 0.0;
    };
    if report.invalid_policy || report.network_down {
        return 0.0;
    }

    let mut total_weight = 0.0;
    let mut weighted_pass = 0.0;
    let mut weighted_freeze = 0.0;
    let mut weighted_bulk_ok = 0.0;
    let mut weighted_lat_ms = 0.0;
    let mut throughput_sum = 0.0;
    let mut throughput_weight = 0.0;

    for domain in &report.domains {
        let relevant_probes: Vec<&AggregatedProbeResult> = match branch {
            BranchKind::UdpQuic => domain
                .probes
                .iter()
                .filter(|p| {
                    p.protocol == ProbeProtocol::Quic
                        && p.verdict != ProbeVerdict::ProtocolUnsupported
                })
                .collect(),
            BranchKind::UdpDiscordVoice => domain
                .probes
                .iter()
                .filter(|p| {
                    p.protocol == ProbeProtocol::DiscordUdp
                        && p.verdict != ProbeVerdict::ProtocolUnsupported
                })
                .collect(),
            _ => {
                if branch_for_domain_report(domain) != branch {
                    continue;
                }
                domain
                    .probes
                    .iter()
                    .filter(|p| {
                        matches!(
                            p.protocol,
                            ProbeProtocol::Tls12 | ProbeProtocol::Tls13 | ProbeProtocol::Http2Bulk
                        ) && p.verdict != ProbeVerdict::ProtocolUnsupported
                    })
                    .collect()
            }
        };

        let w = domain.weight.max(0.01);
        if relevant_probes.is_empty() {
            if branch_for_domain_report(domain) != branch {
                continue;
            }
            total_weight += w;
            let pass = domain.domain_score.clamp(0.0, 1.0);
            weighted_pass += w * pass;
            if domain.status == DomainStatus::Freeze16Kb {
                weighted_freeze += w;
            } else if domain.status == DomainStatus::Ok && domain.throughput_mbps.is_some() {
                weighted_bulk_ok += w;
            }
            weighted_lat_ms += w * (domain.median_latency_ms as f64);
            if let Some(mbps) = domain.throughput_mbps {
                throughput_sum += w * mbps.max(0.0);
                throughput_weight += w;
            }
        } else {
            total_weight += w;
            let mut probe_pass_sum = 0.0;
            let mut lat_ok_sum = 0.0;
            let mut lat_ok_count = 0usize;
            let mut lat_all_sum = 0.0;
            let mut tput_kbps_sum = 0.0;
            let mut tput_count = 0usize;

            for p in &relevant_probes {
                let p_score = if p.verdict.is_ok() {
                    1.0
                } else if p.attempts > 0 {
                    (p.successes as f64 / p.attempts as f64).clamp(0.0, 1.0) * 0.5
                } else {
                    0.0
                };
                probe_pass_sum += p_score;
                if p.verdict.is_ok() {
                    lat_ok_sum += p.median_latency_ms as f64;
                    lat_ok_count += 1;
                }
                lat_all_sum += p.median_latency_ms as f64;
                if let Some(kbps) = p.median_throughput_kbps {
                    tput_kbps_sum += f64::from(kbps);
                    tput_count += 1;
                }
            }

            let domain_pass = probe_pass_sum / relevant_probes.len() as f64;
            weighted_pass += w * domain_pass;

            if relevant_probes
                .iter()
                .any(|p| p.verdict == ProbeVerdict::Dpi16KbFreeze)
            {
                weighted_freeze += w;
            }
            if relevant_probes.iter().any(|p| {
                p.protocol == ProbeProtocol::Http2Bulk
                    && p.verdict.is_ok()
                    && p.median_bytes_read > 16_384
            }) {
                weighted_bulk_ok += w;
            }

            let domain_lat = if lat_ok_count > 0 {
                lat_ok_sum / lat_ok_count as f64
            } else {
                lat_all_sum / relevant_probes.len() as f64
            };
            weighted_lat_ms += w * domain_lat;

            if tput_count > 0 {
                let mbps = (tput_kbps_sum / tput_count as f64) / 1000.0;
                throughput_sum += w * mbps.max(0.0);
                throughput_weight += w;
            } else if let Some(mbps) = domain.throughput_mbps {
                throughput_sum += w * mbps.max(0.0);
                throughput_weight += w;
            }
        }
    }

    if total_weight <= 0.0 || weighted_pass <= 0.0 {
        return 0.0;
    }

    let pass_rate = (weighted_pass / total_weight).clamp(0.0, 1.0);
    let freeze_rate = (weighted_freeze / total_weight).clamp(0.0, 1.0);
    let bulk_ok_rate = (weighted_bulk_ok / total_weight).clamp(0.0, 1.0);
    let avg_lat_ms = weighted_lat_ms / total_weight;
    let throughput_bonus = if throughput_weight > 0.0 {
        let avg_mbps = throughput_sum / throughput_weight;
        (avg_mbps / 50.0).min(1.0) * 0.10
    } else {
        0.0
    };

    let bulk_ok_bonus = bulk_ok_rate * 0.15;
    let freeze_penalty = freeze_rate * 0.25;
    let latency_penalty = (avg_lat_ms / 1000.0) * 0.05;
    let complexity_penalty = (bp.complexity_units() as f64) * 0.001;

    (pass_rate + bulk_ok_bonus + throughput_bonus
        - freeze_penalty
        - latency_penalty
        - complexity_penalty)
        .max(1e-4)
}

/// Cooperatively assembles a super-genome by selecting the highest-scoring enabled
/// [`BranchPolicy`] per [`BranchKind`] across evaluated parent candidates.
///
/// Returns `None` when fewer than 2 distinct parent genotypes contribute winning branches
/// or when the assembled genotype already exists in `evaluated_candidates`.
pub fn assemble_cooperative_super_genome(
    evaluated_candidates: &[RankedStrategy],
    bin_dir: Option<&Path>,
) -> Option<StrategyGenome> {
    let valid_candidates: Vec<&RankedStrategy> = evaluated_candidates
        .iter()
        .filter(|c| !c.report.invalid_policy && !c.report.network_down)
        .collect();
    if valid_candidates.len() < 2 {
        return None;
    }

    let existing_hashes: HashSet<String> = evaluated_candidates
        .iter()
        .map(|c| c.genome.canonical_hash())
        .collect();

    let mut chosen_branches: Vec<BranchPolicy> = Vec::new();
    let mut contributing_parents: HashSet<String> = HashSet::new();

    for branch in COEVOLUTION_BRANCH_ORDER {
        let mut best: Option<(f64, usize, f64, String, BranchPolicy)> = None;

        for cand in &valid_candidates {
            let Some(raw_bp) = cand
                .genome
                .branches
                .iter()
                .find(|b| b.branch == branch && b.enabled)
            else {
                continue;
            };
            let mut repaired = raw_bp.clone();
            repair_branch(&mut repaired);
            if !repaired.validate(bin_dir).is_empty() {
                continue;
            }

            let branch_score = score_branch_on_report(branch, Some(&repaired), &cand.report);
            if branch_score <= 0.0 {
                continue;
            }

            let complexity = repaired.complexity_units();
            let parent_hash = cand.genome.canonical_hash();
            let is_better = match &best {
                None => true,
                Some((best_score, best_complexity, best_fit, _, _)) => {
                    if branch_score > *best_score + 1e-9 {
                        true
                    } else if (branch_score - *best_score).abs() <= 1e-9 {
                        complexity < *best_complexity
                            || (complexity == *best_complexity && cand.fitness > *best_fit + 1e-9)
                    } else {
                        false
                    }
                }
            };

            if is_better {
                best = Some((
                    branch_score,
                    complexity,
                    cand.fitness,
                    parent_hash,
                    repaired,
                ));
            }
        }

        if let Some((_, _, _, parent_hash, bp)) = best {
            contributing_parents.insert(parent_hash);
            chosen_branches.push(bp);
        }
    }

    let winning_branches = chosen_branches.len();
    if winning_branches < 2 || contributing_parents.len() < 2 {
        return None;
    }

    if !chosen_branches
        .iter()
        .any(|b| b.branch == BranchKind::UdpDiscordVoice)
    {
        let mut fallback_voice: Option<((f64, f64), usize, BranchPolicy)> = None;
        for cand in &valid_candidates {
            let Some(raw_bp) = cand
                .genome
                .branches
                .iter()
                .find(|b| b.branch == BranchKind::UdpDiscordVoice && b.enabled)
            else {
                continue;
            };
            let mut repaired = raw_bp.clone();
            repair_branch(&mut repaired);
            if !repaired.validate(bin_dir).is_empty() {
                continue;
            }
            let complexity = repaired.complexity_units();
            let replace = match &fallback_voice {
                None => true,
                Some(((best_fit, best_succ), best_comp, _)) => {
                    cand.fitness > *best_fit + 1e-9
                        || ((cand.fitness - *best_fit).abs() <= 1e-9
                            && (cand.success_ratio > *best_succ + 1e-9
                                || ((cand.success_ratio - *best_succ).abs() <= 1e-9
                                    && complexity < *best_comp)))
                }
            };
            if replace {
                fallback_voice = Some(((cand.fitness, cand.success_ratio), complexity, repaired));
            }
        }
        if let Some((_, _, bp)) = fallback_voice {
            chosen_branches.push(bp);
        }
    }

    chosen_branches.sort_by_key(|b| b.branch);
    let mut assembled = StrategyGenome {
        id: String::new(),
        name: String::new(),
        branches: chosen_branches,
    };
    let hash = assembled.canonical_hash();
    if existing_hashes.contains(&hash) {
        return None;
    }

    let short_hash = &hash[..hash.len().min(8)];
    assembled.id = format!("coevolved-super-{short_hash}");
    assembled.name = format!("Coevolved Super ({} branches)", assembled.branches.len());

    if assembled.validate(bin_dir).is_err() {
        return None;
    }
    Some(assembled)
}

/// Returns `true` only if a cached `ScanReport` covers every target in `targets`
/// (preventing stale cache hits after `targets.yaml` or probe upgrades).
pub fn cached_report_covers_targets(report: &ScanReport, targets: &[TargetSpec]) -> bool {
    targets.iter().all(|t| {
        let expected_host = if t.port == 443 {
            t.host.as_str()
        } else {
            // Non-443 targets are stored as `host:port`
            return report.domains.iter().any(|d| {
                d.host
                    .eq_ignore_ascii_case(&format!("{}:{}", t.host, t.port))
            });
        };
        report
            .domains
            .iter()
            .any(|d| d.host.eq_ignore_ascii_case(expected_host))
    })
}

#[allow(clippy::too_many_arguments)]
pub fn run_evolution(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    evaluator: &mut dyn StrategyEvaluator,
    isp_key: &str,
    pop_override: Option<usize>,
    gens_override: Option<usize>,
    seed_override: Option<u64>,
    audit: Option<&AuditLogger>,
) -> Result<EvolutionSummary> {
    run_evolution_with_progress(
        app_cfg,
        targets,
        store,
        evaluator,
        isp_key,
        pop_override,
        gens_override,
        seed_override,
        audit,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_evolution_with_progress(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    evaluator: &mut dyn StrategyEvaluator,
    isp_key: &str,
    pop_override: Option<usize>,
    gens_override: Option<usize>,
    seed_override: Option<u64>,
    audit: Option<&AuditLogger>,
    cancel_check: Option<&dyn Fn() -> bool>,
    on_progress: Option<&mut dyn FnMut(EvolutionProgressEvent<'_>)>,
) -> Result<EvolutionSummary> {
    run_evolution_with_seeds(
        app_cfg,
        targets,
        store,
        evaluator,
        isp_key,
        pop_override,
        gens_override,
        seed_override,
        &[],
        audit,
        cancel_check,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_evolution_with_fingerprint(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    evaluator: &mut dyn StrategyEvaluator,
    isp_key: &str,
    pop_override: Option<usize>,
    gens_override: Option<usize>,
    seed_override: Option<u64>,
    extra_seeds: &[StrategyGenome],
    fingerprint: Option<&DpiFingerprint>,
    audit: Option<&AuditLogger>,
    cancel_check: Option<&dyn Fn() -> bool>,
    on_progress: Option<&mut dyn FnMut(EvolutionProgressEvent<'_>)>,
) -> Result<EvolutionSummary> {
    if let Some(fp) = fingerprint {
        let mut cfg_with_fp = app_cfg.clone();
        cfg_with_fp.evolution.fingerprint = Some(fp.clone());
        return run_evolution_with_seeds(
            &cfg_with_fp,
            targets,
            store,
            evaluator,
            isp_key,
            pop_override,
            gens_override,
            seed_override,
            extra_seeds,
            audit,
            cancel_check,
            on_progress,
        );
    }
    run_evolution_with_seeds(
        app_cfg,
        targets,
        store,
        evaluator,
        isp_key,
        pop_override,
        gens_override,
        seed_override,
        extra_seeds,
        audit,
        cancel_check,
        on_progress,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn run_evolution_with_seeds(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    evaluator: &mut dyn StrategyEvaluator,
    isp_key: &str,
    pop_override: Option<usize>,
    gens_override: Option<usize>,
    seed_override: Option<u64>,
    extra_seeds: &[StrategyGenome],
    audit: Option<&AuditLogger>,
    cancel_check: Option<&dyn Fn() -> bool>,
    mut on_progress: Option<&mut dyn FnMut(EvolutionProgressEvent<'_>)>,
) -> Result<EvolutionSummary> {
    let evo = &app_cfg.evolution;
    let fingerprint = evo.fingerprint.as_ref();
    let pop_size = pop_override.unwrap_or(evo.population_size).max(6);
    let max_gens = gens_override.unwrap_or(evo.generations).max(1);
    let mut rng = match seed_override {
        Some(s) => Rng64::from_seed(s),
        None => Rng64::from_time(),
    };
    let bin_dir = app_cfg.zapret_dir.join("bin");

    let (mut current_genomes, payloads) = build_initial_population_with_fingerprint(
        &app_cfg.zapret_dir,
        pop_size,
        &mut rng,
        extra_seeds,
        fingerprint,
    )?;
    let canary_targets = select_canary_targets(targets);

    if let Some(log) = audit {
        log.info(
            "evolve",
            &format!(
                "start isp={} pop={} max_gens={} warm_seeds={} canary_targets={} fp_type={:?} fp_ttl={:?} sqlite_ver={}",
                isp_key,
                current_genomes.len(),
                max_gens,
                extra_seeds.len(),
                canary_targets.len(),
                fingerprint.map(|f| f.dpi_type),
                fingerprint.and_then(|f| f.recommended_fake_ttl),
                store.sqlite_version()
            ),
        );
    }

    let eval_source = evaluator.eval_source();
    let evo_start = Instant::now();
    if let Some(cb) = on_progress.as_deref_mut() {
        cb(EvolutionProgressEvent::Started {
            isp_key,
            pop_size: current_genomes.len(),
            max_gens,
        });
    }

    let mut history = Vec::with_capacity(max_gens);
    let mut total_cache_hits = 0usize;
    let mut total_new_evals = 0usize;
    let mut best_so_far = f64::NEG_INFINITY;
    let mut best_seen_live = f64::NEG_INFINITY;
    let mut stagnant_gens = 0usize;
    let mut early_stopped = false;
    let mut aborted = false;
    let mut global_child_id = 1usize;
    let mut map_elites: HashMap<&'static str, RankedStrategy> = HashMap::new();

    for generation in 1..=max_gens {
        if cancel_check.is_some_and(|f| f()) {
            early_stopped = true;
            aborted = true;
            if let Some(cb) = on_progress.as_deref_mut() {
                cb(EvolutionProgressEvent::Cancelled { generation });
            }
            break;
        }

        let gen_pop = current_genomes.len();
        if let Some(cb) = on_progress.as_deref_mut() {
            cb(EvolutionProgressEvent::GenerationStart {
                generation,
                max_gens,
                pop_size: gen_pop,
            });
        }

        let mut ranked = Vec::with_capacity(gen_pop);
        let mut gen_hits = 0usize;
        let mut gen_new = 0usize;
        let mut cancelled = false;

        for (idx, g) in current_genomes.iter().enumerate() {
            if cancel_check.is_some_and(|f| f()) {
                cancelled = true;
                if let Some(cb) = on_progress.as_deref_mut() {
                    cb(EvolutionProgressEvent::Cancelled { generation });
                }
                break;
            }

            let hash = g.canonical_hash();
            let hash12 = &hash[..hash.len().min(12)];
            if let Some(cb) = on_progress.as_deref_mut() {
                cb(EvolutionProgressEvent::Evaluating {
                    generation,
                    max_gens,
                    idx: idx + 1,
                    pop_size: gen_pop,
                    genome_name: &g.name,
                    hash12,
                });
            }

            let cand_start = Instant::now();
            let (fitness, success_ratio, from_cache) = if let Some(cached) = store
                .get_cached_eval_for_source(&hash, isp_key, evo.cache_max_age_hours, eval_source)?
                && cached_report_covers_targets(&cached.report, targets)
            {
                gen_hits += 1;
                let fit = cached.fitness;
                let sr = cached.success_ratio;
                ranked.push(RankedStrategy {
                    genome: g.clone(),
                    genome_hash: hash.clone(),
                    isp_key: isp_key.to_string(),
                    fitness: cached.fitness,
                    success_ratio: cached.success_ratio,
                    complexity: g.complexity_score(),
                    evaluated_at_unix: cached.evaluated_at_unix,
                    report: cached.report,
                });
                (fit, sr, true)
            } else {
                let canary_rejected = if canary_targets.len() >= 2 && best_seen_live > 0.55 {
                    evaluator
                        .evaluate_canary(g, &canary_targets)
                        .filter(|rep| rep.raw_success_ratio < 0.45)
                } else {
                    None
                };

                if let Some(canary_rep) = canary_rejected {
                    if cancel_check.is_some_and(|f| f()) {
                        cancelled = true;
                        if let Some(cb) = on_progress.as_deref_mut() {
                            cb(EvolutionProgressEvent::Cancelled { generation });
                        }
                        break;
                    }
                    if canary_rep.network_down {
                        early_stopped = true;
                        aborted = true;
                        if let Some(log) = audit {
                            log.warn("evolve", "network_down_detected_aborting");
                        }
                        break;
                    }
                    gen_new += 1;
                    let fit = if canary_rep.invalid_policy {
                        -1.0
                    } else {
                        (canary_rep.fitness * 0.5).max(0.0)
                    };
                    let sr = canary_rep.raw_success_ratio;
                    ranked.push(RankedStrategy {
                        genome: g.clone(),
                        genome_hash: hash.clone(),
                        isp_key: isp_key.to_string(),
                        fitness: fit,
                        success_ratio: sr,
                        complexity: g.complexity_score(),
                        evaluated_at_unix: chrono::Utc::now().timestamp(),
                        report: canary_rep,
                    });
                    (fit, sr, false)
                } else {
                    let report = evaluator.evaluate(g, targets);
                    if cancel_check.is_some_and(|f| f()) {
                        cancelled = true;
                        if let Some(cb) = on_progress.as_deref_mut() {
                            cb(EvolutionProgressEvent::Cancelled { generation });
                        }
                        break;
                    }
                    if report.network_down {
                        early_stopped = true;
                        aborted = true;
                        if let Some(log) = audit {
                            log.warn("evolve", "network_down_detected_aborting");
                        }
                        break;
                    }
                    if !report.invalid_policy {
                        store.save_evaluation_with_source(g, isp_key, &report, eval_source)?;
                    } else if let Some(log) = audit {
                        log.warn(
                            "evolve",
                            &format!("skip_cache_save_invalid_policy hash={hash12}"),
                        );
                    }
                    gen_new += 1;
                    let fit = report.fitness;
                    let sr = report.raw_success_ratio;
                    ranked.push(RankedStrategy {
                        genome: g.clone(),
                        genome_hash: hash.clone(),
                        isp_key: isp_key.to_string(),
                        fitness: report.fitness,
                        success_ratio: report.raw_success_ratio,
                        complexity: g.complexity_score(),
                        evaluated_at_unix: chrono::Utc::now().timestamp(),
                        report,
                    });
                    (fit, sr, false)
                }
            };

            best_seen_live = best_seen_live.max(fitness);
            if let Some(cb) = on_progress.as_deref_mut() {
                cb(EvolutionProgressEvent::CandidateDone {
                    generation,
                    max_gens,
                    idx: idx + 1,
                    pop_size: gen_pop,
                    genome_name: &g.name,
                    hash12,
                    fitness,
                    success_ratio,
                    from_cache,
                    elapsed_ms: cand_start.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    best_so_far: best_seen_live,
                });
            }
        }

        if cancelled || aborted {
            total_cache_hits += gen_hits;
            total_new_evals += gen_new;
            early_stopped = true;
            aborted = true;
            break;
        }

        if ranked.is_empty() {
            aborted = true;
            break;
        }

        ranked.sort_by(|a, b| {
            b.fitness
                .total_cmp(&a.fitness)
                .then_with(|| a.complexity.cmp(&b.complexity))
        });

        for cand in &ranked {
            let niche = classify_strategy_niche(&cand.genome);
            let replace = match map_elites.get(niche) {
                Some(prev) => cand.fitness > prev.fitness + 1e-6,
                None => true,
            };
            if replace {
                map_elites.insert(niche, cand.clone());
            }
        }

        total_cache_hits += gen_hits;
        total_new_evals += gen_new;

        let best = &ranked[0];
        let mean_fitness =
            ranked.iter().map(|r| r.fitness).sum::<f64>() / ranked.len().max(1) as f64;

        let stat = GenerationStat {
            generation,
            best_fitness: best.fitness,
            mean_fitness,
            best_name: best.genome.name.clone(),
            cache_hits: gen_hits,
            new_evals: gen_new,
        };
        history.push(stat);

        if let Some(cb) = on_progress.as_deref_mut()
            && let Some(last_stat) = history.last()
        {
            cb(EvolutionProgressEvent::GenerationDone {
                stat: last_stat,
                max_gens,
                elapsed_secs: evo_start.elapsed().as_secs(),
            });
        }

        if let Some(log) = audit {
            log.info(
                "evolve",
                &format!(
                    "gen={} best={:.4} mean={:.4} leader={} cache_hits={} new_evals={}",
                    generation, best.fitness, mean_fitness, best.genome.name, gen_hits, gen_new
                ),
            );
        }

        if best.fitness >= best_so_far + 0.0005 {
            best_so_far = best.fitness;
            stagnant_gens = 0;
        } else {
            stagnant_gens += 1;
        }

        if best.fitness >= evo.early_stop_fitness || stagnant_gens >= evo.stagnation_generations {
            early_stopped = true;
            break;
        }

        if generation == max_gens {
            break;
        }

        // Produce next generation: elitism + MAP-Elites niche champions + tournament + crossover + mutation
        let mut next_gen = Vec::with_capacity(pop_size);
        let mut seen = HashSet::new();
        for elite in ranked.iter().take(evo.elitism_count.min(ranked.len())) {
            if seen.insert(elite.genome_hash.clone()) {
                next_gen.push(elite.genome.clone());
            }
        }
        let mut niches: Vec<(&'static str, &RankedStrategy)> =
            map_elites.iter().map(|(&k, v)| (k, v)).collect();
        niches.sort_by(|a, b| b.1.fitness.total_cmp(&a.1.fitness));
        for (_, niche_champ) in niches {
            if next_gen.len() >= pop_size {
                break;
            }
            if niche_champ.genome.validate(Some(&bin_dir)).is_ok()
                && seen.insert(niche_champ.genome_hash.clone())
            {
                next_gen.push(niche_champ.genome.clone());
            }
        }
        if next_gen.len() < pop_size
            && let Some(super_genome) = assemble_cooperative_super_genome(&ranked, Some(&bin_dir))
            && seen.insert(super_genome.canonical_hash())
        {
            next_gen.push(super_genome);
        }

        let mut attempts = 0usize;
        while next_gen.len() < pop_size && attempts < pop_size * 6 {
            attempts += 1;
            let p1 = tournament_select(&ranked, evo.tournament_k, &mut rng);
            let mut child = if rng.gen_bool(evo.crossover_rate) {
                let p2 = tournament_select(&ranked, evo.tournament_k, &mut rng);
                crossover_genomes(&p1.genome, &p2.genome, &mut rng, global_child_id)
            } else {
                p1.genome.clone()
            };
            if rng.gen_bool(evo.mutation_rate) {
                child = mutate_genome_with_fingerprint(
                    &child,
                    &payloads,
                    Some(&bin_dir),
                    &mut rng,
                    global_child_id,
                    fingerprint,
                );
            }
            global_child_id += 1;
            if child.validate(Some(&bin_dir)).is_ok() && seen.insert(child.canonical_hash()) {
                next_gen.push(child);
            }
        }
        current_genomes = next_gen;
    }

    let mut pool = store.top_strategies_for_source(isp_key, 200, eval_source)?;
    let mut pool_hashes: HashSet<String> = pool.iter().map(|r| r.genome_hash.clone()).collect();
    for (_, item) in map_elites {
        if cached_report_covers_targets(&item.report, targets)
            && pool_hashes.insert(item.genome_hash.clone())
        {
            pool.push(item);
        }
    }
    if !aborted && !cancel_check.is_some_and(|f| f()) {
        let pool_for_coevo: Vec<RankedStrategy> = pool
            .iter()
            .filter(|r| cached_report_covers_targets(&r.report, targets))
            .cloned()
            .collect();
        if let Some(super_genome) =
            assemble_cooperative_super_genome(&pool_for_coevo, Some(&bin_dir))
        {
            let super_hash = super_genome.canonical_hash();
            if !pool_hashes.contains(&super_hash) {
                let super_ranked = if let Some(cached) = store.get_cached_eval_for_source(
                    &super_hash,
                    isp_key,
                    evo.cache_max_age_hours,
                    eval_source,
                )? && cached_report_covers_targets(&cached.report, targets)
                {
                    total_cache_hits += 1;
                    Some(RankedStrategy {
                        genome: super_genome.clone(),
                        genome_hash: super_hash.clone(),
                        isp_key: isp_key.to_string(),
                        fitness: cached.fitness,
                        success_ratio: cached.success_ratio,
                        complexity: super_genome.complexity_score(),
                        evaluated_at_unix: cached.evaluated_at_unix,
                        report: cached.report,
                    })
                } else {
                    let report = evaluator.evaluate(&super_genome, targets);
                    if report.network_down {
                        early_stopped = true;
                        if let Some(log) = audit {
                            log.warn("evolve", "network_down_detected_aborting");
                        }
                        None
                    } else {
                        total_new_evals += 1;
                        if !report.invalid_policy {
                            store.save_evaluation_with_source(
                                &super_genome,
                                isp_key,
                                &report,
                                eval_source,
                            )?;
                        }
                        Some(RankedStrategy {
                            genome: super_genome.clone(),
                            genome_hash: super_hash.clone(),
                            isp_key: isp_key.to_string(),
                            fitness: report.fitness,
                            success_ratio: report.raw_success_ratio,
                            complexity: super_genome.complexity_score(),
                            evaluated_at_unix: chrono::Utc::now().timestamp(),
                            report,
                        })
                    }
                };
                if let Some(sr) = super_ranked {
                    if let Some(log) = audit {
                        let h12: String = sr.genome_hash.chars().take(12).collect();
                        log.info(
                            "evolve",
                            &format!(
                                "coevolved_super_genome name={} hash={} fitness={:.4} success={:.3}",
                                sr.genome.name, h12, sr.fitness, sr.success_ratio
                            ),
                        );
                    }
                    pool_hashes.insert(sr.genome_hash.clone());
                    pool.push(sr);
                }
            }
        }
    }
    let mut top5 = select_diverse_top5(pool.clone());
    if eval_source == EvalSource::Live && !early_stopped && !cancel_check.is_some_and(|f| f()) {
        verify_top_finalists(
            targets,
            store,
            evaluator,
            isp_key,
            eval_source,
            &mut top5,
            audit,
            cancel_check,
        )?;
        for verified in &top5 {
            if let Some(entry) = pool
                .iter_mut()
                .find(|p| p.genome_hash == verified.genome_hash)
            {
                *entry = verified.clone();
            }
        }
    }
    let pareto_front = select_nsga2_pareto_front(&pool, 8, OptimizationProfile::Balanced);
    let needs_tunnel = top5
        .first()
        .map(|t| t.report.needs_tunnel.clone())
        .unwrap_or_default();

    if let Some(log) = audit {
        for (idx, item) in top5.iter().enumerate() {
            log.info(
                "evolve",
                &format!(
                    "top{} name={} hash={} fitness={:.4} success={:.3} complexity={}",
                    idx + 1,
                    item.genome.name,
                    &item.genome_hash[..12],
                    item.fitness,
                    item.success_ratio,
                    item.complexity
                ),
            );
        }
        log.log_memory("evolve");
    }

    Ok(EvolutionSummary {
        isp_key: isp_key.to_string(),
        generations_run: history.len(),
        early_stopped,
        total_cache_hits,
        total_new_evals,
        history,
        top5,
        needs_tunnel,
        pareto_front,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_top_finalists(
    targets: &[TargetSpec],
    store: &CacheStore,
    evaluator: &mut dyn StrategyEvaluator,
    isp_key: &str,
    eval_source: EvalSource,
    top5: &mut [RankedStrategy],
    audit: Option<&AuditLogger>,
    cancel_check: Option<&dyn Fn() -> bool>,
) -> Result<()> {
    let finalist_limit = top5.len().min(3);
    for cand in top5.iter_mut().take(finalist_limit) {
        if cancel_check.is_some_and(|f| f()) {
            break;
        }
        if cand.report.invalid_policy || cand.fitness <= 0.0 {
            continue;
        }
        let fresh = evaluator.evaluate(&cand.genome, targets);
        if cancel_check.is_some_and(|f| f()) || fresh.network_down || fresh.invalid_policy {
            break;
        }
        let prev = cand.fitness;
        cand.fitness = fresh.fitness;
        cand.success_ratio = fresh.raw_success_ratio;
        cand.evaluated_at_unix = chrono::Utc::now().timestamp();
        cand.report = fresh.clone();
        store.save_evaluation_with_source(&cand.genome, isp_key, &fresh, eval_source)?;
        if let Some(log) = audit {
            let h12: String = cand.genome_hash.chars().take(12).collect();
            log.info(
                "evolve",
                &format!(
                    "finalist_verified hash={h12} prev_fitness={prev:.4} fresh_fitness={:.4}",
                    cand.fitness
                ),
            );
        }
    }
    top5.sort_by(|a, b| {
        b.fitness
            .total_cmp(&a.fitness)
            .then_with(|| a.complexity.cmp(&b.complexity))
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AppConfig;
    use tempfile::tempdir;

    struct AlwaysInvalidEvaluator;

    impl StrategyEvaluator for AlwaysInvalidEvaluator {
        fn evaluate(&mut self, _genome: &StrategyGenome, _targets: &[TargetSpec]) -> ScanReport {
            ScanReport {
                timestamp: chrono::Utc::now().to_rfc3339(),
                interface_mode: "live".to_string(),
                direct_if_index: None,
                fitness: -1.0,
                raw_success_ratio: 0.0,
                latency_penalty: 0.0,
                complexity_penalty: 0.0,
                domains: Vec::new(),
                needs_tunnel: Vec::new(),
                invalid_policy: true,
                network_down: false,
                avg_throughput_mbps: None,
                throughput_penalty: 0.0,
                broken_ipv6_detected: false,
                whitelist_suspected: false,
                diagnosis_summary: Vec::new(),
            }
        }
    }

    #[test]
    fn test_invalid_policy_is_not_saved_to_sqlite() {
        let dir = tempdir().unwrap();
        let store = CacheStore::open(&dir.path().join("cache.db")).unwrap();
        let cfg = AppConfig::default();
        let targets = vec![TargetSpec {
            name: "YT".to_string(),
            host: "www.youtube.com".to_string(),
            port: 443,
            path: "/".to_string(),
            tls12: true,
            tls13: true,
            http2: false,
            quic: false,
            discord_udp: false,
            bulk_64kb: false,
            weight: 1.0,
        }];
        let mut eval = AlwaysInvalidEvaluator;
        let _sum = run_evolution(
            &cfg,
            &targets,
            &store,
            &mut eval,
            "AS_INVALID_TEST",
            Some(4),
            Some(1),
            Some(1),
            None,
        )
        .unwrap();
        let rows = store.top_strategies("AS_INVALID_TEST", 10).unwrap();
        assert!(
            rows.is_empty(),
            "invalid_policy evaluations must not be cached"
        );
    }
}
