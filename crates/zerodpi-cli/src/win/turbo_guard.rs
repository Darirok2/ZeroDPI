//! Z-810: Game Turbo Guard (`Game Turbo Mode` + Jitter Monitor).
//!
//! Switches the live engine to a lightweight, low-latency policy whenever
//! competitive games or kernel anti-cheats are detected, with anti-flapping
//! exit hysteresis and an optional RTT/jitter monitor.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zerodpi_core::repair_branch;
use zerodpi_engine::genome::{
    DesyncAction, StrategyGenome, validate_autottl_spec, validate_payload_ref,
};
use zerodpi_engine::policy::{CompiledPolicy, PolicyHotSwap};

pub const DEFAULT_JITTER_WINDOW: usize = 16;
pub const DEFAULT_JITTER_SPIKE_THRESHOLD_MS: f64 = 25.0;
#[allow(dead_code)]
pub const MIN_JITTER_SPIKE_SAMPLES: usize = 3;
pub const TURBO_CLEAR_HYSTERESIS_POLLS: u8 = 2;
pub const TURBO_MAX_REPEATS: u8 = 2;
pub const TURBO_MAX_CUTOFF_PKTS: u16 = 4;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum GameTurboState {
    #[default]
    Normal,
    Active {
        games: Vec<String>,
    },
}

impl GameTurboState {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    #[allow(dead_code)]
    pub fn active_games(&self) -> &[String] {
        match self {
            Self::Normal => &[],
            Self::Active { games } => games,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct JitterSnapshot {
    pub sample_count: usize,
    pub last_rtt_ms: f64,
    pub mean_rtt_ms: f64,
    pub jitter_ms: f64,
    pub spike_detected: bool,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct JitterMonitor {
    samples: VecDeque<f64>,
    max_samples: usize,
    threshold_ms: f64,
}

impl Default for JitterMonitor {
    fn default() -> Self {
        Self::new(DEFAULT_JITTER_SPIKE_THRESHOLD_MS)
    }
}

#[allow(dead_code)]
impl JitterMonitor {
    pub fn new(threshold_ms: f64) -> Self {
        let valid_threshold = if threshold_ms.is_finite() && threshold_ms > 0.0 {
            threshold_ms
        } else {
            DEFAULT_JITTER_SPIKE_THRESHOLD_MS
        };
        Self {
            samples: VecDeque::with_capacity(DEFAULT_JITTER_WINDOW),
            max_samples: DEFAULT_JITTER_WINDOW,
            threshold_ms: valid_threshold,
        }
    }

    pub fn record_sample(&mut self, rtt_ms: f64) -> JitterSnapshot {
        if rtt_ms.is_finite() && rtt_ms >= 0.0 {
            if self.samples.len() == self.max_samples {
                self.samples.pop_front();
            }
            self.samples.push_back(rtt_ms);
        }
        self.snapshot()
    }

    pub fn reset(&mut self) {
        self.samples.clear();
    }

    pub fn snapshot(&self) -> JitterSnapshot {
        let count = self.samples.len();
        if count == 0 {
            return JitterSnapshot {
                sample_count: 0,
                last_rtt_ms: 0.0,
                mean_rtt_ms: 0.0,
                jitter_ms: 0.0,
                spike_detected: false,
            };
        }

        let last_rtt_ms = *self.samples.back().unwrap_or(&0.0);
        let mean_rtt_ms = self.samples.iter().sum::<f64>() / (count as f64);

        let jitter_ms = if count < 2 {
            0.0
        } else {
            let mut delta_sum = 0.0;
            for i in 1..count {
                delta_sum += (self.samples[i] - self.samples[i - 1]).abs();
            }
            delta_sum / ((count - 1) as f64)
        };

        let spike_detected = count >= MIN_JITTER_SPIKE_SAMPLES && jitter_ms >= self.threshold_ms;

        JitterSnapshot {
            sample_count: count,
            last_rtt_ms,
            mean_rtt_ms,
            jitter_ms,
            spike_detected,
        }
    }
}

/// Measures a bounded TCP connect latency sample to `addr`, returning `None` if
/// the endpoint is unreachable, offline, or times out.
#[allow(dead_code)]
pub fn measure_probe_rtt_ms(addr: SocketAddr, timeout: Duration) -> Option<f64> {
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, timeout)
        .ok()
        .map(|_stream| start.elapsed().as_secs_f64() * 1000.0)
}

fn format_with_suffix_bounded(base: &str, suffix: &str, max_len: usize) -> String {
    let max_prefix = max_len.saturating_sub(suffix.len());
    let mut prefix: String = base.chars().filter(|c| !c.is_control()).collect();
    if prefix.len() > max_prefix {
        let mut truncated = String::new();
        for ch in prefix.chars() {
            if truncated.len() + ch.len_utf8() > max_prefix {
                break;
            }
            truncated.push(ch);
        }
        prefix = truncated;
    }
    format!("{prefix}{suffix}")
}

fn clamp_cutoff_spec(spec: Option<&str>, max_pkts: u16) -> Option<String> {
    let Some(raw) = spec else {
        return Some(format!("n{max_pkts}"));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Some(format!("n{max_pkts}"));
    }
    let prefix_len = trimmed
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let prefix = &trimmed[..prefix_len];
    let digits = &trimmed[prefix_len..];
    match digits.parse::<u16>() {
        Ok(pkts) if pkts >= 1 => {
            let clamped = pkts.min(max_pkts);
            if prefix.is_empty() {
                Some(clamped.to_string())
            } else {
                Some(format!("{prefix}{clamped}"))
            }
        }
        _ => Some(format!("n{max_pkts}")),
    }
}

/// Builds a lightweight, low-latency `StrategyGenome` derived from `base` for
/// active gaming sessions:
/// - strips heavy stream/anti-16KB actions (`StreamThrottleBypass`, `YoutubeWs`, `Wssize`)
/// - clamps `repeats <= 2` and `cutoff <= 4` packets
/// - preserves core TLS split and `UdpDiscordVoice` so voice chat stays working
/// - repairs invariants so `validate(None)` always succeeds
pub fn build_game_turbo_genome(base: &StrategyGenome) -> StrategyGenome {
    let mut turbo = base.clone();
    turbo.id = format_with_suffix_bounded(&base.id, "-turbo", 96);
    turbo.name = format_with_suffix_bounded(&base.name, " [Turbo]", 120);

    for bp in &mut turbo.branches {
        bp.actions.retain(|act| {
            !matches!(
                act,
                DesyncAction::StreamThrottleBypass { .. }
                    | DesyncAction::YoutubeWs { .. }
                    | DesyncAction::Wssize { .. }
            )
        });

        bp.repeats = bp.repeats.clamp(1, TURBO_MAX_REPEATS);
        bp.cutoff = clamp_cutoff_spec(bp.cutoff.as_deref(), TURBO_MAX_CUTOFF_PKTS);

        if bp.ttl == Some(0) {
            bp.ttl = None;
        }
        if let Some(ref auto_spec) = bp.autottl
            && validate_autottl_spec(auto_spec).is_err()
        {
            bp.autottl = None;
        }
        if let Some(th) = bp.rst_ttl_threshold {
            bp.rst_ttl_threshold = Some(th.clamp(2, 32));
        }
        if let Some(ref payload) = bp.fake_payload
            && validate_payload_ref(payload).is_err()
        {
            bp.fake_payload = None;
        }
        if let Some(ref pattern) = bp.seqovl_pattern
            && validate_payload_ref(pattern).is_err()
        {
            bp.seqovl_pattern = None;
        }

        if bp.enabled {
            repair_branch(bp);
        }
    }

    turbo
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GameTurboTransition {
    None,
    Entered(Vec<String>),
    Exited,
}

pub struct GameTurboController {
    state: GameTurboState,
    clear_polls: u8,
    normal_policy: Arc<CompiledPolicy>,
    turbo_policy: Arc<CompiledPolicy>,
    #[allow(dead_code)]
    jitter: JitterMonitor,
    active_games: Vec<String>,
}

impl GameTurboController {
    pub fn new(normal_policy: Arc<CompiledPolicy>, turbo_policy: Arc<CompiledPolicy>) -> Self {
        Self {
            state: GameTurboState::Normal,
            clear_polls: 0,
            normal_policy,
            turbo_policy,
            jitter: JitterMonitor::default(),
            active_games: Vec::new(),
        }
    }

    #[allow(dead_code)]
    pub fn state(&self) -> &GameTurboState {
        &self.state
    }

    #[allow(dead_code)]
    pub fn active_games(&self) -> &[String] {
        &self.active_games
    }

    #[allow(dead_code)]
    pub fn jitter(&self) -> &JitterMonitor {
        &self.jitter
    }

    #[allow(dead_code)]
    pub fn jitter_mut(&mut self) -> &mut JitterMonitor {
        &mut self.jitter
    }

    /// Updates both normal and turbo policies (e.g. on startup or `ReloadLists`)
    /// and returns the policy matching the current `GameTurboState`.
    pub fn update_policies(
        &mut self,
        normal: Arc<CompiledPolicy>,
        turbo: Arc<CompiledPolicy>,
    ) -> Arc<CompiledPolicy> {
        self.normal_policy = normal;
        self.turbo_policy = turbo;
        if self.state.is_active() {
            Arc::clone(&self.turbo_policy)
        } else {
            Arc::clone(&self.normal_policy)
        }
    }

    /// Evaluates one game-detection poll step:
    /// - Enters `Active` immediately when any game is detected, swapping `hot_swap` to `turbo_policy`.
    /// - Requires `TURBO_CLEAR_HYSTERESIS_POLLS` (2) consecutive clear polls before restoring `normal_policy`.
    pub fn poll_step(
        &mut self,
        detected_games: &[String],
        hot_swap: &PolicyHotSwap,
    ) -> GameTurboTransition {
        if !detected_games.is_empty() {
            self.clear_polls = 0;
            let games = detected_games.to_vec();
            self.active_games = games.clone();
            let was_active = self.state.is_active();
            self.state = GameTurboState::Active {
                games: games.clone(),
            };
            if !was_active {
                hot_swap.swap(Arc::clone(&self.turbo_policy));
                return GameTurboTransition::Entered(games);
            }
            return GameTurboTransition::None;
        }

        if self.state.is_active() {
            self.clear_polls = self.clear_polls.saturating_add(1);
            if self.clear_polls >= TURBO_CLEAR_HYSTERESIS_POLLS {
                self.clear_polls = 0;
                self.active_games.clear();
                self.state = GameTurboState::Normal;
                hot_swap.swap(Arc::clone(&self.normal_policy));
                return GameTurboTransition::Exited;
            }
        } else {
            self.clear_polls = 0;
        }

        GameTurboTransition::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zerodpi_engine::genome::{BranchKind, BranchPolicy, FoolingMode, SplitPos};
    use zerodpi_engine::matcher::{HostMatcher, IpMatcher, RuleMatcher};

    fn test_matcher() -> RuleMatcher {
        let mut include_hosts = HostMatcher::new();
        include_hosts.insert("example.com");
        RuleMatcher {
            include_hosts,
            exclude_hosts: HostMatcher::new(),
            include_ips: IpMatcher::new(),
            exclude_ips: IpMatcher::new(),
        }
    }

    fn compile_test_policy(genome: &StrategyGenome) -> Arc<CompiledPolicy> {
        let m = test_matcher();
        Arc::new(CompiledPolicy::from_genome_in_memory(
            genome,
            m.clone(),
            m.clone(),
            m,
        ))
    }

    #[test]
    fn test_build_game_turbo_genome_strips_heavy_actions_and_validates() {
        let base = StrategyGenome {
            id: "heavy-youtube-anti16kb".into(),
            name: "Heavy YouTube Anti-16KB".into(),
            branches: vec![
                BranchPolicy {
                    branch: BranchKind::UdpDiscordVoice,
                    enabled: true,
                    actions: vec![DesyncAction::Fake],
                    fooling: vec![FoolingMode::None],
                    repeats: 6,
                    cutoff: Some("n12".into()),
                    ..Default::default()
                },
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
                        DesyncAction::Wssize {
                            window: 2,
                            scale: 5,
                        },
                    ],
                    fooling: vec![FoolingMode::BadSeq],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 6,
                    cutoff: Some("n10".into()),
                    badseq_increment: Some(1000),
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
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
                    fooling: vec![FoolingMode::BadSeq],
                    badseq_increment: Some(1000),
                    seqovl: Some(681),
                    ..Default::default()
                },
            ],
        };

        let turbo = build_game_turbo_genome(&base);
        assert_eq!(turbo.id, "heavy-youtube-anti16kb-turbo");
        assert_eq!(turbo.name, "Heavy YouTube Anti-16KB [Turbo]");
        assert!(turbo.validate(None).is_ok(), "{:?}", turbo.validate(None));

        let voice = turbo
            .branches
            .iter()
            .find(|b| b.branch == BranchKind::UdpDiscordVoice)
            .expect("UdpDiscordVoice branch");
        assert!(voice.enabled);
        assert_eq!(voice.actions, vec![DesyncAction::Fake]);
        assert!(voice.repeats <= 2);
        assert_eq!(voice.cutoff.as_deref(), Some("n4"));

        let google = turbo
            .branches
            .iter()
            .find(|b| b.branch == BranchKind::TcpGoogle)
            .expect("TcpGoogle branch");
        assert!(!google.actions.iter().any(|a| matches!(
            a,
            DesyncAction::StreamThrottleBypass { .. }
                | DesyncAction::YoutubeWs { .. }
                | DesyncAction::Wssize { .. }
        )));
        assert!(google.actions.contains(&DesyncAction::Multisplit));
        assert!(google.actions.contains(&DesyncAction::TlsRecordSplit));
        assert!(google.repeats <= 2);
        assert_eq!(google.cutoff.as_deref(), Some("n4"));

        // Branch that only had heavy actions is repaired to valid Multisplit without stale BadSeq.
        let general = turbo
            .branches
            .iter()
            .find(|b| b.branch == BranchKind::TcpGeneral443)
            .expect("TcpGeneral443 branch");
        assert_eq!(general.actions, vec![DesyncAction::Multisplit]);
        assert!(general.fooling.is_empty());
        assert_eq!(general.badseq_increment, None);

        let compiled = compile_test_policy(&turbo);
        assert!(compiled.any_wssize.is_none());
        assert!(compiled.any_youtube_ws.is_none());
        let compiled_google = compiled.branches.get(&BranchKind::TcpGoogle).unwrap();
        assert!(compiled_google.stream_throttle.is_none());
        assert!(compiled_google.youtube_ws.is_none());
        assert_eq!(compiled_google.cutoff_pkts, 4);
    }

    #[test]
    fn test_jitter_monitor_empty_stable_and_spike_detection() {
        let mut monitor = JitterMonitor::new(25.0);
        let empty = monitor.snapshot();
        assert_eq!(empty.sample_count, 0);
        assert_eq!(empty.jitter_ms, 0.0);
        assert!(!empty.spike_detected);

        // Two samples with large diff must NOT trigger spike (< 3 samples)
        let s1 = monitor.record_sample(10.0);
        assert_eq!(s1.sample_count, 1);
        assert!(!s1.spike_detected);
        let s2 = monitor.record_sample(50.0);
        assert_eq!(s2.sample_count, 2);
        assert!(!s2.spike_detected);

        // Reset and verify stable low jitter
        monitor.reset();
        for rtt in [12.0, 14.0, 13.0, 15.0] {
            monitor.record_sample(rtt);
        }
        let stable = monitor.snapshot();
        assert_eq!(stable.sample_count, 4);
        assert!((stable.mean_rtt_ms - 13.5).abs() < 1e-6);
        // |14-12| + |13-14| + |15-13| = 2 + 1 + 2 = 5 / 3
        assert!((stable.jitter_ms - (5.0 / 3.0)).abs() < 1e-6);
        assert!(!stable.spike_detected);

        // Feed spike samples (> 16 total tests bounded window too)
        for i in 0..16 {
            monitor.record_sample(if i % 2 == 0 { 10.0 } else { 70.0 });
        }
        let spiked = monitor.snapshot();
        assert_eq!(spiked.sample_count, DEFAULT_JITTER_WINDOW);
        assert!(spiked.jitter_ms >= 25.0);
        assert!(spiked.spike_detected);
    }

    #[test]
    fn test_measure_probe_rtt_ms_graceful_on_unreachable_port() {
        // Bind and immediately drop a localhost listener to get an unused closed port.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let addr = listener.local_addr().expect("local_addr");
        drop(listener);

        let res = measure_probe_rtt_ms(addr, Duration::from_millis(50));
        assert!(res.is_none());
    }

    #[test]
    fn test_game_turbo_controller_entry_hysteresis_and_reload_preserves_active() {
        let base_genome = zerodpi_engine::builtin_fallback_seeds(&[])
            .into_iter()
            .next()
            .expect("seed");
        let turbo_genome = build_game_turbo_genome(&base_genome);

        let normal_p1 = compile_test_policy(&base_genome);
        let turbo_p1 = compile_test_policy(&turbo_genome);

        let hot_swap = PolicyHotSwap::new(Arc::clone(&normal_p1));
        let mut ctrl = GameTurboController::new(Arc::clone(&normal_p1), Arc::clone(&turbo_p1));

        assert!(!ctrl.state().is_active());
        assert_eq!(hot_swap.snapshot().genome_hash, normal_p1.genome_hash);

        // Immediate entry on game detection
        let t1 = ctrl.poll_step(&["VALORANT.exe".to_string()], &hot_swap);
        assert_eq!(
            t1,
            GameTurboTransition::Entered(vec!["VALORANT.exe".into()])
        );
        assert!(ctrl.state().is_active());
        assert_eq!(ctrl.active_games(), &["VALORANT.exe".to_string()]);
        assert_eq!(hot_swap.snapshot().genome_hash, turbo_p1.genome_hash);

        // First clear poll must NOT exit (hysteresis = 2)
        let t2 = ctrl.poll_step(&[], &hot_swap);
        assert_eq!(t2, GameTurboTransition::None);
        assert!(ctrl.state().is_active());
        assert_eq!(hot_swap.snapshot().genome_hash, turbo_p1.genome_hash);

        // If a game re-appears before 2nd clear poll, hysteresis resets
        let t3 = ctrl.poll_step(&["vgc.exe".to_string()], &hot_swap);
        assert_eq!(t3, GameTurboTransition::None);
        assert!(ctrl.state().is_active());
        assert_eq!(ctrl.active_games(), &["vgc.exe".to_string()]);

        // ReloadLists while Active must update both policies and return the turbo policy
        let mut reloaded_base = base_genome.clone();
        reloaded_base.id = "reloaded-base".into();
        reloaded_base.name = "Reloaded Base".into();
        if let Some(first) = reloaded_base.branches.first_mut() {
            first.repeats = 7;
        }
        let reloaded_turbo = build_game_turbo_genome(&reloaded_base);
        let normal_p2 = compile_test_policy(&reloaded_base);
        let turbo_p2 = compile_test_policy(&reloaded_turbo);

        let active_after_reload =
            ctrl.update_policies(Arc::clone(&normal_p2), Arc::clone(&turbo_p2));
        hot_swap.swap(active_after_reload);
        assert!(ctrl.state().is_active());
        assert_eq!(hot_swap.snapshot().genome_id, turbo_p2.genome_id);
        assert_eq!(hot_swap.snapshot().genome_hash, turbo_p2.genome_hash);

        // Two consecutive clear polls exit back to Normal using the RELOADED normal policy
        assert_eq!(ctrl.poll_step(&[], &hot_swap), GameTurboTransition::None);
        assert!(ctrl.state().is_active());
        assert_eq!(ctrl.poll_step(&[], &hot_swap), GameTurboTransition::Exited);
        assert!(!ctrl.state().is_active());
        assert!(ctrl.active_games().is_empty());
        assert_eq!(hot_swap.snapshot().genome_id, normal_p2.genome_id);
        assert_eq!(hot_swap.snapshot().genome_hash, normal_p2.genome_hash);
    }
}
