//! Time-of-day contextual Thompson Sampling bandit for self-healing strategy selection.
//!
//! DPI throttling profiles frequently vary by local time of day (e.g., relaxed daytime vs.
//! aggressive evening peak). Each `(isp_key, time_bucket, genome_hash)` arm maintains a
//! Beta(`alpha`, `beta`) posterior with gentle exponential decay so `zerodpi watch` adapts
//! to shifting DPI behavior without forgetting time-specific winners.

use std::fmt;

use chrono::Timelike;
use serde::{Deserialize, Serialize};

use crate::evolve::Rng64;
use crate::store::RankedStrategy;

const MIN_BETA_SHAPE: f64 = 0.05;
const POSTERIOR_DECAY_SUM_THRESHOLD: f64 = 40.0;
const POSTERIOR_DECAY_FACTOR: f64 = 0.95;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeOfDayBucket {
    Night,
    Morning,
    Day,
    EveningPeak,
}

impl TimeOfDayBucket {
    /// Maps a local 24-hour clock hour (`0..24`, wrapping modulo 24) to a time bucket.
    pub fn from_local_hour(hour: u32) -> Self {
        match hour % 24 {
            0..=5 => Self::Night,
            6..=11 => Self::Morning,
            12..=17 => Self::Day,
            _ => Self::EveningPeak,
        }
    }

    /// Returns the bucket corresponding to the current local wall-clock hour.
    pub fn current_local() -> Self {
        Self::from_local_hour(chrono::Local::now().hour())
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Night => "night",
            Self::Morning => "morning",
            Self::Day => "day",
            Self::EveningPeak => "evening_peak",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "night" => Self::Night,
            "morning" => Self::Morning,
            "day" => Self::Day,
            "evening_peak" | "evening" => Self::EveningPeak,
            _ => Self::Day,
        }
    }
}

impl fmt::Display for TimeOfDayBucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanditArmStats {
    pub isp_key: String,
    pub time_bucket: TimeOfDayBucket,
    pub genome_hash: String,
    pub alpha: f64,
    pub beta: f64,
    pub pulls: u64,
    pub avg_fitness: f64,
    pub updated_at_unix: i64,
}

impl BanditArmStats {
    /// Returns the Beta posterior mean `alpha / (alpha + beta)`.
    pub fn posterior_mean(&self) -> f64 {
        let a = sanitize_shape(self.alpha);
        let b = sanitize_shape(self.beta);
        a / (a + b)
    }
}

#[derive(Debug, Clone)]
pub struct BanditSelection<'a> {
    pub candidate: &'a RankedStrategy,
    pub sampled_score: f64,
    pub posterior_mean: f64,
    pub pulls: u64,
    pub bucket: TimeOfDayBucket,
}

#[inline]
fn sanitize_shape(shape: f64) -> f64 {
    if shape.is_finite() {
        shape.max(MIN_BETA_SHAPE)
    } else {
        1.0
    }
}

fn sample_standard_normal(rng: &mut Rng64) -> f64 {
    let u1 = rng.gen_f64().clamp(1e-12, 1.0 - 1e-12);
    let u2 = rng.gen_f64();
    (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos()
}

fn sample_gamma_ge1(shape: f64, rng: &mut Rng64) -> f64 {
    let d = (shape - 1.0 / 3.0).max(1e-6);
    let c = 1.0 / (9.0 * d).sqrt();

    for _ in 0..10_000 {
        let z = sample_standard_normal(rng);
        let v_base = 1.0 + c * z;
        if v_base <= 0.0 {
            continue;
        }
        let v = v_base * v_base * v_base;
        let u = rng.gen_f64().clamp(1e-12, 1.0 - 1e-12);
        let z2 = z * z;
        if u < 1.0 - 0.0331 * z2 * z2 {
            return (d * v).max(1e-12);
        }
        if u.ln() < 0.5 * z2 + d * (1.0 - v + v.ln()) {
            return (d * v).max(1e-12);
        }
    }

    d.max(1e-12)
}

fn sample_gamma(shape: f64, rng: &mut Rng64) -> f64 {
    let k = sanitize_shape(shape);
    if k < 1.0 {
        let g = sample_gamma_ge1(k + 1.0, rng);
        let u = rng.gen_f64().clamp(1e-12, 1.0 - 1e-12);
        (g * u.powf(1.0 / k)).max(1e-12)
    } else {
        sample_gamma_ge1(k, rng)
    }
}

/// Pure-Rust Marsaglia–Tsang Gamma-based `Beta(alpha, beta)` sampler.
///
/// Clamps shape parameters to `>= 0.05`, handles `shape < 1.0` via
/// `Gamma(shape + 1.0) * U^(1 / shape)`, and always returns a finite value in `(0.0, 1.0)`.
pub fn sample_beta(alpha: f64, beta: f64, rng: &mut Rng64) -> f64 {
    let a = sanitize_shape(alpha);
    let b = sanitize_shape(beta);
    let x = sample_gamma(a, rng);
    let y = sample_gamma(b, rng);
    let sum = x + y;
    let raw = if sum.is_finite() && sum > 0.0 {
        x / sum
    } else {
        a / (a + b)
    };
    if raw.is_finite() {
        raw.clamp(1e-12, 1.0 - 1e-12)
    } else {
        (a / (a + b)).clamp(1e-12, 1.0 - 1e-12)
    }
}

/// Maps a scan/probation fitness score into a bounded `[0.0, 1.0]` bandit reward.
///
/// Returns `None` during `network_down` outages or non-finite fitness so connectivity drops
/// never corrupt bandit posteriors. Passing strategies (`fitness >= threshold`) receive rewards
/// in `[0.65, 1.0]`, while failing strategies receive `[0.0, 0.45]`.
pub fn compute_bandit_reward(fitness: f64, threshold: f64, network_down: bool) -> Option<f64> {
    if network_down || !fitness.is_finite() {
        return None;
    }
    let norm_fit = fitness.clamp(0.0, 1.0);
    let thresh = if threshold.is_finite() {
        threshold.clamp(0.05, 0.99)
    } else {
        0.75
    };
    let reward = if fitness >= thresh {
        let span = (1.0 - thresh).max(1e-6);
        let above = ((norm_fit - thresh) / span).clamp(0.0, 1.0);
        0.65 + 0.35 * above
    } else {
        let below = (norm_fit / thresh.max(1e-6)).clamp(0.0, 1.0);
        0.45 * below
    };
    Some(reward.clamp(0.0, 1.0))
}

/// Updates a Beta(`alpha`, `beta`) posterior with `reward in [0.0, 1.0]` and applies gentle
/// exponential decay (`* 0.95`) once `alpha + beta > 40.0` so arms remain adaptive over time.
pub fn update_arm_posterior(alpha: f64, beta: f64, reward: f64) -> (f64, f64) {
    let a = sanitize_shape(alpha);
    let b = sanitize_shape(beta);
    let r = if reward.is_finite() {
        reward.clamp(0.0, 1.0)
    } else {
        0.0
    };

    let mut next_alpha = a + r;
    let mut next_beta = b + (1.0 - r);
    if next_alpha + next_beta > POSTERIOR_DECAY_SUM_THRESHOLD {
        next_alpha *= POSTERIOR_DECAY_FACTOR;
        next_beta *= POSTERIOR_DECAY_FACTOR;
    }
    (
        next_alpha.max(MIN_BETA_SHAPE),
        next_beta.max(MIN_BETA_SHAPE),
    )
}

/// Selects a recovery candidate via Thompson Sampling for `bucket`.
///
/// Candidates with existing observations (`pulls > 0`) draw from their persisted
/// `(alpha, beta)` posterior in `bucket`. Unseen candidates (`pulls == 0`) receive a gentle
/// fitness-informed prior `alpha = 1.0 + fitness`, `beta = 2.0 - fitness`.
pub fn select_thompson_candidate<'a>(
    candidates: &'a [RankedStrategy],
    arms: &[BanditArmStats],
    bucket: TimeOfDayBucket,
    seed: u64,
) -> Option<BanditSelection<'a>> {
    if candidates.is_empty() {
        return None;
    }

    let mut rng = Rng64::from_seed(seed);
    let mut best: Option<BanditSelection<'a>> = None;

    for cand in candidates {
        let matched = arms.iter().find(|arm| {
            arm.time_bucket == bucket && arm.genome_hash.eq_ignore_ascii_case(&cand.genome_hash)
        });

        let (alpha, beta, pulls) = match matched {
            Some(arm) if arm.pulls > 0 => (
                sanitize_shape(arm.alpha),
                sanitize_shape(arm.beta),
                arm.pulls,
            ),
            _ => {
                let f = if cand.fitness.is_finite() {
                    cand.fitness.clamp(0.0, 1.0)
                } else {
                    0.5
                };
                (1.0 + f, 2.0 - f, 0)
            }
        };

        let sampled_score = sample_beta(alpha, beta, &mut rng);
        let posterior_mean = alpha / (alpha + beta);

        let replace = match &best {
            None => true,
            Some(cur) => {
                sampled_score > cur.sampled_score
                    || ((sampled_score - cur.sampled_score).abs() < 1e-12
                        && cand.fitness > cur.candidate.fitness)
            }
        };

        if replace {
            best = Some(BanditSelection {
                candidate: cand,
                sampled_score,
                posterior_mean,
                pulls,
                bucket,
            });
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ScanReport;
    use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, FoolingMode, StrategyGenome};

    fn make_ranked(id: &str, hash: &str, fitness: f64) -> RankedStrategy {
        let genome = StrategyGenome {
            id: id.to_string(),
            name: format!("Strat-{id}"),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                fooling: vec![FoolingMode::BadSeq],
                repeats: 1,
                ..Default::default()
            }],
        };
        let report = ScanReport {
            timestamp: String::new(),
            interface_mode: "test".to_string(),
            direct_if_index: None,
            fitness,
            raw_success_ratio: fitness,
            latency_penalty: 0.0,
            complexity_penalty: 0.0,
            domains: vec![],
            needs_tunnel: vec![],
            invalid_policy: false,
            network_down: false,
            avg_throughput_mbps: None,
            throughput_penalty: 0.0,
            broken_ipv6_detected: false,
            whitelist_suspected: false,
            diagnosis_summary: vec![],
        };
        RankedStrategy {
            genome,
            genome_hash: hash.to_string(),
            isp_key: "AS64500".to_string(),
            fitness,
            success_ratio: fitness,
            complexity: 1,
            evaluated_at_unix: 1000,
            report,
        }
    }

    fn make_arm(
        hash: &str,
        bucket: TimeOfDayBucket,
        alpha: f64,
        beta: f64,
        pulls: u64,
    ) -> BanditArmStats {
        BanditArmStats {
            isp_key: "AS64500".to_string(),
            time_bucket: bucket,
            genome_hash: hash.to_string(),
            alpha,
            beta,
            pulls,
            avg_fitness: alpha / (alpha + beta),
            updated_at_unix: 1000,
        }
    }

    #[test]
    fn test_time_of_day_bucket_from_local_hour_and_roundtrip() {
        for h in 0..6 {
            assert_eq!(TimeOfDayBucket::from_local_hour(h), TimeOfDayBucket::Night);
        }
        for h in 6..12 {
            assert_eq!(
                TimeOfDayBucket::from_local_hour(h),
                TimeOfDayBucket::Morning
            );
        }
        for h in 12..18 {
            assert_eq!(TimeOfDayBucket::from_local_hour(h), TimeOfDayBucket::Day);
        }
        for h in 18..24 {
            assert_eq!(
                TimeOfDayBucket::from_local_hour(h),
                TimeOfDayBucket::EveningPeak
            );
        }
        assert_eq!(TimeOfDayBucket::from_local_hour(24), TimeOfDayBucket::Night);
        assert_eq!(
            TimeOfDayBucket::from_str_lossy("evening_peak"),
            TimeOfDayBucket::EveningPeak
        );
        assert_eq!(
            TimeOfDayBucket::from_str_lossy("night"),
            TimeOfDayBucket::Night
        );
        assert_eq!(TimeOfDayBucket::EveningPeak.to_string(), "evening_peak");
    }

    #[test]
    fn test_sample_beta_validity_and_statistical_dominance() {
        let mut rng = Rng64::from_seed(42);
        // Exercise small shapes (< 1.0), unit shapes, and skewed posteriors.
        for &(a, b) in &[
            (0.01, 0.01),
            (0.2, 0.8),
            (1.0, 1.0),
            (12.0, 2.0),
            (2.0, 15.0),
        ] {
            for _ in 0..100 {
                let s = sample_beta(a, b, &mut rng);
                assert!(s.is_finite(), "sample must be finite for ({a}, {b})");
                assert!(s > 0.0 && s < 1.0, "sample {s} must be inside (0, 1)");
            }
        }

        // Statistical dominance over 500 draws: Beta(20, 3) >> Beta(3, 20)
        let mut strong_wins = 0usize;
        for _ in 0..500 {
            let s_strong = sample_beta(20.0, 3.0, &mut rng);
            let s_weak = sample_beta(3.0, 20.0, &mut rng);
            if s_strong > s_weak {
                strong_wins += 1;
            }
        }
        assert!(
            strong_wins > 480,
            "expected strong arm to dominate over 500 draws, got {strong_wins}/500"
        );
    }

    #[test]
    fn test_compute_bandit_reward_skips_network_down_and_shapes_threshold() {
        assert!(compute_bandit_reward(0.95, 0.75, true).is_none());
        assert!(compute_bandit_reward(f64::NAN, 0.75, false).is_none());
        assert!(compute_bandit_reward(f64::INFINITY, 0.75, false).is_none());

        let fail_high = compute_bandit_reward(0.74, 0.75, false).unwrap();
        let pass_edge = compute_bandit_reward(0.75, 0.75, false).unwrap();
        let pass_top = compute_bandit_reward(1.0, 0.75, false).unwrap();

        assert!((0.0..=1.0).contains(&fail_high));
        assert!((0.0..=1.0).contains(&pass_edge));
        assert!(pass_edge > fail_high + 0.15);
        assert!(pass_top > pass_edge);
    }

    #[test]
    fn test_update_arm_posterior_decay_cap() {
        let mut alpha = 1.0;
        let mut beta = 1.0;
        for _ in 0..200 {
            (alpha, beta) = update_arm_posterior(alpha, beta, 0.9);
            assert!(alpha.is_finite() && beta.is_finite());
            assert!(
                alpha + beta <= 40.0,
                "sum {} exceeded decay cap 40.0",
                alpha + beta
            );
        }
        assert!(alpha > beta);
    }

    #[test]
    fn test_select_thompson_candidate_separates_evening_and_daytime() {
        let c_day = make_ranked("day", "hash_day_winner", 0.85);
        let c_eve = make_ranked("eve", "hash_eve_winner", 0.85);
        let candidates = vec![c_day, c_eve];

        let arms = vec![
            make_arm("hash_day_winner", TimeOfDayBucket::Day, 25.0, 2.0, 25),
            make_arm("hash_eve_winner", TimeOfDayBucket::Day, 2.0, 25.0, 25),
            make_arm(
                "hash_day_winner",
                TimeOfDayBucket::EveningPeak,
                2.0,
                25.0,
                25,
            ),
            make_arm(
                "hash_eve_winner",
                TimeOfDayBucket::EveningPeak,
                25.0,
                2.0,
                25,
            ),
        ];

        let day_sel =
            select_thompson_candidate(&candidates, &arms, TimeOfDayBucket::Day, 12345).unwrap();
        assert_eq!(day_sel.candidate.genome.id, "day");
        assert_eq!(day_sel.bucket, TimeOfDayBucket::Day);
        assert_eq!(day_sel.pulls, 25);

        let eve_sel =
            select_thompson_candidate(&candidates, &arms, TimeOfDayBucket::EveningPeak, 12345)
                .unwrap();
        assert_eq!(eve_sel.candidate.genome.id, "eve");
        assert_eq!(eve_sel.bucket, TimeOfDayBucket::EveningPeak);
        assert_eq!(eve_sel.pulls, 25);

        // Deterministic for identical seed
        let eve_sel_2 =
            select_thompson_candidate(&candidates, &arms, TimeOfDayBucket::EveningPeak, 12345)
                .unwrap();
        assert!((eve_sel.sampled_score - eve_sel_2.sampled_score).abs() < 1e-12);
    }
}
