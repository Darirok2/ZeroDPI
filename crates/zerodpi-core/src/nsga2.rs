//! NSGA-II multi-objective Pareto optimizer for balancing DPI bypass
//! success ratio, median latency, and policy complexity.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::probe::DomainStatus;
use crate::store::RankedStrategy;

/// Default fallback latency (ms) when a candidate has no valid/reachable domains.
const INVALID_LATENCY_MS: f64 = 9999.0;

/// Minimum acceptable success ratio preferred by [`OptimizationProfile::MinLatency`]
/// when at least one candidate in the front satisfies it.
const MIN_ACCEPTABLE_SUCCESS_FOR_LATENCY: f64 = 0.70;

/// Sentinel used when serializing `f64::INFINITY` crowding distance to standard JSON.
const JSON_INFINITY_SENTINEL: f64 = 1e12;

/// User-selectable preference profile when ranking or picking from a Pareto front.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptimizationProfile {
    #[default]
    Balanced,
    MaxStability,
    MinLatency,
}

impl OptimizationProfile {
    /// Returns the canonical snake_case identifier for this profile.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::MaxStability => "max_stability",
            Self::MinLatency => "min_latency",
        }
    }
}

impl fmt::Display for OptimizationProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OptimizationProfile {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "balanced" => Ok(Self::Balanced),
            "stability" | "max_stability" | "max-stability" => Ok(Self::MaxStability),
            "latency" | "min_latency" | "min-latency" => Ok(Self::MinLatency),
            other => anyhow::bail!(
                "unknown optimization profile '{other}' (expected balanced, max_stability, or min_latency)"
            ),
        }
    }
}

/// Three-objective evaluation point: maximize `success`, minimize `latency_ms`,
/// and minimize `complexity`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ObjectivePoint {
    pub success: f64,
    pub latency_ms: f64,
    pub complexity: f64,
}

/// Strategy candidate annotated with its NSGA-II objective vector, Pareto rank,
/// and crowding distance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParetoRankedCandidate {
    pub strategy: RankedStrategy,
    pub objectives: ObjectivePoint,
    pub rank: usize,
    #[serde(with = "crowding_serde")]
    pub crowding_distance: f64,
}

mod crowding_serde {
    use super::*;

    pub fn serialize<S>(value: &f64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = if value.is_infinite() {
            JSON_INFINITY_SENTINEL
        } else if value.is_nan() {
            0.0
        } else {
            *value
        };
        serializer.serialize_f64(encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<f64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<f64>::deserialize(deserializer)?;
        Ok(match opt {
            None => f64::INFINITY,
            Some(v) if !v.is_finite() || v >= JSON_INFINITY_SENTINEL * 0.5 => f64::INFINITY,
            Some(v) => v,
        })
    }
}

/// Extracts the 3D [`ObjectivePoint`] from a [`RankedStrategy`].
///
/// `success` is clamped to `0.0..=1.0` (0.0 on invalid/outage reports).
/// `latency_ms` is the mean of `domain.median_latency_ms` across reachable (`Ok` or
/// `PartialBypass`) domains, falling back to `9999.0` if invalid or no domain succeeded.
pub fn extract_objectives(cand: &RankedStrategy) -> ObjectivePoint {
    let invalid = cand.report.invalid_policy || cand.report.network_down;
    let success = if invalid || !cand.success_ratio.is_finite() {
        0.0
    } else {
        cand.success_ratio.clamp(0.0, 1.0)
    };

    let latency_ms = if invalid {
        INVALID_LATENCY_MS
    } else {
        let mut sum = 0.0_f64;
        let mut count = 0usize;
        for d in &cand.report.domains {
            if matches!(d.status, DomainStatus::Ok | DomainStatus::PartialBypass) {
                sum += d.median_latency_ms as f64;
                count += 1;
            }
        }
        if count > 0 {
            sum / count as f64
        } else {
            INVALID_LATENCY_MS
        }
    };

    ObjectivePoint {
        success,
        latency_ms,
        complexity: cand.complexity as f64,
    }
}

/// Returns `true` iff `a` Pareto-dominates `b`: `a` is no worse than `b` in every
/// objective (maximize `success`, minimize `latency_ms`, minimize `complexity`)
/// and strictly better in at least one objective.
pub fn dominates(a: ObjectivePoint, b: ObjectivePoint) -> bool {
    let no_worse =
        a.success >= b.success && a.latency_ms <= b.latency_ms && a.complexity <= b.complexity;
    let strictly_better =
        a.success > b.success || a.latency_ms < b.latency_ms || a.complexity < b.complexity;
    no_worse && strictly_better
}

/// Deb et al. `O(M N^2)` fast non-dominated sorting.
///
/// Returns fronts ordered by rank (`fronts[0]` = rank 0 Pareto front, etc.), where
/// each element is an index into `points`.
pub fn fast_non_dominated_sort(points: &[ObjectivePoint]) -> Vec<Vec<usize>> {
    let n = points.len();
    if n == 0 {
        return Vec::new();
    }

    let mut dominated_by_p: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut domination_count: Vec<usize> = vec![0; n];
    let mut first_front = Vec::new();

    for p in 0..n {
        for q in 0..n {
            if p == q {
                continue;
            }
            if dominates(points[p], points[q]) {
                dominated_by_p[p].push(q);
            } else if dominates(points[q], points[p]) {
                domination_count[p] += 1;
            }
        }
        if domination_count[p] == 0 {
            first_front.push(p);
        }
    }

    if first_front.is_empty() {
        return vec![(0..n).collect()];
    }

    let mut fronts = vec![first_front];
    let mut i = 0usize;
    while i < fronts.len() {
        let mut next_front = Vec::new();
        for &p in &fronts[i] {
            for &q in &dominated_by_p[p] {
                if domination_count[q] > 0 {
                    domination_count[q] -= 1;
                    if domination_count[q] == 0 {
                        next_front.push(q);
                    }
                }
            }
        }
        if next_front.is_empty() {
            break;
        }
        fronts.push(next_front);
        i += 1;
    }

    fronts
}

/// Computes NSGA-II crowding distances for the indices in `front`, returning a
/// vector aligned positionally with `front`.
///
/// Boundary points on any objective receive `f64::INFINITY`. Interior points receive
/// the sum of normalized neighbor gaps across all three objectives.
pub fn crowding_distance(points: &[ObjectivePoint], front: &[usize]) -> Vec<f64> {
    let m = front.len();
    if m == 0 {
        return Vec::new();
    }
    if m <= 2 {
        return vec![f64::INFINITY; m];
    }

    let mut dist = vec![0.0_f64; m];
    let extractors: [fn(ObjectivePoint) -> f64; 3] =
        [|p| p.success, |p| p.latency_ms, |p| p.complexity];

    for get_obj in extractors {
        let mut order: Vec<usize> = (0..m).collect();
        order.sort_by(|&a, &b| {
            let va = get_obj(points[front[a]]);
            let vb = get_obj(points[front[b]]);
            va.total_cmp(&vb).then_with(|| a.cmp(&b))
        });

        dist[order[0]] = f64::INFINITY;
        dist[order[m - 1]] = f64::INFINITY;

        let min_v = get_obj(points[front[order[0]]]);
        let max_v = get_obj(points[front[order[m - 1]]]);
        let span = max_v - min_v;
        if span.is_finite() && span > 1e-12 {
            for k in 1..(m - 1) {
                if dist[order[k]].is_finite() {
                    let prev_v = get_obj(points[front[order[k - 1]]]);
                    let next_v = get_obj(points[front[order[k + 1]]]);
                    dist[order[k]] += (next_v - prev_v) / span;
                }
            }
        }
    }

    dist
}

fn balanced_score(obj: ObjectivePoint, crowding: f64) -> f64 {
    let base = obj.success - (obj.latency_ms / 1000.0) * 0.12 - obj.complexity * 0.003;
    let crowd_bonus = if crowding.is_finite() {
        (crowding / 3.0) * 0.015
    } else {
        0.02
    };
    base + crowd_bonus
}

fn compare_within_front(
    a: &ParetoRankedCandidate,
    b: &ParetoRankedCandidate,
    profile: OptimizationProfile,
) -> Ordering {
    match profile {
        OptimizationProfile::Balanced => balanced_score(b.objectives, b.crowding_distance)
            .total_cmp(&balanced_score(a.objectives, a.crowding_distance))
            .then_with(|| b.objectives.success.total_cmp(&a.objectives.success))
            .then_with(|| a.objectives.latency_ms.total_cmp(&b.objectives.latency_ms))
            .then_with(|| a.objectives.complexity.total_cmp(&b.objectives.complexity)),
        OptimizationProfile::MaxStability => b
            .objectives
            .success
            .total_cmp(&a.objectives.success)
            .then_with(|| a.objectives.complexity.total_cmp(&b.objectives.complexity))
            .then_with(|| a.objectives.latency_ms.total_cmp(&b.objectives.latency_ms))
            .then_with(|| b.crowding_distance.total_cmp(&a.crowding_distance)),
        OptimizationProfile::MinLatency => {
            let a_ok = a.objectives.success >= MIN_ACCEPTABLE_SUCCESS_FOR_LATENCY;
            let b_ok = b.objectives.success >= MIN_ACCEPTABLE_SUCCESS_FOR_LATENCY;
            b_ok.cmp(&a_ok)
                .then_with(|| a.objectives.latency_ms.total_cmp(&b.objectives.latency_ms))
                .then_with(|| b.objectives.success.total_cmp(&a.objectives.success))
                .then_with(|| a.objectives.complexity.total_cmp(&b.objectives.complexity))
                .then_with(|| b.crowding_distance.total_cmp(&a.crowding_distance))
        }
    }
    .then_with(|| a.strategy.genome_hash.cmp(&b.strategy.genome_hash))
}

fn is_valid_candidate(c: &RankedStrategy) -> bool {
    !c.report.invalid_policy && !c.report.network_down
}

fn deduplicate_pool(pool: &[RankedStrategy]) -> Vec<RankedStrategy> {
    let mut best_by_hash: HashMap<&str, &RankedStrategy> = HashMap::new();
    for cand in pool {
        best_by_hash
            .entry(cand.genome_hash.as_str())
            .and_modify(|existing| {
                let replace = is_valid_candidate(cand) && !is_valid_candidate(existing)
                    || (is_valid_candidate(cand) == is_valid_candidate(existing)
                        && (cand.fitness > existing.fitness + 1e-12
                            || ((cand.fitness - existing.fitness).abs() <= 1e-12
                                && (cand.success_ratio > existing.success_ratio + 1e-12
                                    || ((cand.success_ratio - existing.success_ratio).abs()
                                        <= 1e-12
                                        && cand.complexity < existing.complexity)))));
                if replace {
                    *existing = cand;
                }
            })
            .or_insert(cand);
    }

    let all: Vec<RankedStrategy> = best_by_hash.into_values().cloned().collect();
    let valid: Vec<RankedStrategy> = all
        .iter()
        .filter(|c| is_valid_candidate(c))
        .cloned()
        .collect();
    if valid.is_empty() { all } else { valid }
}

/// Runs NSGA-II non-dominated sorting + crowding distance on `pool`, returning up
/// to `max_size` [`ParetoRankedCandidate`] entries ordered by Pareto rank and `profile`.
pub fn select_nsga2_pareto_front(
    pool: &[RankedStrategy],
    max_size: usize,
    profile: OptimizationProfile,
) -> Vec<ParetoRankedCandidate> {
    if pool.is_empty() || max_size == 0 {
        return Vec::new();
    }

    let deduped = deduplicate_pool(pool);
    let points: Vec<ObjectivePoint> = deduped.iter().map(extract_objectives).collect();
    let fronts = fast_non_dominated_sort(&points);

    let mut selected = Vec::with_capacity(max_size.min(deduped.len()));
    for (rank, front) in fronts.into_iter().enumerate() {
        if selected.len() >= max_size {
            break;
        }
        let dists = crowding_distance(&points, &front);
        let mut front_items: Vec<ParetoRankedCandidate> = front
            .into_iter()
            .zip(dists)
            .map(|(idx, cd)| ParetoRankedCandidate {
                strategy: deduped[idx].clone(),
                objectives: points[idx],
                rank,
                crowding_distance: cd,
            })
            .collect();

        front_items.sort_by(|a, b| compare_within_front(a, b, profile));

        let remaining = max_size - selected.len();
        if front_items.len() <= remaining {
            selected.extend(front_items);
        } else {
            // Preserve the profile's top choice in this front and fill the rest by crowding distance.
            let top_pick = front_items.remove(0);
            front_items.sort_by(|a, b| {
                b.crowding_distance
                    .total_cmp(&a.crowding_distance)
                    .then_with(|| compare_within_front(a, b, profile))
            });
            let mut truncated = Vec::with_capacity(remaining);
            truncated.push(top_pick);
            truncated.extend(front_items.into_iter().take(remaining - 1));
            truncated.sort_by(|a, b| compare_within_front(a, b, profile));
            selected.extend(truncated);
        }
    }

    selected
}

/// Picks the winning [`RankedStrategy`] from a Pareto front according to `profile`.
pub fn pick_winner_from_pareto(
    front: &[ParetoRankedCandidate],
    profile: OptimizationProfile,
) -> Option<&RankedStrategy> {
    if front.is_empty() {
        return None;
    }

    let has_valid = front.iter().any(|c| is_valid_candidate(&c.strategy));
    let candidates: Vec<&ParetoRankedCandidate> = front
        .iter()
        .filter(|c| !has_valid || is_valid_candidate(&c.strategy))
        .collect();

    let min_rank = candidates.iter().map(|c| c.rank).min()?;
    candidates
        .into_iter()
        .filter(|c| c.rank == min_rank)
        .min_by(|a, b| compare_within_front(a, b, profile))
        .map(|c| &c.strategy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::{DomainReport, ScanReport};
    use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, StrategyGenome};

    fn make_ranked(
        id: &str,
        success_ratio: f64,
        latency_ms: u64,
        complexity: usize,
    ) -> RankedStrategy {
        let genome = StrategyGenome {
            id: id.to_string(),
            name: id.to_string(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Multisplit],
                ..Default::default()
            }],
        };
        let report = ScanReport {
            timestamp: "2026-01-01T00:00:00Z".into(),
            interface_mode: "system".into(),
            direct_if_index: None,
            fitness: success_ratio,
            raw_success_ratio: success_ratio,
            latency_penalty: 0.0,
            complexity_penalty: 0.0,
            domains: vec![DomainReport {
                name: "YT".into(),
                host: "www.youtube.com".into(),
                weight: 1.0,
                status: if success_ratio > 0.0 {
                    DomainStatus::Ok
                } else {
                    DomainStatus::DpiBlocked
                },
                probes: Vec::new(),
                domain_score: success_ratio,
                median_latency_ms: latency_ms,
                throughput_mbps: None,
            }],
            needs_tunnel: Vec::new(),
            invalid_policy: false,
            network_down: false,
            avg_throughput_mbps: None,
            throughput_penalty: 0.0,
            broken_ipv6_detected: false,
            whitelist_suspected: false,
            diagnosis_summary: Vec::new(),
        };
        RankedStrategy {
            genome_hash: format!("hash-{id}"),
            genome,
            isp_key: "test-isp".into(),
            fitness: success_ratio,
            success_ratio,
            complexity,
            evaluated_at_unix: 1000,
            report,
        }
    }

    #[test]
    fn test_dominates_asymmetry_and_strictness() {
        let a = ObjectivePoint {
            success: 0.9,
            latency_ms: 100.0,
            complexity: 4.0,
        };
        let b = ObjectivePoint {
            success: 0.8,
            latency_ms: 120.0,
            complexity: 5.0,
        };
        let c = ObjectivePoint {
            success: 0.9,
            latency_ms: 100.0,
            complexity: 4.0,
        };
        let trade = ObjectivePoint {
            success: 0.95,
            latency_ms: 200.0,
            complexity: 4.0,
        };

        assert!(dominates(a, b));
        assert!(!dominates(b, a));
        assert!(!dominates(a, c));
        assert!(!dominates(c, a));
        assert!(!dominates(a, trade));
        assert!(!dominates(trade, a));
    }

    #[test]
    fn test_fast_non_dominated_sort_multi_front() {
        let pts = vec![
            // 0: rank 0 (high success, high latency)
            ObjectivePoint {
                success: 0.98,
                latency_ms: 300.0,
                complexity: 5.0,
            },
            // 1: rank 0 (lower success, low latency)
            ObjectivePoint {
                success: 0.85,
                latency_ms: 60.0,
                complexity: 3.0,
            },
            // 2: rank 1 (dominated by 0 and 1? dominated by 1: lower success, higher latency, higher complexity)
            ObjectivePoint {
                success: 0.80,
                latency_ms: 120.0,
                complexity: 4.0,
            },
            // 3: rank 2 (dominated by 2)
            ObjectivePoint {
                success: 0.70,
                latency_ms: 150.0,
                complexity: 6.0,
            },
        ];

        let fronts = fast_non_dominated_sort(&pts);
        assert_eq!(fronts.len(), 3);
        assert_eq!(fronts[0], vec![0, 1]);
        assert_eq!(fronts[1], vec![2]);
        assert_eq!(fronts[2], vec![3]);
    }

    #[test]
    fn test_crowding_distance_boundary_infinity_and_interior_finite() {
        let pts = vec![
            ObjectivePoint {
                success: 0.70,
                latency_ms: 50.0,
                complexity: 2.0,
            },
            ObjectivePoint {
                success: 0.85,
                latency_ms: 100.0,
                complexity: 4.0,
            },
            ObjectivePoint {
                success: 0.95,
                latency_ms: 200.0,
                complexity: 6.0,
            },
        ];
        let front = vec![0, 1, 2];
        let dists = crowding_distance(&pts, &front);
        assert_eq!(dists.len(), 3);
        assert!(dists[0].is_infinite());
        assert!(dists[2].is_infinite());
        assert!(dists[1].is_finite());
        assert!((dists[1] - 3.0).abs() < 1e-9);
    }

    #[test]
    fn test_optimization_profile_from_str_and_display() {
        assert_eq!(
            "balanced".parse::<OptimizationProfile>().unwrap(),
            OptimizationProfile::Balanced
        );
        assert_eq!(
            "stability".parse::<OptimizationProfile>().unwrap(),
            OptimizationProfile::MaxStability
        );
        assert_eq!(
            "max_stability".parse::<OptimizationProfile>().unwrap(),
            OptimizationProfile::MaxStability
        );
        assert_eq!(
            "max-stability".parse::<OptimizationProfile>().unwrap(),
            OptimizationProfile::MaxStability
        );
        assert_eq!(
            "latency".parse::<OptimizationProfile>().unwrap(),
            OptimizationProfile::MinLatency
        );
        assert_eq!(
            "min_latency".parse::<OptimizationProfile>().unwrap(),
            OptimizationProfile::MinLatency
        );
        assert_eq!(
            "Min-Latency".parse::<OptimizationProfile>().unwrap(),
            OptimizationProfile::MinLatency
        );
        assert!("invalid-mode".parse::<OptimizationProfile>().is_err());
        assert_eq!(
            OptimizationProfile::MaxStability.to_string(),
            "max_stability"
        );
    }

    #[test]
    fn test_pareto_candidate_json_roundtrip_preserves_infinity() {
        let pool = vec![
            make_ranked("hi-stab", 0.98, 250, 5),
            make_ranked("lo-lat", 0.85, 50, 2),
            make_ranked("dom", 0.75, 300, 7),
        ];
        let front = select_nsga2_pareto_front(&pool, 8, OptimizationProfile::Balanced);
        assert_eq!(front.len(), 3);
        assert!(front[0].crowding_distance.is_infinite());

        let json = serde_json::to_string(&front).expect("serialize pareto front");
        assert!(
            !json.contains("\"crowding_distance\":null"),
            "crowding_distance must not serialize as JSON null: {json}"
        );
        let back: Vec<ParetoRankedCandidate> =
            serde_json::from_str(&json).expect("deserialize pareto front");
        assert!(back[0].crowding_distance.is_infinite());
        assert_eq!(back[0].rank, 0);
    }
}
