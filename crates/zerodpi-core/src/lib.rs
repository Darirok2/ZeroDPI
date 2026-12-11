//! ZeroDPI core: configuration loading, read-only zapret hostlist reader,
//! low-level TLS/HTTP2/QUIC/STUN probes, 16KB freeze detection, fitness scoring,
//! native Windows SQLite cache, ISP/ASN detection, and Geneva genetic evolution.

pub mod config;
pub mod evolve;
pub mod isp;
pub mod logging;
pub mod probe;
pub mod report;
pub mod store;

pub use config::{
    AppConfig, AppPaths, EvolutionConfig, FitnessConfig, HubConfig, InterfaceMode, IspLookupMode,
    ProbeConfig, SafetyConfig, StorageConfig, TargetSpec, TargetsConfig, ZapretDirSource,
    atomic_write, is_valid_zapret_dir, read_zapret_hostlist, set_hub_auto_report,
};
pub use evolve::{
    DryRunEvaluator, EvolutionProgressEvent, EvolutionSummary, GenerationStat, Rng64,
    StrategyEvaluator, build_initial_population, build_initial_population_with_seeds,
    classify_strategy_niche, crossover_genomes, mutate_genome, repair_branch, run_evolution,
    run_evolution_with_progress, run_evolution_with_seeds, select_canary_targets,
    tournament_select,
};
pub use isp::{detect_isp_key, detect_isp_key_for_config};
pub use logging::{AuditLogger, MemoryStats, current_memory_stats};
pub use probe::{
    AggregatedProbeResult, DomainReport, DomainStatus, ProbeProtocol, ProbeVerdict,
    ScanProgressEvent, ScanReport, SingleProbeSample, append_local_youtube_ggc_targets,
    discover_local_youtube_ggc_targets, extract_googlevideo_hosts_from_html, run_scan,
    run_scan_with_progress,
};
pub use report::{ReportContext, generate_html_report};
pub use store::{CacheStore, CachedEvaluation, EvalSource, RankedStrategy, WatchSample};
