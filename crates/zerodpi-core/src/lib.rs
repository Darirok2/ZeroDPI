//! ZeroDPI core: configuration loading, read-only zapret hostlist reader,
//! low-level TLS/HTTP2/QUIC/STUN probes, 16KB freeze detection, fitness scoring,
//! native Windows SQLite cache, ISP/ASN detection, and Geneva genetic evolution.

pub mod bandit;
pub mod config;
pub mod evolve;
pub mod https_fetch;
pub mod isp;
pub mod logging;
pub mod nsga2;
pub mod probe;
pub mod qr;
pub mod report;
pub mod store;
pub mod sync_bundle;

pub use bandit::{
    BanditArmStats, BanditSelection, TimeOfDayBucket, compute_bandit_reward, sample_beta,
    select_thompson_candidate, update_arm_posterior,
};

pub use config::{
    AppConfig, AppPaths, EvolutionConfig, FitnessConfig, HubConfig, InterfaceMode, IspLookupMode,
    ProbeConfig, RoutingConfig, SafetyConfig, StorageConfig, TargetSpec, TargetsConfig,
    ZapretDirSource, atomic_write, is_valid_zapret_dir, patch_yaml_section_key,
    read_zapret_hostlist, set_hub_auto_report,
};
pub use evolve::{
    DryRunEvaluator, EvolutionProgressEvent, EvolutionSummary, GenerationStat, Rng64,
    StrategyEvaluator, assemble_cooperative_super_genome, branch_for_domain_report,
    build_initial_population, build_initial_population_with_fingerprint,
    build_initial_population_with_seeds, classify_strategy_niche, crossover_genomes, mutate_genome,
    mutate_genome_with_fingerprint, pick_winner_for_profile, repair_branch, run_evolution,
    run_evolution_with_fingerprint, run_evolution_with_progress, run_evolution_with_seeds,
    score_branch_on_report, select_canary_targets, tournament_select,
};
pub use https_fetch::{
    HttpsFetchOptions, HttpsFetchResponse, HttpsStreamProbeOutcome,
    build_subscription_hwid_headers, fetch_https_text_ssrf_safe, probe_https_get_on_stream,
    send_doh_query_on_stream,
};
pub use isp::{
    NetProfileKind, classify_adapter_profile, compose_isp_profile_key, detect_isp_key,
    detect_isp_key_for_config, invalidate_isp_cache, split_isp_profile_key,
};
pub use logging::{AuditLogger, MemoryStats, current_memory_stats};
pub use nsga2::{
    ObjectivePoint, OptimizationProfile, ParetoRankedCandidate, crowding_distance, dominates,
    extract_objectives, fast_non_dominated_sort, pick_winner_from_pareto,
    select_nsga2_pareto_front,
};
pub use probe::{
    AggregatedProbeResult, ClientHelloOutcome, DomainReport, DomainStatus, DpiFingerprint, DpiType,
    FingerprintObservations, ProbeProtocol, ProbeVerdict, ScanProgressEvent, ScanReport,
    SingleProbeSample, TtlProbeSignal, TtlSearchResult, append_local_youtube_ggc_targets,
    apply_control_diagnostics, binary_search_ttl_hop, classify_fingerprint_observations,
    compute_scan_report, compute_scan_report_with_speed, discover_local_youtube_ggc_targets,
    extract_googlevideo_hosts_from_html, probe_dpi_fingerprint, probe_evaluator_fooling,
    probe_evaluator_fooling_on_targets, run_scan, run_scan_with_progress,
};
pub use qr::{QrEcLevel, QrMatrix, encode_qr, render_qr_svg, render_qr_terminal};
pub use report::{ReportContext, generate_html_report, summarize_techniques};
pub use store::{CacheStore, CachedEvaluation, EvalSource, RankedStrategy, WatchSample};
pub use sync_bundle::{
    COMPACT_QR_PREFIX, CompactQrPayload, SYNC_CODE_PREFIX, SyncBundleV1, SyncRelayEndpoint,
    SyncTgProxyConfig, decode_compact_qr_code, decode_sync_code, encode_compact_qr_code,
    encode_sync_code,
};
