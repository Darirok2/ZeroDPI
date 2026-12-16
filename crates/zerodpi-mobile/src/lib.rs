//! ZeroDPI Stage 8 Mobile core (`aarch64-linux-android` + FFI + Happ compat + TG WS).

pub mod auto_probe;
pub mod ffi;
pub mod modes;
pub mod socket_desync;
pub mod tun_vpn;

pub use auto_probe::{
    DEFAULT_PROBE_TARGETS, DEFAULT_TELEGRAM_DCS, FULL_PROBE_TARGETS, MobileCandidateResult,
    MobileCandidateSpec, MobileDesyncKind, MobileDomainDiagStatus, MobileDomainProbeResult,
    MobileGenerationStat, MobileProbeMode, MobileProbeReport, MobileProbeRequest, TelegramDcStatus,
    build_probe_client_hello, default_mobile_candidates, run_mobile_auto_probe,
};
pub use ffi::{
    diagnostics_json_str, fetch_hub_top_json_str, parse_hub_top_response_json,
    zerodpi_mobile_auto_probe_json, zerodpi_mobile_default_disallowed_packages_json,
    zerodpi_mobile_diagnostics_json, zerodpi_mobile_export_happ_chain_json,
    zerodpi_mobile_fetch_hub_top_json, zerodpi_mobile_free_string,
    zerodpi_mobile_import_sync_bundle_json, zerodpi_mobile_probe_candidates_json,
    zerodpi_mobile_start_json, zerodpi_mobile_stats_json, zerodpi_mobile_stop,
    zerodpi_mobile_validate_config_json, zerodpi_mobile_validate_vpn_uri_json,
    zerodpi_mobile_version,
};
pub use modes::{
    AndroidCompatMode, DEFAULT_DISALLOWED_ANDROID_PACKAGES, ImportedSyncBundle, MobileBranchKind,
    MobileBranchMap, MobileConfig, MobileDesyncRule, MobileError, SyncBundle,
    SyncTargetObservation, SyncTgProxyConfig, classify_sni_branch, generate_happ_chain_config,
    is_domain_in_list, parse_compact_branch_spec, parse_compact_tag, parse_sync_bundle,
    translate_pc_genome_to_mobile,
};
pub use socket_desync::{
    DEFAULT_TTL_HOP_LIMIT, MobileRuntime, MobileStatsSnapshot, TtlHopGuard, apply_ttl_hop_limit,
    build_tls_record_split, connect_protected_tcp, get_ttl_hop_limit, protect_socket_for_vpn,
    restore_default_ttl_hop_limit, set_android_protect_callback, write_split_tls_client_hello,
    write_split_tls_client_hello_with_ttl, write_tls_record_split,
};

pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
