use std::fs;
use std::path::Path;

use zerodpi_core::InterfaceMode;
use zerodpi_core::config::AppConfig;
use zerodpi_core::probe::{
    AggregatedProbeResult, DomainReport, DomainStatus, ProbeProtocol, ProbeVerdict,
    compute_scan_report,
};
use zerodpi_core::report::{ReportContext, generate_html_report};
use zerodpi_core::store::CacheStore;
use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, StrategyGenome};

#[test]
fn test_html_report_generation_contains_svg_top5_and_needs_tunnel() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let app_cfg =
        AppConfig::load(&root.join("config.example.yaml")).expect("load config.example.yaml");

    let tmp = tempfile::tempdir().expect("tempdir");
    let store = CacheStore::open(&tmp.path().join("report_test.db")).expect("open store");

    let g = StrategyGenome {
        id: "evo-test-1".into(),
        name: "evo-test-1".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
            repeats: 2,
            ..Default::default()
        }],
    };

    let scan = compute_scan_report(
        vec![
            DomainReport {
                name: "YouTube".into(),
                host: "www.youtube.com".into(),
                weight: 1.5,
                status: DomainStatus::Ok,
                probes: vec![
                    AggregatedProbeResult {
                        protocol: ProbeProtocol::Tls13,
                        verdict: ProbeVerdict::Ok,
                        median_latency_ms: 110,
                        median_bytes_read: 0,
                        attempts: 3,
                        successes: 3,
                        alpn: Some("h2".into()),
                        http_status: None,
                        median_throughput_kbps: None,
                    },
                    AggregatedProbeResult {
                        protocol: ProbeProtocol::Http2Bulk,
                        verdict: ProbeVerdict::Ok,
                        median_latency_ms: 130,
                        median_bytes_read: 65536,
                        attempts: 3,
                        successes: 3,
                        alpn: Some("h2".into()),
                        http_status: Some(200),
                        median_throughput_kbps: Some(4250),
                    },
                ],
                domain_score: 1.0,
                median_latency_ms: 110,
                throughput_mbps: Some(4.25),
            },
            DomainReport {
                name: "BlockedSite".into(),
                host: "ipblocked.example".into(),
                weight: 1.0,
                status: DomainStatus::IpBlocked,
                probes: vec![],
                domain_score: 0.0,
                median_latency_ms: 3000,
                throughput_mbps: None,
            },
        ],
        InterfaceMode::System,
        None,
        g.complexity_score(),
        0.05,
        0.002,
    );

    store.save_evaluation(&g, "AS999_Test", &scan).unwrap();
    store
        .record_watch_sample("general (ALT13)", None, "AS999_Test", &scan)
        .unwrap();
    store
        .record_watch_sample("evo-test-1", Some(&g.canonical_hash()), "AS999_Test", &scan)
        .unwrap();

    let out_path = tmp.path().join("report.html");
    let ctx = ReportContext {
        app_cfg: &app_cfg,
        store: &store,
        isp_key: "AS999_Test",
        active_service_name: "zapret",
        active_strategy_name: "general (ALT13)",
        active_service_running: true,
        latest_scan: Some(&scan),
    };

    generate_html_report(&ctx, &out_path).expect("generate html");
    let html = fs::read_to_string(&out_path).expect("read html");

    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<svg "));
    assert!(html.contains("evo-test-1"));
    assert!(html.contains("zerodpi apply "));
    assert!(html.contains("ipblocked.example"));
    assert!(html.contains("4.25 Mbps"));
    assert!(html.contains(DomainStatus::IpBlocked.diagnosis_ru()));
    assert!(html.contains("Diagnosis Summary"));
    assert!(!html.contains("https://cdn"));
    assert!(!html.contains("http://cdn"));
}
