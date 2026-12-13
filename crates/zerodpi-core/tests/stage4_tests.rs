use std::path::Path;

use zerodpi_core::config::AppConfig;
use zerodpi_core::evolve::{
    DryRunEvaluator, EvolutionProgressEvent, Rng64, StrategyEvaluator, build_initial_population,
    crossover_genomes, mutate_genome, run_evolution, run_evolution_with_progress,
};
use zerodpi_core::probe::{DomainReport, DomainStatus, compute_scan_report};
use zerodpi_core::store::CacheStore;
use zerodpi_core::{InterfaceMode, TargetsConfig};
use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, StrategyGenome, import_zapret_seeds};

fn make_dummy_genome(id: &str, repeats: u8) -> StrategyGenome {
    StrategyGenome {
        id: id.into(),
        name: id.into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Multisplit],
            repeats,
            ..Default::default()
        }],
    }
}

#[test]
fn test_sqlite_winsqlite3_cache_roundtrip_and_top5() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("cache.db");
    let store = CacheStore::open(&db_path).expect("open winsqlite3");

    let ver = store.sqlite_version();
    assert!(ver.starts_with("3."), "unexpected sqlite version: {ver}");

    for i in 1..=6u8 {
        let g = make_dummy_genome(&format!("strat-{i}"), i);
        let rep = compute_scan_report(
            vec![DomainReport {
                name: "YT".into(),
                host: "www.youtube.com".into(),
                weight: 1.0,
                status: DomainStatus::Ok,
                probes: vec![],
                domain_score: 0.5 + (i as f64) * 0.08,
                median_latency_ms: 100,
                throughput_mbps: None,
            }],
            InterfaceMode::System,
            None,
            g.complexity_score(),
            0.05,
            0.002,
        );
        store
            .save_evaluation(&g, "AS123_Test", &rep)
            .expect("save eval");
    }

    let g3 = make_dummy_genome("strat-3", 3);
    let hit = store
        .get_cached_eval(&g3.canonical_hash(), "AS123_Test", 24)
        .expect("cache query")
        .expect("expected cache hit");
    assert!((hit.success_ratio - 0.74).abs() < 1e-6);

    let miss = store
        .get_cached_eval(&g3.canonical_hash(), "OTHER_ISP", 24)
        .expect("miss query");
    assert!(miss.is_none());

    assert_eq!(
        store.latest_real_isp_key().expect("latest_real_isp_key"),
        Some("AS123_Test".to_string())
    );

    let top5 = store.top_strategies("AS123_Test", 5).expect("top5");
    assert_eq!(top5.len(), 5);
    assert_eq!(top5[0].genome.id, "strat-6");
    assert!(top5[0].fitness >= top5[1].fitness);

    let fetched = store
        .get_strategy(&g3.canonical_hash()[..10])
        .expect("get_strategy")
        .expect("found by prefix");
    assert_eq!(fetched.id, "strat-3");

    store
        .record_watch_sample(
            "strat-6",
            Some(&top5[0].genome_hash),
            "AS123_Test",
            &top5[0].report,
        )
        .expect("record watch");
    let hist = store.recent_watch_history(10).expect("watch history");
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].strategy_name, "strat-6");
}

#[test]
fn test_branch_crossover_and_mutation_preserve_validity() {
    let Ok(zdir) = std::env::var("ZERODPI_TEST_ZAPRET_DIR") else {
        return;
    };
    let zapret_dir = Path::new(&zdir);
    if !zapret_dir.is_dir() {
        return;
    }
    let bin_dir = zapret_dir.join("bin");
    let lib = import_zapret_seeds(zapret_dir).expect("import seeds");
    let mut rng = Rng64::from_seed(1337);

    for i in 0..200 {
        let a = &lib.genomes[rng.gen_range(lib.genomes.len())];
        let b = &lib.genomes[rng.gen_range(lib.genomes.len())];
        let child = crossover_genomes(a, b, &mut rng, i);
        let mutated = mutate_genome(&child, &lib.payloads, Some(&bin_dir), &mut rng, i);
        assert!(
            mutated.validate(Some(&bin_dir)).is_ok(),
            "mutated genome {} invalid: {:?}",
            mutated.name,
            mutated.validate(Some(&bin_dir))
        );
        assert!(!mutated.branches.is_empty());
    }
}

#[test]
fn test_geneva_evolution_improves_and_reuses_sqlite_cache() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let app_cfg =
        AppConfig::load(&root.join("config.example.yaml")).expect("load config.example.yaml");
    if !app_cfg.zapret_dir.is_dir() {
        return;
    }
    let targets = TargetsConfig::load(&root.join("targets.yaml"))
        .expect("load targets")
        .resolved_targets(&app_cfg.zapret_dir);

    let dir = tempfile::tempdir().expect("tempdir");
    let store = CacheStore::open(&dir.path().join("evo_test.db")).expect("open db");
    let mut eval = DryRunEvaluator::new(app_cfg.clone());

    let mut rng = Rng64::from_seed(7);
    let (pop, _) = build_initial_population(&app_cfg.zapret_dir, 20, &mut rng).expect("init pop");
    assert_eq!(pop.len(), 20);
    let _ = eval.evaluate(&pop[0], &targets);

    let sum1 = run_evolution(
        &app_cfg,
        &targets,
        &store,
        &mut eval,
        "test-isp",
        Some(20),
        Some(4),
        Some(42),
        None,
    )
    .expect("run 1");
    assert_eq!(sum1.top5.len(), 5);
    assert!(
        sum1.history.last().unwrap().best_fitness >= sum1.history.first().unwrap().best_fitness
    );
    assert!(sum1.total_new_evals > 0);

    // Second run with same ISP & DB must hit SQLite cache instead of re-testing everything
    let sum2 = run_evolution(
        &app_cfg,
        &targets,
        &store,
        &mut eval,
        "test-isp",
        Some(20),
        Some(4),
        Some(42),
        None,
    )
    .expect("run 2");
    assert!(
        sum2.total_cache_hits > 0,
        "expected SQLite cache hits on repeat run"
    );
}

#[test]
fn test_evolution_progress_events_and_cancel_hook() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let app_cfg =
        AppConfig::load(&root.join("config.example.yaml")).expect("load config.example.yaml");
    if !app_cfg.zapret_dir.is_dir() {
        return;
    }
    let targets = TargetsConfig::load(&root.join("targets.yaml"))
        .expect("load targets")
        .resolved_targets(&app_cfg.zapret_dir);

    let dir = tempfile::tempdir().expect("tempdir");
    let store = CacheStore::open(&dir.path().join("evo_prog_test.db")).expect("open db");
    let mut eval = DryRunEvaluator::new(app_cfg.clone());

    let mut events = Vec::<&'static str>::new();
    let mut cb = |ev: EvolutionProgressEvent<'_>| match ev {
        EvolutionProgressEvent::Started { .. } => events.push("Started"),
        EvolutionProgressEvent::GenerationStart { .. } => events.push("GenerationStart"),
        EvolutionProgressEvent::Evaluating { .. } => events.push("Evaluating"),
        EvolutionProgressEvent::CandidateDone { .. } => events.push("CandidateDone"),
        EvolutionProgressEvent::GenerationDone { .. } => events.push("GenerationDone"),
        EvolutionProgressEvent::Cancelled { .. } => events.push("Cancelled"),
    };

    let sum = run_evolution_with_progress(
        &app_cfg,
        &targets,
        &store,
        &mut eval,
        "prog-test-isp",
        Some(6),
        Some(2),
        Some(11),
        None,
        None,
        Some(&mut cb),
    )
    .expect("progress run");
    assert!(!sum.history.is_empty());
    assert!(events.contains(&"Started"));
    assert!(events.contains(&"GenerationStart"));
    assert!(events.contains(&"Evaluating"));
    assert!(events.contains(&"CandidateDone"));
    assert!(events.contains(&"GenerationDone"));
    assert!(!events.contains(&"Cancelled"));

    // Now test immediate cancellation after 2 candidate evaluations
    let store2 = CacheStore::open(&dir.path().join("evo_cancel_test.db")).expect("open db2");
    let eval_count = std::sync::atomic::AtomicUsize::new(0);
    let mut cancel_events = Vec::<&'static str>::new();
    let cancel_fn = || eval_count.load(std::sync::atomic::Ordering::SeqCst) >= 2;
    let mut cb2 = |ev: EvolutionProgressEvent<'_>| match ev {
        EvolutionProgressEvent::CandidateDone { .. } => {
            eval_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            cancel_events.push("CandidateDone");
        }
        EvolutionProgressEvent::Cancelled { .. } => cancel_events.push("Cancelled"),
        _ => {}
    };

    let sum_cancel = run_evolution_with_progress(
        &app_cfg,
        &targets,
        &store2,
        &mut eval,
        "cancel-test-isp",
        Some(8),
        Some(3),
        Some(11),
        None,
        Some(&cancel_fn),
        Some(&mut cb2),
    )
    .expect("cancelled run must succeed cleanly");
    assert!(sum_cancel.early_stopped);
    assert!(cancel_events.contains(&"Cancelled"));
    assert_eq!(eval_count.load(std::sync::atomic::Ordering::SeqCst), 2);
}

#[test]
fn test_repair_branch_clears_stale_badseq_and_populates_split_pos() {
    use zerodpi_core::evolve::repair_branch;
    use zerodpi_engine::{FoolingMode, SplitPos};

    let mut bp = BranchPolicy {
        branch: BranchKind::TcpGoogle,
        enabled: true,
        actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
        fooling: vec![FoolingMode::Ts],
        split_pos: Vec::new(),
        badseq_increment: Some(1000),
        repeats: 6,
        ..Default::default()
    };

    repair_branch(&mut bp);

    assert_eq!(bp.badseq_increment, None);
    assert_eq!(
        bp.split_pos,
        vec![
            SplitPos::Abs(1),
            SplitPos::MarkerOffset {
                marker: "midsld".into(),
                offset: 0,
            },
        ]
    );
    assert!(bp.validate(None).is_empty());
}

#[test]
fn test_cached_report_covers_targets_invalidates_stale_target_set() {
    use zerodpi_core::TargetSpec;
    use zerodpi_core::evolve::cached_report_covers_targets;
    use zerodpi_core::probe::{ScanReport, compute_scan_report};

    let old_targets = vec![TargetSpec {
        name: "YouTube".into(),
        host: "www.youtube.com".into(),
        port: 443,
        path: "/".into(),
        weight: 1.5,
        tls12: true,
        tls13: true,
        http2: true,
        bulk_64kb: true,
        quic: true,
        discord_udp: false,
    }];
    let new_targets = vec![
        old_targets[0].clone(),
        TargetSpec {
            name: "Discord Media 2053".into(),
            host: "discord.media".into(),
            port: 2053,
            path: "/".into(),
            weight: 1.6,
            tls12: true,
            tls13: true,
            http2: true,
            bulk_64kb: false,
            quic: false,
            discord_udp: false,
        },
    ];

    let report_old: ScanReport = compute_scan_report(
        vec![DomainReport {
            name: "YouTube".into(),
            host: "www.youtube.com".into(),
            weight: 1.5,
            status: DomainStatus::Ok,
            probes: vec![],
            domain_score: 1.0,
            median_latency_ms: 80,
            throughput_mbps: None,
        }],
        InterfaceMode::System,
        None,
        10,
        0.05,
        0.002,
    );
    assert!(cached_report_covers_targets(&report_old, &old_targets));
    assert!(!cached_report_covers_targets(&report_old, &new_targets));

    let report_new: ScanReport = compute_scan_report(
        vec![
            report_old.domains[0].clone(),
            DomainReport {
                name: "Discord Media 2053".into(),
                host: "discord.media:2053".into(),
                weight: 1.6,
                status: DomainStatus::Ok,
                probes: vec![],
                domain_score: 1.0,
                median_latency_ms: 90,
                throughput_mbps: None,
            },
        ],
        InterfaceMode::System,
        None,
        10,
        0.05,
        0.002,
    );
    assert!(cached_report_covers_targets(&report_new, &new_targets));
}

#[test]
fn test_badseq_repair_clamps_small_increment() {
    use zerodpi_core::evolve::repair_branch;
    use zerodpi_engine::FoolingMode;

    let mut bp = BranchPolicy {
        branch: BranchKind::TcpGoogle,
        enabled: true,
        actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
        fooling: vec![FoolingMode::BadSeq],
        badseq_increment: Some(2),
        repeats: 4,
        ..Default::default()
    };
    repair_branch(&mut bp);
    assert_eq!(bp.badseq_increment, Some(-10000));
}

#[test]
fn test_select_canary_targets_and_niche_diversity() {
    use zerodpi_core::TargetSpec;
    use zerodpi_core::evolve::{classify_strategy_niche, select_canary_targets};

    let mut ts = Vec::new();
    for (name, host, w) in [
        ("YT Web", "www.youtube.com", 1.5),
        ("YT GGC", "rr1---sn-4g5ednsz.googlevideo.com", 2.0),
        ("YT API", "youtubei.googleapis.com", 1.3),
        ("Discord", "discord.com", 1.5),
        ("Discord CDN", "cdn.discordapp.com", 1.2),
        ("CF CDN", "cdnjs.cloudflare.com", 1.0),
    ] {
        ts.push(TargetSpec {
            name: name.into(),
            host: host.into(),
            port: 443,
            path: "/".into(),
            weight: w,
            tls12: true,
            tls13: true,
            http2: true,
            bulk_64kb: false,
            quic: false,
            discord_udp: false,
        });
    }
    let can = select_canary_targets(&ts);
    assert_eq!(can.len(), 3);
    assert_eq!(can[0].host, "rr1---sn-4g5ednsz.googlevideo.com");
    assert_eq!(can[1].host, "discord.com");
    assert_eq!(can[2].host, "cdnjs.cloudflare.com");

    let g_hf = StrategyGenome {
        id: "hf".into(),
        name: "hf".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGoogle,
            enabled: true,
            actions: vec![DesyncAction::Fake, DesyncAction::Hostfakesplit],
            ..Default::default()
        }],
    };
    let g_md = StrategyGenome {
        id: "md".into(),
        name: "md".into(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Multidisorder],
            ..Default::default()
        }],
    };
    assert_eq!(classify_strategy_niche(&g_hf), "hostfakesplit");
    assert_eq!(classify_strategy_niche(&g_md), "multidisorder");
}

#[test]
fn test_canary_early_rejection_skips_full_eval_and_cache() {
    struct CanaryRejectEval {
        full_calls: usize,
        canary_calls: usize,
    }
    impl StrategyEvaluator for CanaryRejectEval {
        fn evaluate_canary(
            &mut self,
            genome: &StrategyGenome,
            canary_targets: &[zerodpi_core::TargetSpec],
        ) -> Option<zerodpi_core::probe::ScanReport> {
            self.canary_calls += 1;
            let pass = genome.branches.iter().any(|b| b.repeats > 1);
            let domains = canary_targets
                .iter()
                .map(|t| DomainReport {
                    name: t.name.clone(),
                    host: t.host.clone(),
                    weight: t.weight,
                    status: if pass {
                        DomainStatus::Ok
                    } else {
                        DomainStatus::DpiBlocked
                    },
                    probes: vec![],
                    domain_score: if pass { 1.0 } else { 0.0 },
                    median_latency_ms: 80,
                    throughput_mbps: None,
                })
                .collect();
            Some(compute_scan_report(
                domains,
                InterfaceMode::System,
                None,
                genome.complexity_score(),
                0.05,
                0.002,
            ))
        }

        fn evaluate(
            &mut self,
            genome: &StrategyGenome,
            targets: &[zerodpi_core::TargetSpec],
        ) -> zerodpi_core::probe::ScanReport {
            self.full_calls += 1;
            let domains = targets
                .iter()
                .map(|t| DomainReport {
                    name: t.name.clone(),
                    host: t.host.clone(),
                    weight: t.weight,
                    status: DomainStatus::Ok,
                    probes: vec![],
                    domain_score: 1.0,
                    median_latency_ms: 80,
                    throughput_mbps: None,
                })
                .collect();
            compute_scan_report(
                domains,
                InterfaceMode::System,
                None,
                genome.complexity_score(),
                0.05,
                0.002,
            )
        }
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let mut app_cfg =
        AppConfig::load(&root.join("config.example.yaml")).expect("load config.example.yaml");
    app_cfg.evolution.early_stop_fitness = 0.99;
    if !app_cfg.zapret_dir.is_dir() {
        return;
    }
    let targets = TargetsConfig::load(&root.join("targets.yaml"))
        .expect("load targets")
        .resolved_targets(&app_cfg.zapret_dir);

    let dir = tempfile::tempdir().expect("tempdir");
    let store = CacheStore::open(&dir.path().join("canary.db")).expect("open db");
    let good = make_dummy_genome("good-seed", 3);
    let bad = make_dummy_genome("bad-canary", 1);
    let mut eval = CanaryRejectEval {
        full_calls: 0,
        canary_calls: 0,
    };

    let _sum = zerodpi_core::run_evolution_with_seeds(
        &app_cfg,
        &targets,
        &store,
        &mut eval,
        "canary-isp",
        Some(8),
        Some(1),
        Some(5),
        &[good, bad.clone()],
        None,
        None,
        None,
    )
    .expect("evolution with canary");

    assert!(eval.canary_calls >= 1, "expected canary evaluations");
    let bad_cached = store
        .get_cached_eval(&bad.canonical_hash(), "canary-isp", 24)
        .expect("query bad");
    assert!(
        bad_cached.is_none(),
        "canary-rejected strategy must not pollute full SQLite eval cache"
    );
}

#[test]
fn test_evolve_fingerprint_seeding_populates_recommended_ttl_and_mode_in_gen0() {
    use zerodpi_core::evolve::{
        build_initial_population_with_fingerprint, mutate_genome_with_fingerprint,
        run_evolution_with_fingerprint,
    };
    use zerodpi_core::probe::fingerprint::{
        ClientHelloOutcome, DpiFingerprint, DpiType, FingerprintObservations,
        classify_fingerprint_observations,
    };
    use zerodpi_engine::FoolingMode;

    let fp = classify_fingerprint_observations(&FingerprintObservations {
        direct_outcome: Some(ClientHelloOutcome::Reset),
        split_outcome: Some(ClientHelloOutcome::Reset),
        ttl_transition_hop: Some(6),
        resets_on_16kb: false,
        probe_duration_ms: 850,
        notes: Vec::new(),
    });
    assert_eq!(fp.dpi_type, DpiType::Tspu);
    assert_eq!(fp.recommended_fake_ttl, Some(5));

    let fp_custom = DpiFingerprint {
        preferred_fooling: Some(vec!["md5_sig".into()]),
        ..fp
    };

    // Serde round-trip check
    let json = serde_json::to_string(&fp_custom).expect("serialize fingerprint");
    let decoded: DpiFingerprint = serde_json::from_str(&json).expect("deserialize fingerprint");
    assert_eq!(decoded, fp_custom);

    let dir = tempfile::tempdir().expect("tempdir");
    let zapret_dir = dir.path().join("no_zapret_fallback");
    let mut rng = Rng64::from_seed(99);
    let (pop, payloads) =
        build_initial_population_with_fingerprint(&zapret_dir, 12, &mut rng, &[], Some(&fp_custom))
            .expect("build fingerprint-seeded pop");

    assert_eq!(pop.len(), 12);
    let has_ttl5_md5 = pop.iter().any(|g| {
        g.branches.iter().any(|b| {
            b.enabled
                && b.ttl == Some(5)
                && b.fooling.contains(&FoolingMode::Md5Sig)
                && (b.actions.contains(&DesyncAction::Fake)
                    || b.actions.contains(&DesyncAction::Fakedsplit))
        })
    });
    assert!(
        has_ttl5_md5,
        "generation 0 must include fingerprint-seeded fake_ttl=5 + md5_sig variant"
    );

    // Mutate repeatedly with fingerprint bias; all outputs must remain valid
    for i in 0..40 {
        let mut_g =
            mutate_genome_with_fingerprint(&pop[0], &payloads, None, &mut rng, i, Some(&fp_custom));
        assert!(mut_g.validate(None).is_ok());
    }

    // Run DryRunEvaluator evolution wired with EvolutionConfig::fingerprint
    let app_cfg = AppConfig {
        zapret_dir,
        evolution: zerodpi_core::EvolutionConfig {
            fingerprint: Some(fp_custom.clone()),
            ..Default::default()
        },
        ..Default::default()
    };

    let targets = vec![zerodpi_core::TargetSpec {
        name: "YT".into(),
        host: "www.youtube.com".into(),
        port: 443,
        path: "/".into(),
        tls12: true,
        tls13: true,
        http2: true,
        bulk_64kb: true,
        quic: false,
        discord_udp: false,
        weight: 2.0,
    }];
    let store = CacheStore::open(&dir.path().join("fp_evo.db")).expect("open db");
    let mut eval = DryRunEvaluator::new(app_cfg.clone());

    let sum = run_evolution_with_fingerprint(
        &app_cfg,
        &targets,
        &store,
        &mut eval,
        "fp-isp",
        Some(10),
        Some(2),
        Some(17),
        &[],
        Some(&fp_custom),
        None,
        None,
        None,
    )
    .expect("run evolution with fingerprint");

    assert!(!sum.top5.is_empty());
    assert!(
        sum.top5[0].fitness > 0.5,
        "expected fingerprint-seeded DryRun evolution to converge cleanly: {:?}",
        sum.top5[0].fitness
    );
}
