use std::ffi::{CStr, CString, c_char};
use std::path::Path;
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zerodpi_core::TargetSpec;
use zerodpi_core::probe::DomainStatus;
use zerodpi_engine::genome::{BranchKind, BranchPolicy, DesyncAction, FoolingMode, StrategyGenome};
use zerodpi_mobile::{
    AndroidCompatMode, DEFAULT_DISALLOWED_ANDROID_PACKAGES, MobileConfig, MobileStatsSnapshot,
    TtlHopGuard, apply_ttl_hop_limit, crate_version, generate_happ_chain_config, get_ttl_hop_limit,
    write_split_tls_client_hello, zerodpi_mobile_auto_probe_json,
    zerodpi_mobile_default_disallowed_packages_json, zerodpi_mobile_export_happ_chain_json,
    zerodpi_mobile_free_string, zerodpi_mobile_import_sync_bundle_json,
    zerodpi_mobile_probe_candidates_json, zerodpi_mobile_start_json, zerodpi_mobile_stats_json,
    zerodpi_mobile_stop, zerodpi_mobile_validate_config_json, zerodpi_mobile_version,
};

static FFI_RUNTIME_LOCK: Mutex<()> = Mutex::new(());

fn take_c_string_and_free(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "FFI returned unexpected NULL pointer");
    // SAFETY: `ptr` was allocated by `zerodpi_mobile_*` via `CString::into_raw`.
    let out = unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .expect("FFI output must be valid UTF-8")
        .to_string();
    // SAFETY: `ptr` has not been freed yet.
    unsafe { zerodpi_mobile_free_string(ptr) };
    out
}

fn sample_share_code() -> String {
    let genome = StrategyGenome {
        id: "mobile-test-v1".to_string(),
        name: "Mobile TLS Split".to_string(),
        branches: vec![BranchPolicy {
            branch: BranchKind::TcpGeneral443,
            enabled: true,
            actions: vec![DesyncAction::Multisplit],
            fooling: vec![FoolingMode::None],
            ..Default::default()
        }],
    };
    genome.to_share_code().expect("encode sample genome")
}

fn build_synthetic_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_ext_data_len = 2 + 1 + 2 + sni_bytes.len();
    let extensions_len = 4 + sni_ext_data_len;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0x55; 32]); // Random
    body.push(0x00); // Session ID len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // Cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // Compression methods
    body.extend_from_slice(&(extensions_len as u16).to_be_bytes());
    body.extend_from_slice(&[0x00, 0x00]); // SNI extension
    body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    body.extend_from_slice(&((sni_ext_data_len - 2) as u16).to_be_bytes());
    body.push(0x00); // host_name
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

#[test]
fn all_three_modes_serialize_and_generate_happ_chain() {
    for (mode, expected_wire) in [
        (
            AndroidCompatMode::ModeAStandaloneProxy,
            "\"mode_a_standalone_proxy\"",
        ),
        (AndroidCompatMode::ModeBUnifiedVpn, "\"mode_b_unified_vpn\""),
        (AndroidCompatMode::ModeCHappChain, "\"mode_c_happ_chain\""),
    ] {
        let json = serde_json::to_string(&mode).unwrap();
        assert_eq!(json, expected_wire);
        let decoded: AndroidCompatMode = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, mode);
    }

    let cfg = MobileConfig {
        mode: AndroidCompatMode::ModeCHappChain,
        listen_addr: "127.0.0.1:10808".to_string(),
        tg_proxy_addr: Some("127.0.0.1:1080".to_string()),
        upstream_vpn_socks: Some("127.0.0.1:10809".to_string()),
        strategy_share_code: Some(sample_share_code()),
        ..Default::default()
    };

    let happ_json = generate_happ_chain_config(&cfg).expect("generate Mode C Happ chain");
    let parsed: serde_json::Value = serde_json::from_str(&happ_json).unwrap();
    let outbounds = parsed["outbounds"].as_array().expect("outbounds array");
    let primary = outbounds
        .iter()
        .find(|o| o["tag"] == "zerodpi-socks")
        .expect("zerodpi-socks outbound present");
    assert_eq!(primary["type"], "socks");
    assert_eq!(primary["server"], "127.0.0.1");
    assert_eq!(primary["server_port"], 10808);
    assert_eq!(primary["detour"], "upstream-vpn-socks");
    assert_eq!(parsed["route"]["final"], "zerodpi-socks");
}

#[test]
fn default_disallowed_packages_cover_banks_gosuslugi_ecommerce_and_games() {
    for expected in [
        "ru.sberbankmobile",
        "com.idamob.tinkoff.android",
        "ru.vtb24.mobilebanking.android",
        "ru.alfabank.mobile.android",
        "ru.gosuslugi.pos",
        "ru.rostel",
        "ru.nalog.lkfl",
        "ru.ozon.app.android",
        "com.wildberries.ru",
        "com.dts.freefireth",
        "com.tencent.ig",
        "com.riotgames.league.wildrift",
        "com.mobile.legends",
        "com.activision.callofduty.shooter",
    ] {
        assert!(
            DEFAULT_DISALLOWED_ANDROID_PACKAGES.contains(&expected),
            "missing expected disallowed Android package: {expected}"
        );
    }
}

#[test]
fn ffi_null_safety_validation_export_sync_and_lifecycle_roundtrip() {
    let _guard = FFI_RUNTIME_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    // Version pointer
    let ver_ptr = zerodpi_mobile_version();
    assert!(!ver_ptr.is_null());
    // SAFETY: `zerodpi_mobile_version` returns a static NUL-terminated string.
    let ver = unsafe { CStr::from_ptr(ver_ptr) }.to_str().unwrap();
    assert_eq!(ver, crate_version());

    // NULL pointer safety across every FFI entry point
    unsafe { zerodpi_mobile_free_string(std::ptr::null_mut()) };
    for null_res_ptr in [
        unsafe { zerodpi_mobile_validate_config_json(std::ptr::null()) },
        unsafe { zerodpi_mobile_start_json(std::ptr::null()) },
        unsafe { zerodpi_mobile_export_happ_chain_json(std::ptr::null()) },
        unsafe { zerodpi_mobile_import_sync_bundle_json(std::ptr::null()) },
    ] {
        let json = take_c_string_and_free(null_res_ptr);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().is_some());
    }

    // Valid & invalid config validation
    let valid_cfg = MobileConfig {
        mode: AndroidCompatMode::ModeAStandaloneProxy,
        listen_addr: "127.0.0.1:0".to_string(),
        tg_proxy_addr: Some("127.0.0.1:0".to_string()),
        strategy_share_code: Some(sample_share_code()),
        custom_targets: vec![TargetSpec {
            name: "Example".to_string(),
            host: "example.org".to_string(),
            port: 443,
            path: "/".to_string(),
            weight: 1.0,
            tls12: true,
            tls13: true,
            http2: true,
            bulk_64kb: false,
            quic: false,
            discord_udp: false,
        }],
        ..Default::default()
    };
    let valid_cstr = CString::new(serde_json::to_string(&valid_cfg).unwrap()).unwrap();
    let valid_resp: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_validate_config_json(valid_cstr.as_ptr())
    }))
    .unwrap();
    assert_eq!(valid_resp["ok"], true);
    assert_eq!(valid_resp["mode"], "mode_a_standalone_proxy");

    let mut invalid_cfg = valid_cfg.clone();
    invalid_cfg.fake_ttl = Some(0);
    let invalid_cstr = CString::new(serde_json::to_string(&invalid_cfg).unwrap()).unwrap();
    let invalid_resp: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_validate_config_json(invalid_cstr.as_ptr())
    }))
    .unwrap();
    assert_eq!(invalid_resp["ok"], false);

    // Export Happ chain JSON via FFI
    let happ_cfg = MobileConfig {
        mode: AndroidCompatMode::ModeCHappChain,
        listen_addr: "127.0.0.1:10808".to_string(),
        tg_proxy_addr: None,
        ..Default::default()
    };
    let happ_cstr = CString::new(serde_json::to_string(&happ_cfg).unwrap()).unwrap();
    let happ_resp: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_export_happ_chain_json(happ_cstr.as_ptr())
    }))
    .unwrap();
    assert_eq!(happ_resp["ok"], true);
    assert_eq!(happ_resp["config"]["outbounds"][0]["server_port"], 10808);

    // Import sync bundle JSON via FFI
    let bundle_payload = serde_json::json!({
        "version": 1,
        "strategy_share_code": sample_share_code(),
        "tg_proxy": {
            "enabled": true,
            "bind_addr": "127.0.0.1:1080",
            "relay_url": "wss://kws1.web.telegram.org/apiws",
            "split_chunk_len": 2
        },
        "observations": [
            { "host": "example.org", "status": DomainStatus::Ok }
        ]
    });
    let bundle_cstr = CString::new(bundle_payload.to_string()).unwrap();
    let bundle_resp: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_import_sync_bundle_json(bundle_cstr.as_ptr())
    }))
    .unwrap();
    assert_eq!(bundle_resp["ok"], true);
    assert_eq!(bundle_resp["bundle"]["strategy_name"], "Mobile TLS Split");
    assert_eq!(bundle_resp["bundle"]["healthy_observations"], 1);

    // Default disallowed packages FFI
    let pkg_resp: serde_json::Value = serde_json::from_str(&take_c_string_and_free(
        zerodpi_mobile_default_disallowed_packages_json(),
    ))
    .unwrap();
    assert_eq!(pkg_resp["ok"], true);
    assert!(
        pkg_resp["packages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "ru.sberbankmobile")
    );

    // Start -> stats -> stop lifecycle roundtrip
    let start_resp: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_start_json(valid_cstr.as_ptr())
    }))
    .unwrap();
    assert_eq!(start_resp["ok"], true);
    assert_eq!(start_resp["running"], true);

    let stats_json = take_c_string_and_free(zerodpi_mobile_stats_json());
    let stats_val: serde_json::Value = serde_json::from_str(&stats_json).unwrap();
    assert_eq!(stats_val["ok"], true);
    let snap: MobileStatsSnapshot = serde_json::from_str(&stats_json).unwrap();
    assert!(snap.running);
    assert_eq!(snap.mode, AndroidCompatMode::ModeAStandaloneProxy);

    let stop_resp: serde_json::Value =
        serde_json::from_str(&take_c_string_and_free(zerodpi_mobile_stop())).unwrap();
    assert_eq!(stop_resp["ok"], true);
    assert_eq!(stop_resp["running"], false);
    assert_eq!(stop_resp["was_running"], true);

    let post_stop_snap: MobileStatsSnapshot =
        serde_json::from_str(&take_c_string_and_free(zerodpi_mobile_stats_json())).unwrap();
    assert!(!post_stop_snap.running);

    // Probe candidates FFI (null defaults to fast, explicit full returns 9)
    let cand_fast: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_probe_candidates_json(std::ptr::null())
    }))
    .unwrap();
    assert_eq!(cand_fast["ok"], true);
    assert_eq!(cand_fast["candidates"].as_array().unwrap().len(), 5);

    let full_cstr = CString::new("full").unwrap();
    let cand_full: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_probe_candidates_json(full_cstr.as_ptr())
    }))
    .unwrap();
    assert_eq!(cand_full["ok"], true);
    assert_eq!(cand_full["candidates"].as_array().unwrap().len(), 9);

    // Offline auto-probe FFI roundtrip
    let closed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let probe_req = CString::new(
        serde_json::json!({
            "mode": "fast",
            "targets": [closed_port.clone()],
            "telegram_dc_targets": [[1, closed_port]],
            "timeout_ms": 250
        })
        .to_string(),
    )
    .unwrap();
    let probe_resp: serde_json::Value = serde_json::from_str(&take_c_string_and_free(unsafe {
        zerodpi_mobile_auto_probe_json(probe_req.as_ptr())
    }))
    .unwrap();
    assert_eq!(probe_resp["ok"], true);
    assert_eq!(probe_resp["targets_tested"], 1);
    assert_eq!(probe_resp["candidates"].as_array().unwrap().len(), 5);
}

#[tokio::test]
async fn rootless_split_client_hello_and_ttl_guard_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let hello = build_synthetic_client_hello("cdn.example.org");
    let expected = hello.clone();

    let server_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut received = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        received
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    let original_ttl = get_ttl_hop_limit(&client).unwrap();

    {
        let _ttl_guard = TtlHopGuard::enter(&client, 4).unwrap();
        assert_eq!(get_ttl_hop_limit(&client).unwrap(), 4);
    }
    assert_eq!(get_ttl_hop_limit(&client).unwrap(), original_ttl);

    // Direct apply_ttl_hop_limit check + restore
    apply_ttl_hop_limit(&client, original_ttl).unwrap();

    write_split_tls_client_hello(&mut client, &hello, 2)
        .await
        .unwrap();
    client.shutdown().await.unwrap();

    let reassembled = server_task.await.unwrap();
    assert_eq!(reassembled, expected);
}

#[test]
fn android_project_structure_and_required_files_exist() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();

    let required = [
        "android/settings.gradle.kts",
        "android/build.gradle.kts",
        "android/gradle.properties",
        "android/app/build.gradle.kts",
        "android/app/src/main/AndroidManifest.xml",
        "android/app/src/main/java/com/zerodpi/mobile/MainActivity.kt",
        "android/app/src/main/java/com/zerodpi/mobile/ZeroDpiTheme.kt",
        "android/app/src/main/java/com/zerodpi/mobile/ZeroDpiVpnService.kt",
        "android/app/src/main/java/com/zerodpi/mobile/NativeBridge.kt",
        "android/app/src/main/res/drawable/ic_launcher_background.xml",
        "android/app/src/main/res/drawable/ic_launcher_foreground.xml",
        "android/app/src/main/res/drawable/ic_launcher_monochrome.xml",
        "android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml",
        ".github/workflows/android-build.yml",
    ];

    for rel in required {
        let p = repo_root.join(rel);
        assert!(p.exists(), "missing required file: {}", p.display());
    }

    let manifest =
        std::fs::read_to_string(repo_root.join("android/app/src/main/AndroidManifest.xml"))
            .unwrap();
    assert!(manifest.contains("android.permission.INTERNET"));
    assert!(manifest.contains("android.permission.BIND_VPN_SERVICE"));
    assert!(manifest.contains("android.permission.FOREGROUND_SERVICE"));

    let vpn_svc = std::fs::read_to_string(
        repo_root.join("android/app/src/main/java/com/zerodpi/mobile/ZeroDpiVpnService.kt"),
    )
    .unwrap();
    assert!(vpn_svc.contains("addDisallowedApplication"));
    assert!(vpn_svc.contains("ru.sberbankmobile"));

    let bridge = std::fs::read_to_string(
        repo_root.join("android/app/src/main/java/com/zerodpi/mobile/NativeBridge.kt"),
    )
    .unwrap();
    assert!(bridge.contains("System.loadLibrary(\"zerodpi_mobile\")"));

    let activity = std::fs::read_to_string(
        repo_root.join("android/app/src/main/java/com/zerodpi/mobile/MainActivity.kt"),
    )
    .unwrap();
    assert!(activity.contains("tg://socks?server=127.0.0.1&port=1080"));
    assert!(activity.contains("zdpi-sync1:"));
}
