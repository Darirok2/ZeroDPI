mod backup;
mod hub_client;
mod progress;
mod updater;
mod watcher;
mod win;
mod wizard;

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use progress::{
    EvolutionProgressPrinter, ScanProgressPrinter, status_inline_step, status_line,
    status_step_done,
};
use zerodpi_core::{
    AppConfig, AuditLogger, CacheStore, DomainReport, DpiFingerprint, DryRunEvaluator, EvalSource,
    EvolutionProgressEvent, EvolutionSummary, InterfaceMode, OptimizationProfile, ProbeProtocol,
    ProbeVerdict, QrEcLevel, ReportContext, ScanProgressEvent, ScanReport, StrategyEvaluator,
    SyncBundleV1, SyncTgProxyConfig, TargetSpec, TargetsConfig, append_local_youtube_ggc_targets,
    current_memory_stats, decode_sync_code, encode_qr, encode_sync_code, generate_html_report,
    pick_winner_for_profile, probe_dpi_fingerprint, probe_evaluator_fooling, render_qr_svg,
    render_qr_terminal, run_evolution_with_progress, run_evolution_with_seeds,
    run_scan_with_progress,
};
use zerodpi_dns::{
    DnsProxyConfig, DnsProxyStats, DnsUpstreamKind, flush_system_dns_cache, run_dns_proxy,
};
use zerodpi_edge::{
    EdgeProxyConfig, EdgeProxyServer, RelayEndpoint, RelayEndpointKind, WHITELIST_RELAY_WARNING,
    build_relay_plan_from_scan,
};
use zerodpi_engine::conntrack::ConntrackTable;
use zerodpi_engine::desync::{DesyncStats, PacketAction, process_packet};
use zerodpi_engine::packet::{
    IPPROTO_TCP, TCP_ACK, TCP_PSH, TCP_RST, TCP_SYN, recalc_ipv4_checksum, recalc_tcp_checksum,
};
use zerodpi_engine::policy::{CompiledPolicy, LocalPolicyCache, PolicyHotSwap};
use zerodpi_engine::windivert::{
    WinDivertApi, build_socket_tracker_filter, detect_physical_if_index,
};
use zerodpi_engine::{BranchKind, DesyncAction, StrategyGenome, import_zapret_seeds};
use zerodpi_router::{
    HybridAutopilotServer, PersonalVpnProfile, UpstreamProxyConfig, WHITELIST_VPN_WARNING,
    build_hybrid_policy_from_scan, export_singbox_hybrid_json,
};
use zerodpi_tgproxy::{
    DcStatus, TgProxyConfig, TgProxyStats, build_tg_socks_links, check_all_telegram_dcs,
    run_tg_proxy,
};

use backup::{create_backup, execute_rollback, restore_original_zapret_config_only};
use watcher::{WatchOptions, parse_duration_str, run_watch_loop};
use win::acl::PathAclGuard;
use win::ipc_pipe::{IpcResponse, query_service_stats, request_service_reload};
use win::net_watch::{detect_active_network_snapshot, resolve_isp_profile_key};
use win::process::{is_elevated_admin, wait_for_games_to_exit};
use win::scm::{
    START_TYPE_AUTO, START_TYPE_MANUAL, ZAPRET_SERVICE_NAME, ZERODPI_DISPLAY_NAME,
    ZERODPI_SERVICE_NAME, delete_service, install_or_update_service, is_zapret_hijacked_by_zerodpi,
    query_service_running, read_service_registry_snapshot, service_exists, set_service_start_type,
    start_service, stop_service,
};
use win::service_host::{
    build_configured_network_filter, build_process_policy_config, open_windivert_with_retry,
    resolve_service_logs_dir, run_policy_service, start_process_tracker_if_enabled,
    strip_verbatim_prefix,
};
use win::watchdog::{ServicePauseGuard, is_ctrl_cancelled, run_watchdog_mode};

#[derive(Debug, Parser)]
#[command(
    name = "zerodpi",
    version,
    about = "ZeroDPI: native Rust DPI-bypass engine & Geneva-style strategy optimizer"
)]
struct Cli {
    #[arg(long, default_value = "logs")]
    logs_dir: PathBuf,

    /// Disable automatic UAC elevation prompt in interactive wizard mode
    #[arg(long, global = true)]
    no_elevate: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IfaceArg {
    System,
    Direct,
}

impl From<IfaceArg> for InterfaceMode {
    fn from(value: IfaceArg) -> Self {
        match value {
            IfaceArg::System => InterfaceMode::System,
            IfaceArg::Direct => InterfaceMode::Direct,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum EvolveProfileArg {
    Balanced,
    Stability,
    Latency,
}

impl From<EvolveProfileArg> for OptimizationProfile {
    fn from(arg: EvolveProfileArg) -> Self {
        match arg {
            EvolveProfileArg::Balanced => Self::Balanced,
            EvolveProfileArg::Stability => Self::MaxStability,
            EvolveProfileArg::Latency => Self::MinLatency,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run low-level TLS 1.2/1.3, HTTP/2 >=64KB, QUIC and optional UDP probes on current network state
    Scan {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "targets.yaml")]
        targets: PathBuf,
        #[arg(long, value_enum)]
        iface: Option<IfaceArg>,
        #[arg(long)]
        repeats: Option<usize>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        no_hub_report: bool,
    },
    /// Import and validate seed strategies (.bat) and fake payloads (.bin) from zapret directory (read-only)
    Seeds {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        validate: bool,
        #[arg(long)]
        json: bool,
    },
    /// Validate WinDivert filter compilation & benchmark native packet desync pipeline offline (read-only)
    EngineCheck {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value_t = 10000)]
        benchmark_packets: usize,
    },
    /// Evolve DPI bypass strategies using Geneva-style genetic algorithm & SQLite cache
    Evolve {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "targets.yaml")]
        targets: PathBuf,
        #[arg(long)]
        pop: Option<usize>,
        #[arg(long)]
        gens: Option<usize>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        isp: Option<String>,
        #[arg(long)]
        seed: Option<u64>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = EvolveProfileArg::Balanced)]
        profile: EvolveProfileArg,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        no_hub_report: bool,
    },
    /// Create a full backup snapshot of zapret (.bat/.cmd/lists/service registry) into backups/<ts>/
    Backup {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "backups")]
        dir: PathBuf,
    },
    /// Install/update separate `ZeroDPI` Windows service with a validated strategy (requires --apply)
    Apply {
        id: String,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value = "backups")]
        backups_dir: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        stop_zapret: bool,
        #[arg(long)]
        keep_zapret: bool,
        #[arg(long)]
        no_autostart: bool,
    },
    /// Export a strategy from SQLite cache, zapret seeds, or active policy as a `zdpi1:...` share code
    Share {
        id: Option<String>,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Import and validate a `zdpi1:...` share code into local SQLite cache
    Import {
        code: String,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        isp: Option<String>,
    },
    /// Opt-in sync with the official Ed25519-signed ZeroDPI Hub
    Hub {
        #[command(subcommand)]
        action: HubAction,
    },
    /// Check Hub & GitHub Releases for a newer version of ZeroDPI (read-only)
    CheckUpdate {
        #[arg(long)]
        json: bool,
    },
    /// Download and apply a verified ZeroDPI update (zerodpi.space first, GitHub fallback)
    SelfUpdate {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        github_fallback: bool,
        #[arg(long)]
        json: bool,
    },
    /// Register or unregister `zerodpi://import/...` Windows protocol handler (HKCU)
    RegisterUri {
        #[arg(long)]
        unregister: bool,
    },
    /// Handle a `zerodpi://import/<code>` custom protocol launch (no admin needed to import)
    HandleUri {
        uri: String,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        isp: Option<String>,
    },
    /// Probe a single domain (TLS 1.2/1.3, H2/64KB, QUIC) to diagnose OK vs DPI vs IP-block
    Test {
        host: String,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value_t = 2)]
        repeats: usize,
    },
    /// Check system environment for WinDivert, conflicting DPI tools, VPN/DNS & Riot safety
    Doctor {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        zapret_dir: Option<PathBuf>,
    },
    /// Export `needs_tunnel` IP-blocked domains for Happ / sing-box split-tunnel rules
    ExportTunnel {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        isp: Option<String>,
        #[arg(long, default_value = "happ")]
        format: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Stop/disable ZeroDPI and restore original `zapret` service configuration from backup
    Rollback {
        timestamp: Option<String>,
        #[arg(long, default_value = "backups")]
        dir: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        remove_zerodpi: bool,
    },
    /// Stop the separate `ZeroDPI` Windows service without uninstalling it
    StopService,
    /// Stop and remove the separate `ZeroDPI` Windows service
    UninstallService {
        #[arg(long, default_value = "backups")]
        backups_dir: PathBuf,
        #[arg(long)]
        restore_zapret: bool,
    },
    /// Run native ZeroDPI WinDivert packet engine for a serialized policy JSON (service entrypoint)
    RunPolicy {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "data/active_policy.json")]
        policy: PathBuf,
        #[arg(long, default_value = "ZeroDPI")]
        service_name: String,
        #[arg(long)]
        allow_coexist: bool,
    },
    /// Run background health monitor and self-healing watcher
    Watch {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "targets.yaml")]
        targets: PathBuf,
        #[arg(long, default_value = "20m")]
        interval: String,
        #[arg(long, default_value_t = 0.75)]
        threshold: f64,
        #[arg(long, default_value_t = 2)]
        consecutive: usize,
        #[arg(long)]
        once: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        isp: Option<String>,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long, default_value = "72h")]
        profile_ttl: String,
        #[arg(long, default_value_t = 3)]
        probation_checks: usize,
    },
    /// Generate standalone HTML report with SVG fitness history, Top-5 and needs_tunnel list
    Report {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        isp: Option<String>,
        #[arg(short, long, default_value = "data/report.html")]
        output: PathBuf,
        #[arg(long)]
        no_hub_report: bool,
    },
    /// Launch interactive Russian user-friendly menu (default when started with no args)
    Wizard {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "targets.yaml")]
        targets: PathBuf,
        #[arg(long)]
        status_only: bool,
        #[arg(long)]
        no_update_check: bool,
    },
    /// Run built-in local SOCKS5 -> Telegram WebSocket proxy (zero WinDivert, unprivileged)
    TgProxy {
        #[arg(long, default_value = "127.0.0.1:14443")]
        listen: String,
        #[arg(long)]
        relay: Option<String>,
        #[arg(long = "dc-ip", value_name = "DC:IP")]
        dc_ips: Vec<String>,
        #[arg(long)]
        relay_only: bool,
        #[arg(long)]
        check_dcs: bool,
        #[arg(long)]
        no_split: bool,
        #[arg(long)]
        json: bool,
    },
    /// Active unprivileged DPI fingerprinting (~5s pre-evolution probe)
    Fingerprint {
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long, default_value = "targets.yaml")]
        targets: PathBuf,
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Local DoH/DoT DNS resolver with Type 65 (HTTPS/ECH) filtering (fixes DNS spoofing only)
    DnsProxy {
        #[arg(long, default_value = "127.0.0.1:5353")]
        listen: String,
        #[arg(long, default_value = "cloudflare-doh,google-doh")]
        upstream: String,
        #[arg(long)]
        allow_type65: bool,
        #[arg(long)]
        flush_cache: bool,
        #[arg(long)]
        json: bool,
    },
    /// Query live packet/reflex/RAM/CPU telemetry from the running ZeroDPI service via named pipe
    Stats {
        #[arg(long)]
        pipe: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Hot-reload hostlists and active policy in the running ZeroDPI service without restart
    Reload {
        #[arg(long)]
        pipe: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Edge WebSocket relay (strictly for confirmed IpBlocked/NeedsTunnel hosts) + optional LAN Proxy
    Relay {
        #[arg(long, default_value = "127.0.0.1:1088")]
        listen: String,
        #[arg(long)]
        relay_url: Option<String>,
        #[arg(long)]
        fallback_url: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        fallback_token: Option<String>,
        #[arg(long)]
        host: Vec<String>,
        #[arg(long)]
        lan: bool,
        #[arg(long)]
        lan_user: Option<String>,
        #[arg(long)]
        lan_pass: Option<String>,
        #[arg(long)]
        no_direct_passthrough: bool,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Hybrid 4-lane autopilot router (Direct RU/Banks/Games + DPI Bypass + TG-WS + Personal VPN)
    Router {
        #[arg(long, default_value = "127.0.0.1:1090")]
        listen: String,
        #[arg(long)]
        vpn_uri: Option<String>,
        #[arg(long)]
        upstream_socks: Option<String>,
        #[arg(long)]
        tg_proxy: Option<String>,
        #[arg(long)]
        export_singbox: Option<PathBuf>,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Generate cross-device QR sync bundle (PC <-> Android <-> Router) with redacted secrets
    SyncQr {
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        svg: Option<PathBuf>,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        include_secrets: bool,
        #[arg(long)]
        json: bool,
    },
    /// Import a zdpi-sync1:... cross-device bundle into local SQLite cache (optionally --apply)
    ImportSync {
        code: String,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    #[command(name = "__watchdog", hide = true)]
    Watchdog {
        #[arg(long)]
        parent_pid: u32,
        #[arg(long)]
        service: String,
        #[arg(long)]
        sentinel: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum HubAction {
    /// Fetch Ed25519-verified Top-5 strategies for your ISP (read-only unless --import-rank is set)
    Top {
        #[arg(long)]
        asn: Option<String>,
        #[arg(long)]
        hub_url: Option<String>,
        #[arg(long)]
        import_rank: Option<usize>,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
    },
    /// Submit a working strategy's anonymized fitness + share code to the official ZeroDPI Hub
    Submit {
        id: Option<String>,
        #[arg(long)]
        asn: Option<String>,
        #[arg(long)]
        isp: Option<String>,
        #[arg(long, default_value = "")]
        region: String,
        #[arg(long, default_value_t = 0.95)]
        fitness: f64,
        #[arg(long, default_value_t = 120)]
        latency_ms: u64,
        #[arg(long)]
        hub_url: Option<String>,
        #[arg(long, default_value = "config.yaml")]
        config: PathBuf,
        #[arg(long)]
        db: Option<PathBuf>,
    },
}

#[cfg(windows)]
fn enable_utf8_console() {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::System::Console::{
        ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle, STD_ERROR_HANDLE,
        STD_OUTPUT_HANDLE, SetConsoleCP, SetConsoleMode, SetConsoleOutputCP,
    };
    unsafe {
        let _ = SetConsoleCP(65001);
        let _ = SetConsoleOutputCP(65001);
        for std_id in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
            let h = GetStdHandle(std_id);
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                let mut mode = 0u32;
                if GetConsoleMode(h, &mut mode) != 0 {
                    let _ = SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn enable_utf8_console() {}

#[cfg(windows)]
fn harden_dll_search_order() {
    use windows_sys::Win32::System::LibraryLoader::{
        LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
    };
    unsafe {
        let _ = SetDefaultDllDirectories(
            LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
        );
    }
}

#[cfg(not(windows))]
fn harden_dll_search_order() {}

pub(crate) fn find_windivert_dll(app_cfg: &AppConfig) -> Result<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("bin").join("WinDivert.dll"));
    }
    candidates.push(app_cfg.zapret_dir.join("bin").join("WinDivert.dll"));

    let mut verify_errors: Vec<String> = Vec::new();
    for c in &candidates {
        if c.is_file() {
            match zerodpi_engine::windivert::verify_windivert_integrity(c) {
                Ok(_) => return Ok(c.clone()),
                Err(err) => verify_errors.push(format!("{}: {err:#}", c.display())),
            }
        }
    }
    if !verify_errors.is_empty() {
        bail!(
            "Найдены файлы WinDivert.dll, но проверка целостности (SHA-256) не пройдена:\n  - {}\nРаспакуйте полный архив ZeroDPI (вместе с папкой bin\\WinDivert.dll и bin\\WinDivert64.sys).",
            verify_errors.join("\n  - ")
        );
    }
    bail!(
        "WinDivert.dll не найден ни в папке bin\\ рядом с zerodpi.exe, ни в {}. Проверьте zapret_dir в config.yaml или распакуйте автономный архив полностью.",
        app_cfg.zapret_dir.join("bin").display()
    );
}

fn main() -> Result<()> {
    harden_dll_search_order();
    enable_utf8_console();
    let start = Instant::now();
    let cli = Cli::parse();
    let logs_dir = cli.logs_dir;
    let no_elevate = cli.no_elevate;

    let command = cli.command.unwrap_or(Commands::Wizard {
        config: PathBuf::from("config.yaml"),
        targets: PathBuf::from("targets.yaml"),
        status_only: false,
        no_update_check: false,
    });

    if let Commands::Watchdog {
        parent_pid,
        service,
        sentinel,
    } = command
    {
        return run_watchdog_mode(parent_pid, &service, &sentinel);
    }

    if let Commands::RunPolicy {
        config,
        policy,
        service_name,
        allow_coexist,
    } = command
    {
        let resolved_logs = resolve_service_logs_dir(&logs_dir, &config);
        return run_policy_service(
            &service_name,
            &config,
            &policy,
            &resolved_logs,
            allow_coexist,
        );
    }

    let handle = std::thread::Builder::new()
        .name("zerodpi-main".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("failed to initialize Tokio runtime")?;
            rt.block_on(Box::pin(run_cli_async(
                logs_dir, no_elevate, command, start,
            )))
        })
        .context("failed to spawn main worker thread")?;

    match handle.join() {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

async fn run_cli_async(
    logs_dir: PathBuf,
    no_elevate: bool,
    command: Commands,
    start: Instant,
) -> Result<()> {
    let action_name = match &command {
        Commands::Scan { .. } => "scan",
        Commands::Seeds { .. } => "seeds",
        Commands::EngineCheck { .. } => "engine-check",
        Commands::Evolve { .. } => "evolve",
        Commands::Backup { .. } => "backup",
        Commands::Apply { .. } => "apply",
        Commands::Share { .. } => "share",
        Commands::Import { .. } => "import",
        Commands::Hub { .. } => "hub",
        Commands::CheckUpdate { .. } => "check-update",
        Commands::SelfUpdate { .. } => "self-update",
        Commands::RegisterUri { .. } => "register-uri",
        Commands::HandleUri { .. } => "handle-uri",
        Commands::Test { .. } => "test",
        Commands::Doctor { .. } => "doctor",
        Commands::ExportTunnel { .. } => "export-tunnel",
        Commands::Rollback { .. } => "rollback",
        Commands::StopService => "stop-service",
        Commands::UninstallService { .. } => "uninstall-service",
        Commands::RunPolicy { .. } => "run-policy",
        Commands::Watch { .. } => "watch",
        Commands::Report { .. } => "report",
        Commands::Wizard { .. } => "wizard",
        Commands::TgProxy { .. } => "tg-proxy",
        Commands::Fingerprint { .. } => "fingerprint",
        Commands::DnsProxy { .. } => "dns-proxy",
        Commands::Stats { .. } => "stats",
        Commands::Reload { .. } => "reload",
        Commands::Relay { .. } => "relay",
        Commands::Router { .. } => "router",
        Commands::SyncQr { .. } => "sync-qr",
        Commands::ImportSync { .. } => "import-sync",
        Commands::Watchdog { .. } => "watchdog",
    };

    let is_json_output = matches!(
        &command,
        Commands::Scan { json: true, .. }
            | Commands::Seeds { json: true, .. }
            | Commands::Evolve { json: true, .. }
            | Commands::CheckUpdate { json: true, .. }
            | Commands::SelfUpdate { json: true, .. }
            | Commands::Fingerprint { json: true, .. }
            | Commands::DnsProxy { json: true, .. }
            | Commands::TgProxy { json: true, .. }
            | Commands::Stats { json: true, .. }
            | Commands::Reload { json: true, .. }
            | Commands::Relay { json: true, .. }
            | Commands::Router { json: true, .. }
            | Commands::SyncQr { json: true, .. }
            | Commands::ImportSync { json: true, .. }
    );
    let resolved_logs_dir = resolve_writable_logs_dir(&logs_dir);
    let audit = AuditLogger::new(&resolved_logs_dir, action_name)?;

    match command {
        Commands::Scan {
            config,
            targets,
            iface,
            repeats,
            json,
            no_hub_report,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let targets_cfg = TargetsConfig::load_or_default(&targets)?;
            let mut resolved = targets_cfg.resolved_targets(&app_cfg.zapret_dir);
            append_local_youtube_ggc_targets(&mut resolved, &app_cfg, Some(&audit)).await;

            let actual_repeats = repeats.unwrap_or(app_cfg.probe.repeats).max(1);
            let report = if json {
                run_scan_with_progress(
                    &app_cfg,
                    &resolved,
                    0,
                    iface.map(Into::into),
                    Some(actual_repeats),
                    Some(&audit),
                    None,
                    None,
                )
                .await
            } else {
                let mut printer = ScanProgressPrinter::new_full();
                let mut cb = |ev: ScanProgressEvent<'_>| printer.on_event(ev);
                let rep = run_scan_with_progress(
                    &app_cfg,
                    &resolved,
                    0,
                    iface.map(Into::into),
                    Some(actual_repeats),
                    Some(&audit),
                    None,
                    Some(&mut cb),
                )
                .await;
                printer.finish();
                rep
            };

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_scan_report(&report, &app_cfg, actual_repeats);
            }
            let (strat_name, strat_hash) = current_active_strategy_pair();
            hub_client::maybe_auto_report_scan(
                &report,
                "auto_scan",
                &strat_name,
                &strat_hash,
                &app_cfg,
                no_hub_report,
                json,
                &audit,
            )
            .await;
        }
        Commands::Seeds {
            config,
            validate,
            json,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let bin_dir = app_cfg.zapret_dir.join("bin");
            audit.info(
                "seeds",
                &format!("importing_from={}", app_cfg.zapret_dir.display()),
            );
            let lib = import_zapret_seeds(&app_cfg.zapret_dir)?;
            let mut valid_count = 0usize;
            let mut invalid_count = 0usize;

            for g in &lib.genomes {
                let res = if validate {
                    g.validate(Some(&bin_dir))
                } else {
                    g.validate(None)
                };
                match res {
                    Ok(()) => {
                        valid_count += 1;
                        audit.info(
                            "seeds",
                            &format!(
                                "seed={} branches={} complexity={} hash={}",
                                g.name,
                                g.branches.len(),
                                g.complexity_score(),
                                &g.canonical_hash()[..12]
                            ),
                        );
                    }
                    Err(errs) => {
                        invalid_count += 1;
                        audit.warn(
                            "seeds",
                            &format!("seed={} validation_errors={}", g.name, errs.join("; ")),
                        );
                    }
                }
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&lib.genomes)?);
            } else {
                println!(
                    "ZeroDPI Seed Importer | Zapret dir: {}",
                    app_cfg.zapret_dir.display()
                );
                println!(
                    "Payloads (.bin): {} | Strategies (.bat): {} (valid={}, invalid={}, skipped={})",
                    lib.payloads.len(),
                    lib.genomes.len(),
                    valid_count,
                    invalid_count,
                    lib.skipped_files.len()
                );
                println!();
                println!(
                    "{:<34} {:>8} {:>10} {:<14} {:<10}",
                    "Strategy", "Branches", "Complexity", "Hash", "Validation"
                );
                println!("{}", "-".repeat(82));
                for g in &lib.genomes {
                    let v = if validate {
                        g.validate(Some(&bin_dir))
                    } else {
                        g.validate(None)
                    };
                    let status = if v.is_ok() { "OK" } else { "WARN" };
                    println!(
                        "{:<34} {:>8} {:>10} {:<14} {:<10}",
                        truncate(&g.name, 33),
                        g.branches.len(),
                        g.complexity_score(),
                        &g.canonical_hash()[..12],
                        status
                    );
                }
            }
        }
        Commands::EngineCheck {
            config,
            benchmark_packets,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            run_engine_check(&app_cfg, benchmark_packets.max(100), &audit)?;
        }
        Commands::Evolve {
            config,
            targets,
            pop,
            gens,
            dry_run,
            isp,
            seed,
            db,
            profile,
            json,
            no_hub_report,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let targets_cfg = TargetsConfig::load_or_default(&targets)?;
            let mut resolved = targets_cfg.resolved_targets(&app_cfg.zapret_dir);
            append_local_youtube_ggc_targets(&mut resolved, &app_cfg, Some(&audit)).await;
            let db_path = db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone());
            let store = CacheStore::open(&db_path)?;

            if dry_run {
                let isp_key = match isp.as_deref() {
                    Some(_) => resolve_isp_profile_key(&app_cfg.storage, isp.as_deref()).await,
                    None => "dryrun-sim".to_string(),
                };
                let mut eval = DryRunEvaluator::new(app_cfg.clone());
                let summary = if json {
                    run_evolution_with_progress(
                        &app_cfg,
                        &resolved,
                        &store,
                        &mut eval,
                        &isp_key,
                        pop,
                        gens,
                        seed,
                        Some(&audit),
                        None,
                        None,
                    )?
                } else {
                    let mut printer = EvolutionProgressPrinter::new(None);
                    let mut cb = |ev: EvolutionProgressEvent<'_>| printer.on_event(ev);
                    run_evolution_with_progress(
                        &app_cfg,
                        &resolved,
                        &store,
                        &mut eval,
                        &isp_key,
                        pop,
                        gens,
                        seed,
                        Some(&audit),
                        None,
                        Some(&mut cb),
                    )?
                };

                let opt_profile: OptimizationProfile = profile.into();
                if json {
                    println!("{}", serde_json::to_string_pretty(&summary.top5)?);
                } else {
                    print_evolution_summary(&summary, &store, &db_path);
                    print_nsga2_profile_recommendation(&summary, opt_profile);
                }
            } else {
                run_live_evolution(
                    &app_cfg,
                    &resolved,
                    &store,
                    pop,
                    gens,
                    seed,
                    isp.as_deref(),
                    json,
                    no_hub_report,
                    &audit,
                )
                .await?;
                if !json {
                    println!(
                        "NSGA-II активный профиль выбора: {}",
                        OptimizationProfile::from(profile).as_str()
                    );
                }
            }
        }
        Commands::Backup { config, dir } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let bdir = create_backup(&app_cfg.zapret_dir, &dir, "zapret", Some(&audit))?;
            let m = backup::load_backup_manifest(&bdir)?;
            println!("Backup created: {}", bdir.display());
            println!(
                "Service: {} (was_running={}, strategy={:?}) | .bat/.cmd={} | lists={}",
                m.service_snapshot.service_name,
                m.service_snapshot.was_running,
                m.service_snapshot.strategy_tag,
                m.bat_files.len(),
                m.list_files.len()
            );
        }
        Commands::Apply {
            id,
            config,
            db,
            backups_dir,
            apply,
            dry_run,
            stop_zapret,
            keep_zapret,
            no_autostart,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let db_path = db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone());
            let stop_opt = if stop_zapret {
                Some(true)
            } else if keep_zapret {
                Some(false)
            } else {
                None
            };
            run_apply_command(
                &app_cfg,
                &db_path,
                &backups_dir,
                &id,
                apply,
                dry_run,
                stop_opt,
                !no_autostart,
                &audit,
            )
            .await?;
        }
        Commands::Share { id, config, db } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let db_path = db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone());
            let store = CacheStore::open(&db_path)?;
            let genome = resolve_default_share_genome(&store, &app_cfg, &db_path, id.as_deref())?;

            let hash12: String = genome.canonical_hash().chars().take(12).collect();
            let code = genome
                .to_share_code()
                .map_err(|e| anyhow::anyhow!("share encode failed: {e}"))?;
            audit.info("share", &format!("id={} hash={hash12}", genome.id));
            println!(
                "Strategy : {} (id={}, hash={hash12}, branches={}, complexity={})",
                genome.name,
                genome.id,
                genome.branches.len(),
                genome.complexity_score()
            );
            println!("ShareCode: {code}");
            println!(
                "\nApply on another PC with:\n  zerodpi import \"{code}\"\n  zerodpi apply {hash12} --apply"
            );
        }
        Commands::Import {
            code,
            config,
            db,
            isp: _isp,
        } => {
            import_share_code_into_cache(&code, &config, db, "import", &audit)?;
        }
        Commands::Hub { action } => match action {
            HubAction::Top {
                asn,
                hub_url,
                import_rank,
                config,
                db,
            } => {
                let app_cfg = AppConfig::load_or_default(&config)?;
                let db_path = db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone());
                hub_client::run_hub_top(
                    &app_cfg,
                    asn.as_deref(),
                    hub_url.as_deref(),
                    import_rank,
                    &db_path,
                    &audit,
                )
                .await?;
            }
            HubAction::Submit {
                id,
                asn,
                isp,
                region,
                fitness,
                latency_ms,
                hub_url,
                config,
                db,
            } => {
                let app_cfg = AppConfig::load_or_default(&config)?;
                let db_path = db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone());
                let store = CacheStore::open(&db_path)?;
                let genome =
                    resolve_default_share_genome(&store, &app_cfg, &db_path, id.as_deref())?;
                hub_client::run_hub_submit(
                    &genome,
                    asn.as_deref(),
                    isp.as_deref(),
                    &region,
                    fitness,
                    latency_ms,
                    hub_url.as_deref(),
                    &app_cfg,
                    &audit,
                )
                .await?;
            }
        },
        Commands::Rollback {
            timestamp,
            dir,
            dry_run,
            remove_zerodpi,
        } => {
            let m = execute_rollback(
                &dir,
                timestamp.as_deref(),
                dry_run,
                remove_zerodpi,
                Some(&audit),
            )?;
            println!(
                "Rollback {}: timestamp={} | service={} | strategy={:?} | bats={} | lists={}",
                if dry_run { "DRY-RUN OK" } else { "COMPLETED" },
                m.timestamp,
                m.service_snapshot.service_name,
                m.service_snapshot.strategy_tag,
                m.bat_files.len(),
                m.list_files.len()
            );
        }
        Commands::StopService => {
            if !is_elevated_admin() {
                bail!("`stop-service` requires elevated Administrator privileges");
            }
            stop_service(ZERODPI_SERVICE_NAME, Duration::from_secs(15))?;
            audit.info(
                "stop_service",
                "stopped ZeroDPI service without uninstalling",
            );
            println!("Separate `{ZERODPI_SERVICE_NAME}` service stopped.");
        }
        Commands::UninstallService {
            backups_dir,
            restore_zapret,
        } => {
            if !is_elevated_admin() {
                bail!("`uninstall-service` requires elevated Administrator privileges");
            }
            if restore_zapret {
                let m = execute_rollback(&backups_dir, None, false, true, Some(&audit))?;
                println!(
                    "ZeroDPI service removed and `{}` restored ({:?}).",
                    m.service_snapshot.service_name, m.service_snapshot.strategy_tag
                );
            } else {
                delete_service(ZERODPI_SERVICE_NAME)?;
                audit.info("uninstall_service", "deleted ZeroDPI service");
                println!("Separate `{ZERODPI_SERVICE_NAME}` service stopped and removed.");
            }
        }
        Commands::RunPolicy { .. } => unreachable!(),
        Commands::Watch {
            config,
            targets,
            interval,
            threshold,
            consecutive,
            once,
            dry_run,
            isp,
            db,
            profile_ttl,
            probation_checks,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let targets_cfg = TargetsConfig::load_or_default(&targets)?;
            let mut resolved = targets_cfg.resolved_targets(&app_cfg.zapret_dir);
            append_local_youtube_ggc_targets(&mut resolved, &app_cfg, Some(&audit)).await;
            let opts = WatchOptions {
                interval: parse_duration_str(&interval)?,
                threshold,
                consecutive_limit: consecutive.max(1),
                once,
                dry_run,
                isp_override: isp,
                db_path: db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone()),
                profile_ttl: parse_duration_str(&profile_ttl)?,
                probation_checks: probation_checks.max(1),
                probation_interval: Duration::from_secs(45),
                lease_path: PathBuf::from("data/hub_profile_lease.json"),
            };
            run_watch_loop(&app_cfg, &resolved, opts, &audit).await?;
        }
        Commands::Report {
            config,
            db,
            isp,
            output,
            no_hub_report,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let db_path = db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone());
            let store = CacheStore::open(&db_path)?;

            let isp_key = match isp {
                Some(ref k) => k.clone(),
                None => {
                    if let Some(real_isp) = store.latest_real_isp_key()? {
                        real_isp
                    } else if !store
                        .top_strategies_for_source("dryrun-sim", 1, EvalSource::Sim)?
                        .is_empty()
                    {
                        "dryrun-sim".to_string()
                    } else {
                        resolve_isp_profile_key(&app_cfg.storage, None).await
                    }
                }
            };

            let (active_svc, active_strategy, running) =
                if query_service_running(ZERODPI_SERVICE_NAME).unwrap_or(false) {
                    let s = read_service_registry_snapshot(ZERODPI_SERVICE_NAME).ok();
                    let tag = s
                        .as_ref()
                        .and_then(|x| x.strategy_tag.clone())
                        .unwrap_or_else(|| "zerodpi".to_string());
                    (ZERODPI_SERVICE_NAME, tag, true)
                } else {
                    let s = read_service_registry_snapshot(ZAPRET_SERVICE_NAME).ok();
                    let tag = s
                        .as_ref()
                        .and_then(|x| x.strategy_tag.clone())
                        .unwrap_or_else(|| "unknown".to_string());
                    let r = query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false);
                    (ZAPRET_SERVICE_NAME, tag, r)
                };

            let ctx = ReportContext {
                app_cfg: &app_cfg,
                store: &store,
                isp_key: &isp_key,
                active_service_name: active_svc,
                active_strategy_name: &active_strategy,
                active_service_running: running,
                latest_scan: None,
            };
            generate_html_report(&ctx, &output)?;
            audit.info(
                "report",
                &format!(
                    "generated path={} isp={} strategy={} running={}",
                    output.display(),
                    isp_key,
                    active_strategy,
                    running
                ),
            );
            println!(
                "HTML report generated: {} (ISP={}, active_strategy={}, service_running={})",
                output.display(),
                isp_key,
                active_strategy,
                running
            );
            if app_cfg.hub.auto_report
                && !no_hub_report
                && let Ok(top) = store.top_strategies_for_profile(&isp_key, 1)
                && let Some(best) = top.first()
                && !best.report.domains.is_empty()
            {
                hub_client::maybe_auto_report_scan(
                    &best.report,
                    "manual_report",
                    &active_strategy,
                    &best.genome_hash,
                    &app_cfg,
                    false,
                    false,
                    &audit,
                )
                .await;
            }
        }
        Commands::Wizard {
            config,
            targets,
            status_only,
            no_update_check,
        } => {
            if let Err(err) = wizard::run_wizard(
                &config,
                &targets,
                status_only,
                no_update_check,
                no_elevate,
                &audit,
            )
            .await
            {
                audit.error("wizard", &format!("fatal_error: {err:#}"));
                audit.flush();
                if !status_only {
                    eprintln!("\n[Критическая ошибка ZeroDPI] {err:#}");
                    eprint!("Нажмите Enter для выхода...");
                    let _ = io::stderr().flush();
                    let mut dummy = String::new();
                    let _ = io::stdin().read_line(&mut dummy);
                }
                return Err(err);
            }
        }
        Commands::TgProxy {
            listen,
            relay,
            dc_ips,
            relay_only,
            check_dcs,
            no_split,
            json,
        } => {
            run_tg_proxy_cli(
                &listen, relay, &dc_ips, relay_only, check_dcs, !no_split, json, &audit,
            )
            .await?;
        }
        Commands::Fingerprint {
            config,
            targets,
            timeout_ms,
            json,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            let targets_cfg = TargetsConfig::load_or_default(&targets)?;
            run_fingerprint_cli(&app_cfg, &targets_cfg, timeout_ms, json, &audit).await?;
        }
        Commands::DnsProxy {
            listen,
            upstream,
            allow_type65,
            flush_cache,
            json,
        } => {
            run_dns_proxy_cli(&listen, &upstream, !allow_type65, flush_cache, json, &audit).await?;
        }
        Commands::Stats { pipe, json } => {
            run_stats_cli(pipe.as_deref(), json)?;
        }
        Commands::Reload { pipe, json } => {
            run_reload_cli(pipe.as_deref(), json, &audit)?;
        }
        Commands::Relay {
            listen,
            relay_url,
            fallback_url,
            token,
            fallback_token,
            host,
            lan,
            lan_user,
            lan_pass,
            no_direct_passthrough,
            config,
            db,
            json,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            run_relay_cli(
                &app_cfg,
                db.as_deref(),
                &listen,
                relay_url.as_deref(),
                fallback_url.as_deref(),
                token.as_deref(),
                fallback_token.as_deref(),
                &host,
                lan,
                lan_user.as_deref(),
                lan_pass.as_deref(),
                !no_direct_passthrough,
                json,
                &audit,
            )
            .await?;
        }
        Commands::Router {
            listen,
            vpn_uri,
            upstream_socks,
            tg_proxy,
            export_singbox,
            config,
            db,
            json,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            run_router_cli(
                &app_cfg,
                db.as_deref(),
                &listen,
                vpn_uri.as_deref(),
                upstream_socks.as_deref(),
                tg_proxy.as_deref(),
                export_singbox.as_deref(),
                json,
                &audit,
            )
            .await?;
        }
        Commands::SyncQr {
            id,
            svg,
            config,
            db,
            include_secrets,
            json,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            run_sync_qr_cli(
                &app_cfg,
                db.as_deref(),
                id.as_deref(),
                svg.as_deref(),
                include_secrets,
                json,
                &audit,
            )?;
        }
        Commands::ImportSync {
            code,
            config,
            db,
            apply,
            json,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            run_import_sync_cli(&app_cfg, db.as_deref(), &code, apply, json, &audit).await?;
        }
        Commands::CheckUpdate { json } => {
            let st = updater::check_for_updates(Duration::from_secs(6)).await;
            match &st {
                updater::UpdateStatus::UpdateAvailable {
                    current,
                    latest,
                    release_url,
                } => {
                    audit.info(
                        "update",
                        &format!("status=available current={current} latest={latest}"),
                    );
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!(
                            "Доступно обновление ZeroDPI: v{latest} (установлена v{current})\nСкачать: {release_url}"
                        );
                    }
                }
                updater::UpdateStatus::UpToDate { current, latest } => {
                    audit.info(
                        "update",
                        &format!("status=up_to_date current={current} latest={latest}"),
                    );
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        println!(
                            "Установлена актуальная версия ZeroDPI v{current} (последний релиз на GitHub: v{latest})."
                        );
                    }
                }
                updater::UpdateStatus::Failed { current, error } => {
                    audit.warn(
                        "update",
                        &format!("status=failed current={current} err={error}"),
                    );
                    if json {
                        println!("{}", serde_json::to_string_pretty(&st)?);
                    } else {
                        eprintln!(
                            "Не удалось проверить обновления для ZeroDPI v{current}: {error}"
                        );
                    }
                }
            }
        }
        Commands::SelfUpdate {
            config,
            apply,
            github_fallback,
            json,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            updater::run_self_update(&app_cfg, apply, github_fallback, json, &audit).await?;
        }
        Commands::RegisterUri { unregister } => {
            if unregister {
                win::uri::unregister_zerodpi_uri_scheme_hkcu()?;
                audit.info("register_uri", "unregistered");
                println!("Протокол zerodpi:// удалён из HKCU\\Software\\Classes\\zerodpi.");
            } else {
                let exe =
                    std::env::current_exe().context("resolve current_exe for URI registration")?;
                win::uri::register_zerodpi_uri_scheme_hkcu(&exe)?;
                audit.info("register_uri", &format!("registered exe={}", exe.display()));
                println!(
                    "Протокол zerodpi:// зарегистрирован -> {}",
                    win::uri::build_uri_open_command(&exe)
                );
            }
        }
        Commands::HandleUri {
            uri,
            config,
            db,
            isp: _isp,
        } => match win::uri::parse_zerodpi_uri(&uri)? {
            win::uri::UriAction::ImportShareCode(code) => {
                import_share_code_into_cache(&code, &config, db, "handle_uri", &audit)?;
            }
        },
        Commands::Test {
            host,
            config,
            repeats,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            run_test_domain_command(&host, &app_cfg, repeats, &audit).await?;
        }
        Commands::Doctor { config, zapret_dir } => {
            let mut app_cfg = AppConfig::load_or_default(&config)?;
            if let Some(dir) = zapret_dir {
                app_cfg.zapret_dir = dir;
            }
            run_doctor_command(&app_cfg, &audit).await?;
        }
        Commands::ExportTunnel {
            config,
            db,
            isp,
            format,
            output,
        } => {
            let app_cfg = AppConfig::load_or_default(&config)?;
            run_export_tunnel_command(
                &app_cfg,
                db.as_deref(),
                isp.as_deref(),
                &format,
                output.as_deref(),
            )?;
        }
        Commands::Watchdog { .. } => unreachable!(),
    }

    let elapsed_ms = start.elapsed().as_millis();
    let mem = current_memory_stats();
    audit.info(
        "audit",
        &format!(
            "session_end elapsed_ms={} working_kb={} peak_kb={}",
            elapsed_ms, mem.working_set_kb, mem.peak_working_set_kb
        ),
    );
    audit.flush();

    let footer = format!(
        "\nAudit log: {} | Elapsed: {} ms | RAM: {:.2} MB (peak {:.2} MB)",
        audit.path().display(),
        elapsed_ms,
        mem.working_set_mb(),
        mem.peak_working_set_mb()
    );
    if is_json_output {
        eprintln!("{footer}");
    } else {
        println!("{footer}");
    }

    Ok(())
}

fn resolve_writable_logs_dir(requested: &Path) -> PathBuf {
    let probes = [requested.to_path_buf()]
        .into_iter()
        .chain(
            (requested == Path::new("logs"))
                .then(|| {
                    std::env::var_os("LOCALAPPDATA")
                        .map(|p| PathBuf::from(p).join("ZeroDPI").join("logs"))
                })
                .flatten(),
        )
        .chain(
            (requested == Path::new("logs"))
                .then(|| std::env::temp_dir().join("ZeroDPI").join("logs")),
        );

    for candidate in probes {
        if fs::create_dir_all(&candidate).is_ok() {
            let probe = candidate.join(format!(".zdpi_write_probe_{}", std::process::id()));
            if fs::write(&probe, b"").is_ok() {
                let _ = fs::remove_file(&probe);
                return candidate;
            }
        }
    }
    requested.to_path_buf()
}

struct LiveWinDivertEvaluator {
    app_cfg: AppConfig,
    hot_swap: Arc<PolicyHotSwap>,
    rt_handle: tokio::runtime::Handle,
    current_label: Arc<Mutex<String>>,
    show_progress: bool,
}

impl StrategyEvaluator for LiveWinDivertEvaluator {
    fn evaluate(&mut self, genome: &StrategyGenome, targets: &[TargetSpec]) -> ScanReport {
        match CompiledPolicy::compile(genome, &self.app_cfg.zapret_dir) {
            Ok(compiled) => {
                let proc_cfg = win::service_host::build_process_policy_config(&self.app_cfg);
                self.hot_swap.swap(Arc::new(
                    compiled
                        .with_process_policy(proc_cfg)
                        .with_reflex_enabled(self.app_cfg.safety.live_reflex),
                ));
            }
            Err(err) => {
                eprintln!(
                    "[LiveEval] Skipping invalid genome {} ({}): {err}",
                    genome.name, genome.id
                );
                return zerodpi_core::probe::ScanReport {
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    interface_mode: "live".to_string(),
                    direct_if_index: self.app_cfg.probe.direct_if_index,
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
                };
            }
        }
        let cfg = self.app_cfg.clone();
        let t = targets.to_vec();
        let complexity = genome.complexity_score();
        let label = self
            .current_label
            .lock()
            .map(|s| s.clone())
            .unwrap_or_else(|_| genome.name.clone());
        let show_progress = self.show_progress;
        tokio::task::block_in_place(|| {
            self.rt_handle.block_on(async move {
                if show_progress {
                    let mut printer = ScanProgressPrinter::new_compact(label);
                    let mut cb = |ev: ScanProgressEvent<'_>| printer.on_event(ev);
                    let rep = run_scan_with_progress(
                        &cfg,
                        &t,
                        complexity,
                        None,
                        Some(2),
                        None,
                        Some(&is_ctrl_cancelled),
                        Some(&mut cb),
                    )
                    .await;
                    printer.finish();
                    rep
                } else {
                    run_scan_with_progress(
                        &cfg,
                        &t,
                        complexity,
                        None,
                        Some(2),
                        None,
                        Some(&is_ctrl_cancelled),
                        None,
                    )
                    .await
                }
            })
        })
    }

    fn evaluate_canary(
        &mut self,
        genome: &StrategyGenome,
        canary_targets: &[TargetSpec],
    ) -> Option<ScanReport> {
        match CompiledPolicy::compile(genome, &self.app_cfg.zapret_dir) {
            Ok(compiled) => {
                self.hot_swap.swap(Arc::new(
                    compiled.with_reflex_enabled(self.app_cfg.safety.live_reflex),
                ));
            }
            Err(err) => {
                eprintln!(
                    "[LiveEval] Skipping invalid canary genome {} ({}): {err}",
                    genome.name, genome.id
                );
                return Some(zerodpi_core::probe::ScanReport {
                    timestamp: chrono::Utc::now().to_rfc3339(),
                    interface_mode: "live".to_string(),
                    direct_if_index: self.app_cfg.probe.direct_if_index,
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
                });
            }
        }
        let cfg = self.app_cfg.clone();
        let t = canary_targets.to_vec();
        let complexity = genome.complexity_score();
        let rep = tokio::task::block_in_place(|| {
            self.rt_handle.block_on(async move {
                run_scan_with_progress(
                    &cfg,
                    &t,
                    complexity,
                    None,
                    Some(1),
                    None,
                    Some(&is_ctrl_cancelled),
                    None,
                )
                .await
            })
        });
        Some(rep)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_live_evolution(
    app_cfg: &AppConfig,
    targets: &[TargetSpec],
    store: &CacheStore,
    pop: Option<usize>,
    gens: Option<usize>,
    seed: Option<u64>,
    isp_override: Option<&str>,
    json: bool,
    no_hub_report: bool,
    audit: &AuditLogger,
) -> Result<()> {
    if !is_elevated_admin() {
        bail!(
            "Live evolution requires Administrator privileges (WinDivert + zapret service pause/restore). Use `--dry-run` for non-admin simulation."
        );
    }

    let mut live_targets = targets.to_vec();
    append_local_youtube_ggc_targets(&mut live_targets, app_cfg, Some(audit)).await;
    let targets = live_targets.as_slice();

    if !json {
        status_inline_step("[1/4] Проверка игр и создание резервной копии zapret...");
    }
    if !wait_for_games_to_exit(
        &app_cfg.safety.blocked_game_processes,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(60),
        false,
        Some(audit),
    )
    .await?
    {
        bail!("blocked game process remained active after 60s timeout");
    }

    let backup_dir = create_backup(
        &app_cfg.zapret_dir,
        Path::new("backups"),
        "zapret",
        Some(audit),
    )?;
    if !json {
        status_step_done(&format!("OK ({})", backup_dir.display()));
        status_inline_step("[2/4] Загрузка WinDivert.dll и компиляция фильтра...");
    }

    let proc_cfg = build_process_policy_config(app_cfg);
    let lib = import_zapret_seeds(&app_cfg.zapret_dir)?;
    let initial_genome = lib
        .genomes
        .first()
        .context("no seed genomes available")?
        .clone();
    let initial_compiled = Arc::new(
        CompiledPolicy::compile(&initial_genome, &app_cfg.zapret_dir)?
            .with_process_policy(proc_cfg.clone())
            .with_reflex_enabled(app_cfg.safety.live_reflex),
    );
    let hot_swap = Arc::new(PolicyHotSwap::new(initial_compiled));

    let dll_path = find_windivert_dll(app_cfg)?;
    let api = Arc::new(WinDivertApi::load(&dll_path)?);
    let phys_if = app_cfg
        .probe
        .direct_if_index
        .or_else(detect_physical_if_index);
    let filter = build_configured_network_filter(app_cfg, phys_if);
    api.compile_filter_dry_run(&filter)?;
    if app_cfg.safety.process_bypass {
        let tracker_filter = build_socket_tracker_filter(phys_if);
        let _ = api.compile_filter_dry_run(&tracker_filter);
    }
    if !json {
        status_step_done("OK");
        status_inline_step("[3/4] Запуск сторожа (__watchdog) и пауза активной службы...");
    }

    let _service_guard = ServicePauseGuard::pause_active_services(
        &[ZERODPI_SERVICE_NAME, ZAPRET_SERVICE_NAME],
        Some(audit),
    )?;
    std::thread::sleep(std::time::Duration::from_millis(250));

    let fp_targets = extract_fingerprint_targets(targets);
    let mut fp: Option<DpiFingerprint> = if app_cfg.evolution.fingerprint.is_some() {
        app_cfg.evolution.fingerprint.clone()
    } else if !fp_targets.is_empty() {
        if !json {
            status_step_done("OK");
            status_inline_step("[DPI] Активный фингерпринтинг линии (до 5 сек)...");
        }
        let measured = probe_dpi_fingerprint(&fp_targets, Duration::from_secs(5)).await;
        audit.info(
            "fingerprint",
            &format!(
                "type={:?} hop={:?} fake_ttl={:?} direct_blocked={} split_passes={} ms={}",
                measured.dpi_type,
                measured.estimated_hop_distance,
                measured.recommended_fake_ttl,
                measured.blocks_direct_client_hello,
                measured.client_split_passes,
                measured.probe_duration_ms
            ),
        );
        if !json {
            status_step_done(&format!(
                "{:?} (hop={:?}, ttl={:?}, split_ok={})",
                measured.dpi_type,
                measured.estimated_hop_distance,
                measured.recommended_fake_ttl,
                measured.client_split_passes
            ));
        }
        Some(measured)
    } else {
        None
    };

    let session =
        open_windivert_with_retry(&api, &filter, 6, std::time::Duration::from_millis(350))?;
    if !json {
        if fp.is_none() {
            status_step_done("OK");
        }
        status_line(
            "[4/4] Старт подбора стратегий (Ctrl+C — безопасно остановить и вернуть службы)...",
        );
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut tracker_rt = start_process_tracker_if_enabled(
        &api,
        proc_cfg,
        phys_if,
        &stop_flag,
        Some(audit),
        "evolve",
    );
    let worker_stop = stop_flag.clone();
    let worker_api = api.clone();
    let worker_handle = session.handle();
    let worker_swap = hot_swap.clone();
    let worker_pmap = tracker_rt.as_ref().map(|rt| rt.map.clone());
    let worker = std::thread::spawn(move || {
        worker_api.run_loop_with_processes(
            worker_handle,
            &worker_stop,
            &worker_swap,
            worker_pmap.as_ref(),
        )
    });

    let isp_key = resolve_isp_profile_key(&app_cfg.storage, isp_override).await;
    let warm_seeds = if !no_hub_report {
        let seeds = hub_client::fetch_hub_warm_start_genomes(app_cfg, &isp_key, audit).await;
        if !seeds.is_empty() && !json {
            status_line(&format!(
                "[Hub] Warm-Start: добавлено {} проверенных стратегий для {isp_key}",
                seeds.len()
            ));
        }
        seeds
    } else {
        Vec::new()
    };
    let current_label = Arc::new(Mutex::new("Инициализация".to_string()));
    let mut eval = LiveWinDivertEvaluator {
        app_cfg: app_cfg.clone(),
        hot_swap,
        rt_handle: tokio::runtime::Handle::current(),
        current_label: current_label.clone(),
        show_progress: !json,
    };

    if let Some(fp_ref) = fp.as_mut()
        && fp_ref.blocks_direct_client_hello
        && fp_ref.preferred_fooling.is_none()
    {
        let confirmed =
            probe_evaluator_fooling(&mut eval, &initial_genome, fp_ref.recommended_fake_ttl).await;
        if !confirmed.is_empty() {
            audit.info(
                "fingerprint",
                &format!("confirmed_fooling={}", confirmed.join(",")),
            );
            fp_ref.preferred_fooling = Some(confirmed);
        }
    }

    let mut cfg_for_evo = app_cfg.clone();
    if let Some(fp_final) = fp {
        cfg_for_evo.evolution.fingerprint = Some(fp_final);
    }

    let res = if json {
        run_evolution_with_seeds(
            &cfg_for_evo,
            targets,
            store,
            &mut eval,
            &isp_key,
            pop,
            gens,
            seed,
            &warm_seeds,
            Some(audit),
            Some(&is_ctrl_cancelled),
            None,
        )
    } else {
        let mut printer = EvolutionProgressPrinter::new(Some(current_label));
        let mut cb = |ev: EvolutionProgressEvent<'_>| printer.on_event(ev);
        run_evolution_with_seeds(
            &cfg_for_evo,
            targets,
            store,
            &mut eval,
            &isp_key,
            pop,
            gens,
            seed,
            &warm_seeds,
            Some(audit),
            Some(&is_ctrl_cancelled),
            Some(&mut cb),
        )
    };

    if !json {
        status_inline_step("[Завершение] Остановка WinDivert и возврат служб...");
    }
    stop_flag.store(true, Ordering::SeqCst);
    session.shutdown();
    if let Some(rt) = tracker_rt.as_mut() {
        rt.shutdown_and_join(Some(audit), "evolve");
    }
    if let Ok(Err(err)) = worker.join() {
        audit.error("evolve", &format!("windivert_worker_error={err:#}"));
    }
    drop(session);
    drop(_service_guard);
    if !json {
        status_step_done("OK");
    }

    let summary = res?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary.top5)?);
    } else {
        print_evolution_summary(&summary, store, &app_cfg.storage.cache_db_path);
    }
    if let Some(best) = summary.top5.first() {
        hub_client::maybe_auto_report_evolution_winner(
            &best.genome,
            Some(&best.report),
            best.fitness,
            app_cfg,
            no_hub_report,
            json,
            audit,
        )
        .await;
    }
    Ok(())
}

pub(crate) fn current_active_strategy_pair() -> (String, String) {
    let active_path = Path::new("data/active_policy.json");
    if active_path.is_file()
        && let Ok(raw) = fs::read_to_string(active_path)
        && let Ok(g) = serde_json::from_str::<StrategyGenome>(&raw)
    {
        let h12: String = g.canonical_hash().chars().take(12).collect();
        return (g.name, h12);
    }
    if query_service_running(ZERODPI_SERVICE_NAME).unwrap_or(false)
        && let Ok(snap) = read_service_registry_snapshot(ZERODPI_SERVICE_NAME)
        && let Some(tag) = snap.strategy_tag
    {
        return (tag, String::new());
    }
    if query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false)
        && let Ok(snap) = read_service_registry_snapshot(ZAPRET_SERVICE_NAME)
        && let Some(tag) = snap.strategy_tag
    {
        return (tag, String::new());
    }
    ("direct/system".to_string(), String::new())
}

fn resolve_default_share_genome(
    store: &CacheStore,
    app_cfg: &AppConfig,
    db_path: &Path,
    selector: Option<&str>,
) -> Result<StrategyGenome> {
    if let Some(sel) = selector {
        return resolve_strategy_by_selector(store, app_cfg, db_path, sel);
    }
    let active_path = Path::new("data/active_policy.json");
    if active_path.is_file()
        && let Ok(raw) = fs::read_to_string(active_path)
        && let Ok(g) = serde_json::from_str::<StrategyGenome>(&raw)
    {
        return Ok(g);
    }
    let isp_key = store
        .latest_real_isp_key()?
        .unwrap_or_else(|| "dryrun-sim".to_string());
    if let Some(best) = store
        .top_strategies_for_profile(&isp_key, 1)?
        .into_iter()
        .next()
    {
        return Ok(best.genome);
    }
    import_zapret_seeds(&app_cfg.zapret_dir)?
        .genomes
        .into_iter()
        .next()
        .context("no strategy available")
}

fn resolve_strategy_by_selector(
    store: &CacheStore,
    app_cfg: &AppConfig,
    db_path: &Path,
    id: &str,
) -> Result<StrategyGenome> {
    if let Some(g) = store.get_strategy(id)? {
        return Ok(g);
    }
    let lib = import_zapret_seeds(&app_cfg.zapret_dir)?;
    if let Some(g) = lib.genomes.into_iter().find(|g| {
        g.id == id || g.name.eq_ignore_ascii_case(id) || g.canonical_hash().starts_with(id)
    }) {
        return Ok(g);
    }
    if let Some(g) = zerodpi_engine::builtin_fallback_seeds(&[])
        .into_iter()
        .find(|g| {
            g.id == id || g.name.eq_ignore_ascii_case(id) || g.canonical_hash().starts_with(id)
        })
    {
        return Ok(g);
    }
    bail!(
        "strategy '{id}' not found in SQLite cache ({}) or zapret seeds",
        db_path.display()
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_apply_command(
    app_cfg: &AppConfig,
    db_path: &Path,
    backups_dir: &Path,
    id: &str,
    apply_flag: bool,
    dry_run: bool,
    stop_zapret: Option<bool>,
    autostart: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let store = CacheStore::open(db_path)?;
    let genome = resolve_strategy_by_selector(&store, app_cfg, db_path, id)?;

    if let Err(errs) = genome.validate(None) {
        bail!("strategy validation failed: {}", errs.join("; "));
    }

    let phys_if = app_cfg
        .probe
        .direct_if_index
        .or_else(detect_physical_if_index);
    let filter = build_configured_network_filter(app_cfg, phys_if);
    if let Ok(dll_path) = find_windivert_dll(app_cfg) {
        let api = WinDivertApi::load(&dll_path)?;
        api.compile_filter_dry_run(&filter)?;
    }

    let hash12: String = genome.canonical_hash().chars().take(12).collect();
    println!(
        "Strategy resolved: {} (id={}, hash={}, branches={}, complexity={})",
        genome.name,
        genome.id,
        hash12,
        genome.branches.len(),
        genome.complexity_score()
    );
    println!(
        "Safety: GameFilter=12 locked | Target Service: {ZERODPI_SERVICE_NAME} | Filter={filter}"
    );

    if dry_run || !apply_flag {
        audit.info(
            "apply",
            &format!(
                "dry_run_or_no_apply_flag id={} hash={hash12} apply={apply_flag}",
                genome.id
            ),
        );
        println!(
            "Dry-run / preview only: separate Windows service `{ZERODPI_SERVICE_NAME}` was NOT installed and original `{ZAPRET_SERVICE_NAME}` was NOT modified. Pass `--apply` in an elevated console to install/update `{ZERODPI_SERVICE_NAME}`."
        );
        return Ok(());
    }

    if !is_elevated_admin() {
        bail!("`--apply` requires elevated Administrator privileges");
    }

    let _ = find_windivert_dll(app_cfg)?;

    if !wait_for_games_to_exit(
        &app_cfg.safety.blocked_game_processes,
        std::time::Duration::from_secs(5),
        std::time::Duration::from_secs(60),
        false,
        Some(audit),
    )
    .await?
    {
        bail!("blocked game process remained active after 60s timeout");
    }

    let mut restore_guard = win::scm::ServiceRestoreGuard::new(Arc::new(win::scm::Win32ServiceApi));
    restore_guard.capture(ZAPRET_SERVICE_NAME);
    restore_guard.capture(ZERODPI_SERVICE_NAME);

    let zapret_installed = service_exists(ZAPRET_SERVICE_NAME);
    let zapret_running =
        zapret_installed && query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false);
    let zapret_snap = if zapret_installed {
        read_service_registry_snapshot(ZAPRET_SERVICE_NAME).ok()
    } else {
        None
    };
    let zapret_autostart = zapret_snap
        .as_ref()
        .map(|s| s.start_type == START_TYPE_AUTO)
        .unwrap_or(false);
    let hijacked = zapret_installed && is_zapret_hijacked_by_zerodpi();

    let should_stop_zapret = match stop_zapret {
        Some(choice) => zapret_installed && choice,
        None if zapret_installed && (zapret_running || zapret_autostart || hijacked) => {
            print!(
                "Оригинальная служба `{ZAPRET_SERVICE_NAME}` активна или в автозапуске. Остановить её (перевести в ручной запуск) перед стартом `{ZERODPI_SERVICE_NAME}`? [Y/n]: "
            );
            io::stdout().flush()?;
            let mut ans = String::new();
            io::stdin().read_line(&mut ans)?;
            let trimmed = ans.trim().to_ascii_lowercase();
            trimmed.is_empty() || matches!(trimmed.as_str(), "y" | "yes" | "д" | "да" | "1")
        }
        None => false,
    };

    if zapret_installed {
        if !hijacked {
            let backup_dir = create_backup(
                &app_cfg.zapret_dir,
                backups_dir,
                ZAPRET_SERVICE_NAME,
                Some(audit),
            )?;
            println!(
                "Backup of `{ZAPRET_SERVICE_NAME}` saved to {}",
                backup_dir.display()
            );
        } else if let Some(healed) = restore_original_zapret_config_only(
            backups_dir,
            Some(if should_stop_zapret {
                START_TYPE_MANUAL
            } else {
                START_TYPE_AUTO
            }),
            Some(audit),
        )? {
            println!(
                "Восстановлена оригинальная конфигурация службы `{ZAPRET_SERVICE_NAME}` ({:?}) из бэкапа {}.",
                healed.service_snapshot.strategy_tag, healed.timestamp
            );
        }

        if should_stop_zapret {
            status_inline_step("Остановка службы zapret (перевод в ручной запуск)...");
            let _ = stop_service(ZAPRET_SERVICE_NAME, std::time::Duration::from_secs(15));
            set_service_start_type(ZAPRET_SERVICE_NAME, START_TYPE_MANUAL)?;
            status_step_done("OK");
        }
    }

    let src_dll = find_windivert_dll(app_cfg)?;
    let exe = strip_verbatim_prefix(&std::env::current_exe()?);

    status_inline_step("Остановка предыдущей службы ZeroDPI (если запущена)...");
    let _ = stop_service(ZERODPI_SERVICE_NAME, std::time::Duration::from_secs(15));
    status_step_done("OK");

    status_inline_step("Копирование и защита файлов службы (%ProgramFiles% / %ProgramData%)...");
    let (pf_root, pd_root) = win::acl::default_service_roots();
    let prev_cfg_path = pd_root.join("config.yaml");
    let prev_pol_path = pd_root.join("data").join("active_policy.json");
    let prev_cfg_bytes = fs::read(&prev_cfg_path).ok();
    let prev_pol_bytes = fs::read(&prev_pol_path).ok();
    let staged = win::acl::stage_service_files_with_roots(
        &pf_root,
        &pd_root,
        &exe,
        &src_dll,
        &app_cfg.zapret_dir,
        app_cfg,
        &genome,
        &win::acl::Win32AclGuard,
    )?;
    status_step_done("OK");

    if !should_stop_zapret && zapret_running {
        println!(
            "[Внимание] Выбрано сохранение активного `{ZAPRET_SERVICE_NAME}` (--keep-zapret). Запуск `ZeroDPI` в режиме --allow-coexist (если начнутся конфликты пакетов, выберите [1] для остановки zapret)."
        );
    }

    let coexist_flag = if !should_stop_zapret && stop_zapret == Some(false) {
        " --allow-coexist"
    } else {
        ""
    };
    let new_cmd = format!(
        "\"{}\" --logs-dir \"{}\" run-policy --service-name {} --config \"{}\" --policy \"{}\"{}",
        strip_verbatim_prefix(&staged.exe_path).display(),
        strip_verbatim_prefix(&staged.logs_dir).display(),
        ZERODPI_SERVICE_NAME,
        strip_verbatim_prefix(&staged.config_path).display(),
        strip_verbatim_prefix(&staged.policy_path).display(),
        coexist_flag
    );

    let start_type = if autostart {
        START_TYPE_AUTO
    } else {
        START_TYPE_MANUAL
    };
    let err_marker_path = staged.logs_dir.join("service_last_error.txt");
    let _ = fs::remove_file(&err_marker_path);
    status_inline_step("Установка/обновление отдельной службы ZeroDPI...");
    install_or_update_service(
        ZERODPI_SERVICE_NAME,
        ZERODPI_DISPLAY_NAME,
        &new_cmd,
        start_type,
        Some(&format!("{} ({hash12})", genome.name)),
    )?;
    status_step_done("OK");

    status_inline_step("Запуск службы ZeroDPI...");
    if let Err(err) = start_service(ZERODPI_SERVICE_NAME, std::time::Duration::from_secs(15)) {
        status_step_done("FAIL");
        let svc_detail = fs::read_to_string(&err_marker_path).ok();
        if let Some(detail) = &svc_detail {
            eprintln!("[Причина от службы ZeroDPI]: {}", detail.trim());
        }
        audit.error(
            "apply",
            &format!("start_zerodpi_failed err={err} detail={:?}", svc_detail),
        );
        eprintln!(
            "[ZeroDPI] Не удалось запустить `{ZERODPI_SERVICE_NAME}` ({err}). Восстанавливаю исходное состояние служб..."
        );
        if let Some(ref bytes) = prev_cfg_bytes {
            let _ = zerodpi_core::atomic_write(&prev_cfg_path, bytes);
            let _ = win::acl::Win32AclGuard.apply_admin_only_dacl(&prev_cfg_path, false);
        }
        if let Some(ref bytes) = prev_pol_bytes {
            let _ = zerodpi_core::atomic_write(&prev_pol_path, bytes);
            let _ = win::acl::Win32AclGuard.apply_admin_only_dacl(&prev_pol_path, false);
        }
        drop(restore_guard);
        return Err(err);
    }
    restore_guard.commit();
    let local_paths = zerodpi_core::AppPaths::from_root(Path::new("."));
    win::acl::save_validated_policy_atomic(
        &local_paths.active_policy_json,
        &genome,
        &app_cfg.zapret_dir,
    )?;
    status_step_done("OK");

    audit.info(
        "apply",
        &format!(
            "zerodpi_service_started id={} hash={hash12} autostart={} stop_zapret={}",
            genome.id, autostart, should_stop_zapret
        ),
    );
    println!(
        "Служба `{ZERODPI_SERVICE_NAME}` запущена со стратегией `{}` ({hash12}, {}). Оригинальный `{ZAPRET_SERVICE_NAME}` сохранён.",
        genome.name,
        if autostart {
            "Автозапуск"
        } else {
            "Ручной запуск"
        }
    );
    Ok(())
}

pub(crate) fn print_scan_report(report: &ScanReport, cfg: &AppConfig, repeats: usize) {
    println!("ZeroDPI Probe Scan @ {}", report.timestamp);
    println!(
        "Interface: {} (direct_if_index={:?}) | Repeats: {} | Zapret dir: {}",
        report.interface_mode,
        report.direct_if_index,
        repeats,
        cfg.zapret_dir.display()
    );
    println!(
        "Safety: game_filter_locked_port={}, auto_apply={}",
        cfg.safety.game_filter_locked_port, cfg.safety.auto_apply
    );
    println!();
    println!(
        "{:<28} {:<9} {:<9} {:<20} {:<9} {:>7} {:<12}",
        "Host", "TLS1.2", "TLS1.3", "H2/64KB", "QUIC", "Med(ms)", "Status"
    );
    println!("{}", "-".repeat(100));

    for d in &report.domains {
        let tls12 = find_badge(d, ProbeProtocol::Tls12);
        let tls13 = find_badge(d, ProbeProtocol::Tls13);
        let h2 = format_h2_cell(d);
        let quic = find_badge(d, ProbeProtocol::Quic);
        println!(
            "{:<28} {:<9} {:<9} {:<20} {:<9} {:>7} {:<12}",
            truncate(&d.host, 27),
            tls12,
            tls13,
            h2,
            quic,
            d.median_latency_ms,
            d.status.label()
        );
    }

    println!();
    if let Some(mbps) = report.avg_throughput_mbps {
        println!(
            "Fitness: {:.4} (success_ratio={:.3}, latency_penalty={:.4}, complexity_penalty={:.4}, speed={:.2} Mbps, speed_penalty={:.4})",
            report.fitness,
            report.raw_success_ratio,
            report.latency_penalty,
            report.complexity_penalty,
            mbps,
            report.throughput_penalty
        );
    } else {
        println!(
            "Fitness: {:.4} (success_ratio={:.3}, latency_penalty={:.4}, complexity_penalty={:.4})",
            report.fitness,
            report.raw_success_ratio,
            report.latency_penalty,
            report.complexity_penalty
        );
    }

    if report.broken_ipv6_detected {
        println!("Diagnosis: broken IPv6 detected on ISP line (fell back to IPv4)");
    }
    if report.whitelist_suspected {
        println!(
            "Diagnosis: whitelist mode suspected (Cloudflare unreachable while domestic control reachable)"
        );
    }
    for note in &report.diagnosis_summary {
        println!("Diagnosis: {note}");
    }

    if report.needs_tunnel.is_empty() {
        println!("Needs Tunnel (IP-block): none detected");
    } else {
        println!(
            "Needs Tunnel (IP-block, DPI tricks will not help): {}",
            report.needs_tunnel.join(", ")
        );
    }
}

fn find_badge(d: &DomainReport, proto: ProbeProtocol) -> &'static str {
    d.probes
        .iter()
        .find(|p| p.protocol == proto)
        .map(|p| p.verdict.badge())
        .unwrap_or("-")
}

fn format_h2_cell(d: &DomainReport) -> String {
    match d
        .probes
        .iter()
        .find(|p| p.protocol == ProbeProtocol::Http2Bulk)
    {
        None => "-".to_string(),
        Some(p) => {
            if p.verdict == ProbeVerdict::Ok {
                if p.median_bytes_read >= 16_384 && p.median_latency_ms > 0 {
                    let kb = p.median_bytes_read / 1024;
                    let kbps = (p.median_bytes_read as f64 / 1024.0)
                        / (p.median_latency_ms as f64 / 1000.0);
                    if kbps >= 1024.0 {
                        format!("OK({kb}KB {:.1}MB/s)", kbps / 1024.0)
                    } else {
                        format!("OK({kb}KB {:.0}KB/s)", kbps)
                    }
                } else {
                    format!("OK({}B)", p.median_bytes_read)
                }
            } else {
                format!("{}({}B)", p.verdict.badge(), p.median_bytes_read)
            }
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('~');
        out
    }
}

fn run_engine_check(
    app_cfg: &AppConfig,
    benchmark_packets: usize,
    audit: &AuditLogger,
) -> Result<()> {
    let lib = import_zapret_seeds(&app_cfg.zapret_dir)?;
    let seed = lib
        .genomes
        .iter()
        .find(|g| g.name.contains("ALT13"))
        .or_else(|| lib.genomes.first())
        .context("no seed strategies found in zapret dir")?;

    let mut alt_genome = seed.clone();
    for b in &mut alt_genome.branches {
        if b.branch == BranchKind::TcpGoogle {
            b.actions.push(DesyncAction::InboundRstShield);
            b.actions.push(DesyncAction::Wssize {
                window: 1024,
                scale: 0,
            });
        }
    }

    let compiled_base = Arc::new(CompiledPolicy::compile(seed, &app_cfg.zapret_dir)?);
    let compiled_shield = Arc::new(CompiledPolicy::compile(&alt_genome, &app_cfg.zapret_dir)?);

    let phys_if = app_cfg
        .probe
        .direct_if_index
        .or_else(detect_physical_if_index);
    let filter_str = build_configured_network_filter(app_cfg, phys_if);

    if let Ok(dll_path) = find_windivert_dll(app_cfg) {
        let api = WinDivertApi::load(&dll_path)?;
        api.compile_filter_dry_run(&filter_str)?;
        audit.info(
            "windivert",
            &format!(
                "filter_compile_ok dll={} phys_if={:?}",
                dll_path.display(),
                phys_if
            ),
        );
        println!(
            "WinDivert Filter Compile: OK (dll={}, phys_if={:?})",
            dll_path.display(),
            phys_if
        );
    } else {
        audit.warn(
            "windivert",
            "WinDivert.dll not found, skipped native filter check",
        );
        println!("WinDivert Filter Compile: SKIPPED (WinDivert.dll not found)");
    }
    println!("Kernel Filter: {filter_str}");

    let hot_swap = PolicyHotSwap::new(compiled_base);
    let mut cache = LocalPolicyCache::new(&hot_swap);

    let swap_t0 = Instant::now();
    hot_swap.swap(compiled_shield);
    let _ = cache.get(&hot_swap);
    let swap_ns = swap_t0.elapsed().as_nanos();

    let tls_hello = build_bench_tls_hello("www.youtube.com");
    let synack = make_bench_tcp(
        [142, 250, 74, 14],
        [192, 168, 0, 10],
        443,
        55000,
        TCP_SYN | TCP_ACK,
        54,
        65535,
        &[],
    );
    let ch_pkt = make_bench_tcp(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        55000,
        443,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &tls_hello,
    );
    let forged_rst = make_bench_tcp(
        [142, 250, 74, 14],
        [192, 168, 0, 10],
        443,
        55000,
        TCP_RST | TCP_ACK,
        62,
        0,
        &[],
    );
    let bulk_pkt = make_bench_tcp(
        [192, 168, 0, 10],
        [142, 250, 74, 14],
        55000,
        443,
        TCP_ACK | TCP_PSH,
        64,
        64240,
        &[0x17, 0x03, 0x03, 0x00, 0x20],
    );

    let mut ct = ConntrackTable::new();
    let mut stats = DesyncStats::default();
    let bench_t0 = Instant::now();

    for i in 0..benchmark_packets {
        let pol = cache.get(&hot_swap);
        let slot = i % 10;
        let flow_offset = (i / 10) as u16;
        let (pkt_ref, is_out) = match slot {
            0 => (&synack, false),
            1 => (&ch_pkt, true),
            2 => (&forged_rst, false),
            _ => (&bulk_pkt, true),
        };
        let mut pkt = pkt_ref.clone();
        if is_out {
            let port_bytes = (40000u16.wrapping_add(flow_offset % 20000)).to_be_bytes();
            pkt[20..22].copy_from_slice(&port_bytes);
        } else {
            let port_bytes = (40000u16.wrapping_add(flow_offset % 20000)).to_be_bytes();
            pkt[22..24].copy_from_slice(&port_bytes);
        }
        let _ = std::hint::black_box(
            match process_packet(&pkt, is_out, (i as u64) * 2, &mut ct, pol, &mut stats) {
                PacketAction::Pass => 0usize,
                PacketAction::Drop => 1usize,
                PacketAction::Replace(v) => v.len(),
            },
        );
    }

    let elapsed = bench_t0.elapsed();
    let ns_per_pkt = elapsed.as_nanos() as f64 / benchmark_packets as f64;
    let kpps = (benchmark_packets as f64 / elapsed.as_secs_f64()) / 1000.0;

    audit.info(
        "engine_bench",
        &format!(
            "seed={} packets={} kpps={:.2} ns_per_pkt={:.1} hotswap_ns={} desynced={} emitted={} rsts_dropped={} wssize_clamped={} conntrack_len={}",
            seed.name,
            benchmark_packets,
            kpps,
            ns_per_pkt,
            swap_ns,
            stats.packets_desynced,
            stats.packets_emitted,
            stats.fake_rsts_dropped,
            stats.wssize_clamped,
            ct.len()
        ),
    );

    println!();
    println!(
        "Engine Policy: {} (hash={})",
        seed.name,
        compiled_shield_hash_preview(&hot_swap)
    );
    println!(
        "Hot-Swap Latency: {} ns | Conntrack Entries: {}",
        swap_ns,
        ct.len()
    );
    println!(
        "Benchmark ({} pkts): {:.2} kpps | {:.1} ns/pkt",
        benchmark_packets, kpps, ns_per_pkt
    );
    println!(
        "Stats: seen={} passed={} desynced={} emitted={} fake_rsts_dropped={} wssize_clamped={}",
        stats.packets_seen,
        stats.packets_passed,
        stats.packets_desynced,
        stats.packets_emitted,
        stats.fake_rsts_dropped,
        stats.wssize_clamped
    );

    Ok(())
}

fn compiled_shield_hash_preview(slot: &PolicyHotSwap) -> String {
    let snap = slot.snapshot();
    snap.genome_hash.chars().take(12).collect()
}

#[allow(clippy::too_many_arguments)]
fn make_bench_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    flags: u8,
    ttl: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = ttl;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip);
    pkt[16..20].copy_from_slice(&dst_ip);
    recalc_ipv4_checksum(&mut pkt);
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&2000u32.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&window.to_be_bytes());
    pkt[40..].copy_from_slice(payload);
    recalc_tcp_checksum(&mut pkt);
    pkt
}

fn build_bench_tls_hello(sni: &str) -> Vec<u8> {
    let sni_b = sni.as_bytes();
    let list_len = 3 + sni_b.len();
    let ext_len = 2 + list_len;
    let mut ext = Vec::new();
    ext.extend_from_slice(&0u16.to_be_bytes());
    ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0);
    ext.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni_b);

    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x33; 32]);
    body.push(0);
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = vec![
        0x01,
        0,
        ((body.len() >> 8) & 0xff) as u8,
        (body.len() & 0xff) as u8,
    ];
    hs.extend_from_slice(&body);
    let mut rec = vec![
        0x16,
        0x03,
        0x01,
        ((hs.len() >> 8) & 0xff) as u8,
        (hs.len() & 0xff) as u8,
    ];
    rec.extend_from_slice(&hs);
    rec
}

pub(crate) fn print_evolution_summary(
    summary: &EvolutionSummary,
    store: &CacheStore,
    db_path: &std::path::Path,
) {
    println!(
        "ZeroDPI Geneva Evolution | ISP: {} | SQLite {} ({})",
        summary.isp_key,
        store.sqlite_version(),
        db_path.display()
    );
    println!(
        "Generations: {} (early_stopped={}) | Cache hits: {} | New evals: {}",
        summary.generations_run,
        summary.early_stopped,
        summary.total_cache_hits,
        summary.total_new_evals
    );
    println!();
    println!(
        "{:>3} {:>9} {:>9} {:>9} {:>8}  {:<32}",
        "Gen", "Best", "Mean", "CacheHit", "NewEval", "Leader"
    );
    println!("{}", "-".repeat(76));
    for g in &summary.history {
        println!(
            "{:>3} {:>9.4} {:>9.4} {:>9} {:>8}  {:<32}",
            g.generation,
            g.best_fitness,
            g.mean_fitness,
            g.cache_hits,
            g.new_evals,
            truncate(&g.best_name, 31)
        );
    }

    println!();
    println!("=== TOP-5 STRATEGIES ===");
    println!(
        "{:<3} {:<34} {:>8} {:>8} {:>10} {:<13} Key Techniques",
        "#", "Name", "Fitness", "Success", "Complexity", "Hash"
    );
    println!("{}", "-".repeat(108));
    for (idx, item) in summary.top5.iter().enumerate() {
        println!(
            "{:<3} {:<34} {:>8.4} {:>7.1}% {:>10} {:<13} {}",
            idx + 1,
            truncate(&item.genome.name, 33),
            item.fitness,
            item.success_ratio * 100.0,
            item.complexity,
            &item.genome_hash[..12],
            summarize_genome_techniques(&item.genome)
        );
    }

    if let Some(first) = summary.top5.first() {
        println!();
        println!("=== TOP-5 PER-DOMAIN MATRIX ===");
        println!(
            "{:<28} {:<12} {:<12} {:<12} {:<12} {:<12}",
            "Host", "#1", "#2", "#3", "#4", "#5"
        );
        println!("{}", "-".repeat(90));
        for (d_idx, dom) in first.report.domains.iter().enumerate() {
            let mut cells = Vec::with_capacity(5);
            for rank_idx in 0..5 {
                let lbl = summary
                    .top5
                    .get(rank_idx)
                    .and_then(|r| r.report.domains.get(d_idx))
                    .map(|d| d.status.label())
                    .unwrap_or("-");
                cells.push(lbl);
            }
            println!(
                "{:<28} {:<12} {:<12} {:<12} {:<12} {:<12}",
                truncate(&dom.host, 27),
                cells[0],
                cells[1],
                cells[2],
                cells[3],
                cells[4]
            );
        }
    }

    println!();
    if summary.needs_tunnel.is_empty() {
        println!("Needs Tunnel (IP-block / unreachable): none detected");
    } else {
        println!("Needs Tunnel: {}", summary.needs_tunnel.join(", "));
    }

    if !summary.pareto_front.is_empty() {
        println!();
        println!("=== NSGA-II PARETO FRONT (пробой × пинг × сложность) ===");
        for (idx, p) in summary.pareto_front.iter().take(6).enumerate() {
            println!(
                "  #{} [rank={}] {:<28} | success={:.1}% | lat={:.0}ms | complexity={} | crowd={}",
                idx + 1,
                p.rank,
                truncate(&p.strategy.genome.name, 27),
                p.objectives.success * 100.0,
                p.objectives.latency_ms,
                p.objectives.complexity as usize,
                if p.crowding_distance.is_finite() {
                    format!("{:.3}", p.crowding_distance)
                } else {
                    "INF".to_string()
                }
            );
        }
    }
}

fn print_nsga2_profile_recommendation(summary: &EvolutionSummary, profile: OptimizationProfile) {
    if let Some(winner) = pick_winner_for_profile(summary, profile) {
        let h12: String = winner.genome_hash.chars().take(12).collect();
        println!(
            "NSGA-II [{}]: лидер '{}' ({h12}, fitness={:.4}, success={:.1}%, complexity={})",
            profile.as_str(),
            winner.genome.name,
            winner.fitness,
            winner.success_ratio * 100.0,
            winner.complexity
        );
    }
}

fn summarize_genome_techniques(genome: &StrategyGenome) -> String {
    let google = genome
        .branches
        .iter()
        .find(|b| b.branch == BranchKind::TcpGoogle)
        .or_else(|| {
            genome
                .branches
                .iter()
                .find(|b| b.branch == BranchKind::TcpGeneral443)
        });
    let Some(b) = google else {
        return "-".to_string();
    };
    let acts: Vec<String> = b
        .actions
        .iter()
        .map(|a| match a {
            DesyncAction::Wssize { window, .. } => format!("wssize({window})"),
            other => format!("{other:?}").to_lowercase(),
        })
        .collect();
    format!("{} (r={})", acts.join("+"), b.repeats)
}

pub(crate) fn clean_domain_and_port(raw: &str) -> Result<(String, u16)> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest;
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest;
    }
    let host_port = s.split(['/', '?', '#']).next().unwrap_or("").trim();
    if host_port.is_empty() {
        bail!("Укажите корректный домен (например: twitch.tv)");
    }
    if let Some((h, p)) = host_port.rsplit_once(':')
        && !h.contains(']')
        && let Ok(port) = p.parse::<u16>()
    {
        return Ok((h.to_ascii_lowercase(), port));
    }
    Ok((host_port.to_ascii_lowercase(), 443))
}

pub(crate) async fn run_test_domain_command(
    host_raw: &str,
    app_cfg: &AppConfig,
    repeats: usize,
    audit: &AuditLogger,
) -> Result<()> {
    let (host, port) = clean_domain_and_port(host_raw)?;
    let target = TargetSpec {
        name: format!("Custom ({host})"),
        host: host.clone(),
        port,
        path: "/".to_string(),
        weight: 1.0,
        tls12: true,
        tls13: true,
        http2: true,
        bulk_64kb: true,
        quic: true,
        discord_udp: false,
    };
    let actual_repeats = repeats.max(1);
    let mut printer = ScanProgressPrinter::new_full();
    let mut cb = |ev: ScanProgressEvent<'_>| printer.on_event(ev);
    let report = run_scan_with_progress(
        app_cfg,
        &[target],
        0,
        None,
        Some(actual_repeats),
        Some(audit),
        None,
        Some(&mut cb),
    )
    .await;
    printer.finish();
    println!();
    print_scan_report(&report, app_cfg, actual_repeats);

    if let Some(d) = report.domains.first() {
        println!();
        match d.status {
            zerodpi_core::DomainStatus::Ok => {
                println!(
                    "[Вердикт] {host} открывается стабильно ({}).",
                    d.status.diagnosis_ru()
                );
            }
            zerodpi_core::DomainStatus::IpBlocked | zerodpi_core::DomainStatus::NeedsTunnel => {
                println!(
                    "[Вердикт] {host}: {}. DPI-обход не поможет — добавьте домен в Happ / VPN (`zerodpi export-tunnel`).",
                    d.status.diagnosis_ru()
                );
            }
            zerodpi_core::DomainStatus::WhitelistSuspected => {
                println!(
                    "[Вердикт] {host}: {} — внешний релей также недоступен.",
                    d.status.diagnosis_ru()
                );
            }
            zerodpi_core::DomainStatus::DnsError
            | zerodpi_core::DomainStatus::DnsSpoofed
            | zerodpi_core::DomainStatus::ConnRefused
            | zerodpi_core::DomainStatus::BrokenIpv6
            | zerodpi_core::DomainStatus::MtuBlackhole => {
                println!(
                    "[Вердикт] {host}: {} ({}).",
                    d.status.diagnosis_ru(),
                    d.status.label()
                );
            }
            _ => {
                println!(
                    "[Вердикт] На {host}: {} ({}). Добавьте домен в `lists\\list-general-user.txt` (пункт [D] -> [3] в меню) или запустите `zerodpi evolve`.",
                    d.status.diagnosis_ru(),
                    d.status.label()
                );
            }
        }
    }
    Ok(())
}

pub(crate) async fn run_doctor_command(app_cfg: &AppConfig, audit: &AuditLogger) -> Result<()> {
    use zerodpi_core::DomainStatus;

    let admin = is_elevated_admin();
    let zd_run = query_service_running(ZERODPI_SERVICE_NAME).unwrap_or(false);
    let zap_run = query_service_running(ZAPRET_SERVICE_NAME).unwrap_or(false);
    let conflict_procs = win::process::find_running_processes(&[
        "winws.exe".to_string(),
        "winws2.exe".to_string(),
        "goodbyedpi.exe".to_string(),
    ]);
    let games = win::process::find_running_processes(&app_cfg.safety.blocked_game_processes);

    println!("=== ZeroDPI Doctor (Диагностика среды) ===");
    println!(
        "{:<7} Права Администратора: {}",
        if admin { "[OK]" } else { "[WARN]" },
        if admin {
            "Да"
        } else {
            "Нет (для WinDivert и служб нужен запуск от Админа)"
        }
    );

    if zd_run && zap_run {
        println!("[FAIL] Конфликт служб: одновременно запущены `ZeroDPI` и `zapret`!");
    } else if !conflict_procs.is_empty() && zd_run {
        println!(
            "[WARN] Помимо службы `ZeroDPI` найдены процессы: {}",
            conflict_procs.join(", ")
        );
    } else {
        println!(
            "[OK]   Службы DPI без конфликтов (ZeroDPI={}, zapret={})",
            if zd_run { "RUN" } else { "STOP" },
            if zap_run { "RUN" } else { "STOP" }
        );
    }

    match find_windivert_dll(app_cfg) {
        Ok(dll) => match WinDivertApi::load(&dll) {
            Ok(api) => {
                let phys_if = app_cfg
                    .probe
                    .direct_if_index
                    .or_else(detect_physical_if_index);
                let filter = build_configured_network_filter(app_cfg, phys_if);
                match api.compile_filter_dry_run(&filter) {
                    Ok(_) => {
                        println!(
                            "[OK]   WinDivert.dll ({}) + фильтр скомпилирован",
                            dll.display()
                        );
                        println!(
                            "[INFO] Параметры обхода: phys_if={phys_if:?} | process_bypass={} | discord_any_udp_port={} | enable_discord_voice={} | live_reflex={}",
                            app_cfg.safety.process_bypass,
                            app_cfg.safety.discord_any_udp_port,
                            app_cfg.probe.enable_discord_voice,
                            app_cfg.safety.live_reflex
                        );
                        println!("[INFO] Фильтр WinDivert: {filter}");
                    }
                    Err(e) => println!("[FAIL] Ошибка компиляции фильтра WinDivert: {e:#}"),
                }
            }
            Err(e) => println!("[FAIL] Не удалось загрузить {}: {e:#}", dll.display()),
        },
        Err(e) => println!("[FAIL] {e:#}"),
    }

    let adapters = zerodpi_engine::windivert::list_network_adapters();
    if adapters.is_empty() {
        println!("[INFO] Активные сетевые адаптеры: не обнаружены");
    } else {
        println!("[INFO] Активные сетевые адаптеры ({}):", adapters.len());
        for a in &adapters {
            println!("[INFO]   {a}");
        }
    }

    let format_bin_dir = |bin_dir: &Path| -> String {
        let Ok(entries) = fs::read_dir(bin_dir) else {
            return "папка отсутствует".to_string();
        };
        let mut bins: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_str()?;
                if name.to_ascii_lowercase().ends_with(".bin") {
                    let len = e.metadata().map(|m| m.len()).unwrap_or(0);
                    Some(format!("{name}({len}B)"))
                } else {
                    None
                }
            })
            .collect();
        bins.sort();
        if bins.is_empty() {
            "нет .bin (используются встроенные декои)".to_string()
        } else {
            bins.truncate(32);
            bins.join(", ")
        }
    };
    let local_bin = app_cfg.zapret_dir.join("bin");
    println!(
        "[INFO] Payloads .bin ({}): {}",
        local_bin.display(),
        format_bin_dir(&local_bin)
    );
    if let Ok(pf) = std::env::var("ProgramFiles")
        && !pf.trim().is_empty()
    {
        let pf_bin = PathBuf::from(pf.trim()).join("ZeroDPI").join("bin");
        if pf_bin.is_dir() && pf_bin != local_bin {
            println!(
                "[INFO] Payloads .bin ({}): {}",
                pf_bin.display(),
                format_bin_dir(&pf_bin)
            );
        }
    }

    if zd_run {
        match query_service_stats(None) {
            Ok(st) => {
                let s = &st.stats;
                let h12: String = st.genome_hash.chars().take(12).collect();
                println!(
                    "[INFO] Служба live: strategy={} | hash={h12} | uptime={}s | seen={} | desynced={} | discord_voice={} | discord_proc_udp={} | quic={} | rsts_dropped={} | reflex_promoted={} | recv_err={} | send_err={}",
                    st.strategy_name,
                    st.uptime_secs,
                    s.packets_seen,
                    s.packets_desynced,
                    s.discord_voice_desynced,
                    s.discord_process_udp_desynced,
                    s.quic_desynced,
                    s.fake_rsts_dropped,
                    s.reflex_promoted_hosts,
                    s.recv_errors,
                    s.send_errors
                );
            }
            Err(e) => {
                println!("[WARN] Нет ответа IPC от службы ZeroDPI: {e:#}");
            }
        }
    }

    match win::scm::read_driver_service_state(win::scm::WINDIVERT_SERVICE_NAME) {
        Some(st) => {
            let level = if !st.running
                && (st.delete_pending || st.start_type == win::scm::START_TYPE_DISABLED)
            {
                "[WARN]"
            } else {
                "[OK]  "
            };
            let note = if st.running && st.delete_pending {
                " (норма для активного WinDivert)"
            } else {
                ""
            };
            println!(
                "{level} Драйвер WinDivert: start={} ({}) | running={} | delete_pending={} | path={}{note}",
                st.start_type,
                win::scm::start_type_label_ru(st.start_type),
                st.running,
                st.delete_pending,
                st.image_path
            );
        }
        None => println!(
            "[INFO] Драйвер WinDivert ещё не зарегистрирован в SCM (будет загружен при запуске)"
        ),
    }
    if win::scm::read_driver_service_state(win::scm::BFE_SERVICE_NAME)
        .is_some_and(|s| s.start_type == win::scm::START_TYPE_DISABLED)
    {
        println!(
            "[WARN] Системная служба BFE отключена (start=4) — без неё WinDivert не запустится (sc config BFE start= auto)"
        );
    }

    let gf = app_cfg.safety.game_filter_locked_port;
    println!(
        "{:<7} Безопасность игр: GameFilter={gf} зафиксирован | процессы Riot: {}",
        if gf == 12 && games.is_empty() {
            "[OK]"
        } else {
            "[WARN]"
        },
        if games.is_empty() {
            "чисто".to_string()
        } else {
            games.join(", ")
        }
    );

    match hub_client::check_hub_health(app_cfg).await {
        Ok(info) => println!("[OK]   ZeroDPI Hub доступен: {info}"),
        Err(e) => println!("[WARN] ZeroDPI Hub недоступен: {e:#}"),
    }

    match updater::check_for_updates(std::time::Duration::from_secs(3)).await {
        updater::UpdateStatus::UpToDate { current, latest } => {
            println!("[OK]   Версия ZeroDPI актуальна: v{current} (GitHub: v{latest})");
        }
        updater::UpdateStatus::UpdateAvailable {
            current,
            latest,
            release_url,
        } => {
            println!("[WARN] Доступно обновление: v{latest} (текущая v{current}) -> {release_url}");
        }
        updater::UpdateStatus::Failed { current, error } => {
            println!("[WARN] GitHub check-update для v{current} не удался: {error}");
        }
    }

    let net_snap = detect_active_network_snapshot();
    println!(
        "[OK]   Сетевой профиль: {} (if_index={}, адаптер={})",
        net_snap.profile.as_str(),
        net_snap.if_index,
        net_snap.adapter_name
    );

    let pd_logs = std::env::var("ProgramData")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| PathBuf::from(s.trim()).join("ZeroDPI").join("logs"))
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\ZeroDPI\logs"));
    let local_logs = app_cfg.zapret_dir.join("logs");
    println!(
        "[INFO] Папки логов: служба={} | клиент={} | текущий лог={}",
        pd_logs.display(),
        local_logs.display(),
        audit.path().display()
    );

    let _ = DomainStatus::Ok;
    audit.info(
        "doctor",
        &format!("admin={admin} zd_run={zd_run} zap_run={zap_run}"),
    );
    Ok(())
}

pub(crate) fn run_export_tunnel_command(
    app_cfg: &AppConfig,
    db: Option<&Path>,
    isp_override: Option<&str>,
    format: &str,
    output: Option<&Path>,
) -> Result<()> {
    let db_path = db.unwrap_or(&app_cfg.storage.cache_db_path);
    let store = CacheStore::open(db_path)?;
    let isp_key = match isp_override {
        Some(s) => s.to_string(),
        None => store
            .latest_real_isp_key()?
            .unwrap_or_else(|| "dryrun-sim".to_string()),
    };

    let mut domains = Vec::<String>::new();
    let top = store.top_strategies_for_profile(&isp_key, 5)?;
    for item in top {
        for h in item.report.needs_tunnel {
            if !domains.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                domains.push(h);
            }
        }
    }

    let content = match format.trim().to_ascii_lowercase().as_str() {
        "txt" | "plain" => domains.join("\n"),
        "happ" | "singbox" | "sing-box" | "json" => {
            serde_json::to_string_pretty(&serde_json::json!({
                "isp": isp_key,
                "domain_suffix": domains,
            }))?
        }
        other => bail!("Неизвестный формат '{other}'. Используйте: happ | singbox | txt"),
    };

    if let Some(out_path) = output {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, &content)?;
        println!(
            "Экспортировано {} доменов needs_tunnel ({format}) -> {}",
            domains.len(),
            out_path.display()
        );
    } else {
        println!("{content}");
    }
    Ok(())
}

pub(crate) fn extract_fingerprint_targets(targets: &[TargetSpec]) -> Vec<(&str, u16)> {
    let mut out = Vec::new();
    for t in targets {
        if !t.host.is_empty()
            && (t.tls12 || t.tls13)
            && !out.iter().any(|(h, _)| *h == t.host.as_str())
        {
            out.push((t.host.as_str(), t.port));
            if out.len() >= 3 {
                break;
            }
        }
    }
    out
}

pub(crate) fn print_dc_probe_table(results: &[zerodpi_tgproxy::DcProbeResult]) {
    println!("Проверка доступности Telegram WebSocket DC1-DC5 (kws1..kws5.web.telegram.org):");
    for r in results {
        let label = match r.status {
            DcStatus::DirectOk => "Direct OK",
            DcStatus::SplitBypassOk => "Split OK (нужен tls-split)",
            DcStatus::RelayRequired => "Relay OK (через --relay)",
            DcStatus::Blocked => "Blocked (RST/reject)",
            DcStatus::Timeout => "Timeout",
            DcStatus::Error => "DNS/Network Error",
        };
        println!(
            "  DC{} ({:<24}): tcp={:?}ms ws={:?}ms split={:?}ms relay={:?}ms => {}",
            r.dc, r.ws_host, r.direct_tcp_ms, r.direct_ws_ms, r.split_ws_ms, r.relay_ws_ms, label
        );
    }
}

fn parse_dc_ip_override(spec: &str) -> Result<(u8, std::net::IpAddr)> {
    let trimmed = spec.trim();
    let (dc_raw, ip_raw) = trimmed.split_once(':').with_context(|| {
        format!("некорректный --dc-ip '{spec}': ожидается формат DC:IP, например 2:149.154.167.220")
    })?;
    let dc: u8 = dc_raw
        .trim()
        .parse()
        .with_context(|| format!("некорректный номер DC в --dc-ip '{spec}' (допустимо 1..=5)"))?;
    if !(1..=5).contains(&dc) {
        bail!("номер DC в --dc-ip '{spec}' должен быть от 1 до 5");
    }
    let ip: std::net::IpAddr = ip_raw
        .trim()
        .parse()
        .with_context(|| format!("некорректный IP в --dc-ip '{spec}'"))?;
    Ok((dc, ip))
}

#[allow(clippy::too_many_arguments)]
async fn run_tg_proxy_cli(
    listen: &str,
    relay: Option<String>,
    dc_ips: &[String],
    relay_only: bool,
    check_dcs: bool,
    split_client_hello: bool,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    if check_dcs {
        let probe_res = check_all_telegram_dcs(4000, relay.as_deref()).await;
        if json {
            println!("{}", serde_json::to_string_pretty(&probe_res)?);
        } else {
            print_dc_probe_table(&probe_res);
        }
        return Ok(());
    }

    let dc_ip_overrides = dc_ips
        .iter()
        .map(|s| parse_dc_ip_override(s))
        .collect::<Result<Vec<_>>>()?;

    let bind_addr: std::net::SocketAddr = listen
        .parse()
        .with_context(|| format!("некорректный адрес --listen '{listen}'"))?;
    let (tg_link, https_link) = build_tg_socks_links(bind_addr);
    let (mtproto_link, mtproto_https) = zerodpi_tgproxy::build_tg_mtproto_links(
        bind_addr,
        zerodpi_tgproxy::DEFAULT_LOCAL_MTPROTO_SECRET_HEX,
    );
    let config = TgProxyConfig {
        bind_addr,
        split_client_hello,
        relay_url: relay.clone(),
        dc_ip_overrides,
        relay_fallback_only: !relay_only,
        ..TgProxyConfig::default()
    };
    let stats = Arc::new(TgProxyStats::default());
    let (tx, rx) = tokio::sync::watch::channel(false);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "listen": bind_addr.to_string(),
                "mtproto_link": mtproto_link,
                "mtproto_https": mtproto_https,
                "tg_link": tg_link,
                "https_link": https_link,
                "split_client_hello": split_client_hello,
                "relay": relay,
            }))?
        );
    } else {
        println!("========================================================================");
        println!("  ZeroDPI Telegram WebSocket Proxy (MTProto + SOCKS5, чистый Rust)");
        println!("  Локальный адрес : {bind_addr}");
        println!(
            "  TLS Split       : {}",
            if split_client_hello {
                "ВКЛ"
            } else {
                "ВЫКЛ"
            }
        );
        if let Some(ref r) = relay {
            println!("  Relay URL       : {r}");
        }
        println!("  MTProto (рек.)  : {mtproto_link}");
        println!("  SOCKS5          : {tg_link}");
        println!("  Нажмите Ctrl+C для остановки...");
        println!("========================================================================");
    }

    audit.info(
        "tg-proxy",
        &format!("started listen={bind_addr} split={split_client_hello}"),
    );

    let proxy_handle = tokio::spawn({
        let stats = stats.clone();
        async move { run_tg_proxy(config, stats, rx).await }
    });

    tokio::signal::ctrl_c().await?;
    let _ = tx.send(true);
    match proxy_handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into()),
        Err(join_err) => bail!("tg-proxy task failed: {join_err}"),
    }

    let snap = stats.snapshot();
    audit.info(
        "tg-proxy",
        &format!(
            "stopped total_conn={} tg_ws={} direct={} tx={} rx={} ws_err={}",
            snap.total_connections,
            snap.tg_ws_tunneled,
            snap.direct_passthrough,
            snap.bytes_tx,
            snap.bytes_rx,
            snap.ws_errors
        ),
    );
    if !json {
        println!(
            "\nTelegram WS Proxy остановлен (всего={}, ws={}, direct={}, tx={}B, rx={}B).",
            snap.total_connections,
            snap.tg_ws_tunneled,
            snap.direct_passthrough,
            snap.bytes_tx,
            snap.bytes_rx
        );
    }
    Ok(())
}

async fn run_fingerprint_cli(
    app_cfg: &AppConfig,
    targets_cfg: &TargetsConfig,
    timeout_ms: u64,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let mut resolved = targets_cfg.resolved_targets(&app_cfg.zapret_dir);
    append_local_youtube_ggc_targets(&mut resolved, app_cfg, Some(audit)).await;
    let fp_targets = extract_fingerprint_targets(&resolved);
    let probe_targets: Vec<(&str, u16)> = if fp_targets.is_empty() {
        vec![("www.youtube.com", 443), ("discord.com", 443)]
    } else {
        fp_targets
    };
    let fp =
        probe_dpi_fingerprint(&probe_targets, Duration::from_millis(timeout_ms.max(500))).await;

    audit.info(
        "fingerprint",
        &format!(
            "type={:?} hop={:?} fake_ttl={:?} direct_blocked={} split_ok={} ms={}",
            fp.dpi_type,
            fp.estimated_hop_distance,
            fp.recommended_fake_ttl,
            fp.blocks_direct_client_hello,
            fp.client_split_passes,
            fp.probe_duration_ms
        ),
    );

    if json {
        println!("{}", serde_json::to_string_pretty(&fp)?);
    } else {
        println!("Активный DPI-фингерпринт ({} мс):", fp.probe_duration_ms);
        println!("  Тип DPI           : {:?}", fp.dpi_type);
        println!(
            "  Дистанция (хопов) : {}",
            fp.estimated_hop_distance
                .map(|h| h.to_string())
                .unwrap_or_else(|| "не определена".to_string())
        );
        println!(
            "  Реком. fake_ttl   : {}",
            fp.recommended_fake_ttl
                .map(|t| t.to_string())
                .unwrap_or_else(|| "нет".to_string())
        );
        println!("  Блок прямого CH   : {}", fp.blocks_direct_client_hello);
        println!("  Split CH проходит : {}", fp.client_split_passes);
        println!(
            "  Реком. split      : {}",
            fp.recommended_split.as_deref().unwrap_or("-")
        );
        if !fp.notes.is_empty() {
            println!("  Заметки           : {}", fp.notes.join("; "));
        }
    }
    Ok(())
}

fn import_share_code_into_cache(
    code: &str,
    config: &Path,
    db: Option<PathBuf>,
    audit_action: &str,
    audit: &AuditLogger,
) -> Result<()> {
    let app_cfg = AppConfig::load_or_default(config)?;
    let db_path = db.unwrap_or_else(|| app_cfg.storage.cache_db_path.clone());
    let store = CacheStore::open(&db_path)?;
    let genome = StrategyGenome::from_share_code(code)
        .map_err(|e| anyhow::anyhow!("invalid share code: {e}"))?;
    store.upsert_strategy(&genome)?;
    let hash12: String = genome.canonical_hash().chars().take(12).collect();
    audit.info(audit_action, &format!("id={} hash={hash12}", genome.id));
    println!(
        "Imported strategy '{}' (id={}, hash={}, branches={}, complexity={}) into {}",
        genome.name,
        genome.id,
        hash12,
        genome.branches.len(),
        genome.complexity_score(),
        db_path.display()
    );
    println!("Preview: zerodpi apply {hash12} --dry-run");
    println!("Apply  : zerodpi apply {hash12} --apply");
    Ok(())
}

fn parse_dns_upstreams(spec: &str) -> Result<Vec<DnsUpstreamKind>> {
    let mut out = Vec::new();
    for raw in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let u = match raw.to_ascii_lowercase().as_str() {
            "cloudflare-doh" | "cf-doh" | "1.1.1.1" => DnsUpstreamKind::cloudflare_doh(),
            "google-doh" | "8.8.8.8" => DnsUpstreamKind::google_doh(),
            "cloudflare-dot" | "cf-dot" => DnsUpstreamKind::cloudflare_dot(),
            "google-dot" => DnsUpstreamKind::google_dot(),
            "quad9-doh" | "9.9.9.9" => DnsUpstreamKind::quad9_doh(),
            other => bail!(
                "неизвестный DNS upstream '{other}'. Доступны: cloudflare-doh, google-doh, cloudflare-dot, google-dot, quad9-doh"
            ),
        };
        out.push(u);
    }
    if out.is_empty() {
        out.push(DnsUpstreamKind::cloudflare_doh());
        out.push(DnsUpstreamKind::google_doh());
    }
    Ok(out)
}

async fn run_dns_proxy_cli(
    listen: &str,
    upstream: &str,
    block_type65_ech: bool,
    flush_cache: bool,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let bind_addr: std::net::SocketAddr = listen
        .parse()
        .with_context(|| format!("некорректный адрес --listen '{listen}'"))?;
    let upstreams = parse_dns_upstreams(upstream)?;
    let config = DnsProxyConfig {
        bind_addr,
        upstreams,
        block_type65_ech,
        ..DnsProxyConfig::default()
    };
    let stats = Arc::new(DnsProxyStats::default());
    let (tx, rx) = tokio::sync::watch::channel(false);

    if flush_cache {
        match flush_system_dns_cache() {
            Ok(msg) => {
                audit.info("dns-proxy", &format!("flush_cache_ok: {msg}"));
                if !json {
                    println!("[DNS] Сброс системного кэша: {msg}");
                }
            }
            Err(err) => {
                audit.warn("dns-proxy", &format!("flush_cache_warn: {err}"));
                if !json {
                    println!("[WARN] Не удалось сбросить системный кэш DNS: {err}");
                }
            }
        }
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "listen": bind_addr.to_string(),
                "upstream": upstream,
                "block_type65_ech": block_type65_ech,
            }))?
        );
    } else {
        println!("========================================================================");
        println!("  ZeroDPI Local DoH/DoT DNS Resolver (защита от подмены DNS)");
        println!("  UDP адрес     : {bind_addr}");
        println!("  Upstream      : {upstream}");
        println!(
            "  Блок Type 65  : {}",
            if block_type65_ech {
                "ВКЛ (HTTPS/ECH вырезаются)"
            } else {
                "ВЫКЛ"
            }
        );
        println!("  Примечание    : DoH/DoT чинит подмену DNS, но не пробивает L3 IP-блок.");
        println!("  Нажмите Ctrl+C для остановки...");
        println!("========================================================================");
    }

    audit.info(
        "dns-proxy",
        &format!("started listen={bind_addr} upstream={upstream} block_type65={block_type65_ech}"),
    );

    let handle = tokio::spawn({
        let stats = stats.clone();
        async move { run_dns_proxy(config, stats, rx).await }
    });

    tokio::signal::ctrl_c().await?;
    let _ = tx.send(true);
    match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into()),
        Err(join_err) => bail!("dns-proxy task failed: {join_err}"),
    }

    let snap = stats.snapshot();
    audit.info(
        "dns-proxy",
        &format!(
            "stopped total={} cache_hits={} type65={} ok={} err={}",
            snap.queries_total,
            snap.cache_hits,
            snap.type65_blocked,
            snap.upstream_ok,
            snap.upstream_errors
        ),
    );
    if !json {
        println!(
            "\nЛокальный DNS-резолвер остановлен (запросов={}, cache={}, type65={}, upstream_ok={}, err={}).",
            snap.queries_total,
            snap.cache_hits,
            snap.type65_blocked,
            snap.upstream_ok,
            snap.upstream_errors
        );
    }
    Ok(())
}

pub(crate) fn run_stats_cli(pipe: Option<&str>, json: bool) -> Result<()> {
    match query_service_stats(pipe) {
        Ok(stats) => {
            if json {
                println!("{}", serde_json::to_string_pretty(&stats)?);
            } else {
                let d = &stats.stats;
                println!("=== ZeroDPI Live Service Stats ===");
                println!(
                    "PID         : {} | Uptime: {}s",
                    stats.pid, stats.uptime_secs
                );
                println!(
                    "Стратегия   : {} ({}..., поколение #{})",
                    stats.strategy_name,
                    stats.genome_hash.chars().take(12).collect::<String>(),
                    stats.policy_generation
                );
                println!(
                    "Память/CPU  : RSS {:.2} МБ | Private {:.2} МБ | CPU {:.1}%",
                    stats.memory_rss_mb, stats.memory_private_mb, stats.cpu_percent
                );
                println!(
                    "Пакеты      : seen={} desynced={} passed={} emitted={}",
                    d.packets_seen, d.packets_desynced, d.packets_passed, d.packets_emitted
                );
                println!(
                    "Обход/Щиты  : rst_drop={} wssize={} yt_ws={} anti16kb={} quic={} ds_voice={} ds_udp={}",
                    d.fake_rsts_dropped,
                    d.wssize_clamped,
                    d.youtube_ws_clamped,
                    d.stream_anti16kb_applied,
                    d.quic_desynced,
                    d.discord_voice_desynced,
                    d.discord_process_udp_desynced
                );
                println!(
                    "Рефлекс/Игры: promoted={} hits={} protected_skips={} proc_excluded={} v6={} sub_ttl={}",
                    d.reflex_promoted_hosts,
                    d.reflex_hits,
                    d.reflex_protected_skips,
                    d.process_excluded,
                    d.ipv6_packets_desynced,
                    d.subnet_autottl_hits
                );
                println!(
                    "Ошибки      : recv_err={} send_err={}",
                    d.recv_errors, d.send_errors
                );
            }
            Ok(())
        }
        Err(err) => {
            bail!(
                "Служба ZeroDPI не запущена или недоступен канал управления ({err:#}). Запустите службу от Администратора или используйте `zerodpi run-policy`."
            );
        }
    }
}

pub(crate) fn run_reload_cli(pipe: Option<&str>, json: bool, audit: &AuditLogger) -> Result<()> {
    match request_service_reload(pipe) {
        Ok(resp) => {
            match &resp {
                IpcResponse::Reloaded {
                    strategy_name,
                    genome_hash,
                    generation,
                    reloaded_at_unix,
                } => {
                    audit.info(
                        "ipc_reload",
                        &format!(
                            "strategy={strategy_name} hash={} gen={generation} ts={reloaded_at_unix}",
                            genome_hash.chars().take(12).collect::<String>()
                        ),
                    );
                    if json {
                        println!("{}", serde_json::to_string_pretty(&resp)?);
                    } else {
                        println!(
                            "[OK] Списки и политика перечитаны на лету без перезапуска службы: {} ({}..., поколение #{}).",
                            strategy_name,
                            genome_hash.chars().take(12).collect::<String>(),
                            generation
                        );
                    }
                }
                IpcResponse::Error { message } => {
                    bail!("Служба отклонила hot-reload: {message}");
                }
                other => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&other)?);
                    } else {
                        println!("[INFO] Ответ службы: {other:?}");
                    }
                }
            }
            Ok(())
        }
        Err(err) => {
            bail!(
                "Не удалось выполнить hot-reload по каналу управления ({err:#}). Проверьте, что служба ZeroDPI запущена."
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_relay_cli(
    app_cfg: &AppConfig,
    db: Option<&Path>,
    listen: &str,
    relay_url: Option<&str>,
    fallback_url: Option<&str>,
    token: Option<&str>,
    fallback_token: Option<&str>,
    extra_hosts: &[String],
    lan_mode: bool,
    lan_user: Option<&str>,
    lan_pass: Option<&str>,
    allow_direct_passthrough: bool,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let resolved_listen = if lan_mode && listen == "127.0.0.1:1088" {
        "0.0.0.0:1088"
    } else {
        listen
    };
    let listen_addr: std::net::SocketAddr = resolved_listen
        .parse()
        .with_context(|| format!("некорректный адрес --listen '{resolved_listen}'"))?;

    let mut endpoints = Vec::new();
    if let Some(url) = relay_url.map(str::trim).filter(|s| !s.is_empty()) {
        endpoints.push(RelayEndpoint {
            name: "primary-relay".to_string(),
            url: url.to_string(),
            kind: if url.to_ascii_lowercase().contains("workers.dev")
                || url.to_ascii_lowercase().contains("cloudflare")
            {
                RelayEndpointKind::CloudflareWorker
            } else {
                RelayEndpointKind::CustomWsRelay
            },
            auth_token: token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            priority: 1,
        });
    }
    if let Some(url) = fallback_url.map(str::trim).filter(|s| !s.is_empty()) {
        endpoints.push(RelayEndpoint {
            name: "custom-fallback-relay".to_string(),
            url: url.to_string(),
            kind: RelayEndpointKind::CustomWsRelay,
            auth_token: fallback_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            priority: 2,
        });
    }
    if endpoints.is_empty() && !(lan_mode && allow_direct_passthrough) {
        bail!(
            "Укажите --relay-url <wss://...> (и опционально --fallback-url <wss://...> для резерва вне Cloudflare), либо запускайте с --lan для раздачи локального обхода по Wi-Fi."
        );
    }

    let db_path = db.unwrap_or(&app_cfg.storage.cache_db_path);
    let mut plan_opt = None;
    if let Ok(store) = CacheStore::open(db_path) {
        let isp_key = store
            .latest_real_isp_key()
            .ok()
            .flatten()
            .unwrap_or_else(|| "dryrun-sim".to_string());
        if let Ok(top) = store.top_strategies_for_profile(&isp_key, 1)
            && let Some(first) = top.first()
        {
            plan_opt = Some(build_relay_plan_from_scan(&first.report));
        }
    }

    let mut cfg = if let Some(plan) = &plan_opt {
        EdgeProxyConfig::from_relay_plan(listen_addr, plan, endpoints.clone())
    } else {
        EdgeProxyConfig {
            listen_addr,
            endpoints: endpoints.clone(),
            ..Default::default()
        }
    };
    cfg.lan_mode = lan_mode;
    cfg.lan_allow_private_only = true;
    cfg.allow_direct_passthrough = allow_direct_passthrough;
    if let (Some(u), Some(p)) = (lan_user, lan_pass) {
        cfg.lan_auth = Some((u.to_string(), p.to_string()));
    }
    for raw in extra_hosts {
        if let Ok((host, _)) = clean_domain_and_port(raw) {
            cfg.relay_hosts.insert(host);
        }
    }

    if cfg.whitelist_suspected && !json {
        println!("[WARN] {WHITELIST_RELAY_WARNING}");
    }

    let server = EdgeProxyServer::bind(cfg.clone()).await?;
    let bound = server.local_addr()?;
    let stats = server.stats();
    let (tx, rx) = tokio::sync::watch::channel(false);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "mode": "relay",
                "listen": bound.to_string(),
                "lan_mode": cfg.lan_mode,
                "whitelist_suspected": cfg.whitelist_suspected,
                "relay_hosts": cfg.relay_hosts,
                "endpoints": endpoints.iter().map(|e| &e.name).collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!("========================================================================");
        println!("  [Relay] ZeroDPI Edge Relay & LAN Proxy (режим: relay, НЕ DPI-обход)");
        println!("  SOCKS5/HTTP   : {bound}");
        println!(
            "  LAN режим     : {}",
            if cfg.lan_mode {
                "ВКЛ (только локальная подсеть RFC1918 / link-local)"
            } else {
                "ВЫКЛ (только localhost)"
            }
        );
        println!(
            "  Direct bypass : {}",
            if cfg.allow_direct_passthrough {
                "ВКЛ (обычные сайты напрямую через DPI-движок ПК)"
            } else {
                "ВЫКЛ (только relay_hosts)"
            }
        );
        println!("  IpBlocked хост: {}", cfg.relay_hosts.len());
        println!("  Релеи         : {} endpoint(ов)", cfg.endpoints.len());
        println!("  Нажмите Ctrl+C для остановки...");
        println!("========================================================================");
    }

    audit.info(
        "relay",
        &format!(
            "started mode=relay listen={bound} lan={} hosts={} endpoints={} whitelist_suspected={}",
            cfg.lan_mode,
            cfg.relay_hosts.len(),
            cfg.endpoints.len(),
            cfg.whitelist_suspected
        ),
    );

    let handle = tokio::spawn(async move { server.run(rx).await });
    tokio::signal::ctrl_c().await?;
    let _ = tx.send(true);
    match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into()),
        Err(join_err) => bail!("relay task failed: {join_err}"),
    }

    let snap = stats.snapshot();
    audit.info(
        "relay",
        &format!(
            "stopped mode={} total={} relay={} fallback={} direct={} rejected_lan={} rejected_auth={} rejected_elig={} tx={} rx={}",
            snap.route_mode,
            snap.connections_total,
            snap.relay_connections,
            snap.relay_fallback_used,
            snap.direct_passthrough_connections,
            snap.rejected_non_lan,
            snap.rejected_unauthorized,
            snap.rejected_not_eligible,
            snap.bytes_tx,
            snap.bytes_rx
        ),
    );
    if !json {
        println!(
            "\n[Relay] Остановлен (всего={}, relay={}, fallback={}, direct={}, rejected={}, tx={}B, rx={}B).",
            snap.connections_total,
            snap.relay_connections,
            snap.relay_fallback_used,
            snap.direct_passthrough_connections,
            snap.rejected_non_lan + snap.rejected_unauthorized + snap.rejected_not_eligible,
            snap.bytes_tx,
            snap.bytes_rx
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_router_cli(
    app_cfg: &AppConfig,
    db: Option<&Path>,
    listen: &str,
    vpn_uri: Option<&str>,
    upstream_socks: Option<&str>,
    tg_proxy: Option<&str>,
    export_singbox: Option<&Path>,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let listen_addr: std::net::SocketAddr = listen
        .parse()
        .with_context(|| format!("некорректный адрес --listen '{listen}'"))?;

    let vpn_profile = match vpn_uri.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(
            PersonalVpnProfile::parse(raw)
                .map_err(|e| anyhow::anyhow!("Ошибка разбора --vpn-uri: {e}"))?,
        ),
        None => None,
    };

    let upstream_cfg = match upstream_socks.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let normalized = if raw.contains("://") {
                raw.to_string()
            } else {
                format!("socks5://{raw}")
            };
            Some(
                UpstreamProxyConfig::parse(&normalized)
                    .map_err(|e| anyhow::anyhow!("Ошибка разбора --upstream-socks: {e}"))?,
            )
        }
        None => match &vpn_profile {
            Some(PersonalVpnProfile::UpstreamProxy(u)) => Some(u.clone()),
            _ => None,
        },
    };

    if export_singbox.is_none() && vpn_profile.is_some() && upstream_cfg.is_none() {
        bail!(
            "В режиме live SOCKS5 маршрутизатор поддерживает VLESS/Shadowsocks/WireGuard --vpn-uri только через локальный апстрим --upstream-socks (например `--upstream-socks 127.0.0.1:2080`), либо используйте `--export-singbox` для генерации конфига Happ/sing-box."
        );
    }

    let tg_addr: Option<std::net::SocketAddr> = tg_proxy
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .with_context(|| format!("некорректный адрес --tg-proxy '{s}'"))
        })
        .transpose()?;

    let db_path = db.unwrap_or(&app_cfg.storage.cache_db_path);
    let mut latest_report = None;
    if let Ok(store) = CacheStore::open(db_path) {
        let isp_key = store
            .latest_real_isp_key()
            .ok()
            .flatten()
            .unwrap_or_else(|| "dryrun-sim".to_string());
        if let Ok(top) = store.top_strategies_for_profile(&isp_key, 1)
            && let Some(first) = top.first()
        {
            latest_report = Some(first.report.clone());
        }
    }

    let policy = build_hybrid_policy_from_scan(latest_report.as_ref(), tg_addr, upstream_cfg, &[]);

    if let Some(ref warn) = policy.whitelist_warning
        && !json
    {
        println!("[WARN] {warn} ({WHITELIST_VPN_WARNING})");
    }

    if let Some(out_path) = export_singbox {
        let sb_json = export_singbox_hybrid_json(&policy, vpn_profile.as_ref())
            .map_err(|e| anyhow::anyhow!("Ошибка экспорта sing-box JSON: {e}"))?;
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        zerodpi_core::atomic_write(out_path, sb_json.as_bytes())?;
        audit.info(
            "router",
            &format!(
                "exported_singbox path={} vpn_hosts={}",
                out_path.display(),
                policy.vpn_hosts.len()
            ),
        );
        if json {
            println!("{sb_json}");
        } else {
            println!(
                "[OK] Гибридный профиль sing-box сохранён -> {} (IpBlocked-хостов: {})",
                out_path.display(),
                policy.vpn_hosts.len()
            );
            if let Some(ref prof) = vpn_profile {
                println!("     VPN профиль: {}", prof.redacted_summary());
            }
        }
        return Ok(());
    }

    let server = HybridAutopilotServer::bind(listen_addr, policy.clone()).await?;
    let bound = server.local_addr()?;
    let stats = server.stats();
    let (tx, rx) = tokio::sync::watch::channel(false);

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "mode": "hybrid_router",
                "listen": bound.to_string(),
                "vpn_profile": vpn_profile.as_ref().map(|p| p.redacted_summary()),
                "vpn_hosts": policy.vpn_hosts,
                "tg_proxy": policy.tg_ws_socks_addr.map(|a| a.to_string()),
                "whitelist_suspected": policy.whitelist_suspected,
            }))?
        );
    } else {
        println!("========================================================================");
        println!("  ZeroDPI Hybrid Autopilot (DPI + Personal VPN + TG-WS + Direct РФ/Игры)");
        println!("  SOCKS5/HTTP   : {bound}");
        println!(
            "  Личный VPN    : {}",
            vpn_profile
                .as_ref()
                .map(|p| p.redacted_summary())
                .unwrap_or_else(|| "не задан".to_string())
        );
        println!(
            "  Upstream SOCKS: {}",
            policy
                .upstream_vpn_proxy
                .as_ref()
                .map(|u| format!("{}:{}", u.host, u.port))
                .unwrap_or_else(|| "нет".to_string())
        );
        println!(
            "  TG WS-Proxy   : {}",
            policy
                .tg_ws_socks_addr
                .map(|a| a.to_string())
                .unwrap_or_else(|| "не подключен".to_string())
        );
        println!("  IpBlocked хост: {}", policy.vpn_hosts.len());
        println!("  Нажмите Ctrl+C для остановки...");
        println!("========================================================================");
    }

    audit.info(
        "router",
        &format!(
            "started listen={bound} vpn_hosts={} upstream={} tg={}",
            policy.vpn_hosts.len(),
            policy.upstream_vpn_proxy.is_some(),
            policy.tg_ws_socks_addr.is_some()
        ),
    );

    let handle = tokio::spawn(async move { server.run(rx).await });
    tokio::signal::ctrl_c().await?;
    let _ = tx.send(true);
    match handle.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return Err(err.into()),
        Err(join_err) => bail!("router task failed: {join_err}"),
    }

    let snap = stats.snapshot();
    audit.info(
        "router",
        &format!(
            "stopped total={} direct={} dpi={} vpn={} tg={} err={} tx={} rx={}",
            snap.connections_total,
            snap.direct_hits,
            snap.dpi_bypass_hits,
            snap.personal_vpn_hits,
            snap.tg_ws_hits,
            snap.errors,
            snap.bytes_tx,
            snap.bytes_rx
        ),
    );
    if !json {
        println!(
            "\n[Router] Остановлен (всего={}, direct={}, dpi={}, vpn={}, tg={}, err={}, tx={}B, rx={}B).",
            snap.connections_total,
            snap.direct_hits,
            snap.dpi_bypass_hits,
            snap.personal_vpn_hits,
            snap.tg_ws_hits,
            snap.errors,
            snap.bytes_tx,
            snap.bytes_rx
        );
    }
    Ok(())
}

pub(crate) fn run_sync_qr_cli(
    app_cfg: &AppConfig,
    db: Option<&Path>,
    strategy_id: Option<&str>,
    svg_out: Option<&Path>,
    include_secrets: bool,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let db_path = db.unwrap_or(&app_cfg.storage.cache_db_path);
    let store = CacheStore::open(db_path)?;
    let genome = resolve_default_share_genome(&store, app_cfg, db_path, strategy_id)?;
    let mut needs_tunnel = Vec::new();
    if let Ok(Some(isp_key)) = store.latest_real_isp_key()
        && let Ok(top) = store.top_strategies_for_profile(&isp_key, 1)
        && let Some(first) = top.first()
    {
        needs_tunnel = first.report.needs_tunnel.clone();
    }

    let bundle = SyncBundleV1::from_genome(
        &genome,
        "windows",
        SyncTgProxyConfig {
            enabled: true,
            listen_addr: "127.0.0.1:14443".to_string(),
            relay_url: None,
            split_client_hello: true,
        },
        needs_tunnel,
        Vec::new(),
    )?;
    let sync_code = encode_sync_code(&bundle, !include_secrets)?;
    let qr = encode_qr(sync_code.as_bytes(), QrEcLevel::L)?;

    if let Some(svg_path) = svg_out {
        if let Some(parent) = svg_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let svg_str = render_qr_svg(&qr, 4);
        zerodpi_core::atomic_write(svg_path, svg_str.as_bytes())?;
    }

    let hash12: String = genome.canonical_hash().chars().take(12).collect();
    audit.info(
        "sync_qr",
        &format!(
            "strategy={} hash={} qr_version={} svg={}",
            genome.name,
            hash12,
            qr.version,
            svg_out.is_some()
        ),
    );

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "strategy_name": genome.name,
                "hash12": hash12,
                "sync_code": sync_code,
                "qr_version": qr.version,
                "qr_size": qr.size,
                "svg_path": svg_out.map(|p| p.display().to_string()),
                "redacted": !include_secrets,
            }))?
        );
    } else {
        println!("=== ZeroDPI Cross-Device QR Sync (ПК <-> Android <-> Роутер) ===");
        println!("Стратегия : {} ({hash12})", genome.name);
        println!(
            "QR-матрица: Version {} ({}x{}) | Redacted: {}",
            qr.version, qr.size, qr.size, !include_secrets
        );
        if let Some(svg_path) = svg_out {
            println!("SVG-файл  : {}", svg_path.display());
        }
        println!();
        println!("{}", render_qr_terminal(&qr));
        println!();
        println!("Код синхронизации:");
        println!("{sync_code}");
    }
    Ok(())
}

pub(crate) async fn run_import_sync_cli(
    app_cfg: &AppConfig,
    db: Option<&Path>,
    code: &str,
    apply: bool,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let (bundle, genome) = decode_sync_code(code)?;
    let db_path = db.unwrap_or(&app_cfg.storage.cache_db_path);
    let store = CacheStore::open(db_path)?;
    store.upsert_strategy(&genome)?;
    let hash12: String = genome.canonical_hash().chars().take(12).collect();
    audit.info(
        "import_sync",
        &format!(
            "name={} hash={} source={} needs_tunnel={} apply={apply}",
            genome.name,
            hash12,
            bundle.source_platform,
            bundle.needs_tunnel.len()
        ),
    );

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "imported": true,
                "strategy_name": genome.name,
                "hash12": hash12,
                "source_platform": bundle.source_platform,
                "tg_proxy": bundle.tg_proxy,
                "needs_tunnel": bundle.needs_tunnel,
                "applied": apply,
            }))?
        );
    } else {
        println!(
            "[OK] Импортирован sync-бандл с '{}': '{}' ({hash12}, tg_proxy={}, needs_tunnel={}).",
            bundle.source_platform,
            genome.name,
            bundle.tg_proxy.listen_addr,
            bundle.needs_tunnel.len()
        );
    }

    if apply {
        run_apply_command(
            app_cfg,
            db_path,
            Path::new("backups"),
            &hash12,
            true,
            false,
            None,
            true,
            audit,
        )
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_no_elevate_and_new_subcommands() {
        let bare = Cli::try_parse_from(["zerodpi"]).unwrap();
        assert!(!bare.no_elevate);
        assert!(bare.command.is_none());

        let top = Cli::try_parse_from(["zerodpi", "--no-elevate"]).unwrap();
        assert!(top.no_elevate);

        let wiz = Cli::try_parse_from(["zerodpi", "wizard", "--no-elevate"]).unwrap();
        assert!(wiz.no_elevate);
        assert!(matches!(wiz.command, Some(Commands::Wizard { .. })));

        let su = Cli::try_parse_from([
            "zerodpi",
            "self-update",
            "--apply",
            "--github-fallback",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            su.command,
            Some(Commands::SelfUpdate {
                apply: true,
                github_fallback: true,
                json: true,
                ..
            })
        ));

        let reg = Cli::try_parse_from(["zerodpi", "register-uri", "--unregister"]).unwrap();
        assert!(matches!(
            reg.command,
            Some(Commands::RegisterUri { unregister: true })
        ));

        let hu =
            Cli::try_parse_from(["zerodpi", "handle-uri", "zerodpi://import/zdpi1:abc"]).unwrap();
        assert!(matches!(hu.command, Some(Commands::HandleUri { .. })));

        let watch_def = Cli::try_parse_from(["zerodpi", "watch"]).unwrap();
        assert!(matches!(
            watch_def.command,
            Some(Commands::Watch {
                ref profile_ttl,
                probation_checks: 3,
                ..
            }) if profile_ttl == "72h"
        ));

        let watch_custom = Cli::try_parse_from([
            "zerodpi",
            "watch",
            "--profile-ttl",
            "48h",
            "--probation-checks",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            watch_custom.command,
            Some(Commands::Watch {
                ref profile_ttl,
                probation_checks: 5,
                ..
            }) if profile_ttl == "48h"
        ));

        let dns = Cli::try_parse_from([
            "zerodpi",
            "dns-proxy",
            "--listen",
            "127.0.0.1:5353",
            "--flush-cache",
        ])
        .unwrap();
        assert!(matches!(
            dns.command,
            Some(Commands::DnsProxy {
                flush_cache: true,
                allow_type65: false,
                ..
            })
        ));

        let st = Cli::try_parse_from(["zerodpi", "stats", "--json"]).unwrap();
        assert!(matches!(
            st.command,
            Some(Commands::Stats { json: true, .. })
        ));

        let rl = Cli::try_parse_from(["zerodpi", "reload", "--json"]).unwrap();
        assert!(matches!(
            rl.command,
            Some(Commands::Reload { json: true, .. })
        ));

        let relay = Cli::try_parse_from([
            "zerodpi",
            "relay",
            "--listen",
            "0.0.0.0:1088",
            "--relay-url",
            "wss://relay.example.invalid/ws",
            "--fallback-url",
            "wss://backup.example.invalid/ws",
            "--host",
            "blocked.example.com",
            "--lan",
        ])
        .unwrap();
        assert!(matches!(
            relay.command,
            Some(Commands::Relay {
                lan: true,
                no_direct_passthrough: false,
                ..
            })
        ));

        let ev_prof =
            Cli::try_parse_from(["zerodpi", "evolve", "--dry-run", "--profile", "stability"])
                .unwrap();
        assert!(matches!(
            ev_prof.command,
            Some(Commands::Evolve {
                dry_run: true,
                profile: EvolveProfileArg::Stability,
                ..
            })
        ));

        let rtr = Cli::try_parse_from([
            "zerodpi",
            "router",
            "--listen",
            "127.0.0.1:1090",
            "--tg-proxy",
            "127.0.0.1:14443",
            "--upstream-socks",
            "socks5://127.0.0.1:10808",
        ])
        .unwrap();
        assert!(matches!(rtr.command, Some(Commands::Router { .. })));

        let sqr =
            Cli::try_parse_from(["zerodpi", "sync-qr", "--svg", "sync.svg", "--json"]).unwrap();
        assert!(matches!(
            sqr.command,
            Some(Commands::SyncQr {
                include_secrets: false,
                json: true,
                ..
            })
        ));

        let isync =
            Cli::try_parse_from(["zerodpi", "import-sync", "zdpi-sync1:abc", "--json"]).unwrap();
        assert!(matches!(
            isync.command,
            Some(Commands::ImportSync {
                apply: false,
                json: true,
                ..
            })
        ));
    }
}
