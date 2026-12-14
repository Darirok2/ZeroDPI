//! ZeroDPI Stage 8 Linux router crate (`NFQUEUE` + `nftables` + `tg-ws-proxy`).

pub mod nfqueue;
pub mod nftables;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use zerodpi_core::{AppConfig, TargetSpec, atomic_write};
use zerodpi_engine::{
    CompiledPolicy, HostMatcher, IpMatcher, RuleMatcher, StrategyGenome, builtin_fallback_seeds,
};
use zerodpi_tgproxy::TgProxyConfig;
#[cfg(target_os = "linux")]
use zerodpi_tgproxy::{TgProxyStats, run_tg_proxy};

pub use nfqueue::{
    DEFAULT_REINJECT_MARK, NfqueuePacket, NfqueueProcessingResult, NfqueueVerdict,
    build_nfq_config_bind_msg, build_nfq_verdict_msg, parse_nfq_packet_msg, process_nfqueue_packet,
};
pub use nftables::{
    NftablesConfig, generate_entware_init_script, generate_nftables_rules,
    generate_openwrt_init_script,
};

pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Target init system for [`Commands::PrintInitScript`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitTarget {
    Openwrt,
    Entware,
}

/// ZeroDPI Linux router daemon CLI.
#[derive(Debug, Parser)]
#[command(
    name = "zerodpi-linux",
    version,
    about = "ZeroDPI Linux router NFQUEUE daemon"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the NFQUEUE desync daemon (and optional Telegram WebSocket SOCKS5 proxy).
    Run {
        /// Path to a strategy JSON, sync bundle JSON, or `zdpi1:...` share code file.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// NFQUEUE queue number to bind.
        #[arg(long, default_value_t = 200)]
        queue_num: u16,
        /// Optional SOCKS5 listen address for `zerodpi-tgproxy` (e.g. `127.0.0.1:1080`).
        #[arg(long)]
        tg_listen: Option<SocketAddr>,
        /// Validate policy & print startup plan without opening Netlink/NFQUEUE sockets.
        #[arg(long)]
        dry_run: bool,
    },
    /// Print `table inet zerodpi` nftables rules to stdout.
    PrintNftables {
        /// NFQUEUE queue number (`queue num <n> bypass`).
        #[arg(long, default_value_t = 200)]
        queue_num: u16,
    },
    /// Print an OpenWrt (`procd`) or Keenetic Entware (`SysV`) init script.
    PrintInitScript {
        /// Router init target (`openwrt` or `entware`).
        #[arg(long, value_enum)]
        target: InitTarget,
        /// NFQUEUE queue number passed to `zerodpi-linux run`.
        #[arg(long, default_value_t = 200)]
        queue_num: u16,
        /// Override binary path embedded in the init script.
        #[arg(long)]
        bin_path: Option<String>,
        /// Override policy config path embedded in the init script.
        #[arg(long)]
        cfg_path: Option<String>,
    },
    /// Validate a policy/sync file and compile the in-memory packet desync policy.
    Validate {
        /// Path to the policy JSON, sync bundle JSON, or `zdpi1:...` share code file.
        #[arg(long)]
        policy: PathBuf,
    },
    /// Import a JSON sync bundle or `zdpi1:...` share code into normalized router policy JSON.
    ImportSync {
        /// Path to the sync bundle JSON or `zdpi1:...` share code file.
        #[arg(long)]
        file: PathBuf,
        /// Optional output path to write normalized JSON atomically (prints to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Portable router sync bundle imported by `import-sync` (JSON placeholder ahead of Z-905 codec).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncBundle {
    pub version: u32,
    pub strategy_code: Option<String>,
    pub genome: Option<StrategyGenome>,
    pub targets: Vec<TargetSpec>,
    pub tg_proxy: Option<TgProxyConfig>,
}

impl SyncBundle {
    /// Extracts the resolved [`StrategyGenome`] or returns an error if missing.
    pub fn resolved_genome(&self) -> Result<&StrategyGenome> {
        self.genome
            .as_ref()
            .context("sync bundle does not contain a resolved strategy genome")
    }
}

/// Parses a `zdpi1:...` share code, a [`SyncBundle`] JSON, or a raw [`StrategyGenome`] JSON.
pub fn parse_policy_or_sync(raw: &str) -> Result<SyncBundle> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("policy input is empty");
    }

    if trimmed.starts_with(zerodpi_core::SYNC_CODE_PREFIX) {
        let (decoded_bundle, genome) = zerodpi_core::decode_sync_code(trimmed)?;
        let tg_proxy = if decoded_bundle.tg_proxy.enabled {
            let bind_addr: SocketAddr = decoded_bundle
                .tg_proxy
                .listen_addr
                .parse()
                .context("invalid tg_proxy.listen_addr in zdpi-sync1 bundle")?;
            let mut cfg = build_tg_proxy_config(bind_addr);
            cfg.split_client_hello = decoded_bundle.tg_proxy.split_client_hello;
            cfg.relay_url = decoded_bundle.tg_proxy.relay_url;
            Some(cfg)
        } else {
            None
        };
        return Ok(SyncBundle {
            version: u32::from(decoded_bundle.version),
            strategy_code: Some(decoded_bundle.strategy_share_code),
            genome: Some(genome),
            targets: Vec::new(),
            tg_proxy,
        });
    }

    if trimmed.starts_with("zdpi1:") {
        let genome = StrategyGenome::from_share_code(trimmed)
            .map_err(|e| anyhow::anyhow!("invalid share code: {e}"))?;
        return Ok(SyncBundle {
            version: 1,
            strategy_code: Some(trimmed.to_string()),
            genome: Some(genome),
            targets: Vec::new(),
            tg_proxy: None,
        });
    }

    if let Ok(mut bundle) = serde_json::from_str::<SyncBundle>(trimmed)
        && (bundle.genome.is_some() || bundle.strategy_code.is_some())
    {
        if bundle.genome.is_none()
            && let Some(ref code) = bundle.strategy_code
        {
            let decoded = StrategyGenome::from_share_code(code)
                .map_err(|e| anyhow::anyhow!("invalid strategy_code in sync bundle: {e}"))?;
            bundle.genome = Some(decoded);
        }
        let genome = bundle.resolved_genome()?;
        if let Err(errs) = genome.validate(None) {
            bail!("invalid strategy genome: {}", errs.join("; "));
        }
        if bundle.version == 0 {
            bundle.version = 1;
        }
        return Ok(bundle);
    }

    let genome: StrategyGenome = serde_json::from_str(trimmed)
        .context("failed to parse policy as SyncBundle or StrategyGenome JSON")?;
    if let Err(errs) = genome.validate(None) {
        bail!("invalid strategy genome: {}", errs.join("; "));
    }
    Ok(SyncBundle {
        version: 1,
        strategy_code: genome.to_share_code().ok(),
        genome: Some(genome),
        targets: Vec::new(),
        tg_proxy: None,
    })
}

/// Reads and parses a policy or sync bundle file from disk.
pub fn load_policy_bundle(path: &Path) -> Result<SyncBundle> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read policy file {}", path.display()))?;
    parse_policy_or_sync(&raw)
}

/// Validates a [`SyncBundle`] against [`AppConfig`] safety defaults and compiles a [`CompiledPolicy`].
pub fn validate_policy_bundle(bundle: &SyncBundle) -> Result<CompiledPolicy> {
    let app_cfg = AppConfig::default();
    if app_cfg.probe.max_concurrency == 0 {
        bail!("invalid default probe concurrency");
    }
    for target in &bundle.targets {
        if target.host.trim().is_empty() {
            bail!("target '{}' has an empty host", target.name);
        }
        if target.port == 0 {
            bail!("target '{}' has invalid port 0", target.name);
        }
    }
    let genome = bundle.resolved_genome()?;
    compile_router_policy(genome, &bundle.targets)
}

/// Compiles an in-memory [`CompiledPolicy`] suitable for standalone Linux router execution.
pub fn compile_router_policy(
    genome: &StrategyGenome,
    extra_targets: &[TargetSpec],
) -> Result<CompiledPolicy> {
    if let Err(errs) = genome.validate(None) {
        bail!("invalid strategy genome: {}", errs.join("; "));
    }

    let mut exclude_hosts = HostMatcher::new();
    for d in [
        "gosuslugi.ru",
        "sberbank.ru",
        "vk.com",
        "yandex.ru",
        "riotgames.com",
        "riotcdn.net",
        "leagueoflegends.com",
        "playvalorant.com",
        "pvp.net",
    ] {
        exclude_hosts.insert(d);
    }

    let mut exclude_ips = IpMatcher::new();
    for cidr in [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ] {
        exclude_ips.insert_cidr(cidr);
    }
    exclude_ips.finalize();

    let mut google_hosts = HostMatcher::new();
    for d in [
        "youtube.com",
        "googlevideo.com",
        "ytimg.com",
        "youtu.be",
        "ggpht.com",
    ] {
        google_hosts.insert(d);
    }

    let mut general_hosts = HostMatcher::new();
    for d in [
        "discord.com",
        "discord.gg",
        "discordapp.com",
        "discordapp.net",
        "discord.media",
        "youtube.com",
        "googlevideo.com",
        "cloudflare.com",
        "cdnjs.cloudflare.com",
    ] {
        general_hosts.insert(d);
    }
    for target in extra_targets {
        let host = target.host.trim();
        if !host.is_empty() {
            general_hosts.insert(host);
        }
    }

    let mut discord_hosts = HostMatcher::new();
    discord_hosts.insert("discord.media");

    let google_matcher = RuleMatcher {
        include_hosts: google_hosts,
        exclude_hosts: exclude_hosts.clone(),
        include_ips: IpMatcher::new(),
        exclude_ips: exclude_ips.clone(),
    };
    let general_matcher = RuleMatcher {
        include_hosts: general_hosts,
        exclude_hosts: exclude_hosts.clone(),
        include_ips: IpMatcher::new(),
        exclude_ips: exclude_ips.clone(),
    };
    let discord_media_matcher = RuleMatcher {
        include_hosts: discord_hosts,
        exclude_hosts,
        include_ips: IpMatcher::new(),
        exclude_ips,
    };

    Ok(CompiledPolicy::from_genome_in_memory(
        genome,
        google_matcher,
        general_matcher,
        discord_media_matcher,
    ))
}

fn default_router_bundle() -> Result<SyncBundle> {
    let seeds = builtin_fallback_seeds(&[]);
    let genome = seeds
        .into_iter()
        .next()
        .context("no builtin fallback strategy genome available")?;
    Ok(SyncBundle {
        version: 1,
        strategy_code: genome.to_share_code().ok(),
        genome: Some(genome),
        targets: Vec::new(),
        tg_proxy: None,
    })
}

/// Builds a [`TgProxyConfig`] bound to `listen`.
pub fn build_tg_proxy_config(listen: SocketAddr) -> TgProxyConfig {
    TgProxyConfig {
        bind_addr: listen,
        ..Default::default()
    }
}

/// Executes a parsed [`Cli`] command.
pub async fn run_cli(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::PrintNftables { queue_num } => {
            let cfg = NftablesConfig {
                queue_num,
                ..Default::default()
            };
            print!("{}", generate_nftables_rules(&cfg));
            Ok(())
        }
        Commands::PrintInitScript {
            target,
            queue_num,
            bin_path,
            cfg_path,
        } => {
            let script = match target {
                InitTarget::Openwrt => generate_openwrt_init_script(
                    bin_path.as_deref().unwrap_or("/usr/bin/zerodpi-linux"),
                    cfg_path.as_deref().unwrap_or("/etc/zerodpi/policy.json"),
                    queue_num,
                ),
                InitTarget::Entware => generate_entware_init_script(
                    bin_path.as_deref().unwrap_or("/opt/bin/zerodpi-linux"),
                    cfg_path
                        .as_deref()
                        .unwrap_or("/opt/etc/zerodpi/policy.json"),
                    queue_num,
                ),
            };
            print!("{script}");
            Ok(())
        }
        Commands::Validate { policy } => {
            let bundle = load_policy_bundle(&policy)?;
            let compiled = validate_policy_bundle(&bundle)?;
            println!(
                "valid policy '{}' (id={}, branches={}, targets={}, hash={})",
                compiled.genome_name,
                compiled.genome_id,
                compiled.branches.len(),
                bundle.targets.len(),
                &compiled.genome_hash[..12.min(compiled.genome_hash.len())]
            );
            Ok(())
        }
        Commands::ImportSync { file, out } => {
            let bundle = load_policy_bundle(&file)?;
            let _ = validate_policy_bundle(&bundle)?;
            let pretty = serde_json::to_string_pretty(&bundle)
                .context("serialize normalized sync bundle")?;
            if let Some(out_path) = out {
                atomic_write(&out_path, format!("{pretty}\n").as_bytes())?;
                println!("wrote imported policy to {}", out_path.display());
            } else {
                println!("{pretty}");
            }
            Ok(())
        }
        Commands::Run {
            policy,
            queue_num,
            tg_listen,
            dry_run,
        } => {
            let bundle = match policy {
                Some(ref p) => load_policy_bundle(p)?,
                None => default_router_bundle()?,
            };
            let compiled = validate_policy_bundle(&bundle)?;
            let tg_cfg = tg_listen
                .map(build_tg_proxy_config)
                .or_else(|| bundle.tg_proxy.clone());

            if dry_run {
                println!(
                    "dry-run ok: genome='{}' ({}) branches={} queue_num={} mark=0x{:x} tg_proxy={}",
                    compiled.genome_name,
                    compiled.genome_id,
                    compiled.branches.len(),
                    queue_num,
                    DEFAULT_REINJECT_MARK,
                    tg_cfg
                        .as_ref()
                        .map_or_else(|| "disabled".to_string(), |c| c.bind_addr.to_string())
                );
                return Ok(());
            }

            run_daemon(compiled, queue_num, tg_cfg).await
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_daemon(
    compiled: CompiledPolicy,
    queue_num: u16,
    tg_cfg: Option<TgProxyConfig>,
) -> Result<()> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::watch;

    use nfqueue::linux_runtime::{NfqueueLoopConfig, run_nfqueue_loop};

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let (tg_tx, tg_rx) = watch::channel(false);

    let tg_handle = tg_cfg.map(|cfg| {
        let tg_stats = Arc::new(TgProxyStats::default());
        tokio::spawn(async move {
            let _ = run_tg_proxy(cfg, tg_stats, tg_rx).await;
        })
    });

    let flag_clone = Arc::clone(&shutdown_flag);
    let nfq_cfg = NfqueueLoopConfig {
        queue_num,
        mark: DEFAULT_REINJECT_MARK,
        copy_range: 0xffff,
    };
    let mut nfq_task =
        tokio::task::spawn_blocking(move || run_nfqueue_loop(&nfq_cfg, &compiled, &flag_clone));

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("failed registering SIGTERM handler")?;

    tokio::select! {
        res = &mut nfq_task => {
            let _ = tg_tx.send(true);
            if let Some(h) = tg_handle {
                let _ = h.await;
            }
            let stats = res.context("NFQUEUE worker task panicked")??;
            println!("zerodpi-linux stopped: seen={} desynced={}", stats.packets_seen, stats.packets_desynced);
            Ok(())
        }
        sig = tokio::signal::ctrl_c() => {
            sig.context("failed waiting for Ctrl-C")?;
            shutdown_flag.store(true, Ordering::Relaxed);
            let _ = tg_tx.send(true);
            if let Some(h) = tg_handle {
                let _ = h.await;
            }
            let stats = nfq_task.await.context("NFQUEUE worker task panicked")??;
            println!("zerodpi-linux stopped: seen={} desynced={}", stats.packets_seen, stats.packets_desynced);
            Ok(())
        }
        _ = sigterm.recv() => {
            shutdown_flag.store(true, Ordering::Relaxed);
            let _ = tg_tx.send(true);
            if let Some(h) = tg_handle {
                let _ = h.await;
            }
            let stats = nfq_task.await.context("NFQUEUE worker task panicked")??;
            println!("zerodpi-linux stopped: seen={} desynced={}", stats.packets_seen, stats.packets_desynced);
            Ok(())
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_daemon(
    compiled: CompiledPolicy,
    queue_num: u16,
    tg_cfg: Option<TgProxyConfig>,
) -> Result<()> {
    bail!(
        "NFQUEUE runtime requires Linux (policy '{}' validated for queue_num={queue_num}, tg_proxy={}); pass --dry-run on non-Linux hosts",
        compiled.genome_id,
        tg_cfg.map_or_else(|| "disabled".to_string(), |c| c.bind_addr.to_string())
    )
}
