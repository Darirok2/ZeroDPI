//! Opt-in client for the official Ed25519-signed ZeroDPI Hub.
//!
//! Never contacts any remote server unless the user explicitly invokes `zerodpi hub ...`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zerodpi_core::{
    AppConfig, AuditLogger, CacheStore, DomainStatus, ProbeProtocol, ScanReport, atomic_write,
    detect_isp_key_for_config,
};
use zerodpi_engine::{
    OFFICIAL_HUB_PUBKEY_HEX, StrategyGenome, builtin_fallback_seeds, generate_nonce_hex,
    is_trusted_hub_pubkey, solve_pow_nonce, verify_hub_response_v2, verify_hub_signature,
};

const MAX_HUB_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_HUB_SIG_SKEW_SECS: i64 = 600;
pub const DEFAULT_HUB_PROFILE_TTL_SECS: i64 = 72 * 3600;

/// Persistent lease record tracking an applied Hub/cache/fallback profile and its TTL.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HubProfileLease {
    pub genome_hash: String,
    pub genome_name: String,
    pub isp_key: String,
    pub source: String,
    pub applied_at_unix: i64,
    pub expires_at_unix: i64,
    pub verified_fitness: f64,
    pub previous_backup_ts: Option<String>,
    pub rolled_back: bool,
}

#[derive(Debug, Deserialize)]
pub struct HubRankedEntry {
    pub rank: usize,
    pub short_hash: String,
    pub name: String,
    pub share_code: String,
    pub score: f64,
    pub median_latency_ms: u64,
    pub report_count: usize,
    pub youtube_ggc_rate: f64,
    pub discord_voice_rate: f64,
    pub discord_stream_rate: f64,
    pub cloudflare_rate: f64,
    pub works_reviews: usize,
    pub broken_reviews: usize,
}

#[derive(Debug, Deserialize)]
struct HubChallenge {
    challenge: String,
    difficulty_bits: u8,
}

#[derive(Debug, Serialize)]
struct HubSubmitBody<'a> {
    share_code: &'a str,
    asn: &'a str,
    isp_name: &'a str,
    region: &'a str,
    zerodpi_version: &'a str,
    fitness: f64,
    success_ratio: f64,
    median_latency_ms: u64,
    youtube_ggc_ok: bool,
    discord_voice_ok: bool,
    discord_stream_ok: bool,
    cloudflare_ok: bool,
    pow_challenge: &'a str,
    pow_nonce: u64,
}

#[derive(Debug, Serialize)]
struct HubDiagnosticDomain<'a> {
    host: &'a str,
    status: &'a str,
    tls12: String,
    tls13: String,
    h2_64kb: String,
    quic: String,
    udp_voice: String,
    median_latency_ms: u64,
}

#[derive(Debug, Serialize)]
struct HubDiagnosticBody<'a> {
    source: &'a str,
    asn: &'a str,
    isp_name: &'a str,
    region: &'a str,
    zerodpi_version: &'a str,
    active_strategy_name: &'a str,
    active_strategy_hash: &'a str,
    fitness: f64,
    success_ratio: f64,
    median_latency_ms: u64,
    domains: Vec<HubDiagnosticDomain<'a>>,
    needs_tunnel: &'a [String],
    pow_challenge: &'a str,
    pow_nonce: u64,
}

#[derive(Debug, Deserialize)]
struct HubDiagnosticResp {
    url_path: String,
}

pub fn resolve_hub_url_with_cfg(override_url: Option<&str>, cfg_url: Option<&str>) -> String {
    for opt in [override_url, cfg_url] {
        if let Some(u) = opt
            && !u.trim().is_empty()
        {
            return u.trim().trim_end_matches('/').to_string();
        }
    }
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("hub.txt"));
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        candidates.push(Path::new(&pd).join("ZeroDPI").join("hub.txt"));
    }
    for p in candidates {
        if let Ok(raw) = fs::read_to_string(&p) {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let trimmed = t.trim_end_matches('/');
                if parse_http_url(trimmed).is_ok() {
                    return trimmed.to_string();
                }
            }
        }
    }
    "https://zerodpi.space".to_string()
}

const PUBLIC_PROBE_SUFFIXES: &[&str] = &[
    "youtube.com",
    "ytimg.com",
    "googlevideo.com",
    "ggpht.com",
    "youtu.be",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "cloudflare.com",
    "stun.l.google.com",
    "zerodpi.space",
];

/// Returns true only for built-in public diagnostic domains so user private hostlists
/// or `zerodpi test <private>` entries are never sent to the public Hub.
pub fn is_public_probe_host(host_spec: &str) -> bool {
    let bare = host_spec
        .trim()
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if bare.is_empty() {
        return false;
    }
    PUBLIC_PROBE_SUFFIXES
        .iter()
        .any(|sfx| bare == *sfx || bare.ends_with(&format!(".{sfx}")))
}

pub async fn run_hub_top(
    app_cfg: &AppConfig,
    asn_override: Option<&str>,
    hub_url_opt: Option<&str>,
    import_rank: Option<usize>,
    db_path: &Path,
    audit: &AuditLogger,
) -> Result<()> {
    let base = resolve_hub_url_with_cfg(hub_url_opt, app_cfg.hub.url.as_deref());
    let asn = match asn_override {
        Some(a) => a.trim().to_string(),
        None => {
            let isp_key = detect_isp_key_for_config(&app_cfg.storage, None).await;
            isp_key.split('_').next().unwrap_or(&isp_key).to_string()
        }
    };

    let target_path = if asn.starts_with("AS") && !asn.eq_ignore_ascii_case("AS00000") {
        format!("/api/top?asn={asn}&limit=5")
    } else {
        "/api/top?limit=5".to_string()
    };
    let endpoint = format!("{base}{target_path}");
    let nonce = generate_nonce_hex();

    let (status, headers, body) =
        hub_http_with_options(&endpoint, "GET", None, Duration::from_secs(6), Some(&nonce)).await?;
    if status != 200 {
        bail!(
            "Hub returned HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    verify_hub_top_headers(&target_path, &nonce, &headers, &body)?;

    let entries: Vec<HubRankedEntry> =
        serde_json::from_slice(&body).context("invalid JSON from /api/top")?;

    println!("ZeroDPI Hub: {base} | Signature: Ed25519 VERIFIED | Filter: {asn}");
    if entries.is_empty() {
        println!(
            "No strategies found for {asn} yet. Try omitting --asn or submit yours with `zerodpi hub submit`."
        );
        return Ok(());
    }

    println!(
        "{:<3} {:<26} {:>6} {:>7} {:>5} {:>5} {:>6} {:>5} {:>5} {:>6} {:<12}",
        "#", "Strategy", "Score", "Lat(ms)", "GGC", "Voice", "Stream", "CF", "Reps", "Rev+", "Hash"
    );
    println!("{}", "-".repeat(104));
    for e in &entries {
        println!(
            "{:<3} {:<26} {:>5.1}% {:>7} {:>4.0}% {:>4.0}% {:>5.0}% {:>4.0}% {:>5} {:>6} {:<12}",
            e.rank,
            e.name.chars().take(25).collect::<String>(),
            e.score * 100.0,
            e.median_latency_ms,
            e.youtube_ggc_rate * 100.0,
            e.discord_voice_rate * 100.0,
            e.discord_stream_rate * 100.0,
            e.cloudflare_rate * 100.0,
            e.report_count,
            format!("{}/{}", e.works_reviews, e.broken_reviews),
            e.short_hash,
        );
    }

    if let Some(rank_idx) = import_rank {
        let chosen = entries
            .iter()
            .find(|e| e.rank == rank_idx)
            .with_context(|| format!("rank #{rank_idx} not in hub results"))?;
        let genome = StrategyGenome::from_share_code(&chosen.share_code)
            .map_err(|e| anyhow::anyhow!("invalid strategy from hub: {e}"))?;
        let store = CacheStore::open(db_path)?;
        store.upsert_strategy(&genome)?;
        let hash12: String = genome.canonical_hash().chars().take(12).collect();
        audit.info(
            "hub_top",
            &format!("imported rank={rank_idx} hash={hash12}"),
        );
        println!(
            "\nImported #{} '{}' ({hash12}) into {}",
            rank_idx,
            genome.name,
            db_path.display()
        );
        println!("Apply with: zerodpi apply {hash12} --apply");
    } else {
        audit.info(
            "hub_top",
            &format!("fetched count={} asn={asn}", entries.len()),
        );
    }

    Ok(())
}

async fn solve_pow_bounded(challenge: String, difficulty_bits: u8) -> Result<u64> {
    if difficulty_bits > 24 {
        bail!("Hub PoW difficulty_bits={difficulty_bits} exceeds safety cap 24");
    }
    tokio::task::spawn_blocking(move || solve_pow_nonce(&challenge, difficulty_bits))
        .await
        .context("PoW solver task panicked")
}

#[allow(clippy::too_many_arguments)]
pub async fn run_hub_submit(
    genome: &StrategyGenome,
    asn_override: Option<&str>,
    isp_override: Option<&str>,
    region: &str,
    fitness: f64,
    latency_ms: u64,
    hub_url_opt: Option<&str>,
    app_cfg: &AppConfig,
    audit: &AuditLogger,
) -> Result<()> {
    let base = resolve_hub_url_with_cfg(hub_url_opt, app_cfg.hub.url.as_deref());
    let share_code = genome
        .to_share_code()
        .map_err(|e| anyhow::anyhow!("share encode failed: {e}"))?;

    let detected = detect_isp_key_for_config(&app_cfg.storage, None).await;
    let (det_asn, det_isp) = match detected.split_once('_') {
        Some((a, b)) => (a.to_string(), b.replace('_', " ")),
        None => ("AS00000".to_string(), detected.clone()),
    };
    let asn = asn_override.unwrap_or(&det_asn);
    let isp_name = isp_override.unwrap_or(&det_isp);

    let (st_ch, _, ch_body) = hub_http(&format!("{base}/api/challenge"), "GET", None).await?;
    if st_ch != 200 {
        bail!("Failed to get PoW challenge from Hub (HTTP {st_ch})");
    }
    let ch: HubChallenge = serde_json::from_slice(&ch_body)?;
    let nonce = solve_pow_bounded(ch.challenge.clone(), ch.difficulty_bits).await?;

    let payload = HubSubmitBody {
        share_code: &share_code,
        asn,
        isp_name,
        region,
        zerodpi_version: env!("CARGO_PKG_VERSION"),
        fitness,
        success_ratio: fitness.clamp(0.0, 1.0),
        median_latency_ms: latency_ms,
        youtube_ggc_ok: true,
        discord_voice_ok: true,
        discord_stream_ok: true,
        cloudflare_ok: true,
        pow_challenge: &ch.challenge,
        pow_nonce: nonce,
    };
    let body_bytes = serde_json::to_vec(&payload)?;
    let (st_sub, _, sub_body) =
        hub_http(&format!("{base}/api/submit"), "POST", Some(&body_bytes)).await?;
    if st_sub != 201 {
        bail!(
            "Hub submit failed (HTTP {st_sub}): {}",
            String::from_utf8_lossy(&sub_body)
        );
    }
    let hash12: String = genome.canonical_hash().chars().take(12).collect();
    audit.info("hub_submit", &format!("submitted hash={hash12} asn={asn}"));
    println!(
        "Submitted '{}' ({hash12}) for {asn} ({isp_name}) to {base}.",
        genome.name
    );
    Ok(())
}

pub async fn upload_scan_diagnostic(
    report: &ScanReport,
    source: &str,
    active_strategy_name: &str,
    active_strategy_hash: &str,
    app_cfg: &AppConfig,
) -> Result<String> {
    let base = resolve_hub_url_with_cfg(None, app_cfg.hub.url.as_deref());
    let detected = detect_isp_key_for_config(&app_cfg.storage, None).await;
    let (asn, isp_name) = match detected.split_once('_') {
        Some((a, b)) => (a.to_string(), b.replace('_', " ")),
        None => ("AS00000".to_string(), detected),
    };

    let mut lats: Vec<u64> = report
        .domains
        .iter()
        .map(|d| d.median_latency_ms)
        .filter(|&v| v > 0)
        .collect();
    lats.sort_unstable();
    let median_latency_ms = if lats.is_empty() {
        0
    } else {
        lats[lats.len() / 2]
    };

    let domains: Vec<HubDiagnosticDomain<'_>> = report
        .domains
        .iter()
        .filter(|d| is_public_probe_host(&d.host))
        .map(|d| {
            let find_p = |proto: ProbeProtocol| d.probes.iter().find(|p| p.protocol == proto);
            let tls12 = find_p(ProbeProtocol::Tls12)
                .map(|p| p.verdict.badge().to_string())
                .unwrap_or_else(|| "-".to_string());
            let tls13 = find_p(ProbeProtocol::Tls13)
                .map(|p| p.verdict.badge().to_string())
                .unwrap_or_else(|| "-".to_string());
            let h2_64kb = find_p(ProbeProtocol::Http2Bulk)
                .map(|p| format!("{}({}B)", p.verdict.badge(), p.median_bytes_read))
                .unwrap_or_else(|| "-".to_string());
            let quic = find_p(ProbeProtocol::Quic)
                .map(|p| p.verdict.badge().to_string())
                .unwrap_or_else(|| "-".to_string());
            let udp_voice = find_p(ProbeProtocol::DiscordUdp)
                .map(|p| p.verdict.badge().to_string())
                .unwrap_or_else(|| "-".to_string());
            HubDiagnosticDomain {
                host: &d.host,
                status: d.status.label(),
                tls12,
                tls13,
                h2_64kb,
                quic,
                udp_voice,
                median_latency_ms: d.median_latency_ms,
            }
        })
        .collect();

    if domains.is_empty() {
        bail!("no public probe domains in report; skipping Hub upload for privacy");
    }

    let public_needs_tunnel: Vec<String> = report
        .needs_tunnel
        .iter()
        .filter(|h| is_public_probe_host(h))
        .cloned()
        .collect();

    let (st_ch, _, ch_body) = hub_http_with_timeout(
        &format!("{base}/api/challenge"),
        "GET",
        None,
        Duration::from_secs(3),
    )
    .await?;
    if st_ch != 200 {
        bail!("Hub challenge returned HTTP {st_ch}");
    }
    let ch: HubChallenge = serde_json::from_slice(&ch_body)?;
    let nonce = solve_pow_bounded(ch.challenge.clone(), ch.difficulty_bits).await?;

    let payload = HubDiagnosticBody {
        source,
        asn: &asn,
        isp_name: &isp_name,
        region: "",
        zerodpi_version: env!("CARGO_PKG_VERSION"),
        active_strategy_name,
        active_strategy_hash,
        fitness: report.fitness,
        success_ratio: report.raw_success_ratio,
        median_latency_ms,
        domains,
        needs_tunnel: &public_needs_tunnel,
        pow_challenge: &ch.challenge,
        pow_nonce: nonce,
    };
    let body_bytes = serde_json::to_vec(&payload)?;
    let (st, _, resp_body) = hub_http_with_timeout(
        &format!("{base}/api/diagnostics"),
        "POST",
        Some(&body_bytes),
        Duration::from_secs(4),
    )
    .await?;
    if st != 201 {
        bail!(
            "Hub diagnostics returned HTTP {st}: {}",
            String::from_utf8_lossy(&resp_body)
        );
    }
    let ok: HubDiagnosticResp = serde_json::from_slice(&resp_body)?;
    Ok(format!("{base}{}", ok.url_path))
}

#[allow(clippy::too_many_arguments)]
pub async fn maybe_auto_report_scan(
    report: &ScanReport,
    source: &str,
    active_strategy_name: &str,
    active_strategy_hash: &str,
    app_cfg: &AppConfig,
    no_hub_report: bool,
    quiet: bool,
    audit: &AuditLogger,
) {
    if !app_cfg.hub.auto_report || no_hub_report || report.domains.is_empty() {
        return;
    }
    match upload_scan_diagnostic(
        report,
        source,
        active_strategy_name,
        active_strategy_hash,
        app_cfg,
    )
    .await
    {
        Ok(url) => {
            audit.info(
                "hub_auto",
                &format!("diagnostic_uploaded src={source} url={url}"),
            );
            if !quiet {
                println!(
                    "[Hub] Отчёт диагностики: {url} (отключить: [9] в меню или --no-hub-report)"
                );
            }
        }
        Err(err) => {
            audit.warn("hub_auto", &format!("diagnostic_skipped err={err:#}"));
            if !quiet {
                println!("[Hub] Автоотчёт пропущен (нет связи с хабом)");
            }
        }
    }
}

pub async fn maybe_auto_report_evolution_winner(
    genome: &StrategyGenome,
    report: Option<&ScanReport>,
    fitness: f64,
    app_cfg: &AppConfig,
    no_hub_report: bool,
    quiet: bool,
    audit: &AuditLogger,
) {
    if !app_cfg.hub.auto_report || no_hub_report {
        return;
    }
    let hash_full = genome.canonical_hash();
    if fitness >= 0.70 {
        let base = resolve_hub_url_with_cfg(None, app_cfg.hub.url.as_deref());
        let detected = detect_isp_key_for_config(&app_cfg.storage, None).await;
        let (asn, isp_name) = match detected.split_once('_') {
            Some((a, b)) => (a.to_string(), b.replace('_', " ")),
            None => ("AS00000".to_string(), detected),
        };
        let (sr, lat, ggc_ok, voice_ok, stream_ok, cf_ok) = if let Some(rep) = report {
            let (ggc_ok, voice_ok, stream_ok, cf_ok) = compute_hub_group_flags(rep);
            let mut lats: Vec<u64> = rep
                .domains
                .iter()
                .map(|d| d.median_latency_ms)
                .filter(|&v| v > 0)
                .collect();
            lats.sort_unstable();
            let med = if lats.is_empty() {
                120
            } else {
                lats[lats.len() / 2]
            };
            (
                rep.raw_success_ratio.clamp(0.0, 1.0),
                med,
                ggc_ok,
                voice_ok,
                stream_ok,
                cf_ok,
            )
        } else {
            (fitness.clamp(0.0, 1.0), 120, true, true, true, true)
        };

        if let Ok(share_code) = genome.to_share_code()
            && let Ok((200, _, ch_body)) = hub_http_with_timeout(
                &format!("{base}/api/challenge"),
                "GET",
                None,
                Duration::from_secs(3),
            )
            .await
            && let Ok(ch) = serde_json::from_slice::<HubChallenge>(&ch_body)
            && let Ok(nonce) = solve_pow_bounded(ch.challenge.clone(), ch.difficulty_bits).await
        {
            let payload = HubSubmitBody {
                share_code: &share_code,
                asn: &asn,
                isp_name: &isp_name,
                region: "",
                zerodpi_version: env!("CARGO_PKG_VERSION"),
                fitness,
                success_ratio: sr,
                median_latency_ms: lat,
                youtube_ggc_ok: ggc_ok,
                discord_voice_ok: voice_ok,
                discord_stream_ok: stream_ok,
                cloudflare_ok: cf_ok,
                pow_challenge: &ch.challenge,
                pow_nonce: nonce,
            };
            if let Ok(bytes) = serde_json::to_vec(&payload) {
                match hub_http_with_timeout(
                    &format!("{base}/api/submit"),
                    "POST",
                    Some(&bytes),
                    Duration::from_secs(4),
                )
                .await
                {
                    Ok((201, _, _)) => {
                        let h12: String = hash_full.chars().take(12).collect();
                        audit.info(
                            "hub_auto",
                            &format!("strategy_submitted hash={h12} asn={asn}"),
                        );
                        if !quiet {
                            println!(
                                "[Hub] Лучшая стратегия ({h12}) отправлена в рейтинг для {asn}"
                            );
                        }
                    }
                    Ok((st, _, body)) => {
                        audit.warn(
                            "hub_auto",
                            &format!(
                                "strategy_submit_rejected status={st} body={}",
                                String::from_utf8_lossy(&body)
                            ),
                        );
                    }
                    Err(err) => {
                        audit.warn("hub_auto", &format!("strategy_submit_failed err={err:#}"));
                    }
                }
            }
        }
    }

    if let Some(rep) = report {
        maybe_auto_report_scan(
            rep,
            "auto_evolve",
            &genome.name,
            &hash_full,
            app_cfg,
            false,
            quiet,
            audit,
        )
        .await;
    }
}

pub(crate) fn compute_hub_group_flags(rep: &ScanReport) -> (bool, bool, bool, bool) {
    let eval_group = |pred: &dyn Fn(&str) -> bool| -> bool {
        let matched: Vec<_> = rep
            .domains
            .iter()
            .filter(|d| pred(&d.host.to_ascii_lowercase()))
            .collect();
        if matched.is_empty() {
            return true;
        }
        if matched.iter().all(|d| {
            matches!(
                d.status,
                DomainStatus::Ok | DomainStatus::NeedsTunnel | DomainStatus::IpBlocked
            )
        }) {
            return true;
        }
        let avg = matched.iter().map(|d| d.domain_score).sum::<f64>() / matched.len() as f64;
        avg >= 0.85 && matched.iter().all(|d| d.domain_score >= 0.65)
    };

    let ggc_ok = eval_group(&|h| {
        h.contains("youtube")
            || h.contains("googlevideo")
            || h.contains("ytimg")
            || h.contains("ggpht")
    });
    let voice_ok = eval_group(&|h| {
        h.contains("stun") || h.contains("gateway.discord.gg") || h == "discord.media"
    });
    let stream_ok = eval_group(&|h| {
        h.starts_with("discord.media:")
            || h.contains("discord.com")
            || h.contains("cdn.discordapp.com")
    });
    let cf_ok = eval_group(&|h| h.contains("cloudflare"));

    (ggc_ok, voice_ok, stream_ok, cf_ok)
}

/// Fetches Ed25519-verified Top-5 strategies for `isp_key` (with global fallback) to warm-start evolution.
pub async fn fetch_hub_warm_start_genomes(
    app_cfg: &AppConfig,
    isp_key: &str,
    audit: &AuditLogger,
) -> Vec<StrategyGenome> {
    let base = resolve_hub_url_with_cfg(None, app_cfg.hub.url.as_deref());
    let (base_isp, _) = zerodpi_core::split_isp_profile_key(isp_key);
    let asn = base_isp.split('_').next().unwrap_or("");
    let target_path = if asn.starts_with("AS") && !asn.eq_ignore_ascii_case("AS00000") {
        format!("/api/top?asn={asn}&limit=5")
    } else {
        "/api/top?limit=5".to_string()
    };
    let url = format!("{base}{target_path}");
    let nonce = generate_nonce_hex();

    let (st, headers, body) = match hub_http_with_options(
        &url,
        "GET",
        None,
        Duration::from_secs(3),
        Some(&nonce),
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            audit.warn("hub_warm", &format!("skip err={err:#}"));
            return Vec::new();
        }
    };
    if st != 200 {
        return Vec::new();
    }
    if let Err(err) = verify_hub_top_headers(&target_path, &nonce, &headers, &body) {
        audit.warn(
            "hub_warm",
            &format!("rejected_untrusted_signature: {err:#}"),
        );
        return Vec::new();
    }
    let Ok(entries) = serde_json::from_slice::<Vec<HubRankedEntry>>(&body) else {
        return Vec::new();
    };
    let mut genomes = Vec::with_capacity(entries.len());
    for e in entries {
        if let Ok(g) = StrategyGenome::from_share_code(&e.share_code) {
            genomes.push(g);
        }
    }
    audit.info(
        "hub_warm",
        &format!("loaded count={} asn={asn}", genomes.len()),
    );
    genomes
}

/// Loads a [`HubProfileLease`] from `path`, returning `None` if absent or unreadable.
pub fn load_profile_lease(path: &Path) -> Option<HubProfileLease> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Atomically persists a [`HubProfileLease`] to `path` via temp-file + rename.
pub fn save_profile_lease(path: &Path, lease: &HubProfileLease) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(lease).context("failed to serialize HubProfileLease")?;
    atomic_write(path, &bytes)
}

/// Returns `true` when `now_unix` has reached or passed `lease.expires_at_unix`.
pub fn is_lease_expired(lease: &HubProfileLease, now_unix: i64) -> bool {
    now_unix >= lease.expires_at_unix
}

/// Fetches Ed25519-verified Hub Top-5 candidates for `isp_key` (tagged `"hub"`) and appends
/// curated offline `builtin_fallback_seeds` (tagged `"builtin-flowseal"`), deduplicated by
/// canonical strategy hash.
pub async fn fetch_hub_recovery_candidates(
    app_cfg: &AppConfig,
    isp_key: &str,
    audit: &AuditLogger,
) -> Vec<(StrategyGenome, String)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for genome in fetch_hub_warm_start_genomes(app_cfg, isp_key, audit).await {
        if seen.insert(genome.canonical_hash()) {
            out.push((genome, "hub".to_string()));
        }
    }

    for genome in builtin_fallback_seeds(&[]) {
        if seen.insert(genome.canonical_hash()) {
            out.push((genome, "builtin-flowseal".to_string()));
        }
    }

    audit.info(
        "hub_recovery",
        &format!("candidates={} isp={isp_key}", out.len()),
    );
    out
}

pub(crate) async fn check_hub_health(app_cfg: &AppConfig) -> Result<String> {
    let base = resolve_hub_url_with_cfg(None, app_cfg.hub.url.as_deref());
    let (st, _, body) = hub_http_with_timeout(
        &format!("{base}/api/health"),
        "GET",
        None,
        Duration::from_secs(3),
    )
    .await?;
    if st != 200 {
        bail!("{base} -> HTTP {st}");
    }
    let val: serde_json::Value = serde_json::from_slice(&body).context("invalid health json")?;
    let ver = val["version"].as_str().unwrap_or("?");
    Ok(format!("{base} (v{ver})"))
}

fn verify_hub_top_headers(
    target_path: &str,
    nonce: &str,
    headers: &str,
    body: &[u8],
) -> Result<()> {
    let pub_hdr = find_header(headers, "X-ZeroDPI-PubKey").unwrap_or(OFFICIAL_HUB_PUBKEY_HEX);
    if !is_trusted_hub_pubkey(pub_hdr) {
        bail!(
            "Hub response rejected: untrusted public key {pub_hdr} (expected official ZeroDPI Hub key)"
        );
    }
    verify_hub_top_with_pubkey(
        target_path,
        nonce,
        headers,
        body,
        chrono::Utc::now().timestamp(),
        pub_hdr,
    )
}

fn verify_hub_top_with_pubkey(
    target_path: &str,
    nonce: &str,
    headers: &str,
    body: &[u8],
    now_unix: i64,
    trusted_pub_hex: &str,
) -> Result<()> {
    if !nonce.is_empty() {
        let sig_v2 = find_header(headers, "X-ZeroDPI-Sig-V2").context(
            "Hub response rejected: X-ZeroDPI-Sig-V2 required when nonce was sent (downgrade blocked)",
        )?;
        let ts_str = find_header(headers, "X-ZeroDPI-Timestamp")
            .context("Hub response rejected: X-ZeroDPI-Timestamp required when nonce was sent")?;
        let ts_unix = ts_str
            .trim()
            .parse::<i64>()
            .context("invalid X-ZeroDPI-Timestamp header")?;
        verify_hub_response_v2(
            "GET",
            target_path,
            ts_unix,
            nonce,
            body,
            sig_v2,
            trusted_pub_hex,
            now_unix,
            MAX_HUB_SIG_SKEW_SECS,
        )
        .map_err(|e| anyhow::anyhow!("Hub V2 signature rejected: {e}"))?;
        return Ok(());
    }

    let sig = find_header(headers, "X-ZeroDPI-Signature")
        .context("Hub response rejected: missing X-ZeroDPI-Signature header")?;
    verify_hub_signature(body, sig, trusted_pub_hex)
        .map_err(|e| anyhow::anyhow!("Hub response rejected: {e}"))?;
    Ok(())
}

async fn hub_http(url: &str, method: &str, body: Option<&[u8]>) -> Result<(u16, String, Vec<u8>)> {
    hub_http_with_timeout(url, method, body, Duration::from_secs(6)).await
}

async fn hub_http_with_timeout(
    url: &str,
    method: &str,
    body: Option<&[u8]>,
    conn_timeout: Duration,
) -> Result<(u16, String, Vec<u8>)> {
    hub_http_with_options(url, method, body, conn_timeout, None).await
}

async fn hub_http_with_options(
    url: &str,
    method: &str,
    body: Option<&[u8]>,
    conn_timeout: Duration,
    nonce: Option<&str>,
) -> Result<(u16, String, Vec<u8>)> {
    http_request_bytes(
        url,
        method,
        body,
        conn_timeout,
        Duration::from_secs(8),
        MAX_HUB_RESPONSE_BYTES,
        nonce,
    )
    .await
}

pub(crate) fn build_tls_connector() -> Result<TlsConnector> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("tls versions")?
        .with_root_certificates(Arc::new(root_store))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

async fn read_http_stream<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    method: &str,
    read_timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if method.eq_ignore_ascii_case("HEAD") {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        loop {
            match timeout(read_timeout, stream.read(&mut chunk))
                .await
                .context("HTTP HEAD read timed out")?
            {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 32 * 1024 {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => break,
                Err(e) => return Err(e).context("HTTP HEAD read failed"),
            }
        }
        return Ok(buf);
    }

    let mut buf = Vec::with_capacity(16 * 1024);
    match timeout(
        read_timeout,
        stream.take((max_bytes + 1) as u64).read_to_end(&mut buf),
    )
    .await
    .context("HTTP read timed out")?
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => {}
        Err(e) => return Err(e).context("HTTP read failed"),
    }
    if buf.len() > max_bytes {
        bail!("HTTP response exceeded {max_bytes} byte limit");
    }
    Ok(buf)
}

pub(crate) async fn http_request_bytes(
    url: &str,
    method: &str,
    body: Option<&[u8]>,
    conn_timeout: Duration,
    read_timeout: Duration,
    max_bytes: usize,
    nonce: Option<&str>,
) -> Result<(u16, String, Vec<u8>)> {
    let (is_https, host, port, path) = parse_http_url(url)?;
    let addr_str = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let is_default_port = (is_https && port == 443) || (!is_https && port == 80);
    let host_header = if host.contains(':') {
        if is_default_port {
            format!("[{host}]")
        } else {
            format!("[{host}]:{port}")
        }
    } else if is_default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let payload_len = body.map_or(0, |b| b.len());
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ZeroDPI/{}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(n) = nonce {
        req.push_str(&format!("X-ZeroDPI-Nonce: {n}\r\n"));
    }
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {payload_len}\r\n"
        ));
    }
    req.push_str("\r\n");

    let tcp = timeout(conn_timeout, TcpStream::connect(&addr_str))
        .await
        .context("connect timed out")?
        .with_context(|| format!("failed to connect to {addr_str}"))?;

    let raw_resp = if is_https {
        let connector = build_tls_connector()?;
        let sni = ServerName::try_from(host.clone()).context("invalid TLS host")?;
        let mut tls = timeout(conn_timeout, connector.connect(sni, tcp))
            .await
            .context("TLS handshake timed out")??;
        tls.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tls.write_all(b).await?;
        }
        read_http_stream(&mut tls, method, read_timeout, max_bytes).await?
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tcp.write_all(b).await?;
        }
        read_http_stream(&mut tcp, method, read_timeout, max_bytes).await?
    };

    parse_http_response(&raw_resp)
}

fn parse_http_response(raw_resp: &[u8]) -> Result<(u16, String, Vec<u8>)> {
    let sep = raw_resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("malformed HTTP response from Hub")?;
    let headers = String::from_utf8_lossy(&raw_resp[..sep]).into_owned();
    let status = headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .context("missing HTTP status code from Hub")?;
    let raw_body = &raw_resp[sep + 4..];
    let is_chunked = find_header(&headers, "Transfer-Encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok((status, headers, body))
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    loop {
        let rest = &raw[pos..];
        let line_end = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .context("malformed chunked response: missing chunk size CRLF")?;
        let size_line = std::str::from_utf8(&rest[..line_end])
            .context("malformed chunked response: non-UTF8 chunk size")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid chunked size '{hex_part}'"))?;
        pos += line_end + 2;
        if chunk_len == 0 {
            break;
        }
        let end = pos
            .checked_add(chunk_len)
            .context("chunked size overflow")?;
        if end + 2 > raw.len() {
            bail!("truncated chunked response body");
        }
        out.extend_from_slice(&raw[pos..end]);
        if &raw[end..end + 2] != b"\r\n" {
            bail!("malformed chunked response: missing CRLF after chunk payload");
        }
        pos = end + 2;
    }
    Ok(out)
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim().trim_matches(['[', ']']);
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
}

pub(crate) fn parse_http_url(url: &str) -> Result<(bool, String, u16, String)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("Hub URL must start with https:// (or http:// for localhost)");
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, rest_after_close)) = after_open.split_once(']') else {
            bail!("invalid bracketed IPv6 authority '{authority}' in Hub URL");
        };
        let port = if rest_after_close.is_empty() {
            default_port
        } else if let Some(p_str) = rest_after_close.strip_prefix(':') {
            p_str.parse::<u16>()?
        } else {
            bail!("invalid port suffix after IPv6 literal in '{authority}'");
        };
        (ipv6_host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>()?),
            None => (authority.to_string(), default_port),
        }
    };
    if !is_https && !is_loopback_host(&host) {
        bail!("refusing plaintext http:// for non-loopback Hub host '{host}'; use https://");
    }
    Ok((is_https, host, port, path))
}

pub(crate) fn find_header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{decode_chunked_body, parse_http_response};

    #[test]
    fn decode_chunked_single_and_multi() {
        let single = b"5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(single).unwrap(), b"hello");

        let multi = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(multi).unwrap(), b"hello world");
    }

    #[test]
    fn decode_chunked_with_extension() {
        let ext = b"5;foo=bar\r\nhello\r\n0;last=1\r\n\r\n";
        assert_eq!(decode_chunked_body(ext).unwrap(), b"hello");
    }

    #[test]
    fn decode_chunked_rejects_truncated_and_invalid() {
        assert!(decode_chunked_body(b"a\r\nshort\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"zzz\r\nhello\r\n0\r\n\r\n").is_err());
        assert!(decode_chunked_body(b"5\r\nhello").is_err());
    }

    #[test]
    fn parse_http_response_handles_content_length_and_chunked() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world";
        let (st, _, body) = parse_http_response(plain).unwrap();
        assert_eq!(st, 200);
        assert_eq!(body, b"hello world");

        let chunked =
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n6\r\n[{\"ok\"\r\n4\r\n:1}]\r\n0\r\n\r\n";
        let (st2, _, body2) = parse_http_response(chunked).unwrap();
        assert_eq!(st2, 200);
        assert_eq!(body2, b"[{\"ok\":1}]");
    }

    #[test]
    fn hub_group_flags_tolerance_and_failures() {
        use super::compute_hub_group_flags;
        use zerodpi_core::{DomainReport, DomainStatus, ScanReport};

        let make_dom = |host: &str, status: DomainStatus, score: f64| DomainReport {
            name: host.to_string(),
            host: host.to_string(),
            weight: 1.0,
            status,
            probes: vec![],
            domain_score: score,
            median_latency_ms: 100,
            throughput_mbps: None,
        };
        let make_rep = |domains: Vec<DomainReport>| ScanReport {
            timestamp: String::new(),
            interface_mode: "system".into(),
            direct_if_index: None,
            fitness: 0.9,
            raw_success_ratio: 0.9,
            latency_penalty: 0.0,
            complexity_penalty: 0.0,
            domains,
            needs_tunnel: vec![],
            invalid_policy: false,
            network_down: false,
            avg_throughput_mbps: None,
            throughput_penalty: 0.0,
            broken_ipv6_detected: false,
            whitelist_suspected: false,
            diagnosis_summary: vec![],
        };

        // 1 slight partial among several OKs in YT GGC passes (>= 0.85 avg and >= 0.65 each),
        // while Voice fails cleanly when stun fails (0.0).
        let rep = make_rep(vec![
            make_dom("www.youtube.com", DomainStatus::Ok, 1.0),
            make_dom("i.ytimg.com", DomainStatus::Ok, 1.0),
            make_dom("redirector.googlevideo.com", DomainStatus::Ok, 1.0),
            make_dom("rr1.googlevideo.com", DomainStatus::PartialBypass, 0.75),
            make_dom("stun.l.google.com:19302", DomainStatus::DpiBlocked, 0.0),
            make_dom("discord.media:2053", DomainStatus::Ok, 1.0),
            make_dom("cdnjs.cloudflare.com", DomainStatus::Ok, 1.0),
        ]);
        let (ggc, voice, stream, cf) = compute_hub_group_flags(&rep);
        assert!(ggc);
        assert!(!voice);
        assert!(stream);
        assert!(cf);
    }

    #[test]
    fn public_probe_host_allowlist_strips_private_domains() {
        use super::is_public_probe_host;
        assert!(is_public_probe_host("www.youtube.com"));
        assert!(is_public_probe_host("rr1---sn-4g5ednsd.googlevideo.com"));
        assert!(is_public_probe_host("discord.media:2053"));
        assert!(is_public_probe_host("cdnjs.cloudflare.com"));
        assert!(!is_public_probe_host("intranet.corp.local"));
        assert!(!is_public_probe_host("my-private-bank.ru"));
        assert!(!is_public_probe_host(""));
    }

    #[test]
    fn hub_url_requires_https_except_loopback_and_v2_missing_sig_rejection() {
        use super::{parse_http_url, verify_hub_top_with_pubkey};

        assert!(parse_http_url("https://zerodpi.space/api/top").is_ok());
        assert!(parse_http_url("http://127.0.0.1:8080/api/top").is_ok());
        assert!(parse_http_url("http://localhost:8080/api/top").is_ok());
        assert_eq!(
            parse_http_url("http://[::1]:8080/api/top").unwrap(),
            (false, "::1".to_string(), 8080, "/api/top".to_string())
        );
        assert!(parse_http_url("http://zerodpi.space/api/top").is_err());

        // Nonce supplied with only V1 signature (V2->V1 downgrade attempt) must be rejected
        assert!(
            verify_hub_top_with_pubkey(
                "/api/top?limit=5",
                "nonce",
                "HTTP/1.1 200 OK\r\nX-ZeroDPI-Signature: deadbeef\r\n",
                b"[]",
                1_700_000_000,
                zerodpi_engine::OFFICIAL_HUB_PUBKEY_HEX,
            )
            .is_err()
        );

        let hdrs_bad_ts =
            "HTTP/1.1 200 OK\r\nX-ZeroDPI-Sig-V2: 00\r\nX-ZeroDPI-Timestamp: not_a_num\r\n";
        assert!(
            verify_hub_top_with_pubkey(
                "/api/top?limit=5",
                "nonce",
                hdrs_bad_ts,
                b"[]",
                1_700_000_000,
                zerodpi_engine::OFFICIAL_HUB_PUBKEY_HEX,
            )
            .is_err()
        );
    }

    #[test]
    fn hub_profile_lease_save_load_and_ttl_boundaries() {
        use super::{
            DEFAULT_HUB_PROFILE_TTL_SECS, HubProfileLease, is_lease_expired, load_profile_lease,
            save_profile_lease,
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("hub_profile_lease.json");
        assert!(load_profile_lease(&path).is_none());

        let lease = HubProfileLease {
            genome_hash: "abcdef1234567890".to_string(),
            genome_name: "Hub Winner".to_string(),
            isp_key: "AS12345_Test".to_string(),
            source: "hub".to_string(),
            applied_at_unix: 1_700_000_000,
            expires_at_unix: 1_700_000_000 + DEFAULT_HUB_PROFILE_TTL_SECS,
            verified_fitness: 0.92,
            previous_backup_ts: Some("20260101_000000".to_string()),
            rolled_back: false,
        };
        save_profile_lease(&path, &lease).unwrap();
        let loaded = load_profile_lease(&path).expect("saved lease should load");
        assert_eq!(loaded, lease);

        assert!(!is_lease_expired(&loaded, loaded.expires_at_unix - 1));
        assert!(is_lease_expired(&loaded, loaded.expires_at_unix));
        assert!(is_lease_expired(&loaded, loaded.expires_at_unix + 1));

        std::fs::write(&path, "{not-valid-json").unwrap();
        assert!(load_profile_lease(&path).is_none());
    }

    #[tokio::test]
    async fn fetch_hub_recovery_candidates_falls_back_offline_when_hub_unreachable() {
        use super::fetch_hub_recovery_candidates;
        use std::collections::HashSet;
        use zerodpi_core::{AppConfig, AuditLogger};

        let dir = tempfile::tempdir().unwrap();
        let audit = AuditLogger::new(dir.path(), "test_hub_recovery").unwrap();
        let mut cfg = AppConfig::default();
        cfg.hub.url = Some("http://127.0.0.1:1".to_string());

        let candidates = fetch_hub_recovery_candidates(&cfg, "AS12345_Test", &audit).await;
        assert!(!candidates.is_empty());
        assert!(
            candidates
                .iter()
                .all(|(_, source)| source == "builtin-flowseal")
        );
        let unique: HashSet<String> = candidates.iter().map(|(g, _)| g.canonical_hash()).collect();
        assert_eq!(unique.len(), candidates.len());
    }
}
