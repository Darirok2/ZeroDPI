//! Opt-in client for the official Ed25519-signed ZeroDPI Hub.
//!
//! Never contacts any remote server unless the user explicitly invokes `zerodpi hub ...`.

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
use zerodpi_core::{AppConfig, AuditLogger, CacheStore, detect_isp_key};
use zerodpi_engine::{
    OFFICIAL_HUB_PUBKEY_HEX, StrategyGenome, solve_pow_nonce, verify_hub_signature,
};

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

pub fn resolve_hub_url(override_url: Option<&str>) -> String {
    if let Some(u) = override_url
        && !u.trim().is_empty()
    {
        return u.trim().trim_end_matches('/').to_string();
    }
    let mut candidates = vec![Path::new("hub.txt").to_path_buf()];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("hub.txt"));
    }
    for p in candidates {
        if let Ok(raw) = fs::read_to_string(&p) {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if t.starts_with("http://") || t.starts_with("https://") {
                    return t.trim_end_matches('/').to_string();
                }
            }
        }
    }
    "http://127.0.0.1:8080".to_string()
}

pub async fn run_hub_top(
    app_cfg: &AppConfig,
    asn_override: Option<&str>,
    hub_url_opt: Option<&str>,
    import_rank: Option<usize>,
    db_path: &Path,
    audit: &AuditLogger,
) -> Result<()> {
    let base = resolve_hub_url(hub_url_opt);
    let asn = match asn_override {
        Some(a) => a.trim().to_string(),
        None => {
            let isp_key = detect_isp_key(app_cfg.storage.offline_asn, None).await;
            isp_key.split('_').next().unwrap_or(&isp_key).to_string()
        }
    };

    let endpoint = if asn.starts_with("AS") && !asn.eq_ignore_ascii_case("AS00000") {
        format!("{base}/api/top?asn={asn}&limit=5")
    } else {
        format!("{base}/api/top?limit=5")
    };

    let (status, headers, body) = hub_http(&endpoint, "GET", None).await?;
    if status != 200 {
        bail!(
            "Hub returned HTTP {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    let sig = find_header(&headers, "X-ZeroDPI-Signature")
        .context("Hub response rejected: missing X-ZeroDPI-Signature header")?;
    let pub_hdr = find_header(&headers, "X-ZeroDPI-PubKey").unwrap_or(OFFICIAL_HUB_PUBKEY_HEX);
    if !pub_hdr.eq_ignore_ascii_case(OFFICIAL_HUB_PUBKEY_HEX) {
        bail!("Hub response rejected: untrusted public key {pub_hdr} (expected official ZeroDPI Hub key)");
    }
    verify_hub_signature(&body, sig, OFFICIAL_HUB_PUBKEY_HEX)
        .map_err(|e| anyhow::anyhow!("Hub response rejected: {e}"))?;

    let entries: Vec<HubRankedEntry> =
        serde_json::from_slice(&body).context("invalid JSON from /api/top")?;

    println!("ZeroDPI Hub: {base} | Signature: Ed25519 VERIFIED | Filter: {asn}");
    if entries.is_empty() {
        println!("No strategies found for {asn} yet. Try omitting --asn or submit yours with `zerodpi hub submit`.");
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
        audit.info("hub_top", &format!("imported rank={rank_idx} hash={hash12}"));
        println!("\nImported #{} '{}' ({hash12}) into {}", rank_idx, genome.name, db_path.display());
        println!("Apply with: zerodpi apply {hash12} --apply");
    } else {
        audit.info("hub_top", &format!("fetched count={} asn={asn}", entries.len()));
    }

    Ok(())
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
    let base = resolve_hub_url(hub_url_opt);
    let share_code = genome
        .to_share_code()
        .map_err(|e| anyhow::anyhow!("share encode failed: {e}"))?;

    let detected = detect_isp_key(app_cfg.storage.offline_asn, None).await;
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
    let nonce = solve_pow_nonce(&ch.challenge, ch.difficulty_bits);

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
    let (st_sub, _, sub_body) = hub_http(&format!("{base}/api/submit"), "POST", Some(&body_bytes)).await?;
    if st_sub != 201 {
        bail!(
            "Hub submit failed (HTTP {st_sub}): {}",
            String::from_utf8_lossy(&sub_body)
        );
    }
    let hash12: String = genome.canonical_hash().chars().take(12).collect();
    audit.info("hub_submit", &format!("submitted hash={hash12} asn={asn}"));
    println!("Submitted '{}' ({hash12}) for {asn} ({isp_name}) to {base}.", genome.name);
    Ok(())
}

async fn hub_http(
    url: &str,
    method: &str,
    body: Option<&[u8]>,
) -> Result<(u16, String, Vec<u8>)> {
    let (is_https, host, port, path) = parse_http_url(url)?;
    let addr_str = format!("{host}:{port}");
    let payload_len = body.map_or(0, |b| b.len());
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZeroDPI/{}\r\nConnection: close\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if body.is_some() {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {payload_len}\r\n"
        ));
    }
    req.push_str("\r\n");

    let tcp = timeout(Duration::from_secs(6), TcpStream::connect(&addr_str))
        .await
        .context("connect to Hub timed out")?
        .with_context(|| format!("failed to connect to Hub {addr_str}"))?;

    let raw_resp = if is_https {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("tls versions")?
            .with_root_certificates(Arc::new(root_store))
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cfg));
        let sni = ServerName::try_from(host.clone()).context("invalid Hub TLS host")?;
        let mut tls = timeout(Duration::from_secs(6), connector.connect(sni, tcp))
            .await
            .context("Hub TLS handshake timed out")??;
        tls.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tls.write_all(b).await?;
        }
        let mut buf = Vec::with_capacity(16 * 1024);
        timeout(Duration::from_secs(8), tls.read_to_end(&mut buf))
            .await
            .context("Hub TLS read timed out")??;
        buf
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tcp.write_all(b).await?;
        }
        let mut buf = Vec::with_capacity(16 * 1024);
        timeout(Duration::from_secs(8), tcp.read_to_end(&mut buf))
            .await
            .context("Hub HTTP read timed out")??;
        buf
    };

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
    Ok((status, headers, raw_resp[sep + 4..].to_vec()))
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String)> {
    let (is_https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        bail!("Hub URL must start with http:// or https://");
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') => (h.to_string(), p.parse::<u16>()?),
        _ => (authority.to_string(), if is_https { 443 } else { 80 }),
    };
    Ok((is_https, host, port, path))
}

fn find_header<'a>(headers: &'a str, name: &str) -> Option<&'a str> {
    for line in headers.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim());
        }
    }
    None
}
