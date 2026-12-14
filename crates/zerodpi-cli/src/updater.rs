//! Hub-first & GitHub-fallback update checker and safe self-updater for ZeroDPI.
//!
//! Update check order:
//! 1. Official ZeroDPI Hub (`GET {hub_base_url}/api/release/latest`) returning `ReleaseManifest`
//! 2. Fallback to lightweight HTTPS `HEAD /Darirok2/ZeroDPI/releases/latest` on `github.com`
//!
//! `self-update --apply` enforces Ed25519 manifest signature signed by a pinned Hub key.
//! With `--github-fallback`, an unsigned manifest is accepted ONLY directly from
//! `https://github.com/Darirok2/ZeroDPI/` (never via third-party mirrors). Third-party mirrors
//! are used purely as byte transport after manifest + SHA-256 verification.
//! verifies SHA-256 of the downloaded payload, pauses the `ZeroDPI` service via `ServicePauseGuard`,
//! swaps the binary atomically with `.bak` rollback if the `--version` smoke check fails,
//! and restarts the service on guard drop.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use zerodpi_core::{AppConfig, AuditLogger};
use zerodpi_engine::hub_auth::{
    OFFICIAL_HUB_PUBKEY_HEX, is_trusted_hub_pubkey, verify_hub_signature,
};
use zerodpi_engine::windivert::sha256_file_hex;

use crate::hub_client::{find_header, http_request_bytes, parse_http_url};
use crate::win::process::is_elevated_admin;
use crate::win::scm::{ZERODPI_SERVICE_NAME, query_service_running};
use crate::win::watchdog::ServicePauseGuard;

pub const DEFAULT_HUB_BASE_URL: &str = "https://zerodpi.space";
pub const RELEASES_LATEST_URL: &str = "https://github.com/Darirok2/ZeroDPI/releases/latest";
pub const GITHUB_MIRROR_PREFIXES: &[&str] = &[
    "https://gh-proxy.com/",
    "https://ghfast.top/",
    "https://ghproxy.net/",
    "https://mirror.ghproxy.com/",
    "https://gh.llkk.cc/",
];
const GITHUB_REPO_RELEASES_BASE: &str = "https://github.com/Darirok2/ZeroDPI/releases";
const GITHUB_HOST: &str = "github.com";
const RELEASES_LATEST_PATH: &str = "/Darirok2/ZeroDPI/releases/latest";
const MAX_MANIFEST_BYTES: usize = 512 * 1024;
const MAX_UPDATE_BINARY_BYTES: usize = 64 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum UpdateStatus {
    UpdateAvailable {
        current: String,
        latest: String,
        release_url: String,
    },
    UpToDate {
        current: String,
        latest: String,
    },
    Failed {
        current: String,
        error: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub version: String,
    pub tag: String,
    pub download_url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256sums_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirror_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_ed25519_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_hex: Option<String>,
    #[serde(default = "default_manifest_source")]
    pub source: String,
}

fn default_manifest_source() -> String {
    "hub".to_string()
}

/// Checks ZeroDPI Hub first and falls back to GitHub Releases for a newer version.
pub async fn check_for_updates(op_timeout: Duration) -> UpdateStatus {
    check_for_updates_with_hub(None, op_timeout).await
}

/// Checks `{hub_base_url}/api/release/latest` first (defaulting to `https://zerodpi.space`),
/// falling back cleanly to GitHub Releases `HEAD /Darirok2/ZeroDPI/releases/latest`.
pub async fn check_for_updates_with_hub(
    hub_base_url: Option<&str>,
    op_timeout: Duration,
) -> UpdateStatus {
    let current = env!("CARGO_PKG_VERSION").to_string();

    if let Ok(manifest) = fetch_hub_release_manifest(hub_base_url, op_timeout).await {
        let clean_latest = normalized_manifest_version(&manifest);
        if is_newer_version(&current, &clean_latest) {
            let release_url = if manifest.download_url.trim().is_empty() {
                RELEASES_LATEST_URL.to_string()
            } else {
                manifest.download_url
            };
            return UpdateStatus::UpdateAvailable {
                current,
                latest: clean_latest,
                release_url,
            };
        }
        return UpdateStatus::UpToDate {
            current,
            latest: clean_latest,
        };
    }

    match fetch_latest_tag(op_timeout).await {
        Ok(latest_raw) => {
            let clean_latest = latest_raw.trim_start_matches(['v', 'V']).to_string();
            if is_newer_version(&current, &clean_latest) {
                UpdateStatus::UpdateAvailable {
                    current,
                    latest: clean_latest,
                    release_url: RELEASES_LATEST_URL.to_string(),
                }
            } else {
                UpdateStatus::UpToDate {
                    current,
                    latest: clean_latest,
                }
            }
        }
        Err(err) => UpdateStatus::Failed {
            current,
            error: format!("{err:#}"),
        },
    }
}

fn resolve_release_hub_base(hub_base_url: Option<&str>) -> &str {
    hub_base_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_HUB_BASE_URL)
        .trim_end_matches('/')
}

fn normalized_manifest_version(manifest: &ReleaseManifest) -> String {
    let raw = if manifest.version.trim().is_empty() {
        manifest.tag.trim()
    } else {
        manifest.version.trim()
    };
    raw.trim_start_matches(['v', 'V']).to_string()
}

pub async fn fetch_hub_release_manifest(
    hub_base_url: Option<&str>,
    op_timeout: Duration,
) -> Result<ReleaseManifest> {
    let base = resolve_release_hub_base(hub_base_url);
    let url = format!("{base}/api/release/latest");
    let (status, _headers, body) =
        http_get_with_redirects(&url, op_timeout, op_timeout, MAX_MANIFEST_BYTES).await?;
    if status != 200 {
        bail!("Hub release endpoint returned HTTP {status}");
    }
    let mut manifest: ReleaseManifest =
        serde_json::from_slice(&body).context("invalid JSON from /api/release/latest")?;
    let ver = normalized_manifest_version(&manifest);
    if parse_semver(&ver).is_none() {
        bail!("invalid release version '{}' in Hub manifest", ver);
    }
    manifest.source = "hub".to_string();
    Ok(manifest)
}

/// Prepends public GitHub proxy mirror prefixes to a `https://github.com/...` URL.
pub fn build_github_mirror_urls(github_url: &str) -> Vec<String> {
    let trimmed = github_url.trim();
    if !trimmed.starts_with("https://github.com/") {
        return Vec::new();
    }
    GITHUB_MIRROR_PREFIXES
        .iter()
        .map(|prefix| format!("{prefix}{trimmed}"))
        .collect()
}

fn push_unique_candidate(out: &mut Vec<(String, String)>, label: &str, url: &str) {
    let trimmed = url.trim();
    if trimmed.is_empty() || parse_http_url(trimmed).is_err() {
        return;
    }
    if !out.iter().any(|(_, existing)| existing == trimmed) {
        out.push((label.to_string(), trimmed.to_string()));
    }
}

/// Builds deduplicated download candidates in fallback priority order:
/// 1. Direct copy hosted on `zerodpi.space` (`server_download_url` / `{hub_base}/downloads/{asset}`)
/// 2. Direct GitHub Releases URL
/// 3. Public GitHub mirror proxies + manifest `mirror_urls`
pub fn build_download_candidates(
    manifest: &ReleaseManifest,
    hub_base_url: Option<&str>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let asset = asset_filename_from_url(&manifest.download_url);
    let tag = manifest.tag.trim();
    let base = resolve_release_hub_base(hub_base_url);

    if let Some(ref srv) = manifest.server_download_url {
        push_unique_candidate(&mut out, "hub-server", srv);
    }
    if !manifest.download_url.starts_with("https://github.com/") {
        push_unique_candidate(&mut out, "hub-server", &manifest.download_url);
    }
    if !asset.is_empty() {
        push_unique_candidate(&mut out, "hub-server", &format!("{base}/downloads/{asset}"));
    }

    let github_url = if manifest.download_url.starts_with("https://github.com/") {
        Some(manifest.download_url.trim().to_string())
    } else if !tag.is_empty() {
        Some(format!(
            "{GITHUB_REPO_RELEASES_BASE}/download/{tag}/{asset}"
        ))
    } else {
        None
    };

    if let Some(ref gh) = github_url {
        push_unique_candidate(&mut out, "github", gh);
        for mirror_url in build_github_mirror_urls(gh) {
            push_unique_candidate(&mut out, "github-mirror", &mirror_url);
        }
    }

    for extra in &manifest.mirror_urls {
        push_unique_candidate(&mut out, "github-mirror", extra);
    }

    out
}

async fn fetch_github_manifest_via_mirrors(op_timeout: Duration) -> Result<ReleaseManifest> {
    let manifest_origin =
        format!("{GITHUB_REPO_RELEASES_BASE}/latest/download/release-manifest.json");
    for url in build_github_mirror_urls(&manifest_origin) {
        if let Ok((200, _, body)) =
            http_get_with_redirects(&url, op_timeout, op_timeout, MAX_MANIFEST_BYTES).await
            && let Ok(mut m) = serde_json::from_slice::<ReleaseManifest>(&body)
            && parse_semver(&normalized_manifest_version(&m)).is_some()
            && verify_manifest_trust(&m, false).unwrap_or(false)
        {
            m.source = "github-mirror".to_string();
            return Ok(m);
        }
    }

    bail!("GitHub and all signed GitHub release mirrors failed")
}

fn verify_manifest_trust(manifest: &ReleaseManifest, allow_github_fallback: bool) -> Result<bool> {
    let has_sig = manifest
        .sig_ed25519_hex
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    if manifest.source == "hub" || has_sig {
        let pubkey = match manifest
            .pubkey_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(pk) => {
                if !is_trusted_hub_pubkey(pk) {
                    bail!("release manifest pubkey_hex '{pk}' is not a pinned official Hub key");
                }
                pk
            }
            None => OFFICIAL_HUB_PUBKEY_HEX,
        };
        verify_release_manifest_signature(manifest, pubkey)?;
        return Ok(true);
    }

    if allow_github_fallback {
        let is_official_github_origin = manifest.source == "github"
            && manifest
                .download_url
                .starts_with("https://github.com/Darirok2/ZeroDPI/")
            && manifest
                .sha256sums_url
                .as_deref()
                .is_none_or(|u| u.starts_with("https://github.com/Darirok2/ZeroDPI/"));
        if is_official_github_origin {
            return Ok(false);
        }
        bail!(
            "refusing unsigned release manifest from untrusted/mirror source '{}' even with --github-fallback",
            manifest.source
        );
    }

    bail!("refusing unsigned release manifest without --github-fallback")
}

async fn fetch_github_release_manifest(op_timeout: Duration) -> Result<ReleaseManifest> {
    let tag = match fetch_latest_tag(op_timeout).await {
        Ok(t) => t,
        Err(direct_err) => {
            if let Ok(m) = fetch_github_manifest_via_mirrors(op_timeout).await
                && !m.version.trim().is_empty()
            {
                return Ok(m);
            }
            return Err(direct_err);
        }
    };
    let version = tag.trim_start_matches(['v', 'V']).to_string();
    if parse_semver(&version).is_none() {
        bail!("invalid GitHub release tag '{tag}'");
    }

    let manifest_url = format!("{GITHUB_REPO_RELEASES_BASE}/download/{tag}/release-manifest.json");
    if let Ok((200, _, body)) =
        http_get_with_redirects(&manifest_url, op_timeout, op_timeout, MAX_MANIFEST_BYTES).await
        && let Ok(mut m) = serde_json::from_slice::<ReleaseManifest>(&body)
    {
        m.source = "github".to_string();
        if m.tag.trim().is_empty() {
            m.tag = tag.clone();
        }
        if m.version.trim().is_empty() {
            m.version = version.clone();
        }
        return Ok(m);
    }

    let sums_url = format!("{GITHUB_REPO_RELEASES_BASE}/download/{tag}/SHA256SUMS.txt");
    let (status, _, body) =
        http_get_with_redirects(&sums_url, op_timeout, op_timeout, MAX_MANIFEST_BYTES).await?;
    if status != 200 {
        bail!("GitHub SHA256SUMS.txt returned HTTP {status}");
    }
    let sums_text = String::from_utf8_lossy(&body);
    let (asset_name, sha256) = if let Some(h) = parse_sha256sums_entry(&sums_text, "zerodpi.exe") {
        ("zerodpi.exe".to_string(), h)
    } else {
        let zip_name = format!("ZeroDPI-{tag}-win64-portable.zip");
        let h = parse_sha256sums_entry(&sums_text, &zip_name)
            .with_context(|| format!("missing zerodpi.exe or {zip_name} in SHA256SUMS.txt"))?;
        (zip_name, h)
    };

    Ok(ReleaseManifest {
        version,
        tag: tag.clone(),
        download_url: format!("{GITHUB_REPO_RELEASES_BASE}/download/{tag}/{asset_name}"),
        sha256,
        sha256sums_url: Some(sums_url),
        server_download_url: None,
        mirror_urls: Vec::new(),
        sig_ed25519_hex: None,
        pubkey_hex: None,
        source: "github".to_string(),
    })
}

async fn fetch_latest_tag(op_timeout: Duration) -> Result<String> {
    let url = format!("https://{GITHUB_HOST}{RELEASES_LATEST_PATH}");
    let (_status, headers, _) =
        http_request_bytes(&url, "HEAD", None, op_timeout, op_timeout, 64 * 1024, None).await?;
    parse_latest_tag_from_headers(&headers)
}

async fn http_get_with_redirects(
    initial_url: &str,
    conn_timeout: Duration,
    read_timeout: Duration,
    max_bytes: usize,
) -> Result<(u16, String, Vec<u8>)> {
    let mut url = initial_url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (status, headers, body) = http_request_bytes(
            &url,
            "GET",
            None,
            conn_timeout,
            read_timeout,
            max_bytes,
            None,
        )
        .await?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = find_header(&headers, "location")
                .context("redirect response missing Location header")?;
            url = resolve_redirect_url(&url, loc)?;
            continue;
        }
        return Ok((status, headers, body));
    }
    bail!("too many HTTP redirects while fetching {initial_url}");
}

fn resolve_redirect_url(current_url: &str, location: &str) -> Result<String> {
    let loc = location.trim();
    if loc.starts_with("https://") || loc.starts_with("http://") {
        let _ = parse_http_url(loc)?;
        return Ok(loc.to_string());
    }
    if loc.starts_with('/') {
        let (is_https, host, port, _) = parse_http_url(current_url)?;
        let scheme = if is_https { "https" } else { "http" };
        let default_port = if is_https { 443 } else { 80 };
        return if port == default_port {
            Ok(format!("{scheme}://{host}{loc}"))
        } else {
            Ok(format!("{scheme}://{host}:{port}{loc}"))
        };
    }
    bail!("unsupported redirect Location '{loc}'");
}

pub fn release_manifest_signing_payload(manifest: &ReleaseManifest) -> String {
    format!(
        "zerodpi-release-v1\n{}\n{}\n{}\n{}",
        manifest.version,
        manifest.tag,
        manifest.sha256.to_ascii_lowercase(),
        manifest.download_url
    )
}

/// Verifies the Ed25519 signature of a `ReleaseManifest` over its canonical payload.
pub fn verify_release_manifest_signature(
    manifest: &ReleaseManifest,
    pubkey_hex: &str,
) -> Result<()> {
    let sig_hex = manifest
        .sig_ed25519_hex
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .context("release manifest is missing Ed25519 signature (sig_ed25519_hex)")?;
    let payload = release_manifest_signing_payload(manifest);
    verify_hub_signature(payload.as_bytes(), sig_hex, pubkey_hex)
        .map_err(|e| anyhow::anyhow!("release manifest signature rejected: {e}"))
}

/// Parses a `SHA256SUMS.txt` line (`<hex>  <filename>` or `<hex> *<filename>`) for `filename`.
pub fn parse_sha256sums_entry(sha256sums_text: &str, filename: &str) -> Option<String> {
    let target_name = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(filename);

    for raw_line in sha256sums_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let hash = parts.next()?.trim();
        let rest = parts.next()?.trim().trim_start_matches('*').trim();
        if !is_valid_sha256_hex(hash) {
            continue;
        }
        let entry_name = rest.rsplit(['/', '\\']).next().unwrap_or(rest);
        if entry_name == target_name {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Verifies that the regular file at `path` matches `expected_hex` (64-hex SHA-256).
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim();
    if !is_valid_sha256_hex(expected) {
        bail!("invalid expected SHA-256 digest '{expected}'");
    }
    let actual = sha256_file_hex(path)?;
    if !actual.eq_ignore_ascii_case(expected) {
        bail!(
            "SHA-256 mismatch for {}: expected {}, got {}",
            path.display(),
            expected.to_ascii_lowercase(),
            actual
        );
    }
    Ok(())
}

fn backup_exe_path(current_exe: &Path) -> PathBuf {
    if current_exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        current_exe.with_extension("exe.bak")
    } else {
        let mut os = current_exe.as_os_str().to_os_string();
        os.push(".bak");
        PathBuf::from(os)
    }
}

/// Atomically swaps `staged_new` into `current_exe`, keeping a `.bak` copy and
/// rolling back cleanly if `smoke_check(current_exe)` fails.
pub fn apply_staged_binary_with_rollback<F>(
    current_exe: &Path,
    staged_new: &Path,
    smoke_check: F,
) -> Result<PathBuf>
where
    F: FnOnce(&Path) -> Result<()>,
{
    if !staged_new.is_file() {
        bail!(
            "staged update binary does not exist: {}",
            staged_new.display()
        );
    }
    if !current_exe.is_file() {
        bail!(
            "current executable does not exist: {}",
            current_exe.display()
        );
    }

    let bak_path = backup_exe_path(current_exe);
    if bak_path.exists() {
        fs::remove_file(&bak_path)
            .with_context(|| format!("failed to remove stale backup {}", bak_path.display()))?;
    }

    fs::rename(current_exe, &bak_path).with_context(|| {
        format!(
            "failed to move current binary {} -> {}",
            current_exe.display(),
            bak_path.display()
        )
    })?;

    if let Err(err) = fs::rename(staged_new, current_exe) {
        let _ = fs::rename(&bak_path, current_exe);
        return Err(err).with_context(|| {
            format!(
                "failed to install staged binary {} -> {}; restored original",
                staged_new.display(),
                current_exe.display()
            )
        });
    }

    if let Err(err) = smoke_check(current_exe) {
        let rollback_staged_err = fs::rename(current_exe, staged_new).err();
        if rollback_staged_err.is_some() {
            let mut failed_os = current_exe.as_os_str().to_os_string();
            failed_os.push(".failed");
            let failed_path = PathBuf::from(failed_os);
            let _ = fs::remove_file(&failed_path);
            let _ = fs::rename(current_exe, &failed_path);
        }
        fs::rename(&bak_path, current_exe).with_context(|| {
            format!(
                "smoke check failed ({err:#}) AND rollback {} -> {} failed",
                bak_path.display(),
                current_exe.display()
            )
        })?;
        return Err(err.context("new binary failed smoke check; rolled back to .bak"));
    }

    Ok(bak_path)
}

#[derive(Serialize)]
struct SelfUpdateJson<'a> {
    status: &'a str,
    current: &'a str,
    latest: &'a str,
    source: &'a str,
    download_url: &'a str,
    sha256: &'a str,
    signature_verified: bool,
    applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup_path: Option<String>,
}

/// Downloads from ordered `(source_label, url)` candidates until one writes a file to `dest_path`
/// whose SHA-256 strictly matches `expected_sha256`. Cleans up invalid partial files before trying
/// the next candidate.
pub async fn download_verified_candidates(
    candidates: &[(String, String)],
    expected_sha256: &str,
    dest_path: &Path,
    conn_timeout: Duration,
    read_timeout: Duration,
    quiet: bool,
    audit: Option<&AuditLogger>,
) -> Result<(String, String)> {
    if candidates.is_empty() {
        bail!("no release download candidates available");
    }

    let mut errors = Vec::new();
    for (idx, (label, url)) in candidates.iter().enumerate() {
        let _ = fs::remove_file(dest_path);
        if !quiet {
            println!(
                "  [{}/{}] Скачивание ({label}): {url}",
                idx + 1,
                candidates.len()
            );
        }
        match http_get_with_redirects(url, conn_timeout, read_timeout, MAX_UPDATE_BINARY_BYTES)
            .await
        {
            Ok((200, _, bytes)) => {
                if let Err(err) = fs::write(dest_path, &bytes) {
                    let msg = format!("{label} ({url}): write error: {err}");
                    if let Some(log) = audit {
                        log.warn("self_update", &msg);
                    }
                    errors.push(msg);
                    continue;
                }
                match verify_file_sha256(dest_path, expected_sha256) {
                    Ok(()) => return Ok((label.clone(), url.clone())),
                    Err(err) => {
                        let _ = fs::remove_file(dest_path);
                        let msg = format!("{label} ({url}): checksum rejected: {err:#}");
                        if let Some(log) = audit {
                            log.warn("self_update", &msg);
                        }
                        errors.push(msg);
                    }
                }
            }
            Ok((status, _, _)) => {
                let msg = format!("{label} ({url}): HTTP {status}");
                if let Some(log) = audit {
                    log.warn("self_update", &msg);
                }
                errors.push(msg);
            }
            Err(err) => {
                let msg = format!("{label} ({url}): {err:#}");
                if let Some(log) = audit {
                    log.warn("self_update", &msg);
                }
                errors.push(msg);
            }
        }
    }

    bail!(
        "all download candidates failed:\n  - {}",
        errors.join("\n  - ")
    )
}

/// Checks for updates (`zerodpi.space` first, GitHub/mirrors fallback when enabled) and
/// optionally downloads, verifies, and applies the update with `.bak` rollback.
pub async fn run_self_update(
    app_cfg: &AppConfig,
    apply: bool,
    allow_github_fallback: bool,
    json: bool,
    audit: &AuditLogger,
) -> Result<()> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let timeout_dur = Duration::from_secs(10);

    let mut manifest = match fetch_hub_release_manifest(app_cfg.hub.url.as_deref(), timeout_dur)
        .await
    {
        Ok(m) => m,
        Err(hub_err) => {
            if !allow_github_fallback {
                bail!(
                    "ZeroDPI Hub release check failed ({hub_err:#}). Pass --github-fallback to fall back to GitHub Releases."
                );
            }
            audit.warn(
                "self_update",
                &format!("hub_manifest_failed_using_github_fallback err={hub_err:#}"),
            );
            fetch_github_release_manifest(timeout_dur)
                .await
                .with_context(|| {
                    format!("both ZeroDPI Hub ({hub_err:#}) and GitHub fallback failed")
                })?
        }
    };

    if manifest.sha256.trim().is_empty()
        && let Some(ref sums_url) = manifest.sha256sums_url
    {
        if manifest.source != "hub" && !sums_url.starts_with("https://github.com/Darirok2/ZeroDPI/")
        {
            bail!("refusing sha256sums_url from non-official origin: {sums_url}");
        }
        let (st, _, body) =
            http_get_with_redirects(sums_url, timeout_dur, timeout_dur, MAX_MANIFEST_BYTES).await?;
        if st == 200 {
            let asset = asset_filename_from_url(&manifest.download_url);
            let txt = String::from_utf8_lossy(&body);
            if let Some(h) = parse_sha256sums_entry(&txt, &asset) {
                manifest.sha256 = h;
            }
        }
    }

    let sig_verified = verify_manifest_trust(&manifest, allow_github_fallback)?;
    if !sig_verified && !json {
        println!(
            "[WARN] Манифест GitHub fallback не содержит Ed25519 подписи Hub — проверка только по SHA-256 с github.com."
        );
    }

    let clean_latest = normalized_manifest_version(&manifest);
    if !is_newer_version(&current, &clean_latest) {
        audit.info(
            "self_update",
            &format!(
                "up_to_date current={current} latest={clean_latest} source={}",
                manifest.source
            ),
        );
        if json {
            let payload = SelfUpdateJson {
                status: "up_to_date",
                current: &current,
                latest: &clean_latest,
                source: &manifest.source,
                download_url: &manifest.download_url,
                sha256: &manifest.sha256,
                signature_verified: sig_verified,
                applied: false,
                backup_path: None,
            };
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "ZeroDPI v{current} актуален (последняя версия v{clean_latest}, источник: {}).",
                manifest.source
            );
        }
        return Ok(());
    }

    let candidates = build_download_candidates(&manifest, app_cfg.hub.url.as_deref());
    let (_, _, _) = (&candidates, &manifest.download_url, clean_latest.as_str());
    if !apply {
        audit.info(
            "self_update",
            &format!(
                "preview current={current} latest={clean_latest} source={} sig={sig_verified} candidates={}",
                manifest.source,
                candidates.len()
            ),
        );
        if json {
            let payload = SelfUpdateJson {
                status: "update_available",
                current: &current,
                latest: &clean_latest,
                source: &manifest.source,
                download_url: &manifest.download_url,
                sha256: &manifest.sha256,
                signature_verified: sig_verified,
                applied: false,
                backup_path: None,
            };
            println!("{}", serde_json::to_string_pretty(&payload)?);
        } else {
            println!(
                "Доступно обновление ZeroDPI: v{current} -> v{clean_latest} (источник: {})",
                manifest.source
            );
            println!("  URL    : {}", manifest.download_url);
            if !candidates.is_empty() {
                println!(
                    "  Зеркала: {} источников (GitHub -> зеркала -> zerodpi.space)",
                    candidates.len()
                );
            }
            println!("  SHA256 : {}", manifest.sha256);
            println!(
                "  Ed25519: {}",
                if sig_verified {
                    "VERIFIED (Hub)"
                } else {
                    "UNSIGNED (GitHub fallback)"
                }
            );
            println!("Для установки выполните: zerodpi self-update --apply");
        }
        return Ok(());
    }

    if !is_valid_sha256_hex(manifest.sha256.trim()) {
        bail!("release manifest is missing a valid 64-hex SHA-256 digest");
    }
    if candidates.is_empty() {
        let _ = parse_http_url(&manifest.download_url)?;
        bail!("no valid HTTP/HTTPS release download URLs found");
    }

    let current_exe = std::env::current_exe().context("resolve current_exe for self-update")?;
    let exe_dir = current_exe
        .parent()
        .context("current_exe has no parent directory")?;

    if query_service_running(ZERODPI_SERVICE_NAME).unwrap_or(false) && !is_elevated_admin() {
        bail!(
            "Служба `{ZERODPI_SERVICE_NAME}` запущена — для перезапуска во время self-update требуются права Администратора."
        );
    }

    let download_tmp = exe_dir.join(format!(
        "zerodpi-update-{}.download.tmp",
        std::process::id()
    ));
    let staged_exe = exe_dir.join(format!("zerodpi-update-{}.staged.exe", std::process::id()));
    let _ = fs::remove_file(&download_tmp);
    let _ = fs::remove_file(&staged_exe);

    if !json {
        println!(
            "Скачивание ZeroDPI v{clean_latest} (кандидатов: {})...",
            candidates.len()
        );
    }
    let (used_source, used_url) = download_verified_candidates(
        &candidates,
        &manifest.sha256,
        &download_tmp,
        Duration::from_secs(12),
        Duration::from_secs(60),
        json,
        Some(audit),
    )
    .await?;
    audit.info(
        "self_update",
        &format!("downloaded source={used_source} url={used_url}"),
    );

    let is_zip = asset_filename_from_url(&used_url)
        .to_ascii_lowercase()
        .ends_with(".zip");
    if is_zip {
        if let Err(err) = extract_exe_from_zip(&download_tmp, &staged_exe) {
            let _ = fs::remove_file(&download_tmp);
            let _ = fs::remove_file(&staged_exe);
            return Err(err);
        }
        let _ = fs::remove_file(&download_tmp);
    } else {
        fs::rename(&download_tmp, &staged_exe).with_context(|| {
            format!(
                "failed to stage downloaded binary {} -> {}",
                download_tmp.display(),
                staged_exe.display()
            )
        })?;
    }

    let pause_guard =
        ServicePauseGuard::pause_active_services(&[ZERODPI_SERVICE_NAME], Some(audit))?;

    let bak_res = apply_staged_binary_with_rollback(&current_exe, &staged_exe, |exe| {
        let out = Command::new(exe)
            .arg("--version")
            .output()
            .with_context(|| format!("failed to execute smoke check {}", exe.display()))?;
        if !out.status.success() {
            bail!("smoke check `--version` exited with {}", out.status);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.to_ascii_lowercase().contains("zerodpi") {
            bail!("smoke check `--version` output unexpected: {stdout}");
        }
        Ok(())
    });

    if bak_res.is_ok() {
        let (pf_root, _) = crate::win::acl::default_service_roots();
        let staged_svc_exe = pf_root.join("zerodpi.exe");
        if staged_svc_exe.is_file() && staged_svc_exe != current_exe {
            let bytes = fs::read(&current_exe).with_context(|| {
                format!("failed to read updated binary {}", current_exe.display())
            })?;
            zerodpi_core::atomic_write(&staged_svc_exe, &bytes).with_context(|| {
                format!(
                    "failed to update installed service binary {} (run as Administrator)",
                    staged_svc_exe.display()
                )
            })?;
            use crate::win::acl::PathAclGuard;
            crate::win::acl::Win32AclGuard
                .apply_admin_only_dacl(&staged_svc_exe, true)
                .with_context(|| {
                    format!(
                        "failed to apply admin-only ACL on service binary {}",
                        staged_svc_exe.display()
                    )
                })?;
        }
    }

    drop(pause_guard);

    let bak_path = match bak_res {
        Ok(b) => b,
        Err(err) => {
            let _ = fs::remove_file(&staged_exe);
            audit.error(
                "self_update",
                &format!("apply_failed_rolled_back err={err:#}"),
            );
            return Err(err);
        }
    };

    audit.info(
        "self_update",
        &format!(
            "updated from={current} to={clean_latest} source={} bak={}",
            manifest.source,
            bak_path.display()
        ),
    );

    if json {
        let payload = SelfUpdateJson {
            status: "updated",
            current: &current,
            latest: &clean_latest,
            source: &manifest.source,
            download_url: &manifest.download_url,
            sha256: &manifest.sha256,
            signature_verified: sig_verified,
            applied: true,
            backup_path: Some(bak_path.display().to_string()),
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "[OK] ZeroDPI обновлён: v{current} -> v{clean_latest} (резервная копия: {})",
            bak_path.display()
        );
    }
    Ok(())
}

fn asset_filename_from_url(url: &str) -> String {
    let without_query = url.split(['?', '#']).next().unwrap_or(url);
    without_query
        .rsplit('/')
        .next()
        .unwrap_or("zerodpi.exe")
        .to_string()
}

fn extract_exe_from_zip(zip_path: &Path, dest_exe: &Path) -> Result<()> {
    let parent = dest_exe
        .parent()
        .context("staged destination has no parent directory")?;
    let extract_dir = parent.join(format!("zerodpi-extract-{}", std::process::id()));
    let _ = fs::remove_dir_all(&extract_dir);
    fs::create_dir_all(&extract_dir)?;

    // PowerShell 5.1 Expand-Archive requires an explicit `.zip` file extension.
    let (zip_for_expand, temp_zip_cleanup): (PathBuf, Option<PathBuf>) = if zip_path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
    {
        (zip_path.to_path_buf(), None)
    } else {
        let tmp_zip = parent.join(format!("zerodpi-extract-{}.zip", std::process::id()));
        fs::copy(zip_path, &tmp_zip).with_context(|| {
            format!(
                "failed to prepare .zip staging copy {} -> {}",
                zip_path.display(),
                tmp_zip.display()
            )
        })?;
        (tmp_zip.clone(), Some(tmp_zip))
    };

    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Expand-Archive -LiteralPath $env:ZDPI_ZIP_PATH -DestinationPath $env:ZDPI_OUT_DIR -Force",
    ])
    .env("ZDPI_ZIP_PATH", &zip_for_expand)
    .env("ZDPI_OUT_DIR", &extract_dir);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }

    let status_res = cmd
        .status()
        .context("failed to run PowerShell Expand-Archive");
    if let Some(tmp_zip) = temp_zip_cleanup {
        let _ = fs::remove_file(tmp_zip);
    }
    let status = status_res?;
    if !status.success() {
        let _ = fs::remove_dir_all(&extract_dir);
        bail!("Expand-Archive failed with status {status}");
    }

    let found = find_file_recursive(&extract_dir, "zerodpi.exe");
    let res = match found {
        Some(src) => fs::copy(&src, dest_exe)
            .map(|_| ())
            .with_context(|| format!("failed to copy extracted {}", src.display())),
        None => Err(anyhow::anyhow!(
            "zerodpi.exe not found inside archive {}",
            zip_path.display()
        )),
    };
    let _ = fs::remove_dir_all(&extract_dir);
    res
}

fn find_file_recursive(dir: &Path, filename_ci: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, filename_ci) {
                return Some(found);
            }
        } else if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(filename_ci))
        {
            return Some(path);
        }
    }
    None
}

pub fn parse_latest_tag_from_headers(raw_headers: &str) -> Result<String> {
    let status = raw_headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .context("missing HTTP status code from GitHub")?;

    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        bail!("unexpected HTTP {status} from GitHub releases/latest");
    }

    let location = find_header(raw_headers, "location")
        .context("missing Location header in GitHub redirect")?;

    extract_tag_from_location(location)
        .with_context(|| format!("could not extract release tag from '{location}'"))
}

pub fn extract_tag_from_location(location: &str) -> Option<String> {
    let after_tag = location.split("/tag/").nth(1)?;
    let raw = after_tag.split(['?', '#', '/']).next().unwrap_or("").trim();
    if raw.is_empty() {
        return None;
    }
    Some(raw.to_string())
}

pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?.trim();
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison() {
        assert_eq!(parse_semver("0.3.6"), Some((0, 3, 6)));
        assert_eq!(parse_semver("v1.2.10"), Some((1, 2, 10)));
        assert_eq!(parse_semver("V0.4.0-rc1"), Some((0, 4, 0)));
        assert_eq!(parse_semver("bad"), None);
        assert_eq!(parse_semver("1.2"), None);

        assert!(is_newer_version("0.3.5", "0.3.6"));
        assert!(is_newer_version("0.3.5", "v0.4.0"));
        assert!(is_newer_version("0.9.9", "1.0.0"));
        assert!(!is_newer_version("0.3.6", "0.3.6"));
        assert!(!is_newer_version("0.3.6", "0.3.5"));
    }

    #[test]
    fn extract_tag_variants() {
        assert_eq!(
            extract_tag_from_location("https://github.com/Darirok2/ZeroDPI/releases/tag/v0.3.6"),
            Some("v0.3.6".to_string())
        );
        assert_eq!(
            extract_tag_from_location("/Darirok2/ZeroDPI/releases/tag/v1.0.0/?foo=1#bar"),
            Some("v1.0.0".to_string())
        );
        assert_eq!(
            extract_tag_from_location("https://github.com/Darirok2/ZeroDPI/releases"),
            None
        );
        assert_eq!(
            extract_tag_from_location("https://github.com/Darirok2/ZeroDPI/releases/tag/"),
            None
        );
    }

    #[test]
    fn parse_redirect_headers() {
        let hdr = "HTTP/1.1 302 Found\r\nServer: GitHub.com\r\nlocation: https://github.com/Darirok2/ZeroDPI/releases/tag/v0.3.7\r\n\r\n";
        assert_eq!(parse_latest_tag_from_headers(hdr).unwrap(), "v0.3.7");

        let ok_hdr = "HTTP/1.1 200 OK\r\n\r\n";
        assert!(parse_latest_tag_from_headers(ok_hdr).is_err());

        let no_loc = "HTTP/1.1 302 Found\r\nServer: GitHub.com\r\n\r\n";
        assert!(parse_latest_tag_from_headers(no_loc).is_err());
    }

    #[test]
    fn parse_sha256sums_and_verify_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("zerodpi.exe");
        fs::write(&file, b"hello-zerodpi-release").unwrap();
        let actual_hex = sha256_file_hex(&file).unwrap();

        let sums = format!(
            "{}  ZeroDPI-v0.5.0-win64-portable.zip\n{} *zerodpi.exe\n",
            "0".repeat(64),
            actual_hex.to_uppercase()
        );
        assert_eq!(
            parse_sha256sums_entry(&sums, "zerodpi.exe"),
            Some(actual_hex.clone())
        );
        assert_eq!(parse_sha256sums_entry(&sums, "missing.exe"), None);

        verify_file_sha256(&file, &actual_hex).unwrap();
        assert!(verify_file_sha256(&file, &"f".repeat(64)).is_err());
        assert!(verify_file_sha256(&file, "short").is_err());
    }

    #[test]
    fn verify_release_manifest_ed25519_signature() {
        const TEST_PUB: &str = "0a052d50c1471ef9c23a8802dc769ada8e06d4246d6c2d3fb20c56884a1c666b";
        const TEST_SIG: &str = "5569190d2a3da2371f5709308e2a7faf18eedd7a64cd540c5443ef52bd9df8e05f189ee9a056397566fb6b1c9d4e741a23bdfad70576c39ad1b61760fb89df0c";

        let manifest = ReleaseManifest {
            version: "0.5.0".to_string(),
            tag: "v0.5.0".to_string(),
            download_url: "https://zerodpi.space/downloads/zerodpi-0.5.0.exe".to_string(),
            sha256: "A".repeat(64),
            sha256sums_url: None,
            server_download_url: None,
            mirror_urls: Vec::new(),
            sig_ed25519_hex: Some(TEST_SIG.to_string()),
            pubkey_hex: Some(TEST_PUB.to_string()),
            source: "hub".to_string(),
        };

        verify_release_manifest_signature(&manifest, TEST_PUB).unwrap();

        let mut tampered = manifest.clone();
        tampered.version = "0.5.1".to_string();
        assert!(verify_release_manifest_signature(&tampered, TEST_PUB).is_err());

        assert!(verify_release_manifest_signature(&manifest, OFFICIAL_HUB_PUBKEY_HEX).is_err());

        let mut unsigned = manifest;
        unsigned.sig_ed25519_hex = None;
        assert!(verify_release_manifest_signature(&unsigned, TEST_PUB).is_err());
    }

    #[test]
    fn apply_staged_binary_success_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let current = dir.path().join("zerodpi.exe");
        let staged = dir.path().join("zerodpi.staged.exe");

        fs::write(&current, b"old-binary-v1").unwrap();
        fs::write(&staged, b"new-binary-v2").unwrap();

        // Failing smoke check must roll back current -> old-binary-v1
        let err = apply_staged_binary_with_rollback(&current, &staged, |p| {
            assert_eq!(fs::read(p).unwrap(), b"new-binary-v2");
            bail!("simulated smoke failure");
        })
        .unwrap_err();
        assert!(err.to_string().contains("rolled back"));
        assert_eq!(fs::read(&current).unwrap(), b"old-binary-v1");
        assert!(staged.is_file());

        // Succeeding smoke check swaps cleanly and leaves .exe.bak
        let bak = apply_staged_binary_with_rollback(&current, &staged, |p| {
            assert_eq!(fs::read(p).unwrap(), b"new-binary-v2");
            Ok(())
        })
        .unwrap();
        assert_eq!(bak, dir.path().join("zerodpi.exe.bak"));
        assert_eq!(fs::read(&current).unwrap(), b"new-binary-v2");
        assert_eq!(fs::read(&bak).unwrap(), b"old-binary-v1");
        assert!(!staged.exists());
    }

    #[test]
    fn build_github_mirror_urls_and_download_candidates_order_and_dedup() {
        let gh_url = "https://github.com/Darirok2/ZeroDPI/releases/download/v0.5.0/zerodpi.exe";
        let mirrors = build_github_mirror_urls(gh_url);
        assert_eq!(mirrors.len(), GITHUB_MIRROR_PREFIXES.len());
        assert_eq!(
            mirrors[0],
            format!("{}{}", GITHUB_MIRROR_PREFIXES[0], gh_url)
        );
        assert!(build_github_mirror_urls("https://zerodpi.space/downloads/zerodpi.exe").is_empty());

        let manifest = ReleaseManifest {
            version: "0.5.0".to_string(),
            tag: "v0.5.0".to_string(),
            download_url: gh_url.to_string(),
            sha256: "a".repeat(64),
            sha256sums_url: None,
            server_download_url: Some("https://zerodpi.space/downloads/zerodpi.exe".to_string()),
            mirror_urls: vec![mirrors[0].clone()],
            sig_ed25519_hex: None,
            pubkey_hex: None,
            source: "hub".to_string(),
        };
        let candidates = build_download_candidates(&manifest, Some("https://zerodpi.space"));
        assert_eq!(
            candidates[0],
            (
                "hub-server".to_string(),
                "https://zerodpi.space/downloads/zerodpi.exe".to_string()
            )
        );
        assert_eq!(candidates[1], ("github".to_string(), gh_url.to_string()));
        for i in 0..GITHUB_MIRROR_PREFIXES.len() {
            assert_eq!(candidates[2 + i].0, "github-mirror");
            assert_eq!(candidates[2 + i].1, mirrors[i]);
        }
        // Duplicates across manifest.mirror_urls and server_download_url must be removed
        assert_eq!(candidates.len(), 1 + 1 + GITHUB_MIRROR_PREFIXES.len());
    }

    #[test]
    fn extract_exe_from_zip_handles_tmp_extension_and_nested_exe() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        fs::create_dir_all(src_dir.join("nested")).unwrap();
        fs::write(src_dir.join("nested").join("zerodpi.exe"), b"MZ-dummy-exe").unwrap();

        let archive_zip = dir.path().join("pack.zip");
        let tmp_archive = dir.path().join("zerodpi-update-test.download.tmp");
        let status = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Compress-Archive -Path $env:ZDPI_SRC -DestinationPath $env:ZDPI_DST -Force",
            ])
            .env("ZDPI_SRC", src_dir.join("*"))
            .env("ZDPI_DST", &archive_zip)
            .status()
            .unwrap();
        assert!(status.success());
        fs::rename(&archive_zip, &tmp_archive).unwrap();

        let out_exe = dir.path().join("zerodpi-update-test.staged.exe");
        extract_exe_from_zip(&tmp_archive, &out_exe).unwrap();
        assert_eq!(fs::read(&out_exe).unwrap(), b"MZ-dummy-exe");
    }

    #[tokio::test]
    async fn download_verified_candidates_retries_http_error_and_tamper_to_succeed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let dir = tempfile::tempdir().unwrap();
        let good_payload = b"MZ-verified-zerodpi-binary";
        let good_src = dir.path().join("expected.bin");
        fs::write(&good_src, good_payload).unwrap();
        let expected_sha = sha256_file_hex(&good_src).unwrap();

        let l_err = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_err = l_err.local_addr().unwrap();
        let l_tamper = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_tamper = l_tamper.local_addr().unwrap();
        let l_ok = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_ok = l_ok.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((mut s, _)) = l_err.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = s.read(&mut req_buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbad")
                    .await;
                let _ = s.shutdown().await;
            }
        });
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l_tamper.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = s.read(&mut req_buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nTAMPERED!!")
                    .await;
                let _ = s.shutdown().await;
            }
        });
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l_ok.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = s.read(&mut req_buf).await;
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    good_payload.len()
                );
                let _ = s.write_all(hdr.as_bytes()).await;
                let _ = s.write_all(good_payload).await;
                let _ = s.shutdown().await;
            }
        });

        let dest = dir.path().join("downloaded.exe");
        let candidates = vec![
            (
                "github".to_string(),
                format!("http://{addr_err}/zerodpi.exe"),
            ),
            (
                "github-mirror".to_string(),
                format!("http://{addr_tamper}/zerodpi.exe"),
            ),
            (
                "hub-server".to_string(),
                format!("http://{addr_ok}/downloads/zerodpi.exe"),
            ),
        ];

        let (label, url) = download_verified_candidates(
            &candidates,
            &expected_sha,
            &dest,
            Duration::from_secs(2),
            Duration::from_secs(2),
            true,
            None,
        )
        .await
        .unwrap();

        assert_eq!(label, "hub-server");
        assert!(url.contains(&addr_ok.to_string()));
        assert_eq!(fs::read(&dest).unwrap(), good_payload);
    }

    #[test]
    fn rejects_unsigned_github_mirror_even_with_github_fallback() {
        let mirror_unsigned = ReleaseManifest {
            version: "0.5.0".to_string(),
            tag: "v0.5.0".to_string(),
            download_url:
                "https://github.com/Darirok2/ZeroDPI/releases/download/v0.5.0/zerodpi.exe"
                    .to_string(),
            sha256: "a".repeat(64),
            sha256sums_url: Some(
                "https://github.com/Darirok2/ZeroDPI/releases/latest/download/SHA256SUMS.txt"
                    .to_string(),
            ),
            server_download_url: None,
            mirror_urls: Vec::new(),
            sig_ed25519_hex: None,
            pubkey_hex: None,
            source: "github-mirror".to_string(),
        };
        assert!(verify_manifest_trust(&mirror_unsigned, true).is_err());

        let direct_unsigned = ReleaseManifest {
            source: "github".to_string(),
            ..mirror_unsigned.clone()
        };
        assert!(verify_manifest_trust(&direct_unsigned, false).is_err());
        assert!(!verify_manifest_trust(&direct_unsigned, true).unwrap());

        let evil_origin_unsigned = ReleaseManifest {
            download_url: "https://evil.example/zerodpi.exe".to_string(),
            ..direct_unsigned
        };
        assert!(verify_manifest_trust(&evil_origin_unsigned, true).is_err());
    }
}
