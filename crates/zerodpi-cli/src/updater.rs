//! Read-only GitHub Releases update checker for ZeroDPI.
//!
//! Uses a lightweight HTTPS `HEAD` request to `/Darirok2/ZeroDPI/releases/latest`
//! and reads the `Location:` redirect header without calling rate-limited GitHub APIs
//! and without downloading or executing any files automatically.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

pub const RELEASES_LATEST_URL: &str = "https://github.com/Darirok2/ZeroDPI/releases/latest";
const GITHUB_HOST: &str = "github.com";
const RELEASES_LATEST_PATH: &str = "/Darirok2/ZeroDPI/releases/latest";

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

/// Checks GitHub Releases for a newer version of ZeroDPI within `op_timeout`.
pub async fn check_for_updates(op_timeout: Duration) -> UpdateStatus {
    let current = env!("CARGO_PKG_VERSION").to_string();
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

async fn fetch_latest_tag(op_timeout: Duration) -> Result<String> {
    let addr = format!("{GITHUB_HOST}:443");
    let req = format!(
        "HEAD {RELEASES_LATEST_PATH} HTTP/1.1\r\nHost: {GITHUB_HOST}\r\nUser-Agent: ZeroDPI/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );

    let tcp = timeout(op_timeout, TcpStream::connect(&addr))
        .await
        .context("update check connect timed out")?
        .context("failed to connect to github.com")?;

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
    let sni = ServerName::try_from(GITHUB_HOST.to_string()).context("invalid github TLS host")?;

    let mut tls = timeout(op_timeout, connector.connect(sni, tcp))
        .await
        .context("update check TLS handshake timed out")??;
    tls.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    loop {
        match timeout(op_timeout, tls.read(&mut chunk))
            .await
            .context("update check read timed out")?
        {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= 16 * 1024 {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => break,
            Err(e) => return Err(e).context("update check TLS read failed"),
        }
    }

    let raw_headers = String::from_utf8_lossy(&buf);
    parse_latest_tag_from_headers(&raw_headers)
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

    let location = raw_headers
        .lines()
        .skip(1)
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("location") {
                Some(v.trim())
            } else {
                None
            }
        })
        .context("missing Location header in GitHub redirect")?;

    extract_tag_from_location(location)
        .with_context(|| format!("could not extract release tag from '{location}'"))
}

pub fn extract_tag_from_location(location: &str) -> Option<String> {
    let after_tag = location.split("/tag/").nth(1)?;
    let raw = after_tag
        .split(['?', '#', '/'])
        .next()
        .unwrap_or("")
        .trim();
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
    use super::{extract_tag_from_location, is_newer_version, parse_latest_tag_from_headers, parse_semver};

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
}
