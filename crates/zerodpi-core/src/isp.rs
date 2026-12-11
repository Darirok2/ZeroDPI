//! Lightweight ISP/ASN cache key detector.
//!
//! Resolves only the ASN/org tag (e.g. `AS12345_Example_ISP`) for SQLite cache scoping
//! and never stores or logs the user's raw IP address.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::config::{IspLookupMode, StorageConfig};
use crate::probe::net::{connect_tcp, resolve_first_addr};

#[derive(Deserialize)]
struct IpInfoOrgOnly {
    #[serde(default)]
    org: String,
}

pub fn sanitize_isp_key(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "unknown-isp".to_string()
    } else {
        trimmed.chars().take(48).collect()
    }
}

pub async fn detect_isp_key_for_config(
    storage: &StorageConfig,
    override_tag: Option<&str>,
) -> String {
    if let Some(tag) = override_tag {
        return sanitize_isp_key(tag);
    }
    if storage.offline_asn || storage.isp_lookup == IspLookupMode::Manual {
        return match storage.manual_isp_tag.as_deref() {
            Some(t) if !t.trim().is_empty() => sanitize_isp_key(t),
            _ if storage.offline_asn => "offline-local".to_string(),
            _ => "manual-isp".to_string(),
        };
    }
    detect_isp_key(false, None).await
}

pub async fn detect_isp_key(offline: bool, override_tag: Option<&str>) -> String {
    if let Some(tag) = override_tag {
        return sanitize_isp_key(tag);
    }
    if offline {
        return "offline-local".to_string();
    }

    match fetch_asn_org_from_ipinfo().await {
        Some(org) => sanitize_isp_key(&org),
        None => "unknown-isp".to_string(),
    }
}

async fn fetch_asn_org_from_ipinfo() -> Option<String> {
    let total_tmo = Duration::from_millis(2500);
    let addr = resolve_first_addr("ipinfo.io", 443, total_tmo, true)
        .await
        .ok()?;
    let tcp = connect_tcp(addr, total_tmo, None).await.ok()?;

    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .ok()?
        .with_root_certificates(Arc::new(roots))
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    let sni = ServerName::try_from("ipinfo.io".to_string()).ok()?;
    let mut tls = timeout(
        total_tmo,
        TlsConnector::from(Arc::new(tls_cfg)).connect(sni, tcp),
    )
    .await
    .ok()?
    .ok()?;

    let req = b"GET /json HTTP/1.1\r\nHost: ipinfo.io\r\nUser-Agent: ZeroDPI/0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    timeout(total_tmo, tls.write_all(req)).await.ok()?.ok()?;

    let mut buf = Vec::with_capacity(2048);
    let _ = timeout(total_tmo, tls.read_to_end(&mut buf)).await;
    let body_pos = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let body = &buf[body_pos + 4..];
    let parsed: IpInfoOrgOnly = serde_json::from_slice(body).ok()?;
    if parsed.org.is_empty() {
        None
    } else {
        Some(parsed.org)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_manual_isp_lookup_never_hits_network() {
        let cfg = StorageConfig {
            isp_lookup: IspLookupMode::Manual,
            manual_isp_tag: Some("AS64512 Home/Net!".to_string()),
            ..Default::default()
        };
        let key = detect_isp_key_for_config(&cfg, None).await;
        assert_eq!(key, "AS64512_Home_Net");
    }
}
