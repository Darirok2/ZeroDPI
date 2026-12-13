//! Lightweight ISP/ASN cache key detector.
//!
//! Resolves only the ASN/org tag (e.g. `AS12345_Example_ISP`) for SQLite cache scoping
//! and never stores or logs the user's raw IP address.

use std::fmt;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::config::{IspLookupMode, StorageConfig};
use crate::probe::net::{connect_tcp, resolve_first_addr};

const ISP_CACHE_TTL: Duration = Duration::from_secs(600);
const MAX_ASN_HTTP_BYTES: usize = 64 * 1024;
static ISP_CACHE: OnceLock<Mutex<Option<(Instant, String)>>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetProfileKind {
    HomeEthernet,
    HomeWifi,
    MobileTether,
    Cellular,
    VpnTunnel,
    Unknown,
}

impl NetProfileKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HomeEthernet => "home_ethernet",
            Self::HomeWifi => "home_wifi",
            Self::MobileTether => "mobile_tether",
            Self::Cellular => "cellular",
            Self::VpnTunnel => "vpn_tunnel",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "home_ethernet" => Self::HomeEthernet,
            "home_wifi" => Self::HomeWifi,
            "mobile_tether" => Self::MobileTether,
            "cellular" => Self::Cellular,
            "vpn_tunnel" => Self::VpnTunnel,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for NetProfileKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn contains_token(haystack: &str, token: &str) -> bool {
    let bytes = haystack.as_bytes();
    for (idx, _) in haystack.match_indices(token) {
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_idx = idx + token.len();
        let after_ok = after_idx == bytes.len() || !bytes[after_idx].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

fn contains_any_token(haystack: &str, tokens: &[&str]) -> bool {
    tokens.iter().any(|token| contains_token(haystack, token))
}

fn is_vm_or_loopback_adapter(combined: &str) -> bool {
    contains_any(
        combined,
        &["virtualbox", "vbox", "hyper-v", "vmware", "wsl", "loopback"],
    )
}

/// Classifies a Windows network adapter into a stable [`NetProfileKind`] from its
/// NDIS interface type (`if_type`), friendly alias (`name`), and adapter description.
pub fn classify_adapter_profile(if_type: u32, name: &str, description: &str) -> NetProfileKind {
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_TUNNEL: u32 = 131;
    const IF_TYPE_WWANPP: u32 = 243;
    const IF_TYPE_WWANPP2: u32 = 244;

    let combined = format!(
        "{} {}",
        name.trim().to_ascii_lowercase(),
        description.trim().to_ascii_lowercase()
    );

    if contains_any(
        &combined,
        &[
            "rndis",
            "tether",
            "hotspot",
            "iphone",
            "ipad",
            "apple mobile",
            "android",
            "usbncm",
            "internet sharing",
            "usb ethernet",
            "gadget",
        ],
    ) || contains_any_token(&combined, &["ncm"])
    {
        return NetProfileKind::MobileTether;
    }

    if if_type == IF_TYPE_WWANPP
        || if_type == IF_TYPE_WWANPP2
        || contains_any(
            &combined,
            &["wwan", "mobile broadband", "cellular", "wcdma", "hspa"],
        )
        || contains_any_token(&combined, &["mbb", "lte", "4g", "5g", "gsm", "cdma"])
    {
        return NetProfileKind::Cellular;
    }

    let is_vm = is_vm_or_loopback_adapter(&combined);
    if contains_any(
        &combined,
        &[
            "wireguard",
            "wintun",
            "openvpn",
            "zerotier",
            "tailscale",
            "happ",
            "radmin",
            "hamachi",
            "nordlynx",
            "protonvpn",
            "amnezia",
            "sing-box",
            "mihomo",
            "nekobox",
            "tun2socks",
            "tap-windows",
            "wintap",
            "tunnel",
            "utun",
        ],
    ) || contains_any_token(&combined, &["vpn", "tap", "tun"])
        || ((if_type == IF_TYPE_PROP_VIRTUAL || if_type == IF_TYPE_TUNNEL) && !is_vm)
    {
        return NetProfileKind::VpnTunnel;
    }

    if if_type == IF_TYPE_IEEE80211
        || contains_any(
            &combined,
            &[
                "wi-fi", "wifi", "wlan", "wireless", "802.11", "ax200", "ax201", "ax210", "ax211",
                "be200",
            ],
        )
    {
        return NetProfileKind::HomeWifi;
    }

    if if_type == IF_TYPE_ETHERNET_CSMACD
        || (!is_vm
            && (contains_any(
                &combined,
                &["ethernet", "realtek", "intel", "gigabit", "pci"],
            ) || contains_any_token(&combined, &["gbe"])))
    {
        return NetProfileKind::HomeEthernet;
    }

    NetProfileKind::Unknown
}

/// Splits a composite `(asn, net_profile)` cache key (`"as12345#mobile_tether"`) into
/// its base ISP key and parsed [`NetProfileKind`], if present.
pub fn split_isp_profile_key(composite_key: &str) -> (&str, Option<NetProfileKind>) {
    let trimmed = composite_key.trim();
    match trimmed.split_once('#') {
        Some((base, suffix)) if !suffix.trim().is_empty() => {
            (base.trim(), Some(NetProfileKind::from_str_lossy(suffix)))
        }
        Some((base, _)) => (base.trim(), None),
        None => (trimmed, None),
    }
}

/// Composes a sanitized composite cache key `"{sanitized_base}#{profile}"`.
/// Calling this on an already-composed key strips any prior `#...` suffix first.
pub fn compose_isp_profile_key(base_isp_key: &str, profile: NetProfileKind) -> String {
    let (base, _) = split_isp_profile_key(base_isp_key);
    let sanitized_base = sanitize_isp_key(base);
    format!("{sanitized_base}#{}", profile.as_str())
}

/// Clears the in-process cached ASN/ISP lookup so the next lookup reflects any network change.
pub fn invalidate_isp_cache() {
    let lock = ISP_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = None;
    }
}

#[derive(Deserialize)]
struct IpInfoOrgOnly {
    #[serde(default)]
    org: String,
}

#[derive(Deserialize)]
struct IpWhoResp {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    connection: IpWhoConn,
}

#[derive(Default, Deserialize)]
struct IpWhoConn {
    #[serde(default)]
    asn: u32,
    #[serde(default)]
    org: String,
    #[serde(default)]
    isp: String,
}

#[derive(Deserialize)]
struct HubAsnResp {
    #[serde(default)]
    asn: String,
    #[serde(default)]
    isp_name: String,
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

    if let Some(cached) = get_cached_isp_key() {
        return cached;
    }

    let resolved = if let Some(body) =
        fetch_https_json("ipinfo.io", "/json", Duration::from_millis(2200)).await
        && let Some(org) = parse_ipinfo_org(&body)
    {
        Some(org)
    } else if let Some(body) = fetch_https_json(
        "ipwho.is",
        "/?fields=success,connection",
        Duration::from_millis(2500),
    )
    .await
        && let Some(org) = parse_ipwho_org(&body)
    {
        Some(org)
    } else if let Some(body) =
        fetch_https_json("zerodpi.space", "/api/asn", Duration::from_millis(2500)).await
        && let Some(org) = parse_hub_asn_org(&body)
    {
        Some(org)
    } else {
        None
    };

    match resolved {
        Some(org) => {
            let key = sanitize_isp_key(&org);
            if key != "unknown-isp" {
                store_cached_isp_key(&key);
            }
            key
        }
        None => "unknown-isp".to_string(),
    }
}

fn get_cached_isp_key() -> Option<String> {
    let lock = ISP_CACHE.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().ok()?;
    if let Some((ts, ref key)) = *guard {
        if ts.elapsed() < ISP_CACHE_TTL {
            return Some(key.clone());
        }
        *guard = None;
    }
    None
}

fn store_cached_isp_key(key: &str) {
    let lock = ISP_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some((Instant::now(), key.to_string()));
    }
}

pub(crate) fn parse_ipinfo_org(body: &[u8]) -> Option<String> {
    let parsed: IpInfoOrgOnly = serde_json::from_slice(body).ok()?;
    let trimmed = parsed.org.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub(crate) fn parse_ipwho_org(body: &[u8]) -> Option<String> {
    let parsed: IpWhoResp = serde_json::from_slice(body).ok()?;
    if !parsed.success || parsed.connection.asn == 0 {
        return None;
    }
    let org = parsed.connection.org.trim();
    let isp = parsed.connection.isp.trim();
    let name = if !org.is_empty() { org } else { isp };
    if name.is_empty() {
        Some(format!("AS{}", parsed.connection.asn))
    } else {
        Some(format!("AS{} {}", parsed.connection.asn, name))
    }
}

pub(crate) fn parse_hub_asn_org(body: &[u8]) -> Option<String> {
    let parsed: HubAsnResp = serde_json::from_slice(body).ok()?;
    let asn = parsed.asn.trim();
    let isp = parsed.isp_name.trim();
    if asn.is_empty()
        || asn.eq_ignore_ascii_case("AS00000")
        || isp.eq_ignore_ascii_case("unknown-isp")
    {
        return None;
    }
    if isp.is_empty() {
        Some(asn.to_string())
    } else {
        Some(format!("{asn} {isp}"))
    }
}

pub(crate) fn decode_http_response_body(raw: &[u8]) -> Option<Vec<u8>> {
    let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hdr_str = std::str::from_utf8(&raw[..hdr_end]).ok()?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next()?;
    if !status_line.starts_with("HTTP/1.") {
        return None;
    }
    let status_code = status_line.split_whitespace().nth(1)?;
    if status_code != "200" {
        return None;
    }

    let is_chunked = lines.any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });

    let body = &raw[hdr_end + 4..];
    if !is_chunked {
        return Some(body.to_vec());
    }

    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        let rel_crlf = body[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line_end = pos + rel_crlf;
        let size_str = std::str::from_utf8(&body[pos..line_end]).ok()?;
        let hex_part = size_str.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        pos = line_end + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        if pos.checked_add(chunk_len + 2)? > body.len()
            || out.len().saturating_add(chunk_len) > MAX_ASN_HTTP_BYTES
        {
            return None;
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    None
}

async fn fetch_https_json(host: &str, path: &str, total_tmo: Duration) -> Option<Vec<u8>> {
    let addr = resolve_first_addr(host, 443, total_tmo, true).await.ok()?;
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

    let sni = ServerName::try_from(host.to_string()).ok()?;
    let mut tls = timeout(
        total_tmo,
        TlsConnector::from(Arc::new(tls_cfg)).connect(sni, tcp),
    )
    .await
    .ok()?
    .ok()?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZeroDPI/{}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        env!("CARGO_PKG_VERSION")
    );
    timeout(total_tmo, tls.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;

    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let _ = timeout(total_tmo, async {
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(MAX_ASN_HTTP_BYTES.saturating_sub(buf.len()));
                    buf.extend_from_slice(&chunk[..take]);
                    if buf.len() >= MAX_ASN_HTTP_BYTES {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
    .await;

    decode_http_response_body(&buf)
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

    #[test]
    fn test_decode_http_response_plain_and_chunked() {
        let plain =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"asn\":\"AS12345\"}";
        assert_eq!(
            decode_http_response_body(plain).as_deref(),
            Some(b"{\"asn\":\"AS12345\"}".as_slice())
        );

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7;ext=1\r\n{\"asn\":\r\na\r\n\"AS12345\"}\r\n0\r\n\r\n";
        assert_eq!(
            decode_http_response_body(chunked).as_deref(),
            Some(b"{\"asn\":\"AS12345\"}".as_slice())
        );

        let forbidden = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(decode_http_response_body(forbidden), None);
    }

    #[test]
    fn test_parse_ipinfo_ipwho_and_hub_asn_json() {
        assert_eq!(
            parse_ipinfo_org(br#"{"org":"AS64512 Example Telecom"}"#).as_deref(),
            Some("AS64512 Example Telecom")
        );
        assert_eq!(parse_ipinfo_org(br#"{"org":""}"#), None);

        assert_eq!(
            parse_ipwho_org(
                br#"{"success":true,"connection":{"asn":64512,"org":"Sample Net","isp":"Sample ISP"}}"#
            )
            .as_deref(),
            Some("AS64512 Sample Net")
        );
        assert_eq!(
            parse_ipwho_org(
                br#"{"success":true,"connection":{"asn":64512,"org":"","isp":"Fallback ISP"}}"#
            )
            .as_deref(),
            Some("AS64512 Fallback ISP")
        );
        assert_eq!(
            parse_ipwho_org(br#"{"success":false,"connection":{"asn":64512,"org":"X"}}"#),
            None
        );

        assert_eq!(
            parse_hub_asn_org(br#"{"asn":"AS64512","isp_name":"Example ISP"}"#).as_deref(),
            Some("AS64512 Example ISP")
        );
        assert_eq!(
            parse_hub_asn_org(br#"{"asn":"AS00000","isp_name":"unknown-isp"}"#),
            None
        );
    }

    #[test]
    fn test_classify_adapter_profile_variants() {
        assert_eq!(
            classify_adapter_profile(6, "Ethernet", "Realtek PCIe GbE Family Controller"),
            NetProfileKind::HomeEthernet
        );
        assert_eq!(
            classify_adapter_profile(0, "Ethernet", "Realtek PCIe GbE Family Controller"),
            NetProfileKind::HomeEthernet
        );
        assert_eq!(
            classify_adapter_profile(0, "LAN", "Intel(R) I225-V Gigabit Network Connection"),
            NetProfileKind::HomeEthernet
        );
        assert_eq!(
            classify_adapter_profile(71, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz"),
            NetProfileKind::HomeWifi
        );
        assert_eq!(
            classify_adapter_profile(0, "WLAN 5GHz", "Broadcom 802.11ac Wireless"),
            NetProfileKind::HomeWifi
        );
        assert_eq!(
            classify_adapter_profile(6, "Ethernet 2", "Remote NDIS based Internet Sharing Device"),
            NetProfileKind::MobileTether
        );
        assert_eq!(
            classify_adapter_profile(6, "Ethernet 3", "Apple Mobile Device Ethernet"),
            NetProfileKind::MobileTether
        );
        assert_eq!(
            classify_adapter_profile(6, "Android Tether", "USB NCM Host Device"),
            NetProfileKind::MobileTether
        );
        assert_eq!(
            classify_adapter_profile(243, "Cellular", "Generic Mobile Broadband Adapter"),
            NetProfileKind::Cellular
        );
        assert_eq!(
            classify_adapter_profile(0, "WWAN", "Fibocom L860-GL LTE 5G Modem"),
            NetProfileKind::Cellular
        );
        assert_eq!(
            classify_adapter_profile(53, "wg0", "WireGuard Tunnel"),
            NetProfileKind::VpnTunnel
        );
        assert_eq!(
            classify_adapter_profile(6, "OpenVPN", "TAP-Windows Adapter V9"),
            NetProfileKind::VpnTunnel
        );
        assert_eq!(
            classify_adapter_profile(131, "Tailscale", "Wintun Userspace Tunnel"),
            NetProfileKind::VpnTunnel
        );
        assert_eq!(
            classify_adapter_profile(53, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"),
            NetProfileKind::Unknown
        );
        assert_eq!(
            classify_adapter_profile(0, "Custom", "Unclassified Device"),
            NetProfileKind::Unknown
        );
    }

    #[test]
    fn test_compose_split_isp_profile_key_and_idempotence() {
        let composed = compose_isp_profile_key("as12345", NetProfileKind::MobileTether);
        assert_eq!(composed, "as12345#mobile_tether");
        assert_eq!(
            split_isp_profile_key(&composed),
            ("as12345", Some(NetProfileKind::MobileTether))
        );

        let recomposed = compose_isp_profile_key(&composed, NetProfileKind::HomeEthernet);
        assert_eq!(recomposed, "as12345#home_ethernet");
        assert_eq!(
            compose_isp_profile_key(&recomposed, NetProfileKind::HomeEthernet),
            recomposed
        );

        let sanitized = compose_isp_profile_key("AS64500 My/ISP!", NetProfileKind::HomeWifi);
        assert_eq!(sanitized, "AS64500_My_ISP#home_wifi");

        assert_eq!(
            split_isp_profile_key("AS64500_Legacy"),
            ("AS64500_Legacy", None)
        );
        assert_eq!(
            split_isp_profile_key("AS64500#cellular"),
            ("AS64500", Some(NetProfileKind::Cellular))
        );
        assert_eq!(
            NetProfileKind::from_str_lossy("VPN_TUNNEL"),
            NetProfileKind::VpnTunnel
        );
        assert_eq!(
            NetProfileKind::from_str_lossy("something_else"),
            NetProfileKind::Unknown
        );
    }

    #[test]
    fn test_invalidate_isp_cache_clears_cached_entry() {
        store_cached_isp_key("AS64500_Cached_Test");
        assert_eq!(get_cached_isp_key().as_deref(), Some("AS64500_Cached_Test"));
        invalidate_isp_cache();
        assert_eq!(get_cached_isp_key(), None);
    }
}
