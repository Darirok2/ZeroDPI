//! 4-lane hybrid routing (`Direct`, `DpiBypass`, `PersonalVpn`, `TgWsProxy`)
//! and strict `Z-823` IP-block admission gating.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};
use zerodpi_core::probe::{DomainReport, DomainStatus, ProbeVerdict, ScanReport};

use crate::vpn_uri::UpstreamProxyConfig;

/// Warning emitted when ISP whitelist filtering is suspected.
pub const WHITELIST_VPN_WARNING: &str = "Подозрение на белые списки провайдера (ISP whitelist): тихое продвижение результатов скана в личный VPN отключено, так как при белых списках зарубежный VPN также может быть недоступен.";

/// Domestic top-level domains always routed `Direct`.
pub const DIRECT_DOMESTIC_TLDS: &[&str] = &["ru", "su", "xn--p1ai"];

/// Telegram web/download domains (kept on `DpiBypass` / `PersonalVpn` rather than MTProto `TgWsProxy`).
pub const TELEGRAM_DOMAINS: &[&str] = &[
    "telegram.org",
    "t.me",
    "tdesktop.com",
    "telegram.me",
    "telegra.ph",
];

/// Telegram data-center CIDR blocks for sing-box and IP classification.
pub const TELEGRAM_IP_CIDRS: &[&str] = &[
    "149.154.160.0/20",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.12.0/22",
    "91.108.16.0/22",
    "91.108.20.0/22",
    "91.108.56.0/22",
    "91.105.192.0/23",
    "185.76.151.0/24",
    "2001:b28:f23d::/48",
    "2001:67c:4e8::/48",
    "2001:b28:f23f::/48",
    "2a0a:f280::/32",
];

/// Traffic lane chosen by the hybrid DPI + Personal VPN router.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteDecision {
    Direct,
    DpiBypass,
    PersonalVpn,
    TgWsProxy,
}

/// Routing decision paired with a human-readable diagnostic reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteClassification {
    pub decision: RouteDecision,
    pub reason: String,
}

/// Configuration driving 4-lane routing in [`crate::HybridAutopilotServer`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RouterPolicyConfig {
    pub tg_ws_socks_addr: Option<SocketAddr>,
    pub upstream_vpn_proxy: Option<UpstreamProxyConfig>,
    pub vpn_hosts: HashSet<String>,
    pub whitelist_suspected: bool,
    pub whitelist_warning: Option<String>,
    pub extra_direct_suffixes: Vec<String>,
    pub dpi_bypass_hints: HashSet<String>,
}

impl RouterPolicyConfig {
    /// Classifies `(host, port)` into one of the 4 routing lanes using strict precedence:
    ///
    /// 1. `Direct`: loopback/RFC1918/link-local IPs, `.ru`/`.su`/`.xn--p1ai` (`.рф`),
    ///    `zerodpi_engine::is_hard_protected_domain`, and `extra_direct_suffixes`.
    /// 2. `TgWsProxy`: known Telegram DC IPs (`TELEGRAM_IP_CIDRS`) when `tg_ws_socks_addr` is configured.
    /// 3. `PersonalVpn`: confirmed `vpn_hosts` (exact or subdomain suffix match).
    /// 4. `DpiBypass`: all remaining hosts (routed directly through the host ZeroDPI engine).
    pub fn classify_host(&self, host: &str, port: u16) -> RouteClassification {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return RouteClassification {
                decision: RouteDecision::Direct,
                reason: "empty host defaults to direct".into(),
            };
        }

        // Priority 1: Direct (private/loopback IPs, domestic TLDs, hard-protected, extra suffixes).
        if let Ok(ip) = normalized.parse::<IpAddr>() {
            if is_private_or_loopback_ip(ip) {
                return RouteClassification {
                    decision: RouteDecision::Direct,
                    reason: format!("private/loopback/link-local IP {ip} always direct"),
                };
            }
        } else {
            if normalized == "localhost" || domain_matches_suffix(&normalized, "localhost") {
                return RouteClassification {
                    decision: RouteDecision::Direct,
                    reason: "localhost always direct".into(),
                };
            }
            if DIRECT_DOMESTIC_TLDS
                .iter()
                .any(|tld| domain_matches_suffix(&normalized, tld))
                || domain_matches_suffix(&normalized, "рф")
            {
                return RouteClassification {
                    decision: RouteDecision::Direct,
                    reason: format!("domestic TLD '{normalized}' always direct"),
                };
            }
            if zerodpi_engine::is_hard_protected_domain(&normalized) {
                return RouteClassification {
                    decision: RouteDecision::Direct,
                    reason: format!(
                        "hard-protected banking/gov/game domain '{normalized}' always direct"
                    ),
                };
            }
            for suffix in &self.extra_direct_suffixes {
                let norm_suffix = normalize_host(suffix);
                if !norm_suffix.is_empty() && domain_matches_suffix(&normalized, &norm_suffix) {
                    return RouteClassification {
                        decision: RouteDecision::Direct,
                        reason: format!("matches extra_direct_suffixes '{norm_suffix}'"),
                    };
                }
            }
        }

        // Priority 2: TgWsProxy (Telegram DC IPs when tg_ws_socks_addr is configured;
        // web domains such as telegram.org/t.me/kws*.web.telegram.org stay on DpiBypass/PersonalVpn).
        if self.tg_ws_socks_addr.is_some() && is_telegram_target(&normalized) {
            return RouteClassification {
                decision: RouteDecision::TgWsProxy,
                reason: format!("Telegram target '{normalized}:{port}' routed via tg-ws proxy"),
            };
        }

        // Priority 3: PersonalVpn (confirmed IP-blocked / extra VPN hosts).
        if let Some(matched) = self.vpn_hosts.iter().find(|entry| {
            let norm_entry = normalize_host(entry);
            !norm_entry.is_empty() && domain_matches_suffix(&normalized, &norm_entry)
        }) {
            return RouteClassification {
                decision: RouteDecision::PersonalVpn,
                reason: format!("host '{normalized}' matched confirmed vpn_hosts '{matched}'"),
            };
        }

        // Priority 4: DpiBypass (general web / YouTube / Discord / Cloudflare via host ZeroDPI).
        if self
            .dpi_bypass_hints
            .iter()
            .any(|hint| domain_matches_suffix(&normalized, &normalize_host(hint)))
        {
            return RouteClassification {
                decision: RouteDecision::DpiBypass,
                reason: format!(
                    "host '{normalized}:{port}' matched DPI bypass hint; handled by host ZeroDPI"
                ),
            };
        }

        RouteClassification {
            decision: RouteDecision::DpiBypass,
            reason: format!("host '{normalized}:{port}' routed through host ZeroDPI DPI bypass"),
        }
    }
}

/// Builds a [`RouterPolicyConfig`] from an optional `Z-823` [`ScanReport`] and explicit overrides.
///
/// Enforces the strict `Z-823` gate:
/// - Admits into `vpn_hosts` ONLY confirmed `IpBlocked` / `NeedsTunnel` domains
///   (never `DnsError`, `DnsSpoofed`, `ConnRefused`, `BrokenIpv6`, `MtuBlackhole`, or DPI verdicts).
/// - When ISP whitelists are suspected, refuses silent promotion of scan results into `vpn_hosts`
///   and populates `whitelist_warning`.
pub fn build_hybrid_policy_from_scan(
    report: Option<&ScanReport>,
    tg_ws_socks_addr: Option<SocketAddr>,
    upstream_vpn_proxy: Option<UpstreamProxyConfig>,
    extra_vpn_hosts: &[String],
) -> RouterPolicyConfig {
    let mut vpn_hosts = HashSet::new();
    let mut dpi_bypass_hints = HashSet::new();
    let mut whitelist_suspected = false;
    let mut whitelist_warning = None;

    for extra in extra_vpn_hosts {
        let norm = normalize_host(extra);
        if !norm.is_empty() {
            vpn_hosts.insert(norm);
        }
    }

    if let Some(scan) = report {
        let detected = scan.whitelist_suspected
            || scan.domains.iter().any(|d| {
                d.status == DomainStatus::WhitelistSuspected
                    || d.probes
                        .iter()
                        .any(|p| p.verdict == ProbeVerdict::WhitelistSuspected)
            });

        if detected {
            whitelist_suspected = true;
            whitelist_warning = Some(WHITELIST_VPN_WARNING.to_string());
        } else {
            for domain in &scan.domains {
                let norm = normalize_host(&domain.host);
                if norm.is_empty() {
                    continue;
                }
                let verdict = effective_domain_verdict(domain);
                if matches!(verdict, ProbeVerdict::IpBlocked | ProbeVerdict::NeedsTunnel) {
                    vpn_hosts.insert(norm);
                } else if matches!(
                    verdict,
                    ProbeVerdict::DpiRst
                        | ProbeVerdict::DpiTlsTimeout
                        | ProbeVerdict::Dpi16KbFreeze
                ) || matches!(
                    domain.status,
                    DomainStatus::DpiBlocked
                        | DomainStatus::Freeze16Kb
                        | DomainStatus::PartialBypass
                ) {
                    dpi_bypass_hints.insert(norm);
                }
            }
        }
    }

    RouterPolicyConfig {
        tg_ws_socks_addr,
        upstream_vpn_proxy,
        vpn_hosts,
        whitelist_suspected,
        whitelist_warning,
        extra_direct_suffixes: Vec::new(),
        dpi_bypass_hints,
    }
}

fn effective_domain_verdict(domain: &DomainReport) -> ProbeVerdict {
    if domain.status == DomainStatus::WhitelistSuspected
        || domain
            .probes
            .iter()
            .any(|p| p.verdict == ProbeVerdict::WhitelistSuspected)
    {
        return ProbeVerdict::WhitelistSuspected;
    }

    match domain.status {
        DomainStatus::Ok | DomainStatus::PartialBypass => ProbeVerdict::Ok,
        DomainStatus::Freeze16Kb => ProbeVerdict::Dpi16KbFreeze,
        DomainStatus::DnsError => ProbeVerdict::DnsError,
        DomainStatus::DnsSpoofed => ProbeVerdict::DnsSpoofed,
        DomainStatus::ConnRefused => ProbeVerdict::ConnRefused,
        DomainStatus::BrokenIpv6 => ProbeVerdict::BrokenIpv6,
        DomainStatus::MtuBlackhole => ProbeVerdict::MtuBlackhole,
        DomainStatus::DpiBlocked => domain
            .probes
            .iter()
            .map(|p| p.verdict)
            .find(|v| {
                matches!(
                    v,
                    ProbeVerdict::DpiRst
                        | ProbeVerdict::DpiTlsTimeout
                        | ProbeVerdict::Dpi16KbFreeze
                        | ProbeVerdict::ProtocolUnsupported
                        | ProbeVerdict::OtherError
                )
            })
            .unwrap_or(ProbeVerdict::DpiRst),
        DomainStatus::IpBlocked => {
            if domain
                .probes
                .iter()
                .any(|p| p.verdict == ProbeVerdict::NeedsTunnel)
                && !domain
                    .probes
                    .iter()
                    .any(|p| p.verdict == ProbeVerdict::IpBlocked)
            {
                ProbeVerdict::NeedsTunnel
            } else {
                ProbeVerdict::IpBlocked
            }
        }
        DomainStatus::NeedsTunnel => ProbeVerdict::NeedsTunnel,
        DomainStatus::WhitelistSuspected => ProbeVerdict::WhitelistSuspected,
    }
}

pub(crate) fn normalize_host(host: &str) -> String {
    let mut s = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .trim();
    if let Some((h, port)) = s.rsplit_once(':')
        && !h.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        s = h;
    }
    s.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn domain_matches_suffix(host: &str, suffix: &str) -> bool {
    if host.is_empty() || suffix.is_empty() {
        return false;
    }
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

/// Returns `true` if `host` is a known Telegram MTProto data-center IP (`TELEGRAM_IP_CIDRS`).
///
/// Web domains (`telegram.org`, `web.telegram.org`, `t.me`, etc.) intentionally stay on
/// `DpiBypass` / `PersonalVpn` so `kws*.web.telegram.org` never routes back into `tg-ws`.
pub fn is_telegram_target(host: &str) -> bool {
    let normalized = normalize_host(host);
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return is_telegram_dc_ip(ip);
    }
    false
}

/// Returns `true` if `ip` belongs to known Telegram MTProto data-center ranges.
pub fn is_telegram_dc_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_telegram_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                is_telegram_v4(mapped)
            } else {
                is_telegram_v6(v6)
            }
        }
    }
}

fn is_telegram_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    ((a, b) == (149, 154) && (160..=175).contains(&c))
        || ((a, b) == (91, 108) && matches!(c, 4..=23 | 56..=59))
        || ((a, b) == (91, 105) && (192..=193).contains(&c))
        || (a, b, c) == (185, 76, 151)
}

fn is_telegram_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    (s[0] == 0x2001 && s[1] == 0x0b28 && matches!(s[2], 0xf23d | 0xf23f))
        || (s[0] == 0x2001 && s[1] == 0x067c && s[2] == 0x04e8)
        || (s[0] == 0x2a0a && s[1] == 0xf280)
}

/// Returns `true` if `ip` is loopback, RFC 1918 private, link-local, unspecified, or IPv6 ULA.
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(IpAddr::V4(mapped));
            }
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}
