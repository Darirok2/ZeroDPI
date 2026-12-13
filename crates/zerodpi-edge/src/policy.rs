//! Relay eligibility policy (`Z-823` gate) and LAN IP ACL helpers.
//!
//! Only hosts with confirmed [`ProbeVerdict::IpBlocked`] or
//! [`ProbeVerdict::NeedsTunnel`] are routed via the edge WebSocket relay.
//! When ISP whitelists are suspected, silent relay fallback is explicitly
//! blocked with a clear warning instead of masquerading as DPI bypass.

use std::collections::HashSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use zerodpi_core::probe::{DomainReport, DomainStatus, ProbeVerdict, ScanReport};

/// Canonical route label for all relay-routed traffic (never `"dpi_bypass"`).
pub const RELAY_ROUTE_LABEL: &str = "relay";

/// Warning emitted when ISP whitelist filtering is suspected.
pub const WHITELIST_RELAY_WARNING: &str = "Подозрение на белые списки провайдера (ISP whitelist): тихий фоллбэк через Cloudflare/WebSocket релей отключён, так как при белых списках релей также недоступен.";

/// Kind of upstream WebSocket relay endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayEndpointKind {
    CloudflareWorker,
    CustomWsRelay,
}

/// Configured upstream WebSocket relay endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEndpoint {
    pub name: String,
    pub url: String,
    pub kind: RelayEndpointKind,
    pub auth_token: Option<String>,
    pub priority: u8,
}

/// Per-host relay eligibility decision derived from `Z-823` diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum RelayEligibilityDecision {
    EligibleIpBlocked {
        host: String,
        route_label: &'static str,
    },
    BlockedByWhitelist {
        host: String,
        warning: String,
    },
    SkippedNotIpBlocked {
        host: String,
        verdict: ProbeVerdict,
        reason: String,
    },
}

/// Relay routing plan computed from a [`ScanReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelayPlan {
    pub mode_label: &'static str,
    pub eligible_hosts: Vec<String>,
    pub whitelist_warning: Option<String>,
    pub decisions: Vec<RelayEligibilityDecision>,
}

/// Builds a strict [`RelayPlan`] from a `Z-823` [`ScanReport`].
///
/// - Sets `mode_label` to `"relay"` (never `"dpi_bypass"`).
/// - Refuses silent relay and sets `whitelist_warning` if `report.whitelist_suspected`
///   is true or any domain/probe reports `WhitelistSuspected`.
/// - Admits only domains with confirmed `IpBlocked` or `NeedsTunnel` verdicts;
///   all other failures (`DnsError`, `DnsSpoofed`, `ConnRefused`, `BrokenIpv6`,
///   `MtuBlackhole`, `DpiRst`, `DpiTlsTimeout`, `Dpi16KbFreeze`, `Ok`, etc.) are
///   explicitly skipped.
pub fn build_relay_plan_from_scan(report: &ScanReport) -> RelayPlan {
    let whitelist_detected = report.whitelist_suspected
        || report.domains.iter().any(|domain| {
            domain.status == DomainStatus::WhitelistSuspected
                || domain
                    .probes
                    .iter()
                    .any(|probe| probe.verdict == ProbeVerdict::WhitelistSuspected)
        });

    if whitelist_detected {
        let decisions = report
            .domains
            .iter()
            .map(|domain| RelayEligibilityDecision::BlockedByWhitelist {
                host: domain.host.clone(),
                warning: WHITELIST_RELAY_WARNING.to_string(),
            })
            .collect();

        return RelayPlan {
            mode_label: RELAY_ROUTE_LABEL,
            eligible_hosts: Vec::new(),
            whitelist_warning: Some(WHITELIST_RELAY_WARNING.to_string()),
            decisions,
        };
    }

    let mut eligible_hosts = Vec::new();
    let mut seen_eligible = HashSet::new();
    let mut decisions = Vec::with_capacity(report.domains.len());

    for domain in &report.domains {
        let verdict = effective_domain_verdict(domain);
        if matches!(verdict, ProbeVerdict::IpBlocked | ProbeVerdict::NeedsTunnel) {
            if seen_eligible.insert(domain.host.to_ascii_lowercase()) {
                eligible_hosts.push(domain.host.clone());
            }
            decisions.push(RelayEligibilityDecision::EligibleIpBlocked {
                host: domain.host.clone(),
                route_label: RELAY_ROUTE_LABEL,
            });
        } else {
            decisions.push(RelayEligibilityDecision::SkippedNotIpBlocked {
                host: domain.host.clone(),
                verdict,
                reason: skip_reason_for_verdict(verdict).to_string(),
            });
        }
    }

    RelayPlan {
        mode_label: RELAY_ROUTE_LABEL,
        eligible_hosts,
        whitelist_warning: None,
        decisions,
    }
}

fn effective_domain_verdict(domain: &DomainReport) -> ProbeVerdict {
    if domain.status == DomainStatus::WhitelistSuspected
        || domain
            .probes
            .iter()
            .any(|probe| probe.verdict == ProbeVerdict::WhitelistSuspected)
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
            .map(|probe| probe.verdict)
            .find(|verdict| {
                matches!(
                    verdict,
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
                .any(|probe| probe.verdict == ProbeVerdict::NeedsTunnel)
                && !domain
                    .probes
                    .iter()
                    .any(|probe| probe.verdict == ProbeVerdict::IpBlocked)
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

fn skip_reason_for_verdict(verdict: ProbeVerdict) -> &'static str {
    match verdict {
        ProbeVerdict::Ok => "Host is already reachable directly",
        ProbeVerdict::DpiRst | ProbeVerdict::DpiTlsTimeout => {
            "DPI packet interference should be handled by DPI bypass, not IP relay"
        }
        ProbeVerdict::Dpi16KbFreeze => {
            "16 KB TSPU freeze requires anti-16KB mitigation rather than generic IP relay"
        }
        ProbeVerdict::DnsError | ProbeVerdict::DnsSpoofed => {
            "DNS failure/spoofing must be fixed at the DNS layer, not masked with relay"
        }
        ProbeVerdict::ConnRefused => "Upstream port refused connection (not an IP block)",
        ProbeVerdict::BrokenIpv6 => {
            "Broken IPv6 connectivity requires IPv4 fallback/IPv6 fix, not relay"
        }
        ProbeVerdict::MtuBlackhole => "MTU blackhole requires MSS/PMTUD mitigation, not relay",
        ProbeVerdict::ProtocolUnsupported => "Probe protocol unsupported; no confirmed IP block",
        ProbeVerdict::OtherError => "Unclassified error; not a confirmed IP block",
        ProbeVerdict::WhitelistSuspected => WHITELIST_RELAY_WARNING,
        ProbeVerdict::IpBlocked | ProbeVerdict::NeedsTunnel => "Confirmed IP block",
    }
}

/// Returns `true` if `ip` belongs to a loopback, RFC 1918 private, link-local,
/// or IPv6 ULA range (including IPv4-mapped IPv6 addresses `::ffff:a.b.c.d`).
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_loopback()
                || octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(IpAddr::V4(mapped_v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}
