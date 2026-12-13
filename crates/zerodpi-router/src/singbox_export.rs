//! `sing-box` JSON configuration exporter for the 4-lane hybrid router.
//!
//! Exports `outbounds` (`"direct"`, `"personal-vpn"`, optional `"tg-ws"`) and
//! `route.rules` encoding all 4 routing lanes explicitly.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};
use zerodpi_engine::reflex::HARD_PROTECTED_EXCLUDE_SUFFIXES;

use crate::RouterError;
use crate::routing::{
    DIRECT_DOMESTIC_TLDS, RouteDecision, RouterPolicyConfig, TELEGRAM_DOMAINS, TELEGRAM_IP_CIDRS,
    normalize_host,
};
use crate::vpn_uri::{
    PersonalVpnProfile, ShadowsocksConfig, UpstreamProxyConfig, UpstreamProxyKind, VlessConfig,
    WireGuardConfig,
};

/// Exports a valid `sing-box` JSON configuration representing the hybrid 4-lane policy
/// and optional [`PersonalVpnProfile`].
pub fn export_singbox_hybrid_json(
    policy: &RouterPolicyConfig,
    vpn_profile: Option<&PersonalVpnProfile>,
) -> Result<String, RouterError> {
    let mut outbounds = Vec::new();
    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    let vpn_outbound = if let Some(profile) = vpn_profile {
        build_profile_outbound("personal-vpn", profile)
    } else if let Some(upstream) = &policy.upstream_vpn_proxy {
        build_upstream_proxy_outbound("personal-vpn", upstream)
    } else {
        json!({
            "type": "block",
            "tag": "personal-vpn"
        })
    };
    outbounds.push(vpn_outbound);

    if let Some(tg_addr) = policy.tg_ws_socks_addr {
        outbounds.push(json!({
            "type": "socks",
            "tag": "tg-ws",
            "server": tg_addr.ip().to_string(),
            "server_port": tg_addr.port(),
            "version": "5"
        }));
    }

    let mut rules = Vec::new();

    // Lane 1: Direct (private/loopback IPs, domestic TLDs, hard-protected banking/gov/games, extra suffixes).
    rules.push(json!({
        "ip_is_private": true,
        "outbound": "direct"
    }));

    let mut direct_suffixes = BTreeSet::new();
    for tld in DIRECT_DOMESTIC_TLDS {
        direct_suffixes.insert(format!(".{tld}"));
    }
    for protected in HARD_PROTECTED_EXCLUDE_SUFFIXES {
        direct_suffixes.insert((*protected).to_string());
    }
    for extra in &policy.extra_direct_suffixes {
        let norm = normalize_host(extra);
        if !norm.is_empty() {
            direct_suffixes.insert(norm);
        }
    }
    rules.push(json!({
        "domain_suffix": direct_suffixes.into_iter().collect::<Vec<_>>(),
        "outbound": "direct"
    }));

    // Lane 2: TgWsProxy (Telegram domains and DC CIDRs).
    if policy.tg_ws_socks_addr.is_some() {
        rules.push(json!({
            "domain_suffix": TELEGRAM_DOMAINS,
            "outbound": "tg-ws"
        }));
        rules.push(json!({
            "ip_cidr": TELEGRAM_IP_CIDRS,
            "outbound": "tg-ws"
        }));
    }

    // Lane 3: PersonalVpn (confirmed IP-blocked hosts that are not Direct or TgWsProxy).
    let mut vpn_domains = BTreeSet::new();
    for host in &policy.vpn_hosts {
        let norm = normalize_host(host);
        if norm.is_empty() {
            continue;
        }
        if policy.classify_host(&norm, 443).decision == RouteDecision::PersonalVpn {
            vpn_domains.insert(norm);
        }
    }
    if !vpn_domains.is_empty() {
        rules.push(json!({
            "domain_suffix": vpn_domains.into_iter().collect::<Vec<_>>(),
            "outbound": "personal-vpn"
        }));
    }

    // Lane 4: DpiBypass (known DPI-bypassed hosts + explicit catch-all through host ZeroDPI direct).
    let mut dpi_hints = BTreeSet::new();
    for host in &policy.dpi_bypass_hints {
        let norm = normalize_host(host);
        if !norm.is_empty() && policy.classify_host(&norm, 443).decision == RouteDecision::DpiBypass
        {
            dpi_hints.insert(norm);
        }
    }
    if !dpi_hints.is_empty() {
        rules.push(json!({
            "domain_suffix": dpi_hints.into_iter().collect::<Vec<_>>(),
            "outbound": "direct"
        }));
    }
    rules.push(json!({
        "network": ["tcp", "udp"],
        "outbound": "direct"
    }));

    let doc = json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "outbounds": outbounds,
        "route": {
            "auto_detect_interface": true,
            "final": "direct",
            "rules": rules
        }
    });

    serde_json::to_string_pretty(&doc).map_err(|e| RouterError::Export(e.to_string()))
}

fn build_profile_outbound(tag: &str, profile: &PersonalVpnProfile) -> Value {
    match profile {
        PersonalVpnProfile::Vless(cfg) => build_vless_outbound(tag, cfg),
        PersonalVpnProfile::Shadowsocks(cfg) => build_ss_outbound(tag, cfg),
        PersonalVpnProfile::WireGuard(cfg) => build_wg_outbound(tag, cfg),
        PersonalVpnProfile::UpstreamProxy(cfg) => build_upstream_proxy_outbound(tag, cfg),
    }
}

fn build_vless_outbound(tag: &str, cfg: &VlessConfig) -> Value {
    let mut obj = Map::new();
    obj.insert("type".into(), json!("vless"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(cfg.server));
    obj.insert("server_port".into(), json!(cfg.port));
    obj.insert("uuid".into(), json!(cfg.uuid));

    if let Some(flow) = &cfg.flow {
        obj.insert("flow".into(), json!(flow));
    }

    let is_tls = cfg
        .security
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("tls") || s.eq_ignore_ascii_case("reality"))
        || cfg.sni.is_some()
        || cfg.pbk.is_some();

    if is_tls {
        let mut tls = Map::new();
        tls.insert("enabled".into(), json!(true));
        if let Some(sni) = &cfg.sni {
            tls.insert("server_name".into(), json!(sni));
        }
        if let Some(fp) = &cfg.fp {
            tls.insert(
                "utls".into(),
                json!({
                    "enabled": true,
                    "fingerprint": fp
                }),
            );
        }
        let is_reality = cfg
            .security
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("reality"))
            || cfg.pbk.is_some();
        if is_reality {
            let mut reality = Map::new();
            reality.insert("enabled".into(), json!(true));
            if let Some(pbk) = &cfg.pbk {
                reality.insert("public_key".into(), json!(pbk));
            }
            if let Some(sid) = &cfg.sid {
                reality.insert("short_id".into(), json!(sid));
            }
            tls.insert("reality".into(), Value::Object(reality));
        }
        obj.insert("tls".into(), Value::Object(tls));
    }

    if let Some(net) = &cfg.network
        && !net.eq_ignore_ascii_case("tcp")
    {
        obj.insert("transport".into(), json!({ "type": net }));
    }

    Value::Object(obj)
}

fn build_ss_outbound(tag: &str, cfg: &ShadowsocksConfig) -> Value {
    let mut obj = Map::new();
    obj.insert("type".into(), json!("shadowsocks"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(cfg.server));
    obj.insert("server_port".into(), json!(cfg.port));
    obj.insert("method".into(), json!(cfg.method));
    obj.insert("password".into(), json!(cfg.password));

    if let Some(plugin) = &cfg.plugin {
        if let Some((name, opts)) = plugin.split_once(';') {
            obj.insert("plugin".into(), json!(name));
            if !opts.is_empty() {
                obj.insert("plugin_opts".into(), json!(opts));
            }
        } else {
            obj.insert("plugin".into(), json!(plugin));
        }
    }

    Value::Object(obj)
}

fn build_wg_outbound(tag: &str, cfg: &WireGuardConfig) -> Value {
    let mut obj = Map::new();
    obj.insert("type".into(), json!("wireguard"));
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(cfg.endpoint_host));
    obj.insert("server_port".into(), json!(cfg.endpoint_port));
    obj.insert("private_key".into(), json!(cfg.private_key));
    obj.insert("peer_public_key".into(), json!(cfg.public_key));

    if !cfg.addresses.is_empty() {
        obj.insert("local_address".into(), json!(cfg.addresses));
    }
    if let Some(psk) = &cfg.preshared_key {
        obj.insert("pre_shared_key".into(), json!(psk));
    }
    if let Some(mtu) = cfg.mtu {
        obj.insert("mtu".into(), json!(mtu));
    }

    Value::Object(obj)
}

fn build_upstream_proxy_outbound(tag: &str, cfg: &UpstreamProxyConfig) -> Value {
    let mut obj = Map::new();
    match cfg.kind {
        UpstreamProxyKind::Socks5 => {
            obj.insert("type".into(), json!("socks"));
            obj.insert("version".into(), json!("5"));
        }
        UpstreamProxyKind::HttpConnect => {
            obj.insert("type".into(), json!("http"));
        }
    }
    obj.insert("tag".into(), json!(tag));
    obj.insert("server".into(), json!(cfg.host));
    obj.insert("server_port".into(), json!(cfg.port));
    if let Some(user) = &cfg.username {
        obj.insert("username".into(), json!(user));
    }
    if let Some(pass) = &cfg.password {
        obj.insert("password".into(), json!(pass));
    }
    Value::Object(obj)
}
