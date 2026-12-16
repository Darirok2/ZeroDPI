//! Zero-dependency parsers, validators, and redaction helpers for personal VPN configs.
//!
//! Supports:
//! - `vless://<uuid>@<host>:<port>?...#<remark>`
//! - `trojan://<password>@<host>:<port>?...#<remark>`
//! - `hy2://` / `hysteria2://<password>@<host>:<port>?...#<remark>`
//! - `ss://` (legacy base64, SIP002 base64url, and URL-encoded `method:password`)
//! - WireGuard INI (`[Interface]` / `[Peer]`) and `wg://` / `wireguard://` URIs
//! - Upstream proxy URIs (`socks5://[user:pass@]host:port`, `http://[user:pass@]host:port`)
//! - HTTPS subscription URLs (`https://sub.example.com/...`) & Base64 / URI-list / sing-box JSON / Xray-core JSON bodies

use std::fmt::Write as _;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zerodpi_core::https_fetch::{
    HttpsFetchOptions, MAX_SUBSCRIPTION_BYTES, build_subscription_hwid_headers,
    fetch_https_text_ssrf_safe, validate_https_url,
};

use crate::RouterError;

/// Parsed VLESS configuration extracted from a `vless://` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessConfig {
    pub uuid: String,
    pub server: String,
    pub port: u16,
    pub security: Option<String>,
    pub flow: Option<String>,
    pub sni: Option<String>,
    pub pbk: Option<String>,
    pub sid: Option<String>,
    pub network: Option<String>,
    pub fp: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub service_name: Option<String>,
    pub alpn: Vec<String>,
    pub allow_insecure: bool,
    pub remark: Option<String>,
}

impl VlessConfig {
    /// Parses and validates a `vless://<uuid>@<host>:<port>?...#<remark>` URI.
    pub fn parse(uri: &str) -> Result<Self, RouterError> {
        let trimmed = uri.trim();
        let rest = strip_scheme_ascii(trimmed, "vless://")
            .ok_or_else(|| RouterError::InvalidVpnUri("expected vless:// scheme".into()))?;

        let (before_frag, remark) = split_fragment(rest)?;
        let (authority, query) = split_query(before_frag);

        let (uuid_raw, host_port_raw) = authority
            .rsplit_once('@')
            .ok_or_else(|| RouterError::InvalidVpnUri("vless URI missing '@' separator".into()))?;

        if uuid_raw.contains('@') {
            return Err(RouterError::InvalidVpnUri(
                "vless URI contains unexpected '@' in userinfo".into(),
            ));
        }

        let uuid = percent_decode(uuid_raw)?;
        if !is_valid_uuid(&uuid) {
            return Err(RouterError::InvalidVpnUri(
                "vless URI contains invalid UUID".into(),
            ));
        }

        let host_port = host_port_raw.trim_end_matches('/');
        let (server, port) = parse_host_port(host_port)?;

        let mut security = None;
        let mut flow = None;
        let mut sni = None;
        let mut pbk = None;
        let mut sid = None;
        let mut fp = None;
        let mut path = None;
        let mut host = None;
        let mut service_name = None;
        let mut alpn = Vec::new();
        let mut allow_insecure = false;
        let mut type_param = None;
        let mut network_param = None;

        if let Some(q) = query {
            for (key, value) in parse_query_pairs(q)? {
                if value.is_empty() {
                    continue;
                }
                match key.to_ascii_lowercase().as_str() {
                    "security" => security = Some(value),
                    "flow" => flow = Some(value),
                    "sni" => sni = Some(value),
                    "pbk" => pbk = Some(value),
                    "sid" => sid = Some(value),
                    "type" => type_param = Some(value),
                    "network" => network_param = Some(value),
                    "fp" => fp = Some(value),
                    "path" => path = Some(value),
                    "host" => host = Some(value),
                    "servicename" | "service_name" => service_name = Some(value),
                    "alpn" => extend_csv(&mut alpn, &value),
                    "allowinsecure" | "allow_insecure" | "insecure" => {
                        allow_insecure = parse_bool_flag(&value);
                    }
                    _ => {}
                }
            }
        }
        let network = type_param.or(network_param);

        Ok(Self {
            uuid: uuid.to_ascii_lowercase(),
            server,
            port,
            security,
            flow,
            sni,
            pbk,
            sid,
            network,
            fp,
            path,
            host,
            service_name,
            alpn,
            allow_insecure,
            remark,
        })
    }

    /// Returns a redacted human-readable summary that never leaks the UUID.
    pub fn redacted_summary(&self) -> String {
        let mut parts = vec![format!(
            "vless://<redacted>@{}:{}",
            format_host(&self.server),
            self.port
        )];
        if let Some(sec) = &self.security {
            parts.push(format!("security={sec}"));
        }
        if let Some(net) = &self.network {
            parts.push(format!("network={net}"));
        }
        if let Some(sni) = &self.sni {
            parts.push(format!("sni={sni}"));
        }
        if let Some(remark) = &self.remark {
            parts.push(format!("remark={remark}"));
        }
        parts.join(" ")
    }
}

/// Parsed Trojan configuration extracted from a `trojan://` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrojanConfig {
    pub password: String,
    pub server: String,
    pub port: u16,
    pub sni: Option<String>,
    pub security: Option<String>,
    pub network: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub service_name: Option<String>,
    pub alpn: Vec<String>,
    pub fp: Option<String>,
    pub allow_insecure: bool,
    pub remark: Option<String>,
}

impl TrojanConfig {
    /// Parses and validates a `trojan://<password>@<host>:<port>?...#<remark>` URI.
    pub fn parse(uri: &str) -> Result<Self, RouterError> {
        let trimmed = uri.trim();
        let rest = strip_scheme_ascii(trimmed, "trojan://")
            .ok_or_else(|| RouterError::InvalidVpnUri("expected trojan:// scheme".into()))?;

        let (before_frag, remark) = split_fragment(rest)?;
        let (authority, query) = split_query(before_frag);
        let (pass_raw, host_port_raw) = authority
            .rsplit_once('@')
            .ok_or_else(|| RouterError::InvalidVpnUri("trojan URI missing '@' separator".into()))?;
        let password = percent_decode(pass_raw)?;
        if password.is_empty() {
            return Err(RouterError::InvalidVpnUri(
                "trojan password cannot be empty".into(),
            ));
        }
        let (server, port) = parse_host_port(host_port_raw.trim_end_matches('/'))?;

        let mut sni = None;
        let mut security = None;
        let mut type_param = None;
        let mut network_param = None;
        let mut path = None;
        let mut host = None;
        let mut service_name = None;
        let mut alpn = Vec::new();
        let mut fp = None;
        let mut allow_insecure = false;

        if let Some(q) = query {
            for (key, value) in parse_query_pairs(q)? {
                if value.is_empty() {
                    continue;
                }
                match key.to_ascii_lowercase().as_str() {
                    "sni" | "peer" => sni = Some(value),
                    "security" => security = Some(value),
                    "type" => type_param = Some(value),
                    "network" => network_param = Some(value),
                    "path" => path = Some(value),
                    "host" => host = Some(value),
                    "servicename" | "service_name" => service_name = Some(value),
                    "alpn" => extend_csv(&mut alpn, &value),
                    "fp" => fp = Some(value),
                    "allowinsecure" | "allow_insecure" | "insecure" => {
                        allow_insecure = parse_bool_flag(&value);
                    }
                    _ => {}
                }
            }
        }

        Ok(Self {
            password,
            server,
            port,
            sni,
            security,
            network: type_param.or(network_param),
            path,
            host,
            service_name,
            alpn,
            fp,
            allow_insecure,
            remark,
        })
    }

    /// Returns a redacted summary that NEVER exposes the Trojan password.
    pub fn redacted_summary(&self) -> String {
        let mut parts = vec![format!(
            "trojan://<redacted>@{}:{}",
            format_host(&self.server),
            self.port
        )];
        if let Some(net) = &self.network {
            parts.push(format!("network={net}"));
        }
        if let Some(sni) = &self.sni {
            parts.push(format!("sni={sni}"));
        }
        if let Some(remark) = &self.remark {
            parts.push(format!("remark={remark}"));
        }
        parts.join(" ")
    }
}

/// Parsed Hysteria2 configuration extracted from `hy2://` or `hysteria2://`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hysteria2Config {
    pub password: String,
    pub server: String,
    pub port: u16,
    pub sni: Option<String>,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub alpn: Vec<String>,
    pub insecure: bool,
    pub remark: Option<String>,
}

impl Hysteria2Config {
    /// Parses and validates a `hy2://` or `hysteria2://` URI.
    pub fn parse(uri: &str) -> Result<Self, RouterError> {
        let trimmed = uri.trim();
        let rest = strip_scheme_ascii(trimmed, "hy2://")
            .or_else(|| strip_scheme_ascii(trimmed, "hysteria2://"))
            .ok_or_else(|| {
                RouterError::InvalidVpnUri("expected hy2:// or hysteria2:// scheme".into())
            })?;

        let (before_frag, remark) = split_fragment(rest)?;
        let (authority, query) = split_query(before_frag);

        let (mut password, host_port_raw) = if let Some((pw, hp)) = authority.rsplit_once('@') {
            (Some(percent_decode(pw)?), hp)
        } else {
            (None, authority)
        };
        let (server, port) = parse_hy2_host_port(host_port_raw.trim_end_matches('/'))?;

        let mut sni = None;
        let mut obfs = None;
        let mut obfs_password = None;
        let mut alpn = Vec::new();
        let mut insecure = false;

        if let Some(q) = query {
            for (key, value) in parse_query_pairs(q)? {
                if value.is_empty() {
                    continue;
                }
                match key.to_ascii_lowercase().as_str() {
                    "auth" | "password" => {
                        if password.is_none() {
                            password = Some(value);
                        }
                    }
                    "sni" | "peer" => sni = Some(value),
                    "obfs" => obfs = Some(value),
                    "obfs-password" | "obfs_password" => obfs_password = Some(value),
                    "alpn" => extend_csv(&mut alpn, &value),
                    "insecure" | "allowinsecure" | "allow_insecure" => {
                        insecure = parse_bool_flag(&value);
                    }
                    _ => {}
                }
            }
        }

        let password = password.filter(|p| !p.is_empty()).ok_or_else(|| {
            RouterError::InvalidVpnUri("hysteria2 password cannot be empty".into())
        })?;

        Ok(Self {
            password,
            server,
            port,
            sni,
            obfs,
            obfs_password,
            alpn,
            insecure,
            remark,
        })
    }

    /// Returns a redacted summary that NEVER exposes password or obfuscation secrets.
    pub fn redacted_summary(&self) -> String {
        let mut parts = vec![format!(
            "hy2://<redacted>@{}:{}",
            format_host(&self.server),
            self.port
        )];
        if let Some(sni) = &self.sni {
            parts.push(format!("sni={sni}"));
        }
        if let Some(remark) = &self.remark {
            parts.push(format!("remark={remark}"));
        }
        parts.join(" ")
    }
}

/// Validated HTTPS VPN subscription link (`https://sub.example.com/...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnSubscriptionConfig {
    pub url: String,
    pub host: String,
    pub port: u16,
    pub remark: Option<String>,
}

impl VpnSubscriptionConfig {
    /// Parses and validates an `https://` subscription URL (rejects local/private targets).
    pub fn parse(uri: &str) -> Result<Self, RouterError> {
        let trimmed = uri.trim();
        let rest = strip_scheme_ascii(trimmed, "https://").ok_or_else(|| {
            RouterError::InvalidVpnUri("subscription URL must use https://".into())
        })?;
        let (_, remark) = split_fragment(rest)?;
        let without_frag = trimmed.split('#').next().unwrap_or(trimmed).trim();
        let (host, port, _) = validate_https_url(without_frag)
            .map_err(|e| RouterError::InvalidVpnUri(e.to_string()))?;

        Ok(Self {
            url: without_frag.to_string(),
            host,
            port,
            remark,
        })
    }

    /// Returns a redacted summary that NEVER leaks subscription path tokens.
    pub fn redacted_summary(&self) -> String {
        let host_disp = format_host(&self.host);
        let mut base = if self.port == 443 {
            format!("sub://{host_disp}/<redacted>")
        } else {
            format!("sub://{host_disp}:{}/<redacted>", self.port)
        };
        if let Some(remark) = &self.remark {
            base.push_str(&format!(" ({remark})"));
        }
        base
    }
}

fn parse_hy2_host_port(raw: &str) -> Result<(String, u16), RouterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RouterError::InvalidVpnUri("missing host in hy2 URI".into()));
    }
    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| RouterError::InvalidVpnUri("unclosed IPv6 bracket".into()))?;
        let host = after_bracket[..close].trim();
        validate_host(host)?;
        let rest = &after_bracket[close + 1..];
        if rest.is_empty() {
            return Ok((host.to_string(), 443));
        }
        let port_raw = rest
            .strip_prefix(':')
            .ok_or_else(|| RouterError::InvalidVpnUri("invalid authority after IPv6".into()))?;
        let first_port = port_raw.split([',', '-']).next().unwrap_or(port_raw);
        let port = parse_nonzero_port(first_port)?;
        return Ok((host.to_string(), port));
    }
    if let Some((host, port_raw)) = trimmed.rsplit_once(':') {
        if host.contains(':') {
            return Err(RouterError::InvalidVpnUri(
                "unbracketed IPv6 address in hy2 URI".into(),
            ));
        }
        validate_host(host)?;
        let first_port = port_raw.split([',', '-']).next().unwrap_or(port_raw);
        let port = parse_nonzero_port(first_port)?;
        return Ok((host.to_string(), port));
    }
    validate_host(trimmed)?;
    Ok((trimmed.to_string(), 443))
}

fn parse_bool_flag(v: &str) -> bool {
    matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

/// Parsed Shadowsocks configuration extracted from an `ss://` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowsocksConfig {
    pub method: String,
    pub password: String,
    pub server: String,
    pub port: u16,
    pub plugin: Option<String>,
    pub remark: Option<String>,
}

impl ShadowsocksConfig {
    /// Parses an `ss://` URI in legacy full-base64, legacy userinfo-base64,
    /// SIP002 base64url, or URL-encoded `method:password` form.
    pub fn parse(uri: &str) -> Result<Self, RouterError> {
        let trimmed = uri.trim();
        let rest = strip_scheme_ascii(trimmed, "ss://")
            .ok_or_else(|| RouterError::InvalidVpnUri("expected ss:// scheme".into()))?;

        let (before_frag, remark) = split_fragment(rest)?;
        let (authority_part, query) = split_query(before_frag);

        let mut plugin = None;
        if let Some(q) = query {
            for (key, value) in parse_query_pairs(q)? {
                if key.eq_ignore_ascii_case("plugin") && !value.is_empty() {
                    plugin = Some(value);
                }
            }
        }

        let (method, password, server, port) =
            if let Some((userinfo, host_port_raw)) = authority_part.rsplit_once('@') {
                let host_port = host_port_raw.trim_end_matches('/');
                let (server, port) = parse_host_port(host_port)?;
                let (method, password) = parse_ss_userinfo(userinfo)?;
                (method, password, server, port)
            } else {
                let encoded = authority_part.trim_end_matches('/');
                if encoded.is_empty() {
                    return Err(RouterError::InvalidVpnUri("empty ss:// URI body".into()));
                }
                let decoded_bytes = decode_base64_flexible(encoded)?;
                let decoded = String::from_utf8(decoded_bytes).map_err(|_| {
                    RouterError::InvalidVpnUri("ss:// base64 payload is not valid UTF-8".into())
                })?;
                let (creds, host_port_raw) = decoded.rsplit_once('@').ok_or_else(|| {
                    RouterError::InvalidVpnUri("ss:// legacy payload missing '@'".into())
                })?;
                let (server, port) = parse_host_port(host_port_raw)?;
                let (method, password) = split_method_password(creds)?;
                (method, password, server, port)
            };

        if method.is_empty() || method.chars().any(char::is_whitespace) {
            return Err(RouterError::InvalidVpnUri(
                "ss:// cipher method is invalid or empty".into(),
            ));
        }
        if password.is_empty() {
            return Err(RouterError::InvalidVpnUri(
                "ss:// password cannot be empty".into(),
            ));
        }

        Ok(Self {
            method,
            password,
            server,
            port,
            plugin,
            remark,
        })
    }

    /// Returns a redacted summary that never leaks the Shadowsocks password.
    pub fn redacted_summary(&self) -> String {
        let mut summary = format!(
            "ss://{}:<redacted>@{}:{}",
            self.method,
            format_host(&self.server),
            self.port
        );
        if let Some(remark) = &self.remark {
            summary.push_str(&format!(" ({remark})"));
        }
        summary
    }
}

/// Parsed WireGuard configuration from an INI block or a `wg://` / `wireguard://` URI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
    pub remark: Option<String>,
}

impl WireGuardConfig {
    /// Parses either a WireGuard URI (`wg://` / `wireguard://`) or a WireGuard INI config.
    pub fn parse(input: &str) -> Result<Self, RouterError> {
        let trimmed = input.trim();
        if strip_scheme_ascii(trimmed, "wg://").is_some()
            || strip_scheme_ascii(trimmed, "wireguard://").is_some()
        {
            Self::parse_uri(trimmed)
        } else {
            Self::parse_ini(trimmed)
        }
    }

    /// Parses a WireGuard INI configuration (`[Interface]` and `[Peer]`).
    pub fn parse_ini(ini: &str) -> Result<Self, RouterError> {
        #[derive(Copy, Clone, PartialEq, Eq)]
        enum Section {
            Interface,
            Peer,
        }

        let mut section: Option<Section> = None;
        let mut private_key: Option<String> = None;
        let mut addresses: Vec<String> = Vec::new();
        let mut dns: Vec<String> = Vec::new();
        let mut mtu: Option<u16> = None;
        let mut public_key: Option<String> = None;
        let mut preshared_key: Option<String> = None;
        let mut endpoint: Option<(String, u16)> = None;
        let mut allowed_ips: Vec<String> = Vec::new();
        let mut persistent_keepalive: Option<u16> = None;

        for raw_line in ini.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec_name = line[1..line.len() - 1].trim().to_ascii_lowercase();
                section = match sec_name.as_str() {
                    "interface" => Some(Section::Interface),
                    "peer" => Some(Section::Peer),
                    other => {
                        return Err(RouterError::InvalidVpnUri(format!(
                            "unsupported WireGuard INI section '[{other}]'"
                        )));
                    }
                };
                continue;
            }

            let (key_raw, val_raw) = line.split_once('=').ok_or_else(|| {
                RouterError::InvalidVpnUri(format!("invalid WireGuard INI line: {line}"))
            })?;
            let key = key_raw.trim().to_ascii_lowercase();
            let val = val_raw.trim();

            match section {
                Some(Section::Interface) => match key.as_str() {
                    "privatekey" => private_key = Some(val.to_string()),
                    "address" => extend_csv(&mut addresses, val),
                    "dns" => extend_csv(&mut dns, val),
                    "mtu" => {
                        let parsed: u16 = val.parse().map_err(|_| {
                            RouterError::InvalidVpnUri("invalid WireGuard MTU".into())
                        })?;
                        mtu = Some(parsed);
                    }
                    _ => {}
                },
                Some(Section::Peer) => match key.as_str() {
                    "publickey" => public_key = Some(val.to_string()),
                    "presharedkey" => {
                        if !val.is_empty() {
                            preshared_key = Some(val.to_string());
                        }
                    }
                    "endpoint" => endpoint = Some(parse_host_port(val)?),
                    "allowedips" => extend_csv(&mut allowed_ips, val),
                    "persistentkeepalive" => {
                        let parsed: u16 = val.parse().map_err(|_| {
                            RouterError::InvalidVpnUri(
                                "invalid WireGuard PersistentKeepalive".into(),
                            )
                        })?;
                        persistent_keepalive = Some(parsed);
                    }
                    _ => {}
                },
                None => {
                    return Err(RouterError::InvalidVpnUri(
                        "WireGuard INI key appeared outside [Interface] or [Peer] section".into(),
                    ));
                }
            }
        }

        let private_key = private_key
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| RouterError::InvalidVpnUri("WireGuard missing PrivateKey".into()))?;
        let public_key = public_key
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| RouterError::InvalidVpnUri("WireGuard missing PublicKey".into()))?;
        let (endpoint_host, endpoint_port) = endpoint
            .ok_or_else(|| RouterError::InvalidVpnUri("WireGuard missing Endpoint".into()))?;

        Ok(Self {
            private_key,
            addresses,
            dns,
            mtu,
            public_key,
            preshared_key,
            endpoint_host,
            endpoint_port,
            allowed_ips,
            persistent_keepalive,
            remark: None,
        })
    }

    /// Parses a `wg://` or `wireguard://` URI.
    pub fn parse_uri(uri: &str) -> Result<Self, RouterError> {
        let trimmed = uri.trim();
        let rest = strip_scheme_ascii(trimmed, "wg://")
            .or_else(|| strip_scheme_ascii(trimmed, "wireguard://"))
            .ok_or_else(|| {
                RouterError::InvalidVpnUri("expected wg:// or wireguard:// scheme".into())
            })?;

        let (before_frag, remark) = split_fragment(rest)?;
        let (authority, query) = split_query(before_frag);

        let (mut private_key, host_port_raw) =
            if let Some((priv_raw, hp)) = authority.rsplit_once('@') {
                let decoded = percent_decode(priv_raw)?;
                (Some(decoded), hp)
            } else {
                (None, authority)
            };

        let (endpoint_host, endpoint_port) = parse_host_port(host_port_raw.trim_end_matches('/'))?;

        let mut addresses = Vec::new();
        let mut dns = Vec::new();
        let mut mtu = None;
        let mut public_key = None;
        let mut preshared_key = None;
        let mut allowed_ips = Vec::new();
        let mut persistent_keepalive = None;

        if let Some(q) = query {
            for (key, value) in parse_query_pairs(q)? {
                if value.is_empty() {
                    continue;
                }
                match key.to_ascii_lowercase().as_str() {
                    "private_key" | "privatekey" | "sk" => private_key = Some(value),
                    "public_key" | "publickey" | "pk" => public_key = Some(value),
                    "preshared_key" | "presharedkey" | "psk" => preshared_key = Some(value),
                    "address" | "addresses" | "ip" => extend_csv(&mut addresses, &value),
                    "dns" => extend_csv(&mut dns, &value),
                    "allowed_ips" | "allowedips" => extend_csv(&mut allowed_ips, &value),
                    "mtu" => {
                        let parsed: u16 = value.parse().map_err(|_| {
                            RouterError::InvalidVpnUri("invalid WireGuard MTU".into())
                        })?;
                        mtu = Some(parsed);
                    }
                    "persistent_keepalive" | "keepalive" => {
                        let parsed: u16 = value.parse().map_err(|_| {
                            RouterError::InvalidVpnUri(
                                "invalid WireGuard PersistentKeepalive".into(),
                            )
                        })?;
                        persistent_keepalive = Some(parsed);
                    }
                    _ => {}
                }
            }
        }

        let private_key = private_key
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| {
                RouterError::InvalidVpnUri("WireGuard URI missing private_key".into())
            })?;
        let public_key = public_key
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| RouterError::InvalidVpnUri("WireGuard URI missing public_key".into()))?;

        Ok(Self {
            private_key,
            addresses,
            dns,
            mtu,
            public_key,
            preshared_key,
            endpoint_host,
            endpoint_port,
            allowed_ips,
            persistent_keepalive,
            remark,
        })
    }

    /// Returns a redacted summary that never leaks `private_key` or `preshared_key`.
    pub fn redacted_summary(&self) -> String {
        let mut summary = format!(
            "wireguard://{}:{} (pubkey={})",
            format_host(&self.endpoint_host),
            self.endpoint_port,
            self.public_key
        );
        if let Some(remark) = &self.remark {
            summary.push_str(&format!(" ({remark})"));
        }
        summary
    }
}

/// Supported upstream local proxy protocols for `PersonalVpn` forwarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProxyKind {
    Socks5,
    HttpConnect,
}

/// Parsed upstream SOCKS5 or HTTP CONNECT proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamProxyConfig {
    pub kind: UpstreamProxyKind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl UpstreamProxyConfig {
    /// Parses `socks5://[user:pass@]host:port` or `http://[user:pass@]host:port`.
    pub fn parse(uri: &str) -> Result<Self, RouterError> {
        let trimmed = uri.trim();
        let (kind, rest) = if let Some(r) = strip_scheme_ascii(trimmed, "socks5://")
            .or_else(|| strip_scheme_ascii(trimmed, "socks5h://"))
        {
            (UpstreamProxyKind::Socks5, r)
        } else if let Some(r) = strip_scheme_ascii(trimmed, "http://") {
            (UpstreamProxyKind::HttpConnect, r)
        } else {
            return Err(RouterError::InvalidVpnUri(
                "expected socks5:// or http:// upstream proxy URI".into(),
            ));
        };

        let (before_frag, _) = split_fragment(rest)?;
        let (authority, _) = split_query(before_frag);
        let authority = authority.trim_end_matches('/');

        let (username, password, host_port) = if let Some((creds, hp)) = authority.rsplit_once('@')
        {
            let (u_raw, p_raw) = creds.split_once(':').ok_or_else(|| {
                RouterError::InvalidVpnUri(
                    "upstream proxy credentials must be in user:pass format".into(),
                )
            })?;
            let user = percent_decode(u_raw)?;
            let pass = percent_decode(p_raw)?;
            if user.is_empty() {
                return Err(RouterError::InvalidVpnUri(
                    "upstream proxy username cannot be empty".into(),
                ));
            }
            (Some(user), Some(pass), hp)
        } else {
            (None, None, authority)
        };

        let (host, port) = parse_host_port(host_port)?;

        Ok(Self {
            kind,
            host,
            port,
            username,
            password,
        })
    }

    /// Returns a redacted summary without leaking credentials.
    pub fn redacted_summary(&self) -> String {
        let scheme = match self.kind {
            UpstreamProxyKind::Socks5 => "socks5",
            UpstreamProxyKind::HttpConnect => "http",
        };
        if self.username.is_some() {
            format!(
                "{scheme}://<redacted>@{}:{}",
                format_host(&self.host),
                self.port
            )
        } else {
            format!("{scheme}://{}:{}", format_host(&self.host), self.port)
        }
    }
}

/// Unified parsed personal VPN profile across supported client protocols.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum PersonalVpnProfile {
    Vless(VlessConfig),
    Trojan(TrojanConfig),
    Hysteria2(Hysteria2Config),
    Shadowsocks(ShadowsocksConfig),
    WireGuard(WireGuardConfig),
    UpstreamProxy(UpstreamProxyConfig),
    Subscription(VpnSubscriptionConfig),
}

impl PersonalVpnProfile {
    /// Auto-detects and parses a VLESS, Trojan, Hysteria2, Shadowsocks, WireGuard,
    /// upstream proxy, or HTTPS subscription URL.
    pub fn parse(input: &str) -> Result<Self, RouterError> {
        let trimmed = input.trim();
        if strip_scheme_ascii(trimmed, "vless://").is_some() {
            Ok(Self::Vless(VlessConfig::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "trojan://").is_some() {
            Ok(Self::Trojan(TrojanConfig::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "hy2://").is_some()
            || strip_scheme_ascii(trimmed, "hysteria2://").is_some()
        {
            Ok(Self::Hysteria2(Hysteria2Config::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "ss://").is_some() {
            Ok(Self::Shadowsocks(ShadowsocksConfig::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "wg://").is_some()
            || strip_scheme_ascii(trimmed, "wireguard://").is_some()
            || trimmed.contains("[Interface]")
            || trimmed.contains("[interface]")
        {
            Ok(Self::WireGuard(WireGuardConfig::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "https://").is_some() {
            Ok(Self::Subscription(VpnSubscriptionConfig::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "socks5://").is_some()
            || strip_scheme_ascii(trimmed, "socks5h://").is_some()
            || strip_scheme_ascii(trimmed, "http://").is_some()
        {
            Ok(Self::UpstreamProxy(UpstreamProxyConfig::parse(trimmed)?))
        } else {
            Err(RouterError::InvalidVpnUri(
                "unrecognized personal VPN config format".into(),
            ))
        }
    }

    /// Short protocol identifier suitable for UI badges.
    pub fn protocol_name(&self) -> &'static str {
        match self {
            Self::Vless(_) => "vless",
            Self::Trojan(_) => "trojan",
            Self::Hysteria2(_) => "hysteria2",
            Self::Shadowsocks(_) => "shadowsocks",
            Self::WireGuard(_) => "wireguard",
            Self::UpstreamProxy(_) => "proxy",
            Self::Subscription(_) => "subscription",
        }
    }

    /// Optional remark/display tag extracted from the profile.
    pub fn remark(&self) -> Option<&str> {
        match self {
            Self::Vless(c) => c.remark.as_deref(),
            Self::Trojan(c) => c.remark.as_deref(),
            Self::Hysteria2(c) => c.remark.as_deref(),
            Self::Shadowsocks(c) => c.remark.as_deref(),
            Self::WireGuard(c) => c.remark.as_deref(),
            Self::UpstreamProxy(_) => None,
            Self::Subscription(c) => c.remark.as_deref(),
        }
    }

    /// Returns a redacted summary that NEVER exposes UUIDs, passwords, tokens, or private keys.
    pub fn redacted_summary(&self) -> String {
        match self {
            Self::Vless(cfg) => cfg.redacted_summary(),
            Self::Trojan(cfg) => cfg.redacted_summary(),
            Self::Hysteria2(cfg) => cfg.redacted_summary(),
            Self::Shadowsocks(cfg) => cfg.redacted_summary(),
            Self::WireGuard(cfg) => cfg.redacted_summary(),
            Self::UpstreamProxy(cfg) => cfg.redacted_summary(),
            Self::Subscription(cfg) => cfg.redacted_summary(),
        }
    }

    /// Returns the primary remote `(server, port)` endpoint for this profile.
    pub fn endpoint(&self) -> (&str, u16) {
        match self {
            Self::Vless(cfg) => (&cfg.server, cfg.port),
            Self::Trojan(cfg) => (&cfg.server, cfg.port),
            Self::Hysteria2(cfg) => (&cfg.server, cfg.port),
            Self::Shadowsocks(cfg) => (&cfg.server, cfg.port),
            Self::WireGuard(cfg) => (&cfg.endpoint_host, cfg.endpoint_port),
            Self::UpstreamProxy(cfg) => (&cfg.host, cfg.port),
            Self::Subscription(cfg) => (&cfg.host, cfg.port),
        }
    }
}

/// Redacted metadata plus concrete tunnel URI for one node from a subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionNode {
    pub name: String,
    pub protocol: String,
    pub summary: String,
    pub uri: String,
}

/// Resolved HTTPS subscription payload and parsed tunnel nodes.
#[derive(Debug, Clone)]
pub struct ResolvedSubscription {
    pub url: String,
    pub title: Option<String>,
    pub userinfo: Option<String>,
    pub nodes: Vec<(SubscriptionNode, PersonalVpnProfile)>,
}

/// Fetches an `https://` VPN subscription URL (SSRF-safe, `User-Agent: Happ/2.4.0` + HWID headers)
/// and parses all supported nodes (`vless://`, `trojan://`, `hy2://`, `ss://`, `wg://`, `socks5://`).
pub async fn resolve_subscription_url(url: &str) -> Result<ResolvedSubscription, RouterError> {
    let sub = VpnSubscriptionConfig::parse(url)?;
    let opts = HttpsFetchOptions {
        user_agent: "Happ/2.4.0".to_string(),
        timeout: Duration::from_secs(20),
        max_bytes: MAX_SUBSCRIPTION_BYTES,
        extra_headers: build_subscription_hwid_headers(),
        ..HttpsFetchOptions::default()
    };
    let resp = fetch_https_text_ssrf_safe(&sub.url, &opts)
        .await
        .map_err(|e| RouterError::InvalidVpnUri(format!("subscription fetch failed: {e}")))?;
    if resp.hwid_limit_reached {
        return Err(RouterError::InvalidVpnUri(
            "Достигнут лимит устройств по вашей VPN-подписке (HWID)".into(),
        ));
    }
    let nodes = parse_subscription_body(&resp.body)?;
    Ok(ResolvedSubscription {
        url: resp.final_url,
        title: resp.profile_title.or(sub.remark),
        userinfo: resp.subscription_userinfo,
        nodes,
    })
}

/// Parses a VPN subscription body in plaintext URI list, Base64/Base64URL-encoded list,
/// `sing-box` JSON `outbounds` format, or Xray-core JSON config/array format.
pub fn parse_subscription_body(
    body: &str,
) -> Result<Vec<(SubscriptionNode, PersonalVpnProfile)>, RouterError> {
    let trimmed = body.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(RouterError::InvalidVpnUri(
            "empty VPN subscription response".into(),
        ));
    }

    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        let json_nodes = parse_singbox_subscription_json(&val);
        if !json_nodes.is_empty() {
            return Ok(json_nodes);
        }
        let xray_nodes = parse_xray_subscription_json(&val);
        if !xray_nodes.is_empty() {
            return Ok(xray_nodes);
        }
    }

    let direct_nodes = parse_uri_lines(trimmed);
    if !direct_nodes.is_empty() {
        return Ok(direct_nodes);
    }

    if let Ok(decoded_bytes) = decode_base64_flexible(trimmed)
        && let Ok(decoded_str) = String::from_utf8(decoded_bytes)
    {
        let b64_nodes = parse_uri_lines(&decoded_str);
        if !b64_nodes.is_empty() {
            return Ok(b64_nodes);
        }
    }

    Err(RouterError::InvalidVpnUri(
        "subscription contains no supported VPN nodes (vless/trojan/hy2/ss/wg/socks5)".into(),
    ))
}

fn parse_uri_lines(text: &str) -> Vec<(SubscriptionNode, PersonalVpnProfile)> {
    let mut nodes = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        // Ignore nested https:// subscription URLs and unsupported schemes cleanly.
        if strip_scheme_ascii(line, "https://").is_some() {
            continue;
        }
        let is_supported = strip_scheme_ascii(line, "vless://").is_some()
            || strip_scheme_ascii(line, "trojan://").is_some()
            || strip_scheme_ascii(line, "hy2://").is_some()
            || strip_scheme_ascii(line, "hysteria2://").is_some()
            || strip_scheme_ascii(line, "ss://").is_some()
            || strip_scheme_ascii(line, "wg://").is_some()
            || strip_scheme_ascii(line, "wireguard://").is_some()
            || strip_scheme_ascii(line, "socks5://").is_some()
            || strip_scheme_ascii(line, "socks5h://").is_some()
            || strip_scheme_ascii(line, "http://").is_some();
        if !is_supported {
            continue;
        }
        if let Ok(profile) = PersonalVpnProfile::parse(line) {
            let name = profile
                .remark()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    let (host, port) = profile.endpoint();
                    format!("{} {}:{port}", profile.protocol_name(), format_host(host))
                });
            let node = SubscriptionNode {
                name,
                protocol: profile.protocol_name().to_string(),
                summary: profile.redacted_summary(),
                uri: line.to_string(),
            };
            nodes.push((node, profile));
        }
    }
    nodes
}

fn parse_singbox_subscription_json(val: &Value) -> Vec<(SubscriptionNode, PersonalVpnProfile)> {
    if let Some(arr) = val.as_array()
        && arr
            .first()
            .is_some_and(|item| item.get("outbounds").and_then(Value::as_array).is_some())
    {
        let mut out = Vec::new();
        for item in arr {
            let Some(obs) = item.get("outbounds").and_then(Value::as_array) else {
                continue;
            };
            let item_remark = item
                .get("remarks")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some((mut node, profile)) = parse_singbox_outbounds_list(obs).into_iter().next()
            {
                if let Some(r) = item_remark {
                    node.name = r.to_string();
                }
                out.push((node, profile));
            }
        }
        return out;
    }

    let arr = val
        .get("outbounds")
        .and_then(Value::as_array)
        .or_else(|| val.as_array());
    let Some(items) = arr else {
        return Vec::new();
    };
    parse_singbox_outbounds_list(items)
}

fn parse_singbox_outbounds_list(items: &[Value]) -> Vec<(SubscriptionNode, PersonalVpnProfile)> {
    let mut nodes = Vec::new();
    for ob in items {
        let Some(kind) = ob.get("type").and_then(Value::as_str) else {
            continue;
        };
        if matches!(
            kind.to_ascii_lowercase().as_str(),
            "direct" | "block" | "dns" | "selector" | "urltest"
        ) {
            continue;
        }
        let Some(uri) = singbox_outbound_to_uri(ob) else {
            continue;
        };
        if let Ok(profile) = PersonalVpnProfile::parse(&uri) {
            let tag = ob
                .get("tag")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let name = tag
                .map(ToString::to_string)
                .or_else(|| profile.remark().map(ToString::to_string))
                .unwrap_or_else(|| {
                    let (h, p) = profile.endpoint();
                    format!("{} {}:{p}", profile.protocol_name(), format_host(h))
                });
            nodes.push((
                SubscriptionNode {
                    name,
                    protocol: profile.protocol_name().to_string(),
                    summary: profile.redacted_summary(),
                    uri,
                },
                profile,
            ));
        }
    }
    nodes
}

fn parse_xray_subscription_json(val: &Value) -> Vec<(SubscriptionNode, PersonalVpnProfile)> {
    if let Some(arr) = val.as_array() {
        let mut nodes = Vec::new();
        for item in arr {
            if let Some(obs) = item.get("outbounds").and_then(Value::as_array) {
                let remarks = non_empty_str(item.get("remarks"));
                for ob in obs {
                    if let Some(entry) = xray_outbound_to_node(ob, remarks, true) {
                        nodes.push(entry);
                        break;
                    }
                }
            } else if item.get("protocol").is_some()
                && let Some(entry) = xray_outbound_to_node(item, None, false)
            {
                nodes.push(entry);
            }
        }
        return nodes;
    }

    if let Some(obs) = val.get("outbounds").and_then(Value::as_array) {
        let remarks = non_empty_str(val.get("remarks"));
        let mut candidates: Vec<(Option<String>, SubscriptionNode, PersonalVpnProfile)> =
            Vec::new();
        for ob in obs {
            let tag = non_empty_str(ob.get("tag")).map(ToString::to_string);
            if let Some((node, profile)) = xray_outbound_to_node(ob, remarks, false) {
                candidates.push((tag, node, profile));
            }
        }
        let single_with_generic_tag = candidates.len() == 1
            && candidates[0]
                .0
                .as_deref()
                .is_none_or(|t| t.eq_ignore_ascii_case("proxy"));
        return candidates
            .into_iter()
            .map(|(_, mut node, profile)| {
                if single_with_generic_tag && let Some(r) = remarks {
                    node.name = r.to_string();
                }
                (node, profile)
            })
            .collect();
    }

    Vec::new()
}

fn xray_outbound_to_node(
    ob: &Value,
    remarks: Option<&str>,
    prefer_remarks: bool,
) -> Option<(SubscriptionNode, PersonalVpnProfile)> {
    let proto = non_empty_str(ob.get("protocol"))?.to_ascii_lowercase();
    if matches!(proto.as_str(), "freedom" | "blackhole" | "dns" | "loopback") {
        return None;
    }
    let tag = non_empty_str(ob.get("tag")).filter(|t| !t.eq_ignore_ascii_case("proxy"));
    let display_remark = if prefer_remarks {
        remarks.or(tag)
    } else {
        tag.or(remarks)
    };
    let uri = xray_outbound_to_uri(ob, display_remark)?;
    let profile = PersonalVpnProfile::parse(&uri).ok()?;
    let name = display_remark
        .map(ToString::to_string)
        .or_else(|| profile.remark().map(ToString::to_string))
        .unwrap_or_else(|| {
            let (h, p) = profile.endpoint();
            format!("{} {}:{p}", profile.protocol_name(), format_host(h))
        });
    Some((
        SubscriptionNode {
            name,
            protocol: profile.protocol_name().to_string(),
            summary: profile.redacted_summary(),
            uri,
        },
        profile,
    ))
}

fn xray_outbound_to_uri(ob: &Value, fallback_remark: Option<&str>) -> Option<String> {
    let proto = non_empty_str(ob.get("protocol"))?.to_ascii_lowercase();
    let settings = ob.get("settings")?;
    let mut uri = String::new();
    let mut params: Vec<(&'static str, String)> = Vec::new();

    match proto.as_str() {
        "vless" => {
            let vnext = settings
                .get("vnext")
                .and_then(Value::as_array)
                .and_then(|a| a.first())?;
            let server = non_empty_str(vnext.get("address"))?;
            let port = json_port(vnext.get("port"))?;
            let user = vnext
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())?;
            let uuid = non_empty_str(user.get("id"))?;
            let _ = write!(&mut uri, "vless://{uuid}@{}:{port}", format_host(server));
            if let Some(enc) = non_empty_str(user.get("encryption")) {
                params.push(("encryption", enc.to_string()));
            }
            if let Some(flow) = non_empty_str(user.get("flow")) {
                params.push(("flow", flow.to_string()));
            }
            append_xray_stream_params(ob, &mut params);
        }
        "trojan" => {
            let srv = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())?;
            let server = non_empty_str(srv.get("address"))?;
            let port = json_port(srv.get("port"))?;
            let pw = percent_encode(non_empty_str(srv.get("password"))?);
            let _ = write!(&mut uri, "trojan://{pw}@{}:{port}", format_host(server));
            append_xray_stream_params(ob, &mut params);
        }
        "shadowsocks" => {
            let srv = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())?;
            let server = non_empty_str(srv.get("address"))?;
            let port = json_port(srv.get("port"))?;
            let method = percent_encode(non_empty_str(srv.get("method"))?);
            let pw = percent_encode(non_empty_str(srv.get("password"))?);
            let _ = write!(
                &mut uri,
                "ss://{method}:{pw}@{}:{port}",
                format_host(server)
            );
        }
        "wireguard" => {
            let priv_k = non_empty_str(settings.get("secretKey"))?;
            let peer = settings
                .get("peers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())?;
            let endpoint = non_empty_str(peer.get("endpoint"))?;
            let pub_k = non_empty_str(peer.get("publicKey"))?;
            let _ = write!(&mut uri, "wg://{endpoint}");
            params.push(("private_key", priv_k.to_string()));
            params.push(("public_key", pub_k.to_string()));
            if let Some(psk) = non_empty_str(peer.get("preSharedKey")) {
                params.push(("preshared_key", psk.to_string()));
            }
            if let Some(addrs) = settings.get("address").and_then(Value::as_array) {
                let csv: Vec<&str> = addrs
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !csv.is_empty() {
                    params.push(("address", csv.join(",")));
                }
            }
            if let Some(mtu) = settings.get("mtu").and_then(Value::as_u64) {
                params.push(("mtu", mtu.to_string()));
            }
        }
        "socks" | "http" => {
            let srv = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())?;
            let server = non_empty_str(srv.get("address"))?;
            let port = json_port(srv.get("port"))?;
            let scheme = if proto == "socks" { "socks5" } else { "http" };
            let _ = write!(&mut uri, "{scheme}://");
            if let Some(user) = srv
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                && let Some(u) = non_empty_str(user.get("user"))
            {
                let p = non_empty_str(user.get("pass")).unwrap_or("");
                let _ = write!(&mut uri, "{}:{}@", percent_encode(u), percent_encode(p));
            }
            let _ = write!(&mut uri, "{}:{port}", format_host(server));
        }
        _ => return None,
    }

    append_uri_query_and_remark(&mut uri, &params, fallback_remark);
    Some(uri)
}

fn append_xray_stream_params(ob: &Value, params: &mut Vec<(&'static str, String)>) {
    let Some(ss) = ob.get("streamSettings") else {
        return;
    };
    if let Some(raw_net) = non_empty_str(ss.get("network")) {
        let net = if raw_net.eq_ignore_ascii_case("raw") {
            "tcp"
        } else {
            raw_net
        };
        params.push(("type", net.to_string()));
        match net.to_ascii_lowercase().as_str() {
            "ws" => {
                if let Some(ws) = ss.get("wsSettings") {
                    if let Some(p) = non_empty_str(ws.get("path")) {
                        params.push(("path", p.to_string()));
                    }
                    if let Some(h) = non_empty_str(
                        ws.get("headers")
                            .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
                            .or_else(|| ws.get("host")),
                    ) {
                        params.push(("host", h.to_string()));
                    }
                }
            }
            "grpc" => {
                if let Some(grpc) = ss.get("grpcSettings")
                    && let Some(sn) = non_empty_str(grpc.get("serviceName"))
                {
                    params.push(("serviceName", sn.to_string()));
                }
            }
            "httpupgrade" => {
                if let Some(hu) = ss.get("httpupgradeSettings") {
                    if let Some(p) = non_empty_str(hu.get("path")) {
                        params.push(("path", p.to_string()));
                    }
                    if let Some(h) = non_empty_str(hu.get("host")) {
                        params.push(("host", h.to_string()));
                    }
                }
            }
            "xhttp" | "splithttp" => {
                if let Some(xh) = ss
                    .get("xhttpSettings")
                    .or_else(|| ss.get("splithttpSettings"))
                {
                    if let Some(p) = non_empty_str(xh.get("path")) {
                        params.push(("path", p.to_string()));
                    }
                    if let Some(h) = non_empty_str(xh.get("host")) {
                        params.push(("host", h.to_string()));
                    }
                    if let Some(m) = non_empty_str(xh.get("mode")) {
                        params.push(("mode", m.to_string()));
                    }
                }
            }
            "tcp" => {
                if let Some(req) = ss
                    .get("tcpSettings")
                    .and_then(|t| t.get("header"))
                    .and_then(|h| h.get("request"))
                {
                    if let Some(p) = req
                        .get("path")
                        .and_then(Value::as_array)
                        .and_then(|a| non_empty_str(a.first()))
                    {
                        params.push(("path", p.to_string()));
                    }
                    if let Some(h) = req
                        .get("headers")
                        .and_then(|hdr| hdr.get("Host").or_else(|| hdr.get("host")))
                        .and_then(Value::as_array)
                        .and_then(|a| non_empty_str(a.first()))
                    {
                        params.push(("host", h.to_string()));
                    }
                }
            }
            _ => {}
        }
    }

    if let Some(sec) = non_empty_str(ss.get("security")) {
        match sec.to_ascii_lowercase().as_str() {
            "tls" => {
                params.push(("security", "tls".to_string()));
                if let Some(tls) = ss.get("tlsSettings") {
                    if let Some(sni) = non_empty_str(tls.get("serverName")).or_else(|| {
                        tls.get("serverNames")
                            .and_then(Value::as_array)
                            .and_then(|a| non_empty_str(a.first()))
                    }) {
                        params.push(("sni", sni.to_string()));
                    }
                    if let Some(fp) = non_empty_str(tls.get("fingerprint")) {
                        params.push(("fp", fp.to_string()));
                    }
                    if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                        let vals: Vec<&str> = alpn
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !vals.is_empty() {
                            params.push(("alpn", vals.join(",")));
                        }
                    }
                    if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
                        params.push(("allowInsecure", "1".to_string()));
                    }
                    if let Some(pcs) = non_empty_str(tls.get("pinnedPeerCertSha256")) {
                        params.push(("pcs", pcs.to_string()));
                    }
                }
            }
            "reality" => {
                params.push(("security", "reality".to_string()));
                if let Some(r) = ss.get("realitySettings") {
                    if let Some(sni) = non_empty_str(r.get("serverName")).or_else(|| {
                        r.get("serverNames")
                            .and_then(Value::as_array)
                            .and_then(|a| non_empty_str(a.first()))
                    }) {
                        params.push(("sni", sni.to_string()));
                    }
                    if let Some(pbk) = non_empty_str(r.get("publicKey")) {
                        params.push(("pbk", pbk.to_string()));
                    }
                    if let Some(sid) = non_empty_str(r.get("shortId")) {
                        params.push(("sid", sid.to_string()));
                    }
                    if let Some(fp) = non_empty_str(r.get("fingerprint")) {
                        params.push(("fp", fp.to_string()));
                    }
                    if let Some(spx) = non_empty_str(r.get("spiderX")) {
                        params.push(("spx", spx.to_string()));
                    }
                }
            }
            "none" => {
                params.push(("security", "none".to_string()));
            }
            _ => {}
        }
    }
}

fn non_empty_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn json_port(v: Option<&Value>) -> Option<u16> {
    let val = v?;
    let port = if let Some(n) = val.as_u64() {
        u16::try_from(n).ok()?
    } else {
        let s = val.as_str()?;
        s.trim().parse::<u16>().ok()?
    };
    if port == 0 { None } else { Some(port) }
}

fn append_uri_query_and_remark(uri: &mut String, params: &[(&str, String)], remark: Option<&str>) {
    if !params.is_empty() {
        uri.push('?');
        for (i, (k, v)) in params.iter().enumerate() {
            if i > 0 {
                uri.push('&');
            }
            let _ = write!(uri, "{k}={}", percent_encode(v));
        }
    }
    if let Some(r) = remark.map(str::trim).filter(|s| !s.is_empty()) {
        uri.push('#');
        uri.push_str(&percent_encode(r));
    }
}

fn singbox_outbound_to_uri(ob: &Value) -> Option<String> {
    let kind = ob.get("type")?.as_str()?.to_ascii_lowercase();
    let tag = ob
        .get("tag")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let server = ob.get("server").and_then(Value::as_str)?;
    let port = ob.get("server_port").and_then(Value::as_u64)? as u16;
    if port == 0 {
        return None;
    }
    let host_disp = format_host(server);
    let mut uri = String::new();
    let mut params: Vec<(&str, String)> = Vec::new();

    match kind.as_str() {
        "vless" => {
            let uuid = ob.get("uuid").and_then(Value::as_str)?;
            let _ = write!(&mut uri, "vless://{uuid}@{host_disp}:{port}");
            if let Some(flow) = ob.get("flow").and_then(Value::as_str) {
                params.push(("flow", flow.to_string()));
            }
            append_singbox_tls_transport_params(ob, &mut params);
        }
        "trojan" => {
            let pw = percent_encode(ob.get("password").and_then(Value::as_str)?);
            let _ = write!(&mut uri, "trojan://{pw}@{host_disp}:{port}");
            append_singbox_tls_transport_params(ob, &mut params);
        }
        "hysteria2" => {
            let pw = percent_encode(ob.get("password").and_then(Value::as_str)?);
            let _ = write!(&mut uri, "hy2://{pw}@{host_disp}:{port}");
            if let Some(obfs) = ob.get("obfs") {
                if let Some(t) = obfs.get("type").and_then(Value::as_str) {
                    params.push(("obfs", t.to_string()));
                }
                if let Some(op) = obfs.get("password").and_then(Value::as_str) {
                    params.push(("obfs-password", op.to_string()));
                }
            }
            append_singbox_tls_transport_params(ob, &mut params);
        }
        "shadowsocks" => {
            let method = percent_encode(ob.get("method").and_then(Value::as_str)?);
            let pw = percent_encode(ob.get("password").and_then(Value::as_str)?);
            let _ = write!(&mut uri, "ss://{method}:{pw}@{host_disp}:{port}");
            if let Some(plugin) = ob.get("plugin").and_then(Value::as_str) {
                let mut val = plugin.to_string();
                if let Some(opts) = ob.get("plugin_opts").and_then(Value::as_str)
                    && !opts.is_empty()
                {
                    val.push(';');
                    val.push_str(opts);
                }
                params.push(("plugin", val));
            }
        }
        "wireguard" => {
            let priv_k = ob.get("private_key").and_then(Value::as_str)?;
            let pub_k = ob.get("peer_public_key").and_then(Value::as_str)?;
            let _ = write!(&mut uri, "wg://{host_disp}:{port}");
            params.push(("private_key", priv_k.to_string()));
            params.push(("public_key", pub_k.to_string()));
            if let Some(psk) = ob.get("pre_shared_key").and_then(Value::as_str) {
                params.push(("preshared_key", psk.to_string()));
            }
            if let Some(addrs) = ob.get("local_address").and_then(Value::as_array) {
                let csv: Vec<&str> = addrs.iter().filter_map(Value::as_str).collect();
                if !csv.is_empty() {
                    params.push(("address", csv.join(",")));
                }
            }
            if let Some(mtu) = ob.get("mtu").and_then(Value::as_u64) {
                params.push(("mtu", mtu.to_string()));
            }
        }
        "socks" | "http" => {
            let scheme = if kind == "socks" { "socks5" } else { "http" };
            let _ = write!(&mut uri, "{scheme}://");
            if let Some(u) = ob.get("username").and_then(Value::as_str) {
                let p = ob.get("password").and_then(Value::as_str).unwrap_or("");
                let _ = write!(&mut uri, "{}:{}@", percent_encode(u), percent_encode(p));
            }
            let _ = write!(&mut uri, "{host_disp}:{port}");
        }
        _ => return None,
    }

    if !params.is_empty() {
        uri.push('?');
        for (i, (k, v)) in params.iter().enumerate() {
            if i > 0 {
                uri.push('&');
            }
            let _ = write!(&mut uri, "{k}={}", percent_encode(v));
        }
    }
    if let Some(t) = tag {
        uri.push('#');
        uri.push_str(&percent_encode(t));
    }
    Some(uri)
}

fn append_singbox_tls_transport_params(ob: &Value, params: &mut Vec<(&'static str, String)>) {
    if let Some(tls) = ob.get("tls")
        && tls.get("enabled").and_then(Value::as_bool).unwrap_or(true)
    {
        if let Some(sni) = tls.get("server_name").and_then(Value::as_str) {
            params.push(("sni", sni.to_string()));
        }
        if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
            params.push(("allowInsecure", "1".to_string()));
        }
        if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
            let vals: Vec<&str> = alpn.iter().filter_map(Value::as_str).collect();
            if !vals.is_empty() {
                params.push(("alpn", vals.join(",")));
            }
        }
        if let Some(fp) = tls
            .get("utls")
            .and_then(|u| u.get("fingerprint"))
            .and_then(Value::as_str)
        {
            params.push(("fp", fp.to_string()));
        }
        if let Some(r) = tls.get("reality")
            && r.get("enabled").and_then(Value::as_bool) == Some(true)
        {
            params.push(("security", "reality".to_string()));
            if let Some(pbk) = r.get("public_key").and_then(Value::as_str) {
                params.push(("pbk", pbk.to_string()));
            }
            if let Some(sid) = r.get("short_id").and_then(Value::as_str) {
                params.push(("sid", sid.to_string()));
            }
        } else {
            params.push(("security", "tls".to_string()));
        }
    }
    if let Some(tr) = ob.get("transport")
        && let Some(t) = tr.get("type").and_then(Value::as_str)
    {
        params.push(("type", t.to_string()));
        if let Some(p) = tr.get("path").and_then(Value::as_str) {
            params.push(("path", p.to_string()));
        }
        if let Some(h) = tr
            .get("headers")
            .and_then(|hdr| hdr.get("Host"))
            .and_then(Value::as_str)
            .or_else(|| tr.get("host").and_then(Value::as_str))
        {
            params.push(("host", h.to_string()));
        }
        if let Some(sn) = tr.get("service_name").and_then(Value::as_str) {
            params.push(("serviceName", sn.to_string()));
        }
    }
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn strip_scheme_ascii<'a>(input: &'a str, scheme: &str) -> Option<&'a str> {
    if input
        .get(..scheme.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
    {
        Some(&input[scheme.len()..])
    } else {
        None
    }
}

fn split_fragment(input: &str) -> Result<(&str, Option<String>), RouterError> {
    match input.split_once('#') {
        Some((before, frag)) => {
            let decoded = percent_decode(frag)?;
            let remark = if decoded.is_empty() {
                None
            } else {
                Some(decoded)
            };
            Ok((before, remark))
        }
        None => Ok((input, None)),
    }
}

fn split_query(input: &str) -> (&str, Option<&str>) {
    match input.split_once('?') {
        Some((before, query)) => (before, Some(query)),
        None => (input, None),
    }
}

fn parse_query_pairs(query: &str) -> Result<Vec<(String, String)>, RouterError> {
    let mut pairs = Vec::new();
    for part in query.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        pairs.push((percent_decode(k)?, percent_decode(v)?));
    }
    Ok(pairs)
}

fn parse_ss_userinfo(userinfo: &str) -> Result<(String, String), RouterError> {
    if userinfo.is_empty() {
        return Err(RouterError::InvalidVpnUri(
            "ss:// userinfo cannot be empty".into(),
        ));
    }
    if userinfo.contains(':') {
        let (m, p) = split_method_password(userinfo)?;
        return Ok((percent_decode(&m)?, percent_decode(&p)?));
    }
    let decoded_bytes = decode_base64_flexible(userinfo)?;
    let decoded = String::from_utf8(decoded_bytes).map_err(|_| {
        RouterError::InvalidVpnUri("ss:// userinfo base64 is not valid UTF-8".into())
    })?;
    split_method_password(&decoded)
}

fn split_method_password(creds: &str) -> Result<(String, String), RouterError> {
    let (method, password) = creds.split_once(':').ok_or_else(|| {
        RouterError::InvalidVpnUri("ss:// credentials missing ':' separator".into())
    })?;
    Ok((method.to_string(), password.to_string()))
}

fn parse_host_port(raw: &str) -> Result<(String, u16), RouterError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RouterError::InvalidVpnUri("missing host:port".into()));
    }

    if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let close = after_bracket.find(']').ok_or_else(|| {
            RouterError::InvalidVpnUri("unclosed IPv6 bracket in host:port".into())
        })?;
        let host = after_bracket[..close].trim();
        let rest = &after_bracket[close + 1..];
        let port_str = rest
            .strip_prefix(':')
            .ok_or_else(|| RouterError::InvalidVpnUri("missing port after IPv6 address".into()))?;
        validate_host(host)?;
        let port = parse_nonzero_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| RouterError::InvalidVpnUri("endpoint must be host:port".into()))?;
    if host.contains(':') {
        return Err(RouterError::InvalidVpnUri(
            "unbracketed IPv6 address in host:port".into(),
        ));
    }
    validate_host(host)?;
    let port = parse_nonzero_port(port_str)?;
    Ok((host.to_string(), port))
}

fn validate_host(host: &str) -> Result<(), RouterError> {
    if host.is_empty()
        || host.len() > 255
        || host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '@'))
    {
        return Err(RouterError::InvalidVpnUri(format!(
            "invalid server host '{host}'"
        )));
    }
    Ok(())
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, RouterError> {
    let port: u16 = port_str
        .trim()
        .parse()
        .map_err(|_| RouterError::InvalidVpnUri(format!("invalid port '{port_str}'")))?;
    if port == 0 {
        return Err(RouterError::InvalidVpnUri("port cannot be 0".into()));
    }
    Ok(port)
}

fn format_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn extend_csv(dest: &mut Vec<String>, raw: &str) {
    for item in raw.split(',') {
        let trimmed = item.trim();
        if !trimmed.is_empty() {
            dest.push(trimmed.to_string());
        }
    }
}

fn is_valid_uuid(uuid: &str) -> bool {
    let bytes = uuid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub(crate) fn percent_decode(input: &str) -> Result<String, RouterError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(RouterError::InvalidVpnUri(
                    "incomplete percent-encoding sequence".into(),
                ));
            }
            let hi = hex_val(bytes[i + 1]).ok_or_else(|| {
                RouterError::InvalidVpnUri("invalid hex digit in percent-encoding".into())
            })?;
            let lo = hex_val(bytes[i + 2]).ok_or_else(|| {
                RouterError::InvalidVpnUri("invalid hex digit in percent-encoding".into())
            })?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| RouterError::InvalidVpnUri("percent-decoded text is not valid UTF-8".into()))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_base64_flexible(input: &str) -> Result<Vec<u8>, RouterError> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 4 == 1 {
        return Err(RouterError::InvalidVpnUri("invalid base64 length".into()));
    }

    let mut out = Vec::with_capacity((cleaned.len() * 3) / 4);
    let mut i = 0;
    while i < cleaned.len() {
        let rem = cleaned.len() - i;
        let c0 = cleaned[i];
        let c1 = cleaned[i + 1];
        let c2 = if rem > 2 { cleaned[i + 2] } else { b'=' };
        let c3 = if rem > 3 { cleaned[i + 3] } else { b'=' };

        let v0 = b64_val(c0)?;
        let v1 = b64_val(c1)?;
        out.push((v0 << 2) | (v1 >> 4));

        if c2 != b'=' {
            let v2 = b64_val(c2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 != b'=' {
                let v3 = b64_val(c3)?;
                out.push((v2 << 6) | v3);
            }
        } else if c3 != b'=' {
            return Err(RouterError::InvalidVpnUri("invalid base64 padding".into()));
        }

        i += 4;
    }

    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, RouterError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' | b'-' => Ok(62),
        b'/' | b'_' => Ok(63),
        _ => Err(RouterError::InvalidVpnUri(format!(
            "invalid base64 character '{}'",
            b as char
        ))),
    }
}

pub(crate) fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::strip_scheme_ascii;

    #[test]
    fn strip_scheme_ascii_does_not_panic_on_multibyte_utf8() {
        assert_eq!(strip_scheme_ascii("абвгд", "vless://"), None);
        assert_eq!(strip_scheme_ascii("🇩🇪🚀", "trojan://"), None);
        assert_eq!(strip_scheme_ascii("VLESS://abc", "vless://"), Some("abc"));
    }
}
