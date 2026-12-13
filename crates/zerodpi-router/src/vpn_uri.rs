//! Zero-dependency parsers, validators, and redaction helpers for personal VPN configs.
//!
//! Supports:
//! - `vless://<uuid>@<host>:<port>?...#<remark>`
//! - `ss://` (legacy base64, SIP002 base64url, and URL-encoded `method:password`)
//! - WireGuard INI (`[Interface]` / `[Peer]`) and `wg://` / `wireguard://` URIs
//! - Upstream proxy URIs (`socks5://[user:pass@]host:port`, `http://[user:pass@]host:port`)

use serde::{Deserialize, Serialize};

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
        let mut network = None;
        let mut fp = None;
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
                    _ => {}
                }
            }
        }
        network = network.or(type_param).or(network_param);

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
    Shadowsocks(ShadowsocksConfig),
    WireGuard(WireGuardConfig),
    UpstreamProxy(UpstreamProxyConfig),
}

impl PersonalVpnProfile {
    /// Auto-detects and parses a VLESS, Shadowsocks, WireGuard, or upstream proxy config.
    pub fn parse(input: &str) -> Result<Self, RouterError> {
        let trimmed = input.trim();
        if strip_scheme_ascii(trimmed, "vless://").is_some() {
            Ok(Self::Vless(VlessConfig::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "ss://").is_some() {
            Ok(Self::Shadowsocks(ShadowsocksConfig::parse(trimmed)?))
        } else if strip_scheme_ascii(trimmed, "wg://").is_some()
            || strip_scheme_ascii(trimmed, "wireguard://").is_some()
            || trimmed.contains("[Interface]")
            || trimmed.contains("[interface]")
        {
            Ok(Self::WireGuard(WireGuardConfig::parse(trimmed)?))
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

    /// Returns a redacted summary that NEVER exposes UUIDs, passwords, or private keys.
    pub fn redacted_summary(&self) -> String {
        match self {
            Self::Vless(cfg) => cfg.redacted_summary(),
            Self::Shadowsocks(cfg) => cfg.redacted_summary(),
            Self::WireGuard(cfg) => cfg.redacted_summary(),
            Self::UpstreamProxy(cfg) => cfg.redacted_summary(),
        }
    }

    /// Returns the primary remote `(server, port)` endpoint for this profile.
    pub fn endpoint(&self) -> (&str, u16) {
        match self {
            Self::Vless(cfg) => (&cfg.server, cfg.port),
            Self::Shadowsocks(cfg) => (&cfg.server, cfg.port),
            Self::WireGuard(cfg) => (&cfg.endpoint_host, cfg.endpoint_port),
            Self::UpstreamProxy(cfg) => (&cfg.host, cfg.port),
        }
    }
}

fn strip_scheme_ascii<'a>(input: &'a str, scheme: &str) -> Option<&'a str> {
    if input.len() >= scheme.len() && input[..scheme.len()].eq_ignore_ascii_case(scheme) {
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
