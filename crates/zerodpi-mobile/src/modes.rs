//! Android compatibility modes, configuration validation, Happ/sing-box chain
//! generation, and sync bundle parsing for ZeroDPI Mobile.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zerodpi_core::TargetSpec;
use zerodpi_core::probe::DomainStatus;
use zerodpi_engine::genome::StrategyGenome;

/// Maximum allowed TLS ClientHello split chunk length in bytes.
pub const MAX_SPLIT_CHUNK_LEN: usize = 1500;

/// Errors produced by ZeroDPI Mobile configuration, runtime, or FFI operations.
#[derive(Debug, Error)]
pub enum MobileError {
    #[error("invalid mobile configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid strategy share code: {0}")]
    InvalidShareCode(String),
    #[error("invalid sync bundle: {0}")]
    InvalidSyncBundle(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Supported Android deployment compatibility modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AndroidCompatMode {
    /// Local SOCKS5/desync + embedded TG WS proxy running alongside Happ/VPN.
    #[default]
    ModeAStandaloneProxy,
    /// Full Android `VpnService` mode with disallowed banking/game package bypass.
    ModeBUnifiedVpn,
    /// `sing-box` / Happ outbound chain pointing to ZeroDPI local SOCKS5 (`127.0.0.1:<port>`).
    ModeCHappChain,
}

impl AndroidCompatMode {
    /// Returns the canonical snake_case identifier for this mode.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ModeAStandaloneProxy => "mode_a_standalone_proxy",
            Self::ModeBUnifiedVpn => "mode_b_unified_vpn",
            Self::ModeCHappChain => "mode_c_happ_chain",
        }
    }
}

/// Default Android application packages excluded from VPN routing in Mode B
/// (Russian banks, government services, e-commerce, and competitive games).
pub const DEFAULT_DISALLOWED_ANDROID_PACKAGES: &[&str] = &[
    // Banking & finance
    "ru.sberbankmobile",
    "com.idamob.tinkoff.android",
    "ru.vtb24.mobilebanking.android",
    "ru.alfabank.mobile.android",
    "ru.gazprombank.android.mobilebank.app",
    "ru.raiffeisennews",
    "ru.bspb",
    "ru.sovcombank.halva",
    // Government & public services
    "ru.gosuslugi.pos",
    "ru.rostel",
    "ru.nalog.lkfl",
    // E-commerce & marketplaces
    "com.wildberries.ru",
    "ru.ozon.app.android",
    "com.avito.android",
    "ru.yandex.market",
    // Competitive mobile games (low-latency anti-cheat sensitivity)
    "com.dts.freefireth",
    "com.tencent.ig",
    "com.riotgames.league.wildrift",
    "com.mobile.legends",
    "com.activision.callofduty.shooter",
    "com.supercell.brawlstars",
    "com.miHoYo.GenshinImpact",
];

/// Configuration payload shared between Android/Kotlin UI and the Rust mobile core.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MobileConfig {
    pub mode: AndroidCompatMode,
    pub listen_addr: String,
    pub tg_proxy_addr: Option<String>,
    pub upstream_vpn_socks: Option<String>,
    pub strategy_share_code: Option<String>,
    pub split_chunk_len: usize,
    pub fake_ttl: Option<u8>,
    pub disallowed_packages: Vec<String>,
    pub custom_targets: Vec<TargetSpec>,
}

impl Default for MobileConfig {
    fn default() -> Self {
        Self {
            mode: AndroidCompatMode::ModeAStandaloneProxy,
            listen_addr: "127.0.0.1:10808".to_string(),
            tg_proxy_addr: Some("127.0.0.1:1080".to_string()),
            upstream_vpn_socks: None,
            strategy_share_code: None,
            split_chunk_len: 2,
            fake_ttl: None,
            disallowed_packages: DEFAULT_DISALLOWED_ANDROID_PACKAGES
                .iter()
                .map(|pkg| (*pkg).to_string())
                .collect(),
            custom_targets: Vec::new(),
        }
    }
}

impl PartialEq for MobileConfig {
    fn eq(&self, other: &Self) -> bool {
        self.mode == other.mode
            && self.listen_addr == other.listen_addr
            && self.tg_proxy_addr == other.tg_proxy_addr
            && self.upstream_vpn_socks == other.upstream_vpn_socks
            && self.strategy_share_code == other.strategy_share_code
            && self.split_chunk_len == other.split_chunk_len
            && self.fake_ttl == other.fake_ttl
            && self.disallowed_packages == other.disallowed_packages
            && targets_equal(&self.custom_targets, &other.custom_targets)
    }
}

impl Eq for MobileConfig {}

fn targets_equal(a: &[TargetSpec], b: &[TargetSpec]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.iter()).all(|(lhs, rhs)| {
            lhs.name == rhs.name
                && lhs.host == rhs.host
                && lhs.port == rhs.port
                && lhs.path == rhs.path
                && lhs.weight.to_bits() == rhs.weight.to_bits()
                && lhs.tls12 == rhs.tls12
                && lhs.tls13 == rhs.tls13
                && lhs.http2 == rhs.http2
                && lhs.bulk_64kb == rhs.bulk_64kb
                && lhs.quic == rhs.quic
                && lhs.discord_udp == rhs.discord_udp
        })
}

impl MobileConfig {
    /// Validates all socket addresses, desync bounds, package names, targets,
    /// and any embedded `zdpi1:...` strategy share code.
    pub fn validate(&self) -> Result<(), MobileError> {
        parse_socket_addr("listen_addr", &self.listen_addr)?;

        if let Some(ref tg_addr) = self.tg_proxy_addr {
            parse_socket_addr("tg_proxy_addr", tg_addr)?;
        }

        if let Some(ref upstream) = self.upstream_vpn_socks {
            let addr = parse_socket_addr("upstream_vpn_socks", upstream)?;
            if addr.port() == 0 {
                return Err(MobileError::InvalidConfig(
                    "upstream_vpn_socks port must be non-zero".to_string(),
                ));
            }
        }

        if self.split_chunk_len > MAX_SPLIT_CHUNK_LEN {
            return Err(MobileError::InvalidConfig(format!(
                "split_chunk_len ({}) exceeds maximum {MAX_SPLIT_CHUNK_LEN}",
                self.split_chunk_len
            )));
        }

        if let Some(ttl) = self.fake_ttl
            && ttl == 0
        {
            return Err(MobileError::InvalidConfig(
                "fake_ttl must be within 1..=255".to_string(),
            ));
        }

        if let Some(ref share_code) = self.strategy_share_code {
            let trimmed = share_code.trim();
            if trimmed.is_empty() {
                return Err(MobileError::InvalidShareCode(
                    "strategy_share_code must not be empty when specified".to_string(),
                ));
            }
            StrategyGenome::from_share_code(trimmed).map_err(MobileError::InvalidShareCode)?;
        }

        for pkg in &self.disallowed_packages {
            let trimmed = pkg.trim();
            if trimmed.is_empty() || trimmed != pkg || pkg.chars().any(char::is_whitespace) {
                return Err(MobileError::InvalidConfig(format!(
                    "invalid Android package name '{pkg}'"
                )));
            }
            if !pkg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
            {
                return Err(MobileError::InvalidConfig(format!(
                    "Android package name contains invalid characters: '{pkg}'"
                )));
            }
        }

        for target in &self.custom_targets {
            if target.name.trim().is_empty() {
                return Err(MobileError::InvalidConfig(
                    "custom target name must not be empty".to_string(),
                ));
            }
            if target.host.trim().is_empty() || target.host.chars().any(char::is_whitespace) {
                return Err(MobileError::InvalidConfig(format!(
                    "custom target '{}' has invalid host '{}'",
                    target.name, target.host
                )));
            }
            if target.port == 0 {
                return Err(MobileError::InvalidConfig(format!(
                    "custom target '{}' port must be non-zero",
                    target.name
                )));
            }
        }

        Ok(())
    }

    /// Parses `listen_addr` into a [`SocketAddr`].
    pub fn parsed_listen_addr(&self) -> Result<SocketAddr, MobileError> {
        parse_socket_addr("listen_addr", &self.listen_addr)
    }

    /// Parses `tg_proxy_addr`, if present, into a [`SocketAddr`].
    pub fn parsed_tg_proxy_addr(&self) -> Result<Option<SocketAddr>, MobileError> {
        self.tg_proxy_addr
            .as_deref()
            .map(|s| parse_socket_addr("tg_proxy_addr", s))
            .transpose()
    }
}

fn parse_socket_addr(field: &str, raw: &str) -> Result<SocketAddr, MobileError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidConfig(format!(
            "{field} must not be empty"
        )));
    }
    trimmed
        .parse::<SocketAddr>()
        .map_err(|e| MobileError::InvalidConfig(format!("invalid {field} '{raw}': {e}")))
}

fn normalize_loopback_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) if v4.is_unspecified() => "127.0.0.1".to_string(),
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) if v6.is_unspecified() => "::1".to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

/// Emits a valid `sing-box` / Happ JSON configuration chaining an outbound
/// SOCKS5 hop through `127.0.0.1:<port>` (Mode C).
pub fn generate_happ_chain_config(cfg: &MobileConfig) -> Result<String, MobileError> {
    cfg.validate()?;

    let listen = cfg.parsed_listen_addr()?;
    if listen.port() == 0 {
        return Err(MobileError::InvalidConfig(
            "listen_addr port must be non-zero for Happ chain export".to_string(),
        ));
    }

    let server_host = match listen.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() || v4.is_loopback() => "127.0.0.1".to_string(),
        other => normalize_loopback_host(other),
    };

    let mut zerodpi_socks = serde_json::json!({
        "type": "socks",
        "tag": "zerodpi-socks",
        "server": server_host,
        "server_port": listen.port(),
        "version": "5"
    });

    let mut outbounds = Vec::new();
    if let Some(ref upstream_raw) = cfg.upstream_vpn_socks {
        let upstream = parse_socket_addr("upstream_vpn_socks", upstream_raw)?;
        zerodpi_socks["detour"] = serde_json::Value::String("upstream-vpn-socks".to_string());
        outbounds.push(zerodpi_socks);
        outbounds.push(serde_json::json!({
            "type": "socks",
            "tag": "upstream-vpn-socks",
            "server": normalize_loopback_host(upstream.ip()),
            "server_port": upstream.port(),
            "version": "5"
        }));
    } else {
        outbounds.push(zerodpi_socks);
    }

    let mut rules = vec![serde_json::json!({
        "ip_is_private": true,
        "outbound": "direct"
    })];

    if let Some(tg_addr) = cfg.parsed_tg_proxy_addr()?
        && tg_addr.port() != 0
        && tg_addr != listen
    {
        outbounds.push(serde_json::json!({
            "type": "socks",
            "tag": "zerodpi-tg-ws",
            "server": normalize_loopback_host(tg_addr.ip()),
            "server_port": tg_addr.port(),
            "version": "5"
        }));
        rules.push(serde_json::json!({
            "ip_cidr": [
                "149.154.160.0/20",
                "91.108.4.0/22",
                "91.108.8.0/22",
                "91.108.12.0/22",
                "91.108.16.0/22",
                "91.108.20.0/22",
                "91.108.56.0/22",
                "91.105.192.0/23",
                "185.76.151.0/24"
            ],
            "outbound": "zerodpi-tg-ws"
        }));
    }

    outbounds.push(serde_json::json!({
        "type": "direct",
        "tag": "direct"
    }));

    let sing_box = serde_json::json!({
        "log": {
            "level": "warn",
            "timestamp": true
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "tun0",
                "inet4_address": "172.19.0.1/30",
                "mtu": 1400,
                "auto_route": true,
                "sniff": true
            }
        ],
        "outbounds": outbounds,
        "route": {
            "final": "zerodpi-socks",
            "rules": rules
        }
    });

    Ok(serde_json::to_string_pretty(&sing_box)?)
}

/// Embedded Telegram WebSocket proxy section inside a desktop-to-mobile sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncTgProxyConfig {
    pub enabled: bool,
    pub bind_addr: String,
    pub relay_url: Option<String>,
    pub split_chunk_len: usize,
}

impl Default for SyncTgProxyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: "127.0.0.1:1080".to_string(),
            relay_url: None,
            split_chunk_len: 2,
        }
    }
}

/// Diagnostic target status entry carried inside an imported sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTargetObservation {
    pub host: String,
    pub status: DomainStatus,
}

/// Portable sync bundle exchanged between ZeroDPI desktop and Android.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SyncBundle {
    pub version: u32,
    #[serde(alias = "share_code")]
    pub strategy_share_code: Option<String>,
    pub tg_proxy: Option<SyncTgProxyConfig>,
    pub custom_targets: Vec<TargetSpec>,
    pub observations: Vec<SyncTargetObservation>,
}

/// Validated result produced after importing a sync bundle JSON or `zdpi1:...` share code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportedSyncBundle {
    pub strategy_name: Option<String>,
    pub strategy_id: Option<String>,
    pub strategy_share_code: Option<String>,
    pub tg_proxy: SyncTgProxyConfig,
    pub custom_targets: Vec<TargetSpec>,
    pub healthy_observations: usize,
}

/// Parses and validates a desktop sync bundle JSON payload, `zdpi-sync1:...` bundle, or raw `zdpi1:...` share code.
pub fn parse_sync_bundle(raw_input: &str) -> Result<ImportedSyncBundle, MobileError> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidSyncBundle(
            "sync bundle input must not be empty".to_string(),
        ));
    }

    if trimmed.starts_with(zerodpi_core::SYNC_CODE_PREFIX) {
        let (decoded, genome) = zerodpi_core::decode_sync_code(trimmed)
            .map_err(|e| MobileError::InvalidSyncBundle(format!("invalid zdpi-sync1 code: {e}")))?;
        let tg_proxy = SyncTgProxyConfig {
            enabled: decoded.tg_proxy.enabled,
            bind_addr: decoded.tg_proxy.listen_addr,
            relay_url: decoded.tg_proxy.relay_url,
            split_chunk_len: if decoded.tg_proxy.split_client_hello {
                2
            } else {
                0
            },
        };
        parse_socket_addr("tg_proxy.bind_addr", &tg_proxy.bind_addr)?;
        if let Some(ref relay) = tg_proxy.relay_url {
            let relay_trimmed = relay.trim();
            if relay_trimmed.is_empty()
                || (!relay_trimmed.starts_with("wss://") && !relay_trimmed.starts_with("ws://"))
            {
                return Err(MobileError::InvalidSyncBundle(
                    "tg_proxy.relay_url must use ws:// or wss:// scheme".to_string(),
                ));
            }
        }
        return Ok(ImportedSyncBundle {
            strategy_name: Some(genome.name),
            strategy_id: Some(genome.id),
            strategy_share_code: Some(decoded.strategy_share_code),
            tg_proxy,
            custom_targets: Vec::new(),
            healthy_observations: 0,
        });
    }

    let bundle = if trimmed.starts_with("zdpi1:") {
        SyncBundle {
            version: 1,
            strategy_share_code: Some(trimmed.to_string()),
            tg_proxy: Some(SyncTgProxyConfig::default()),
            custom_targets: Vec::new(),
            observations: Vec::new(),
        }
    } else {
        serde_json::from_str::<SyncBundle>(trimmed)
            .map_err(|e| MobileError::InvalidSyncBundle(format!("malformed sync JSON: {e}")))?
    };

    let mut strategy_name = None;
    let mut strategy_id = None;
    let strategy_share_code = bundle
        .strategy_share_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    if let Some(ref code) = strategy_share_code {
        let genome =
            StrategyGenome::from_share_code(code).map_err(MobileError::InvalidShareCode)?;
        strategy_name = Some(genome.name);
        strategy_id = Some(genome.id);
    }

    let tg_proxy = bundle.tg_proxy.unwrap_or_default();
    parse_socket_addr("tg_proxy.bind_addr", &tg_proxy.bind_addr)?;
    if tg_proxy.split_chunk_len > MAX_SPLIT_CHUNK_LEN {
        return Err(MobileError::InvalidSyncBundle(format!(
            "tg_proxy.split_chunk_len ({}) exceeds maximum {MAX_SPLIT_CHUNK_LEN}",
            tg_proxy.split_chunk_len
        )));
    }
    if let Some(ref relay) = tg_proxy.relay_url {
        let relay_trimmed = relay.trim();
        if relay_trimmed.is_empty()
            || (!relay_trimmed.starts_with("wss://") && !relay_trimmed.starts_with("ws://"))
        {
            return Err(MobileError::InvalidSyncBundle(
                "tg_proxy.relay_url must use ws:// or wss:// scheme".to_string(),
            ));
        }
    }

    if strategy_share_code.is_none()
        && !tg_proxy.enabled
        && bundle.custom_targets.is_empty()
        && bundle.observations.is_empty()
    {
        return Err(MobileError::InvalidSyncBundle(
            "sync bundle must contain a strategy_share_code, enabled tg_proxy, targets, or observations"
                .to_string(),
        ));
    }

    for target in &bundle.custom_targets {
        if target.name.trim().is_empty() || target.host.trim().is_empty() || target.port == 0 {
            return Err(MobileError::InvalidSyncBundle(format!(
                "invalid custom target '{}'",
                target.name
            )));
        }
    }

    let healthy_observations = bundle
        .observations
        .iter()
        .filter(|o| o.status == DomainStatus::Ok)
        .count();

    Ok(ImportedSyncBundle {
        strategy_name,
        strategy_id,
        strategy_share_code,
        tg_proxy,
        custom_targets: bundle.custom_targets,
        healthy_observations,
    })
}
