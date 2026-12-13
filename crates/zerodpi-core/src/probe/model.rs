use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeProtocol {
    Tls12,
    Tls13,
    Http2Bulk,
    Quic,
    DiscordUdp,
}

impl ProbeProtocol {
    pub fn short_name(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS1.2",
            Self::Tls13 => "TLS1.3",
            Self::Http2Bulk => "H2/64KB",
            Self::Quic => "QUIC",
            Self::DiscordUdp => "UDP-Voice",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeVerdict {
    Ok,
    DpiRst,
    DpiTlsTimeout,
    Dpi16KbFreeze,
    NeedsTunnel,
    ProtocolUnsupported,
    OtherError,
    DnsError,
    DnsSpoofed,
    ConnRefused,
    BrokenIpv6,
    MtuBlackhole,
    IpBlocked,
    WhitelistSuspected,
}

impl ProbeVerdict {
    pub fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }

    pub fn is_dpi_block(self) -> bool {
        matches!(
            self,
            Self::DpiRst | Self::DpiTlsTimeout | Self::Dpi16KbFreeze
        )
    }

    pub fn is_tunnel_candidate(self) -> bool {
        matches!(self, Self::IpBlocked | Self::NeedsTunnel)
    }

    pub fn diagnosis_ru(self) -> &'static str {
        match self {
            Self::Ok => "Доступен",
            Self::DpiRst => "DPI (RST/сброс)",
            Self::DpiTlsTimeout => "DPI (таймаут TLS)",
            Self::Dpi16KbFreeze => "Обрыв на ~16 КБ (ТСПУ)",
            Self::NeedsTunnel => "Блокировка IP (нужен релей/VPN)",
            Self::ProtocolUnsupported => "Протокол не поддерживается",
            Self::OtherError => "Прочая ошибка соединения",
            Self::DnsError => "Ошибка DNS (домен не найден/таймаут DNS)",
            Self::DnsSpoofed => "Подмена DNS (заглушка)",
            Self::ConnRefused => "Порт закрыт / отказ соединения",
            Self::BrokenIpv6 => "Сломанный IPv6 у провайдера",
            Self::MtuBlackhole => "Потеря крупных пакетов (MTU)",
            Self::IpBlocked => "Блокировка IP (нужен релей/VPN)",
            Self::WhitelistSuspected => "Подозрение на белые списки (CF/релей тоже недоступен)",
        }
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::DpiRst => "DPI_RST",
            Self::DpiTlsTimeout => "DPI_TMO",
            Self::Dpi16KbFreeze => "16KB_FRZ",
            Self::NeedsTunnel => "TUNNEL",
            Self::ProtocolUnsupported => "UNSUP",
            Self::OtherError => "ERR",
            Self::DnsError => "DNS_ERR",
            Self::DnsSpoofed => "DNS_SPOOF",
            Self::ConnRefused => "CONN_REF",
            Self::BrokenIpv6 => "BROKEN_V6",
            Self::MtuBlackhole => "MTU_DROP",
            Self::IpBlocked => "IP_BLK",
            Self::WhitelistSuspected => "WHITELIST",
        }
    }
}

/// Strictly metadata-only sample of a single probe execution (never stores response bodies).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleProbeSample {
    pub verdict: ProbeVerdict,
    pub latency_ms: u64,
    pub bytes_read: usize,
    pub http_status: Option<u16>,
    pub alpn: Option<String>,
    pub error_code: Option<String>,
    #[serde(default)]
    pub throughput_kbps: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatedProbeResult {
    pub protocol: ProbeProtocol,
    pub verdict: ProbeVerdict,
    pub median_latency_ms: u64,
    pub median_bytes_read: usize,
    pub attempts: usize,
    pub successes: usize,
    pub alpn: Option<String>,
    pub http_status: Option<u16>,
    #[serde(default)]
    pub median_throughput_kbps: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Ok,
    PartialBypass,
    DpiBlocked,
    Freeze16Kb,
    NeedsTunnel,
    DnsError,
    DnsSpoofed,
    ConnRefused,
    BrokenIpv6,
    MtuBlackhole,
    IpBlocked,
    WhitelistSuspected,
}

impl DomainStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::PartialBypass => "PARTIAL",
            Self::DpiBlocked => "DPI_BLOCKED",
            Self::Freeze16Kb => "16KB_FREEZE",
            Self::NeedsTunnel => "NEEDS_TUNNEL",
            Self::DnsError => "DNS_ERROR",
            Self::DnsSpoofed => "DNS_SPOOFED",
            Self::ConnRefused => "CONN_REFUSED",
            Self::BrokenIpv6 => "BROKEN_IPV6",
            Self::MtuBlackhole => "MTU_BLACKHOLE",
            Self::IpBlocked => "IP_BLOCKED",
            Self::WhitelistSuspected => "WHITELIST",
        }
    }

    pub fn diagnosis_ru(self) -> &'static str {
        match self {
            Self::Ok => "Доступен",
            Self::PartialBypass => "Частично доступен",
            Self::DpiBlocked => "Блокировка DPI",
            Self::Freeze16Kb => "Обрыв на ~16 КБ (ТСПУ)",
            Self::NeedsTunnel => "Блокировка IP (нужен релей/VPN)",
            Self::DnsError => "Ошибка DNS (домен не найден/таймаут DNS)",
            Self::DnsSpoofed => "Подмена DNS (заглушка)",
            Self::ConnRefused => "Порт закрыт / отказ соединения",
            Self::BrokenIpv6 => "Сломанный IPv6 у провайдера",
            Self::MtuBlackhole => "Потеря крупных пакетов (MTU)",
            Self::IpBlocked => "Блокировка IP (нужен релей/VPN)",
            Self::WhitelistSuspected => "Подозрение на белые списки (CF/релей тоже недоступен)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainReport {
    pub name: String,
    pub host: String,
    pub weight: f64,
    pub status: DomainStatus,
    pub probes: Vec<AggregatedProbeResult>,
    pub domain_score: f64,
    pub median_latency_ms: u64,
    #[serde(default)]
    pub throughput_mbps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub timestamp: String,
    pub interface_mode: String,
    pub direct_if_index: Option<u32>,
    pub fitness: f64,
    pub raw_success_ratio: f64,
    pub latency_penalty: f64,
    pub complexity_penalty: f64,
    pub domains: Vec<DomainReport>,
    pub needs_tunnel: Vec<String>,
    #[serde(default)]
    pub invalid_policy: bool,
    #[serde(default)]
    pub network_down: bool,
    #[serde(default)]
    pub avg_throughput_mbps: Option<f64>,
    #[serde(default)]
    pub throughput_penalty: f64,
    #[serde(default)]
    pub broken_ipv6_detected: bool,
    #[serde(default)]
    pub whitelist_suspected: bool,
    #[serde(default)]
    pub diagnosis_summary: Vec<String>,
}
