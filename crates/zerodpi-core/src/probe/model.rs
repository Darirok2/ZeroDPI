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

    pub fn badge(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::DpiRst => "DPI_RST",
            Self::DpiTlsTimeout => "DPI_TMO",
            Self::Dpi16KbFreeze => "16KB_FRZ",
            Self::NeedsTunnel => "TUNNEL",
            Self::ProtocolUnsupported => "UNSUP",
            Self::OtherError => "ERR",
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
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainStatus {
    Ok,
    PartialBypass,
    DpiBlocked,
    Freeze16Kb,
    NeedsTunnel,
}

impl DomainStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::PartialBypass => "PARTIAL",
            Self::DpiBlocked => "DPI_BLOCKED",
            Self::Freeze16Kb => "16KB_FREEZE",
            Self::NeedsTunnel => "NEEDS_TUNNEL",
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
}
