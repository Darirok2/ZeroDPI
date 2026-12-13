use std::collections::HashSet;
use std::path::Path;

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

pub const MAX_PAYLOAD_BYTES: usize = 4096;
pub const MAX_GENOME_ID_LEN: usize = 64;
pub const MAX_GENOME_NAME_LEN: usize = 80;
pub const MAX_BRANCHES: usize = 16;
pub const MAX_BRANCH_VEC_LEN: usize = 8;
pub const MAX_MOD_SPEC_LEN: usize = 128;

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validates a payload reference (`foo.bin`, `0xHEX`, or `!foo.bin`/`!0xHEX`) against strict path traversal and size bounds.
pub fn validate_payload_ref(spec: &str) -> Result<(), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("payload reference must not be empty".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix('!') {
        if rest.trim().is_empty() {
            return Err("negated payload reference must not be empty".to_string());
        }
        return validate_payload_inner(rest.trim());
    }
    validate_payload_inner(trimmed)
}

fn validate_payload_inner(s: &str) -> Result<(), String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || hex.len() % 2 != 0 {
            return Err(format!("invalid hex payload literal '{s}'"));
        }
        if hex.len() > MAX_PAYLOAD_BYTES * 2 {
            return Err(format!(
                "hex payload exceeds maximum {} bytes",
                MAX_PAYLOAD_BYTES
            ));
        }
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("hex payload contains non-hex characters: '{s}'"));
        }
        return Ok(());
    }

    if s.len() > 64 {
        return Err(format!("payload filename exceeds 64 chars: '{s}'"));
    }
    if s.starts_with('.') {
        return Err(format!("payload filename must not start with '.': '{s}'"));
    }
    if s.contains("..") || s.contains('/') || s.contains('\\') || s.contains(':') {
        return Err(format!(
            "payload filename contains disallowed path characters: '{s}'"
        ));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(format!(
            "payload filename contains invalid characters (allowlist A-Za-z0-9_.-): '{s}'"
        ));
    }
    if !s.to_ascii_lowercase().ends_with(".bin") {
        return Err(format!("payload filename must end with .bin: '{s}'"));
    }
    let stem = s.split('.').next().unwrap_or("");
    if WINDOWS_RESERVED_STEMS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(stem))
    {
        return Err(format!("payload filename uses reserved name: '{s}'"));
    }
    Ok(())
}

/// Strictly parses and validates an AutoTTL spec `delta:min-max` (e.g. `2:3-20` or `-2:3-20`) or bare signed delta (`delta`).
/// Rejects malformed specs such as `2:30`, `2:30-10`, `0:0`, `-5:300`, empty strings, or non-numeric input.
pub fn validate_autottl_spec(spec: &str) -> Result<(i16, u8, u8), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("autottl spec must not be empty".to_string());
    }
    if trimmed.len() > 32 {
        return Err("autottl spec too long".to_string());
    }

    let (delta_str, range_opt) = match trimmed.split_once(':') {
        Some((d, r)) => (d.trim(), Some(r.trim())),
        None => (trimmed, None),
    };

    let delta = delta_str
        .parse::<i16>()
        .map_err(|_| format!("invalid autottl delta '{delta_str}'"))?;
    if !(-64..=64).contains(&delta) {
        return Err(format!("autottl delta {delta} out of safe range -64..=64"));
    }

    let (min_ttl, max_ttl) = match range_opt {
        None => (3u8, 20u8),
        Some(range_str) => {
            if range_str.contains(':') {
                return Err(format!("invalid autottl range '{range_str}'"));
            }
            let (min_s, max_s) = range_str.split_once('-').ok_or_else(|| {
                format!("autottl range '{range_str}' must be '<min>-<max>' (e.g. '2:3-20')")
            })?;
            let mn = min_s
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid autottl min TTL '{min_s}'"))?;
            let mx = max_s
                .trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid autottl max TTL '{max_s}'"))?;
            if !(1..=255).contains(&mn) || !(1..=255).contains(&mx) {
                return Err(format!(
                    "autottl bounds {mn}-{mx} out of valid range 1..=255"
                ));
            }
            if mn > mx {
                return Err(format!("autottl min TTL ({mn}) must be <= max TTL ({mx})"));
            }
            (mn as u8, mx as u8)
        }
    };

    Ok((delta, min_ttl, max_ttl))
}

/// Logical traffic branches in ZeroDPI.
///
/// Gaming UDP ports are explicitly excluded by design and cannot be represented
/// as a mutable branch (`GameFilterTCP/UDP` stays locked to dummy port `12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchKind {
    UdpQuic,
    UdpDiscordVoice,
    TcpDiscordMedia,
    TcpGoogle,
    TcpGeneral443,
    TcpGeneral80,
    TcpCloudflare,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesyncAction {
    Fake,
    Multisplit,
    Multidisorder,
    Fakedsplit,
    Fakeddisorder,
    Hostfakesplit,
    Syndata,
    TlsRecordSplit,
    Wssize {
        window: u16,
        scale: u8,
    },
    YoutubeWs {
        window: u16,
        scale: u8,
        cutoff_pkts: u8,
    },
    StreamThrottleBypass {
        max_segment: u16,
        cutoff_bytes: u32,
    },
    InboundRstShield,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FoolingMode {
    None,
    Md5Sig,
    BadSeq,
    BadSum,
    DataNoAck,
    Ts,
    HopByHop,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SplitPos {
    Abs(i32),
    MarkerOffset { marker: String, offset: i32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpIdMode {
    Zero,
    Seq,
    SeqGroup,
    Rnd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchPolicy {
    pub branch: BranchKind,
    pub enabled: bool,
    pub actions: Vec<DesyncAction>,
    pub fooling: Vec<FoolingMode>,
    pub split_pos: Vec<SplitPos>,
    pub repeats: u8,
    pub ttl: Option<u8>,
    pub autottl: Option<String>,
    pub seqovl: Option<u16>,
    pub seqovl_pattern: Option<String>,
    pub fake_payload: Option<String>,
    pub fake_tls_mod: Option<String>,
    pub hostfakesplit_mod: Option<String>,
    pub ip_id: Option<IpIdMode>,
    pub cutoff: Option<String>,
    pub badseq_increment: Option<i64>,
    #[serde(default)]
    pub rst_ttl_threshold: Option<u8>,
}

impl Default for BranchPolicy {
    fn default() -> Self {
        Self {
            branch: BranchKind::TcpGeneral443,
            enabled: false,
            actions: Vec::new(),
            fooling: Vec::new(),
            split_pos: Vec::new(),
            repeats: 1,
            ttl: None,
            autottl: None,
            seqovl: None,
            seqovl_pattern: None,
            fake_payload: None,
            fake_tls_mod: None,
            hostfakesplit_mod: None,
            ip_id: None,
            cutoff: None,
            badseq_increment: None,
            rst_ttl_threshold: None,
        }
    }
}

impl BranchPolicy {
    /// Returns the number of complexity units contributed by this active branch.
    pub fn complexity_units(&self) -> usize {
        if !self.enabled {
            return 0;
        }
        let mut units = 1; // enabled branch
        units += self.actions.len();
        units += self
            .fooling
            .iter()
            .filter(|f| **f != FoolingMode::None)
            .count();
        units += self.split_pos.len();
        if self.repeats > 1 {
            units += (self.repeats as usize).min(12) / 3;
        }
        if self.seqovl.is_some() {
            units += 1;
        }
        if self.fake_payload.is_some() {
            units += 1;
        }
        if self.hostfakesplit_mod.is_some() {
            units += 1;
        }
        units
    }

    pub fn validate(&self, bin_dir: Option<&Path>) -> Vec<String> {
        let mut errors = Vec::new();
        if !self.enabled {
            return errors;
        }

        if self.actions.is_empty() {
            errors.push(format!(
                "{:?}: enabled branch must have at least one action",
                self.branch
            ));
        }
        if self.actions.len() > MAX_BRANCH_VEC_LEN {
            errors.push(format!(
                "{:?}: actions count {} exceeds limit {MAX_BRANCH_VEC_LEN}",
                self.branch,
                self.actions.len()
            ));
        }
        if self.fooling.len() > MAX_BRANCH_VEC_LEN {
            errors.push(format!(
                "{:?}: fooling count {} exceeds limit {MAX_BRANCH_VEC_LEN}",
                self.branch,
                self.fooling.len()
            ));
        }
        if self.split_pos.len() > MAX_BRANCH_VEC_LEN {
            errors.push(format!(
                "{:?}: split_pos count {} exceeds limit {MAX_BRANCH_VEC_LEN}",
                self.branch,
                self.split_pos.len()
            ));
        }
        if let Some(ttl) = self.ttl
            && ttl == 0
        {
            errors.push(format!("{:?}: ttl must be 1..=255", self.branch));
        }

        if self.ttl.is_some() && self.autottl.is_some() {
            errors.push(format!(
                "{:?}: ttl and autottl are mutually exclusive",
                self.branch
            ));
        }
        if let Some(ref auto_spec) = self.autottl
            && let Err(e) = validate_autottl_spec(auto_spec)
        {
            errors.push(format!("{:?}: {e}", self.branch));
        }

        if self.repeats > 20 {
            errors.push(format!(
                "{:?}: repeats={} exceeds safe limit 20",
                self.branch, self.repeats
            ));
        }
        if self.seqovl.unwrap_or(0) > MAX_PAYLOAD_BYTES as u16 {
            errors.push(format!(
                "{:?}: seqovl={} exceeds safe limit {MAX_PAYLOAD_BYTES}",
                self.branch,
                self.seqovl.unwrap_or(0)
            ));
        }
        for (label, val_opt) in [
            ("fake_tls_mod", &self.fake_tls_mod),
            ("hostfakesplit_mod", &self.hostfakesplit_mod),
            ("cutoff", &self.cutoff),
        ] {
            if let Some(v) = val_opt
                && (v.len() > MAX_MOD_SPEC_LEN || v.chars().any(char::is_control))
            {
                errors.push(format!(
                    "{:?}: {label} exceeds length/control limits",
                    self.branch
                ));
            }
        }

        let has_split_seqovl_action = self.actions.iter().any(|a| {
            matches!(
                a,
                DesyncAction::Multisplit
                    | DesyncAction::Multidisorder
                    | DesyncAction::Fakedsplit
                    | DesyncAction::Fakeddisorder
            )
        });
        if self.seqovl.is_some() && !has_split_seqovl_action {
            errors.push(format!(
                "{:?}: seqovl requires multisplit/multidisorder/fakedsplit/fakeddisorder",
                self.branch
            ));
        }

        let has_fooling_consumer = self.actions.iter().any(|a| {
            matches!(
                a,
                DesyncAction::Fake
                    | DesyncAction::Fakedsplit
                    | DesyncAction::Fakeddisorder
                    | DesyncAction::Hostfakesplit
                    | DesyncAction::Syndata
            )
        });
        let has_active_fooling = self.fooling.iter().any(|f| *f != FoolingMode::None);
        if has_active_fooling && !has_fooling_consumer {
            errors.push(format!(
                "{:?}: fooling requires fake/fakedsplit/fakeddisorder/hostfakesplit/syndata",
                self.branch
            ));
        }

        for (field, payload_opt) in [
            ("fake_payload", &self.fake_payload),
            ("seqovl_pattern", &self.seqovl_pattern),
        ] {
            let Some(payload) = payload_opt else {
                continue;
            };
            if let Err(e) = validate_payload_ref(payload) {
                errors.push(format!("{:?}: {field}: {e}", self.branch));
                continue;
            }
            if let Some(dir) = bin_dir
                && is_external_payload_ref(payload)
                && !dir.join(payload.trim()).exists()
            {
                errors.push(format!(
                    "{:?}: missing payload file {} in {}",
                    self.branch,
                    payload,
                    dir.display()
                ));
            }
        }

        if let Some(th) = self.rst_ttl_threshold
            && !(2..=32).contains(&th)
        {
            errors.push(format!(
                "{:?}: rst_ttl_threshold {th} must be within 2..=32",
                self.branch
            ));
        }

        for act in &self.actions {
            match act {
                DesyncAction::YoutubeWs {
                    window,
                    scale,
                    cutoff_pkts,
                } => {
                    if *window < 1 {
                        errors.push(format!("{:?}: youtube_ws window must be >= 1", self.branch));
                    }
                    if *scale > 14 {
                        errors.push(format!(
                            "{:?}: youtube_ws scale {scale} exceeds maximum 14",
                            self.branch
                        ));
                    }
                    if !(1..=64).contains(cutoff_pkts) {
                        errors.push(format!(
                            "{:?}: youtube_ws cutoff_pkts {cutoff_pkts} must be within 1..=64",
                            self.branch
                        ));
                    }
                }
                DesyncAction::StreamThrottleBypass {
                    max_segment,
                    cutoff_bytes,
                } => {
                    if !(256..=1460).contains(max_segment) {
                        errors.push(format!(
                            "{:?}: stream_throttle max_segment {max_segment} must be within 256..=1460",
                            self.branch
                        ));
                    }
                    if !(1024..=1_048_576).contains(cutoff_bytes) {
                        errors.push(format!(
                            "{:?}: stream_throttle cutoff_bytes {cutoff_bytes} must be within 1024..=1048576",
                            self.branch
                        ));
                    }
                }
                _ => {}
            }
        }

        errors
    }
}

fn is_external_payload_ref(s: &str) -> bool {
    let t = s.trim();
    !t.is_empty() && !t.starts_with("0x") && !t.starts_with("0X") && !t.starts_with('!')
}

/// Complete ZeroDPI strategy genome composed of independent protocol branches.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyGenome {
    pub id: String,
    pub name: String,
    pub branches: Vec<BranchPolicy>,
}

impl StrategyGenome {
    /// Computes total complexity units for fitness penalty calculation.
    pub fn complexity_score(&self) -> usize {
        self.branches
            .iter()
            .map(BranchPolicy::complexity_units)
            .sum()
    }

    /// Validates all branches against protocol compatibility rules and optional `bin_dir`.
    pub fn validate(&self, bin_dir: Option<&Path>) -> Result<(), Vec<String>> {
        let mut all_errors = Vec::new();
        if self.id.len() > 96 || self.id.chars().any(char::is_control) {
            all_errors.push("strategy id invalid or exceeds 96 chars".to_string());
        }
        if self.name.len() > 120 || self.name.chars().any(char::is_control) {
            all_errors.push("strategy name invalid or exceeds 120 chars".to_string());
        }
        if self.branches.len() > MAX_BRANCHES {
            all_errors.push(format!(
                "branch count {} exceeds limit {MAX_BRANCHES}",
                self.branches.len()
            ));
        }
        let mut seen = HashSet::new();
        for b in &self.branches {
            if !seen.insert(b.branch) {
                all_errors.push(format!("duplicate branch {:?}", b.branch));
            }
            all_errors.extend(b.validate(bin_dir));
        }
        if all_errors.is_empty() {
            Ok(())
        } else {
            Err(all_errors)
        }
    }

    /// Deterministic SHA-256 hash of normalized branches (used as SQLite cache key).
    pub fn canonical_hash(&self) -> String {
        let mut sorted = self.branches.clone();
        sorted.sort_by_key(|b| b.branch);
        let json = serde_json::to_vec(&sorted).unwrap_or_default();
        let d = digest(&SHA256, &json);
        let mut hex = String::with_capacity(64);
        for byte in d.as_ref() {
            use std::fmt::Write;
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex
    }

    /// Encodes the strategy genome into a portable, URL-safe `zdpi1:...` share code.
    pub fn to_share_code(&self) -> Result<String, String> {
        let json = serde_json::to_vec(self).map_err(|e| format!("serialize genome: {e}"))?;
        Ok(format!("zdpi1:{}", base64url_encode(&json)))
    }

    /// Decodes and validates a `zdpi1:...` share code into a `StrategyGenome`.
    pub fn from_share_code(code: &str) -> Result<Self, String> {
        let trimmed: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        let payload = trimmed
            .strip_prefix("zdpi1:")
            .ok_or_else(|| "share code must start with 'zdpi1:'".to_string())?;
        if payload.is_empty() {
            return Err("empty share code payload".to_string());
        }
        if payload.len() > 24 * 1024 {
            return Err("share code payload too large".to_string());
        }
        let raw = base64url_decode(payload)?;
        if raw.len() > 16 * 1024 {
            return Err("decoded share code exceeds 16 KiB limit".to_string());
        }
        let genome: StrategyGenome =
            serde_json::from_slice(&raw).map_err(|e| format!("invalid genome json: {e}"))?;
        if genome.branches.is_empty() {
            return Err("strategy genome has no branches".to_string());
        }
        genome
            .validate(None)
            .map_err(|errs| format!("invalid strategy genome: {}", errs.join("; ")))?;
        Ok(genome)
    }
}

fn base64url_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(n & 63) as usize] as char);
        }
    }
    out
}

fn base64url_decode(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim_end_matches('=');
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in trimmed.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(format!("invalid base64url character '{}'", b as char)),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if trimmed.len() % 4 == 1 {
        return Err("truncated base64url payload".to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_payload_ref_rejects_traversal_and_accepts_valid() {
        assert!(validate_payload_ref("tls_clienthello_www_google_com.bin").is_ok());
        assert!(validate_payload_ref("ACTIVE_DISCORD_UDP.bin").is_ok());
        assert!(validate_payload_ref("0x16030100").is_ok());
        assert!(validate_payload_ref("!0x160301").is_ok());
        assert!(validate_payload_ref("!tls_clienthello_www_google_com.bin").is_ok());

        for bad in [
            "",
            "!",
            "0x",
            "0xabc",
            "0xzz",
            r"C:\Windows\win.ini",
            r"..\secret.bin",
            "sub/file.bin",
            r"\\host\share\x.bin",
            ".hidden.bin",
            "CON.bin",
            "payload.txt",
            "tls.bin\0evil",
        ] {
            assert!(
                validate_payload_ref(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }

        let oversized_hex = format!("0x{}", "aa".repeat(MAX_PAYLOAD_BYTES + 1));
        assert!(validate_payload_ref(&oversized_hex).is_err());
    }

    #[test]
    fn test_from_share_code_rejects_malicious_payload_and_bad_autottl() {
        let mut g = StrategyGenome {
            id: "evil".into(),
            name: "Evil".into(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                fooling: vec![FoolingMode::BadSeq],
                fake_payload: Some(r"..\..\Windows\win.ini".into()),
                ..Default::default()
            }],
        };
        let code = g.to_share_code().unwrap();
        assert!(StrategyGenome::from_share_code(&code).is_err());

        g.branches[0].fake_payload = Some("tls_clienthello_www_google_com.bin".into());
        g.branches[0].autottl = Some("2:30".into());
        let code2 = g.to_share_code().unwrap();
        assert!(StrategyGenome::from_share_code(&code2).is_err());

        g.branches[0].autottl = Some("2:3-20".into());
        let code3 = g.to_share_code().unwrap();
        assert!(StrategyGenome::from_share_code(&code3).is_ok());
    }
}
