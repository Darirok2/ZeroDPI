use std::path::Path;

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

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
    Wssize { window: u16, scale: u8 },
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
        units += self.fooling.iter().filter(|f| **f != FoolingMode::None).count();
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
            errors.push(format!("{:?}: enabled branch must have at least one action", self.branch));
        }

        if self.ttl.is_some() && self.autottl.is_some() {
            errors.push(format!("{:?}: ttl and autottl are mutually exclusive", self.branch));
        }

        if self.repeats > 20 {
            errors.push(format!(
                "{:?}: repeats={} exceeds safe limit 20",
                self.branch, self.repeats
            ));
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

        if let Some(dir) = bin_dir {
            for payload in [&self.fake_payload, &self.seqovl_pattern]
                .into_iter()
                .flatten()
            {
                if is_external_payload_ref(payload) && !dir.join(payload).exists() {
                    errors.push(format!(
                        "{:?}: missing payload file {} in {}",
                        self.branch,
                        payload,
                        dir.display()
                    ));
                }
            }
        }

        errors
    }
}

fn is_external_payload_ref(s: &str) -> bool {
    !s.is_empty() && !s.starts_with("0x") && !s.starts_with('!')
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
        self.branches.iter().map(BranchPolicy::complexity_units).sum()
    }

    /// Validates all branches against protocol compatibility rules and optional `bin_dir`.
    pub fn validate(&self, bin_dir: Option<&Path>) -> Result<(), Vec<String>> {
        let mut all_errors = Vec::new();
        for b in &self.branches {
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
        let raw = base64url_decode(payload)?;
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
