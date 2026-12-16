//! Portable ZeroDPI sync bundle (`zdpi-sync1:...`) codec with SHA-256 integrity tag.

use std::collections::HashSet;

use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, SplitPos, StrategyGenome};

/// Canonical URI/share-code prefix for Stage 8 QR-Sync bundles.
pub const SYNC_CODE_PREFIX: &str = "zdpi-sync1:";

/// Compact QR share-code prefix (<260 bytes, fits scannable QR v6–v10).
pub const COMPACT_QR_PREFIX: &str = "zdpi-qr1:";

/// Current schema version for `SyncBundleV1`.
const SYNC_BUNDLE_VERSION: u8 = 1;

/// Maximum encoded payload length (bytes) accepted by `decode_sync_code`.
const MAX_SYNC_PAYLOAD_BYTES: usize = 64 * 1024;

/// Telegram proxy synchronization settings carried inside a sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTgProxyConfig {
    pub enabled: bool,
    pub listen_addr: String,
    pub relay_url: Option<String>,
    pub split_client_hello: bool,
}

/// Relay endpoint metadata carried inside a sync bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRelayEndpoint {
    pub name: String,
    pub url: String,
    pub kind: String,
    pub auth_token: Option<String>,
}

/// Cross-device ZeroDPI configuration and strategy sync bundle (v1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncBundleV1 {
    pub version: u8,
    pub created_at_unix: i64,
    pub source_platform: String,
    pub strategy_share_code: String,
    pub strategy_name: String,
    pub tg_proxy: SyncTgProxyConfig,
    pub needs_tunnel: Vec<String>,
    pub relay_endpoints: Vec<SyncRelayEndpoint>,
    pub redacted: bool,
}

impl SyncBundleV1 {
    /// Returns a redacted copy of this bundle with all relay `auth_token`s cleared.
    pub fn into_redacted(mut self) -> Self {
        for endpoint in &mut self.relay_endpoints {
            endpoint.auth_token = None;
        }
        self.redacted = true;
        self
    }

    /// Constructs a validated `SyncBundleV1` from a `StrategyGenome` and sync metadata.
    pub fn from_genome(
        genome: &StrategyGenome,
        source_platform: impl Into<String>,
        tg_proxy: SyncTgProxyConfig,
        needs_tunnel: Vec<String>,
        relay_endpoints: Vec<SyncRelayEndpoint>,
    ) -> Result<Self> {
        genome
            .validate(None)
            .map_err(|errs| anyhow!("invalid strategy genome: {}", errs.join("; ")))?;

        let strategy_share_code = genome
            .to_share_code()
            .map_err(|e| anyhow!("failed to encode strategy share code: {e}"))?;

        let cleaned_tunnel = clean_needs_tunnel(needs_tunnel);

        Ok(Self {
            version: SYNC_BUNDLE_VERSION,
            created_at_unix: Utc::now().timestamp(),
            source_platform: source_platform.into().trim().to_string(),
            strategy_share_code,
            strategy_name: genome.name.clone(),
            tg_proxy,
            needs_tunnel: cleaned_tunnel,
            relay_endpoints,
            redacted: false,
        })
    }
}

/// Compact mobile-friendly QR payload (`zdpi-qr1:...`) free of secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactQrPayload {
    pub v: u8,
    pub n: String,
    pub s: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub t: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c: Option<String>,
    pub tg: bool,
    pub p: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub d: Vec<String>,
}

/// Maps a desktop `BranchPolicy` deterministically into a compact mobile spec `(tag, split, ttl)`.
pub fn map_branch_to_mobile_compact(branch: &BranchPolicy) -> (String, usize, Option<u8>) {
    let split = branch
        .split_pos
        .iter()
        .find_map(|p| match p {
            SplitPos::Abs(v) if *v > 0 => Some((*v as usize).min(1500)),
            SplitPos::MarkerOffset { marker, offset } => {
                let m = marker.to_ascii_lowercase();
                if m == "midsld" {
                    Some(0)
                } else if m == "sni" || m == "host" {
                    Some((*offset).max(1) as usize)
                } else {
                    None
                }
            }
            _ => None,
        })
        .unwrap_or(2);

    let ttl = branch
        .ttl
        .filter(|&v| v > 0)
        .map(|v| v.clamp(1, 32))
        .or_else(|| branch.autottl.as_ref().map(|_| 5));

    let has_tlsrec = branch
        .actions
        .iter()
        .any(|a| matches!(a, DesyncAction::TlsRecordSplit));
    let has_fake = branch.actions.iter().any(|a| {
        matches!(
            a,
            DesyncAction::Fake | DesyncAction::Fakedsplit | DesyncAction::Fakeddisorder
        )
    });
    let has_hostfake = branch
        .actions
        .iter()
        .any(|a| matches!(a, DesyncAction::Hostfakesplit));
    let has_disorder = branch
        .actions
        .iter()
        .any(|a| matches!(a, DesyncAction::Multidisorder | DesyncAction::Fakeddisorder));
    let has_multisplit = branch
        .actions
        .iter()
        .any(|a| matches!(a, DesyncAction::Multisplit));

    if has_tlsrec && has_fake {
        return ("tf".to_string(), split.clamp(1, 8), ttl.or(Some(5)));
    }
    if branch
        .actions
        .iter()
        .any(|a| matches!(a, DesyncAction::Fake))
        && has_disorder
    {
        return if split == 0 {
            ("ft".to_string(), 0, ttl.or(Some(5)))
        } else {
            ("fh".to_string(), split.clamp(1, 5), ttl.or(Some(5)))
        };
    }
    if has_disorder {
        return if split > 0 && split <= 5 {
            ("dh".to_string(), split, ttl.or(Some(5)))
        } else {
            ("td".to_string(), split, ttl.or(Some(5)))
        };
    }
    if has_fake || has_hostfake {
        return if split > 0 && split <= 5 {
            ("fh".to_string(), split, ttl.or(Some(5)))
        } else {
            ("ft".to_string(), split, ttl.or(Some(5)))
        };
    }
    if has_tlsrec {
        return if split <= 1 {
            ("r4".to_string(), 1, None)
        } else {
            ("rs".to_string(), split, None)
        };
    }
    if has_multisplit {
        return ("rs".to_string(), split.max(1), None);
    }
    ("rs".to_string(), split.max(1), ttl)
}

fn find_enabled_branch<'a>(
    genome: &'a StrategyGenome,
    kinds: &[BranchKind],
) -> Option<&'a BranchPolicy> {
    kinds.iter().find_map(|bk| {
        genome
            .branches
            .iter()
            .find(|b| b.enabled && b.branch == *bk)
    })
}

fn format_compact_branch_override(tag: &str, split: usize, ttl: Option<u8>) -> String {
    format!("{tag}:{split}:{}", ttl.unwrap_or(0))
}

fn primary_compact_rule(genome: &StrategyGenome) -> (String, usize, Option<u8>) {
    let branch = find_enabled_branch(
        genome,
        &[
            BranchKind::TcpGeneral443,
            BranchKind::TcpGoogle,
            BranchKind::TcpCloudflare,
            BranchKind::TcpDiscordMedia,
        ],
    )
    .or_else(|| genome.branches.iter().find(|b| b.enabled))
    .or_else(|| genome.branches.first());

    match branch {
        Some(b) => map_branch_to_mobile_compact(b),
        None => ("rs".to_string(), 2, None),
    }
}

fn parse_port_from_listen(addr: &str) -> u16 {
    addr.trim()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(1080)
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.trim().chars().take(max_chars).collect()
}

/// Encodes a compact, scannable `zdpi-qr1:<b64url>` payload with an 8-byte SHA-256 tag.
/// Personal VPN URIs and auth tokens are never included.
pub fn encode_compact_qr_code(
    genome: &StrategyGenome,
    tg_proxy: &SyncTgProxyConfig,
    needs_tunnel: &[String],
) -> Result<String> {
    genome
        .validate(None)
        .map_err(|errs| anyhow!("invalid strategy genome: {}", errs.join("; ")))?;

    let (primary_tag, split_len, ttl) = primary_compact_rule(genome);
    let google_override = find_enabled_branch(genome, &[BranchKind::TcpGoogle]).and_then(|b| {
        let mapped = map_branch_to_mobile_compact(b);
        if mapped != (primary_tag.clone(), split_len, ttl) {
            Some(format_compact_branch_override(
                &mapped.0, mapped.1, mapped.2,
            ))
        } else {
            None
        }
    });
    let cloudflare_override = find_enabled_branch(
        genome,
        &[BranchKind::TcpCloudflare, BranchKind::TcpDiscordMedia],
    )
    .and_then(|b| {
        let mapped = map_branch_to_mobile_compact(b);
        if mapped != (primary_tag.clone(), split_len, ttl) {
            Some(format_compact_branch_override(
                &mapped.0, mapped.1, mapped.2,
            ))
        } else {
            None
        }
    });

    let mut name = truncate_chars(&genome.name, 40);
    if name.is_empty() {
        name = "ZeroDPI".to_string();
    }
    let domains: Vec<String> = clean_needs_tunnel(needs_tunnel.to_vec())
        .into_iter()
        .take(10)
        .collect();
    let relay = tg_proxy
        .relay_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 80));

    let payload = CompactQrPayload {
        v: SYNC_BUNDLE_VERSION,
        n: name,
        s: split_len,
        t: ttl,
        k: Some(primary_tag),
        g: google_override,
        c: cloudflare_override,
        tg: tg_proxy.enabled,
        p: parse_port_from_listen(&tg_proxy.listen_addr),
        r: relay,
        d: domains,
    };

    let json = serde_json::to_vec(&payload).context("failed to serialize compact QR payload")?;
    let digest = sha256(&json);
    let mut frame = Vec::with_capacity(8 + json.len());
    frame.extend_from_slice(&digest[..8]);
    frame.extend_from_slice(&json);

    Ok(format!("{COMPACT_QR_PREFIX}{}", base64url_encode(&frame)))
}

/// Decodes and integrity-checks a compact `zdpi-qr1:<b64url>` code.
pub fn decode_compact_qr_code(code: &str) -> Result<CompactQrPayload> {
    let trimmed = code.trim();
    let encoded = trimmed
        .strip_prefix(COMPACT_QR_PREFIX)
        .ok_or_else(|| anyhow!("compact QR code must start with '{COMPACT_QR_PREFIX}'"))?;
    if encoded.is_empty() {
        bail!("compact QR code payload is empty");
    }
    if encoded.len() > MAX_SYNC_PAYLOAD_BYTES * 2 {
        bail!("compact QR code exceeds maximum length");
    }

    let frame = base64url_decode_strict(encoded)?;
    if frame.len() <= 8 {
        bail!("compact QR frame too short");
    }
    let (tag, json_bytes) = frame.split_at(8);
    let expected = sha256(json_bytes);
    if !constant_time_eq(tag, &expected[..8]) {
        bail!("compact QR integrity check failed (SHA-256 mismatch)");
    }

    let payload: CompactQrPayload =
        serde_json::from_slice(json_bytes).context("invalid compact QR JSON")?;
    if payload.v != SYNC_BUNDLE_VERSION {
        bail!("unsupported compact QR version: {}", payload.v);
    }
    if payload.n.trim().is_empty() {
        bail!("compact QR strategy name must not be empty");
    }
    if payload.s > 1500 {
        bail!("compact QR split length exceeds 1500");
    }
    if let Some(ref k) = payload.k
        && (k.is_empty() || k.len() > 16 || !k.is_ascii())
    {
        bail!("compact QR technique tag is invalid");
    }
    for (field, val) in [("g", &payload.g), ("c", &payload.c)] {
        if let Some(spec) = val
            && (spec.is_empty() || spec.len() > 24 || !spec.is_ascii())
        {
            bail!("compact QR branch override '{field}' is invalid");
        }
    }
    Ok(payload)
}

fn clean_needs_tunnel(entries: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let normalized = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            continue;
        }
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

/// Encodes a `SyncBundleV1` into a `zdpi-sync1:<b64url>` code with an embedded 32-byte SHA-256 tag.
///
/// Wire frame before base64url encoding: `[32-byte SHA-256(json) || compact JSON]`.
pub fn encode_sync_code(bundle: &SyncBundleV1, redact_secrets: bool) -> Result<String> {
    if bundle.version != SYNC_BUNDLE_VERSION {
        bail!("unsupported sync bundle version: {}", bundle.version);
    }

    let payload_bundle = if redact_secrets {
        bundle.clone().into_redacted()
    } else {
        bundle.clone()
    };

    let json = serde_json::to_vec(&payload_bundle).context("failed to serialize sync bundle")?;
    if json.len() + 32 > MAX_SYNC_PAYLOAD_BYTES {
        bail!("sync bundle exceeds maximum payload size");
    }

    let tag = sha256(&json);
    let mut frame = Vec::with_capacity(32 + json.len());
    frame.extend_from_slice(&tag);
    frame.extend_from_slice(&json);

    Ok(format!("{SYNC_CODE_PREFIX}{}", base64url_encode(&frame)))
}

/// Decodes a `zdpi-sync1:<b64url>` sync code, verifying its SHA-256 tag, schema version, and genome.
pub fn decode_sync_code(code: &str) -> Result<(SyncBundleV1, StrategyGenome)> {
    let trimmed = code.trim();
    let encoded = trimmed
        .strip_prefix(SYNC_CODE_PREFIX)
        .ok_or_else(|| anyhow!("sync code must start with '{SYNC_CODE_PREFIX}'"))?;

    if encoded.is_empty() {
        bail!("sync code payload is empty");
    }
    if encoded.len() > MAX_SYNC_PAYLOAD_BYTES * 2 {
        bail!("encoded sync code exceeds maximum allowed length");
    }

    let frame = base64url_decode_strict(encoded)?;
    if frame.len() <= 32 {
        bail!("sync bundle frame too short");
    }
    if frame.len() > MAX_SYNC_PAYLOAD_BYTES {
        bail!("decoded sync bundle exceeds maximum allowed length");
    }

    let (tag, json_bytes) = frame.split_at(32);
    let expected = sha256(json_bytes);
    if !constant_time_eq(tag, &expected) {
        bail!("sync bundle integrity check failed (SHA-256 mismatch)");
    }

    let bundle: SyncBundleV1 =
        serde_json::from_slice(json_bytes).context("invalid sync bundle JSON")?;
    if bundle.version != SYNC_BUNDLE_VERSION {
        bail!("unsupported sync bundle version: {}", bundle.version);
    }

    let genome = StrategyGenome::from_share_code(&bundle.strategy_share_code)
        .map_err(|e| anyhow!("invalid strategy_share_code in sync bundle: {e}"))?;
    genome
        .validate(None)
        .map_err(|errs| anyhow!("strategy genome validation failed: {}", errs.join("; ")))?;

    Ok((bundle, genome))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

fn base64url_decode_strict(input: &str) -> Result<Vec<u8>> {
    if input.contains('=') {
        bail!("sync code base64url payload must be unpadded");
    }
    if input.len() % 4 == 1 {
        bail!("truncated base64url sync code payload");
    }
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => bail!("invalid base64url character '{}'", b as char),
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    // Reject non-zero trailing padding bits so single-character tampering at the tail cannot hide.
    if bits > 0 && (buf & ((1u32 << bits) - 1)) != 0 {
        bail!("non-canonical trailing bits in base64url payload");
    }
    Ok(out)
}

/// Pure-Rust FIPS 180-4 SHA-256 digest.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use zerodpi_engine::{BranchKind, BranchPolicy, DesyncAction, FoolingMode, SplitPos};

    use super::*;

    fn sample_genome() -> StrategyGenome {
        StrategyGenome {
            id: "z905-test".to_string(),
            name: "Z905 Test Strategy".to_string(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Multisplit],
                fooling: vec![FoolingMode::None],
                split_pos: vec![SplitPos::Abs(2)],
                ..Default::default()
            }],
        }
    }

    fn sample_tg_proxy() -> SyncTgProxyConfig {
        SyncTgProxyConfig {
            enabled: true,
            listen_addr: "127.0.0.1:1080".to_string(),
            relay_url: Some("https://relay.example.invalid/tg".to_string()),
            split_client_hello: true,
        }
    }

    fn sample_relays() -> Vec<SyncRelayEndpoint> {
        vec![SyncRelayEndpoint {
            name: "primary-edge".to_string(),
            url: "https://edge.example.invalid:8443".to_string(),
            kind: "https-connect".to_string(),
            auth_token: Some("secret-bearer-token-123".to_string()),
        }]
    }

    #[test]
    fn test_sha256_nist_vectors() {
        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55
            ]
        );
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
    }

    #[test]
    fn test_sync_bundle_roundtrip_redacted_and_unredacted() {
        let genome = sample_genome();
        let bundle = SyncBundleV1::from_genome(
            &genome,
            "windows",
            sample_tg_proxy(),
            vec![
                " Discord.COM ".to_string(),
                "youtube.com.".to_string(),
                "discord.com".to_string(),
                "".to_string(),
            ],
            sample_relays(),
        )
        .expect("from_genome succeeds");

        assert_eq!(bundle.version, 1);
        assert_eq!(bundle.needs_tunnel, vec!["discord.com", "youtube.com"]);
        assert!(!bundle.redacted);

        // Redacted encoding clears auth_token and marks redacted = true
        let redacted_code = encode_sync_code(&bundle, true).expect("encode redacted");
        assert!(redacted_code.starts_with(SYNC_CODE_PREFIX));
        let (decoded_redacted, decoded_genome_1) =
            decode_sync_code(&redacted_code).expect("decode redacted");
        assert!(decoded_redacted.redacted);
        assert_eq!(decoded_redacted.relay_endpoints[0].auth_token, None);
        assert_eq!(decoded_genome_1, genome);

        // Unredacted encoding preserves auth_token and keeps redacted = false
        let full_code = encode_sync_code(&bundle, false).expect("encode full");
        let (decoded_full, decoded_genome_2) = decode_sync_code(&full_code).expect("decode full");
        assert!(!decoded_full.redacted);
        assert_eq!(
            decoded_full.relay_endpoints[0].auth_token.as_deref(),
            Some("secret-bearer-token-123")
        );
        assert_eq!(decoded_genome_2, genome);
    }

    #[test]
    fn test_sync_bundle_tamper_and_prefix_rejection() {
        let genome = sample_genome();
        let bundle = SyncBundleV1::from_genome(
            &genome,
            "linux",
            sample_tg_proxy(),
            vec!["example.org".to_string()],
            sample_relays(),
        )
        .expect("from_genome");

        let code = encode_sync_code(&bundle, true).expect("encode");

        // Bad prefix fails (including wrong case)
        let bad_prefix = code.replacen(SYNC_CODE_PREFIX, "ZDPI-SYNC1:", 1);
        assert!(decode_sync_code(&bad_prefix).is_err());
        assert!(decode_sync_code("zdpi1:abc").is_err());

        // Flip 1 character in the base64url payload (middle and tail)
        let mut chars: Vec<char> = code.chars().collect();
        let prefix_len = SYNC_CODE_PREFIX.len();
        let mid = prefix_len + 10;
        chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
        let tampered_mid: String = chars.into_iter().collect();
        let err_mid = decode_sync_code(&tampered_mid).expect_err("tampered payload must fail");
        assert!(
            err_mid.to_string().contains("SHA-256"),
            "unexpected error: {err_mid}"
        );

        // Also test tampering the last character
        let mut tail_chars: Vec<char> = code.chars().collect();
        let last = tail_chars.len() - 1;
        tail_chars[last] = if tail_chars[last] == 'A' { 'B' } else { 'A' };
        let tampered_tail: String = tail_chars.into_iter().collect();
        assert!(decode_sync_code(&tampered_tail).is_err());
    }

    #[test]
    fn test_compact_qr_roundtrip_size_and_tamper() {
        let genome = sample_genome();
        let tg = SyncTgProxyConfig {
            enabled: true,
            listen_addr: "127.0.0.1:1080".to_string(),
            relay_url: None,
            split_client_hello: true,
        };
        let code = encode_compact_qr_code(
            &genome,
            &tg,
            &["instagram.com".to_string(), "rutracker.org".to_string()],
        )
        .expect("encode compact QR");

        assert!(code.starts_with(COMPACT_QR_PREFIX));
        assert!(
            code.len() < 260,
            "compact QR should stay under 260 chars, got {}",
            code.len()
        );
        let qr = crate::encode_qr(code.as_bytes(), crate::QrEcLevel::M)
            .expect("fits QR Level M cleanly");
        assert!(
            qr.version <= 10,
            "expected scannable QR version <= 10, got v{}",
            qr.version
        );

        let decoded = decode_compact_qr_code(&code).expect("decode compact QR");
        assert_eq!(decoded.v, 1);
        assert_eq!(decoded.n, "Z905 Test Strategy");
        assert_eq!(decoded.s, 2);
        assert_eq!(decoded.k.as_deref(), Some("rs"));
        assert_eq!(decoded.g, None);
        assert_eq!(decoded.c, None);
        assert!(decoded.tg);
        assert_eq!(decoded.p, 1080);
        assert_eq!(decoded.d, vec!["instagram.com", "rutracker.org"]);

        let mut tampered: Vec<char> = code.chars().collect();
        let idx = COMPACT_QR_PREFIX.len() + 5;
        tampered[idx] = if tampered[idx] == 'A' { 'B' } else { 'A' };
        let err = decode_compact_qr_code(&tampered.into_iter().collect::<String>())
            .expect_err("tampered compact QR must fail");
        assert!(err.to_string().contains("SHA-256"));
    }

    #[test]
    fn test_compact_qr_encodes_coevolved_branches_and_decodes_legacy_v1() {
        let genome = StrategyGenome {
            id: "coevolved-super-1442d6c0".to_string(),
            name: "Coevolved Super (5 branches)".to_string(),
            branches: vec![
                BranchPolicy {
                    branch: BranchKind::UdpQuic,
                    enabled: true,
                    actions: vec![DesyncAction::Fake],
                    fooling: vec![FoolingMode::None],
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpDiscordMedia,
                    enabled: true,
                    actions: vec![DesyncAction::Multisplit],
                    fooling: vec![FoolingMode::None],
                    split_pos: vec![SplitPos::Abs(1)],
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGoogle,
                    enabled: true,
                    actions: vec![DesyncAction::Fake, DesyncAction::Fakedsplit],
                    fooling: vec![FoolingMode::Ts],
                    split_pos: vec![SplitPos::Abs(1)],
                    repeats: 5,
                    ..Default::default()
                },
                BranchPolicy {
                    branch: BranchKind::TcpGeneral443,
                    enabled: true,
                    actions: vec![DesyncAction::Multisplit],
                    fooling: vec![FoolingMode::None],
                    split_pos: vec![SplitPos::Abs(1)],
                    ..Default::default()
                },
            ],
        };
        let tg = SyncTgProxyConfig {
            enabled: true,
            listen_addr: "127.0.0.1:1080".to_string(),
            relay_url: None,
            split_client_hello: true,
        };
        let code = encode_compact_qr_code(&genome, &tg, &[]).expect("encode super compact QR");
        assert!(
            code.len() < 260,
            "super compact QR exceeded 260 chars: {}",
            code.len()
        );
        let qr = crate::encode_qr(code.as_bytes(), crate::QrEcLevel::M)
            .expect("fits QR Level M cleanly");
        assert!(
            qr.version <= 10,
            "expected QR version <= 10, got v{}",
            qr.version
        );

        let decoded = decode_compact_qr_code(&code).expect("decode super compact QR");
        assert_eq!(decoded.k.as_deref(), Some("rs"));
        assert_eq!(decoded.s, 1);
        assert_eq!(decoded.t, None);
        assert_eq!(decoded.g.as_deref(), Some("fh:1:5"));
        assert_eq!(decoded.c, None);

        // Legacy payload without k/g/c still decodes cleanly.
        let legacy_json = br#"{"v":1,"n":"Legacy Strategy","s":2,"t":5,"tg":true,"p":1080}"#;
        let digest = sha256(legacy_json);
        let mut frame = Vec::with_capacity(8 + legacy_json.len());
        frame.extend_from_slice(&digest[..8]);
        frame.extend_from_slice(legacy_json);
        let legacy_code = format!("{COMPACT_QR_PREFIX}{}", base64url_encode(&frame));
        let legacy = decode_compact_qr_code(&legacy_code).expect("decode legacy compact QR");
        assert_eq!(legacy.n, "Legacy Strategy");
        assert_eq!(legacy.k, None);
        assert_eq!(legacy.g, None);
        assert_eq!(legacy.c, None);
    }
}
