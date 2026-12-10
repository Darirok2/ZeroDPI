//! Bounded per-flow connection tracking, AutoTTL hop calculation, and Inbound Fake-RST Shield.

use std::collections::HashMap;

use crate::genome::BranchKind;
use crate::matcher::MatchDecision;
use crate::packet::FlowKey;
use crate::parser::tls::ClientHelloReassembler;

pub const MAX_FLOWS: usize = 4096;
pub const FLOW_IDLE_MS: u64 = 30_000;

#[derive(Default)]
pub struct FlowEntry {
    pub synack_ttl: Option<u8>,
    pub synack_ipid: Option<u16>,
    pub outbound_data_pkts: u16,
    pub inbound_pkts: u16,
    pub cached_decision: Option<MatchDecision>,
    pub cached_branch: Option<BranchKind>,
    pub reassembler: Option<ClientHelloReassembler>,
    pub last_seen_ms: u64,
}

/// Estimates IP hop distance from observed incoming SYN-ACK TTL.
pub fn estimate_hops_from_ttl(observed_ttl: u8) -> u8 {
    if observed_ttl == 0 {
        return 0;
    }
    let initial = if observed_ttl <= 64 {
        64u8
    } else if observed_ttl <= 128 {
        128u8
    } else {
        255u8
    };
    initial.saturating_sub(observed_ttl)
}

/// Computes fake packet TTL from observed SYN-ACK TTL using zapret autottl spec `[delta[:min[-max]]]`.
pub fn compute_autottl(observed_synack_ttl: u8, spec: &str) -> u8 {
    let mut delta: u8 = 2;
    let mut min_ttl: u8 = 3;
    let mut max_ttl: u8 = 20;

    let clean = spec.trim().trim_start_matches(['+', '-']);
    if !clean.is_empty() {
        let mut parts = clean.split(':');
        if let Some(d_str) = parts.next()
            && let Ok(d) = d_str.parse::<u8>()
        {
            delta = d;
        }
        if let Some(range_str) = parts.next() {
            if let Some((min_s, max_s)) = range_str.split_once('-') {
                if let Ok(mn) = min_s.parse::<u8>() {
                    min_ttl = mn;
                }
                if let Ok(mx) = max_s.parse::<u8>() {
                    max_ttl = mx.max(min_ttl);
                }
            } else if let Ok(mn) = range_str.parse::<u8>() {
                min_ttl = mn;
            }
        }
    }

    let hops = estimate_hops_from_ttl(observed_synack_ttl);
    hops.saturating_sub(delta).clamp(min_ttl, max_ttl)
}

/// Detects forged DPI RST packets whose IP TTL significantly diverges from the server's SYN-ACK TTL.
pub fn is_likely_spoofed_rst(synack_ttl: u8, rst_ttl: u8, threshold: u8) -> bool {
    synack_ttl.abs_diff(rst_ttl) >= threshold
}

/// Strictly bounded connection table (`MAX_FLOWS` cap prevents unbounded memory growth).
pub struct ConntrackTable {
    entries: HashMap<FlowKey, FlowEntry>,
}

impl ConntrackTable {
    pub fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(512),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, key: &FlowKey) -> Option<&FlowEntry> {
        self.entries.get(key)
    }

    pub fn get_or_insert(&mut self, key: FlowKey, now_ms: u64) -> &mut FlowEntry {
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_FLOWS {
            self.evict_for_capacity(now_ms);
        }
        let entry = self.entries.entry(key).or_default();
        entry.last_seen_ms = now_ms;
        entry
    }

    pub fn prune_idle(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.last_seen_ms) <= FLOW_IDLE_MS);
        before - self.entries.len()
    }

    fn evict_for_capacity(&mut self, now_ms: u64) {
        self.prune_idle(now_ms);
        if self.entries.len() < MAX_FLOWS {
            return;
        }
        if let Some(oldest_key) = self
            .entries
            .iter()
            .min_by_key(|(_, v)| v.last_seen_ms)
            .map(|(k, _)| *k)
        {
            self.entries.remove(&oldest_key);
        }
    }
}

impl Default for ConntrackTable {
    fn default() -> Self {
        Self::new()
    }
}
