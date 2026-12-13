//! Bounded per-flow connection tracking, AutoTTL hop calculation, and Inbound Fake-RST Shield.

use std::collections::HashMap;

use crate::genome::{BranchKind, validate_autottl_spec};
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
    pub outbound_bytes: u32,
    pub inbound_bytes: u32,
    pub wssize_applied_pkts: u16,
    pub stream_split_pkts: u16,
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

/// Computes fake packet TTL from observed SYN-ACK TTL using zapret autottl spec `delta:min-max`.
/// Never panics even on malformed specs or swapped min/max bounds.
pub fn compute_autottl(observed_synack_ttl: u8, spec: &str) -> u8 {
    let (delta, min_ttl, max_ttl) = validate_autottl_spec(spec).unwrap_or((2, 3, 20));
    let (lo, hi) = if min_ttl <= max_ttl {
        (min_ttl, max_ttl)
    } else {
        (max_ttl, min_ttl)
    };
    let hops = estimate_hops_from_ttl(observed_synack_ttl) as i32;
    let raw = hops - (delta as i32);
    raw.max(lo as i32).min(hi as i32).clamp(1, 255) as u8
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

    pub fn get_mut(&mut self, key: &FlowKey) -> Option<&mut FlowEntry> {
        self.entries.get_mut(key)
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

    pub fn clear_cached_decisions(&mut self) {
        for entry in self.entries.values_mut() {
            entry.cached_decision = None;
            entry.cached_branch = None;
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_autottl_validation_and_panic_free_computation() {
        assert!(validate_autottl_spec("2:3-20").is_ok());
        assert!(validate_autottl_spec("-2:3-20").is_ok());
        assert!(validate_autottl_spec("1:1-255").is_ok());

        for bad in ["2:30", "2:30-10", "0:0", "-5:300", "", "abc", "2:3-20:9"] {
            assert!(
                validate_autottl_spec(bad).is_err(),
                "expected autottl '{bad}' to be rejected"
            );
            for synack in [0u8, 1, 50, 64, 128, 255] {
                let ttl = compute_autottl(synack, bad);
                assert!((1..=255).contains(&ttl));
            }
        }

        // Hops for SYN-ACK TTL 50 -> initial 64 - 50 = 14 hops; 14 - 2 = 12 in [3, 20]
        assert_eq!(compute_autottl(50, "2:3-20"), 12);
        // Clamped to lower bound 3
        assert_eq!(compute_autottl(63, "2:3-20"), 3);
        // Clamped to upper bound 20
        assert_eq!(compute_autottl(1, "2:3-20"), 20);
    }

    #[test]
    fn test_clear_cached_decisions_resets_policy_cache() {
        use std::net::{IpAddr, Ipv4Addr};
        let mut ct = ConntrackTable::new();
        let fk = FlowKey {
            proto: 6,
            local_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)),
            local_port: 50000,
            remote_ip: IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14)),
            remote_port: 443,
        };
        let entry = ct.get_or_insert(fk, 100);
        entry.cached_decision = Some(MatchDecision::Included);
        entry.cached_branch = Some(BranchKind::TcpGoogle);
        entry.synack_ttl = Some(54);

        ct.clear_cached_decisions();
        let after = ct.get(&fk).unwrap();
        assert_eq!(after.cached_decision, None);
        assert_eq!(after.cached_branch, None);
        assert_eq!(after.synack_ttl, Some(54));
    }
}
