//! Bounded per-flow connection tracking, AutoTTL hop calculation, and Inbound Fake-RST Shield.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::genome::{BranchKind, validate_autottl_spec};
use crate::matcher::MatchDecision;
use crate::packet::FlowKey;
use crate::parser::tls::ClientHelloReassembler;
use crate::reflex::{LiveReflexTable, normalize_reflex_domain};

pub const MAX_FLOWS: usize = 4096;
pub const FLOW_IDLE_MS: u64 = 30_000;
pub const MAX_SUBNET_TTL_ENTRIES: usize = 1024;
pub const SUBNET_TTL_IDLE_MS: u64 = 300_000;
pub const MAX_INCLUDED_IPS: usize = 1024;
pub const INCLUDED_IP_IDLE_MS: u64 = 300_000;
pub const FREEZE_16KB_MIN_BYTES: u32 = 12_000;
pub const FREEZE_16KB_MAX_BYTES: u32 = 24_576;

#[derive(Default)]
pub struct FlowEntry {
    pub synack_ttl: Option<u8>,
    pub synack_ipid: Option<u16>,
    pub server_isn: Option<u32>,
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
    pub observed_host: Option<String>,
    pub client_hello_ms: Option<u64>,
    pub process_excluded: bool,
    pub reflex_evaluated: bool,
}

impl FlowEntry {
    /// Records the normalized host observed from TLS SNI / HTTP Host and marks the initial
    /// `ClientHello` timestamp when applicable.
    pub fn record_observed_host(&mut self, host: &str, is_tls_hello: bool, now_ms: u64) {
        if self.observed_host.is_none() {
            self.observed_host = normalize_reflex_domain(host)
                .or_else(|| Some(host.trim().trim_end_matches('.').to_ascii_lowercase()));
        }
        if is_tls_hello && self.client_hello_ms.is_none() {
            self.client_hello_ms = Some(now_ms);
        }
    }

    /// Computes effective inbound stream bytes received from the server, combining
    /// captured payload volume with the TCP sequence delta from `SYN-ACK` (`server_isn`).
    ///
    /// Needed because live WinDivert capture skips bulk inbound packets (`>32B`) for CPU
    /// performance, so `inbound_bytes` alone would otherwise stay 0 when a 16KB freeze RST/FIN arrives.
    pub fn effective_inbound_bytes(&self, current_seq: Option<u32>) -> u32 {
        let mut eff = self.inbound_bytes;
        if let (Some(isn), Some(seq)) = (self.server_isn, current_seq) {
            let delta = seq.wrapping_sub(isn);
            // Guard against random/spoofed out-of-window RST sequence numbers (>10 MiB forward delta).
            if delta <= 10_000_000 {
                eff = eff.max(delta);
            }
        }
        eff
    }

    /// Returns `true` when inbound byte volume sits inside the 16KB DPI freeze window.
    pub fn is_in_16kb_freeze_window(&self) -> bool {
        self.is_in_16kb_freeze_window_at(None)
    }

    /// Returns `true` when inbound byte volume (including TCP `seq - server_isn` delta)
    /// sits inside the 16KB DPI freeze window.
    pub fn is_in_16kb_freeze_window_at(&self, current_seq: Option<u32>) -> bool {
        (FREEZE_16KB_MIN_BYTES..=FREEZE_16KB_MAX_BYTES)
            .contains(&self.effective_inbound_bytes(current_seq))
    }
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

/// Subnet prefix key for dynamic AutoTTL caching (`/24` for IPv4, `/48` for IPv6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SubnetPrefix {
    V4([u8; 3]),
    V6([u8; 6]),
}

impl SubnetPrefix {
    pub fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let o = v6.octets();
                Self::V6([o[0], o[1], o[2], o[3], o[4], o[5]])
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SubnetTtlEntry {
    synack_ttl: u8,
    last_seen_ms: u64,
}

/// Bounded cache of recently observed inbound `SYN-ACK` TTLs keyed by `/24` or `/48` subnet.
pub struct SubnetTtlCache {
    entries: HashMap<SubnetPrefix, SubnetTtlEntry>,
}

impl SubnetTtlCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(64),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn record(&mut self, remote_ip: IpAddr, synack_ttl: u8, now_ms: u64) {
        let prefix = SubnetPrefix::from_ip(remote_ip);
        if !self.entries.contains_key(&prefix) && self.entries.len() >= MAX_SUBNET_TTL_ENTRIES {
            self.prune_expired(now_ms);
            if self.entries.len() >= MAX_SUBNET_TTL_ENTRIES
                && let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, v)| v.last_seen_ms)
                    .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(
            prefix,
            SubnetTtlEntry {
                synack_ttl,
                last_seen_ms: now_ms,
            },
        );
    }

    pub fn lookup(&self, remote_ip: IpAddr, now_ms: u64) -> Option<u8> {
        let prefix = SubnetPrefix::from_ip(remote_ip);
        self.entries.get(&prefix).and_then(|e| {
            if now_ms.saturating_sub(e.last_seen_ms) <= SUBNET_TTL_IDLE_MS {
                Some(e.synack_ttl)
            } else {
                None
            }
        })
    }

    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.last_seen_ms) <= SUBNET_TTL_IDLE_MS);
        before - self.entries.len()
    }
}

impl Default for SubnetTtlCache {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) struct ConntrackState {
    entries: HashMap<FlowKey, FlowEntry>,
    subnet_ttl: SubnetTtlCache,
    included_ips: HashMap<IpAddr, (BranchKind, u64)>,
}

impl ConntrackState {
    fn new() -> Self {
        Self {
            entries: HashMap::with_capacity(512),
            subnet_ttl: SubnetTtlCache::new(),
            included_ips: HashMap::with_capacity(128),
        }
    }

    pub(crate) fn record_included_ip(
        &mut self,
        remote_ip: IpAddr,
        branch: BranchKind,
        now_ms: u64,
    ) {
        if !self.included_ips.contains_key(&remote_ip)
            && self.included_ips.len() >= MAX_INCLUDED_IPS
        {
            self.included_ips
                .retain(|_, (_, ts)| now_ms.saturating_sub(*ts) <= INCLUDED_IP_IDLE_MS);
            if self.included_ips.len() >= MAX_INCLUDED_IPS
                && let Some(oldest) = self
                    .included_ips
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(ip, _)| *ip)
            {
                self.included_ips.remove(&oldest);
            }
        }
        self.included_ips.insert(remote_ip, (branch, now_ms));
    }

    pub(crate) fn lookup_included_ip(&self, remote_ip: IpAddr, now_ms: u64) -> Option<BranchKind> {
        self.included_ips.get(&remote_ip).and_then(|(bk, ts)| {
            if now_ms.saturating_sub(*ts) <= INCLUDED_IP_IDLE_MS {
                Some(*bk)
            } else {
                None
            }
        })
    }

    pub(crate) fn record_subnet_synack_ttl(
        &mut self,
        remote_ip: IpAddr,
        synack_ttl: u8,
        now_ms: u64,
    ) {
        self.subnet_ttl.record(remote_ip, synack_ttl, now_ms);
    }

    pub(crate) fn lookup_subnet_synack_ttl(&self, remote_ip: IpAddr, now_ms: u64) -> Option<u8> {
        self.subnet_ttl.lookup(remote_ip, now_ms)
    }

    pub(crate) fn get_mut(&mut self, key: &FlowKey) -> Option<&mut FlowEntry> {
        self.entries.get_mut(key)
    }

    pub(crate) fn get_or_insert(&mut self, key: FlowKey, now_ms: u64) -> &mut FlowEntry {
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_FLOWS {
            self.evict_for_capacity(now_ms);
        }
        let entry = self.entries.entry(key).or_default();
        entry.last_seen_ms = now_ms;
        entry
    }

    fn prune_idle(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        self.entries
            .retain(|_, v| now_ms.saturating_sub(v.last_seen_ms) <= FLOW_IDLE_MS);
        self.subnet_ttl.prune_expired(now_ms);
        self.included_ips
            .retain(|_, (_, ts)| now_ms.saturating_sub(*ts) <= INCLUDED_IP_IDLE_MS);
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

/// Strictly bounded connection table (`MAX_FLOWS` cap prevents unbounded memory growth).
pub struct ConntrackTable {
    state: ConntrackState,
    pub reflex: LiveReflexTable,
}

impl ConntrackTable {
    pub fn new() -> Self {
        Self::with_reflex(LiveReflexTable::new())
    }

    pub fn with_reflex(reflex: LiveReflexTable) -> Self {
        Self {
            state: ConntrackState::new(),
            reflex,
        }
    }

    pub fn reflex(&self) -> &LiveReflexTable {
        &self.reflex
    }

    pub fn reflex_mut(&mut self) -> &mut LiveReflexTable {
        &mut self.reflex
    }

    pub(crate) fn split_mut(&mut self) -> (&mut ConntrackState, &mut LiveReflexTable) {
        (&mut self.state, &mut self.reflex)
    }

    pub fn len(&self) -> usize {
        self.state.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.entries.is_empty()
    }

    pub fn record_subnet_synack_ttl(&mut self, remote_ip: IpAddr, synack_ttl: u8, now_ms: u64) {
        self.state
            .record_subnet_synack_ttl(remote_ip, synack_ttl, now_ms);
    }

    pub fn lookup_subnet_synack_ttl(&self, remote_ip: IpAddr, now_ms: u64) -> Option<u8> {
        self.state.lookup_subnet_synack_ttl(remote_ip, now_ms)
    }

    pub fn subnet_ttl_len(&self) -> usize {
        self.state.subnet_ttl.len()
    }

    pub fn get(&self, key: &FlowKey) -> Option<&FlowEntry> {
        self.state.entries.get(key)
    }

    pub fn get_mut(&mut self, key: &FlowKey) -> Option<&mut FlowEntry> {
        self.state.get_mut(key)
    }

    pub fn get_or_insert(&mut self, key: FlowKey, now_ms: u64) -> &mut FlowEntry {
        self.state.get_or_insert(key, now_ms)
    }

    pub fn prune_idle(&mut self, now_ms: u64) -> usize {
        let removed = self.state.prune_idle(now_ms);
        self.reflex.prune_expired(now_ms);
        removed
    }

    pub fn record_included_ip(&mut self, remote_ip: IpAddr, branch: BranchKind, now_ms: u64) {
        self.state.record_included_ip(remote_ip, branch, now_ms);
    }

    pub fn lookup_included_ip(&self, remote_ip: IpAddr, now_ms: u64) -> Option<BranchKind> {
        self.state.lookup_included_ip(remote_ip, now_ms)
    }

    pub fn clear_cached_decisions(&mut self) {
        for entry in self.state.entries.values_mut() {
            entry.cached_decision = None;
            entry.cached_branch = None;
        }
        self.state.included_ips.clear();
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

    #[test]
    fn test_subnet_ttl_cache_v4_v6_expiry_and_bound() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let mut ct = ConntrackTable::new();

        let v4_a = IpAddr::V4(Ipv4Addr::new(104, 16, 132, 10));
        let v4_b = IpAddr::V4(Ipv4Addr::new(104, 16, 132, 99));
        let v6_a = IpAddr::V6("2606:4700:3030::1".parse::<Ipv6Addr>().unwrap());
        let v6_b = IpAddr::V6("2606:4700:3030:ffff::2".parse::<Ipv6Addr>().unwrap());

        ct.record_subnet_synack_ttl(v4_a, 56, 1_000);
        ct.record_subnet_synack_ttl(v6_a, 52, 1_000);
        assert_eq!(ct.subnet_ttl_len(), 2);
        assert_eq!(ct.lookup_subnet_synack_ttl(v4_b, 10_000), Some(56));
        assert_eq!(ct.lookup_subnet_synack_ttl(v6_b, 10_000), Some(52));

        // Expires after SUBNET_TTL_IDLE_MS (300_000 ms)
        assert_eq!(
            ct.lookup_subnet_synack_ttl(v4_b, 1_000 + SUBNET_TTL_IDLE_MS + 1),
            None
        );
        ct.prune_idle(1_000 + SUBNET_TTL_IDLE_MS + 1);
        assert_eq!(ct.subnet_ttl_len(), 0);

        // Strictly bounded to MAX_SUBNET_TTL_ENTRIES
        for i in 0..(MAX_SUBNET_TTL_ENTRIES + 50) {
            let ip = IpAddr::V4(Ipv4Addr::new(
                198,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
                1,
            ));
            ct.record_subnet_synack_ttl(ip, 55, 2_000 + i as u64);
        }
        assert_eq!(ct.subnet_ttl_len(), MAX_SUBNET_TTL_ENTRIES);
    }
}
