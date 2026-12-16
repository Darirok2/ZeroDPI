//! Core packet desync pipeline: outbound TLS/HTTP/QUIC evasion + inbound SYN-ACK wssize & Fake-RST Shield.

use std::net::IpAddr;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

#[cfg(not(target_has_atomic = "64"))]
#[derive(Debug, Default)]
pub struct AtomicU64(std::sync::Mutex<u64>);

#[cfg(not(target_has_atomic = "64"))]
impl AtomicU64 {
    pub fn load(&self, _order: Ordering) -> u64 {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn store(&self, val: u64, _order: Ordering) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = val;
    }
}

use serde::{Deserialize, Serialize};

use crate::conntrack::{ConntrackState, ConntrackTable, compute_autottl, is_likely_spoofed_rst};
use crate::genome::{BranchKind, DesyncAction, FoolingMode, IpIdMode, SplitPos};
use crate::matcher::MatchDecision;
use crate::packet::{
    IPPROTO_TCP, IPPROTO_UDP, ParsedPacket, TCP_ACK, TCP_FIN, TCP_PSH, TcpCraftOpts,
    build_tcp_packet, build_udp_packet, clamp_tcp_window, clamp_tcp_window_and_scale,
    craft_fake_host_slice, recalc_ipv4_checksum, recalc_udp_checksum,
};
use crate::parser::http::{HttpRequestInfo, parse_http_request};
use crate::parser::quic::parse_quic_initial_sni;
use crate::parser::tls::{
    ClientHelloReassembler, ReasmFeed, TlsClientHelloInfo, parse_tls_client_hello,
    resolve_tls_marker,
};
use crate::policy::{CompiledBranch, CompiledPolicy};
use crate::process_map::ProcessRole;
use crate::reflex::{
    LiveReflexTable, ReflexPromotionOutcome, ReflexReason, is_hard_protected_domain,
};
use crate::windivert::RIOT_GAME_UDP_PORTS;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesyncStats {
    pub packets_seen: u64,
    pub packets_passed: u64,
    pub packets_desynced: u64,
    pub ipv6_packets_desynced: u64,
    pub subnet_autottl_hits: u64,
    pub packets_emitted: u64,
    pub fake_rsts_dropped: u64,
    pub wssize_clamped: u64,
    pub youtube_ws_clamped: u64,
    pub stream_anti16kb_applied: u64,
    pub quic_desynced: u64,
    pub discord_voice_desynced: u64,
    pub process_excluded: u64,
    pub discord_process_udp_desynced: u64,
    pub reflex_promoted_hosts: u64,
    pub reflex_hits: u64,
    pub reflex_protected_skips: u64,
    pub recv_errors: u64,
    pub send_errors: u64,
}

/// Lock-free atomic mirror of [`DesyncStats`] updated at the end of each packet batch
/// for zero-contention live telemetry reads.
#[derive(Debug, Default)]
pub struct LiveDesyncCounters {
    pub packets_seen: AtomicU64,
    pub packets_passed: AtomicU64,
    pub packets_desynced: AtomicU64,
    pub ipv6_packets_desynced: AtomicU64,
    pub subnet_autottl_hits: AtomicU64,
    pub packets_emitted: AtomicU64,
    pub fake_rsts_dropped: AtomicU64,
    pub wssize_clamped: AtomicU64,
    pub youtube_ws_clamped: AtomicU64,
    pub stream_anti16kb_applied: AtomicU64,
    pub quic_desynced: AtomicU64,
    pub discord_voice_desynced: AtomicU64,
    pub process_excluded: AtomicU64,
    pub discord_process_udp_desynced: AtomicU64,
    pub reflex_promoted_hosts: AtomicU64,
    pub reflex_hits: AtomicU64,
    pub reflex_protected_skips: AtomicU64,
    pub recv_errors: AtomicU64,
    pub send_errors: AtomicU64,
}

impl LiveDesyncCounters {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sync_from(&self, stats: &DesyncStats) {
        self.packets_seen
            .store(stats.packets_seen, Ordering::Relaxed);
        self.packets_passed
            .store(stats.packets_passed, Ordering::Relaxed);
        self.packets_desynced
            .store(stats.packets_desynced, Ordering::Relaxed);
        self.ipv6_packets_desynced
            .store(stats.ipv6_packets_desynced, Ordering::Relaxed);
        self.subnet_autottl_hits
            .store(stats.subnet_autottl_hits, Ordering::Relaxed);
        self.packets_emitted
            .store(stats.packets_emitted, Ordering::Relaxed);
        self.fake_rsts_dropped
            .store(stats.fake_rsts_dropped, Ordering::Relaxed);
        self.wssize_clamped
            .store(stats.wssize_clamped, Ordering::Relaxed);
        self.youtube_ws_clamped
            .store(stats.youtube_ws_clamped, Ordering::Relaxed);
        self.stream_anti16kb_applied
            .store(stats.stream_anti16kb_applied, Ordering::Relaxed);
        self.quic_desynced
            .store(stats.quic_desynced, Ordering::Relaxed);
        self.discord_voice_desynced
            .store(stats.discord_voice_desynced, Ordering::Relaxed);
        self.process_excluded
            .store(stats.process_excluded, Ordering::Relaxed);
        self.discord_process_udp_desynced
            .store(stats.discord_process_udp_desynced, Ordering::Relaxed);
        self.reflex_promoted_hosts
            .store(stats.reflex_promoted_hosts, Ordering::Relaxed);
        self.reflex_hits.store(stats.reflex_hits, Ordering::Relaxed);
        self.reflex_protected_skips
            .store(stats.reflex_protected_skips, Ordering::Relaxed);
        self.recv_errors.store(stats.recv_errors, Ordering::Relaxed);
        self.send_errors.store(stats.send_errors, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> DesyncStats {
        DesyncStats {
            packets_seen: self.packets_seen.load(Ordering::Relaxed),
            packets_passed: self.packets_passed.load(Ordering::Relaxed),
            packets_desynced: self.packets_desynced.load(Ordering::Relaxed),
            ipv6_packets_desynced: self.ipv6_packets_desynced.load(Ordering::Relaxed),
            subnet_autottl_hits: self.subnet_autottl_hits.load(Ordering::Relaxed),
            packets_emitted: self.packets_emitted.load(Ordering::Relaxed),
            fake_rsts_dropped: self.fake_rsts_dropped.load(Ordering::Relaxed),
            wssize_clamped: self.wssize_clamped.load(Ordering::Relaxed),
            youtube_ws_clamped: self.youtube_ws_clamped.load(Ordering::Relaxed),
            stream_anti16kb_applied: self.stream_anti16kb_applied.load(Ordering::Relaxed),
            quic_desynced: self.quic_desynced.load(Ordering::Relaxed),
            discord_voice_desynced: self.discord_voice_desynced.load(Ordering::Relaxed),
            process_excluded: self.process_excluded.load(Ordering::Relaxed),
            discord_process_udp_desynced: self.discord_process_udp_desynced.load(Ordering::Relaxed),
            reflex_promoted_hosts: self.reflex_promoted_hosts.load(Ordering::Relaxed),
            reflex_hits: self.reflex_hits.load(Ordering::Relaxed),
            reflex_protected_skips: self.reflex_protected_skips.load(Ordering::Relaxed),
            recv_errors: self.recv_errors.load(Ordering::Relaxed),
            send_errors: self.send_errors.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum PacketAction {
    Pass,
    Drop,
    Replace(Vec<Vec<u8>>),
}

enum L7Metadata<'a> {
    Tls(TlsClientHelloInfo<'a>),
    Http(HttpRequestInfo<'a>),
    None,
}

pub fn process_packet(
    raw: &[u8],
    is_outbound: bool,
    now_ms: u64,
    conntrack: &mut ConntrackTable,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
) -> PacketAction {
    process_packet_with_process(raw, is_outbound, now_ms, conntrack, policy, stats, None)
}

pub fn process_packet_with_process(
    raw: &[u8],
    is_outbound: bool,
    now_ms: u64,
    conntrack: &mut ConntrackTable,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
    process_role: Option<ProcessRole>,
) -> PacketAction {
    let (state, reflex) = conntrack.split_mut();
    process_packet_inner(
        raw,
        is_outbound,
        now_ms,
        state,
        policy,
        stats,
        process_role,
        reflex,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn process_packet_with_reflex(
    raw: &[u8],
    is_outbound: bool,
    now_ms: u64,
    conntrack: &mut ConntrackTable,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
    process_role: Option<ProcessRole>,
    reflex: &mut LiveReflexTable,
) -> PacketAction {
    let (state, _) = conntrack.split_mut();
    process_packet_inner(
        raw,
        is_outbound,
        now_ms,
        state,
        policy,
        stats,
        process_role,
        reflex,
    )
}

#[allow(clippy::too_many_arguments)]
fn process_packet_inner(
    raw: &[u8],
    is_outbound: bool,
    now_ms: u64,
    conntrack: &mut ConntrackState,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
    process_role: Option<ProcessRole>,
    reflex: &mut LiveReflexTable,
) -> PacketAction {
    stats.packets_seen += 1;

    let parsed = ParsedPacket::parse(raw);

    if process_role == Some(ProcessRole::Excluded) {
        if let Some(ref p) = parsed {
            let key = p.flow_key(is_outbound);
            let entry = conntrack.get_or_insert(key, now_ms);
            entry.process_excluded = true;
            entry.cached_decision = Some(MatchDecision::Excluded);
        }
        stats.packets_passed += 1;
        stats.process_excluded += 1;
        return PacketAction::Pass;
    }

    let Some(parsed) = parsed else {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    };

    if !is_outbound {
        return handle_inbound(raw, &parsed, now_ms, conntrack, policy, stats, reflex);
    }

    match parsed.l4_proto {
        IPPROTO_TCP => handle_outbound_tcp(
            raw,
            &parsed,
            now_ms,
            conntrack,
            policy,
            stats,
            process_role,
            reflex,
        ),
        IPPROTO_UDP => {
            handle_outbound_udp(raw, &parsed, now_ms, conntrack, policy, stats, process_role)
        }
        _ => {
            stats.packets_passed += 1;
            PacketAction::Pass
        }
    }
}

fn is_ip_excluded_in_policy(ip: IpAddr, policy: &CompiledPolicy) -> bool {
    policy.general_matcher.exclude_ips.matches_ip(ip)
        || policy.google_matcher.exclude_ips.matches_ip(ip)
        || policy.discord_media_matcher.exclude_ips.matches_ip(ip)
        || policy.cloudflare_matcher.exclude_ips.matches_ip(ip)
}

fn is_ip_included_in_policy(ip: IpAddr, policy: &CompiledPolicy) -> bool {
    (!policy.general_matcher.include_ips.is_empty()
        && policy.general_matcher.include_ips.matches_ip(ip))
        || (!policy.google_matcher.include_ips.is_empty()
            && policy.google_matcher.include_ips.matches_ip(ip))
        || (!policy.discord_media_matcher.include_ips.is_empty()
            && policy.discord_media_matcher.include_ips.matches_ip(ip))
        || (policy.branches.contains_key(&BranchKind::TcpCloudflare)
            && !policy.cloudflare_matcher.include_ips.is_empty()
            && policy.cloudflare_matcher.include_ips.matches_ip(ip))
}

fn handle_inbound(
    raw: &[u8],
    parsed: &ParsedPacket,
    now_ms: u64,
    conntrack: &mut ConntrackState,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
    reflex: &mut LiveReflexTable,
) -> PacketAction {
    if parsed.l4_proto != IPPROTO_TCP {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }

    let is_excluded_ip = is_ip_excluded_in_policy(parsed.src_ip, policy);
    let learned_branch = if is_excluded_ip {
        None
    } else {
        conntrack.lookup_included_ip(parsed.src_ip, now_ms)
    };
    let ip_included = is_ip_included_in_policy(parsed.src_ip, policy) || learned_branch.is_some();
    let payload = parsed.payload(raw);

    let key = parsed.flow_key(false);
    let entry = conntrack.get_or_insert(key, now_ms);
    entry.inbound_pkts = entry.inbound_pkts.saturating_add(1);
    entry.inbound_bytes = entry.inbound_bytes.saturating_add(payload.len() as u32);
    let is_excluded = is_excluded_ip
        || entry.process_excluded
        || entry.cached_decision == Some(MatchDecision::Excluded);
    let is_included =
        !is_excluded && (entry.cached_decision == Some(MatchDecision::Included) || ip_included);

    if parsed.is_syn_ack() {
        entry.synack_ttl = Some(parsed.ttl);
        entry.synack_ipid = Some(parsed.ip_id);
        entry.server_isn = Some(parsed.seq.wrapping_add(1));
        let yt_ws = match entry.cached_branch.or(learned_branch) {
            Some(bk) => policy.branches.get(&bk).and_then(|b| b.youtube_ws),
            None => policy.any_youtube_ws,
        };
        let wssize_applied_pkts = entry.wssize_applied_pkts;
        let mut clamp_action: Option<(Vec<u8>, bool)> = None;
        if is_included && let Some((win, scale, cutoff_pkts)) = yt_ws {
            if wssize_applied_pkts < cutoff_pkts as u16
                && let Some(clamped) = clamp_tcp_window_and_scale(raw, parsed, win, Some(scale))
            {
                entry.wssize_applied_pkts = entry.wssize_applied_pkts.saturating_add(1);
                clamp_action = Some((clamped, true));
            }
        } else if is_included
            && let Some(win) = policy.any_wssize
            && parsed.window > win
            && let Some(clamped) = clamp_tcp_window(raw, parsed, win)
        {
            clamp_action = Some((clamped, false));
        }

        if !is_excluded {
            conntrack.record_subnet_synack_ttl(parsed.src_ip, parsed.ttl, now_ms);
        }

        if let Some((clamped, is_yt)) = clamp_action {
            if is_yt {
                stats.youtube_ws_clamped += 1;
            } else {
                stats.wssize_clamped += 1;
            }
            stats.packets_desynced += 1;
            if parsed.is_ipv6 {
                stats.ipv6_packets_desynced += 1;
            }
            stats.packets_emitted += 1;
            return PacketAction::Replace(vec![clamped]);
        }
    } else if parsed.is_rst()
        && is_included
        && policy.any_rst_shield
        && let Some(synack_ttl) = entry.synack_ttl
        && is_likely_spoofed_rst(synack_ttl, parsed.ttl, policy.rst_ttl_threshold)
    {
        stats.fake_rsts_dropped += 1;
        return PacketAction::Drop;
    } else if policy.reflex_enabled
        && !is_excluded
        && !is_included
        && !entry.reflex_evaluated
        && entry.observed_host.is_some()
    {
        let reason_opt = if parsed.is_rst() {
            let eff_inbound = entry.effective_inbound_bytes(Some(parsed.seq));
            if eff_inbound > entry.inbound_bytes {
                entry.inbound_bytes = eff_inbound;
            }
            if entry.is_in_16kb_freeze_window_at(Some(parsed.seq)) {
                Some(ReflexReason::FreezeAt16Kb)
            } else if let Some(synack_ttl) = entry.synack_ttl
                && is_likely_spoofed_rst(synack_ttl, parsed.ttl, policy.rst_ttl_threshold)
            {
                Some(ReflexReason::SpoofedTtlRst)
            } else if eff_inbound == 0
                && entry
                    .client_hello_ms
                    .is_some_and(|ch_ms| now_ms.saturating_sub(ch_ms) <= 2_500)
            {
                Some(ReflexReason::EarlyRst)
            } else {
                None
            }
        } else if (parsed.tcp_flags & TCP_FIN) != 0 {
            let eff_inbound = entry.effective_inbound_bytes(Some(parsed.seq));
            if eff_inbound > entry.inbound_bytes {
                entry.inbound_bytes = eff_inbound;
            }
            if entry.is_in_16kb_freeze_window_at(Some(parsed.seq)) {
                Some(ReflexReason::FreezeAt16Kb)
            } else {
                None
            }
        } else if entry.inbound_bytes <= 512 && is_fatal_tls_alert(payload) {
            Some(ReflexReason::TlsAlertAfterHello)
        } else {
            None
        };

        if let Some(reason) = reason_opt
            && let Some(host) = entry.observed_host.as_deref()
        {
            entry.reflex_evaluated = true;
            if policy.is_host_excluded(host) {
                stats.reflex_protected_skips += 1;
            } else {
                match reflex.promote(host, reason, now_ms) {
                    ReflexPromotionOutcome::Promoted => {
                        stats.reflex_promoted_hosts += 1;
                    }
                    ReflexPromotionOutcome::HardProtectedSkipped => {
                        stats.reflex_protected_skips += 1;
                    }
                    ReflexPromotionOutcome::AlreadyPromoted
                    | ReflexPromotionOutcome::InvalidDomain => {}
                }
            }
        }
    }

    stats.packets_passed += 1;
    PacketAction::Pass
}

fn is_fatal_tls_alert(payload: &[u8]) -> bool {
    payload.len() >= 7
        && payload[0] == 0x15
        && payload[1] == 0x03
        && payload[2] <= 0x04
        && u16::from_be_bytes([payload[3], payload[4]]) >= 2
        && payload[5] == 0x02
}

fn select_reflex_branch(dst_port: u16, policy: &CompiledPolicy) -> Option<BranchKind> {
    if dst_port == 80 {
        return policy
            .branches
            .contains_key(&BranchKind::TcpGeneral80)
            .then_some(BranchKind::TcpGeneral80);
    }
    if policy.branches.contains_key(&BranchKind::TcpGeneral443) {
        return Some(BranchKind::TcpGeneral443);
    }
    [
        BranchKind::TcpCloudflare,
        BranchKind::TcpGoogle,
        BranchKind::TcpDiscordMedia,
        BranchKind::TcpGeneral80,
    ]
    .into_iter()
    .find(|&bk| policy.branches.contains_key(&bk))
}

#[allow(clippy::too_many_arguments)]
fn handle_outbound_tcp(
    raw: &[u8],
    parsed: &ParsedPacket,
    now_ms: u64,
    conntrack: &mut ConntrackState,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
    process_role: Option<ProcessRole>,
    reflex: &mut LiveReflexTable,
) -> PacketAction {
    let payload = parsed.payload(raw);
    if payload.is_empty() {
        let is_exc_ip = is_ip_excluded_in_policy(parsed.dst_ip, policy);
        let learned_branch = if is_exc_ip {
            None
        } else {
            conntrack.lookup_included_ip(parsed.dst_ip, now_ms)
        };
        let syndata_allowed = (!policy.general_matcher.include_ips.is_empty()
            && policy.general_matcher.include_ips.matches_ip(parsed.dst_ip))
            || learned_branch.is_some();
        if parsed.is_syn_only()
            && !is_exc_ip
            && syndata_allowed
            && let Some(branch) = policy.branches.get(&BranchKind::TcpGeneral443)
            && branch.policy.actions.contains(&DesyncAction::Syndata)
            && !branch.fake_payload_bytes.is_empty()
            && let Some(syn_pkt) = build_tcp_packet(
                raw,
                parsed,
                &branch.fake_payload_bytes,
                TcpCraftOpts::default(),
            )
        {
            stats.packets_desynced += 1;
            if parsed.is_ipv6 {
                stats.ipv6_packets_desynced += 1;
            }
            stats.packets_emitted += 1;
            return PacketAction::Replace(vec![syn_pkt]);
        }
        if (parsed.tcp_flags & TCP_ACK) != 0 && !parsed.is_rst() && !parsed.is_syn_only() {
            let key = parsed.flow_key(true);
            let ip_included = !is_exc_ip
                && (is_ip_included_in_policy(parsed.dst_ip, policy) || learned_branch.is_some());
            let entry_opt = if ip_included && policy.any_youtube_ws.is_some() {
                Some(conntrack.get_or_insert(key, now_ms))
            } else {
                conntrack.get_mut(&key)
            };
            if let Some(entry) = entry_opt
                && entry.cached_decision != Some(MatchDecision::Excluded)
            {
                let yt_ws = match entry.cached_decision {
                    Some(MatchDecision::Included) => entry
                        .cached_branch
                        .or(learned_branch)
                        .and_then(|bk| policy.branches.get(&bk))
                        .and_then(|b| b.youtube_ws),
                    None if ip_included => learned_branch
                        .and_then(|bk| policy.branches.get(&bk).and_then(|b| b.youtube_ws))
                        .or(policy.any_youtube_ws),
                    _ => None,
                };
                if let Some((win, _scale, cutoff_pkts)) = yt_ws
                    && entry.wssize_applied_pkts < cutoff_pkts as u16
                {
                    entry.wssize_applied_pkts = entry.wssize_applied_pkts.saturating_add(1);
                    if parsed.window > win
                        && let Some(clamped) = clamp_tcp_window(raw, parsed, win)
                    {
                        stats.youtube_ws_clamped += 1;
                        stats.packets_desynced += 1;
                        if parsed.is_ipv6 {
                            stats.ipv6_packets_desynced += 1;
                        }
                        stats.packets_emitted += 1;
                        return PacketAction::Replace(vec![clamped]);
                    }
                }
            }
        }
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }

    let key = parsed.flow_key(true);
    let (synack_ttl, cached_decision, cached_branch, pkt_num, reasm_buf_opt) = {
        let entry = conntrack.get_or_insert(key, now_ms);
        entry.outbound_data_pkts = entry.outbound_data_pkts.saturating_add(1);

        if entry.cached_decision == Some(MatchDecision::Excluded) {
            stats.packets_passed += 1;
            return PacketAction::Pass;
        }

        let mut reasm_owned: Option<Vec<u8>> = None;
        if entry.cached_branch.is_none()
            && parse_tls_client_hello(payload).is_none()
            && (entry.reassembler.is_some()
                || crate::parser::tls::is_tls_client_hello_prefix(payload))
        {
            let reasm = entry
                .reassembler
                .get_or_insert_with(ClientHelloReassembler::new);
            match reasm.push_chunk(payload) {
                ReasmFeed::Ready => {
                    reasm_owned = Some(reasm.buffer().to_vec());
                    entry.reassembler = None;
                }
                ReasmFeed::NeedMore => {
                    stats.packets_passed += 1;
                    return PacketAction::Pass;
                }
                ReasmFeed::NotTls | ReasmFeed::Overflow => {
                    entry.reassembler = None;
                }
            }
        }

        (
            entry.synack_ttl,
            entry.cached_decision,
            entry.cached_branch,
            entry.outbound_data_pkts,
            reasm_owned,
        )
    };

    let is_continuation_chunk = reasm_buf_opt.is_some();
    let l7_source: &[u8] = reasm_buf_opt.as_deref().unwrap_or(payload);
    let mut l7 = if let Some(tls) = parse_tls_client_hello(l7_source) {
        L7Metadata::Tls(tls)
    } else if let Some(http) = parse_http_request(payload) {
        L7Metadata::Http(http)
    } else {
        L7Metadata::None
    };

    let raw_tls_sni = match &l7 {
        L7Metadata::Tls(t) => Some(t.sni),
        _ => None,
    };

    if let Some(ref reasm_buf) = reasm_buf_opt
        && let L7Metadata::Tls(mut tls) = l7
    {
        let chunk_base = reasm_buf.len().saturating_sub(payload.len());
        if tls.sni_offset >= chunk_base
            && (tls.sni_offset - chunk_base) + tls.sni_len <= payload.len()
        {
            tls.sni_offset -= chunk_base;
            tls.sni_ext_offset = tls.sni_ext_offset.saturating_sub(chunk_base);
            tls.sld_offset = tls.sld_offset.saturating_sub(chunk_base);
            tls.midsld_offset = tls.midsld_offset.saturating_sub(chunk_base);
            l7 = L7Metadata::Tls(tls);
        } else {
            // Keep SNI name for matching/conntrack, but clear chunk-1 offsets so chunk-2 bytes aren't sliced with stale positions.
            l7 = L7Metadata::None;
        }
    }

    let host = match &l7 {
        L7Metadata::Tls(t) => Some(t.sni),
        L7Metadata::Http(h) => Some(h.host),
        L7Metadata::None => raw_tls_sni,
    };

    if let Some(h) = host {
        let entry = conntrack.get_or_insert(key, now_ms);
        entry.record_observed_host(h, raw_tls_sni.is_some(), now_ms);
    }

    let (decision, branch_kind) = if let (Some(dec), Some(bk)) = (cached_decision, cached_branch) {
        (dec, bk)
    } else {
        let mut res = match_tcp_branch(parsed.dst_port, host, parsed.dst_ip, policy);
        let is_excluded_target = is_ip_excluded_in_policy(parsed.dst_ip, policy)
            || host.is_some_and(|h| policy.is_host_excluded(h) || is_hard_protected_domain(h));
        if res.0 == MatchDecision::NoMatch
            && !is_excluded_target
            && process_role == Some(ProcessRole::Bypassed)
            && let Some(rb) = select_reflex_branch(parsed.dst_port, policy)
        {
            res = (MatchDecision::Included, rb);
        }
        if res.0 == MatchDecision::NoMatch
            && policy.reflex_enabled
            && let Some(h) = host
            && !is_excluded_target
            && reflex.is_promoted(h, now_ms)
            && let Some(rb) = select_reflex_branch(parsed.dst_port, policy)
        {
            stats.reflex_hits += 1;
            res = (MatchDecision::Included, rb);
        }
        if res.0 == MatchDecision::Included && !is_ip_excluded_in_policy(parsed.dst_ip, policy) {
            conntrack.record_included_ip(parsed.dst_ip, res.1, now_ms);
        }
        let entry = conntrack.get_or_insert(key, now_ms);
        entry.cached_decision = Some(res.0);
        if res.0 == MatchDecision::Included {
            entry.cached_branch = Some(res.1);
        }
        res
    };

    if decision != MatchDecision::Included {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }

    let Some(branch) = policy.branches.get(&branch_kind) else {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    };

    let (prior_outbound_bytes, clamp_yt_win) = {
        let entry = conntrack.get_or_insert(key, now_ms);
        let prior = entry.outbound_bytes;
        entry.outbound_bytes = entry.outbound_bytes.saturating_add(payload.len() as u32);
        let clamp_win = if let Some((win, _scale, cutoff_pkts)) = branch.youtube_ws {
            if entry.wssize_applied_pkts < cutoff_pkts as u16 {
                entry.wssize_applied_pkts = entry.wssize_applied_pkts.saturating_add(1);
                Some(win)
            } else {
                None
            }
        } else {
            None
        };
        (prior, clamp_win)
    };

    if pkt_num > branch.cutoff_pkts || matches!(l7, L7Metadata::None) {
        if let Some((max_segment, cutoff_bytes)) = branch.stream_throttle
            && prior_outbound_bytes < cutoff_bytes
            && payload.len() > max_segment as usize
        {
            let chunks = segment_stream_payload(
                raw,
                parsed,
                payload,
                max_segment as usize,
                branch,
                clamp_yt_win,
            );
            if !chunks.is_empty() {
                if let Some(entry) = conntrack.get_mut(&key) {
                    entry.stream_split_pkts = entry.stream_split_pkts.saturating_add(1);
                }
                if clamp_yt_win.is_some_and(|win| parsed.window > win) {
                    stats.youtube_ws_clamped += 1;
                }
                stats.stream_anti16kb_applied += 1;
                stats.packets_desynced += 1;
                if parsed.is_ipv6 {
                    stats.ipv6_packets_desynced += 1;
                }
                stats.packets_emitted += chunks.len() as u64;
                return PacketAction::Replace(chunks);
            }
        }
        if let Some(win) = clamp_yt_win
            && parsed.window > win
            && let Some(clamped) = clamp_tcp_window(raw, parsed, win)
        {
            stats.youtube_ws_clamped += 1;
            stats.packets_desynced += 1;
            if parsed.is_ipv6 {
                stats.ipv6_packets_desynced += 1;
            }
            stats.packets_emitted += 1;
            return PacketAction::Replace(vec![clamped]);
        }
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }

    let mut used_subnet_autottl = false;
    let effective_synack_ttl = if let Some(t) = synack_ttl {
        Some(t)
    } else if branch.policy.ttl.is_none() && branch.policy.autottl.is_some() {
        if let Some(sub_ttl) = conntrack.lookup_subnet_synack_ttl(parsed.dst_ip, now_ms) {
            used_subnet_autottl = true;
            Some(sub_ttl)
        } else {
            None
        }
    } else {
        None
    };

    let yt_win_override = clamp_yt_win.filter(|&win| parsed.window > win);
    let out_packets = craft_tcp_desync_sequence(
        raw,
        parsed,
        payload,
        &l7,
        branch,
        effective_synack_ttl,
        is_continuation_chunk,
        yt_win_override,
    );

    if out_packets.is_empty() {
        stats.packets_passed += 1;
        PacketAction::Pass
    } else {
        if yt_win_override.is_some() {
            stats.youtube_ws_clamped += 1;
        }
        if used_subnet_autottl {
            stats.subnet_autottl_hits += 1;
        }
        stats.packets_desynced += 1;
        if parsed.is_ipv6 {
            stats.ipv6_packets_desynced += 1;
        }
        stats.packets_emitted += out_packets.len() as u64;
        PacketAction::Replace(out_packets)
    }
}

fn segment_stream_payload(
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
    max_segment: usize,
    branch: &CompiledBranch,
    clamp_win: Option<u16>,
) -> Vec<Vec<u8>> {
    if max_segment == 0 {
        return Vec::new();
    }
    let total_chunks = payload.len().div_ceil(max_segment);
    let mut out = Vec::with_capacity(total_chunks);
    let mut offset = 0usize;
    for idx in 0..total_chunks {
        let end = (offset + max_segment).min(payload.len());
        let chunk = &payload[offset..end];
        let is_last = idx + 1 == total_chunks;
        let opts = TcpCraftOpts {
            seq_delta: offset as i64,
            ip_id: map_ip_id(branch.policy.ip_id, parsed.ip_id),
            flags_override: if is_last {
                None
            } else {
                Some(parsed.tcp_flags & !TCP_PSH)
            },
            window_override: clamp_win.filter(|&win| parsed.window > win),
            ..Default::default()
        };
        if let Some(pkt) = build_tcp_packet(raw, parsed, chunk, opts) {
            out.push(pkt);
        } else {
            return Vec::new();
        }
        offset = end;
    }
    out
}

fn match_tcp_branch(
    dst_port: u16,
    host: Option<&str>,
    dst_ip: IpAddr,
    policy: &CompiledPolicy,
) -> (MatchDecision, BranchKind) {
    if policy.general_matcher.evaluate(host, Some(dst_ip)) == MatchDecision::Excluded {
        return (MatchDecision::Excluded, BranchKind::TcpGeneral443);
    }

    if policy.branches.contains_key(&BranchKind::TcpDiscordMedia) {
        let d = policy.discord_media_matcher.evaluate(host, Some(dst_ip));
        if d == MatchDecision::Excluded {
            return (MatchDecision::Excluded, BranchKind::TcpDiscordMedia);
        }
        if d == MatchDecision::Included
            && matches!(dst_port, 443 | 2053 | 2083 | 2087 | 2096 | 8443)
        {
            return (MatchDecision::Included, BranchKind::TcpDiscordMedia);
        }
    }

    if policy.branches.contains_key(&BranchKind::TcpGoogle) {
        let d = policy.google_matcher.evaluate(host, Some(dst_ip));
        if d == MatchDecision::Excluded {
            return (MatchDecision::Excluded, BranchKind::TcpGoogle);
        }
        if d == MatchDecision::Included && dst_port == 443 {
            return (MatchDecision::Included, BranchKind::TcpGoogle);
        }
    }

    if policy.branches.contains_key(&BranchKind::TcpCloudflare) {
        let d = policy.cloudflare_matcher.evaluate(host, Some(dst_ip));
        if d == MatchDecision::Excluded {
            return (MatchDecision::Excluded, BranchKind::TcpCloudflare);
        }
        if d == MatchDecision::Included
            && matches!(dst_port, 443 | 2053 | 2083 | 2087 | 2096 | 8443)
        {
            return (MatchDecision::Included, BranchKind::TcpCloudflare);
        }
    }

    if dst_port == 80 {
        if policy.branches.contains_key(&BranchKind::TcpGeneral80) {
            let d = policy.general_matcher.evaluate(host, Some(dst_ip));
            return (d, BranchKind::TcpGeneral80);
        }
        return (MatchDecision::NoMatch, BranchKind::TcpGeneral80);
    }

    if policy.branches.contains_key(&BranchKind::TcpGeneral443) {
        let d = policy.general_matcher.evaluate(host, Some(dst_ip));
        return (d, BranchKind::TcpGeneral443);
    }

    (MatchDecision::NoMatch, BranchKind::TcpGeneral443)
}

#[allow(clippy::too_many_arguments)]
fn craft_tcp_desync_sequence(
    raw: &[u8],
    parsed: &ParsedPacket,
    payload: &[u8],
    l7: &L7Metadata<'_>,
    branch: &CompiledBranch,
    synack_ttl: Option<u8>,
    is_continuation_chunk: bool,
    window_override: Option<u16>,
) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(8);
    let bp = &branch.policy;
    let mut fake_opts = build_fake_opts(bp, parsed, synack_ttl);
    fake_opts.window_override = window_override;

    // Determine split strategy before emitting initial fakes so badseq repeat caps know the mode
    let has_hostfake = bp.actions.contains(&DesyncAction::Hostfakesplit);
    let has_fakedsplit = bp.actions.contains(&DesyncAction::Fakedsplit)
        || bp.actions.contains(&DesyncAction::Fakeddisorder);
    let has_multisplit = bp.actions.contains(&DesyncAction::Multisplit)
        || bp.actions.contains(&DesyncAction::Multidisorder);
    let has_tlsrec_fallback = !has_hostfake
        && !has_fakedsplit
        && !has_multisplit
        && bp.actions.contains(&DesyncAction::TlsRecordSplit);
    let has_continuation_fake_fallback = !has_hostfake
        && !has_fakedsplit
        && !has_multisplit
        && !bp.actions.contains(&DesyncAction::TlsRecordSplit)
        && is_continuation_chunk
        && bp.actions.contains(&DesyncAction::Fake);
    let is_disorder = bp.actions.contains(&DesyncAction::Multidisorder)
        || bp.actions.contains(&DesyncAction::Fakeddisorder);

    // Avoid triggering 3-dupACK Fast Retransmit on Windows when fakes rely solely on badseq/ack
    // (including when FoolingMode::Ts falls back to badseq because TCP Timestamps are disabled).
    let ts_effective = fake_opts.ts_increment.is_some() && parsed.ts_val_offset.is_some();
    let badseq_only_fooling = (fake_opts.seq_delta != 0 || fake_opts.ack_delta != 0)
        && fake_opts.ttl.is_none()
        && !fake_opts.bad_sum
        && !fake_opts.add_md5sig
        && !fake_opts.data_no_ack
        && !fake_opts.hop_by_hop
        && !ts_effective;
    let fake_repeats = if badseq_only_fooling {
        let cap = if has_fakedsplit || has_hostfake { 1 } else { 2 };
        bp.repeats.clamp(1, cap)
    } else {
        bp.repeats.max(1)
    };

    // 1. Emit fake ClientHello/HTTP packet(s) only on the initial chunk
    if !is_continuation_chunk
        && bp.actions.contains(&DesyncAction::Fake)
        && !branch.fake_payload_bytes.is_empty()
    {
        for _ in 0..fake_repeats {
            if let Some(pkt) =
                build_tcp_packet(raw, parsed, &branch.fake_payload_bytes, fake_opts.clone())
            {
                out.push(pkt);
            }
        }
    }

    if has_hostfake && let Some((host_start, host_end)) = resolve_host_bounds(l7, payload.len()) {
        let fake_host = branch.fake_host_name.as_deref().unwrap_or("www.google.com");
        let fake_slice = craft_fake_host_slice(host_end - host_start, fake_host);

        let seg0 = &payload[..host_start];
        let seg_host = &payload[host_start..host_end];
        let seg2 = &payload[host_end..];

        let mut fake_host_opts = fake_opts.clone();
        fake_host_opts.seq_delta = fake_opts.seq_delta.wrapping_add(host_start as i64);

        if branch.fake_host_altorder {
            push_real_seg(&mut out, raw, parsed, seg0, 0, bp.ip_id, window_override);
            if let Some(p) = build_tcp_packet(raw, parsed, &fake_slice, fake_host_opts.clone()) {
                out.push(p);
            }
            push_real_seg(
                &mut out,
                raw,
                parsed,
                seg_host,
                host_start as i64,
                bp.ip_id,
                window_override,
            );
            if let Some(p) = build_tcp_packet(raw, parsed, &fake_slice, fake_host_opts) {
                out.push(p);
            }
            push_real_seg(
                &mut out,
                raw,
                parsed,
                seg2,
                host_end as i64,
                bp.ip_id,
                window_override,
            );
        } else {
            if let Some(p) = build_tcp_packet(raw, parsed, &fake_slice, fake_host_opts.clone()) {
                out.push(p);
            }
            push_real_seg(&mut out, raw, parsed, seg0, 0, bp.ip_id, window_override);
            push_real_seg(
                &mut out,
                raw,
                parsed,
                seg_host,
                host_start as i64,
                bp.ip_id,
                window_override,
            );
            push_real_seg(
                &mut out,
                raw,
                parsed,
                seg2,
                host_end as i64,
                bp.ip_id,
                window_override,
            );
            if let Some(p) = build_tcp_packet(raw, parsed, &fake_slice, fake_host_opts) {
                out.push(p);
            }
        }
        return out;
    }

    if has_multisplit || has_fakedsplit || has_tlsrec_fallback || has_continuation_fake_fallback {
        let fallback_positions =
            if has_continuation_fake_fallback || (has_tlsrec_fallback && bp.split_pos.is_empty()) {
                vec![SplitPos::MarkerOffset {
                    marker: "midsld".into(),
                    offset: 0,
                }]
            } else {
                Vec::new()
            };
        let specs = if fallback_positions.is_empty() {
            bp.split_pos.as_slice()
        } else {
            fallback_positions.as_slice()
        };
        let mut positions = resolve_split_positions(specs, l7, payload.len());
        if (has_tlsrec_fallback || has_continuation_fake_fallback)
            && positions.is_empty()
            && payload.len() > 2
        {
            positions.push(1);
        }
        if !positions.is_empty() {
            let mut boundaries = Vec::with_capacity(positions.len() + 2);
            boundaries.push(0usize);
            boundaries.extend_from_slice(&positions);
            boundaries.push(payload.len());

            let mut segs: Vec<(usize, &[u8])> = Vec::new();
            for win in boundaries.windows(2) {
                let (s, e) = (win[0], win[1]);
                if e > s {
                    segs.push((s, &payload[s..e]));
                }
            }

            if is_disorder {
                segs.reverse();
            }

            for (seq_off, seg_bytes) in segs.iter() {
                if has_fakedsplit {
                    let fake_seg = vec![0x00; seg_bytes.len()];
                    let mut fo = fake_opts.clone();
                    fo.seq_delta = fake_opts.seq_delta.wrapping_add(*seq_off as i64);
                    if let Some(p) = build_tcp_packet(raw, parsed, &fake_seg, fo) {
                        out.push(p);
                    }
                }
                if !is_continuation_chunk
                    && let Some(ovl) = bp.seqovl
                    && ovl > 0
                    && *seq_off == 0
                {
                    let max_ovl = 1440usize.saturating_sub(seg_bytes.len());
                    let ovl_len = (ovl as usize)
                        .min(branch.seqovl_pattern_bytes.len())
                        .min(max_ovl);
                    if ovl_len > 0 {
                        let mut overlapped = Vec::with_capacity(ovl_len + seg_bytes.len());
                        overlapped.extend_from_slice(&branch.seqovl_pattern_bytes[..ovl_len]);
                        overlapped.extend_from_slice(seg_bytes);
                        let ovl_opts = TcpCraftOpts {
                            seq_delta: -(ovl_len as i64),
                            ip_id: map_ip_id(bp.ip_id, parsed.ip_id),
                            window_override,
                            ..Default::default()
                        };
                        if let Some(p) = build_tcp_packet(raw, parsed, &overlapped, ovl_opts) {
                            out.push(p);
                            continue;
                        }
                    }
                }
                push_real_seg(
                    &mut out,
                    raw,
                    parsed,
                    seg_bytes,
                    *seq_off as i64,
                    bp.ip_id,
                    window_override,
                );
            }
            return out;
        }
    }

    // Emit original packet after fakes
    push_real_seg(&mut out, raw, parsed, payload, 0, bp.ip_id, window_override);
    out
}

fn push_real_seg(
    out: &mut Vec<Vec<u8>>,
    raw: &[u8],
    parsed: &ParsedPacket,
    seg: &[u8],
    seq_delta: i64,
    ip_id_mode: Option<IpIdMode>,
    window_override: Option<u16>,
) {
    if seg.is_empty() {
        return;
    }
    let opts = TcpCraftOpts {
        seq_delta,
        ip_id: map_ip_id(ip_id_mode, parsed.ip_id),
        window_override,
        ..Default::default()
    };
    if let Some(p) = build_tcp_packet(raw, parsed, seg, opts) {
        out.push(p);
    }
}

fn map_ip_id(mode: Option<IpIdMode>, orig: u16) -> Option<u16> {
    match mode {
        Some(IpIdMode::Zero) => Some(0),
        Some(IpIdMode::Seq) => Some(orig.wrapping_add(1)),
        Some(IpIdMode::Rnd) => Some(orig ^ 0x5A5A),
        _ => None,
    }
}

fn build_fake_opts(
    bp: &crate::genome::BranchPolicy,
    parsed: &ParsedPacket,
    synack_ttl: Option<u8>,
) -> TcpCraftOpts {
    let mut opts = TcpCraftOpts {
        ip_id: map_ip_id(bp.ip_id, parsed.ip_id),
        ..Default::default()
    };
    if let Some(ttl) = bp.ttl {
        opts.ttl = Some(ttl);
    } else if let Some(ref spec) = bp.autottl
        && let Some(sttl) = synack_ttl
    {
        opts.ttl = Some(compute_autottl(sttl, spec));
    }

    for fm in &bp.fooling {
        match fm {
            FoolingMode::BadSum => opts.bad_sum = true,
            FoolingMode::Md5Sig => opts.add_md5sig = true,
            FoolingMode::BadSeq => {
                opts.seq_delta = bp.badseq_increment.unwrap_or(-10_000);
                // Match bol-van/zapret default --dpi-desync-badseq-ack-increment=-66000
                // so positive badseq_increment (e.g. +2 / +1000) is dropped via RFC 5961 ACK checks.
                opts.ack_delta = -66_000;
            }
            FoolingMode::DataNoAck => opts.data_no_ack = true,
            FoolingMode::Ts => opts.ts_increment = Some(-600_000),
            FoolingMode::HopByHop => {
                if parsed.is_ipv6 {
                    opts.hop_by_hop = true;
                }
            }
            FoolingMode::None => {}
        }
    }

    let ts_effective = opts.ts_increment.is_some() && parsed.ts_val_offset.is_some();
    let has_effective_fooling = opts.ttl.is_some()
        || opts.bad_sum
        || opts.add_md5sig
        || opts.seq_delta != 0
        || opts.ack_delta != 0
        || opts.data_no_ack
        || ts_effective;
    if !has_effective_fooling {
        if bp.autottl.is_some() {
            // Safe low-TTL fallback if SYN-ACK TTL wasn't observed yet
            opts.ttl = Some(5);
        } else {
            // Remote server / Windows without TCP Timestamps: never emit unfooled or in-window fakes
            opts.seq_delta = -10_000;
            opts.ack_delta = -66_000;
        }
    }
    opts
}

fn resolve_host_bounds(l7: &L7Metadata<'_>, payload_len: usize) -> Option<(usize, usize)> {
    match l7 {
        L7Metadata::Tls(t) if t.sni_offset + t.sni_len <= payload_len && t.sni_len > 0 => {
            Some((t.sni_offset, t.sni_offset + t.sni_len))
        }
        L7Metadata::Http(h) if h.host_offset + h.host_len <= payload_len && h.host_len > 0 => {
            Some((h.host_offset, h.host_offset + h.host_len))
        }
        _ => None,
    }
}

fn resolve_split_positions(
    specs: &[SplitPos],
    l7: &L7Metadata<'_>,
    payload_len: usize,
) -> Vec<usize> {
    let mut positions = Vec::new();
    for sp in specs {
        let resolved = match sp {
            SplitPos::Abs(n) => {
                if *n > 0 {
                    Some(*n as usize)
                } else if *n < 0 {
                    payload_len.checked_sub(n.unsigned_abs() as usize)
                } else {
                    None
                }
            }
            SplitPos::MarkerOffset { marker, offset } => match l7 {
                L7Metadata::Tls(t) => resolve_tls_marker(t, marker, *offset),
                L7Metadata::Http(h) => resolve_http_marker(h, marker, *offset),
                L7Metadata::None => None,
            },
        };
        if let Some(pos) = resolved
            && pos > 0
            && pos < payload_len
        {
            positions.push(pos);
        }
    }
    if positions.is_empty() && payload_len > 2 {
        positions.push(1);
    }
    positions.sort_unstable();
    positions.dedup();
    positions
}

fn resolve_http_marker(h: &HttpRequestInfo<'_>, marker: &str, offset: i32) -> Option<usize> {
    let base: isize = match marker {
        "method" => h.method_offset as isize,
        "host" => h.host_offset as isize,
        "endhost" => (h.host_offset + h.host_len) as isize,
        "sld" => h.sld_offset as isize,
        "endsld" => (h.sld_offset + h.sld_len) as isize,
        "midsld" => h.midsld_offset as isize,
        _ => return None,
    };
    let pos = base + offset as isize;
    if pos >= 0 { Some(pos as usize) } else { None }
}

pub fn is_discord_ip_discovery(payload: &[u8]) -> bool {
    (payload.len() == 74
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[2] == 0x00
        && payload[3] == 0x46)
        || (payload.len() == 70 && payload[0] == 0x00 && payload[1] == 0x01)
}

pub fn is_stun_packet(payload: &[u8]) -> bool {
    if payload.len() < 20 {
        return false;
    }
    if (payload[0] & 0xC0) != 0 {
        return false;
    }
    if payload[4..8] != [0x21, 0x12, 0xA4, 0x42] {
        return false;
    }
    let msg_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    20usize.saturating_add(msg_len) == payload.len()
}

pub fn is_dtls_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 14
        && payload[0] == 0x16
        && payload[1] == 0xfe
        && (payload[2] == 0xfd || payload[2] == 0xff)
        && payload[13] == 0x01
}

pub fn is_quic_initial_header(payload: &[u8]) -> bool {
    if payload.len() < 12 || (payload[0] & 0x80) == 0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let long_type = (payload[0] & 0x30) >> 4;
    (version == crate::parser::quic::QUIC_V1 && long_type == 0)
        || (version == crate::parser::quic::QUIC_V2 && long_type == 1)
}

fn is_discord_voice_port(port: u16) -> bool {
    (19294..=19344).contains(&port) || (50000..=50100).contains(&port)
}

fn is_riot_game_udp_port(port: u16) -> bool {
    RIOT_GAME_UDP_PORTS
        .iter()
        .any(|&(lo, hi)| (lo..=hi).contains(&port))
}

fn is_excluded_udp_dst(ip: IpAddr, policy: &CompiledPolicy) -> bool {
    if policy.general_matcher.exclude_ips.matches_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_multicast()
                || v6.is_unspecified()
                || v6.is_loopback()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn resolve_udp_fake_ttl(
    branch: &CompiledBranch,
    dst_ip: IpAddr,
    now_ms: u64,
    conntrack: &ConntrackState,
) -> Option<u8> {
    if let Some(ttl) = branch.policy.ttl {
        return Some(ttl);
    }
    if let Some(ref spec) = branch.policy.autottl {
        if let Some(synack_ttl) = conntrack.lookup_subnet_synack_ttl(dst_ip, now_ms) {
            return Some(compute_autottl(synack_ttl, spec));
        }
        return Some(5);
    }
    None
}

fn clone_udp_with_valid_checksums(raw: &[u8], parsed: &ParsedPacket) -> Vec<u8> {
    let mut pkt = raw.to_vec();
    if !parsed.is_ipv6 {
        recalc_ipv4_checksum(&mut pkt);
    }
    recalc_udp_checksum(&mut pkt);
    pkt
}

fn handle_outbound_udp(
    raw: &[u8],
    parsed: &ParsedPacket,
    now_ms: u64,
    conntrack: &mut ConntrackState,
    policy: &CompiledPolicy,
    stats: &mut DesyncStats,
    process_role: Option<ProcessRole>,
) -> PacketAction {
    let is_std_discord = is_discord_voice_port(parsed.dst_port);
    let is_discord_process_port = policy.process_policy.discord_wide_udp
        && process_role == Some(ProcessRole::Discord)
        && parsed.dst_port >= 1024
        && !is_riot_game_udp_port(parsed.dst_port)
        && !matches!(parsed.dst_port, 1900 | 5353);

    if is_std_discord || is_discord_process_port {
        if is_excluded_udp_dst(parsed.dst_ip, policy) {
            stats.packets_passed += 1;
            return PacketAction::Pass;
        }
        let payload = parsed.payload(raw);
        if !(is_discord_ip_discovery(payload)
            || is_stun_packet(payload)
            || is_dtls_client_hello(payload))
        {
            stats.packets_passed += 1;
            return PacketAction::Pass;
        }
        let Some(branch) = policy.branches.get(&BranchKind::UdpDiscordVoice) else {
            stats.packets_passed += 1;
            return PacketAction::Pass;
        };

        let repeats = branch.policy.repeats.clamp(5, 12);
        let mut out = Vec::with_capacity(repeats as usize + 1);
        let fake_payload = if branch.fake_payload_bytes.is_empty() {
            payload
        } else {
            &branch.fake_payload_bytes
        };
        let fake_ttl = resolve_udp_fake_ttl(branch, parsed.dst_ip, now_ms, conntrack);
        for _ in 0..repeats {
            if let Some(fake_pkt) = build_udp_packet(raw, parsed, fake_payload, fake_ttl, None) {
                out.push(fake_pkt);
            }
        }
        out.push(clone_udp_with_valid_checksums(raw, parsed));

        stats.discord_voice_desynced += 1;
        if process_role == Some(ProcessRole::Discord) {
            stats.discord_process_udp_desynced += 1;
        }
        stats.packets_desynced += 1;
        if parsed.is_ipv6 {
            stats.ipv6_packets_desynced += 1;
        }
        stats.packets_emitted += out.len() as u64;
        return PacketAction::Replace(out);
    }

    if parsed.dst_port != 443 {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }

    if is_excluded_udp_dst(parsed.dst_ip, policy) {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }

    let Some(branch) = policy.branches.get(&BranchKind::UdpQuic) else {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    };

    let payload = parsed.payload(raw);
    if !is_quic_initial_header(payload) {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }
    let quic_info = parse_quic_initial_sni(payload);
    let sni = quic_info.as_ref().and_then(|q| q.sni.as_deref());

    let mut decision = match policy.general_matcher.evaluate(sni, Some(parsed.dst_ip)) {
        MatchDecision::Included => MatchDecision::Included,
        MatchDecision::Excluded => MatchDecision::Excluded,
        MatchDecision::NoMatch => policy.google_matcher.evaluate(sni, Some(parsed.dst_ip)),
    };
    if decision == MatchDecision::NoMatch
        && policy.branches.contains_key(&BranchKind::TcpCloudflare)
    {
        decision = policy.cloudflare_matcher.evaluate(sni, Some(parsed.dst_ip));
    }
    if decision == MatchDecision::NoMatch
        && sni.is_none()
        && conntrack
            .lookup_included_ip(parsed.dst_ip, now_ms)
            .is_some()
    {
        decision = MatchDecision::Included;
    }

    if decision != MatchDecision::Included {
        stats.packets_passed += 1;
        return PacketAction::Pass;
    }

    if !is_ip_excluded_in_policy(parsed.dst_ip, policy) {
        conntrack.record_included_ip(parsed.dst_ip, BranchKind::UdpQuic, now_ms);
    }

    let mut out = Vec::with_capacity(branch.policy.repeats as usize + 1);
    let fake_payload = if branch.fake_payload_bytes.is_empty() {
        payload
    } else {
        &branch.fake_payload_bytes
    };
    let fake_ttl = resolve_udp_fake_ttl(branch, parsed.dst_ip, now_ms, conntrack);
    for _ in 0..branch.policy.repeats.max(1) {
        if let Some(fake_pkt) = build_udp_packet(raw, parsed, fake_payload, fake_ttl, None) {
            out.push(fake_pkt);
        }
    }
    out.push(clone_udp_with_valid_checksums(raw, parsed));

    stats.quic_desynced += 1;
    stats.packets_desynced += 1;
    if parsed.is_ipv6 {
        stats.ipv6_packets_desynced += 1;
    }
    stats.packets_emitted += out.len() as u64;
    PacketAction::Replace(out)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::genome::{BranchPolicy, StrategyGenome};
    use crate::matcher::{HostMatcher, IpMatcher, RuleMatcher};
    use crate::packet::{FlowKey, TCP_RST, recalc_ipv4_checksum, recalc_tcp_checksum};

    #[allow(clippy::too_many_arguments)]
    fn make_tcp_v4(
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        ttl: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 40 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = ttl;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&dst_ip);
        recalc_ipv4_checksum(&mut pkt);

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 5 << 4;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        recalc_tcp_checksum(&mut pkt);
        pkt
    }

    fn make_tls_ch(sni: &str) -> Vec<u8> {
        let sni_b = sni.as_bytes();
        let list_len = 3 + sni_b.len();
        let ext_len = 2 + list_len;
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
        ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        ext.push(0x00);
        ext.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni_b);
        ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x33; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let hs_len = body.len();
        let mut hs = vec![
            0x01,
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn make_general_policy(excluded: &[&str]) -> CompiledPolicy {
        let mut exc_hosts = HostMatcher::new();
        for h in excluded {
            exc_hosts.insert(h);
        }
        let mut inc_hosts = HostMatcher::new();
        inc_hosts.insert("youtube.com");
        let rm = RuleMatcher {
            include_hosts: inc_hosts,
            exclude_hosts: exc_hosts,
            include_ips: IpMatcher::new(),
            exclude_ips: IpMatcher::new(),
        };
        let genome = StrategyGenome {
            id: "reflex-unit".into(),
            name: "reflex-unit".into(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGeneral443,
                enabled: true,
                actions: vec![DesyncAction::Fake, DesyncAction::Multisplit],
                fooling: vec![FoolingMode::BadSeq],
                split_pos: vec![SplitPos::Abs(1)],
                repeats: 1,
                ..Default::default()
            }],
        };
        CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm)
    }

    #[test]
    fn test_reflex_promotes_unlisted_sni_on_early_rst_and_hits_next_hello() {
        let policy = make_general_policy(&[]);
        let mut ct = ConntrackTable::new();
        let mut stats = DesyncStats::default();

        let client = [192, 168, 0, 10];
        let server = [93, 184, 216, 34];
        let ch = make_tls_ch("unlisted-blocked.example");

        let ch1 = make_tcp_v4(
            client,
            server,
            50001,
            443,
            100,
            200,
            TCP_ACK | TCP_PSH,
            64,
            &ch,
        );
        assert_eq!(
            process_packet(&ch1, true, 100, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );

        let rst1 = make_tcp_v4(
            server,
            client,
            443,
            50001,
            200,
            100 + ch.len() as u32,
            TCP_RST | TCP_ACK,
            54,
            &[],
        );
        assert_eq!(
            process_packet(&rst1, false, 120, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
        assert_eq!(stats.reflex_promoted_hosts, 1);
        assert!(ct.reflex().peek_promoted("unlisted-blocked.example", 130));

        let ch2 = make_tcp_v4(
            client,
            server,
            50002,
            443,
            500,
            600,
            TCP_ACK | TCP_PSH,
            64,
            &ch,
        );
        match process_packet(&ch2, true, 150, &mut ct, &policy, &mut stats) {
            PacketAction::Replace(pkts) => assert!(pkts.len() >= 2),
            other => panic!("expected promoted Replace, got {other:?}"),
        }
        assert_eq!(stats.reflex_hits, 1);
    }

    #[test]
    fn test_reflex_never_promotes_hard_protected_or_user_excluded_hosts() {
        let policy = make_general_policy(&["custom-excluded.example"]);
        let mut ct = ConntrackTable::new();
        let mut stats = DesyncStats::default();
        let client = [192, 168, 0, 10];

        for (idx, host) in [
            "online.sberbank.ru",
            "gosuslugi.ru",
            "nalog.gov.ru",
            "vanguard.riotgames.com",
            "tbank.ru",
            "custom-excluded.example",
        ]
        .iter()
        .enumerate()
        {
            let port = 51000 + idx as u16;
            let server = [198, 51, 100, (idx + 1) as u8];
            let ch = make_tls_ch(host);
            let pkt = make_tcp_v4(
                client,
                server,
                port,
                443,
                100,
                200,
                TCP_ACK | TCP_PSH,
                64,
                &ch,
            );
            assert_eq!(
                process_packet(&pkt, true, 100, &mut ct, &policy, &mut stats),
                PacketAction::Pass
            );
            let rst = make_tcp_v4(
                server,
                client,
                443,
                port,
                200,
                300,
                TCP_RST | TCP_ACK,
                54,
                &[],
            );
            assert_eq!(
                process_packet(&rst, false, 120, &mut ct, &policy, &mut stats),
                PacketAction::Pass
            );
        }

        assert_eq!(stats.reflex_promoted_hosts, 0);
        assert_eq!(stats.reflex_protected_skips, 5);
        assert!(ct.reflex().is_empty());

        // Even if pre-seeded into LiveReflexTable, user exclude list overrides reflex
        let mut external_reflex = LiveReflexTable::new();
        assert_eq!(
            external_reflex.promote("custom-excluded.example", ReflexReason::EarlyRst, 100),
            ReflexPromotionOutcome::Promoted
        );
        let ch_exc = make_tls_ch("custom-excluded.example");
        let pkt_exc = make_tcp_v4(
            client,
            [198, 51, 100, 99],
            52000,
            443,
            100,
            200,
            TCP_ACK | TCP_PSH,
            64,
            &ch_exc,
        );
        assert_eq!(
            process_packet_with_reflex(
                &pkt_exc,
                true,
                150,
                &mut ct,
                &policy,
                &mut stats,
                None,
                &mut external_reflex
            ),
            PacketAction::Pass
        );
        assert_eq!(stats.reflex_hits, 0);

        // Excluded process flow is also immune to reflex promotion
        let ch_game = make_tls_ch("some-unlisted.example");
        let game_server = [203, 0, 113, 77];
        let game_pkt = make_tcp_v4(
            client,
            game_server,
            53000,
            443,
            100,
            200,
            TCP_ACK | TCP_PSH,
            64,
            &ch_game,
        );
        assert_eq!(
            process_packet_with_process(
                &game_pkt,
                true,
                200,
                &mut ct,
                &policy,
                &mut stats,
                Some(ProcessRole::Excluded)
            ),
            PacketAction::Pass
        );
        let game_rst = make_tcp_v4(
            game_server,
            client,
            443,
            53000,
            200,
            300,
            TCP_RST | TCP_ACK,
            54,
            &[],
        );
        assert_eq!(
            process_packet(&game_rst, false, 220, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
        assert_eq!(stats.reflex_promoted_hosts, 0);
        let fk = FlowKey {
            proto: IPPROTO_TCP,
            local_ip: IpAddr::V4(Ipv4Addr::from(client)),
            local_port: 53000,
            remote_ip: IpAddr::V4(Ipv4Addr::from(game_server)),
            remote_port: 443,
        };
        assert!(ct.get(&fk).unwrap().process_excluded);
    }

    #[test]
    fn test_reflex_disabled_in_policy_skips_promotion_and_bypass() {
        let policy = make_general_policy(&[]).with_reflex_enabled(false);
        let mut ct = ConntrackTable::new();
        assert_eq!(
            ct.reflex_mut()
                .promote("preseeded.example", ReflexReason::EarlyRst, 50),
            ReflexPromotionOutcome::Promoted
        );
        let mut stats = DesyncStats::default();
        let client = [192, 168, 0, 10];
        let server = [203, 0, 113, 10];

        let ch_pre = make_tls_ch("preseeded.example");
        let pkt_pre = make_tcp_v4(
            client,
            server,
            54000,
            443,
            100,
            200,
            TCP_ACK | TCP_PSH,
            64,
            &ch_pre,
        );
        assert_eq!(
            process_packet(&pkt_pre, true, 100, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
        assert_eq!(stats.reflex_hits, 0);

        let ch_new = make_tls_ch("new-unlisted.example");
        let pkt_new = make_tcp_v4(
            client,
            server,
            54001,
            443,
            100,
            200,
            TCP_ACK | TCP_PSH,
            64,
            &ch_new,
        );
        assert_eq!(
            process_packet(&pkt_new, true, 110, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
        let rst = make_tcp_v4(
            server,
            client,
            443,
            54001,
            200,
            300,
            TCP_RST | TCP_ACK,
            54,
            &[],
        );
        assert_eq!(
            process_packet(&rst, false, 120, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
        assert_eq!(stats.reflex_promoted_hosts, 0);
    }

    #[test]
    fn test_live_desync_counters_sync_and_serde() {
        let counters = LiveDesyncCounters::new();
        assert_eq!(counters.snapshot(), DesyncStats::default());

        let expected = DesyncStats {
            packets_seen: 101,
            packets_passed: 50,
            packets_desynced: 42,
            ipv6_packets_desynced: 7,
            subnet_autottl_hits: 3,
            packets_emitted: 84,
            fake_rsts_dropped: 5,
            wssize_clamped: 11,
            youtube_ws_clamped: 2,
            stream_anti16kb_applied: 6,
            quic_desynced: 9,
            discord_voice_desynced: 4,
            process_excluded: 8,
            discord_process_udp_desynced: 1,
            reflex_promoted_hosts: 12,
            reflex_hits: 15,
            reflex_protected_skips: 3,
            recv_errors: 1,
            send_errors: 2,
        };
        counters.sync_from(&expected);
        let snap = counters.snapshot();
        assert_eq!(snap, expected);

        let json = serde_json::to_string(&snap).expect("serialize DesyncStats");
        let parsed: DesyncStats = serde_json::from_str(&json).expect("deserialize DesyncStats");
        assert_eq!(parsed, expected);
    }

    #[test]
    fn test_live_reflex_detects_16kb_freeze_via_server_isn_when_bulk_skipped() {
        use crate::packet::TCP_SYN;

        let policy = make_general_policy(&[]);
        let mut ct = ConntrackTable::new();
        let mut stats = DesyncStats::default();
        let client = [10, 0, 0, 2];
        let server = [93, 184, 216, 34];

        // 1. Outbound ClientHello for an unlisted domain sets observed_host.
        let ch = make_tls_ch("blocked-16kb.example");
        let pkt_ch = make_tcp_v4(
            client,
            server,
            55000,
            443,
            100,
            1000,
            TCP_ACK | TCP_PSH,
            64,
            &ch,
        );
        assert_eq!(
            process_packet(&pkt_ch, true, 100, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );

        // 2. Inbound SYN-ACK records server_isn = 999 + 1 = 1000.
        let pkt_sa = make_tcp_v4(
            server,
            client,
            443,
            55000,
            999,
            100,
            TCP_SYN | TCP_ACK,
            54,
            &[],
        );
        assert_eq!(
            process_packet(&pkt_sa, false, 105, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );

        // 3. Intermediate bulk TLS data packets (>32B) were skipped by WinDivert filter,
        // so inbound RST arrives with seq = 1000 + 16384 directly.
        let pkt_rst = make_tcp_v4(
            server,
            client,
            443,
            55000,
            1000 + 16_384,
            250,
            TCP_RST | TCP_ACK,
            54,
            &[],
        );
        assert_eq!(
            process_packet(&pkt_rst, false, 150, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
        assert_eq!(stats.reflex_promoted_hosts, 1);
    }

    #[test]
    fn test_udp_quic_uses_learned_ip_when_pq_initial_lacks_sni() {
        let mut inc_hosts = HostMatcher::new();
        inc_hosts.insert("googlevideo.com");
        let rm = RuleMatcher {
            include_hosts: inc_hosts,
            exclude_hosts: HostMatcher::new(),
            include_ips: IpMatcher::new(),
            exclude_ips: IpMatcher::new(),
        };
        let genome = StrategyGenome {
            id: "quic-learned-ip".into(),
            name: "quic-learned-ip".into(),
            branches: vec![BranchPolicy {
                branch: BranchKind::UdpQuic,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                fooling: vec![FoolingMode::BadSum],
                repeats: 2,
                ..Default::default()
            }],
        };
        let policy = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);
        let mut ct = ConntrackTable::new();
        let mut stats = DesyncStats::default();

        let client = [192, 168, 1, 10];
        let ggc_ip = [142, 250, 74, 14];
        let excluded_ip = [192, 168, 1, 1];

        // Learn GGC IP via an earlier flow (e.g., TLS ClientHello or first SNI packet)
        ct.split_mut().0.record_included_ip(
            IpAddr::V4(Ipv4Addr::from(ggc_ip)),
            BranchKind::UdpQuic,
            100,
        );

        // Construct minimal QUIC v1 Initial Long Header (unreadable SNI -> sni = None)
        let mut quic_payload = vec![0u8; 1200];
        quic_payload[0] = 0xc3; // Long header, Initial type 00
        quic_payload[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes());
        let udp_len = 8 + quic_payload.len();
        let total_len = 20 + udp_len;
        let make_udp = |dst_ip: [u8; 4]| {
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = IPPROTO_UDP;
            pkt[12..16].copy_from_slice(&client);
            pkt[16..20].copy_from_slice(&dst_ip);
            recalc_ipv4_checksum(&mut pkt);
            pkt[20..22].copy_from_slice(&55123u16.to_be_bytes());
            pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(&quic_payload);
            recalc_udp_checksum(&mut pkt);
            pkt
        };

        let ggc_pkt = make_udp(ggc_ip);
        match process_packet(&ggc_pkt, true, 120, &mut ct, &policy, &mut stats) {
            PacketAction::Replace(pkts) => assert_eq!(pkts.len(), 3), // 2 fakes + 1 real
            other => panic!("expected QUIC Replace on learned IP, got {other:?}"),
        }
        assert_eq!(stats.quic_desynced, 1);

        // Private RFC1918 IP must still pass untouched
        let exc_pkt = make_udp(excluded_ip);
        assert_eq!(
            process_packet(&exc_pkt, true, 130, &mut ct, &policy, &mut stats),
            PacketAction::Pass
        );
    }

    #[test]
    fn youtube_ws_window_clamp_preserves_badsum_on_fake() {
        let genome = StrategyGenome {
            id: "ytws-badsum".into(),
            name: "YT WS + BadSum".into(),
            branches: vec![BranchPolicy {
                branch: BranchKind::TcpGoogle,
                enabled: true,
                actions: vec![
                    DesyncAction::Fake,
                    DesyncAction::Multisplit,
                    DesyncAction::YoutubeWs {
                        window: 256,
                        scale: 0,
                        cutoff_pkts: 3,
                    },
                ],
                fooling: vec![FoolingMode::BadSum],
                split_pos: vec![SplitPos::Abs(1)],
                repeats: 1,
                ..Default::default()
            }],
        };

        let mut google_m = HostMatcher::new();
        google_m.insert("www.youtube.com");
        let rm = RuleMatcher {
            include_hosts: google_m,
            exclude_hosts: HostMatcher::new(),
            include_ips: IpMatcher::new(),
            exclude_ips: IpMatcher::new(),
        };
        let policy = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);

        let mut ct = ConntrackTable::new();
        let mut stats = DesyncStats::default();
        let tls_ch = make_tls_ch("www.youtube.com");
        let pkt = make_tcp_v4(
            [192, 168, 1, 10],
            [142, 250, 74, 14],
            51234,
            443,
            100,
            200,
            TCP_ACK | TCP_PSH,
            64,
            &tls_ch,
        );

        let PacketAction::Replace(mut emitted) =
            process_packet(&pkt, true, 100, &mut ct, &policy, &mut stats)
        else {
            panic!("expected Replace");
        };
        assert!(emitted.len() >= 2);
        assert_eq!(stats.youtube_ws_clamped, 1);

        // First emitted packet is the BadSum fake: it must have clamped window AND invalid TCP checksum.
        let fake_pkt = &mut emitted[0];
        let parsed_fake = ParsedPacket::parse(fake_pkt).unwrap();
        assert_eq!(parsed_fake.window, 256);

        let actual_sum = u16::from_be_bytes([
            fake_pkt[parsed_fake.l4_offset + 16],
            fake_pkt[parsed_fake.l4_offset + 17],
        ]);
        let mut valid_copy = fake_pkt.clone();
        recalc_tcp_checksum(&mut valid_copy);
        let valid_sum = u16::from_be_bytes([
            valid_copy[parsed_fake.l4_offset + 16],
            valid_copy[parsed_fake.l4_offset + 17],
        ]);
        assert_ne!(
            actual_sum, valid_sum,
            "YoutubeWs window clamp must not repair BadSum checksum"
        );
    }
}
