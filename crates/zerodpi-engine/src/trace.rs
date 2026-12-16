//! Bounded, zero-overhead-when-disabled packet & decision trace ring for diagnostics.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::desync::{
    DesyncStats, PacketAction, is_discord_ip_discovery, is_dtls_client_hello,
    is_quic_initial_header, is_stun_packet,
};
use crate::genome::BranchKind;
use crate::packet::{IPPROTO_TCP, IPPROTO_UDP, ParsedPacket, TCP_FIN};
use crate::parser::http::parse_http_request;
use crate::parser::quic::parse_quic_initial_sni;
use crate::parser::tls::{is_tls_client_hello_prefix, parse_tls_client_hello};
use crate::policy::CompiledPolicy;
use crate::process_map::ProcessRole;
use crate::windivert::RIOT_GAME_UDP_PORTS;

pub const DEFAULT_TRACE_CAPACITY: usize = 2000;
pub const DEFAULT_TRACE_DURATION_SECS: u32 = 180;
pub const MAX_TRACE_DURATION_SECS: u32 = 600;
const MAX_UDP_RAW_PER_DST: u8 = 3;
const MAX_UDP_RAW_DST_TRACKED: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TraceStatusSnapshot {
    pub enabled: bool,
    pub remaining_secs: u64,
    pub captured: u64,
    pub dropped: u64,
    pub capacity: usize,
}

pub struct PacketTraceInput<'a> {
    pub raw: &'a [u8],
    pub is_outbound: bool,
    pub if_idx: u32,
    pub process_role: Option<ProcessRole>,
    pub exe_name: Option<&'a str>,
    pub action: &'a PacketAction,
    pub pre_stats: &'a DesyncStats,
    pub post_stats: &'a DesyncStats,
    pub send_err: Option<i32>,
    pub reseed_attempted: bool,
    pub reseed_hit: bool,
    pub policy: &'a CompiledPolicy,
}

#[derive(Debug, Default)]
struct TraceInner {
    started_at: Option<Instant>,
    expires_at: Option<Instant>,
    entries: VecDeque<String>,
    captured: u64,
    dropped: u64,
    udp_raw_counts: HashMap<(IpAddr, u16), u8>,
}

/// Thread-safe, bounded ring buffer recording packet-level metadata and desync decisions
/// when explicitly enabled via IPC or tests.
pub struct PacketTraceRing {
    enabled: AtomicBool,
    capacity: usize,
    inner: Mutex<TraceInner>,
}

impl Default for PacketTraceRing {
    fn default() -> Self {
        Self::new(DEFAULT_TRACE_CAPACITY)
    }
}

impl PacketTraceRing {
    pub fn new(capacity: usize) -> Self {
        Self {
            enabled: AtomicBool::new(false),
            capacity: capacity.max(64),
            inner: Mutex::new(TraceInner::default()),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub fn start(&self, duration_secs: u32) -> TraceStatusSnapshot {
        let clamped = duration_secs.clamp(5, MAX_TRACE_DURATION_SECS);
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.entries.clear();
        inner.udp_raw_counts.clear();
        inner.captured = 0;
        inner.dropped = 0;
        inner.started_at = Some(now);
        inner.expires_at = Some(now + Duration::from_secs(clamped as u64));
        self.enabled.store(true, Ordering::Release);
        self.build_snapshot(&inner, true, now)
    }

    pub fn stop(&self) -> TraceStatusSnapshot {
        self.enabled.store(false, Ordering::Release);
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        inner.expires_at = None;
        self.build_snapshot(&inner, false, now)
    }

    /// Checks whether the active trace window has expired, automatically disabling capture
    /// and appending a marker line on expiration.
    pub fn check_expiry(&self) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if self.enabled.load(Ordering::Acquire) && inner.expires_at.is_some_and(|exp| now >= exp) {
            self.enabled.store(false, Ordering::Release);
            inner.expires_at = None;
            let elapsed = inner
                .started_at
                .map_or(0.0, |s| now.saturating_duration_since(s).as_secs_f64());
            Self::push_entry(
                &mut inner,
                self.capacity,
                format!("+{elapsed:08.3}s NOTE [trace] --- trace auto-expired ---"),
            );
            return true;
        }
        false
    }

    pub fn status(&self) -> TraceStatusSnapshot {
        self.check_expiry();
        let now = Instant::now();
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let enabled = self.enabled.load(Ordering::Acquire);
        self.build_snapshot(&inner, enabled, now)
    }

    pub fn push_note(&self, component: &str, msg: &str) {
        if !self.is_enabled() {
            return;
        }
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        let elapsed = inner
            .started_at
            .map_or(0.0, |s| now.saturating_duration_since(s).as_secs_f64());
        let comp = sanitize_token(component, 32);
        let body = sanitize_note_line(msg, 240);
        Self::push_entry(
            &mut inner,
            self.capacity,
            format!("+{elapsed:08.3}s NOTE [{comp}] {body}"),
        );
    }

    pub fn snapshot_lines(&self) -> (TraceStatusSnapshot, Vec<String>) {
        self.check_expiry();
        let now = Instant::now();
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let enabled = self.enabled.load(Ordering::Acquire);
        let snap = self.build_snapshot(&inner, enabled, now);
        let lines = inner.entries.iter().cloned().collect();
        (snap, lines)
    }

    pub fn record_packet(&self, ctx: &PacketTraceInput<'_>) {
        if !self.is_enabled() {
            return;
        }
        let Some(parsed) = ParsedPacket::parse(ctx.raw) else {
            return;
        };
        let payload = parsed.payload(ctx.raw);
        let is_pass = matches!(ctx.action, PacketAction::Pass);

        let mut tls_sni_for_hint: Option<String> = None;
        let mut needs_udp_raw_budget = false;

        let l7 = match parsed.l4_proto {
            IPPROTO_TCP => {
                let remote_port = if ctx.is_outbound {
                    parsed.dst_port
                } else {
                    parsed.src_port
                };
                if parsed.is_syn_only() {
                    "TCP_SYN".to_string()
                } else if parsed.is_syn_ack() {
                    "TCP_SYNACK".to_string()
                } else if parsed.is_rst() {
                    "TCP_RST".to_string()
                } else if (parsed.tcp_flags & TCP_FIN) != 0 {
                    if !is_pass
                        || ctx.send_err.is_some()
                        || matches!(remote_port, 2053 | 2083 | 2087 | 2096 | 8443 | 443)
                    {
                        "TCP_FIN".to_string()
                    } else {
                        return;
                    }
                } else if !payload.is_empty() {
                    if let Some(tls) = parse_tls_client_hello(payload) {
                        let sni_clean = sanitize_token(tls.sni, 96);
                        tls_sni_for_hint = Some(sni_clean.clone());
                        format!("TLS_CH(sni={sni_clean})")
                    } else if is_tls_client_hello_prefix(payload) {
                        "TLS_CH_PART".to_string()
                    } else if let Some(http) = parse_http_request(payload) {
                        format!("HTTP(host={})", sanitize_token(http.host, 96))
                    } else if !is_pass || ctx.send_err.is_some() {
                        "TCP_DATA".to_string()
                    } else {
                        return;
                    }
                } else if !is_pass || ctx.send_err.is_some() {
                    "TCP_ACK".to_string()
                } else {
                    return;
                }
            }
            IPPROTO_UDP => {
                if is_discord_ip_discovery(payload) {
                    "DISCORD_DISC".to_string()
                } else if is_stun_packet(payload) {
                    "STUN".to_string()
                } else if is_dtls_client_hello(payload) {
                    "DTLS_CH".to_string()
                } else if payload.len() >= 13 && payload[0] == 0x16 && payload[1] == 0xfe {
                    let hs_type = payload
                        .get(13)
                        .map(|b| format!("{b:02x}"))
                        .unwrap_or_else(|| "??".to_string());
                    format!("DTLS_HS(fe{:02x},t={hs_type})", payload[2])
                } else if is_quic_initial_header(payload) {
                    match parse_quic_initial_sni(payload).and_then(|q| q.sni) {
                        Some(sni) => format!("QUIC_INIT(sni={})", sanitize_token(&sni, 96)),
                        None => "QUIC_INIT(no_sni)".to_string(),
                    }
                } else if !is_pass || ctx.send_err.is_some() {
                    "UDP_DESYNC".to_string()
                } else if ctx.is_outbound
                    && (ctx.process_role == Some(ProcessRole::Discord)
                        || (19294..=19344).contains(&parsed.dst_port)
                        || (50000..=50100).contains(&parsed.dst_port))
                {
                    needs_udp_raw_budget = true;
                    if payload.is_empty() {
                        "UDP_RAW(empty)".to_string()
                    } else {
                        let head_len = payload.len().min(8);
                        let mut hex = String::with_capacity(head_len * 2);
                        for b in &payload[..head_len] {
                            use std::fmt::Write;
                            let _ = write!(&mut hex, "{b:02x}");
                        }
                        format!("UDP_RAW(head={hex})")
                    }
                } else {
                    return;
                }
            }
            _ => return,
        };

        let mut notes: Vec<String> = Vec::new();
        if ctx.post_stats.discord_process_udp_desynced > ctx.pre_stats.discord_process_udp_desynced
        {
            notes.push("discord_proc_udp".to_string());
        }
        if ctx.post_stats.discord_voice_desynced > ctx.pre_stats.discord_voice_desynced {
            notes.push("discord_voice".to_string());
        }
        if ctx.post_stats.quic_desynced > ctx.pre_stats.quic_desynced {
            notes.push("quic".to_string());
        }
        if ctx.post_stats.fake_rsts_dropped > ctx.pre_stats.fake_rsts_dropped {
            notes.push("fake_rst_dropped".to_string());
        }
        if ctx.post_stats.process_excluded > ctx.pre_stats.process_excluded {
            notes.push("proc_excluded".to_string());
        }
        if ctx.post_stats.reflex_promoted_hosts > ctx.pre_stats.reflex_promoted_hosts {
            notes.push("reflex_promoted".to_string());
        }
        if ctx.post_stats.reflex_hits > ctx.pre_stats.reflex_hits {
            notes.push("reflex_hit".to_string());
        }
        if ctx.post_stats.wssize_clamped > ctx.pre_stats.wssize_clamped {
            notes.push("wssize".to_string());
        }
        if ctx.post_stats.youtube_ws_clamped > ctx.pre_stats.youtube_ws_clamped {
            notes.push("yt_ws".to_string());
        }
        if ctx.post_stats.stream_anti16kb_applied > ctx.pre_stats.stream_anti16kb_applied {
            notes.push("anti16kb".to_string());
        }
        if ctx.post_stats.ipv6_packets_desynced > ctx.pre_stats.ipv6_packets_desynced {
            notes.push("ipv6".to_string());
        }
        if ctx.reseed_attempted {
            notes.push(
                if ctx.reseed_hit {
                    "reseed_hit"
                } else {
                    "reseed_miss"
                }
                .to_string(),
            );
        }
        if let Some(code) = ctx.send_err {
            notes.push(format!("send_err={code}"));
        }

        if is_pass
            && ctx.is_outbound
            && parsed.l4_proto == IPPROTO_UDP
            && matches!(l7.as_str(), "DISCORD_DISC" | "STUN" | "DTLS_CH")
            && ctx.post_stats.process_excluded == ctx.pre_stats.process_excluded
        {
            if !ctx
                .policy
                .branches
                .contains_key(&BranchKind::UdpDiscordVoice)
            {
                notes.push("no_voice_branch".to_string());
            } else if RIOT_GAME_UDP_PORTS
                .iter()
                .any(|&(lo, hi)| (lo..=hi).contains(&parsed.dst_port))
            {
                notes.push("riot_port".to_string());
            } else if matches!(parsed.dst_port, 1900 | 5353) {
                notes.push("ssdp_mdns".to_string());
            } else if ctx
                .policy
                .general_matcher
                .exclude_ips
                .matches_ip(parsed.dst_ip)
            {
                notes.push("excluded_ip".to_string());
            } else if !(19294..=19344).contains(&parsed.dst_port)
                && !(50000..=50100).contains(&parsed.dst_port)
            {
                if !ctx.policy.process_policy.discord_wide_udp {
                    notes.push("wide_udp_off".to_string());
                } else if ctx.process_role != Some(ProcessRole::Discord) {
                    notes.push("not_discord_role".to_string());
                }
            }
        }

        if is_pass
            && ctx.is_outbound
            && parsed.l4_proto == IPPROTO_TCP
            && let Some(ref sni) = tls_sni_for_hint
        {
            if ctx.policy.general_matcher.exclude_hosts.matches(sni) {
                notes.push("excluded_host".to_string());
            } else if ctx
                .policy
                .general_matcher
                .exclude_ips
                .matches_ip(parsed.dst_ip)
            {
                notes.push("excluded_ip".to_string());
            } else if sni.ends_with("discord.media")
                && !ctx
                    .policy
                    .branches
                    .contains_key(&BranchKind::TcpDiscordMedia)
            {
                notes.push("no_discord_media_branch".to_string());
            }
        }

        let dir = if ctx.is_outbound { "OUT" } else { "IN" };
        let proto = match parsed.l4_proto {
            IPPROTO_TCP => "TCP",
            IPPROTO_UDP => "UDP",
            _ => "?",
        };
        let endpoints = if ctx.is_outbound {
            format!("{}->{}:{}", parsed.src_port, parsed.dst_ip, parsed.dst_port)
        } else {
            format!("{}:{}->{}", parsed.src_ip, parsed.src_port, parsed.dst_port)
        };
        let role = match ctx.process_role {
            Some(ProcessRole::Excluded) => "excluded",
            Some(ProcessRole::Bypassed) => "bypassed",
            Some(ProcessRole::Discord) => "discord",
            Some(ProcessRole::Neutral) => "neutral",
            None => "none",
        };
        let exe = ctx
            .exe_name
            .map(|e| sanitize_token(e, 48))
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| "-".to_string());
        let act = match ctx.action {
            PacketAction::Pass => "PASS".to_string(),
            PacketAction::Drop => "DROP".to_string(),
            PacketAction::Replace(pkts) => format!("REPLACE({})", pkts.len()),
        };
        let note = if notes.is_empty() {
            "-".to_string()
        } else {
            notes.join(",")
        };

        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !self.enabled.load(Ordering::Acquire) {
            return;
        }
        if needs_udp_raw_budget {
            let key = (parsed.dst_ip, parsed.dst_port);
            if let Some(count) = inner.udp_raw_counts.get_mut(&key) {
                if *count >= MAX_UDP_RAW_PER_DST {
                    return;
                }
                *count += 1;
            } else {
                if inner.udp_raw_counts.len() >= MAX_UDP_RAW_DST_TRACKED {
                    return;
                }
                inner.udp_raw_counts.insert(key, 1);
            }
        }
        let elapsed = inner
            .started_at
            .map_or(0.0, |s| now.saturating_duration_since(s).as_secs_f64());
        let line = format!(
            "+{elapsed:08.3}s {dir} {proto} if={} {endpoints} len={} ttl={} role={role} exe={exe} l7={l7} act={act} note={note}",
            ctx.if_idx,
            payload.len(),
            parsed.ttl,
        );
        Self::push_entry(&mut inner, self.capacity, line);
    }

    fn build_snapshot(
        &self,
        inner: &TraceInner,
        enabled: bool,
        now: Instant,
    ) -> TraceStatusSnapshot {
        let remaining_secs = if enabled {
            inner
                .expires_at
                .map_or(0, |exp| exp.saturating_duration_since(now).as_secs())
        } else {
            0
        };
        TraceStatusSnapshot {
            enabled,
            remaining_secs,
            captured: inner.captured,
            dropped: inner.dropped,
            capacity: self.capacity,
        }
    }

    fn push_entry(inner: &mut TraceInner, capacity: usize, line: String) {
        if inner.entries.len() >= capacity {
            inner.entries.pop_front();
            inner.dropped = inner.dropped.saturating_add(1);
        }
        inner.entries.push_back(line);
        inner.captured = inner.captured.saturating_add(1);
    }
}

fn sanitize_token(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_control() || ch.is_whitespace() {
            continue;
        }
        out.push(ch);
        if out.len() >= max_len {
            break;
        }
    }
    out
}

fn sanitize_note_line(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch == '\r' || ch == '\n' || ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
        if out.len() >= max_len {
            break;
        }
    }
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genome::{BranchPolicy, DesyncAction, StrategyGenome};
    use crate::matcher::{HostMatcher, IpMatcher, RuleMatcher};
    use crate::packet::build_udp_packet;

    fn test_policy(discord_wide_udp: bool, include_voice_branch: bool) -> CompiledPolicy {
        let rm = RuleMatcher {
            include_hosts: HostMatcher::new(),
            exclude_hosts: HostMatcher::new(),
            include_ips: IpMatcher::new(),
            exclude_ips: IpMatcher::new(),
        };
        let mut branches = Vec::new();
        if include_voice_branch {
            branches.push(BranchPolicy {
                branch: BranchKind::UdpDiscordVoice,
                enabled: true,
                actions: vec![DesyncAction::Fake],
                repeats: 5,
                ..Default::default()
            });
        }
        let genome = StrategyGenome {
            id: "trace-test".into(),
            name: "trace-test".into(),
            branches,
        };
        let mut pol = CompiledPolicy::from_genome_in_memory(&genome, rm.clone(), rm.clone(), rm);
        pol.process_policy.discord_wide_udp = discord_wide_udp;
        pol
    }

    fn make_ipv4_tcp(src_port: u16, dst_port: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
        let total_len = 40 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[66, 22, 200, 1]);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn make_ipv4_udp(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[66, 22, 200, 2]);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        let parsed = ParsedPacket::parse(&pkt).unwrap();
        build_udp_packet(&pkt, &parsed, payload, Some(64), None).unwrap()
    }

    #[test]
    fn trace_ring_respects_enabled_and_capacity_and_skips_bulk_pass() {
        let ring = PacketTraceRing::new(64);
        assert!(!ring.is_enabled());
        let pol = test_policy(true, true);
        let st = DesyncStats::default();
        let syn_pkt = make_ipv4_tcp(50001, 443, 0x02, &[]);
        let bulk_pkt = make_ipv4_tcp(50001, 443, 0x18, b"opaque_application_data_chunk");

        // Disabled ring records nothing.
        ring.record_packet(&PacketTraceInput {
            raw: &syn_pkt,
            is_outbound: true,
            if_idx: 7,
            process_role: Some(ProcessRole::Discord),
            exe_name: Some("Discord.exe"),
            action: &PacketAction::Pass,
            pre_stats: &st,
            post_stats: &st,
            send_err: None,
            reseed_attempted: false,
            reseed_hit: false,
            policy: &pol,
        });
        assert_eq!(ring.status().captured, 0);

        ring.start(30);
        // Bulk opaque TCP PASS packet must be skipped.
        ring.record_packet(&PacketTraceInput {
            raw: &bulk_pkt,
            is_outbound: true,
            if_idx: 7,
            process_role: Some(ProcessRole::Discord),
            exe_name: Some("Discord.exe"),
            action: &PacketAction::Pass,
            pre_stats: &st,
            post_stats: &st,
            send_err: None,
            reseed_attempted: false,
            reseed_hit: false,
            policy: &pol,
        });
        assert_eq!(ring.status().captured, 0);

        // Overflowing 64-slot ring drops oldest entries cleanly.
        for i in 0..70u16 {
            let p = make_ipv4_tcp(51000 + i, 2053, 0x02, &[]);
            ring.record_packet(&PacketTraceInput {
                raw: &p,
                is_outbound: true,
                if_idx: 7,
                process_role: Some(ProcessRole::Discord),
                exe_name: Some("Discord.exe"),
                action: &PacketAction::Pass,
                pre_stats: &st,
                post_stats: &st,
                send_err: None,
                reseed_attempted: false,
                reseed_hit: false,
                policy: &pol,
            });
        }

        let (snap, lines) = ring.snapshot_lines();
        assert!(snap.enabled);
        assert_eq!(snap.capacity, 64);
        assert_eq!(snap.captured, 70);
        assert_eq!(snap.dropped, 6);
        assert_eq!(lines.len(), 64);
        assert!(lines[0].contains("51006->66.22.200.1:2053"));
        assert!(lines.last().unwrap().contains("l7=TCP_SYN"));

        let stopped = ring.stop();
        assert!(!stopped.enabled);
    }

    #[test]
    fn trace_ring_caps_raw_discord_udp_head_and_records_stun_reason() {
        let ring = PacketTraceRing::default();
        ring.start(60);

        let pol = test_policy(false, true);
        let st = DesyncStats::default();

        // STUN packet on non-standard port 55123 with wide_udp disabled explains why it passed.
        let mut stun = vec![0u8; 20];
        stun[0..2].copy_from_slice(&[0x00, 0x01]);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        let stun_pkt = make_ipv4_udp(52000, 55123, &stun);
        ring.record_packet(&PacketTraceInput {
            raw: &stun_pkt,
            is_outbound: true,
            if_idx: 11,
            process_role: Some(ProcessRole::Discord),
            exe_name: Some("Discord.exe"),
            action: &PacketAction::Pass,
            pre_stats: &st,
            post_stats: &st,
            send_err: None,
            reseed_attempted: true,
            reseed_hit: true,
            policy: &pol,
        });

        // Unrecognized Discord UDP frames get capped at MAX_UDP_RAW_PER_DST (3) per destination.
        let rtp_pkt = make_ipv4_udp(
            52000,
            55124,
            &[0x80, 0x78, 0x12, 0x34, 0xde, 0xad, 0xbe, 0xef, 0xaa, 0xbb],
        );
        for _ in 0..6 {
            ring.record_packet(&PacketTraceInput {
                raw: &rtp_pkt,
                is_outbound: true,
                if_idx: 11,
                process_role: Some(ProcessRole::Discord),
                exe_name: Some("Discord.exe"),
                action: &PacketAction::Pass,
                pre_stats: &st,
                post_stats: &st,
                send_err: None,
                reseed_attempted: false,
                reseed_hit: false,
                policy: &pol,
            });
        }

        let (_, lines) = ring.snapshot_lines();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("l7=STUN"));
        assert!(lines[0].contains("reseed_hit"));
        assert!(lines[0].contains("wide_udp_off"));
        assert!(lines[1].contains("l7=UDP_RAW(head=80781234deadbeef)"));
        assert!(!lines[1].contains("aabb"));
    }
}
