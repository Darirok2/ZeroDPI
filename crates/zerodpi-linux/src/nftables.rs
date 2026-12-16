//! `nftables` ruleset and OpenWrt/Entware init script generators for ZeroDPI Linux routers.

use std::fmt::Write;

use serde::{Deserialize, Serialize};

/// Configuration for generating `table inet zerodpi` nftables rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NftablesConfig {
    /// NFQUEUE number (`queue num <n> bypass`).
    pub queue_num: u16,
    /// Bitmask applied via `SO_MARK` on reinjected packets to prevent NFQUEUE loops.
    pub mark_mask: u32,
    /// Outbound TCP destination ports intercepted for TLS/HTTP desync.
    pub tcp_ports: Vec<u16>,
    /// Outbound UDP destination ports intercepted for QUIC Initial desync.
    pub udp_ports: Vec<u16>,
    /// Inclusive UDP port range excluded for latency-sensitive game traffic.
    pub game_exclude_udp_ports: (u16, u16),
    /// Whether to also attach rules to `chain forward` for routed LAN client traffic.
    pub include_lan_forward: bool,
}

impl Default for NftablesConfig {
    fn default() -> Self {
        Self {
            queue_num: 200,
            mark_mask: 0x1000,
            tcp_ports: vec![80, 443],
            udp_ports: vec![443],
            game_exclude_udp_ports: (27000, 27100),
            include_lan_forward: true,
        }
    }
}

fn format_port_set(ports: &[u16]) -> String {
    let mut s = String::new();
    for (idx, port) in ports.iter().enumerate() {
        if idx > 0 {
            s.push_str(", ");
        }
        let _ = write!(&mut s, "{port}");
    }
    s
}

fn append_chain_body(out: &mut String, cfg: &NftablesConfig) {
    out.push_str("        oifname \"lo\" return\n");
    let _ = writeln!(out, "        meta mark & 0x{:x} != 0 return", cfg.mark_mask);
    out.push_str(
        "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16 } return\n",
    );
    out.push_str("        ip6 daddr { ::1/128, fc00::/7, fe80::/10 } return\n");

    let (game_start, game_end) = cfg.game_exclude_udp_ports;
    if game_start > 0 && game_start <= game_end {
        let _ = writeln!(out, "        udp dport {game_start}-{game_end} return");
    }
    // Axiom 4: never intercept Riot/Valorant UDP game traffic.
    out.push_str("        udp dport { 5000-5500, 7000-8500 } return\n");

    if !cfg.tcp_ports.is_empty() {
        let tcp_list = format_port_set(&cfg.tcp_ports);
        let _ = writeln!(
            out,
            "        tcp dport {{ {tcp_list} }} queue num {} bypass",
            cfg.queue_num
        );
    }

    if !cfg.udp_ports.is_empty() {
        let udp_list = format_port_set(&cfg.udp_ports);
        let _ = writeln!(
            out,
            "        udp dport {{ {udp_list} }} queue num {} bypass",
            cfg.queue_num
        );
    }
}

/// Generates an idempotent `table inet zerodpi` nftables ruleset.
///
/// The ruleset skips loopback (`lo`), RFC1918/ULA/link-local LAN subnets,
/// packets already marked with `mark_mask` after reinjection, and the configured
/// game UDP port range, then queues matching TCP/UDP traffic with `bypass`.
pub fn generate_nftables_rules(cfg: &NftablesConfig) -> String {
    let mut out = String::with_capacity(1024);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("# ZeroDPI Linux Router nftables ruleset\n");
    out.push_str("table inet zerodpi\n");
    out.push_str("flush table inet zerodpi\n\n");
    out.push_str("table inet zerodpi {\n");

    // Single postrouting hook strictly AFTER srcnat (priority 100 -> 300) so MASQUERADE/SNAT
    // translates LAN 192.168.x.x sources BEFORE packets enter NFQUEUE (avoids double-queueing
    // and avoids leaking un-NATted fake packets onto WAN).
    out.push_str("    chain postrouting {\n");
    out.push_str("        type filter hook postrouting priority 300; policy accept;\n");
    append_chain_body(&mut out, cfg);
    out.push_str("    }\n");

    // Capture inbound SYN-ACK and RST packets (router-local and LAN-forwarded) so AutoTTL,
    // Fake-RST Shield, and Live Reflex work on Linux routers without touching bulk download traffic.
    if !cfg.tcp_ports.is_empty() {
        let tcp_list = format_port_set(&cfg.tcp_ports);
        out.push_str("\n    chain prerouting {\n");
        out.push_str("        type filter hook prerouting priority -150; policy accept;\n");
        out.push_str("        iifname \"lo\" return\n");
        out.push_str(
            "        ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16 } return\n",
        );
        out.push_str("        ip6 saddr { ::1/128, fc00::/7, fe80::/10 } return\n");
        let _ = writeln!(
            out,
            "        tcp sport {{ {tcp_list} }} tcp flags & (syn|ack) == (syn|ack) ct bytes < 8192 queue num {} bypass",
            cfg.queue_num
        );
        let _ = writeln!(
            out,
            "        tcp sport {{ {tcp_list} }} tcp flags & (rst|fin) != 0 ct bytes < 65536 queue num {} bypass",
            cfg.queue_num
        );
        out.push_str("    }\n");
    }
    out.push_str("}\n");
    out
}

fn posix_shell_quote(s: &str) -> String {
    let sanitized: String = s
        .chars()
        .filter(|c| !matches!(c, '\0' | '\r' | '\n'))
        .collect();
    format!("'{}'", sanitized.replace('\'', "'\\''"))
}

/// Generates an OpenWrt `/etc/init.d/zerodpi` `procd` service script.
pub fn generate_openwrt_init_script(bin_path: &str, cfg_path: &str, queue_num: u16) -> String {
    let q_bin = posix_shell_quote(bin_path);
    let q_cfg = posix_shell_quote(cfg_path);
    format!(
        r#"#!/bin/sh /etc/rc.common
# OpenWrt procd init script for ZeroDPI (/etc/init.d/zerodpi)

START=99
STOP=10
USE_PROCD=1

PROG={q_bin}
CONF={q_cfg}
QUEUE_NUM={queue_num}

start_service() {{
    "$PROG" print-nftables --queue-num "$QUEUE_NUM" | nft -f -
    procd_open_instance
    procd_set_param command "$PROG" run --policy "$CONF" --queue-num "$QUEUE_NUM"
    procd_set_param respawn 3600 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}}

stop_service() {{
    nft delete table inet zerodpi 2>/dev/null || true
}}
"#
    )
}

/// Generates a Keenetic Entware `/opt/etc/init.d/S99zerodpi` SysV init script.
pub fn generate_entware_init_script(bin_path: &str, cfg_path: &str, queue_num: u16) -> String {
    let q_bin = posix_shell_quote(bin_path);
    let q_cfg = posix_shell_quote(cfg_path);
    format!(
        r#"#!/bin/sh
# Keenetic Entware SysV init script for ZeroDPI (/opt/etc/init.d/S99zerodpi)

ENABLED=yes
PROCS=zerodpi-linux
BIN={q_bin}
CONF={q_cfg}
QUEUE_NUM={queue_num}
PIDFILE="/opt/var/run/zerodpi.pid"

start() {{
    if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
        echo "$PROCS is already running"
        return 0
    fi
    if command -v nft >/dev/null 2>&1; then
        "$BIN" print-nftables --queue-num "$QUEUE_NUM" | nft -f -
    fi
    mkdir -p /opt/var/run /opt/var/log
    "$BIN" run --policy "$CONF" --queue-num "$QUEUE_NUM" >/opt/var/log/zerodpi.log 2>&1 &
    echo $! > "$PIDFILE"
    echo "Started $PROCS (queue $QUEUE_NUM)"
}}

stop() {{
    if [ -f "$PIDFILE" ]; then
        kill "$(cat "$PIDFILE")" 2>/dev/null || true
        rm -f "$PIDFILE"
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet zerodpi 2>/dev/null || true
    fi
    echo "Stopped $PROCS"
}}

status() {{
    if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
        echo "$PROCS is running (pid $(cat "$PIDFILE"))"
        return 0
    fi
    echo "$PROCS is stopped"
    return 1
}}

case "$1" in
    start) start ;;
    stop) stop ;;
    restart) stop; sleep 1; start ;;
    status) status ;;
    *) echo "Usage: $0 {{start|stop|restart|status}}"; exit 1 ;;
esac
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_nftables_rules() {
        let rules = generate_nftables_rules(&NftablesConfig::default());
        assert!(rules.contains("table inet zerodpi"));
        assert!(!rules.contains("chain forward"));
        assert!(rules.contains("chain postrouting"));
        assert!(rules.contains("priority 300"));
        assert!(rules.contains("oifname \"lo\" return"));
        assert!(rules.contains("meta mark & 0x1000 != 0 return"));
        assert!(rules.contains("10.0.0.0/8"));
        assert!(rules.contains("172.16.0.0/12"));
        assert!(rules.contains("192.168.0.0/16"));
        assert!(rules.contains("fc00::/7"));
        assert!(rules.contains("fe80::/10"));
        assert!(rules.contains("udp dport 27000-27100 return"));
        assert!(rules.contains("udp dport { 5000-5500, 7000-8500 } return"));
        assert!(rules.contains("tcp dport { 80, 443 } queue num 200 bypass"));
        assert!(rules.contains("udp dport { 443 } queue num 200 bypass"));
        assert!(rules.contains("chain prerouting"));
        assert!(rules.contains("tcp sport { 80, 443 } tcp flags & (syn|ack) == (syn|ack) ct bytes < 8192 queue num 200 bypass"));
        assert!(rules.contains(
            "tcp sport { 80, 443 } tcp flags & (rst|fin) != 0 ct bytes < 65536 queue num 200 bypass"
        ));
    }

    #[test]
    fn test_openwrt_and_entware_scripts() {
        let owrt = generate_openwrt_init_script("/usr/bin/zerodpi-linux", "/etc/zerodpi.json", 250);
        assert!(owrt.contains("#!/bin/sh /etc/rc.common"));
        assert!(owrt.contains("USE_PROCD=1"));
        assert!(owrt.contains("QUEUE_NUM=250"));
        assert!(owrt.contains("procd_set_param command"));

        let ent =
            generate_entware_init_script("/opt/bin/zerodpi-linux", "/opt/etc/zerodpi.json", 300);
        assert!(ent.contains("#!/bin/sh"));
        assert!(ent.contains("ENABLED=yes"));
        assert!(ent.contains("QUEUE_NUM=300"));
        assert!(ent.contains("/opt/var/run/zerodpi.pid"));
    }
}
