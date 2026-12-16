//! Telegram data center IP-to-WebSocket endpoint mapping.
//!
//! Maps Telegram MTProto IPv4/IPv6 data center addresses (DC1 through DC5,
//! including known test DCs and Telegram ASN prefixes) to their corresponding
//! WebSocket gateway hosts (`kws{dc}.web.telegram.org` and media endpoints
//! `kws{dc}-1.web.telegram.org`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

/// Default WebSocket endpoint path used by Telegram Web clients.
pub const DEFAULT_WS_PATH: &str = "/apiws";

/// Default TLS port for Telegram WebSocket endpoints.
pub const DEFAULT_WS_PORT: u16 = 443;

/// Resolved WebSocket route for a Telegram data center connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DcRoute {
    /// Telegram data center identifier (`1..=5`).
    pub dc: u8,
    /// Primary WebSocket host (`kws{dc}.web.telegram.org`).
    pub ws_host: String,
    /// WebSocket HTTP upgrade path (`/apiws`).
    pub ws_path: &'static str,
    /// Original destination TCP port requested by the client.
    pub direct_port: u16,
}

impl DcRoute {
    /// Returns the media WebSocket host (`kws{dc}-1.web.telegram.org`) for this DC.
    pub fn media_host(&self) -> String {
        format!("kws{}-1.web.telegram.org", self.dc)
    }
}

/// Default Telegram edge IPv4 address used for DC2 and DC4 WebSocket endpoints
/// (`149.154.167.220`) when public DNS returns blocked or slow-routed IPs.
pub const DEFAULT_DC24_WS_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220));

/// Returns the default pinned WebSocket edge IP for `dc`, if one is known
/// (`149.154.167.220` for DC2 and DC4; `None` for DC1, DC3, and DC5).
pub fn default_ws_ip_for_dc(dc: u8) -> Option<IpAddr> {
    match dc {
        2 | 4 => Some(DEFAULT_DC24_WS_IP),
        _ => None,
    }
}

/// Returns `true` if `host` matches the official Telegram WebSocket hostname
/// (`kws{dc}.web.telegram.org` or `kws{dc}-1.web.telegram.org`, case-insensitive).
pub fn is_official_kws_host(host: &str, dc: u8) -> bool {
    let primary = format!("kws{dc}.web.telegram.org");
    let media = format!("kws{dc}-1.web.telegram.org");
    host.eq_ignore_ascii_case(&primary) || host.eq_ignore_ascii_case(&media)
}

/// Resolves the target IP address for a Telegram WebSocket connection.
///
/// Honors explicit `(dc, ip)` entries in `ip_overrides` first, otherwise falls
/// back to [`default_ws_ip_for_dc`] only for official `kws{dc}[-1].web.telegram.org`
/// hosts (never pinning custom domain overrides to `149.154.167.220`).
pub fn resolve_ws_target_ip(
    dc: u8,
    ws_host: &str,
    ip_overrides: &[(u8, IpAddr)],
) -> Option<IpAddr> {
    if let Some((_, ip)) = ip_overrides.iter().find(|(id, _)| *id == dc) {
        return Some(*ip);
    }
    if is_official_kws_host(ws_host, dc) {
        default_ws_ip_for_dc(dc)
    } else {
        None
    }
}

/// Returns the WebSocket hostname for `dc`, honoring user `overrides` if present.
pub fn ws_host_for_dc(dc: u8, media: bool, overrides: &[(u8, String)]) -> String {
    if let Some((_, host)) = overrides.iter().find(|(id, _)| *id == dc) {
        return host.clone();
    }
    if media {
        format!("kws{dc}-1.web.telegram.org")
    } else {
        format!("kws{dc}.web.telegram.org")
    }
}

/// Resolves a destination IP address and port to a Telegram [`DcRoute`].
///
/// Returns `None` if `ip` does not belong to any known Telegram data center range.
pub fn resolve_telegram_dc(ip: IpAddr, port: u16) -> Option<DcRoute> {
    let dc = match ip {
        IpAddr::V4(v4) => resolve_v4_dc(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                resolve_v4_dc(mapped)
            } else {
                resolve_v6_dc(v6)
            }
        }
    }?;

    Some(DcRoute {
        dc,
        ws_host: format!("kws{dc}.web.telegram.org"),
        ws_path: DEFAULT_WS_PATH,
        direct_port: port,
    })
}

/// Returns `true` if `ip` belongs to a known Telegram data center range.
pub fn is_telegram_ip(ip: IpAddr) -> bool {
    resolve_telegram_dc(ip, DEFAULT_WS_PORT).is_some()
}

fn resolve_v4_dc(ip: Ipv4Addr) -> Option<u8> {
    let [a, b, c, d] = ip.octets();

    // Exact / special host overrides inside shared /24 ranges.
    if (a, b, c) == (149, 154, 175) {
        return Some(match d {
            100 | 117 => 3, // DC3 production (.100) and test DC3 (.117)
            _ => 1,         // DC1 production & test DC1 (.10)
        });
    }

    if (a, b, c) == (149, 154, 167) {
        return match d {
            // Public HTTP/HTTPS web frontends (telegram.org / t.me), NOT binary MTProto DC sockets.
            99 | 220 => None,
            91 | 92 | 164..=166 => Some(4), // DC4 hosts inside 149.154.167.0/24
            _ => Some(2),                   // DC2 production & test DC2 (.40)
        };
    }

    // 149.154.160.0/20 (AS62041 primary block)
    if (a, b) == (149, 154) {
        return match c {
            160..=163 => Some(2),
            164..=166 => Some(4),
            168..=171 => Some(4),
            172..=174 => Some(1),
            _ => None,
        };
    }

    // 91.108.0.0/16 Telegram blocks
    if (a, b) == (91, 108) {
        return match c {
            4..=7 => Some(4),
            8..=11 => Some(2),
            12..=15 => Some(1),
            16..=19 => Some(4),
            20..=23 => Some(2),
            56..=59 => Some(5), // DC5 Singapore (91.108.56.0/22)
            _ => None,
        };
    }

    // 91.105.192.0/23
    if (a, b) == (91, 105) && (192..=193).contains(&c) {
        return Some(4);
    }

    // 185.76.151.0/24
    if (a, b, c) == (185, 76, 151) {
        return Some(2);
    }

    None
}

fn resolve_v6_dc(ip: Ipv6Addr) -> Option<u8> {
    let segs = ip.segments();

    // 2001:b28:f23d::/48 -> DC1 / DC3
    if segs[0] == 0x2001 && segs[1] == 0x0b28 && segs[2] == 0xf23d {
        return Some(if segs[3] == 0xf003 { 3 } else { 1 });
    }

    // 2001:67c:4e8::/48 -> DC2 / DC4
    if segs[0] == 0x2001 && segs[1] == 0x067c && segs[2] == 0x04e8 {
        return Some(if segs[3] == 0xf004 { 4 } else { 2 });
    }

    // 2001:b28:f23f::/48 -> DC5
    if segs[0] == 0x2001 && segs[1] == 0x0b28 && segs[2] == 0xf23f {
        return Some(5);
    }

    // 2a0a:f280::/32 -> Telegram Messenger Inc IPv6 block
    if segs[0] == 0x2a0a && segs[1] == 0xf280 {
        for &seg in &segs[2..=3] {
            if (0xf001..=0xf005).contains(&seg) {
                return Some((seg - 0xf000) as u8);
            }
        }
        return Some(2);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_known_dc1_through_dc5_ipv4() {
        let cases = [
            ("149.154.175.53", 443, 1, "kws1.web.telegram.org"),
            ("149.154.167.51", 443, 2, "kws2.web.telegram.org"),
            ("149.154.175.100", 443, 3, "kws3.web.telegram.org"),
            ("149.154.167.91", 443, 4, "kws4.web.telegram.org"),
            ("149.154.167.164", 443, 4, "kws4.web.telegram.org"),
            ("149.154.167.165", 443, 4, "kws4.web.telegram.org"),
            ("149.154.167.166", 443, 4, "kws4.web.telegram.org"),
            ("149.154.165.120", 443, 4, "kws4.web.telegram.org"),
            ("91.108.56.130", 443, 5, "kws5.web.telegram.org"),
            ("91.108.4.200", 80, 4, "kws4.web.telegram.org"),
            ("91.108.8.10", 443, 2, "kws2.web.telegram.org"),
            ("91.108.12.5", 443, 1, "kws1.web.telegram.org"),
            ("185.76.151.10", 443, 2, "kws2.web.telegram.org"),
        ];

        for (ip_str, port, expected_dc, expected_host) in cases {
            let ip: IpAddr = ip_str.parse().unwrap();
            let route = resolve_telegram_dc(ip, port).expect("should resolve");
            assert_eq!(route.dc, expected_dc, "ip {ip_str}");
            assert_eq!(route.ws_host, expected_host);
            assert_eq!(route.ws_path, "/apiws");
            assert_eq!(route.direct_port, port);
            assert!(is_telegram_ip(ip));
        }
    }

    #[test]
    fn resolves_known_ipv6_and_ipv4_mapped() {
        let v6_dc1: IpAddr = "2001:b28:f23d:f001::a".parse().unwrap();
        let v6_dc2: IpAddr = "2001:67c:4e8:f002::a".parse().unwrap();
        let v6_dc3: IpAddr = "2001:b28:f23d:f003::a".parse().unwrap();
        let v6_dc4: IpAddr = "2001:67c:4e8:f004::a".parse().unwrap();
        let v6_dc5: IpAddr = "2001:b28:f23f:f005::a".parse().unwrap();
        let mapped_dc5: IpAddr = "::ffff:91.108.56.100".parse().unwrap();

        assert_eq!(resolve_telegram_dc(v6_dc1, 443).unwrap().dc, 1);
        assert_eq!(resolve_telegram_dc(v6_dc2, 443).unwrap().dc, 2);
        assert_eq!(resolve_telegram_dc(v6_dc3, 443).unwrap().dc, 3);
        assert_eq!(resolve_telegram_dc(v6_dc4, 443).unwrap().dc, 4);
        assert_eq!(resolve_telegram_dc(v6_dc5, 443).unwrap().dc, 5);
        assert_eq!(resolve_telegram_dc(mapped_dc5, 443).unwrap().dc, 5);
    }

    #[test]
    fn rejects_non_telegram_ips() {
        let non_tg = [
            "1.1.1.1",
            "8.8.8.8",
            "127.0.0.1",
            "192.168.1.1",
            "149.154.159.1",
            "149.154.176.1",
            "91.108.60.1",
            "2606:4700:4700::1111",
        ];

        for ip_str in non_tg {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert!(!is_telegram_ip(ip), "ip {ip_str} should not be Telegram");
            assert!(resolve_telegram_dc(ip, 443).is_none());
        }
    }

    #[test]
    fn honors_dc_overrides_and_media_hosts() {
        let overrides = vec![(2, "custom-dc2.example.com".to_string())];
        assert_eq!(
            ws_host_for_dc(2, false, &overrides),
            "custom-dc2.example.com"
        );
        assert_eq!(
            ws_host_for_dc(1, false, &overrides),
            "kws1.web.telegram.org"
        );
        assert_eq!(
            ws_host_for_dc(1, true, &overrides),
            "kws1-1.web.telegram.org"
        );
    }

    #[test]
    fn resolves_pinned_ws_target_ips_with_overrides() {
        let pinned = IpAddr::V4(Ipv4Addr::new(149, 154, 167, 220));
        let custom_ip: IpAddr = "198.51.100.42".parse().unwrap();

        assert_eq!(default_ws_ip_for_dc(2), Some(pinned));
        assert_eq!(default_ws_ip_for_dc(4), Some(pinned));
        assert_eq!(default_ws_ip_for_dc(1), None);
        assert_eq!(default_ws_ip_for_dc(3), None);
        assert_eq!(default_ws_ip_for_dc(5), None);

        assert_eq!(
            resolve_ws_target_ip(2, "kws2.web.telegram.org", &[]),
            Some(pinned)
        );
        assert_eq!(
            resolve_ws_target_ip(4, "kws4-1.web.telegram.org", &[]),
            Some(pinned)
        );
        assert_eq!(resolve_ws_target_ip(1, "kws1.web.telegram.org", &[]), None);
        assert_eq!(resolve_ws_target_ip(3, "kws3.web.telegram.org", &[]), None);
        assert_eq!(resolve_ws_ip_for_dc5_helper(), None);

        // Custom --dc-ip override takes precedence over built-in defaults
        let overrides = vec![(1, custom_ip), (2, custom_ip)];
        assert_eq!(
            resolve_ws_target_ip(1, "kws1.web.telegram.org", &overrides),
            Some(custom_ip)
        );
        assert_eq!(
            resolve_ws_target_ip(2, "kws2.web.telegram.org", &overrides),
            Some(custom_ip)
        );

        // Custom hostname override must NOT receive 149.154.167.220
        assert_eq!(resolve_ws_target_ip(2, "custom-dc2.example.com", &[]), None);
    }

    fn resolve_ws_ip_for_dc5_helper() -> Option<IpAddr> {
        resolve_ws_target_ip(5, "kws5-1.web.telegram.org", &[])
    }
}
