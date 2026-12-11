//! Fast suffix host matcher & CIDR IP matcher with strict exclude-first precedence.
//!
//! Solves `zapret` exclude ordering footguns: exclusions ALWAYS take precedence over includes.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchDecision {
    Excluded,
    Included,
    NoMatch,
}

#[derive(Debug, Clone, Default)]
pub struct HostMatcher {
    domains: HashSet<Box<str>>,
}

impl HostMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, domain: &str) {
        let cleaned = domain
            .trim()
            .trim_start_matches('^')
            .trim_end_matches('.')
            .trim();
        if !cleaned.is_empty() && !cleaned.starts_with('#') {
            self.domains
                .insert(cleaned.to_ascii_lowercase().into_boxed_str());
        }
    }

    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Self {
        let mut m = Self::new();
        for line in lines {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("domain.example.abc") {
                continue;
            }
            m.insert(trimmed);
        }
        m
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    /// Checks whether `host` or any of its parent domains is present in the matcher.
    /// Zero heap allocations for standard ASCII hostnames <= 255 bytes.
    pub fn matches(&self, host: &str) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        let host = host.trim_end_matches('.');
        if host.is_empty() {
            return false;
        }
        if host.len() <= 255 && host.is_ascii() {
            let mut buf = [0u8; 255];
            for (dst, src) in buf[..host.len()].iter_mut().zip(host.bytes()) {
                *dst = src.to_ascii_lowercase();
            }
            let lower = std::str::from_utf8(&buf[..host.len()]).expect("ascii");
            return self.check_suffixes(lower);
        }
        let lower = host.to_ascii_lowercase();
        self.check_suffixes(&lower)
    }

    fn check_suffixes(&self, lower: &str) -> bool {
        let mut cur = lower;
        loop {
            if self.domains.contains(cur) {
                return true;
            }
            match cur.find('.') {
                Some(dot) => cur = &cur[dot + 1..],
                None => return false,
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V4Range {
    start: u32,
    end: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct V6Range {
    start: u128,
    end: u128,
}

#[derive(Debug, Clone, Default)]
pub struct IpMatcher {
    v4: Vec<V4Range>,
    v6: Vec<V6Range>,
    sorted: bool,
}

impl IpMatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_cidr(&mut self, entry: &str) -> bool {
        let s = entry.trim();
        if s.is_empty() || s.starts_with('#') {
            return false;
        }
        if let Some((ip_str, prefix_str)) = s.split_once('/') {
            let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
                return false;
            };
            match ip_str.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(addr)) if prefix <= 32 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    let start = u32::from(addr) & mask;
                    let end = start | !mask;
                    self.v4.push(V4Range { start, end });
                    self.sorted = false;
                    true
                }
                Ok(IpAddr::V6(addr)) if prefix <= 128 => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    let start = u128::from(addr) & mask;
                    let end = start | !mask;
                    self.v6.push(V6Range { start, end });
                    self.sorted = false;
                    true
                }
                _ => false,
            }
        } else {
            match s.parse::<IpAddr>() {
                Ok(IpAddr::V4(addr)) => {
                    let raw = u32::from(addr);
                    self.v4.push(V4Range {
                        start: raw,
                        end: raw,
                    });
                    self.sorted = false;
                    true
                }
                Ok(IpAddr::V6(addr)) => {
                    let raw = u128::from(addr);
                    self.v6.push(V6Range {
                        start: raw,
                        end: raw,
                    });
                    self.sorted = false;
                    true
                }
                Err(_) => false,
            }
        }
    }

    /// Sorts and merges overlapping/adjacent CIDR ranges for O(log N) lookup.
    pub fn finalize(&mut self) {
        if !self.v4.is_empty() {
            self.v4
                .sort_unstable_by(|a, b| a.start.cmp(&b.start).then(a.end.cmp(&b.end)));
            let mut merged: Vec<V4Range> = Vec::with_capacity(self.v4.len());
            for r in self.v4.drain(..) {
                if let Some(last) = merged.last_mut()
                    && r.start <= last.end.saturating_add(1)
                {
                    last.end = last.end.max(r.end);
                } else {
                    merged.push(r);
                }
            }
            self.v4 = merged;
        }

        if !self.v6.is_empty() {
            self.v6
                .sort_unstable_by(|a, b| a.start.cmp(&b.start).then(a.end.cmp(&b.end)));
            let mut merged: Vec<V6Range> = Vec::with_capacity(self.v6.len());
            for r in self.v6.drain(..) {
                if let Some(last) = merged.last_mut()
                    && r.start <= last.end.saturating_add(1)
                {
                    last.end = last.end.max(r.end);
                } else {
                    merged.push(r);
                }
            }
            self.v6 = merged;
        }

        self.sorted = true;
    }

    pub fn from_lines<'a>(lines: impl IntoIterator<Item = &'a str>) -> Self {
        let mut m = Self::new();
        for line in lines {
            m.insert_cidr(line);
        }
        m.finalize();
        m
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                let raw = u32::from(addr);
                if self.sorted {
                    let idx = self.v4.partition_point(|r| r.start <= raw);
                    idx > 0 && raw <= self.v4[idx - 1].end
                } else {
                    self.v4.iter().any(|r| raw >= r.start && raw <= r.end)
                }
            }
            IpAddr::V6(addr) => {
                let raw = u128::from(addr);
                if self.sorted {
                    let idx = self.v6.partition_point(|r| r.start <= raw);
                    idx > 0 && raw <= self.v6[idx - 1].end
                } else {
                    self.v6.iter().any(|r| raw >= r.start && raw <= r.end)
                }
            }
        }
    }

    pub fn matches_v4(&self, addr: Ipv4Addr) -> bool {
        self.matches_ip(IpAddr::V4(addr))
    }

    pub fn matches_v6(&self, addr: Ipv6Addr) -> bool {
        self.matches_ip(IpAddr::V6(addr))
    }
}

#[derive(Debug, Clone, Default)]
pub struct RuleMatcher {
    pub include_hosts: HostMatcher,
    pub exclude_hosts: HostMatcher,
    pub include_ips: IpMatcher,
    pub exclude_ips: IpMatcher,
}

impl RuleMatcher {
    /// Evaluates `(host, dst_ip)` with strict exclude-first precedence.
    pub fn evaluate(&self, host: Option<&str>, dst_ip: Option<IpAddr>) -> MatchDecision {
        if let Some(ip) = dst_ip
            && self.exclude_ips.matches_ip(ip)
        {
            return MatchDecision::Excluded;
        }
        if let Some(h) = host
            && self.exclude_hosts.matches(h)
        {
            return MatchDecision::Excluded;
        }
        if let Some(h) = host
            && self.include_hosts.matches(h)
        {
            return MatchDecision::Included;
        }
        if let Some(ip) = dst_ip
            && self.include_ips.matches_ip(ip)
        {
            return MatchDecision::Included;
        }
        MatchDecision::NoMatch
    }
}
