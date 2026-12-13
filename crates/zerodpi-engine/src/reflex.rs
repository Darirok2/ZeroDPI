//! Live Connection Reflex (`Z-911`): dynamic auto-promotion of blocked unlisted domains
//! with strict hard-protected exclusion lists for banking, government, and game/anti-cheat traffic.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Default TTL (30 minutes) for dynamically promoted domains in `LiveReflexTable`.
pub const DEFAULT_REFLEX_TTL_MS: u64 = 30 * 60 * 1000;

/// Default bounded capacity for `LiveReflexTable` entries.
pub const DEFAULT_REFLEX_MAX_ENTRIES: usize = 512;

/// Hard-protected domain suffixes that Live Connection Reflex MUST NEVER auto-promote,
/// even when early RST, spoofed-TTL RST, TLS alert, or 16KB freeze is observed.
pub const HARD_PROTECTED_EXCLUDE_SUFFIXES: &[&str] = &[
    // Russian banks & financial/payment systems
    "sberbank.ru",
    "sber.ru",
    "online.sberbank.ru",
    "tbank.ru",
    "tinkoff.ru",
    "vtb.ru",
    "alfabank.ru",
    "gazprombank.ru",
    "raiffeisen.ru",
    "psbank.ru",
    "sovcombank.ru",
    "open.ru",
    "ozon.ru",
    "wildberries.ru",
    "wb.ru",
    "yoomoney.ru",
    "yookassa.ru",
    "qiwi.com",
    "nspk.ru",
    "mironline.ru",
    "miraccept.ru",
    "cbr.ru",
    "moex.com",
    "bcs.ru",
    "finam.ru",
    // Russian government & state portals
    "gosuslugi.ru",
    "esia.gosuslugi.ru",
    "nalog.gov.ru",
    "nalog.ru",
    "mos.ru",
    "gov.ru",
    "kremlin.ru",
    "mil.ru",
    "customs.gov.ru",
    "pfr.gov.ru",
    "sfr.gov.ru",
    "rkn.gov.ru",
    "fss.ru",
    "fssp.gov.ru",
    "rosreestr.gov.ru",
    "zakupki.gov.ru",
    // Games, game launchers & anti-cheats
    "battlenet.com",
    "blizzard.com",
    "steampowered.com",
    "steamcommunity.com",
    "valvesoftware.com",
    "epicgames.com",
    "unrealengine.com",
    "riotgames.com",
    "leagueoflegends.com",
    "valorant.com",
    "riotcdn.net",
    "playvalorant.com",
    "pvp.net",
    "ea.com",
    "origin.com",
    "ubisoft.com",
    "uplay.com",
    "rockstargames.com",
    "minecraft.net",
    "mojang.com",
    "xboxlive.com",
    "playstation.net",
    "nintendo.net",
    "easyanticheat.net",
    "battleye.com",
    "vanguard.riotgames.com",
    "faceit.com",
    "wargaming.net",
    "lesta.ru",
    "tanki.su",
    "vkplay.ru",
    "auth.vkplay.ru",
    "gamecenter.vkplay.ru",
    "vk.ru",
];

/// Signal that caused Live Connection Reflex to evaluate/promote a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflexReason {
    EarlyRst,
    SpoofedTtlRst,
    FreezeAt16Kb,
    TlsAlertAfterHello,
}

/// Outcome returned by `LiveReflexTable::promote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReflexPromotionOutcome {
    Promoted,
    AlreadyPromoted,
    HardProtectedSkipped,
    InvalidDomain,
}

/// Dynamically promoted host entry in `LiveReflexTable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReflexEntry {
    pub domain: String,
    pub reason: ReflexReason,
    pub promoted_at_ms: u64,
    pub last_hit_ms: u64,
    pub hit_count: u64,
    pub source: Option<String>,
}

/// Normalizes a domain name (trimmed, lowercase ASCII, trailing `.` and optional `:port` stripped).
/// Returns `None` for empty strings, raw IP literals, or malformed hostnames.
pub fn normalize_reflex_domain(domain: &str) -> Option<String> {
    let mut s = domain.trim().trim_end_matches('.');
    if let Some((host, port)) = s.rsplit_once(':')
        && !host.contains(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        s = host;
    }
    let s = s.trim_end_matches('.').trim();
    if s.is_empty() || s.len() > 255 || s.starts_with('.') || s.contains("..") || !s.contains('.') {
        return None;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return None;
    }
    // Reject bare IPv4 literals (all labels purely numeric).
    if s.split('.')
        .all(|lbl| !lbl.is_empty() && lbl.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

/// Returns `true` if `domain` matches any entry in `HARD_PROTECTED_EXCLUDE_SUFFIXES`
/// (exact match or `.suffix` subdomain match after normalization).
pub fn is_hard_protected_domain(domain: &str) -> bool {
    let Some(norm) = normalize_reflex_domain(domain) else {
        return false;
    };
    HARD_PROTECTED_EXCLUDE_SUFFIXES.iter().any(|&suffix| {
        norm == suffix
            || (norm.len() > suffix.len()
                && norm.ends_with(suffix)
                && norm.as_bytes()[norm.len() - suffix.len() - 1] == b'.')
    })
}

/// Bounded, TTL-expiring LRU-like table of domains promoted into hot `auto-bypass`.
#[derive(Debug, Clone)]
pub struct LiveReflexTable {
    entries: HashMap<String, ReflexEntry>,
    ttl_ms: u64,
    max_entries: usize,
}

impl LiveReflexTable {
    pub fn new() -> Self {
        Self::with_config(DEFAULT_REFLEX_TTL_MS, DEFAULT_REFLEX_MAX_ENTRIES)
    }

    pub fn with_config(ttl_ms: u64, max_entries: usize) -> Self {
        Self {
            entries: HashMap::with_capacity(max_entries.min(64)),
            ttl_ms,
            max_entries,
        }
    }

    pub fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    fn is_entry_expired(&self, entry: &ReflexEntry, now_ms: u64) -> bool {
        now_ms.saturating_sub(entry.promoted_at_ms) >= self.ttl_ms
    }

    /// Attempts to promote `domain` into the hot auto-bypass table.
    /// Hard-protected banking, government, and game/anti-cheat domains are always rejected.
    pub fn promote(
        &mut self,
        domain: &str,
        reason: ReflexReason,
        now_ms: u64,
    ) -> ReflexPromotionOutcome {
        self.promote_with_source(domain, reason, now_ms, None)
    }

    /// Attempts to promote `domain` with an optional diagnostic `source` note.
    pub fn promote_with_source(
        &mut self,
        domain: &str,
        reason: ReflexReason,
        now_ms: u64,
        source: Option<String>,
    ) -> ReflexPromotionOutcome {
        let Some(norm) = normalize_reflex_domain(domain) else {
            return ReflexPromotionOutcome::InvalidDomain;
        };
        if is_hard_protected_domain(&norm) {
            return ReflexPromotionOutcome::HardProtectedSkipped;
        }
        if self.max_entries == 0 || self.ttl_ms == 0 {
            return ReflexPromotionOutcome::InvalidDomain;
        }

        if let Some(existing) = self.entries.get(&norm) {
            if !self.is_entry_expired(existing, now_ms) {
                return ReflexPromotionOutcome::AlreadyPromoted;
            }
            self.entries.remove(&norm);
        }

        if self.entries.len() >= self.max_entries {
            self.prune_expired(now_ms);
            if self.entries.len() >= self.max_entries
                && let Some(lru_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| (e.last_hit_ms, e.promoted_at_ms))
                    .map(|(k, _)| k.clone())
            {
                self.entries.remove(&lru_key);
            }
        }

        self.entries.insert(
            norm.clone(),
            ReflexEntry {
                domain: norm,
                reason,
                promoted_at_ms: now_ms,
                last_hit_ms: now_ms,
                hit_count: 0,
                source,
            },
        );
        ReflexPromotionOutcome::Promoted
    }

    /// Checks whether `domain` is currently active in the table, pruning it if expired
    /// and incrementing `hit_count` + `last_hit_ms` when active.
    pub fn is_promoted(&mut self, domain: &str, now_ms: u64) -> bool {
        self.check_and_hit(domain, now_ms)
    }

    /// Checks whether `domain` is active and records a hit if present and non-expired.
    pub fn check_and_hit(&mut self, domain: &str, now_ms: u64) -> bool {
        let Some(norm) = normalize_reflex_domain(domain) else {
            return false;
        };
        let Some(entry) = self.entries.get_mut(&norm) else {
            return false;
        };
        if now_ms.saturating_sub(entry.promoted_at_ms) >= self.ttl_ms {
            self.entries.remove(&norm);
            return false;
        }
        entry.hit_count = entry.hit_count.saturating_add(1);
        entry.last_hit_ms = now_ms;
        true
    }

    /// Records a hit for an active `domain` without promoting missing domains.
    pub fn record_hit(&mut self, domain: &str, now_ms: u64) -> bool {
        self.check_and_hit(domain, now_ms)
    }

    /// Non-mutating check for whether `domain` is currently promoted and non-expired.
    pub fn peek_promoted(&self, domain: &str, now_ms: u64) -> bool {
        self.get(domain, now_ms).is_some()
    }

    /// Returns the active, non-expired `ReflexEntry` for `domain` if present.
    pub fn get(&self, domain: &str, now_ms: u64) -> Option<&ReflexEntry> {
        let norm = normalize_reflex_domain(domain)?;
        let entry = self.entries.get(&norm)?;
        if self.is_entry_expired(entry, now_ms) {
            None
        } else {
            Some(entry)
        }
    }

    /// Lists all active, non-expired promoted entries ordered most-recent first.
    pub fn list_entries(&self, now_ms: u64) -> Vec<ReflexEntry> {
        let mut out: Vec<ReflexEntry> = self
            .entries
            .values()
            .filter(|e| !self.is_entry_expired(e, now_ms))
            .cloned()
            .collect();
        out.sort_by(|a, b| {
            b.promoted_at_ms
                .cmp(&a.promoted_at_ms)
                .then_with(|| a.domain.cmp(&b.domain))
        });
        out
    }

    /// Removes all expired entries as of `now_ms` and returns the number removed.
    pub fn prune_expired(&mut self, now_ms: u64) -> usize {
        let before = self.entries.len();
        let ttl = self.ttl_ms;
        self.entries
            .retain(|_, e| now_ms.saturating_sub(e.promoted_at_ms) < ttl);
        before - self.entries.len()
    }
}

impl Default for LiveReflexTable {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hard_protected_domains_match_exact_and_subdomains_with_normalization() {
        for protected in [
            "online.sberbank.ru",
            "ONLINE.SBERBANK.RU.",
            "sberbank.ru:443",
            "gosuslugi.ru",
            "esia.gosuslugi.ru",
            "nalog.gov.ru",
            "portal.custom.gov.ru",
            "vanguard.riotgames.com",
            "tbank.ru",
            "api.tbank.ru:443",
            "auth.vkplay.ru",
            "gamecenter.vkplay.ru",
            "vk.ru",
            "store.steampowered.com",
            "easyanticheat.net",
        ] {
            assert!(
                is_hard_protected_domain(protected),
                "expected '{protected}' to be hard-protected"
            );
        }

        for non_protected in [
            "example.org",
            "blocked-media.example",
            "notgosuslugi.ru",
            "fakesberbank.ru",
            "mygov.ru.example.com",
            "192.168.1.1",
            "",
            "localhost",
        ] {
            assert!(
                !is_hard_protected_domain(non_protected),
                "expected '{non_protected}' NOT to be hard-protected"
            );
        }
    }

    #[test]
    fn test_reflex_table_promotion_ttl_expiry_and_lru_eviction() {
        let mut table = LiveReflexTable::with_config(1_000, 2);

        assert_eq!(
            table.promote("online.sberbank.ru", ReflexReason::EarlyRst, 100),
            ReflexPromotionOutcome::HardProtectedSkipped
        );
        assert_eq!(
            table.promote("gosuslugi.ru", ReflexReason::FreezeAt16Kb, 100),
            ReflexPromotionOutcome::HardProtectedSkipped
        );
        assert_eq!(
            table.promote("10.0.0.1", ReflexReason::EarlyRst, 100),
            ReflexPromotionOutcome::InvalidDomain
        );
        assert!(table.is_empty());

        assert_eq!(
            table.promote("Alpha.Example.", ReflexReason::EarlyRst, 100),
            ReflexPromotionOutcome::Promoted
        );
        assert_eq!(
            table.promote("alpha.example:443", ReflexReason::SpoofedTtlRst, 200),
            ReflexPromotionOutcome::AlreadyPromoted
        );
        assert!(table.is_promoted("alpha.example", 250));
        assert_eq!(table.get("alpha.example", 250).unwrap().hit_count, 1);

        // Second domain added at t=300; alpha was hit more recently (t=250) vs beta promoted at t=300
        assert_eq!(
            table.promote("beta.example", ReflexReason::FreezeAt16Kb, 300),
            ReflexPromotionOutcome::Promoted
        );
        // Hit alpha again at t=400 so beta (last_hit_ms=300) is LRU
        assert!(table.is_promoted("alpha.example", 400));

        // Adding gamma at t=500 evicts beta (LRU)
        assert_eq!(
            table.promote("gamma.example", ReflexReason::TlsAlertAfterHello, 500),
            ReflexPromotionOutcome::Promoted
        );
        assert_eq!(table.len(), 2);
        assert!(!table.peek_promoted("beta.example", 500));
        assert!(table.peek_promoted("alpha.example", 500));
        assert!(table.peek_promoted("gamma.example", 500));

        // At t=1100, alpha (promoted_at=100, ttl=1000) expires while gamma (promoted_at=500) remains
        assert!(!table.is_promoted("alpha.example", 1_100));
        assert!(table.peek_promoted("gamma.example", 1_100));
        let active = table.list_entries(1_100);
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].domain, "gamma.example");

        // Expired domain can be re-promoted
        assert_eq!(
            table.promote("alpha.example", ReflexReason::EarlyRst, 1_150),
            ReflexPromotionOutcome::Promoted
        );
        assert_eq!(table.prune_expired(2_200), 2);
        assert!(table.is_empty());
    }
}
