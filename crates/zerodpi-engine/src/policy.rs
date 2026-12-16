//! Pre-compiled runtime policy and 0-ms lock-free hot-swap (`PolicyHotSwap` + `LocalPolicyCache`).

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result, bail};

use crate::genome::{
    BranchKind, BranchPolicy, DesyncAction, MAX_PAYLOAD_BYTES, StrategyGenome, validate_payload_ref,
};
use crate::matcher::{HostMatcher, IpMatcher, RuleMatcher};
use crate::process_map::ProcessPolicyConfig;

#[derive(Debug, Clone)]
pub struct CompiledBranch {
    pub policy: BranchPolicy,
    pub fake_payload_bytes: Vec<u8>,
    pub seqovl_pattern_bytes: Vec<u8>,
    pub cutoff_pkts: u16,
    pub fake_host_name: Option<String>,
    pub fake_host_altorder: bool,
    pub youtube_ws: Option<(u16, u8, u8)>,
    pub stream_throttle: Option<(u16, u32)>,
}

impl CompiledBranch {
    pub fn from_policy(policy: BranchPolicy, bin_dir: Option<&Path>) -> Self {
        let mut fallback_dirs: Vec<std::path::PathBuf> = Vec::new();
        if let Some(d) = bin_dir {
            fallback_dirs.push(d.to_path_buf());
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(exe_dir) = exe.parent()
        {
            fallback_dirs.push(exe_dir.join("bin"));
        }

        let mut fake_payload_bytes = policy
            .fake_payload
            .as_deref()
            .and_then(|spec| load_payload_bytes_multi(spec, &fallback_dirs));
        if fake_payload_bytes.is_none() && bin_dir.is_some() {
            fake_payload_bytes = preferred_default_payload_files(policy.branch)
                .iter()
                .find_map(|name| load_payload_bytes_multi(name, &fallback_dirs));
        }
        let fake_payload_bytes =
            fake_payload_bytes.unwrap_or_else(|| default_fake_payload_for(policy.branch));

        let mut seqovl_pattern_bytes = policy
            .seqovl_pattern
            .as_deref()
            .and_then(|spec| load_payload_bytes_multi(spec, &fallback_dirs));
        if seqovl_pattern_bytes.is_none()
            && bin_dir.is_some()
            && policy.seqovl.is_some_and(|v| v > 0)
        {
            seqovl_pattern_bytes = preferred_default_payload_files(BranchKind::TcpGeneral443)
                .iter()
                .find_map(|name| load_payload_bytes_multi(name, &fallback_dirs));
        }
        let seqovl_pattern_bytes = seqovl_pattern_bytes.unwrap_or_else(|| vec![0x00; 128]);

        let cutoff_pkts = parse_cutoff_packets(policy.cutoff.as_deref()).unwrap_or(4);
        let (fake_host_name, fake_host_altorder) =
            parse_hostfakesplit_mod(policy.hostfakesplit_mod.as_deref());

        let mut youtube_ws = None;
        let mut stream_throttle = None;
        for act in &policy.actions {
            match act {
                DesyncAction::YoutubeWs {
                    window,
                    scale,
                    cutoff_pkts,
                } => {
                    youtube_ws = Some((*window, *scale, *cutoff_pkts));
                }
                DesyncAction::StreamThrottleBypass {
                    max_segment,
                    cutoff_bytes,
                } => {
                    stream_throttle = Some((*max_segment, *cutoff_bytes));
                }
                _ => {}
            }
        }

        Self {
            policy,
            fake_payload_bytes,
            seqovl_pattern_bytes,
            cutoff_pkts,
            fake_host_name,
            fake_host_altorder,
            youtube_ws,
            stream_throttle,
        }
    }
}

const CLOUDFLARE_IPV4_CIDRS: &[&str] = &[
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "162.158.0.0/15",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "131.0.72.0/22",
];

const CLOUDFLARE_IPV6_CIDRS: &[&str] = &[
    "2606:4700::/32",
    "2803:f800::/32",
    "2400:cb00::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

const CLOUDFLARE_HOST_SUFFIXES: &[&str] = &[
    "cloudflare.com",
    "cdnjs.cloudflare.com",
    "cloudflareinsights.com",
    "workers.dev",
    "pages.dev",
];

fn build_default_cloudflare_matcher(
    exclude_hosts: HostMatcher,
    exclude_ips: IpMatcher,
    extra_ipset_path: Option<&Path>,
) -> RuleMatcher {
    let mut include_hosts = HostMatcher::new();
    for suffix in CLOUDFLARE_HOST_SUFFIXES {
        include_hosts.insert(suffix);
    }
    let mut include_ips = match extra_ipset_path {
        Some(p) => load_ip_matcher(&[p]),
        None => IpMatcher::new(),
    };
    for cidr in CLOUDFLARE_IPV4_CIDRS
        .iter()
        .chain(CLOUDFLARE_IPV6_CIDRS.iter())
    {
        include_ips.insert_cidr(cidr);
    }
    include_ips.finalize();

    RuleMatcher {
        include_hosts,
        exclude_hosts,
        include_ips,
        exclude_ips,
    }
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub genome_id: String,
    pub genome_name: String,
    pub genome_hash: String,
    pub branches: HashMap<BranchKind, CompiledBranch>,
    pub google_matcher: RuleMatcher,
    pub general_matcher: RuleMatcher,
    pub discord_media_matcher: RuleMatcher,
    pub cloudflare_matcher: RuleMatcher,
    pub rst_ttl_threshold: u8,
    pub any_wssize: Option<u16>,
    pub any_youtube_ws: Option<(u16, u8, u8)>,
    pub any_rst_shield: bool,
    pub process_policy: ProcessPolicyConfig,
    pub reflex_enabled: bool,
}

impl CompiledPolicy {
    pub fn compile(genome: &StrategyGenome, zapret_dir: &Path) -> Result<Self> {
        if let Err(errs) = genome.validate(None) {
            bail!("invalid strategy genome: {}", errs.join("; "));
        }
        let bin_dir = zapret_dir.join("bin");
        let lists_dir = zapret_dir.join("lists");

        let mut exclude_hosts = load_host_matcher(&[&lists_dir.join("list-exclude.txt")]);
        if exclude_hosts.is_empty() {
            for d in ["gosuslugi.ru", "sberbank.ru", "vk.com", "yandex.ru"] {
                exclude_hosts.insert(d);
            }
        }
        merge_host_matcher_file(&mut exclude_hosts, &lists_dir.join("list-exclude-user.txt"));
        // Hard safety invariant: Riot Games domains must ALWAYS be excluded even on stock lists.
        for d in [
            "riotgames.com",
            "riotcdn.net",
            "leagueoflegends.com",
            "playvalorant.com",
            "pvp.net",
        ] {
            exclude_hosts.insert(d);
        }
        let mut exclude_ips = load_ip_matcher(&[
            &lists_dir.join("ipset-exclude.txt"),
            &lists_dir.join("ipset-exclude-user.txt"),
        ]);
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ] {
            exclude_ips.insert_cidr(cidr);
        }
        exclude_ips.finalize();

        let mut google_hosts = load_host_matcher(&[&lists_dir.join("list-google.txt")]);
        if google_hosts.is_empty() {
            for d in [
                "youtube.com",
                "googlevideo.com",
                "ytimg.com",
                "youtu.be",
                "ggpht.com",
            ] {
                google_hosts.insert(d);
            }
        }
        let mut general_hosts = load_host_matcher(&[&lists_dir.join("list-general.txt")]);
        if general_hosts.is_empty() {
            for d in [
                "discord.com",
                "discord.gg",
                "discordapp.com",
                "discordapp.net",
                "discord.media",
                "youtube.com",
                "googlevideo.com",
                "cloudflare.com",
                "cdnjs.cloudflare.com",
                "web.telegram.org",
            ] {
                general_hosts.insert(d);
            }
        }
        general_hosts.insert("web.telegram.org");
        merge_host_matcher_file(&mut general_hosts, &lists_dir.join("list-general-user.txt"));
        let mut general_ips = load_ip_matcher(&[&lists_dir.join("ipset-all.txt")]);
        general_ips.finalize();

        let mut discord_hosts = HostMatcher::new();
        discord_hosts.insert("discord.media");

        let google_matcher = RuleMatcher {
            include_hosts: google_hosts,
            exclude_hosts: exclude_hosts.clone(),
            include_ips: IpMatcher::new(),
            exclude_ips: exclude_ips.clone(),
        };
        let general_matcher = RuleMatcher {
            include_hosts: general_hosts,
            exclude_hosts: exclude_hosts.clone(),
            include_ips: general_ips,
            exclude_ips: exclude_ips.clone(),
        };
        let cloudflare_matcher = build_default_cloudflare_matcher(
            exclude_hosts.clone(),
            exclude_ips.clone(),
            Some(&lists_dir.join("ipset-cloudflare.txt")),
        );
        let discord_media_matcher = RuleMatcher {
            include_hosts: discord_hosts,
            exclude_hosts,
            include_ips: IpMatcher::new(),
            exclude_ips,
        };

        Ok(Self::build_with_matchers(
            genome,
            Some(&bin_dir),
            google_matcher,
            general_matcher,
            discord_media_matcher,
            cloudflare_matcher,
        ))
    }

    pub fn from_genome_in_memory(
        genome: &StrategyGenome,
        google_matcher: RuleMatcher,
        general_matcher: RuleMatcher,
        discord_media_matcher: RuleMatcher,
    ) -> Self {
        let cloudflare_matcher = build_default_cloudflare_matcher(
            general_matcher.exclude_hosts.clone(),
            general_matcher.exclude_ips.clone(),
            None,
        );
        Self::build_with_matchers(
            genome,
            None,
            google_matcher,
            general_matcher,
            discord_media_matcher,
            cloudflare_matcher,
        )
    }

    pub fn with_cloudflare_matcher(mut self, cloudflare_matcher: RuleMatcher) -> Self {
        self.cloudflare_matcher = cloudflare_matcher;
        self
    }

    fn build_with_matchers(
        genome: &StrategyGenome,
        bin_dir: Option<&Path>,
        google_matcher: RuleMatcher,
        general_matcher: RuleMatcher,
        discord_media_matcher: RuleMatcher,
        cloudflare_matcher: RuleMatcher,
    ) -> Self {
        let mut branches = HashMap::new();
        let mut any_wssize: Option<u16> = None;
        let mut any_youtube_ws: Option<(u16, u8, u8)> = None;
        let mut any_rst_shield = false;
        let mut rst_ttl_threshold: Option<u8> = None;

        for bp in &genome.branches {
            if !bp.enabled {
                continue;
            }
            if let Some(th) = bp.rst_ttl_threshold
                && (2..=32).contains(&th)
            {
                rst_ttl_threshold = Some(rst_ttl_threshold.map_or(th, |prev| prev.min(th)));
            }
            for act in &bp.actions {
                match act {
                    DesyncAction::Wssize { window, .. } => {
                        any_wssize = Some(any_wssize.map_or(*window, |prev| prev.min(*window)));
                    }
                    DesyncAction::YoutubeWs {
                        window,
                        scale,
                        cutoff_pkts,
                    } => {
                        let next = (*window, *scale, *cutoff_pkts);
                        any_youtube_ws = Some(
                            any_youtube_ws
                                .map_or(next, |prev| if next.0 < prev.0 { next } else { prev }),
                        );
                    }
                    DesyncAction::InboundRstShield => {
                        any_rst_shield = true;
                    }
                    _ => {}
                }
            }
            branches.insert(bp.branch, CompiledBranch::from_policy(bp.clone(), bin_dir));
        }

        Self {
            genome_id: genome.id.clone(),
            genome_name: genome.name.clone(),
            genome_hash: genome.canonical_hash(),
            branches,
            google_matcher,
            general_matcher,
            discord_media_matcher,
            cloudflare_matcher,
            rst_ttl_threshold: rst_ttl_threshold.unwrap_or(6),
            any_wssize,
            any_youtube_ws,
            any_rst_shield,
            process_policy: ProcessPolicyConfig::default(),
            reflex_enabled: true,
        }
    }

    pub fn with_process_policy(mut self, process_policy: ProcessPolicyConfig) -> Self {
        self.process_policy = process_policy;
        self
    }

    pub fn with_reflex_enabled(mut self, enabled: bool) -> Self {
        self.reflex_enabled = enabled;
        self
    }

    /// Returns `true` if `host` is explicitly excluded by any static/user exclude list.
    pub fn is_host_excluded(&self, host: &str) -> bool {
        self.general_matcher.exclude_hosts.matches(host)
            || self.google_matcher.exclude_hosts.matches(host)
            || self.discord_media_matcher.exclude_hosts.matches(host)
            || self.cloudflare_matcher.exclude_hosts.matches(host)
    }

    /// Returns `true` if `host` is explicitly included by any enabled include list and not excluded.
    pub fn is_host_included(&self, host: &str) -> bool {
        if self.is_host_excluded(host) {
            return false;
        }
        self.general_matcher.include_hosts.matches(host)
            || self.google_matcher.include_hosts.matches(host)
            || self.discord_media_matcher.include_hosts.matches(host)
            || (self.branches.contains_key(&BranchKind::TcpCloudflare)
                && self.cloudflare_matcher.include_hosts.matches(host))
    }
}

/// Thread-safe policy publisher allowing 0-ms strategy hot-swap without restarting WinDivert.
pub struct PolicyHotSwap {
    generation: AtomicUsize,
    current: RwLock<Arc<CompiledPolicy>>,
}

impl PolicyHotSwap {
    pub fn new(initial: Arc<CompiledPolicy>) -> Self {
        Self {
            generation: AtomicUsize::new(1),
            current: RwLock::new(initial),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire) as u64
    }

    pub fn snapshot(&self) -> Arc<CompiledPolicy> {
        self.current
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Atomically publishes a new compiled policy and increments generation counter.
    pub fn swap(&self, next: Arc<CompiledPolicy>) -> u64 {
        {
            let mut guard = self.current.write().unwrap_or_else(|p| p.into_inner());
            *guard = next;
        }
        self.generation
            .fetch_add(1, Ordering::Release)
            .wrapping_add(1) as u64
    }
}

/// Worker-local cache that reads `PolicyHotSwap` with a single `Acquire` atomic load (~1 ns)
/// and avoids lock acquisition in the packet hot-path unless generation actually changed.
pub struct LocalPolicyCache {
    local_gen: usize,
    cached: Arc<CompiledPolicy>,
}

impl LocalPolicyCache {
    pub fn new(slot: &PolicyHotSwap) -> Self {
        Self {
            local_gen: slot.generation.load(Ordering::Acquire),
            cached: slot.snapshot(),
        }
    }

    #[inline]
    pub fn get(&mut self, slot: &PolicyHotSwap) -> &CompiledPolicy {
        self.get_with_changed(slot).0
    }

    #[inline]
    pub fn get_with_changed(&mut self, slot: &PolicyHotSwap) -> (&CompiledPolicy, bool) {
        let generation = slot.generation.load(Ordering::Acquire);
        let changed = generation != self.local_gen;
        if changed {
            self.cached = slot.snapshot();
            self.local_gen = generation;
        }
        (&self.cached, changed)
    }
}

fn load_host_matcher(paths: &[&Path]) -> HostMatcher {
    let mut m = HostMatcher::new();
    for p in paths {
        merge_host_matcher_file(&mut m, p);
    }
    m
}

fn merge_host_matcher_file(m: &mut HostMatcher, p: &Path) {
    if let Ok(raw) = fs::read_to_string(p) {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') || t.eq_ignore_ascii_case("domain.example.abc") {
                continue;
            }
            m.insert(t);
        }
    }
}

fn load_ip_matcher(paths: &[&Path]) -> IpMatcher {
    let mut m = IpMatcher::new();
    for p in paths {
        if let Ok(raw) = fs::read_to_string(p) {
            for line in raw.lines() {
                m.insert_cidr(line);
            }
        }
    }
    m.finalize();
    m
}

/// Safely resolves a `.bin` payload filename inside `bin_dir`, blocking traversal, symlinks,
/// NTFS reparse points, and files larger than `MAX_PAYLOAD_BYTES`.
pub fn resolve_payload_path(bin_dir: &Path, name: &str) -> Result<PathBuf> {
    let trimmed = name.trim();
    validate_payload_ref(trimmed).map_err(|e| anyhow::anyhow!(e))?;
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") || trimmed.starts_with('!') {
        bail!("not a payload file reference: {trimmed}");
    }

    let canon_dir = fs::canonicalize(bin_dir)
        .with_context(|| format!("failed to resolve bin_dir {}", bin_dir.display()))?;
    let candidate = canon_dir.join(trimmed);

    let meta = fs::symlink_metadata(&candidate)
        .with_context(|| format!("missing payload file {}", candidate.display()))?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
        bail!(
            "refusing symlink/reparse payload path {}",
            candidate.display()
        );
    }
    if !meta.is_file() {
        bail!("payload path is not a regular file {}", candidate.display());
    }
    if meta.len() > MAX_PAYLOAD_BYTES as u64 {
        bail!(
            "payload file {} ({} bytes) exceeds limit {MAX_PAYLOAD_BYTES}",
            candidate.display(),
            meta.len()
        );
    }

    let canon_file = fs::canonicalize(&candidate)
        .with_context(|| format!("failed to canonicalize {}", candidate.display()))?;
    if !canon_file.starts_with(&canon_dir) || canon_file.parent() != Some(canon_dir.as_path()) {
        bail!("payload path escaped bin_dir {}", canon_file.display());
    }
    Ok(canon_file)
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn load_payload_bytes_multi(spec: &str, bin_dirs: &[PathBuf]) -> Option<Vec<u8>> {
    let s = spec.trim();
    if validate_payload_ref(s).is_err() {
        return None;
    }
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return decode_hex(hex_str);
    }
    if s.starts_with('!') || s.is_empty() {
        return None;
    }
    for dir in bin_dirs {
        let Ok(safe_path) = resolve_payload_path(dir, s) else {
            continue;
        };
        let Ok(file) = fs::File::open(safe_path) else {
            continue;
        };
        let mut buf = Vec::new();
        if file
            .take((MAX_PAYLOAD_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_ok()
            && buf.len() <= MAX_PAYLOAD_BYTES
        {
            return Some(buf);
        }
    }
    None
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) || hex.len() > MAX_PAYLOAD_BYTES * 2 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let (chunks, _) = hex.as_bytes().as_chunks::<2>();
    for pair in chunks {
        let s = std::str::from_utf8(pair).ok()?;
        let val = u8::from_str_radix(s, 16).ok()?;
        out.push(val);
    }
    Some(out)
}

fn parse_cutoff_packets(spec: Option<&str>) -> Option<u16> {
    let s = spec?.trim();
    let digits = s.trim_start_matches(|c: char| !c.is_ascii_digit());
    digits.parse::<u16>().ok()
}

fn parse_hostfakesplit_mod(spec: Option<&str>) -> (Option<String>, bool) {
    let Some(s) = spec else {
        return (None, false);
    };
    let mut host = None;
    let mut altorder = false;
    for part in s.split(',') {
        let p = part.trim();
        if let Some(h) = p.strip_prefix("host=") {
            host = Some(h.to_string());
        } else if p == "altorder=1" {
            altorder = true;
        }
    }
    (host, altorder)
}

fn default_tls_client_hello() -> Vec<u8> {
    let sni = b"www.google.com";
    let list_len = 3 + sni.len();
    let ext_len = 2 + list_len;

    let mut ext = Vec::with_capacity(4 + ext_len);
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(list_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    ext.extend_from_slice(sni);

    let mut body = Vec::with_capacity(48 + ext.len());
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
    body.extend_from_slice(&[0x41; 32]); // Random
    body.push(0x00); // Session ID len = 0
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0xc0, 0x2f]); // Cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // Compression: null
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn preferred_default_payload_files(branch: BranchKind) -> &'static [&'static str] {
    match branch {
        BranchKind::UdpDiscordVoice => &["ACTIVE_DISCORD_UDP.bin", "stun2.bin", "stun.bin"],
        BranchKind::UdpQuic => &[
            "quic_initial_www_google_com.bin",
            "quic_initial_www_google_com_2.bin",
            "quic_initial_www_google_com_3.bin",
        ],
        BranchKind::TcpCloudflare
        | BranchKind::TcpGoogle
        | BranchKind::TcpDiscordMedia
        | BranchKind::TcpGeneral443 => &[
            "tls_clienthello_www_google_com.bin",
            "tls_clienthello_www_google_com_2.bin",
            "tls_clienthello_www_google_com_3.bin",
            "tls_clienthello_4pda_to.bin",
        ],
        BranchKind::TcpGeneral80 => &[],
    }
}

fn default_fake_payload_for(branch: BranchKind) -> Vec<u8> {
    match branch {
        BranchKind::UdpQuic => vec![0xc0; 1200],
        BranchKind::UdpDiscordVoice => vec![0u8; 64],
        BranchKind::TcpGeneral80 => b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n".to_vec(),
        BranchKind::TcpCloudflare
        | BranchKind::TcpGoogle
        | BranchKind::TcpDiscordMedia
        | BranchKind::TcpGeneral443 => default_tls_client_hello(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_payload_path_blocks_traversal_and_oversized_files() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "zerodpi_payload_test_{}_{}",
            std::process::id(),
            nonce
        ));
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("ok.bin"), [0x16u8, 0x03, 0x01]).unwrap();
        fs::write(
            bin_dir.join("big.bin"),
            vec![0xAAu8; MAX_PAYLOAD_BYTES + 10],
        )
        .unwrap();
        fs::write(base.join("outside.bin"), [0x01u8]).unwrap();

        assert!(resolve_payload_path(&bin_dir, "ok.bin").is_ok());
        assert!(resolve_payload_path(&bin_dir, "big.bin").is_err());
        assert!(resolve_payload_path(&bin_dir, r"..\outside.bin").is_err());
        assert!(resolve_payload_path(&bin_dir, r"C:\Windows\win.ini").is_err());

        let loaded = load_payload_bytes_multi("ok.bin", std::slice::from_ref(&bin_dir));
        assert_eq!(loaded, Some(vec![0x16, 0x03, 0x01]));
        assert_eq!(
            load_payload_bytes_multi("big.bin", std::slice::from_ref(&bin_dir)),
            None
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_local_policy_cache_reports_generation_change() {
        let g1 = StrategyGenome {
            id: "g1".into(),
            name: "G1".into(),
            branches: vec![],
        };
        let g2 = StrategyGenome {
            id: "g2".into(),
            name: "G2".into(),
            branches: vec![],
        };
        let empty_rm = RuleMatcher {
            include_hosts: HostMatcher::new(),
            exclude_hosts: HostMatcher::new(),
            include_ips: IpMatcher::new(),
            exclude_ips: IpMatcher::new(),
        };
        let p1 = Arc::new(CompiledPolicy::from_genome_in_memory(
            &g1,
            empty_rm.clone(),
            empty_rm.clone(),
            empty_rm.clone(),
        ));
        let p2 = Arc::new(CompiledPolicy::from_genome_in_memory(
            &g2,
            empty_rm.clone(),
            empty_rm.clone(),
            empty_rm,
        ));
        let slot = PolicyHotSwap::new(p1);
        let mut cache = LocalPolicyCache::new(&slot);

        let (cur1, chg1) = cache.get_with_changed(&slot);
        assert_eq!(cur1.genome_id, "g1");
        assert!(!chg1);

        slot.swap(p2);
        let (cur2, chg2) = cache.get_with_changed(&slot);
        assert_eq!(cur2.genome_id, "g2");
        assert!(chg2);

        let (cur3, chg3) = cache.get_with_changed(&slot);
        assert_eq!(cur3.genome_id, "g2");
        assert!(!chg3);
    }

    #[test]
    fn test_user_hostlists_preserve_builtin_defaults() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("zdpi_userlist_{}_{nonce}", std::process::id()));
        let lists = base.join("lists");
        fs::create_dir_all(&lists).unwrap();
        fs::write(
            lists.join("list-general-user.txt"),
            "custom-blocked.example\n",
        )
        .unwrap();
        fs::write(
            lists.join("list-exclude-user.txt"),
            "custom-direct.example\n",
        )
        .unwrap();

        let genome = StrategyGenome {
            id: "g".into(),
            name: "G".into(),
            branches: vec![],
        };
        let pol = CompiledPolicy::compile(&genome, &base).unwrap();
        assert!(pol.general_matcher.include_hosts.matches("discord.com"));
        assert!(pol.general_matcher.include_hosts.matches("cloudflare.com"));
        assert!(
            pol.general_matcher
                .include_hosts
                .matches("custom-blocked.example")
        );
        assert!(pol.general_matcher.exclude_hosts.matches("sberbank.ru"));
        assert!(pol.general_matcher.exclude_hosts.matches("gosuslugi.ru"));
        assert!(
            pol.general_matcher
                .exclude_hosts
                .matches("custom-direct.example")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn test_default_discord_voice_fake_payload_is_non_matching_decoy() {
        let decoy = default_fake_payload_for(BranchKind::UdpDiscordVoice);
        assert!(!decoy.is_empty());
        assert!(!crate::desync::is_discord_ip_discovery(&decoy));
        assert!(!crate::desync::is_stun_packet(&decoy));
        assert!(!crate::desync::is_dtls_client_hello(&decoy));
    }

    #[test]
    fn test_compiled_branch_auto_picks_bin_payloads_only_with_bin_dir() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "zerodpi_autobin_test_{}_{}",
            std::process::id(),
            nonce
        ));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("ACTIVE_DISCORD_UDP.bin"), vec![0x5Au8; 1200]).unwrap();
        fs::write(
            base.join("tls_clienthello_www_google_com.bin"),
            vec![0x16u8; 681],
        )
        .unwrap();

        let voice_bp = BranchPolicy {
            branch: BranchKind::UdpDiscordVoice,
            enabled: true,
            actions: vec![crate::genome::DesyncAction::Fake],
            fake_payload: None,
            ..Default::default()
        };
        let voice_with_dir = CompiledBranch::from_policy(voice_bp.clone(), Some(&base));
        assert_eq!(voice_with_dir.fake_payload_bytes.len(), 1200);
        assert!(voice_with_dir.fake_payload_bytes.iter().all(|&b| b == 0x5A));

        let voice_no_dir = CompiledBranch::from_policy(voice_bp, None);
        assert_eq!(voice_no_dir.fake_payload_bytes, vec![0u8; 64]);

        let media_bp = BranchPolicy {
            branch: BranchKind::TcpDiscordMedia,
            enabled: true,
            actions: vec![crate::genome::DesyncAction::Multisplit],
            seqovl: Some(652),
            seqovl_pattern: None,
            ..Default::default()
        };
        let media_with_dir = CompiledBranch::from_policy(media_bp.clone(), Some(&base));
        assert_eq!(media_with_dir.seqovl_pattern_bytes.len(), 681);

        let media_no_dir = CompiledBranch::from_policy(media_bp, None);
        assert_eq!(media_no_dir.seqovl_pattern_bytes, vec![0u8; 128]);

        let _ = fs::remove_dir_all(&base);
    }
}
