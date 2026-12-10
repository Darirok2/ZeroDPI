//! Pre-compiled runtime policy and 0-ms lock-free hot-swap (`PolicyHotSwap` + `LocalPolicyCache`).

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::Result;

use crate::genome::{BranchKind, BranchPolicy, DesyncAction, StrategyGenome};
use crate::matcher::{HostMatcher, IpMatcher, RuleMatcher};

#[derive(Debug, Clone)]
pub struct CompiledBranch {
    pub policy: BranchPolicy,
    pub fake_payload_bytes: Vec<u8>,
    pub seqovl_pattern_bytes: Vec<u8>,
    pub cutoff_pkts: u16,
    pub fake_host_name: Option<String>,
    pub fake_host_altorder: bool,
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

        let fake_payload_bytes = policy
            .fake_payload
            .as_deref()
            .and_then(|spec| load_payload_bytes_multi(spec, &fallback_dirs))
            .unwrap_or_else(|| default_fake_payload_for(policy.branch));

        let seqovl_pattern_bytes = policy
            .seqovl_pattern
            .as_deref()
            .and_then(|spec| load_payload_bytes_multi(spec, &fallback_dirs))
            .unwrap_or_else(|| vec![0x00; 128]);

        let cutoff_pkts = parse_cutoff_packets(policy.cutoff.as_deref()).unwrap_or(4);
        let (fake_host_name, fake_host_altorder) =
            parse_hostfakesplit_mod(policy.hostfakesplit_mod.as_deref());

        Self {
            policy,
            fake_payload_bytes,
            seqovl_pattern_bytes,
            cutoff_pkts,
            fake_host_name,
            fake_host_altorder,
        }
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
    pub rst_ttl_threshold: u8,
    pub any_wssize: Option<u16>,
    pub any_rst_shield: bool,
}

impl CompiledPolicy {
    pub fn compile(genome: &StrategyGenome, zapret_dir: &Path) -> Result<Self> {
        let bin_dir = zapret_dir.join("bin");
        let lists_dir = zapret_dir.join("lists");

        let mut exclude_hosts = load_host_matcher(&[
            &lists_dir.join("list-exclude.txt"),
            &lists_dir.join("list-exclude-user.txt"),
        ]);
        if exclude_hosts.is_empty() {
            for d in ["gosuslugi.ru", "sberbank.ru", "vk.com", "yandex.ru"] {
                exclude_hosts.insert(d);
            }
        }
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
        let mut general_hosts = load_host_matcher(&[
            &lists_dir.join("list-general.txt"),
            &lists_dir.join("list-general-user.txt"),
        ]);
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
            ] {
                general_hosts.insert(d);
            }
        }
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
        ))
    }

    pub fn from_genome_in_memory(
        genome: &StrategyGenome,
        google_matcher: RuleMatcher,
        general_matcher: RuleMatcher,
        discord_media_matcher: RuleMatcher,
    ) -> Self {
        Self::build_with_matchers(
            genome,
            None,
            google_matcher,
            general_matcher,
            discord_media_matcher,
        )
    }

    fn build_with_matchers(
        genome: &StrategyGenome,
        bin_dir: Option<&Path>,
        google_matcher: RuleMatcher,
        general_matcher: RuleMatcher,
        discord_media_matcher: RuleMatcher,
    ) -> Self {
        let mut branches = HashMap::new();
        let mut any_wssize: Option<u16> = None;
        let mut any_rst_shield = false;

        for bp in &genome.branches {
            if !bp.enabled {
                continue;
            }
            for act in &bp.actions {
                match act {
                    DesyncAction::Wssize { window, .. } => {
                        any_wssize = Some(any_wssize.map_or(*window, |prev| prev.min(*window)));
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
            rst_ttl_threshold: 3,
            any_wssize,
            any_rst_shield,
        }
    }
}

/// Thread-safe policy publisher allowing 0-ms strategy hot-swap without restarting WinDivert.
pub struct PolicyHotSwap {
    generation: AtomicU64,
    current: RwLock<Arc<CompiledPolicy>>,
}

impl PolicyHotSwap {
    pub fn new(initial: Arc<CompiledPolicy>) -> Self {
        Self {
            generation: AtomicU64::new(1),
            current: RwLock::new(initial),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> Arc<CompiledPolicy> {
        self.current
            .read()
            .expect("policy rwlock poisoned")
            .clone()
    }

    /// Atomically publishes a new compiled policy and increments generation counter.
    pub fn swap(&self, next: Arc<CompiledPolicy>) -> u64 {
        {
            let mut guard = self.current.write().expect("policy rwlock poisoned");
            *guard = next;
        }
        self.generation.fetch_add(1, Ordering::Release) + 1
    }
}

/// Worker-local cache that reads `PolicyHotSwap` with a single `Acquire` atomic load (~1 ns)
/// and avoids lock acquisition in the packet hot-path unless generation actually changed.
pub struct LocalPolicyCache {
    local_gen: u64,
    cached: Arc<CompiledPolicy>,
}

impl LocalPolicyCache {
    pub fn new(slot: &PolicyHotSwap) -> Self {
        Self {
            local_gen: slot.generation(),
            cached: slot.snapshot(),
        }
    }

    #[inline]
    pub fn get(&mut self, slot: &PolicyHotSwap) -> &CompiledPolicy {
        let generation = slot.generation.load(Ordering::Acquire);
        if generation != self.local_gen {
            self.cached = slot.snapshot();
            self.local_gen = generation;
        }
        &self.cached
    }
}

fn load_host_matcher(paths: &[&Path]) -> HostMatcher {
    let mut m = HostMatcher::new();
    for p in paths {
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
    m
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

fn load_payload_bytes_multi(spec: &str, bin_dirs: &[std::path::PathBuf]) -> Option<Vec<u8>> {
    let s = spec.trim();
    if let Some(hex_str) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return decode_hex(hex_str);
    }
    if s.starts_with('!') || s.is_empty() {
        return None;
    }
    for dir in bin_dirs {
        if let Ok(bytes) = fs::read(dir.join(s)) {
            return Some(bytes);
        }
    }
    None
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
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

fn default_fake_payload_for(branch: BranchKind) -> Vec<u8> {
    match branch {
        BranchKind::UdpQuic => vec![0xc0; 1200],
        BranchKind::UdpDiscordVoice => {
            let mut p = vec![0u8; 74];
            p[0] = 0x00;
            p[1] = 0x01;
            p[2] = 0x00;
            p[3] = 0x46;
            p
        }
        BranchKind::TcpGeneral80 => b"GET / HTTP/1.1\r\nHost: www.google.com\r\n\r\n".to_vec(),
        _ => default_tls_client_hello(),
    }
}
