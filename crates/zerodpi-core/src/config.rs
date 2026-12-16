use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

static ATOMIC_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Atomically writes `bytes` to `path` via a unique sibling temp file + `sync_all()` + rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create parent dir {}", parent.display()))?;
    }
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{file_name}.{}.{}.tmp", std::process::id(), seq));

    let write_res = (|| -> Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .with_context(|| format!("failed to create temp file {}", tmp.display()))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err)
            .with_context(|| format!("failed to rename temp file into {}", path.display()));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ZapretDirSource {
    #[default]
    Configured,
    WindowsServiceRegistry,
    DiskScan,
    BundledLocal,
    FallbackMissing,
}

impl ZapretDirSource {
    pub fn label_ru(self) -> &'static str {
        match self {
            Self::Configured => "из config.yaml",
            Self::WindowsServiceRegistry => "авто (служба zapret)",
            Self::DiskScan => "авто (поиск на диске)",
            Self::BundledLocal => "встроенная автономная",
            Self::FallbackMissing => "не найдена",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum InterfaceMode {
    #[default]
    System,
    Direct,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeConfig {
    #[serde(default = "default_repeats")]
    pub repeats: usize,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_tls_timeout_ms")]
    pub tls_timeout_ms: u64,
    #[serde(default = "default_read_timeout_ms")]
    pub read_timeout_ms: u64,
    #[serde(default = "default_quic_timeout_ms")]
    pub quic_timeout_ms: u64,
    #[serde(default = "default_min_bulk_bytes")]
    pub min_bulk_bytes: usize,
    #[serde(default = "default_freeze_min_bytes")]
    pub freeze_min_bytes: usize,
    #[serde(default = "default_freeze_max_bytes")]
    pub freeze_max_bytes: usize,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: usize,
    #[serde(default)]
    pub interface: InterfaceMode,
    #[serde(default)]
    pub direct_if_index: Option<u32>,
    #[serde(default = "default_discord_voice")]
    pub enable_discord_voice: bool,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            repeats: default_repeats(),
            connect_timeout_ms: default_connect_timeout_ms(),
            tls_timeout_ms: default_tls_timeout_ms(),
            read_timeout_ms: default_read_timeout_ms(),
            quic_timeout_ms: default_quic_timeout_ms(),
            min_bulk_bytes: default_min_bulk_bytes(),
            freeze_min_bytes: default_freeze_min_bytes(),
            freeze_max_bytes: default_freeze_max_bytes(),
            max_concurrency: default_max_concurrency(),
            interface: InterfaceMode::System,
            direct_if_index: None,
            enable_discord_voice: default_discord_voice(),
        }
    }
}

fn default_discord_voice() -> bool {
    true
}

fn default_repeats() -> usize {
    3
}
fn default_connect_timeout_ms() -> u64 {
    3000
}
fn default_tls_timeout_ms() -> u64 {
    4000
}
fn default_read_timeout_ms() -> u64 {
    5000
}
fn default_quic_timeout_ms() -> u64 {
    3500
}
fn default_min_bulk_bytes() -> usize {
    65536
}
fn default_freeze_min_bytes() -> usize {
    1024
}
fn default_freeze_max_bytes() -> usize {
    32768
}
fn default_max_concurrency() -> usize {
    10
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FitnessConfig {
    #[serde(default = "default_latency_penalty")]
    pub latency_penalty_per_sec: f64,
    #[serde(default = "default_complexity_penalty")]
    pub complexity_penalty_per_unit: f64,
    #[serde(default = "default_slow_throughput_penalty")]
    pub slow_throughput_penalty_max: f64,
    #[serde(default = "default_min_good_mbps")]
    pub min_good_throughput_mbps: f64,
}

impl Default for FitnessConfig {
    fn default() -> Self {
        Self {
            latency_penalty_per_sec: default_latency_penalty(),
            complexity_penalty_per_unit: default_complexity_penalty(),
            slow_throughput_penalty_max: default_slow_throughput_penalty(),
            min_good_throughput_mbps: default_min_good_mbps(),
        }
    }
}

fn default_latency_penalty() -> f64 {
    0.05
}
fn default_complexity_penalty() -> f64 {
    0.002
}
fn default_slow_throughput_penalty() -> f64 {
    0.15
}
fn default_min_good_mbps() -> f64 {
    2.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyConfig {
    #[serde(default = "default_locked_port")]
    pub game_filter_locked_port: u16,
    #[serde(default)]
    pub auto_apply: bool,
    #[serde(default)]
    pub blocked_game_processes: Vec<String>,
    #[serde(default = "default_true")]
    pub process_bypass: bool,
    #[serde(default = "default_true")]
    pub discord_any_udp_port: bool,
    #[serde(default = "default_true")]
    pub live_reflex: bool,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            game_filter_locked_port: default_locked_port(),
            auto_apply: false,
            blocked_game_processes: vec![
                "VALORANT.exe".to_string(),
                "VALORANT-Win64-Shipping.exe".to_string(),
                "League of Legends.exe".to_string(),
                "LeagueClient.exe".to_string(),
                "LeagueClientUx.exe".to_string(),
                "cs2.exe".to_string(),
                "dota2.exe".to_string(),
                "EasyAntiCheat_EOS.exe".to_string(),
                "FACEITClient.exe".to_string(),
            ],
            process_bypass: true,
            discord_any_udp_port: true,
            live_reflex: true,
        }
    }
}

fn default_locked_port() -> u16 {
    12
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvolutionConfig {
    #[serde(default = "default_pop_size")]
    pub population_size: usize,
    #[serde(default = "default_generations")]
    pub generations: usize,
    #[serde(default = "default_elitism")]
    pub elitism_count: usize,
    #[serde(default = "default_tournament_k")]
    pub tournament_k: usize,
    #[serde(default = "default_crossover_rate")]
    pub crossover_rate: f64,
    #[serde(default = "default_mutation_rate")]
    pub mutation_rate: f64,
    #[serde(default = "default_early_stop_fitness")]
    pub early_stop_fitness: f64,
    #[serde(default = "default_stagnation_gens")]
    pub stagnation_generations: usize,
    #[serde(default = "default_cache_max_age_hours")]
    pub cache_max_age_hours: i64,
    #[serde(default)]
    pub fingerprint: Option<crate::probe::fingerprint::DpiFingerprint>,
}

impl Default for EvolutionConfig {
    fn default() -> Self {
        Self {
            population_size: default_pop_size(),
            generations: default_generations(),
            elitism_count: default_elitism(),
            tournament_k: default_tournament_k(),
            crossover_rate: default_crossover_rate(),
            mutation_rate: default_mutation_rate(),
            early_stop_fitness: default_early_stop_fitness(),
            stagnation_generations: default_stagnation_gens(),
            cache_max_age_hours: default_cache_max_age_hours(),
            fingerprint: None,
        }
    }
}

fn default_pop_size() -> usize {
    24
}
fn default_generations() -> usize {
    8
}
fn default_elitism() -> usize {
    3
}
fn default_tournament_k() -> usize {
    3
}
fn default_crossover_rate() -> f64 {
    0.75
}
fn default_mutation_rate() -> f64 {
    0.35
}
fn default_early_stop_fitness() -> f64 {
    0.97
}
fn default_stagnation_gens() -> usize {
    3
}
fn default_cache_max_age_hours() -> i64 {
    24
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum IspLookupMode {
    Auto,
    Ipinfo,
    #[default]
    Manual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_cache_db_path")]
    pub cache_db_path: PathBuf,
    #[serde(default)]
    pub offline_asn: bool,
    #[serde(default)]
    pub isp_lookup: IspLookupMode,
    #[serde(default)]
    pub manual_isp_tag: Option<String>,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            cache_db_path: default_cache_db_path(),
            offline_asn: false,
            isp_lookup: IspLookupMode::Manual,
            manual_isp_tag: None,
        }
    }
}

fn default_cache_db_path() -> PathBuf {
    PathBuf::from("data/cache.db")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubConfig {
    #[serde(default = "default_auto_report")]
    pub auto_report: bool,
    #[serde(default = "default_check_updates")]
    pub check_updates: bool,
    #[serde(default)]
    pub url: Option<String>,
}

impl Default for HubConfig {
    fn default() -> Self {
        Self {
            auto_report: default_auto_report(),
            check_updates: default_check_updates(),
            url: None,
        }
    }
}

fn default_auto_report() -> bool {
    true
}

fn default_check_updates() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default)]
    pub personal_vpn_uri: Option<String>,
    #[serde(default)]
    pub personal_vpn_subscription_url: Option<String>,
    #[serde(default)]
    pub personal_vpn_node_name: Option<String>,
    #[serde(default)]
    pub tg_relay_url: Option<String>,
    #[serde(default)]
    pub tg_proxy_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_zapret_dir")]
    pub zapret_dir: PathBuf,
    #[serde(skip)]
    pub zapret_dir_source: ZapretDirSource,
    #[serde(default)]
    pub probe: ProbeConfig,
    #[serde(default)]
    pub fitness: FitnessConfig,
    #[serde(default)]
    pub safety: SafetyConfig,
    #[serde(default)]
    pub evolution: EvolutionConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub hub: HubConfig,
    #[serde(default)]
    pub routing: RoutingConfig,
}

fn default_zapret_dir() -> PathBuf {
    PathBuf::from("auto")
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            zapret_dir: default_zapret_dir(),
            zapret_dir_source: ZapretDirSource::Configured,
            probe: ProbeConfig::default(),
            fitness: FitnessConfig::default(),
            safety: SafetyConfig::default(),
            evolution: EvolutionConfig::default(),
            storage: StorageConfig::default(),
            hub: HubConfig::default(),
            routing: RoutingConfig::default(),
        }
    }
}

/// Atomically sets or inserts `<key>: <value>` inside a top-level YAML mapping section (`section`)
/// while preserving existing YAML comments, blank lines, and unrelated keys (`zapret_dir: "auto"`, etc.).
pub fn patch_yaml_section_key(
    config_path: &Path,
    section: &str,
    key: &str,
    yaml_value: &str,
) -> Result<()> {
    let existing = if config_path.is_file() {
        fs::read_to_string(config_path)?
    } else {
        serde_yaml::to_string(&AppConfig::default())?
    };

    let updated = update_yaml_section_line(&existing, section, key, yaml_value);
    if serde_yaml::from_str::<AppConfig>(&updated).is_ok() {
        atomic_write(config_path, updated.as_bytes())?;
        return Ok(());
    }

    // Fallback: structured patch when source YAML wasn't standard indented lines
    let mut doc = serde_yaml::from_str::<serde_yaml::Value>(&existing)
        .or_else(|_| serde_yaml::to_value(AppConfig::default()))?;
    if !doc.is_mapping() {
        doc = serde_yaml::to_value(AppConfig::default())?;
    }
    let val: serde_yaml::Value = serde_yaml::from_str(yaml_value)
        .unwrap_or_else(|_| serde_yaml::Value::String(yaml_value.to_string()));
    if let Some(root_map) = doc.as_mapping_mut() {
        let sec_key = serde_yaml::Value::String(section.to_string());
        let field_key = serde_yaml::Value::String(key.to_string());
        let entry = root_map
            .entry(sec_key)
            .or_insert_with(|| serde_yaml::Value::Mapping(serde_yaml::Mapping::new()));
        if let Some(sec_map) = entry.as_mapping_mut() {
            sec_map.insert(field_key, val);
        } else {
            let mut m = serde_yaml::Mapping::new();
            m.insert(field_key, val);
            *entry = serde_yaml::Value::Mapping(m);
        }
    }
    atomic_write(config_path, serde_yaml::to_string(&doc)?.as_bytes())?;
    Ok(())
}

fn strip_yaml_inline_comment(raw_line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (idx, ch) in raw_line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if ch == '#'
            && !in_single
            && !in_double
            && (idx == 0 || raw_line[..idx].ends_with(char::is_whitespace))
        {
            return &raw_line[..idx];
        }
    }
    raw_line
}

fn update_yaml_section_line(raw: &str, section: &str, key: &str, yaml_value: &str) -> String {
    let eol = if raw.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = raw.lines().map(ToString::to_string).collect();
    let section_header = format!("{section}:");
    let mut sec_idx: Option<usize> = None;
    let mut sec_end = lines.len();

    for (idx, line) in lines.iter().enumerate() {
        let no_comment = strip_yaml_inline_comment(line).trim_end();
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && (no_comment == section_header
                || no_comment
                    .strip_prefix(&section_header)
                    .is_some_and(|rest| rest.trim() == "{}"))
        {
            sec_idx = Some(idx);
            continue;
        }
        if let Some(start) = sec_idx
            && idx > start
        {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && !line.starts_with(' ')
                && !line.starts_with('\t')
            {
                sec_end = idx;
                break;
            }
        }
    }

    if let Some(start) = sec_idx {
        // Normalize `section: {}` to `section:` before appending/updating child keys.
        let header_no_comment = strip_yaml_inline_comment(&lines[start]).trim_end();
        if header_no_comment
            .strip_prefix(&section_header)
            .is_some_and(|rest| rest.trim() == "{}")
        {
            let comment_suffix = &lines[start][header_no_comment.len()..];
            lines[start] = format!("{section_header}{comment_suffix}");
        }

        let min_indent_len = ((start + 1)..sec_end)
            .filter_map(|idx| {
                let line = &lines[idx];
                let trimmed = line.trim_start();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    return None;
                }
                let ws_len = line.len() - trimmed.len();
                if ws_len > 0 { Some(ws_len) } else { None }
            })
            .min();

        let indent = if let Some(min_ws) = min_indent_len {
            ((start + 1)..sec_end)
                .find_map(|idx| {
                    let line = &lines[idx];
                    let trimmed = line.trim_start();
                    if !trimmed.is_empty()
                        && !trimmed.starts_with('#')
                        && line.len() - trimmed.len() == min_ws
                    {
                        Some(line[..min_ws].to_string())
                    } else {
                        None
                    }
                })
                .unwrap_or_else(|| "  ".to_string())
        } else {
            "  ".to_string()
        };

        for idx in (start + 1)..sec_end {
            let line = &lines[idx];
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let ws_len = line.len() - trimmed.len();
            if min_indent_len.is_some_and(|min_ws| ws_len != min_ws) {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix(key)
                && rest.trim_start().starts_with(':')
            {
                lines[idx] = format!("{indent}{key}: {yaml_value}");
                let mut out = lines.join(eol);
                if raw.ends_with('\n') || out.is_empty() {
                    out.push_str(eol);
                }
                return out;
            }
        }
        lines.insert(sec_end, format!("{indent}{key}: {yaml_value}"));
    } else {
        lines.push(format!("{section}:"));
        lines.push(format!("  {key}: {yaml_value}"));
    }

    let mut out = lines.join(eol);
    if raw.ends_with('\n') || !out.ends_with('\n') {
        out.push_str(eol);
    }
    out
}

pub fn set_hub_auto_report(config_path: &Path, enabled: bool) -> Result<()> {
    patch_yaml_section_key(
        config_path,
        "hub",
        "auto_report",
        if enabled { "true" } else { "false" },
    )
}

pub fn is_valid_zapret_dir(dir: &Path) -> bool {
    dir.is_dir() && dir.join("bin").join("WinDivert.dll").is_file()
}

pub fn extract_zapret_dir_from_image_path(image_path: &str) -> Option<PathBuf> {
    let trimmed = image_path.trim();
    if trimmed.is_empty() {
        return None;
    }

    let raw_exe = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        trimmed.split_whitespace().next().unwrap_or("")
    };
    if raw_exe.is_empty() || raw_exe.to_ascii_lowercase().contains("zerodpi.exe") {
        return None;
    }

    let clean_exe = raw_exe.strip_prefix(r"\\?\").unwrap_or(raw_exe);
    let exe_path = Path::new(clean_exe);
    let parent = exe_path.parent()?;
    if parent
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
    {
        return parent.parent().map(Path::to_path_buf);
    }
    Some(parent.to_path_buf())
}

#[cfg(windows)]
fn detect_zapret_dir_from_registry() -> Option<PathBuf> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null_mut;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
    };

    let subkey: Vec<u16> = OsStr::new(r"SYSTEM\CurrentControlSet\Services\zapret")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let val_name: Vec<u16> = OsStr::new("ImagePath")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut hkey: HKEY = null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != 0 || hkey.is_null() {
        return None;
    }

    let mut val_type: u32 = 0;
    let mut byte_len: u32 = 0;
    let rc_size = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            &mut val_type,
            null_mut(),
            &mut byte_len,
        )
    };
    if rc_size != 0 || byte_len == 0 {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return None;
    }

    let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
    let rc_read = unsafe {
        RegQueryValueExW(
            hkey,
            val_name.as_ptr(),
            null_mut(),
            &mut val_type,
            buf.as_mut_ptr() as *mut u8,
            &mut byte_len,
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if rc_read != 0 {
        return None;
    }

    let u16_len = (byte_len as usize) / 2;
    let slice = &buf[..u16_len.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let image_path = String::from_utf16_lossy(&slice[..end]);
    let dir = extract_zapret_dir_from_image_path(&image_path)?;
    if is_valid_zapret_dir(&dir) {
        Some(dir)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn detect_zapret_dir_from_registry() -> Option<PathBuf> {
    None
}

fn detect_zapret_dir_from_disk() -> Option<PathBuf> {
    if is_service_or_system_profile() {
        return None;
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    for drive in ['C', 'D', 'E', 'F', 'G', 'H'] {
        roots.push(PathBuf::from(format!("{drive}:\\")));
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let p = PathBuf::from(&profile);
        roots.push(p.join("Desktop"));
        roots.push(p.join("Downloads"));
        roots.push(p.join("Documents"));
        roots.push(p);
    }
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        roots.push(PathBuf::from(local_app));
    }
    if let Ok(pf) = std::env::var("ProgramFiles") {
        roots.push(PathBuf::from(pf));
    }
    if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
        roots.push(PathBuf::from(pf86));
    }

    let mut seen = HashSet::new();
    for root in roots {
        if !root.is_dir() || !seen.insert(root.clone()) {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let name_l = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if name_l.contains("zapret") && is_valid_zapret_dir(&path) {
                return Some(path);
            }
            // Depth 2: e.g., C:\Tools\zapret-discord-youtube or D:\Apps\zapret
            if name_l == "windows"
                || name_l.starts_with('$')
                || name_l == "system volume information"
            {
                continue;
            }
            let Ok(sub_entries) = fs::read_dir(&path) else {
                continue;
            };
            for sub in sub_entries.flatten() {
                let sub_path = sub.path();
                if !sub_path.is_dir() {
                    continue;
                }
                let sub_name_l = sub_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if sub_name_l.contains("zapret") && is_valid_zapret_dir(&sub_path) {
                    return Some(sub_path);
                }
            }
        }
    }
    None
}

fn is_service_or_system_profile() -> bool {
    let user_is_system = std::env::var("USERNAME")
        .map(|u| {
            let ul = u.trim().to_ascii_uppercase();
            ul == "SYSTEM" || ul.ends_with('$')
        })
        .unwrap_or(false);
    let prof_is_system = std::env::var("USERPROFILE")
        .map(|p| p.to_ascii_lowercase().contains("systemprofile"))
        .unwrap_or(false);
    user_is_system || prof_is_system
}

fn detect_bundled_local_dir() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
        && is_valid_zapret_dir(exe_dir)
    {
        return Some(exe_dir.to_path_buf());
    }
    None
}

impl AppConfig {
    /// Strict config loader for Windows SCM / SYSTEM service mode:
    /// never falls back to CWD or user-writable Downloads/Desktop disk scans.
    pub fn load_for_service(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read service config file {}", path.display()))?;
        let mut cfg: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse service YAML config {}", path.display()))?;
        let configured_raw = cfg.zapret_dir.to_string_lossy();
        let is_auto =
            configured_raw.trim().is_empty() || configured_raw.trim().eq_ignore_ascii_case("auto");
        if !is_auto && is_valid_zapret_dir(&cfg.zapret_dir) {
            cfg.zapret_dir_source = ZapretDirSource::Configured;
        } else if let Some(dir) = detect_bundled_local_dir() {
            cfg.zapret_dir = dir;
            cfg.zapret_dir_source = ZapretDirSource::BundledLocal;
        } else {
            anyhow::bail!(
                "service mode requires explicit valid zapret_dir in {}",
                path.display()
            );
        }
        Ok(cfg)
    }

    pub fn resolve_zapret_dir(&mut self) {
        let configured_raw = self.zapret_dir.to_string_lossy();
        let is_auto =
            configured_raw.trim().is_empty() || configured_raw.trim().eq_ignore_ascii_case("auto");
        if !is_auto && is_valid_zapret_dir(&self.zapret_dir) {
            self.zapret_dir_source = ZapretDirSource::Configured;
            return;
        }
        if let Some(dir) = detect_zapret_dir_from_registry() {
            self.zapret_dir = dir;
            self.zapret_dir_source = ZapretDirSource::WindowsServiceRegistry;
            return;
        }
        if let Some(dir) = detect_zapret_dir_from_disk() {
            self.zapret_dir = dir;
            self.zapret_dir_source = ZapretDirSource::DiskScan;
            return;
        }
        if let Some(dir) = detect_bundled_local_dir() {
            self.zapret_dir = dir;
            self.zapret_dir_source = ZapretDirSource::BundledLocal;
            return;
        }
        if let Ok(exe) = std::env::current_exe()
            && let Some(exe_dir) = exe.parent()
        {
            self.zapret_dir = exe_dir.to_path_buf();
        } else if let Ok(cwd) = std::env::current_dir() {
            self.zapret_dir = cwd;
        }
        self.zapret_dir_source = ZapretDirSource::FallbackMissing;
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let mut cfg: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse YAML config {}", path.display()))?;
        cfg.resolve_zapret_dir();
        Ok(cfg)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            let mut cfg = Self::default();
            cfg.resolve_zapret_dir();
            Ok(cfg)
        }
    }

    pub fn save_yaml_atomic(&self, path: &Path) -> Result<()> {
        let yaml = serde_yaml::to_string(self)
            .with_context(|| format!("failed to serialize YAML config for {}", path.display()))?;
        atomic_write(path, yaml.as_bytes())
    }
}

/// Centralized filesystem paths layout for ZeroDPI config, targets, active policy, cache, backups, and logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub root: PathBuf,
    pub config_yaml: PathBuf,
    pub targets_yaml: PathBuf,
    pub active_policy_json: PathBuf,
    pub cache_db: PathBuf,
    pub backups_dir: PathBuf,
    pub logs_dir: PathBuf,
}

impl AppPaths {
    pub fn from_root(root: &Path) -> Self {
        let r = root.to_path_buf();
        Self {
            config_yaml: r.join("config.yaml"),
            targets_yaml: r.join("targets.yaml"),
            active_policy_json: r.join("data").join("active_policy.json"),
            cache_db: r.join("data").join("cache.db"),
            backups_dir: r.join("backups"),
            logs_dir: r.join("logs"),
            root: r,
        }
    }

    pub fn from_config_path(config_path: &Path) -> Self {
        let root = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut p = Self::from_root(root);
        p.config_yaml = config_path.to_path_buf();
        p
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetSpec {
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_path")]
    pub path: String,
    #[serde(default = "default_weight")]
    pub weight: f64,
    #[serde(default = "default_true")]
    pub tls12: bool,
    #[serde(default = "default_true")]
    pub tls13: bool,
    #[serde(default = "default_true")]
    pub http2: bool,
    #[serde(default)]
    pub bulk_64kb: bool,
    #[serde(default)]
    pub quic: bool,
    #[serde(default)]
    pub discord_udp: bool,
}

fn default_port() -> u16 {
    443
}
fn default_path() -> String {
    "/".to_string()
}
fn default_weight() -> f64 {
    1.0
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetsConfig {
    #[serde(default)]
    pub import_from_zapret_lists: bool,
    #[serde(default)]
    pub max_imported_list_samples: usize,
    pub targets: Vec<TargetSpec>,
}

impl Default for TargetsConfig {
    fn default() -> Self {
        let core =
            |name: &str, host: &str, path: &str, weight: f64, bulk_64kb: bool, quic: bool| {
                TargetSpec {
                    name: name.to_string(),
                    host: host.to_string(),
                    port: 443,
                    path: path.to_string(),
                    weight,
                    tls12: true,
                    tls13: true,
                    http2: true,
                    bulk_64kb,
                    quic,
                    discord_udp: false,
                }
            };
        Self {
            import_from_zapret_lists: true,
            max_imported_list_samples: 0,
            targets: vec![
                core("YouTube Web", "www.youtube.com", "/", 1.5, true, true),
                core(
                    "YouTube Image",
                    "i.ytimg.com",
                    "/vi/dQw4w9WgXcQ/hqdefault.jpg",
                    1.2,
                    false,
                    true,
                ),
                core(
                    "GoogleVideo Redirector",
                    "redirector.googlevideo.com",
                    "/",
                    1.4,
                    false,
                    true,
                ),
                core(
                    "YouTube API",
                    "youtubei.googleapis.com",
                    "/",
                    1.3,
                    false,
                    true,
                ),
                core("YouTube Avatars", "yt3.ggpht.com", "/", 1.0, false, true),
                core(
                    "YouTube GGC Video",
                    "rr1---sn-4g5ednsz.googlevideo.com",
                    "/generate_204",
                    1.8,
                    false,
                    true,
                ),
                core("Discord Main", "discord.com", "/app", 1.5, true, false),
                core(
                    "Discord Gateway",
                    "gateway.discord.gg",
                    "/?v=10&encoding=json",
                    1.3,
                    false,
                    false,
                ),
                core("Discord CDN", "cdn.discordapp.com", "/", 1.2, false, false),
                core("Discord Media", "discord.media", "/", 1.0, false, false),
                TargetSpec {
                    name: "Discord Media Stream (2053)".to_string(),
                    host: "discord.media".to_string(),
                    port: 2053,
                    path: "/".to_string(),
                    weight: 1.6,
                    tls12: true,
                    tls13: true,
                    http2: false,
                    bulk_64kb: false,
                    quic: false,
                    discord_udp: false,
                },
                TargetSpec {
                    name: "Discord Media Stream (8443)".to_string(),
                    host: "discord.media".to_string(),
                    port: 8443,
                    path: "/".to_string(),
                    weight: 1.6,
                    tls12: true,
                    tls13: true,
                    http2: false,
                    bulk_64kb: false,
                    quic: false,
                    discord_udp: false,
                },
                core(
                    "Cloudflare CDN (64KB+)",
                    "cdnjs.cloudflare.com",
                    "/ajax/libs/jquery/3.7.1/jquery.js",
                    1.0,
                    true,
                    true,
                ),
                core("Cloudflare Web", "www.cloudflare.com", "/", 0.9, true, true),
                TargetSpec {
                    name: "Voice STUN (UDP 19302)".to_string(),
                    host: "stun.l.google.com".to_string(),
                    port: 19302,
                    path: "/".to_string(),
                    weight: 1.1,
                    tls12: false,
                    tls13: false,
                    http2: false,
                    bulk_64kb: false,
                    quic: false,
                    discord_udp: true,
                },
            ],
        }
    }
}

impl TargetsConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read targets file {}", path.display()))?;
        let cfg: Self = serde_yaml::from_str(&raw)
            .with_context(|| format!("failed to parse YAML targets {}", path.display()))?;
        Ok(cfg)
    }

    pub fn load_or_default(path: &Path) -> Result<Self> {
        if path.exists() {
            Self::load(path)
        } else {
            Ok(Self::default())
        }
    }

    /// Expands targets with optional read-only samples from `lists/list-general.txt`
    /// and `lists/list-google.txt`, avoiding duplicates already present in `targets.yaml`.
    pub fn resolved_targets(&self, zapret_dir: &Path) -> Vec<TargetSpec> {
        let mut out = self.targets.clone();
        if !self.import_from_zapret_lists || self.max_imported_list_samples == 0 {
            return out;
        }

        let mut seen: HashSet<String> = out.iter().map(|t| t.host.to_lowercase()).collect();
        let lists_dir = zapret_dir.join("lists");
        let mut imported = 0usize;

        for file in ["list-google.txt", "list-general.txt"] {
            let p = lists_dir.join(file);
            if let Ok(domains) = read_zapret_hostlist(&p) {
                for domain in domains {
                    if imported >= self.max_imported_list_samples {
                        return out;
                    }
                    let key = domain.to_lowercase();
                    if seen.contains(&key) {
                        continue;
                    }
                    seen.insert(key);
                    out.push(TargetSpec {
                        name: format!("List:{domain}"),
                        host: domain,
                        port: 443,
                        path: "/".to_string(),
                        weight: 0.5,
                        tls12: true,
                        tls13: true,
                        http2: true,
                        bulk_64kb: false,
                        quic: false,
                        discord_udp: false,
                    });
                    imported += 1;
                }
            }
        }
        out
    }

    pub fn save_yaml_atomic(&self, path: &Path) -> Result<()> {
        let yaml = serde_yaml::to_string(self).with_context(|| {
            format!(
                "failed to serialize YAML targets config for {}",
                path.display()
            )
        })?;
        atomic_write(path, yaml.as_bytes())
    }
}

/// Reads domains from a zapret hostlist file (read-only).
/// Strips comments (`#`), leading `^` markers, whitespace, and placeholder `domain.example.abc`.
pub fn read_zapret_hostlist(path: &Path) -> Result<Vec<String>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read hostlist {}", path.display()))?;
    let mut domains = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cleaned = trimmed.trim_start_matches('^').trim();
        if cleaned.is_empty() || cleaned.eq_ignore_ascii_case("domain.example.abc") {
            continue;
        }
        if cleaned.contains('.') && !cleaned.contains(' ') {
            domains.push(cleaned.to_string());
        }
    }
    Ok(domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn test_extract_zapret_dir_from_image_path() {
        assert_eq!(
            extract_zapret_dir_from_image_path(
                r#""C:\Program Files\zapret-discord-youtube-1.10.2\bin\winws.exe" --wf-tcp=443"#
            ),
            Some(PathBuf::from(
                r"C:\Program Files\zapret-discord-youtube-1.10.2"
            ))
        );
        assert_eq!(
            extract_zapret_dir_from_image_path(r"D:\Tools\zapret2\bin\winws2.exe --wf-tcp=443"),
            Some(PathBuf::from(r"D:\Tools\zapret2"))
        );
        assert_eq!(
            extract_zapret_dir_from_image_path(
                r#""C:\GenZapret\target\release\zerodpi.exe" run-policy"#
            ),
            None
        );
        assert_eq!(
            extract_zapret_dir_from_image_path(r#""\\?\C:\Tools\zapret\bin\winws.exe" --test"#),
            Some(PathBuf::from(r"C:\Tools\zapret"))
        );
    }

    #[test]
    fn test_load_or_default_missing_files() {
        let missing_cfg = Path::new(r"C:\__nonexistent_zerodpi_dir_12345\config.yaml");
        let cfg = AppConfig::load_or_default(missing_cfg).expect("load_or_default config");
        assert_eq!(cfg.safety.game_filter_locked_port, 12);

        let missing_targets = Path::new(r"C:\__nonexistent_zerodpi_dir_12345\targets.yaml");
        let targets =
            TargetsConfig::load_or_default(missing_targets).expect("load_or_default targets");
        assert!(targets.targets.len() >= 9);
    }

    #[test]
    fn test_hub_auto_report_default_and_toggle() {
        let cfg = AppConfig::default();
        assert!(cfg.hub.auto_report);
        assert!(cfg.hub.check_updates);
        assert!(!cfg.storage.offline_asn);
        assert_eq!(cfg.storage.isp_lookup, IspLookupMode::Manual);
        assert!(cfg.safety.discord_any_udp_port);

        let tmp =
            std::env::temp_dir().join(format!("zerodpi_cfg_toggle_{}.yaml", std::process::id()));
        fs::write(
            &tmp,
            "zapret_dir: \"auto\"\nsafety:\n  game_filter_locked_port: 12\n",
        )
        .unwrap();
        let initial = AppConfig::load(&tmp).expect("load default");
        assert!(initial.hub.auto_report);

        set_hub_auto_report(&tmp, false).expect("disable auto_report");
        let reloaded = AppConfig::load(&tmp).expect("reload disabled");
        assert!(!reloaded.hub.auto_report);
        assert_eq!(reloaded.safety.game_filter_locked_port, 12);

        set_hub_auto_report(&tmp, true).expect("enable auto_report");
        let reloaded2 = AppConfig::load(&tmp).expect("reload enabled");
        assert!(reloaded2.hub.auto_report);

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn test_app_paths_layout_and_atomic_targets_save() {
        #[cfg(windows)]
        {
            let paths = AppPaths::from_config_path(Path::new(r"C:\ZeroDPI\config.yaml"));
            assert_eq!(paths.config_yaml, PathBuf::from(r"C:\ZeroDPI\config.yaml"));
            assert_eq!(
                paths.targets_yaml,
                PathBuf::from(r"C:\ZeroDPI\targets.yaml")
            );
            assert_eq!(
                paths.active_policy_json,
                PathBuf::from(r"C:\ZeroDPI\data\active_policy.json")
            );
            assert_eq!(paths.cache_db, PathBuf::from(r"C:\ZeroDPI\data\cache.db"));
            assert_eq!(paths.backups_dir, PathBuf::from(r"C:\ZeroDPI\backups"));
            assert_eq!(paths.logs_dir, PathBuf::from(r"C:\ZeroDPI\logs"));
        }

        let tmp_dir = tempfile::tempdir().unwrap();
        let paths_tmp = AppPaths::from_config_path(&tmp_dir.path().join("config.yaml"));
        assert_eq!(
            paths_tmp.cache_db,
            tmp_dir.path().join("data").join("cache.db")
        );
        let t_path = tmp_dir.path().join("targets.yaml");
        let t_cfg = TargetsConfig::default();
        t_cfg.save_yaml_atomic(&t_path).unwrap();
        let reloaded = TargetsConfig::load(&t_path).unwrap();
        assert_eq!(reloaded.targets.len(), t_cfg.targets.len());
    }

    #[test]
    fn test_patch_yaml_section_key_handles_empty_map_comments_and_nested_indent() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let cfg_path = tmp_dir.path().join("config.yaml");
        fs::write(
            &cfg_path,
            "zapret_dir: \"auto\"\n\
             routing: {} # empty inline section\n\
             hub: # hub settings\n\
               nested_only:\n\
                   deep_key: 1\n\
               auto_report: true\n",
        )
        .unwrap();

        patch_yaml_section_key(
            &cfg_path,
            "routing",
            "personal_vpn_uri",
            "\"vless://00000000-0000-0000-0000-000000000000@example.com:443\"",
        )
        .unwrap();
        patch_yaml_section_key(
            &cfg_path,
            "routing",
            "tg_relay_url",
            "\"wss://relay.example.com/ws\"",
        )
        .unwrap();
        patch_yaml_section_key(&cfg_path, "hub", "auto_report", "false").unwrap();
        patch_yaml_section_key(&cfg_path, "hub", "check_updates", "false").unwrap();
        patch_yaml_section_key(&cfg_path, "routing", "tg_proxy_enabled", "true").unwrap();

        let loaded = AppConfig::load(&cfg_path).expect("patched config must deserialize cleanly");
        assert!(loaded.routing.personal_vpn_uri.is_some());
        assert_eq!(
            loaded.routing.tg_relay_url.as_deref(),
            Some("wss://relay.example.com/ws")
        );
        assert!(loaded.routing.tg_proxy_enabled);
        assert!(!loaded.hub.auto_report);
        assert!(!loaded.hub.check_updates);

        patch_yaml_section_key(&cfg_path, "routing", "tg_proxy_enabled", "false").unwrap();
        let reloaded = AppConfig::load(&cfg_path).expect("reloaded config must deserialize");
        assert!(!reloaded.routing.tg_proxy_enabled);
    }
}
