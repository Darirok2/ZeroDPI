//! Per-process socket ownership map and process classification policy (`Z-910`).
//!
//! Maps outbound TCP/UDP 5-tuple endpoints back to the originating Windows process
//! using `WINDIVERT_LAYER_SOCKET` events and initial Win32 IP Helper table seeding
//! (`GetExtendedTcpTable` / `GetExtendedUdpTable`), enabling strict exclusion of
//! games/anti-cheats and wide UDP bypass for Discord.

use std::collections::{HashMap, HashSet};
#[cfg(windows)]
use std::mem::{offset_of, size_of};
#[cfg(windows)]
use std::ptr::null_mut;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::packet::{IPPROTO_TCP, IPPROTO_UDP};
use crate::windivert::{
    SocketEventData, WINDIVERT_EVENT_SOCKET_ACCEPT, WINDIVERT_EVENT_SOCKET_BIND,
    WINDIVERT_EVENT_SOCKET_CLOSE, WINDIVERT_EVENT_SOCKET_CONNECT, WINDIVERT_EVENT_SOCKET_LISTEN,
};

const MAX_PID_CACHE: usize = 2048;
const MAX_SOCKETS: usize = 16_384;

/// Effective traffic-handling role for a local process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessRole {
    /// Protected process (games, anti-cheats, launchers): never inspect or desync.
    Excluded,
    /// Explicitly bypassed application (browsers, Telegram, etc.).
    Bypassed,
    /// Discord client: eligible for wide arbitrary-port UDP voice/STUN/DTLS desync.
    Discord,
    /// Unclassified process: standard domain/IP/port rules apply without wide UDP.
    Neutral,
}

/// Configuration for per-process DPI bypass and game/anti-cheat isolation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProcessPolicyConfig {
    pub enabled: bool,
    pub bypass_processes: Vec<String>,
    pub exclude_processes: Vec<String>,
    pub discord_processes: Vec<String>,
    pub discord_wide_udp: bool,
}

impl Default for ProcessPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            exclude_processes: vec![
                "vgc.exe".into(),
                "vgtray.exe".into(),
                "valorant-win64-shipping.exe".into(),
                "valorant.exe".into(),
                "riotclientservices.exe".into(),
                "riotclientux.exe".into(),
                "riotclientuxrender.exe".into(),
                "easyanticheat.exe".into(),
                "easyanticheat_eos.exe".into(),
                "battleye.exe".into(),
                "beclient.exe".into(),
                "beservice.exe".into(),
                "faceitclient.exe".into(),
                "faceitservice.exe".into(),
                "cs2.exe".into(),
                "dota2.exe".into(),
                "fortniteclient-win64-shipping.exe".into(),
                "r5apex.exe".into(),
                "pubg.exe".into(),
                "tslgame.exe".into(),
                "tarkov.exe".into(),
                "escapefromtarkov.exe".into(),
                "genshinimpact.exe".into(),
                "steam.exe".into(),
                "steamwebhelper.exe".into(),
                "epicgameslauncher.exe".into(),
            ],
            discord_processes: vec![
                "discord.exe".into(),
                "discordptb.exe".into(),
                "discordcanary.exe".into(),
                "discorddevelopment.exe".into(),
                "vesktop.exe".into(),
                "legcord.exe".into(),
                "equibop.exe".into(),
            ],
            bypass_processes: vec![
                "chrome.exe".into(),
                "msedge.exe".into(),
                "firefox.exe".into(),
                "opera.exe".into(),
                "opera_gx.exe".into(),
                "brave.exe".into(),
                "vivaldi.exe".into(),
                "yandex.exe".into(),
                "browser.exe".into(),
                "telegram.exe".into(),
                "ayugram.exe".into(),
                "64gram.exe".into(),
                "discord.exe".into(),
                "discordptb.exe".into(),
                "discordcanary.exe".into(),
                "vesktop.exe".into(),
            ],
            discord_wide_udp: false,
        }
    }
}

#[inline]
fn is_kernel_pid(pid: u32) -> bool {
    pid == 0 || pid == 4
}

/// Normalizes an executable path or filename into a lowercase ASCII basename.
pub fn normalize_exe_name(name: &str) -> String {
    let trimmed = name.trim();
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed).trim();
    base.to_ascii_lowercase()
}

/// Lookup key for a local bound/connected socket endpoint.
///
/// For IPv4 (`is_ipv6 == false`), the 4 IPv4 address bytes are stored in `local_addr[0..4]`
/// and `local_addr[4..16]` are zeroed. Wildcard `0.0.0.0` / `::` uses `[0u8; 16]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketEndpointKey {
    pub proto: u8,
    pub is_ipv6: bool,
    pub local_addr: [u8; 16],
    pub local_port: u16,
}

impl SocketEndpointKey {
    pub fn from_slice(proto: u8, is_ipv6: bool, addr: &[u8], local_port: u16) -> Option<Self> {
        let mut local_addr = [0u8; 16];
        if !is_ipv6 {
            if addr.len() != 4 {
                return None;
            }
            local_addr[..4].copy_from_slice(addr);
        } else {
            if addr.len() != 16 {
                return None;
            }
            local_addr.copy_from_slice(addr);
        }
        Some(Self {
            proto,
            is_ipv6,
            local_addr,
            local_port,
        })
    }
}

/// Process ownership metadata recorded for a local socket endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketEntry {
    pub pid: u32,
    pub exe_name: String,
    pub role: ProcessRole,
}

#[derive(Debug, Clone)]
struct PidCacheEntry {
    exe_name: String,
    role: ProcessRole,
    last_seq: u64,
}

#[derive(Debug, Clone)]
struct StoredSocket {
    entry: SocketEntry,
    endpoint_id: Option<u64>,
    last_seq: u64,
}

#[derive(Default)]
struct ProcessMapInner {
    seq: u64,
    pid_cache: HashMap<u32, PidCacheEntry>,
    pid_refcount: HashMap<u32, usize>,
    endpoints_by_id: HashMap<u64, SocketEndpointKey>,
    sockets: HashMap<SocketEndpointKey, StoredSocket>,
}

impl ProcessMapInner {
    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn inc_pid_ref(&mut self, pid: u32) {
        *self.pid_refcount.entry(pid).or_insert(0) += 1;
    }

    fn dec_pid_ref(&mut self, pid: u32) {
        if let Some(cnt) = self.pid_refcount.get_mut(&pid) {
            if *cnt <= 1 {
                self.pid_refcount.remove(&pid);
                self.pid_cache.remove(&pid);
            } else {
                *cnt -= 1;
            }
        }
    }

    fn cache_pid(&mut self, pid: u32, exe_name: String, role: ProcessRole, seq: u64) {
        if !self.pid_cache.contains_key(&pid) && self.pid_cache.len() >= MAX_PID_CACHE {
            // Prefer evicting PIDs with zero live sockets first.
            let unreferenced: Vec<u32> = self
                .pid_cache
                .keys()
                .copied()
                .filter(|p| !self.pid_refcount.contains_key(p))
                .collect();
            for p in unreferenced {
                self.pid_cache.remove(&p);
            }
            if self.pid_cache.len() >= MAX_PID_CACHE
                && let Some(oldest_pid) = self
                    .pid_cache
                    .iter()
                    .min_by_key(|(_, v)| v.last_seq)
                    .map(|(k, _)| *k)
            {
                self.pid_cache.remove(&oldest_pid);
            }
        }
        self.pid_cache.insert(
            pid,
            PidCacheEntry {
                exe_name,
                role,
                last_seq: seq,
            },
        );
    }

    fn remove_socket_key(&mut self, key: &SocketEndpointKey) {
        if let Some(removed) = self.sockets.remove(key) {
            if let Some(eid) = removed.endpoint_id
                && self.endpoints_by_id.get(&eid) == Some(key)
            {
                self.endpoints_by_id.remove(&eid);
            }
            self.dec_pid_ref(removed.entry.pid);
        }
    }

    fn lookup_best(&self, exact_key: &SocketEndpointKey) -> Option<&StoredSocket> {
        let exact = self.sockets.get(exact_key);
        if let Some(found) = exact
            && !is_kernel_pid(found.entry.pid)
        {
            return Some(found);
        }
        let wild = if exact_key.local_addr != [0u8; 16] {
            let wild_key = SocketEndpointKey {
                proto: exact_key.proto,
                is_ipv6: exact_key.is_ipv6,
                local_addr: [0u8; 16],
                local_port: exact_key.local_port,
            };
            self.sockets.get(&wild_key)
        } else {
            None
        };
        if let Some(found) = wild
            && !is_kernel_pid(found.entry.pid)
        {
            return Some(found);
        }
        exact.or(wild)
    }

    fn insert_socket(
        &mut self,
        key: SocketEndpointKey,
        entry: SocketEntry,
        endpoint_id: Option<u64>,
        seq: u64,
    ) {
        if is_kernel_pid(entry.pid)
            && let Some(prev) = self.sockets.get_mut(&key)
            && !is_kernel_pid(prev.entry.pid)
        {
            prev.last_seq = seq;
            return;
        }

        if let Some(eid) = endpoint_id
            && let Some(old_key) = self.endpoints_by_id.insert(eid, key)
            && old_key != key
            && self
                .sockets
                .get(&old_key)
                .is_some_and(|s| s.endpoint_id == Some(eid))
            && !(old_key.proto == IPPROTO_UDP && old_key.local_addr == [0u8; 16])
        {
            self.remove_socket_key(&old_key);
        }

        if let Some(prev) = self.sockets.insert(
            key,
            StoredSocket {
                entry: entry.clone(),
                endpoint_id,
                last_seq: seq,
            },
        ) {
            if prev.entry.pid != entry.pid {
                self.dec_pid_ref(prev.entry.pid);
                self.inc_pid_ref(entry.pid);
            }
            if let Some(old_eid) = prev.endpoint_id
                && Some(old_eid) != endpoint_id
                && self.endpoints_by_id.get(&old_eid) == Some(&key)
            {
                self.endpoints_by_id.remove(&old_eid);
            }
        } else {
            self.inc_pid_ref(entry.pid);
        }

        if self.sockets.len() > MAX_SOCKETS
            && let Some(oldest_key) = self
                .sockets
                .iter()
                .min_by_key(|(_, v)| v.last_seq)
                .map(|(k, _)| *k)
        {
            self.remove_socket_key(&oldest_key);
        }
    }
}

/// Thread-safe socket-to-process table for real-time per-process packet classification.
pub struct ProcessSocketMap {
    config: ProcessPolicyConfig,
    exclude_set: HashSet<String>,
    discord_set: HashSet<String>,
    bypass_set: HashSet<String>,
    inner: RwLock<ProcessMapInner>,
}

impl ProcessSocketMap {
    pub fn new(config: ProcessPolicyConfig) -> Self {
        let exclude_set: HashSet<String> = config
            .exclude_processes
            .iter()
            .map(|s| normalize_exe_name(s))
            .filter(|s| !s.is_empty())
            .collect();
        let discord_set: HashSet<String> = config
            .discord_processes
            .iter()
            .map(|s| normalize_exe_name(s))
            .filter(|s| !s.is_empty())
            .collect();
        let bypass_set: HashSet<String> = config
            .bypass_processes
            .iter()
            .map(|s| normalize_exe_name(s))
            .filter(|s| !s.is_empty())
            .collect();

        Self {
            config,
            exclude_set,
            discord_set,
            bypass_set,
            inner: RwLock::new(ProcessMapInner::default()),
        }
    }

    pub fn config(&self) -> &ProcessPolicyConfig {
        &self.config
    }

    /// Classifies a process executable path or basename with strict exclude-first precedence.
    pub fn classify_exe(&self, exe_name: &str) -> ProcessRole {
        let norm = normalize_exe_name(exe_name);
        if norm.is_empty() {
            return ProcessRole::Neutral;
        }
        if self.exclude_set.contains(&norm) {
            return ProcessRole::Excluded;
        }
        if self.discord_set.contains(&norm) {
            return ProcessRole::Discord;
        }
        if self.bypass_set.contains(&norm) {
            return ProcessRole::Bypassed;
        }
        ProcessRole::Neutral
    }

    /// Updates the socket table from a `WINDIVERT_LAYER_SOCKET` event.
    pub fn upsert_socket(&self, event: &SocketEventData) {
        if !self.config.enabled {
            return;
        }
        if event.proto != IPPROTO_TCP && event.proto != IPPROTO_UDP {
            return;
        }

        match event.event {
            WINDIVERT_EVENT_SOCKET_CLOSE => {
                let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());
                if event.proto == IPPROTO_UDP
                    && event.local_addr == [0u8; 16]
                    && event.remote_port != 0
                {
                    return;
                }
                if event.endpoint_id != 0
                    && let Some(&key) = inner.endpoints_by_id.get(&event.endpoint_id)
                {
                    if event.proto == IPPROTO_UDP
                        && key.local_addr == [0u8; 16]
                        && event.remote_port != 0
                    {
                        return;
                    }
                    inner.endpoints_by_id.remove(&event.endpoint_id);
                    let should_remove = inner.sockets.get(&key).is_some_and(|s| {
                        s.endpoint_id == Some(event.endpoint_id) || s.entry.pid == event.pid
                    });
                    if should_remove {
                        inner.remove_socket_key(&key);
                    }
                    return;
                }
                if event.local_port != 0 {
                    let key = SocketEndpointKey {
                        proto: event.proto,
                        is_ipv6: event.is_ipv6,
                        local_addr: event.local_addr,
                        local_port: event.local_port,
                    };
                    if inner
                        .sockets
                        .get(&key)
                        .is_some_and(|s| s.entry.pid == event.pid)
                    {
                        inner.remove_socket_key(&key);
                    }
                }
            }
            WINDIVERT_EVENT_SOCKET_BIND
            | WINDIVERT_EVENT_SOCKET_CONNECT
            | WINDIVERT_EVENT_SOCKET_LISTEN
            | WINDIVERT_EVENT_SOCKET_ACCEPT => {
                if event.local_port == 0 {
                    return;
                }
                let key = SocketEndpointKey {
                    proto: event.proto,
                    is_ipv6: event.is_ipv6,
                    local_addr: event.local_addr,
                    local_port: event.local_port,
                };
                let (pid, exe_name, role) = if is_kernel_pid(event.pid) {
                    let inherited = {
                        let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
                        let from_parent = (event.parent_endpoint_id != 0)
                            .then(|| {
                                inner
                                    .endpoints_by_id
                                    .get(&event.parent_endpoint_id)
                                    .and_then(|pk| inner.sockets.get(pk))
                                    .filter(|s| !is_kernel_pid(s.entry.pid))
                                    .map(|s| s.entry.clone())
                            })
                            .flatten();
                        let from_exact = from_parent.or_else(|| {
                            inner
                                .sockets
                                .get(&key)
                                .filter(|s| !is_kernel_pid(s.entry.pid))
                                .map(|s| s.entry.clone())
                        });
                        from_exact.or_else(|| {
                            (key.local_addr != [0u8; 16])
                                .then(|| {
                                    let wild_key = SocketEndpointKey {
                                        proto: key.proto,
                                        is_ipv6: key.is_ipv6,
                                        local_addr: [0u8; 16],
                                        local_port: key.local_port,
                                    };
                                    inner
                                        .sockets
                                        .get(&wild_key)
                                        .filter(|s| !is_kernel_pid(s.entry.pid))
                                        .map(|s| s.entry.clone())
                                })
                                .flatten()
                        })
                    };
                    if let Some(entry) = inherited {
                        (entry.pid, entry.exe_name, entry.role)
                    } else {
                        let (exe, role) = self.resolve_pid_info(event.pid);
                        (event.pid, exe, role)
                    }
                } else {
                    let (exe, role) = self.resolve_pid_info(event.pid);
                    (event.pid, exe, role)
                };
                let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());
                let seq = inner.next_seq();
                inner.cache_pid(pid, exe_name.clone(), role, seq);
                inner.insert_socket(
                    key,
                    SocketEntry {
                        pid,
                        exe_name,
                        role,
                    },
                    (event.endpoint_id != 0).then_some(event.endpoint_id),
                    seq,
                );
            }
            _ => {}
        }
    }

    /// Seeds the socket table from live Windows TCP/UDP owner-PID tables (`GetExtendedTcpTable` /
    /// `GetExtendedUdpTable` for both IPv4 and IPv6) so already-running processes are classified
    /// immediately without restarting them.
    pub fn seed_from_os_tables(&self) -> usize {
        if !self.config.enabled {
            return 0;
        }
        let rows = collect_os_socket_rows();
        if rows.is_empty() {
            return 0;
        }

        // Resolve uncached PIDs before taking the write lock.
        let mut resolved: HashMap<u32, (String, ProcessRole)> = HashMap::new();
        {
            let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
            for &(_, pid) in &rows {
                if let Some(cached) = inner.pid_cache.get(&pid) {
                    resolved.insert(pid, (cached.exe_name.clone(), cached.role));
                }
            }
        }
        for &(_, pid) in &rows {
            resolved.entry(pid).or_insert_with(|| {
                let exe = query_process_exe_name(pid).unwrap_or_default();
                let role = self.classify_exe(&exe);
                (exe, role)
            });
        }

        let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let mut count = 0usize;
        for (key, pid) in rows {
            if let Some((exe_name, role)) = resolved.get(&pid) {
                let seq = inner.next_seq();
                inner.cache_pid(pid, exe_name.clone(), *role, seq);
                let existing_eid = inner.sockets.get(&key).and_then(|s| s.endpoint_id);
                inner.insert_socket(
                    key,
                    SocketEntry {
                        pid,
                        exe_name: exe_name.clone(),
                        role: *role,
                    },
                    existing_eid,
                    seq,
                );
                count += 1;
            }
        }
        count
    }

    /// Classifies an outbound packet by looking up its source `(proto, is_ipv6, src_addr, src_port)`.
    /// Falls back to wildcard `0.0.0.0` / `::` (`[0; 16]`) if an exact local IP match misses.
    pub fn classify_outbound(
        &self,
        proto: u8,
        is_ipv6: bool,
        src_addr: &[u8],
        src_port: u16,
    ) -> Option<ProcessRole> {
        if !self.config.enabled || src_port == 0 {
            return None;
        }
        let exact_key = SocketEndpointKey::from_slice(proto, is_ipv6, src_addr, src_port)?;
        let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
        inner.lookup_best(&exact_key).map(|found| found.entry.role)
    }

    /// Like [`Self::classify_outbound`], also returning the cached executable basename.
    /// Intended only for diagnostic tracing (allocates a `String` on hit).
    pub fn classify_outbound_with_exe(
        &self,
        proto: u8,
        is_ipv6: bool,
        src_addr: &[u8],
        src_port: u16,
    ) -> Option<(ProcessRole, String)> {
        if !self.config.enabled || src_port == 0 {
            return None;
        }
        let exact_key = SocketEndpointKey::from_slice(proto, is_ipv6, src_addr, src_port)?;
        let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
        inner
            .lookup_best(&exact_key)
            .map(|found| (found.entry.role, found.entry.exe_name.clone()))
    }

    /// Returns `true` if the best matching socket entry belongs to kernel PID 0 or 4 (`idle`/`system`).
    pub fn is_outbound_kernel_owned(
        &self,
        proto: u8,
        is_ipv6: bool,
        src_addr: &[u8],
        src_port: u16,
    ) -> bool {
        if !self.config.enabled || src_port == 0 {
            return false;
        }
        let Some(exact_key) = SocketEndpointKey::from_slice(proto, is_ipv6, src_addr, src_port)
        else {
            return false;
        };
        let inner = self.inner.read().unwrap_or_else(|p| p.into_inner());
        inner
            .lookup_best(&exact_key)
            .is_some_and(|found| is_kernel_pid(found.entry.pid))
    }

    /// Inserts a deterministic synthetic socket binding for offline unit/integration tests.
    pub fn insert_test_binding(
        &self,
        proto: u8,
        is_ipv6: bool,
        local_addr: [u8; 16],
        local_port: u16,
        pid: u32,
        exe_name: &str,
    ) -> ProcessRole {
        let norm = normalize_exe_name(exe_name);
        let role = self.classify_exe(&norm);
        let key = SocketEndpointKey {
            proto,
            is_ipv6,
            local_addr,
            local_port,
        };
        let mut inner = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let seq = inner.next_seq();
        inner.cache_pid(pid, norm.clone(), role, seq);
        inner.insert_socket(
            key,
            SocketEntry {
                pid,
                exe_name: norm,
                role,
            },
            None,
            seq,
        );
        role
    }

    pub fn socket_count(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .sockets
            .len()
    }

    pub fn pid_cache_count(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .pid_cache
            .len()
    }

    fn resolve_pid_info(&self, pid: u32) -> (String, ProcessRole) {
        if let Some(hit) = self
            .inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .pid_cache
            .get(&pid)
            .cloned()
        {
            return (hit.exe_name, hit.role);
        }
        let exe = query_process_exe_name(pid).unwrap_or_default();
        let role = self.classify_exe(&exe);
        (exe, role)
    }
}

#[cfg(windows)]
fn query_process_exe_name(pid: u32) -> Option<String> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    if pid == 0 {
        return Some("idle".to_string());
    }
    if pid == 4 {
        return Some("system".to_string());
    }

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        let _ = CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let wide = std::ffi::OsString::from_wide(&buf[..len as usize]);
        Some(normalize_exe_name(&wide.to_string_lossy()))
    }
}

#[cfg(not(windows))]
fn query_process_exe_name(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
fn collect_os_socket_rows() -> Vec<(SocketEndpointKey, u32)> {
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let mut out = Vec::new();

    unsafe fn query_table<F>(mut fetch: F) -> Option<Vec<u32>>
    where
        F: FnMut(*mut core::ffi::c_void, *mut u32) -> u32,
    {
        let mut size: u32 = 0;
        let rc = fetch(null_mut(), &mut size);
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return None;
        }
        for _ in 0..4 {
            let words = (size as usize).div_ceil(size_of::<u32>());
            let mut buf = vec![0u32; words];
            let mut actual = (words * size_of::<u32>()) as u32;
            let rc = fetch(buf.as_mut_ptr() as *mut core::ffi::c_void, &mut actual);
            if rc == NO_ERROR {
                return Some(buf);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            size = actual.max(size.saturating_mul(2));
        }
        None
    }

    // TCP IPv4
    if let Some(buf) = unsafe {
        query_table(|ptr, sz| {
            GetExtendedTcpTable(ptr, sz, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        })
    } {
        let byte_len = buf.len() * size_of::<u32>();
        let hdr = offset_of!(MIB_TCPTABLE_OWNER_PID, table);
        if byte_len >= hdr {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
            let max_rows = (byte_len - hdr) / size_of::<MIB_TCPROW_OWNER_PID>();
            let count = (table.dwNumEntries as usize).min(max_rows);
            let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
            for row in rows {
                let port = u16::from_be(row.dwLocalPort as u16);
                if port == 0 {
                    continue;
                }
                let mut addr = [0u8; 16];
                addr[..4].copy_from_slice(&row.dwLocalAddr.to_ne_bytes());
                out.push((
                    SocketEndpointKey {
                        proto: IPPROTO_TCP,
                        is_ipv6: false,
                        local_addr: addr,
                        local_port: port,
                    },
                    row.dwOwningPid,
                ));
            }
        }
    }

    // TCP IPv6
    if let Some(buf) = unsafe {
        query_table(|ptr, sz| {
            GetExtendedTcpTable(ptr, sz, 0, AF_INET6 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        })
    } {
        let byte_len = buf.len() * size_of::<u32>();
        let hdr = offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
        if byte_len >= hdr {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
            let max_rows = (byte_len - hdr) / size_of::<MIB_TCP6ROW_OWNER_PID>();
            let count = (table.dwNumEntries as usize).min(max_rows);
            let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
            for row in rows {
                let port = u16::from_be(row.dwLocalPort as u16);
                if port == 0 {
                    continue;
                }
                out.push((
                    SocketEndpointKey {
                        proto: IPPROTO_TCP,
                        is_ipv6: true,
                        local_addr: row.ucLocalAddr,
                        local_port: port,
                    },
                    row.dwOwningPid,
                ));
            }
        }
    }

    // UDP IPv4
    if let Some(buf) = unsafe {
        query_table(|ptr, sz| {
            GetExtendedUdpTable(ptr, sz, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
        })
    } {
        let byte_len = buf.len() * size_of::<u32>();
        let hdr = offset_of!(MIB_UDPTABLE_OWNER_PID, table);
        if byte_len >= hdr {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
            let max_rows = (byte_len - hdr) / size_of::<MIB_UDPROW_OWNER_PID>();
            let count = (table.dwNumEntries as usize).min(max_rows);
            let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
            for row in rows {
                let port = u16::from_be(row.dwLocalPort as u16);
                if port == 0 {
                    continue;
                }
                let mut addr = [0u8; 16];
                addr[..4].copy_from_slice(&row.dwLocalAddr.to_ne_bytes());
                out.push((
                    SocketEndpointKey {
                        proto: IPPROTO_UDP,
                        is_ipv6: false,
                        local_addr: addr,
                        local_port: port,
                    },
                    row.dwOwningPid,
                ));
            }
        }
    }

    // UDP IPv6
    if let Some(buf) = unsafe {
        query_table(|ptr, sz| {
            GetExtendedUdpTable(ptr, sz, 0, AF_INET6 as u32, UDP_TABLE_OWNER_PID, 0)
        })
    } {
        let byte_len = buf.len() * size_of::<u32>();
        let hdr = offset_of!(MIB_UDP6TABLE_OWNER_PID, table);
        if byte_len >= hdr {
            let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
            let max_rows = (byte_len - hdr) / size_of::<MIB_UDP6ROW_OWNER_PID>();
            let count = (table.dwNumEntries as usize).min(max_rows);
            let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
            for row in rows {
                let port = u16::from_be(row.dwLocalPort as u16);
                if port == 0 {
                    continue;
                }
                out.push((
                    SocketEndpointKey {
                        proto: IPPROTO_UDP,
                        is_ipv6: true,
                        local_addr: row.ucLocalAddr,
                        local_port: port,
                    },
                    row.dwOwningPid,
                ));
            }
        }
    }

    out
}

#[cfg(not(windows))]
fn collect_os_socket_rows() -> Vec<(SocketEndpointKey, u32)> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exe_matching_case_insensitive_and_exclude_priority() {
        let mut cfg = ProcessPolicyConfig::default();
        assert!(!cfg.discord_wide_udp);
        // Even if someone puts a game into bypass_processes or discord_processes, exclude wins.
        cfg.bypass_processes.push("VGC.EXE".into());
        cfg.discord_processes.push("cs2.exe".into());

        let map = ProcessSocketMap::new(cfg);

        assert_eq!(map.classify_exe("Discord.exe"), ProcessRole::Discord);
        assert_eq!(
            map.classify_exe(r"C:\Apps\Discord\DiscordPTB.EXE"),
            ProcessRole::Discord
        );
        assert_eq!(map.classify_exe("vesktop.exe"), ProcessRole::Discord);
        assert_eq!(map.classify_exe("CHROME.EXE"), ProcessRole::Bypassed);
        assert_eq!(map.classify_exe("Telegram.exe"), ProcessRole::Bypassed);
        assert_eq!(map.classify_exe("vgc.exe"), ProcessRole::Excluded);
        assert_eq!(map.classify_exe("CS2.EXE"), ProcessRole::Excluded);
        assert_eq!(
            map.classify_exe("VALORANT-Win64-Shipping.exe"),
            ProcessRole::Excluded
        );
        assert_eq!(map.classify_exe("unknown_tool.exe"), ProcessRole::Neutral);
        assert_eq!(map.classify_exe(""), ProcessRole::Neutral);
    }

    #[test]
    fn test_wildcard_udp_fallback_and_socket_lifecycle() {
        let map = ProcessSocketMap::new(ProcessPolicyConfig::default());

        // Wildcard 0.0.0.0:54321 bound by Discord
        let role =
            map.insert_test_binding(IPPROTO_UDP, false, [0u8; 16], 54321, 1001, "Discord.exe");
        assert_eq!(role, ProcessRole::Discord);

        // Outbound packet with concrete LAN src IP falls back to wildcard binding
        assert_eq!(
            map.classify_outbound(IPPROTO_UDP, false, &[192, 168, 1, 50], 54321),
            Some(ProcessRole::Discord)
        );
        // Exact IPv4 match also works
        let mut exact_v4 = [0u8; 16];
        exact_v4[..4].copy_from_slice(&[192, 168, 1, 51]);
        map.insert_test_binding(IPPROTO_UDP, false, exact_v4, 54322, 1002, "valorant.exe");
        assert_eq!(
            map.classify_outbound(IPPROTO_UDP, false, &[192, 168, 1, 51], 54322),
            Some(ProcessRole::Excluded)
        );
        // Wrong IP on non-wildcard binding misses
        assert_eq!(
            map.classify_outbound(IPPROTO_UDP, false, &[192, 168, 1, 99], 54322),
            None
        );

        // IPv6 wildcard :: fallback
        map.insert_test_binding(IPPROTO_UDP, true, [0u8; 16], 55555, 1003, "vesktop.exe");
        let v6_src = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            map.classify_outbound(IPPROTO_UDP, true, &v6_src, 55555),
            Some(ProcessRole::Discord)
        );

        // Socket connect + close lifecycle via SocketEventData
        let mut ev_addr = [0u8; 16];
        ev_addr[..4].copy_from_slice(&[10, 0, 0, 2]);
        let ev_connect = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CONNECT,
            endpoint_id: 0xDEAD_BEEF,
            parent_endpoint_id: 0,
            pid: std::process::id(),
            is_ipv6: false,
            proto: IPPROTO_TCP,
            local_addr: ev_addr,
            remote_addr: [0u8; 16],
            local_port: 49152,
            remote_port: 443,
        };
        map.upsert_socket(&ev_connect);
        assert_eq!(
            map.classify_outbound(IPPROTO_TCP, false, &[10, 0, 0, 2], 49152),
            Some(ProcessRole::Neutral)
        );

        let ev_close = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CLOSE,
            ..ev_connect
        };
        map.upsert_socket(&ev_close);
        assert_eq!(
            map.classify_outbound(IPPROTO_TCP, false, &[10, 0, 0, 2], 49152),
            None
        );
    }

    #[test]
    fn test_seed_from_os_tables_smoke_live_socket() {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind local udp socket");
        let local_port = sock.local_addr().unwrap().port();

        let map = ProcessSocketMap::new(ProcessPolicyConfig::default());
        let seeded = map.seed_from_os_tables();
        assert!(seeded > 0, "expected live OS socket table entries");
        assert_eq!(
            map.classify_outbound(IPPROTO_UDP, false, &[127, 0, 0, 1], local_port),
            Some(ProcessRole::Neutral)
        );
    }

    #[test]
    fn test_kernel_pid4_never_overwrites_or_shadows_real_owner_and_udp_close_preserves_bind() {
        let map = ProcessSocketMap::new(ProcessPolicyConfig::default());
        let mut exact_ip = [0u8; 16];
        exact_ip[..4].copy_from_slice(&[192, 168, 1, 10]);

        // 1. Kernel PID 4 SOCKET_CONNECT on same key must not overwrite discord.exe or valorant.exe
        map.insert_test_binding(IPPROTO_TCP, false, exact_ip, 51262, 7001, "discord.exe");
        let pid4_tcp = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CONNECT,
            endpoint_id: 101,
            parent_endpoint_id: 0,
            pid: 4,
            is_ipv6: false,
            proto: IPPROTO_TCP,
            local_addr: exact_ip,
            remote_addr: [0u8; 16],
            local_port: 51262,
            remote_port: 443,
        };
        map.upsert_socket(&pid4_tcp);
        assert_eq!(
            map.classify_outbound_with_exe(IPPROTO_TCP, false, &exact_ip[..4], 51262),
            Some((ProcessRole::Discord, "discord.exe".to_string()))
        );
        assert!(!map.is_outbound_kernel_owned(IPPROTO_TCP, false, &exact_ip[..4], 51262));

        map.insert_test_binding(
            IPPROTO_TCP,
            false,
            exact_ip,
            51263,
            7002,
            "VALORANT-Win64-Shipping.exe",
        );
        map.upsert_socket(&SocketEventData {
            endpoint_id: 102,
            local_port: 51263,
            ..pid4_tcp
        });
        assert_eq!(
            map.classify_outbound_with_exe(IPPROTO_TCP, false, &exact_ip[..4], 51263),
            Some((
                ProcessRole::Excluded,
                "valorant-win64-shipping.exe".to_string()
            ))
        );

        // 2. Kernel PID 4 exact-IP entry (even inserted first!) must NOT shadow wildcard discord.exe
        let mut alt_ip = [0u8; 16];
        alt_ip[..4].copy_from_slice(&[192, 168, 1, 20]);
        map.upsert_socket(&SocketEventData {
            endpoint_id: 201,
            parent_endpoint_id: 0,
            pid: 4,
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: alt_ip,
            remote_addr: [0u8; 16],
            local_port: 52043,
            remote_port: 19300,
            event: WINDIVERT_EVENT_SOCKET_CONNECT,
        });
        map.insert_test_binding(IPPROTO_UDP, false, [0u8; 16], 52043, 7001, "discord.exe");
        assert_eq!(
            map.classify_outbound_with_exe(IPPROTO_UDP, false, &alt_ip[..4], 52043),
            Some((ProcessRole::Discord, "discord.exe".to_string()))
        );

        // 3. PID 4 SOCKET_CONNECT with parent_endpoint_id inherits real owner from parent BIND
        let ev_bind = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_BIND,
            endpoint_id: 300,
            parent_endpoint_id: 0,
            pid: std::process::id(),
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: [0u8; 16],
            remote_addr: [0u8; 16],
            local_port: 52688,
            remote_port: 0,
        };
        map.upsert_socket(&ev_bind);
        // Replace with Discord owner preserving endpoint_id 300 via wildcard close/re-bind simulation:
        let ev_bind_discord = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CLOSE,
            ..ev_bind
        };
        map.upsert_socket(&ev_bind_discord);
        assert_eq!(
            map.classify_outbound(IPPROTO_UDP, false, &exact_ip[..4], 52688),
            None
        );

        // Test parent inheritance using insert_test_binding + bind eid via real upsert_socket flow
        let mut cfg = ProcessPolicyConfig::default();
        cfg.discord_processes.push(
            std::env::current_exe()
                .ok()
                .and_then(|p| {
                    p.file_name()
                        .map(|n| normalize_exe_name(&n.to_string_lossy()))
                })
                .unwrap_or_else(|| "test.exe".to_string()),
        );
        let map2 = ProcessSocketMap::new(cfg);
        let parent_bind = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_BIND,
            endpoint_id: 400,
            parent_endpoint_id: 0,
            pid: std::process::id(),
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: [0u8; 16],
            remote_addr: [0u8; 16],
            local_port: 62098,
            remote_port: 0,
        };
        map2.upsert_socket(&parent_bind);
        let child_conn = SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CONNECT,
            endpoint_id: 401,
            parent_endpoint_id: 400,
            pid: 4,
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: exact_ip,
            remote_addr: [0u8; 16],
            local_port: 62099,
            remote_port: 19300,
        };
        map2.upsert_socket(&child_conn);
        assert_eq!(
            map2.classify_outbound(IPPROTO_UDP, false, &exact_ip[..4], 62099),
            Some(ProcessRole::Discord)
        );

        // 4. UDP SOCKET_CLOSE with remote_port != 0 must preserve wildcard bind; remote_port == 0 removes it
        map2.upsert_socket(&SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CLOSE,
            endpoint_id: 400,
            parent_endpoint_id: 0,
            pid: std::process::id(),
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: [0u8; 16],
            remote_addr: [0u8; 16],
            local_port: 62098,
            remote_port: 19300,
        });
        assert_eq!(
            map2.classify_outbound(IPPROTO_UDP, false, &exact_ip[..4], 62098),
            Some(ProcessRole::Discord)
        );
        map2.upsert_socket(&SocketEventData {
            event: WINDIVERT_EVENT_SOCKET_CLOSE,
            endpoint_id: 400,
            parent_endpoint_id: 0,
            pid: std::process::id(),
            is_ipv6: false,
            proto: IPPROTO_UDP,
            local_addr: [0u8; 16],
            remote_addr: [0u8; 16],
            local_port: 62098,
            remote_port: 0,
        });
        assert_eq!(
            map2.classify_outbound(IPPROTO_UDP, false, &exact_ip[..4], 62098),
            None
        );
    }
}
