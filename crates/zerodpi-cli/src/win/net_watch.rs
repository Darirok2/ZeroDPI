//! Live Windows network interface watcher and active adapter profile classifier.
//!
//! Uses `iphlpapi.dll` (`NotifyIpInterfaceChange` / `CancelMibChangeNotify2`, Vista+)
//! with trailing-edge debouncing so adapter transitions (Ethernet <-> Wi-Fi <-> USB tether)
//! trigger cache invalidation and profile re-evaluation immediately without spamming.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use zerodpi_core::{
    NetProfileKind, StorageConfig, classify_adapter_profile, compose_isp_profile_key,
    detect_isp_key_for_config, split_isp_profile_key,
};

const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_millis(350);

/// Resolves the composite `(asn, net_profile)` cache key using a known [`NetworkSnapshot`].
pub async fn resolve_isp_profile_key_with_snapshot(
    storage: &StorageConfig,
    override_tag: Option<&str>,
    snapshot: &NetworkSnapshot,
) -> String {
    if let Some(tag) = override_tag {
        let (base, profile_opt) = split_isp_profile_key(tag.trim());
        let profile = profile_opt.unwrap_or(snapshot.profile);
        return compose_isp_profile_key(base, profile);
    }
    let base = detect_isp_key_for_config(storage, None).await;
    compose_isp_profile_key(&base, snapshot.profile)
}

/// Detects the current active network adapter and resolves the composite `(asn, net_profile)` key.
pub async fn resolve_isp_profile_key(
    storage: &StorageConfig,
    override_tag: Option<&str>,
) -> String {
    let snapshot = detect_active_network_snapshot();
    resolve_isp_profile_key_with_snapshot(storage, override_tag, &snapshot).await
}

/// Snapshot of the currently active default-route network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkSnapshot {
    pub if_index: u32,
    pub profile: NetProfileKind,
    pub adapter_name: String,
    pub adapter_desc: String,
    pub net_key: String,
}

impl NetworkSnapshot {
    pub fn unknown() -> Self {
        Self::from_adapter(0, 0, "none".to_string(), "none".to_string())
    }

    pub fn from_adapter(
        if_index: u32,
        if_type: u32,
        adapter_name: String,
        adapter_desc: String,
    ) -> Self {
        let profile = classify_adapter_profile(if_type, &adapter_name, &adapter_desc);
        let net_key = build_net_key(if_index, profile, &adapter_name, &adapter_desc);
        Self {
            if_index,
            profile,
            adapter_name,
            adapter_desc,
            net_key,
        }
    }
}

fn sanitize_net_token(raw: &str, max_len: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "none".to_string()
    } else {
        trimmed.chars().take(max_len).collect()
    }
}

fn build_net_key(
    if_index: u32,
    profile: NetProfileKind,
    adapter_name: &str,
    adapter_desc: &str,
) -> String {
    let name_tok = sanitize_net_token(adapter_name, 32);
    let desc_tok = sanitize_net_token(adapter_desc, 32);
    format!("if{if_index}:{}:{name_tok}:{desc_tok}", profile.as_str())
}

/// Pure, unit-testable debounced snapshot diff tracker.
///
/// Coalesces rapid interface change bursts over `debounce_window` and emits a new
/// [`NetworkSnapshot`] only when `net_key` actually changes.
#[derive(Debug, Clone)]
pub struct DebouncedSnapshotTracker {
    last_emitted: NetworkSnapshot,
    debounce_window: Duration,
    last_event_at: Option<Instant>,
}

impl DebouncedSnapshotTracker {
    pub fn new(initial: NetworkSnapshot, debounce_window: Duration) -> Self {
        Self {
            last_emitted: initial,
            debounce_window,
            last_event_at: None,
        }
    }

    #[cfg(test)]
    pub fn last_emitted(&self) -> &NetworkSnapshot {
        &self.last_emitted
    }

    pub fn note_raw_event(&mut self, now: Instant) {
        self.last_event_at = Some(now);
    }

    pub fn has_pending(&self) -> bool {
        self.last_event_at.is_some()
    }

    pub fn time_until_ready(&self, now: Instant) -> Option<Duration> {
        let ev_at = self.last_event_at?;
        let ready_at = ev_at + self.debounce_window;
        Some(ready_at.saturating_duration_since(now))
    }

    pub fn evaluate_if_ready(
        &mut self,
        now: Instant,
        candidate: NetworkSnapshot,
    ) -> Option<NetworkSnapshot> {
        let ev_at = self.last_event_at?;
        if now.saturating_duration_since(ev_at) < self.debounce_window {
            return None;
        }
        self.last_event_at = None;
        self.apply_candidate(candidate)
    }

    pub fn apply_candidate(&mut self, candidate: NetworkSnapshot) -> Option<NetworkSnapshot> {
        if candidate.net_key == self.last_emitted.net_key && candidate == self.last_emitted {
            return None;
        }
        self.last_emitted = candidate.clone();
        Some(candidate)
    }
}

/// Detects the currently active network adapter snapshot using Windows IP Helper APIs.
#[cfg(windows)]
pub fn detect_active_network_snapshot() -> NetworkSnapshot {
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestInterface, GetIfTable, MIB_IFROW, MIB_IFTABLE,
    };

    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const MIB_IF_OPER_STATUS_CONNECTED: i32 = 4;
    const MIB_IF_OPER_STATUS_OPERATIONAL: i32 = 5;

    let mut best_idx: u32 = 0;
    let mut best_ok =
        unsafe { GetBestInterface(u32::from_ne_bytes([1, 1, 1, 1]), &mut best_idx) == 0 };
    if !best_ok {
        best_ok = unsafe { GetBestInterface(u32::from_ne_bytes([8, 8, 8, 8]), &mut best_idx) == 0 };
    }

    let mut tbl_size: u32 = 0;
    unsafe {
        GetIfTable(null_mut(), &mut tbl_size, 0);
    }
    if tbl_size < std::mem::size_of::<MIB_IFTABLE>() as u32 {
        return NetworkSnapshot::unknown();
    }

    let mut tbl_buf = vec![0u8; tbl_size as usize];
    let rc = unsafe { GetIfTable(tbl_buf.as_mut_ptr() as *mut MIB_IFTABLE, &mut tbl_size, 0) };
    if rc != 0 {
        return NetworkSnapshot::unknown();
    }

    let table = unsafe { &*(tbl_buf.as_ptr() as *const MIB_IFTABLE) };
    let count = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();
    let mut non_vpn_fallback: Option<NetworkSnapshot> = None;
    let mut any_up_fallback: Option<NetworkSnapshot> = None;

    for i in 0..count {
        let row: &MIB_IFROW = unsafe { &*rows_ptr.add(i) };
        if row.dwType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let is_up = row.dwOperStatus == MIB_IF_OPER_STATUS_OPERATIONAL
            || row.dwOperStatus == MIB_IF_OPER_STATUS_CONNECTED;
        if !is_up {
            continue;
        }

        let dlen = (row.dwDescrLen as usize).min(row.bDescr.len());
        let desc = String::from_utf8_lossy(&row.bDescr[..dlen])
            .trim_end_matches('\0')
            .to_string();
        let alias = interface_alias_from_index(row.dwIndex)
            .unwrap_or_else(|| wide_slice_to_string(&row.wszName));
        let snap = NetworkSnapshot::from_adapter(row.dwIndex, row.dwType, alias, desc);

        if best_ok && row.dwIndex == best_idx {
            return snap;
        }
        if non_vpn_fallback.is_none()
            && !matches!(
                snap.profile,
                NetProfileKind::VpnTunnel | NetProfileKind::Unknown
            )
        {
            non_vpn_fallback = Some(snap.clone());
        }
        if any_up_fallback.is_none() {
            any_up_fallback = Some(snap);
        }
    }

    non_vpn_fallback
        .or(any_up_fallback)
        .unwrap_or_else(NetworkSnapshot::unknown)
}

#[cfg(windows)]
fn interface_alias_from_index(if_index: u32) -> Option<String> {
    let mut luid: u64 = 0;
    let rc1 = unsafe { ffi::ConvertInterfaceIndexToLuid(if_index, &mut luid) };
    if rc1 != 0 {
        return None;
    }
    let mut buf = [0u16; 257];
    let rc2 = unsafe { ffi::ConvertInterfaceLuidToAlias(&luid, buf.as_mut_ptr(), buf.len()) };
    if rc2 != 0 {
        return None;
    }
    let alias = wide_slice_to_string(&buf);
    (!alias.trim().is_empty()).then_some(alias)
}

#[cfg(not(windows))]
pub fn detect_active_network_snapshot() -> NetworkSnapshot {
    NetworkSnapshot::unknown()
}

#[cfg(windows)]
fn wide_slice_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[cfg(windows)]
mod ffi {
    use std::ffi::c_void;

    pub const AF_UNSPEC: u16 = 0;

    #[repr(C)]
    pub struct MibIpInterfaceRowOpaque {
        _private: [u8; 0],
    }

    pub type MibIpInterfaceChangeCallback = unsafe extern "system" fn(
        caller_context: *const c_void,
        row: *const MibIpInterfaceRowOpaque,
        notification_type: i32,
    );

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        pub fn ConvertInterfaceIndexToLuid(interface_index: u32, interface_luid: *mut u64) -> u32;

        pub fn ConvertInterfaceLuidToAlias(
            interface_luid: *const u64,
            interface_alias: *mut u16,
            length: usize,
        ) -> u32;

        pub fn NotifyIpInterfaceChange(
            family: u16,
            callback: MibIpInterfaceChangeCallback,
            caller_context: *const c_void,
            initial_notification: u8,
            notification_handle: *mut *mut c_void,
        ) -> u32;

        pub fn CancelMibChangeNotify2(notification_handle: *mut c_void) -> u32;
    }
}

struct WatcherSignal {
    stopped: bool,
    pending_events: u64,
    last_event_at: Option<Instant>,
}

type SharedSignal = (Mutex<WatcherSignal>, Condvar);

#[cfg(windows)]
unsafe extern "system" fn on_ip_interface_change(
    caller_context: *const std::ffi::c_void,
    _row: *const ffi::MibIpInterfaceRowOpaque,
    _notification_type: i32,
) {
    if caller_context.is_null() {
        return;
    }
    let shared = unsafe { &*(caller_context as *const SharedSignal) };
    if let Ok(mut guard) = shared.0.lock()
        && !guard.stopped
    {
        guard.pending_events = guard.pending_events.saturating_add(1);
        guard.last_event_at = Some(Instant::now());
        shared.1.notify_all();
    }
}

/// Live OS network interface change watcher backed by `NotifyIpInterfaceChange`.
pub struct NetChangeWatcher {
    shared: Arc<SharedSignal>,
    #[cfg(windows)]
    notify_handle: *mut std::ffi::c_void,
    #[cfg(windows)]
    ctx_ptr: *const SharedSignal,
    worker: Option<JoinHandle<()>>,
}

unsafe impl Send for NetChangeWatcher {}
unsafe impl Sync for NetChangeWatcher {}

impl NetChangeWatcher {
    pub fn start<F>(on_change: F) -> std::io::Result<Self>
    where
        F: FnMut(NetworkSnapshot) + Send + 'static,
    {
        Self::start_with_debounce(DEFAULT_DEBOUNCE_WINDOW, on_change)
    }

    pub fn start_with_debounce<F>(debounce: Duration, mut on_change: F) -> std::io::Result<Self>
    where
        F: FnMut(NetworkSnapshot) + Send + 'static,
    {
        let initial = detect_active_network_snapshot();
        let shared = Arc::new((
            Mutex::new(WatcherSignal {
                stopped: false,
                pending_events: 0,
                last_event_at: None,
            }),
            Condvar::new(),
        ));

        let worker_shared = shared.clone();
        let worker = std::thread::Builder::new()
            .name("zerodpi-net-watch".to_string())
            .spawn(move || {
                let mut tracker = DebouncedSnapshotTracker::new(initial, debounce);
                let mut seen_seq = 0u64;
                loop {
                    let wait_dur = {
                        let mut guard = match worker_shared.0.lock() {
                            Ok(g) => g,
                            Err(poisoned) => poisoned.into_inner(),
                        };
                        while !guard.stopped
                            && guard.pending_events == seen_seq
                            && !tracker.has_pending()
                        {
                            guard = match worker_shared.1.wait(guard) {
                                Ok(g) => g,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                        }
                        if guard.stopped {
                            break;
                        }
                        if guard.pending_events != seen_seq {
                            seen_seq = guard.pending_events;
                            let ev_at = guard.last_event_at.unwrap_or_else(Instant::now);
                            tracker.note_raw_event(ev_at);
                        }
                        tracker.time_until_ready(Instant::now())
                    };

                    match wait_dur {
                        Some(d) if !d.is_zero() => {
                            let guard = match worker_shared.0.lock() {
                                Ok(g) => g,
                                Err(poisoned) => poisoned.into_inner(),
                            };
                            if !guard.stopped {
                                let _ = worker_shared.1.wait_timeout(guard, d);
                            }
                        }
                        Some(_) => {
                            let now = Instant::now();
                            let candidate = detect_active_network_snapshot();
                            if let Some(changed) = tracker.evaluate_if_ready(now, candidate) {
                                on_change(changed);
                            }
                        }
                        None => {}
                    }
                }
            })?;

        #[cfg(windows)]
        {
            let ctx_ptr = Arc::into_raw(shared.clone());
            let mut notify_handle: *mut std::ffi::c_void = std::ptr::null_mut();
            let status = unsafe {
                ffi::NotifyIpInterfaceChange(
                    ffi::AF_UNSPEC,
                    on_ip_interface_change,
                    ctx_ptr as *const std::ffi::c_void,
                    0,
                    &mut notify_handle,
                )
            };
            if status != 0 {
                if let Ok(mut guard) = shared.0.lock() {
                    guard.stopped = true;
                    shared.1.notify_all();
                }
                let _ = worker.join();
                unsafe {
                    drop(Arc::from_raw(ctx_ptr));
                }
                return Err(std::io::Error::from_raw_os_error(status as i32));
            }
            Ok(Self {
                shared,
                notify_handle,
                ctx_ptr,
                worker: Some(worker),
            })
        }

        #[cfg(not(windows))]
        {
            let _ = &on_change;
            Ok(Self {
                shared,
                worker: Some(worker),
            })
        }
    }
}

impl Drop for NetChangeWatcher {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.shared.0.lock() {
            guard.stopped = true;
            self.shared.1.notify_all();
        }
        #[cfg(windows)]
        {
            if !self.notify_handle.is_null() {
                unsafe {
                    let _ = ffi::CancelMibChangeNotify2(self.notify_handle);
                }
                self.notify_handle = std::ptr::null_mut();
            }
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        #[cfg(windows)]
        {
            if !self.ctx_ptr.is_null() {
                unsafe {
                    drop(Arc::from_raw(self.ctx_ptr));
                }
                self.ctx_ptr = std::ptr::null();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_active_network_snapshot_returns_valid_key() {
        let snap = detect_active_network_snapshot();
        assert!(!snap.net_key.is_empty());
        assert!(snap.net_key.starts_with(&format!("if{}:", snap.if_index)));
        assert!(snap.net_key.contains(snap.profile.as_str()));
    }

    #[test]
    fn test_debounced_snapshot_tracker_coalesces_and_detects_changes() {
        let initial = NetworkSnapshot::from_adapter(
            10,
            6,
            "Ethernet".to_string(),
            "Realtek PCIe GbE".to_string(),
        );
        let mut tracker =
            DebouncedSnapshotTracker::new(initial.clone(), Duration::from_millis(300));
        let t0 = Instant::now();

        // Identical snapshot after debounce emits nothing
        tracker.note_raw_event(t0);
        assert_eq!(
            tracker.evaluate_if_ready(t0 + Duration::from_millis(100), initial.clone()),
            None
        );
        assert_eq!(
            tracker.evaluate_if_ready(t0 + Duration::from_millis(350), initial.clone()),
            None
        );

        // Burst of raw events resets trailing-edge deadline and emits only once when changed
        let tether = NetworkSnapshot::from_adapter(
            18,
            6,
            "Ethernet 2".to_string(),
            "Remote NDIS based Internet Sharing Device".to_string(),
        );
        tracker.note_raw_event(t0 + Duration::from_millis(400));
        tracker.note_raw_event(t0 + Duration::from_millis(550));
        assert_eq!(
            tracker.evaluate_if_ready(t0 + Duration::from_millis(750), tether.clone()),
            None
        );
        let emitted = tracker.evaluate_if_ready(t0 + Duration::from_millis(900), tether.clone());
        assert_eq!(emitted.as_ref(), Some(&tether));
        assert_eq!(tracker.last_emitted(), &tether);

        // Subsequent identical check does not re-emit
        assert_eq!(tracker.apply_candidate(tether), None);
    }

    #[test]
    fn test_net_change_watcher_start_and_drop_cleanup() {
        let watcher = NetChangeWatcher::start(|_snap| {}).expect("NetChangeWatcher::start");
        std::thread::sleep(Duration::from_millis(40));
        drop(watcher);
    }
}
