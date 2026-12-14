//! Win32 `Shell_NotifyIconW` system tray status indicator with programmatic 16x16
//! Green/Yellow/Red `HICON` generation and zero-dependency native context menu.

use crate::ipc_client::{ServiceSnapshot, TrafficLightState};

pub const ZERODPI_WEBSITE_URL: &str = "https://zerodpi.space";

/// Builds 16x16 1bpp AND-mask (32 bytes) and 32bpp BGRA XOR-mask (1024 bytes) for `CreateIcon`.
pub fn build_status_icon_buffers(state: TrafficLightState) -> ([u8; 32], [u8; 1024]) {
    let (fill_b, fill_g, fill_r) = match state {
        TrafficLightState::Green => (0x5Eu8, 0xC5u8, 0x22u8),
        TrafficLightState::Yellow => (0x08u8, 0xB3u8, 0xEAu8),
        TrafficLightState::Red => (0x44u8, 0x44u8, 0xEFu8),
    };
    let (edge_b, edge_g, edge_r) = (fill_b / 2, fill_g / 2, fill_r / 2);

    let mut and_mask = [0u8; 32];
    let mut xor_bgra = [0u8; 1024];

    for y in 0..16usize {
        for x in 0..16usize {
            let dx = (x as f32) - 7.5;
            let dy = (y as f32) - 7.5;
            let dist = (dx * dx + dy * dy).sqrt();
            let px_idx = (y * 16 + x) * 4;

            if dist <= 5.3 {
                xor_bgra[px_idx] = fill_b;
                xor_bgra[px_idx + 1] = fill_g;
                xor_bgra[px_idx + 2] = fill_r;
                xor_bgra[px_idx + 3] = 0xFF;
            } else if dist <= 6.8 {
                xor_bgra[px_idx] = edge_b;
                xor_bgra[px_idx + 1] = edge_g;
                xor_bgra[px_idx + 2] = edge_r;
                xor_bgra[px_idx + 3] = 0xFF;
            } else {
                // Outside circle: transparent bit = 1 in 1bpp AND mask, black/zero in XOR mask.
                and_mask[y * 2 + (x / 8)] |= 1 << (7 - (x % 8));
            }
        }
    }

    (and_mask, xor_bgra)
}

/// Formats a concise Win32 tray tooltip (max 127 UTF-16 code units for `NOTIFYICONDATAW::szTip`).
pub fn format_tray_tooltip(snapshot: &ServiceSnapshot) -> String {
    let raw = if snapshot.running {
        let strat = snapshot.strategy_name.as_deref().unwrap_or("активен");
        format!(
            "ZeroDPI [{}]: {} (desync {})",
            snapshot.light.as_str(),
            strat,
            snapshot.packets_desynced
        )
    } else {
        "ZeroDPI [красный]: служба остановлена".to_string()
    };
    raw.chars().take(120).collect()
}

#[cfg(windows)]
mod win_impl {
    use std::ffi::{OsStr, c_void};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use anyhow::{Context, Result, bail};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;

    use super::{ZERODPI_WEBSITE_URL, build_status_icon_buffers, format_tray_tooltip};
    use crate::ipc_client::{
        IpcRequest, IpcResponse, ServiceSnapshot, TrafficLightState, query_service_snapshot,
        send_ipc_request,
    };

    type Hicon = *mut c_void;
    type Hmenu = *mut c_void;
    type Hinstance = *mut c_void;

    const WM_NULL: u32 = 0x0000;
    const WM_DESTROY: u32 = 0x0002;
    const WM_CLOSE: u32 = 0x0010;
    const WM_QUERYENDSESSION: u32 = 0x0011;
    const WM_ENDSESSION: u32 = 0x0016;
    const WM_COMMAND: u32 = 0x0111;
    const WM_CONTEXTMENU: u32 = 0x007B;
    const WM_LBUTTONDBLCLK: u32 = 0x0203;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_APP: u32 = 0x8000;
    const WM_TRAYICON: u32 = WM_APP + 1;
    const WM_TRAY_REFRESH: u32 = WM_APP + 2;

    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;
    const NIF_INFO: u32 = 0x0000_0010;
    const NIIF_INFO: u32 = 0x0000_0001;
    const NIIF_ERROR: u32 = 0x0000_0003;
    const MSGFLT_ALLOW: u32 = 1;

    const MF_STRING: u32 = 0x0000_0000;
    const MF_GRAYED: u32 = 0x0000_0001;
    const MF_SEPARATOR: u32 = 0x0000_0800;

    const TPM_LEFTALIGN: u32 = 0x0000;
    const TPM_RIGHTBUTTON: u32 = 0x0002;
    const TPM_BOTTOMALIGN: u32 = 0x0020;

    const GWLP_USERDATA: i32 = -21;
    const SW_SHOWNORMAL: i32 = 1;
    const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;

    const TRAY_ICON_ID: u32 = 1;
    const IDM_STATUS: usize = 1001;
    const IDM_RELOAD: usize = 1002;
    const IDM_OPEN_SITE: usize = 1003;
    const IDM_EXIT: usize = 1004;
    const IDM_OPEN_GUI: usize = 1005;
    const IDM_COPY_TOKEN: usize = 1006;

    const GMEM_MOVEABLE: u32 = 0x0002;
    const CF_UNICODETEXT: u32 = 13;

    type WndProc = unsafe extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    struct NotifyIconDataW {
        cb_size: u32,
        h_wnd: HWND,
        u_id: u32,
        u_flags: u32,
        u_callback_message: u32,
        h_icon: Hicon,
        sz_tip: [u16; 128],
        dw_state: u32,
        dw_state_mask: u32,
        sz_info: [u16; 256],
        u_version: u32,
        sz_info_title: [u16; 64],
        dw_info_flags: u32,
        guid_item: Guid,
        h_balloon_icon: Hicon,
    }

    #[repr(C)]
    struct WndClassExW {
        cb_size: u32,
        style: u32,
        lpfn_wnd_proc: Option<WndProc>,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: Hinstance,
        h_icon: Hicon,
        h_cursor: *mut c_void,
        hbr_background: *mut c_void,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
        h_icon_sm: Hicon,
    }

    #[repr(C)]
    struct Msg {
        hwnd: HWND,
        message: u32,
        w_param: WPARAM,
        l_param: LPARAM,
        time: u32,
        pt: POINT,
    }

    impl Default for Msg {
        fn default() -> Self {
            Self {
                hwnd: null_mut(),
                message: 0,
                w_param: 0,
                l_param: 0,
                time: 0,
                pt: POINT { x: 0, y: 0 },
            }
        }
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn CreateIcon(
            h_instance: Hinstance,
            n_width: i32,
            n_height: i32,
            c_planes: u8,
            c_bits_pixel: u8,
            lpb_and_bits: *const u8,
            lpb_xor_bits: *const u8,
        ) -> Hicon;
        fn DestroyIcon(h_icon: Hicon) -> i32;
        fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
        fn CreateWindowExW(
            dw_ex_style: u32,
            lp_class_name: *const u16,
            lp_window_name: *const u16,
            dw_style: u32,
            x: i32,
            y: i32,
            n_width: i32,
            n_height: i32,
            h_wnd_parent: HWND,
            h_menu: Hmenu,
            h_instance: Hinstance,
            lp_param: *mut c_void,
        ) -> HWND;
        fn DestroyWindow(h_wnd: HWND) -> i32;
        fn DefWindowProcW(h_wnd: HWND, msg: u32, w_param: WPARAM, l_param: LPARAM) -> LRESULT;
        fn PostQuitMessage(n_exit_code: i32);
        fn PostMessageW(h_wnd: HWND, msg: u32, w_param: WPARAM, l_param: LPARAM) -> i32;
        fn GetMessageW(
            lp_msg: *mut Msg,
            h_wnd: HWND,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const Msg) -> i32;
        fn DispatchMessageW(lp_msg: *const Msg) -> LRESULT;
        fn SetWindowLongPtrW(h_wnd: HWND, n_index: i32, dw_new_long: isize) -> isize;
        fn GetWindowLongPtrW(h_wnd: HWND, n_index: i32) -> isize;
        fn CreatePopupMenu() -> Hmenu;
        fn AppendMenuW(
            h_menu: Hmenu,
            u_flags: u32,
            u_id_new_item: usize,
            lp_new_item: *const u16,
        ) -> i32;
        fn TrackPopupMenu(
            h_menu: Hmenu,
            u_flags: u32,
            x: i32,
            y: i32,
            n_reserved: i32,
            h_wnd: HWND,
            prc_rect: *const c_void,
        ) -> i32;
        fn DestroyMenu(h_menu: Hmenu) -> i32;
        fn SetForegroundWindow(h_wnd: HWND) -> i32;
        fn GetCursorPos(lp_point: *mut POINT) -> i32;
        fn RegisterWindowMessageW(lp_string: *const u16) -> u32;
        fn OpenClipboard(h_wnd_new_owner: HWND) -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        fn CloseClipboard() -> i32;
        fn ChangeWindowMessageFilterEx(
            h_wnd: HWND,
            message: u32,
            action: u32,
            p_change_filter_struct: *mut c_void,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NotifyIconDataW) -> i32;
        fn ShellExecuteW(
            hwnd: HWND,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> Hinstance;
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn write_wide_fixed<const N: usize>(dst: &mut [u16; N], s: &str) {
        dst.fill(0);
        for (slot, ch) in dst
            .iter_mut()
            .take(N.saturating_sub(1))
            .zip(s.encode_utf16())
        {
            *slot = ch;
        }
    }

    fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> bool {
        let wide = to_wide(text);
        let byte_len = wide.len().saturating_mul(std::mem::size_of::<u16>());
        unsafe {
            if OpenClipboard(hwnd) == 0 {
                return false;
            }
            let _ = EmptyClipboard();
            let hmem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if hmem.is_null() {
                let _ = CloseClipboard();
                return false;
            }
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return false;
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            let _ = GlobalUnlock(hmem);
            if SetClipboardData(CF_UNICODETEXT, hmem).is_null() {
                let _ = GlobalFree(hmem);
                let _ = CloseClipboard();
                return false;
            }
            let _ = CloseClipboard();
            true
        }
    }

    fn launch_sibling_gui() {
        let Ok(cur) = std::env::current_exe() else {
            return;
        };
        let Some(dir) = cur.parent() else {
            return;
        };
        let gui_exe = dir.join("zerodpi-gui.exe");
        if gui_exe.is_file() {
            let _ = std::process::Command::new(&gui_exe)
                .arg("--zapret-dir")
                .arg(dir)
                .current_dir(dir)
                .spawn();
        }
    }

    struct IconGuard(Hicon);
    impl Drop for IconGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = DestroyIcon(self.0);
                }
            }
        }
    }

    fn create_status_icon(state: TrafficLightState) -> Result<IconGuard> {
        let (and_mask, xor_bgra) = build_status_icon_buffers(state);
        let icon = unsafe {
            CreateIcon(
                null_mut(),
                16,
                16,
                1,
                32,
                and_mask.as_ptr(),
                xor_bgra.as_ptr(),
            )
        };
        if icon.is_null() {
            bail!("CreateIcon failed: {}", std::io::Error::last_os_error());
        }
        Ok(IconGuard(icon))
    }

    struct TrayState {
        pipe_name: Option<String>,
        bearer_token: Option<String>,
        taskbar_created_msg: u32,
        snapshot: Arc<Mutex<ServiceSnapshot>>,
        pending_balloon: Arc<Mutex<Option<(String, bool)>>>,
        icon_green: IconGuard,
        icon_yellow: IconGuard,
        icon_red: IconGuard,
        tray_added: bool,
    }

    impl TrayState {
        fn icon_for(&self, light: TrafficLightState) -> Hicon {
            match light {
                TrafficLightState::Green => self.icon_green.0,
                TrafficLightState::Yellow => self.icon_yellow.0,
                TrafficLightState::Red => self.icon_red.0,
            }
        }

        fn build_nid(&self, hwnd: HWND, snapshot: &ServiceSnapshot) -> NotifyIconDataW {
            let mut nid = NotifyIconDataW {
                cb_size: size_of::<NotifyIconDataW>() as u32,
                h_wnd: hwnd,
                u_id: TRAY_ICON_ID,
                u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                u_callback_message: WM_TRAYICON,
                h_icon: self.icon_for(snapshot.light),
                sz_tip: [0u16; 128],
                dw_state: 0,
                dw_state_mask: 0,
                sz_info: [0u16; 256],
                u_version: 0,
                sz_info_title: [0u16; 64],
                dw_info_flags: 0,
                guid_item: Guid {
                    data1: 0,
                    data2: 0,
                    data3: 0,
                    data4: [0u8; 8],
                },
                h_balloon_icon: null_mut(),
            };
            let tip = format_tray_tooltip(snapshot);
            write_wide_fixed(&mut nid.sz_tip, &tip);
            nid
        }

        fn sync_notify_icon(&mut self, hwnd: HWND) {
            let snap = self
                .snapshot
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| ServiceSnapshot::offline(None));
            let mut nid = self.build_nid(hwnd, &snap);
            if let Ok(mut b) = self.pending_balloon.lock()
                && let Some((msg, is_err)) = b.take()
            {
                nid.u_flags |= NIF_INFO;
                write_wide_fixed(&mut nid.sz_info_title, "ZeroDPI");
                write_wide_fixed(&mut nid.sz_info, &msg);
                nid.dw_info_flags = if is_err { NIIF_ERROR } else { NIIF_INFO };
            }
            let cmd = if self.tray_added { NIM_MODIFY } else { NIM_ADD };
            let ok = unsafe { Shell_NotifyIconW(cmd, &nid) };
            if ok != 0 {
                self.tray_added = true;
            }
        }

        fn remove_notify_icon(&mut self, hwnd: HWND) {
            if !self.tray_added {
                return;
            }
            let snap = ServiceSnapshot::offline(None);
            let mut nid = self.build_nid(hwnd, &snap);
            nid.u_flags = 0;
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            self.tray_added = false;
        }
    }

    fn show_context_menu(hwnd: HWND, state: &TrayState) {
        let menu = unsafe { CreatePopupMenu() };
        if menu.is_null() {
            return;
        }

        let snap = state
            .snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| ServiceSnapshot::offline(None));

        let status_label = if snap.running {
            let strat = snap.strategy_name.as_deref().unwrap_or("активен");
            format!("Статус: {} ({strat})", snap.light.as_str())
        } else {
            "Статус: Red (служба не запущена)".to_string()
        };

        let status_w = to_wide(&status_label);
        let open_gui_w = to_wide("Открыть ZeroDPI Desktop");
        let reload_w = to_wide("Обновить списки службы");
        let copy_tok_w = to_wide("Копировать токен расширения");
        let site_w = to_wide("Открыть zerodpi.space");
        let exit_w = to_wide("Выход");

        unsafe {
            let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, IDM_STATUS, status_w.as_ptr());
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let _ = AppendMenuW(menu, MF_STRING, IDM_OPEN_GUI, open_gui_w.as_ptr());
            let _ = AppendMenuW(menu, MF_STRING, IDM_RELOAD, reload_w.as_ptr());
            if state.bearer_token.as_deref().is_some_and(|t| !t.is_empty()) {
                let _ = AppendMenuW(menu, MF_STRING, IDM_COPY_TOKEN, copy_tok_w.as_ptr());
            } else {
                let _ = AppendMenuW(
                    menu,
                    MF_STRING | MF_GRAYED,
                    IDM_COPY_TOKEN,
                    copy_tok_w.as_ptr(),
                );
            }
            let _ = AppendMenuW(menu, MF_STRING, IDM_OPEN_SITE, site_w.as_ptr());
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, null());
            let _ = AppendMenuW(menu, MF_STRING, IDM_EXIT, exit_w.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                hwnd,
                null(),
            );
            let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(menu);
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT {
        let state_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayState };
        if msg == WM_DESTROY {
            if !state_ptr.is_null() {
                let state = unsafe { &mut *state_ptr };
                state.remove_notify_icon(hwnd);
                unsafe {
                    let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                }
            }
            unsafe {
                PostQuitMessage(0);
            }
            return 0;
        }
        if msg == WM_QUERYENDSESSION {
            return 1;
        }
        if msg == WM_ENDSESSION {
            if w_param != 0 {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
            }
            return 0;
        }
        if state_ptr.is_null() {
            return unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) };
        }
        let state = unsafe { &mut *state_ptr };

        if state.taskbar_created_msg != 0 && msg == state.taskbar_created_msg {
            state.tray_added = false;
            state.sync_notify_icon(hwnd);
            return 0;
        }

        match msg {
            WM_TRAY_REFRESH => {
                state.sync_notify_icon(hwnd);
                0
            }
            WM_TRAYICON => {
                let event = (l_param as u32) & 0xFFFF;
                if event == WM_LBUTTONDBLCLK {
                    launch_sibling_gui();
                } else if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                    show_context_menu(hwnd, state);
                }
                0
            }
            WM_COMMAND => {
                let cmd_id = w_param & 0xFFFF;
                match cmd_id {
                    IDM_OPEN_GUI => {
                        launch_sibling_gui();
                    }
                    IDM_COPY_TOKEN => {
                        if let Some(ref tok) = state.bearer_token
                            && !tok.is_empty()
                        {
                            let _ = copy_text_to_clipboard(hwnd, tok);
                        }
                    }
                    IDM_RELOAD => {
                        let pipe = state.pipe_name.clone();
                        let snap_ref = Arc::clone(&state.snapshot);
                        let balloon_ref = Arc::clone(&state.pending_balloon);
                        let hwnd_raw = hwnd as isize;
                        std::thread::spawn(move || {
                            let res = send_ipc_request(
                                pipe.as_deref(),
                                &IpcRequest::ReloadLists,
                                Duration::from_secs(2),
                            );
                            let balloon = match res {
                                Ok(IpcResponse::Reloaded { generation, .. }) => (
                                    format!("Списки службы обновлены (поколение #{generation})."),
                                    false,
                                ),
                                Ok(IpcResponse::Error { message }) => {
                                    (format!("Ошибка обновления списков: {message}"), true)
                                }
                                Ok(other) => (format!("Ответ службы: {other:?}"), false),
                                Err(err) => (format!("Не удалось обновить списки: {err}"), true),
                            };
                            if let Ok(mut b) = balloon_ref.lock() {
                                *b = Some(balloon);
                            }
                            let fresh = query_service_snapshot(pipe.as_deref());
                            if let Ok(mut guard) = snap_ref.lock() {
                                *guard = fresh;
                            }
                            unsafe {
                                let _ = PostMessageW(hwnd_raw as HWND, WM_TRAY_REFRESH, 0, 0);
                            }
                        });
                    }
                    IDM_OPEN_SITE => {
                        let op = to_wide("open");
                        let url = to_wide(ZERODPI_WEBSITE_URL);
                        unsafe {
                            let _ = ShellExecuteW(
                                null_mut(),
                                op.as_ptr(),
                                url.as_ptr(),
                                null(),
                                null(),
                                SW_SHOWNORMAL,
                            );
                        }
                    }
                    IDM_EXIT => unsafe {
                        let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    },
                    _ => {}
                }
                0
            }
            WM_CLOSE => {
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, w_param, l_param) },
        }
    }

    #[derive(Clone)]
    pub struct TrayShutdownHandle {
        hwnd_raw: Arc<AtomicIsize>,
    }

    impl TrayShutdownHandle {
        pub fn new() -> Self {
            Self {
                hwnd_raw: Arc::new(AtomicIsize::new(0)),
            }
        }

        fn set_hwnd(&self, hwnd: HWND) {
            self.hwnd_raw.store(hwnd as isize, Ordering::Release);
        }

        /// Requests a non-blocking shutdown of the Win32 tray message loop via `PostMessageW(WM_CLOSE)`.
        pub fn request_close(&self) {
            let raw = self.hwnd_raw.load(Ordering::Acquire);
            if raw != 0 {
                unsafe {
                    let _ = PostMessageW(raw as HWND, WM_CLOSE, 0, 0);
                }
            }
        }
    }

    impl Default for TrayShutdownHandle {
        fn default() -> Self {
            Self::new()
        }
    }

    /// Runs the Win32 system tray event loop until `Exit` is clicked or `shutdown_handle.request_close()` is called.
    pub fn run_tray_loop(
        pipe_name: Option<String>,
        bearer_token: Option<String>,
        shutdown_handle: TrayShutdownHandle,
    ) -> Result<()> {
        let h_instance = unsafe { GetModuleHandleW(null()) } as Hinstance;
        let class_name = to_wide("ZeroDPITrayHiddenWindowClass");
        let window_title = to_wide("ZeroDPI Tray");
        let taskbar_created_w = to_wide("TaskbarCreated");
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_created_w.as_ptr()) };

        let wc = WndClassExW {
            cb_size: size_of::<WndClassExW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(tray_wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance,
            h_icon: null_mut(),
            h_cursor: null_mut(),
            hbr_background: null_mut(),
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: null_mut(),
        };

        let atom = unsafe { RegisterClassExW(&wc) };
        if atom == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(1410) {
                return Err(err).context("RegisterClassExW failed");
            }
        }

        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                window_title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                h_instance,
                null_mut(),
            )
        };
        if hwnd.is_null() {
            bail!(
                "CreateWindowExW failed: {}",
                std::io::Error::last_os_error()
            );
        }

        if taskbar_created_msg != 0 {
            unsafe {
                let _ = ChangeWindowMessageFilterEx(
                    hwnd,
                    taskbar_created_msg,
                    MSGFLT_ALLOW,
                    null_mut(),
                );
            }
        }

        shutdown_handle.set_hwnd(hwnd);

        let initial_snapshot = query_service_snapshot(pipe_name.as_deref());
        let snapshot_arc = Arc::new(Mutex::new(initial_snapshot));

        let mut tray_state = Box::new(TrayState {
            pipe_name: pipe_name.clone(),
            bearer_token,
            taskbar_created_msg,
            snapshot: Arc::clone(&snapshot_arc),
            pending_balloon: Arc::new(Mutex::new(None)),
            icon_green: create_status_icon(TrafficLightState::Green)?,
            icon_yellow: create_status_icon(TrafficLightState::Yellow)?,
            icon_red: create_status_icon(TrafficLightState::Red)?,
            tray_added: false,
        });

        let state_ptr: *mut TrayState = &mut *tray_state;
        unsafe {
            let _ = SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr as isize);
        }
        tray_state.sync_notify_icon(hwnd);

        let stop_poller = Arc::new(AtomicBool::new(false));
        let stop_poller_bg = Arc::clone(&stop_poller);
        let snap_bg = Arc::clone(&snapshot_arc);
        let hwnd_raw = hwnd as isize;
        let poller = std::thread::Builder::new()
            .name("zerodpi-tray-poller".to_string())
            .spawn(move || {
                while !stop_poller_bg.load(Ordering::Acquire) {
                    for _ in 0..30 {
                        if stop_poller_bg.load(Ordering::Acquire) {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    let fresh = query_service_snapshot(pipe_name.as_deref());
                    if let Ok(mut guard) = snap_bg.lock() {
                        *guard = fresh;
                    }
                    unsafe {
                        let _ = PostMessageW(hwnd_raw as HWND, WM_TRAY_REFRESH, 0, 0);
                    }
                }
            })
            .context("failed to spawn tray status poller thread")?;

        let mut msg = Msg::default();
        loop {
            let ret = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
            if ret <= 0 {
                break;
            }
            unsafe {
                let _ = TranslateMessage(&msg);
                let _ = DispatchMessageW(&msg);
            }
        }

        stop_poller.store(true, Ordering::Release);
        shutdown_handle.set_hwnd(null_mut());
        tray_state.remove_notify_icon(hwnd);
        let _ = poller.join();
        Ok(())
    }
}

#[cfg(windows)]
pub use win_impl::{TrayShutdownHandle, run_tray_loop};
