//! 100% Native Win32 + Direct2D + DirectWrite UI host (zero Edge, zero WebView2).

pub mod api_client;
pub mod d2d;
pub mod state;
pub mod theme;
pub mod views;
pub mod widgets;

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering};

use anyhow::Result;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows::Win32::Graphics::Gdi::{
    BLACK_BRUSH, BeginPaint, EndPaint, GetMonitorInfoW, GetStockObject, HBRUSH, InvalidateRect,
    MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow, PAINTSTRUCT,
};
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, GetDpiForWindow, SetProcessDpiAwarenessContext,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetKeyState, ReleaseCapture, SetCapture, SetFocus, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
    VK_CONTROL, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CS_DBLCLKS, CS_HREDRAW, CS_VREDRAW, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, GWLP_USERDATA, GetClientRect, GetMessageW, GetWindowLongPtrW, HCURSOR, HICON,
    IDC_ARROW, IDC_HAND, IDC_IBEAM, IMAGE_ICON, KillTimer, LR_DEFAULTSIZE, LR_LOADFROMFILE,
    LoadCursorW, LoadImageW, MINMAXINFO, MSG, PostQuitMessage, RegisterClassExW, SW_HIDE, SW_SHOW,
    SWP_NOACTIVATE, SWP_NOZORDER, SetCursor, SetTimer, SetWindowLongPtrW, SetWindowPos, ShowWindow,
    TranslateMessage, WM_CHAR, WM_CLOSE, WM_CREATE, WM_DESTROY, WM_DISPLAYCHANGE, WM_DPICHANGED,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_KILLFOCUS, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN,
    WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_PAINT, WM_SETCURSOR, WM_SETFOCUS, WM_SETICON,
    WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
};
use windows::core::PCWSTR;
use zerodpi_core::AuditLogger;

use crate::native_ui::api_client::{ApiBridge, WM_APP_API_RESULT, WM_APP_SHUTDOWN};
use crate::native_ui::d2d::D2dRenderer;
use crate::native_ui::state::{AppState, ConfirmModal};
use crate::native_ui::views::{FrameLayout, UiInteract, render_app};
use crate::native_ui::widgets::{
    ActionId, HitKind, InputId, ScrollId, TabId, ToastKind, clipboard_get_text, clipboard_set_text,
};

const WM_MOUSELEAVE_MSG: u32 = 0x02A3;

const TIMER_REFRESH: usize = 1;
const TIMER_PROBE: usize = 2;
const TIMER_CARET: usize = 3;

const ICON_BIG_U32: usize = 1;
const ICON_SMALL_U32: usize = 0;

struct ScrollDrag {
    id: ScrollId,
    start_mouse_y: f32,
    start_offset: f32,
}

struct WindowCtx {
    hwnd: HWND,
    audit: Option<Arc<AuditLogger>>,
    api: ApiBridge,
    d2d: D2dRenderer,
    state: AppState,
    ui: UiInteract,
    layout: Option<FrameLayout>,
    tracking_leave: bool,
    scroll_drag: Option<ScrollDrag>,
    caret_timer_reset: bool,
}

impl WindowCtx {
    fn dpi(&self) -> f32 {
        self.d2d.dpi()
    }

    fn px_to_dip(&self, px: i32) -> f32 {
        (px as f32) * 96.0 / self.dpi()
    }

    fn invalidate(&self) {
        unsafe {
            let _ = InvalidateRect(Some(self.hwnd), None, false);
        }
    }

    fn sync_probe_timer(&self) {
        unsafe {
            if self.state.probe.running {
                let _ = SetTimer(Some(self.hwnd), TIMER_PROBE, 900, None);
            } else {
                let _ = KillTimer(Some(self.hwnd), TIMER_PROBE);
            }
        }
    }

    fn paint(&mut self) {
        let Ok((w, h)) = self.d2d.begin_frame(self.hwnd) else {
            return;
        };
        let layout = render_app(&mut self.d2d, &mut self.state, &self.ui, w, h);
        self.layout = Some(layout);
        if let Err(err) = self.d2d.end_frame()
            && let Some(ref log) = self.audit
        {
            log.warn("gui", &format!("d2d_end_draw_err err={err:#}"));
        }
    }

    fn on_api_results(&mut self) {
        let events = self.api.drain_events();
        if events.is_empty() {
            return;
        }
        let mut fetch_status = false;
        let mut poll_probe = false;
        let mut fetch_routes = false;
        let mut fetch_tgws = false;
        let mut fetch_diag = false;
        let mut fetch_qr = false;
        let mut fetch_settings = false;
        let mut check_upd_silent = false;

        for ev in events {
            let f = self.state.apply_api_event(ev);
            fetch_status |= f.fetch_status;
            poll_probe |= f.poll_probe;
            fetch_routes |= f.fetch_routes;
            fetch_tgws |= f.fetch_tgws;
            fetch_diag |= f.fetch_diag;
            fetch_qr |= f.fetch_qr;
            fetch_settings |= f.fetch_settings;
            check_upd_silent |= f.check_updates_silent;
            if let Some(txt) = f.copy_to_clipboard {
                let _ = clipboard_set_text(self.hwnd, &txt);
            }
        }
        self.sync_probe_timer();
        if fetch_status {
            self.api.fetch_status();
        }
        if poll_probe {
            self.api.fetch_probe_status(true);
        }
        if fetch_routes {
            self.api.fetch_routes();
        }
        if fetch_tgws {
            self.api.fetch_tgws_status();
        }
        if fetch_diag {
            self.api.fetch_diag();
        }
        if fetch_qr {
            self.api.fetch_qr();
        }
        if fetch_settings {
            self.api.fetch_settings(false);
        }
        if check_upd_silent {
            self.api.check_updates(true);
        }
        self.invalidate();
    }

    fn handle_action(&mut self, action: ActionId) {
        match action {
            ActionId::OpenTab(tab) => {
                self.state.tab = tab;
                self.state.vpn_picker_open = false;
                if self.state.focused_input == Some(InputId::VpnSearch) {
                    self.state.focused_input = None;
                }
                if let Some(ms) = self.state.scrolls.get_mut(&ScrollId::Main) {
                    ms.offset = 0.0;
                }
                match tab {
                    TabId::Home => self.api.fetch_status(),
                    TabId::Probe => self.api.fetch_probe_status(false),
                    TabId::Routes => self.api.fetch_routes(),
                    TabId::Tgws => self.api.fetch_tgws_status(),
                    TabId::Diag => self.api.fetch_diag(),
                    TabId::Qr => self.api.fetch_qr(),
                    TabId::Settings => self.api.fetch_settings(false),
                }
            }
            ActionId::ServiceStart => {
                if self.state.busy.insert("service_action") {
                    self.api.service_action("start", false, false);
                }
            }
            ActionId::ServiceStop => {
                if self.state.busy.insert("service_action") {
                    self.api.service_action("stop", false, false);
                }
            }
            ActionId::ServiceReload => {
                if self.state.busy.insert("service_reload") {
                    self.api.service_reload();
                }
            }
            ActionId::RollbackPreview(from_probe) => {
                if self.state.busy.insert("service_action") {
                    self.api
                        .service_action("rollback_preview", false, from_probe);
                }
            }
            ActionId::ConfirmRollback => {
                self.state.confirm_modal = Some(ConfirmModal {
                    title: "ОТКАТ К ИСХОДНОМУ ZAPRET".to_string(),
                    body: "Удалить службу ZeroDPI и откатить изменения к исходной конфигурации zapret?"
                        .to_string(),
                    confirm_label: "Откатить zapret".to_string(),
                    action: "rollback",
                    danger: false,
                });
            }
            ActionId::ConfirmUninstall => {
                self.state.confirm_modal = Some(ConfirmModal {
                    title: "УДАЛЕНИЕ СЛУЖБЫ ZERODPI".to_string(),
                    body: "Остановить и удалить службу ZeroDPI из системы?".to_string(),
                    confirm_label: "Удалить службу".to_string(),
                    action: "uninstall",
                    danger: true,
                });
            }
            ActionId::ModalCancel => {
                self.state.confirm_modal = None;
            }
            ActionId::ModalConfirm => {
                if let Some(m) = self.state.confirm_modal.take()
                    && self.state.busy.insert("service_action")
                {
                    self.api.service_action(m.action, true, false);
                }
            }
            ActionId::SetProbeMode(full) => {
                if !self.state.probe.running {
                    self.state.probe_mode_full = full;
                }
            }
            ActionId::StartProbe => {
                self.api.start_probe(if self.state.probe_mode_full {
                    "full"
                } else {
                    "quick"
                });
            }
            ActionId::StopProbe => {
                if self.state.busy.insert("probe_stop") {
                    self.api.stop_probe();
                }
            }
            ActionId::ApplyStrategy(target_id) => {
                if !target_id.is_empty() && self.state.busy.insert("apply") {
                    self.state.applying_strategy_id = Some(target_id.clone());
                    self.api.apply_strategy(target_id);
                }
            }
            ActionId::HubFetch => {
                if self.state.busy.insert("hub_fetch") {
                    self.state.hub_output =
                        Some("Запрос топ-стратегий zerodpi.space...".to_string());
                    self.api.hub_fetch();
                }
            }
            ActionId::SetRouteLane(direct) => {
                self.state.route_lane_direct = direct;
            }
            ActionId::AddRoute => {
                let dom = self.state.route_domain_in.text.trim().to_string();
                if dom.is_empty() {
                    self.state
                        .show_toast("Введите домен, например x.com", ToastKind::Warn);
                } else if self.state.busy.insert("add_route") {
                    let lane = if self.state.route_lane_direct {
                        "direct"
                    } else {
                        "split"
                    };
                    self.api.add_route(&dom, lane);
                }
            }
            ActionId::RemoveRoute { domain, lane } => {
                if self.state.busy.insert("remove_route") {
                    self.api.remove_route(&domain, &lane);
                }
            }
            ActionId::SaveVpnKey => {
                let val = self.state.vpn_key_in.text.trim().to_string();
                if val.is_empty() {
                    self.state.show_toast(
                        "Вставьте ссылку подписки (https://...) или VPN-ключ (vless://, trojan://, hy2://, ss://, wg://)",
                        ToastKind::Warn,
                    );
                } else if self.state.busy.insert("vpn_save") {
                    self.api.save_vpn_key(&val);
                }
            }
            ActionId::ClearVpnKey => {
                if self.state.busy.insert("vpn_save") {
                    self.api.save_vpn_key("");
                }
            }
            ActionId::ToggleVpnReveal => {
                self.state.vpn_reveal_secret = !self.state.vpn_reveal_secret;
            }
            ActionId::ToggleVpnKeyEditor => {
                self.state.vpn_key_editor_open = !self.state.vpn_key_editor_open;
                if !self.state.vpn_key_editor_open
                    && self.state.focused_input == Some(InputId::VpnKey)
                {
                    self.state.focused_input = None;
                }
            }
            ActionId::OpenVpnPicker => {
                if !self.state.vpn.nodes.is_empty() {
                    self.state.vpn_picker_open = true;
                    if let Some(sc) = self.state.scrolls.get_mut(&ScrollId::VpnDropdown) {
                        sc.offset = 0.0;
                    }
                } else if self.state.vpn.is_subscription {
                    if self.state.busy.insert("vpn_refresh") {
                        self.api.refresh_vpn_sub();
                    }
                } else {
                    self.state
                        .show_toast("Сначала загрузите или обновите подписку", ToastKind::Warn);
                }
            }
            ActionId::CloseVpnPicker => {
                self.state.vpn_picker_open = false;
                if self.state.focused_input == Some(InputId::VpnSearch) {
                    self.state.focused_input = None;
                }
            }
            ActionId::SetVpnCountryFilter(key) => {
                self.state.vpn_country_filter = key;
                if let Some(sc) = self.state.scrolls.get_mut(&ScrollId::VpnDropdown) {
                    sc.offset = 0.0;
                }
            }
            ActionId::RefreshVpnSub => {
                if self.state.busy.insert("vpn_refresh") {
                    self.api.refresh_vpn_sub();
                }
            }
            ActionId::PingVpnNodes => {
                if self.state.vpn.nodes.is_empty() {
                    self.state
                        .show_toast("Сначала загрузите или обновите подписку", ToastKind::Warn);
                } else if self.state.busy.insert("vpn_ping") {
                    self.api.ping_vpn_nodes();
                }
            }
            ActionId::ToggleVpnSortByPing => {
                self.state.vpn_sort_by_ping = !self.state.vpn_sort_by_ping;
                if let Some(sc) = self.state.scrolls.get_mut(&ScrollId::VpnDropdown) {
                    sc.offset = 0.0;
                }
            }
            ActionId::SelectFastestVpnNode => {
                if let Some(best) = self
                    .state
                    .vpn
                    .nodes
                    .iter()
                    .filter(|n| n.ping_ms.is_some())
                    .min_by_key(|n| (n.ping_ms.unwrap_or(u32::MAX), n.index))
                {
                    let idx = best.index;
                    if self.state.busy.insert("vpn_select") {
                        self.api.select_vpn_node(idx);
                    }
                } else {
                    self.state
                        .show_toast("Сначала нажмите «Пинг»", ToastKind::Warn);
                }
            }
            ActionId::SelectVpnNode(idx) => {
                if self.state.busy.insert("vpn_select") {
                    self.api.select_vpn_node(idx);
                }
            }
            ActionId::ExportSingbox => {
                if self.state.busy.insert("export_singbox") {
                    self.api.export_singbox();
                }
            }
            ActionId::CopySingbox => {
                if let Some(ref s) = self.state.singbox_output
                    && clipboard_set_text(self.hwnd, s)
                {
                    self.state
                        .show_toast("JSON скопирован в буфер", ToastKind::Ok);
                }
            }
            ActionId::ConnectTg => {
                if self.state.busy.insert("tgws_connect") {
                    self.api.open_telegram();
                }
            }
            ActionId::CopyTgMtproto => {
                let link = self.state.tgws.mtproto_link.clone();
                if !link.is_empty() && clipboard_set_text(self.hwnd, &link) {
                    self.state.show_toast("Скопировано", ToastKind::Ok);
                }
            }
            ActionId::CopyTgSocks => {
                let link = if self.state.tgws.socks_link.is_empty() {
                    "tg://socks?server=127.0.0.1&port=14443".to_string()
                } else {
                    self.state.tgws.socks_link.clone()
                };
                if clipboard_set_text(self.hwnd, &link) {
                    self.state.show_toast("Скопировано", ToastKind::Ok);
                }
            }
            ActionId::ToggleTgws => {
                if !self.state.tgws.external && self.state.busy.insert("tgws_toggle") {
                    self.api.toggle_tgws(self.state.tgws.listening);
                }
            }
            ActionId::ProbeTgDcs => {
                if self.state.busy.insert("tgws_probe") {
                    self.api.probe_tg_dcs();
                }
            }
            ActionId::SaveTgRelay => {
                if self.state.busy.insert("tgws_relay") {
                    let val = self.state.tg_relay_in.text.trim().to_string();
                    self.api.save_tg_relay(&val);
                }
            }
            ActionId::ToggleTrace => {
                if self.state.busy.insert("trace_toggle") {
                    self.api.toggle_trace(!self.state.trace.enabled);
                }
            }
            ActionId::ExportDiag => {
                if self.state.busy.insert("diag_export") {
                    self.api.export_diag();
                }
            }
            ActionId::OpenLogsDir => {
                if self.state.busy.insert("open_logs") {
                    let fname = self.state.diag_export.as_ref().map(|d| d.filename.as_str());
                    self.api.open_logs_dir(fname);
                }
            }
            ActionId::RevealExportedDiag => {
                if let Some(ref exp) = self.state.diag_export {
                    open_explorer_select(&exp.saved_path);
                    self.state
                        .show_toast(format!("Показан файл: {}", exp.filename), ToastKind::Ok);
                }
            }
            ActionId::RunDiag => {
                if self.state.busy.insert("diag_run") {
                    self.state.diag_doctor_output = Some("Запуск zerodpi doctor...".to_string());
                    self.api.run_doctor();
                }
            }
            ActionId::RefreshDiagLogs => {
                self.api.fetch_diag();
            }
            ActionId::CopyDiagLogs => {
                let text = if let Some(ref d) = self.state.diag_doctor_output {
                    d.clone()
                } else {
                    self.state.diag_logs.lines.join("\n")
                };
                if clipboard_set_text(self.hwnd, &text) {
                    self.state.show_toast("Журнал скопирован", ToastKind::Ok);
                }
            }
            ActionId::CopyQrCode => {
                if !self.state.qr.code.is_empty()
                    && clipboard_set_text(self.hwnd, &self.state.qr.code)
                {
                    self.state.show_toast("Скопировано", ToastKind::Ok);
                }
            }
            ActionId::ReloadQr => {
                self.api.fetch_qr();
            }
            ActionId::ToggleSetting { key, value } => {
                self.api.set_setting(key, value);
            }
            ActionId::CopyTrayToken => {
                if self.state.busy.insert("tray_token") {
                    self.api.copy_tray_token();
                }
            }
            ActionId::ToggleExtGuide => {
                self.state.ext_guide_open = !self.state.ext_guide_open;
            }
            ActionId::CheckUpdates => {
                if self.state.busy.insert("check_updates") {
                    self.state.update_output = Some("Проверка...".to_string());
                    self.api.check_updates(false);
                }
            }
        }
        self.invalidate();
    }

    fn on_mouse_move(&mut self, x_dip: f32, y_dip: f32) {
        if !self.tracking_leave {
            let mut tme = TRACKMOUSEEVENT {
                cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                dwFlags: TME_LEAVE,
                hwndTrack: self.hwnd,
                dwHoverTime: 0,
            };
            unsafe {
                let _ = TrackMouseEvent(&mut tme);
            }
            self.tracking_leave = true;
        }

        if let Some(ref drag) = self.scroll_drag {
            if let Some(track) = self
                .layout
                .as_ref()
                .and_then(|l| l.scroll_tracks.get(&drag.id).copied())
                && let Some(sc) = self.state.scrolls.get_mut(&drag.id)
                && let Some(thumb) = sc.thumb_rect(track)
            {
                let travel = (track.h - thumb.h).max(1.0);
                let dy = y_dip - drag.start_mouse_y;
                sc.offset = drag.start_offset + (dy / travel) * sc.max_offset();
                sc.clamp();
                if drag.id == ScrollId::ProbeLog {
                    self.state.probe_log_autoscroll = (sc.max_offset() - sc.offset).abs() < 4.0;
                }
                self.invalidate();
            }
            return;
        }

        let new_hover = self
            .layout
            .as_ref()
            .and_then(|l| l.hit_test(x_dip, y_dip))
            .map(|h| h.kind.clone());
        if new_hover != self.ui.hover_hit {
            self.ui.hover_hit = new_hover;
            self.invalidate();
        }
    }

    fn on_lbutton_down(&mut self, x_dip: f32, y_dip: f32) {
        unsafe {
            let _ = SetFocus(Some(self.hwnd));
        }
        let hit = self
            .layout
            .as_ref()
            .and_then(|l| l.hit_test(x_dip, y_dip).cloned());
        match hit.as_ref().map(|h| &h.kind) {
            Some(HitKind::ScrollbarThumb(id)) => {
                let off = self.state.scrolls.get(id).map_or(0.0, |s| s.offset);
                self.scroll_drag = Some(ScrollDrag {
                    id: *id,
                    start_mouse_y: y_dip,
                    start_offset: off,
                });
                self.ui.pressed_hit = Some(HitKind::ScrollbarThumb(*id));
                unsafe {
                    let _ = SetCapture(self.hwnd);
                }
                self.invalidate();
                return;
            }
            Some(HitKind::Input(id)) => {
                let id = *id;
                let prev = self.state.focused_input;
                self.state.focused_input = Some(id);
                self.state.caret_visible = true;
                self.caret_timer_reset = true;
                if let Some(rect) = self
                    .layout
                    .as_ref()
                    .and_then(|l| l.input_rects.get(&id).copied())
                {
                    let shift = is_key_down(VK_SHIFT.0 as i32);
                    let pos = {
                        let inp = self.state.input(id);
                        self.d2d.hit_test_input_char_idx(inp, rect, x_dip)
                    };
                    if prev != Some(id) && self.state.input(id).char_len() > 0 && !shift {
                        // First focus click places caret cleanly without weird accidental jump
                    }
                    self.state.input_mut(id).set_cursor(pos, shift);
                }
                self.invalidate();
                return;
            }
            Some(HitKind::Action(act)) => {
                let kind = HitKind::Action(act.clone());
                self.state.focused_input = None;
                self.ui.pressed_hit = Some(kind);
                unsafe {
                    let _ = SetCapture(self.hwnd);
                }
                self.invalidate();
                return;
            }
            _ => {
                self.state.focused_input = None;
            }
        }
        self.invalidate();
    }

    fn on_lbutton_up(&mut self, x_dip: f32, y_dip: f32) {
        if self.scroll_drag.is_some() {
            self.scroll_drag = None;
            self.ui.pressed_hit = None;
            unsafe {
                let _ = ReleaseCapture();
            }
            self.invalidate();
            return;
        }
        let pressed = self.ui.pressed_hit.take();
        unsafe {
            let _ = ReleaseCapture();
        }
        if let Some(HitKind::Action(pressed_act)) = pressed
            && let Some(hit) = self
                .layout
                .as_ref()
                .and_then(|l| l.hit_test(x_dip, y_dip).cloned())
            && hit.kind == HitKind::Action(pressed_act.clone())
        {
            self.handle_action(pressed_act);
            return;
        }
        self.invalidate();
    }

    fn on_mouse_wheel(&mut self, x_dip: f32, y_dip: f32, delta_notches: f32) {
        let step = -delta_notches * 46.0;
        let targets = self
            .layout
            .as_ref()
            .map(|l| l.hover_scroll_target(x_dip, y_dip))
            .unwrap_or_default();
        for id in targets {
            if self.state.vpn_picker_open && id != ScrollId::VpnDropdown {
                continue;
            }
            if let Some(sc) = self.state.scrolls.get_mut(&id)
                && sc.is_scrollable()
                && sc.on_wheel(step)
            {
                if id == ScrollId::ProbeLog {
                    self.state.probe_log_autoscroll = (sc.max_offset() - sc.offset).abs() < 4.0;
                }
                self.invalidate();
                return;
            }
        }
    }

    fn on_key_down(&mut self, vk: u32) {
        let ctrl = is_key_down(VK_CONTROL.0 as i32);
        let shift = is_key_down(VK_SHIFT.0 as i32);

        if vk == 0x1B {
            // VK_ESCAPE
            if self.state.confirm_modal.is_some() {
                self.state.confirm_modal = None;
            } else if self.state.vpn_picker_open {
                self.state.vpn_picker_open = false;
                if self.state.focused_input == Some(InputId::VpnSearch) {
                    self.state.focused_input = None;
                }
            } else {
                self.state.focused_input = None;
            }
            self.invalidate();
            return;
        }

        if vk == 0x0D && self.state.confirm_modal.is_some() {
            self.handle_action(ActionId::ModalConfirm);
            return;
        }

        let Some(id) = self.state.focused_input else {
            return;
        };

        self.state.caret_visible = true;
        match vk {
            0x25 => self.state.input_mut(id).move_left(shift), // VK_LEFT
            0x27 => self.state.input_mut(id).move_right(shift), // VK_RIGHT
            0x24 => self.state.input_mut(id).move_home(shift), // VK_HOME
            0x23 => self.state.input_mut(id).move_end(shift),  // VK_END
            0x08 => self.state.input_mut(id).backspace(),      // VK_BACK
            0x2E => self.state.input_mut(id).delete(),         // VK_DELETE
            0x41 if ctrl => self.state.input_mut(id).select_all(), // Ctrl+A
            0x43 if ctrl => {
                // Ctrl+C
                if !self.state.input(id).masked
                    && let Some(sel) = self.state.input(id).selected_text()
                {
                    let _ = clipboard_set_text(self.hwnd, &sel);
                }
            }
            0x58 if ctrl => {
                // Ctrl+X
                if !self.state.input(id).masked
                    && let Some(sel) = self.state.input(id).selected_text()
                    && clipboard_set_text(self.hwnd, &sel)
                {
                    self.state.input_mut(id).delete_selection();
                }
            }
            0x56 if ctrl => {
                // Ctrl+V
                if let Some(clip) = clipboard_get_text(self.hwnd) {
                    self.state.input_mut(id).insert_str(&clip);
                }
            }
            0x0D => {
                // Enter
                match id {
                    InputId::RouteDomain => self.handle_action(ActionId::AddRoute),
                    InputId::VpnKey => self.handle_action(ActionId::SaveVpnKey),
                    InputId::VpnSearch => {
                        self.state.focused_input = None;
                        self.invalidate();
                    }
                    InputId::TgRelay => self.handle_action(ActionId::SaveTgRelay),
                }
                return;
            }
            _ => return,
        }
        self.invalidate();
    }

    fn on_char(&mut self, code_unit: u16) {
        if code_unit < 0x20 || is_key_down(VK_CONTROL.0 as i32) {
            return;
        }
        let Some(id) = self.state.focused_input else {
            return;
        };
        if let Some(ch) = char::from_u32(code_unit as u32) {
            let mut buf = [0u8; 4];
            let s = ch.encode_utf8(&mut buf);
            self.state.input_mut(id).insert_str(s);
            self.state.caret_visible = true;
            self.invalidate();
        }
    }

    fn apply_cursor(&self, x_dip: f32, y_dip: f32) -> bool {
        let Some(ref l) = self.layout else {
            return false;
        };
        let Some(hit) = l.hit_test(x_dip, y_dip) else {
            return false;
        };
        let cursor_id = if hit.cursor_hand {
            IDC_HAND
        } else if hit.cursor_ibeam {
            IDC_IBEAM
        } else {
            IDC_ARROW
        };
        unsafe {
            if let Ok(cur) = LoadCursorW(None, cursor_id) {
                let _ = SetCursor(Some(cur));
            }
        }
        true
    }
}

pub fn run_native_win32_gui(
    port: u16,
    auth_token: &str,
    zapret_dir: &Path,
    rt_handle: tokio::runtime::Handle,
    audit: Option<Arc<AuditLogger>>,
    hwnd_slot: Arc<AtomicIsize>,
) -> Result<i32> {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    let hinstance = unsafe { GetModuleHandleW(None)? };
    let class_w = wide_z("ZeroDPI_NativeDeck_Wnd");
    let bg_brush = unsafe { HBRUSH(GetStockObject(BLACK_BRUSH).0) };
    let default_cursor = unsafe { LoadCursorW(None, IDC_ARROW).unwrap_or(HCURSOR::default()) };

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW | CS_DBLCLKS,
        lpfnWndProc: Some(wnd_proc),
        hInstance: hinstance.into(),
        hCursor: default_cursor,
        hbrBackground: bg_brush,
        lpszClassName: PCWSTR(class_w.as_ptr()),
        ..Default::default()
    };
    unsafe {
        RegisterClassExW(&wc);
    }

    let title_w = wide_z("ZeroDPI");
    let init_w = 1280;
    let init_h = 840;
    let hwnd = unsafe {
        CreateWindowExW(
            Default::default(),
            PCWSTR(class_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            120,
            80,
            init_w,
            init_h,
            None,
            None,
            Some(hinstance.into()),
            None,
        )?
    };

    // Size window to DPI-scaled 1280x840 clamped & centered within monitor work area, and apply dark DWM frame
    let dpi = unsafe {
        let d = GetDpiForWindow(hwnd);
        if d == 0 { 96.0 } else { d as f32 }
    };
    let desired_w = (1280.0 * dpi / 96.0).round() as i32;
    let desired_h = (840.0 * dpi / 96.0).round() as i32;
    let (win_x, win_y, scaled_w, scaled_h) = unsafe {
        let hmon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if GetMonitorInfoW(hmon, &mut mi).as_bool() {
            let work = mi.rcWork;
            let work_w = (work.right - work.left).max(640);
            let work_h = (work.bottom - work.top).max(480);
            let w = desired_w.min((work_w - 24).max(640));
            let h = desired_h.min((work_h - 24).max(480));
            let x = work.left + ((work_w - w) / 2).max(0);
            let y = work.top + ((work_h - h) / 2).max(0);
            (x, y, w, h)
        } else {
            (120, 80, desired_w, desired_h)
        }
    };
    unsafe {
        let _ = SetWindowPos(
            hwnd,
            None,
            win_x,
            win_y,
            scaled_w,
            scaled_h,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
    apply_dark_dwm_attributes(hwnd);
    apply_window_icon(hwnd, zapret_dir);

    let d2d = D2dRenderer::new(dpi)?;
    let api = ApiBridge::new(port, auth_token.to_string(), hwnd.0 as isize, rt_handle);

    let mut ctx = Box::new(WindowCtx {
        hwnd,
        audit: audit.clone(),
        api: api.clone(),
        d2d,
        state: AppState::default(),
        ui: UiInteract::default(),
        layout: None,
        tracking_leave: false,
        scroll_drag: None,
        caret_timer_reset: false,
    });

    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&mut *ctx as *mut WindowCtx) as isize);
    }
    hwnd_slot.store(hwnd.0 as isize, Ordering::SeqCst);

    // Initial data bootstrap + timers
    api.fetch_status();
    api.fetch_tgws_status();
    api.fetch_probe_status(false);
    api.fetch_settings(true);
    unsafe {
        let _ = SetTimer(Some(hwnd), TIMER_REFRESH, 3500, None);
        let _ = SetTimer(Some(hwnd), TIMER_CARET, 500, None);
    }

    if let Some(ref log) = audit {
        log.info(
            "gui",
            &format!("native_d2d_window_opened port={port} dpi={}", dpi as u32),
        );
    }
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
    }

    let mut msg = MSG::default();
    let exit_code = unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        msg.wParam.0 as i32
    };

    hwnd_slot.store(0, Ordering::SeqCst);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
    }
    drop(ctx);
    unsafe {
        CoUninitialize();
    }
    Ok(exit_code)
}

unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut WindowCtx;
    if ptr.is_null() {
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }
    let ctx = unsafe { &mut *ptr };

    match msg {
        WM_CREATE => LRESULT(0),
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            unsafe {
                BeginPaint(hwnd, &mut ps);
            }
            ctx.paint();
            unsafe {
                let _ = EndPaint(hwnd, &ps);
            }
            LRESULT(0)
        }
        WM_SIZE => {
            let mut cr = RECT::default();
            unsafe {
                let _ = GetClientRect(hwnd, &mut cr);
            }
            let w = (cr.right - cr.left).max(1) as u32;
            let h = (cr.bottom - cr.top).max(1) as u32;
            ctx.d2d.resize(w, h);
            ctx.invalidate();
            LRESULT(0)
        }
        WM_DPICHANGED => {
            let new_dpi = ((wparam.0 & 0xFFFF) as f32).max(96.0);
            ctx.d2d.set_dpi(new_dpi);
            if lparam.0 != 0 {
                let suggested = unsafe { &*(lparam.0 as *const RECT) };
                unsafe {
                    let _ = SetWindowPos(
                        hwnd,
                        None,
                        suggested.left,
                        suggested.top,
                        suggested.right - suggested.left,
                        suggested.bottom - suggested.top,
                        SWP_NOZORDER | SWP_NOACTIVATE,
                    );
                }
            }
            ctx.invalidate();
            LRESULT(0)
        }
        WM_DISPLAYCHANGE => {
            ctx.d2d.discard_target();
            ctx.invalidate();
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            if lparam.0 != 0 {
                let mmi = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
                let scale = ctx.dpi() / 96.0;
                mmi.ptMinTrackSize.x = (920.0 * scale).round() as i32;
                mmi.ptMinTrackSize.y = (620.0 * scale).round() as i32;
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let (px, py) = lparam_xy(lparam);
            let x = ctx.px_to_dip(px);
            let y = ctx.px_to_dip(py);
            ctx.on_mouse_move(x, y);
            LRESULT(0)
        }
        WM_MOUSELEAVE_MSG => {
            ctx.tracking_leave = false;
            if ctx.ui.hover_hit.take().is_some() {
                ctx.invalidate();
            }
            LRESULT(0)
        }
        WM_SETCURSOR => {
            let hit_test = (lparam.0 & 0xFFFF) as u32;
            if hit_test == 1 {
                // HTCLIENT
                let mut pt = windows::Win32::Foundation::POINT::default();
                unsafe {
                    let _ = windows::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut pt);
                    let _ = windows::Win32::Graphics::Gdi::ScreenToClient(hwnd, &mut pt);
                }
                let x = ctx.px_to_dip(pt.x);
                let y = ctx.px_to_dip(pt.y);
                if ctx.apply_cursor(x, y) {
                    return LRESULT(1);
                }
            }
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_LBUTTONDOWN => {
            let (px, py) = lparam_xy(lparam);
            let x = ctx.px_to_dip(px);
            let y = ctx.px_to_dip(py);
            ctx.on_lbutton_down(x, y);
            LRESULT(0)
        }
        WM_LBUTTONDBLCLK => {
            if let Some(id) = ctx.state.focused_input {
                ctx.state.input_mut(id).select_all();
                ctx.invalidate();
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let (px, py) = lparam_xy(lparam);
            let x = ctx.px_to_dip(px);
            let y = ctx.px_to_dip(py);
            ctx.on_lbutton_up(x, y);
            LRESULT(0)
        }
        WM_MOUSEWHEEL => {
            let delta = ((wparam.0 >> 16) as i16) as f32 / 120.0;
            let (sx, sy) = lparam_xy(lparam);
            let mut pt = windows::Win32::Foundation::POINT { x: sx, y: sy };
            unsafe {
                let _ = windows::Win32::Graphics::Gdi::ScreenToClient(hwnd, &mut pt);
            }
            let x = ctx.px_to_dip(pt.x);
            let y = ctx.px_to_dip(pt.y);
            ctx.on_mouse_wheel(x, y, delta);
            LRESULT(0)
        }
        WM_KEYDOWN => {
            ctx.on_key_down(wparam.0 as u32);
            LRESULT(0)
        }
        WM_CHAR => {
            ctx.on_char(wparam.0 as u16);
            LRESULT(0)
        }
        WM_SETFOCUS => {
            ctx.api.fetch_status();
            ctx.api.fetch_tgws_status();
            ctx.invalidate();
            LRESULT(0)
        }
        WM_KILLFOCUS => {
            ctx.state.focused_input = None;
            ctx.scroll_drag = None;
            ctx.ui.pressed_hit = None;
            ctx.invalidate();
            LRESULT(0)
        }
        WM_TIMER => {
            match wparam.0 {
                TIMER_REFRESH => {
                    ctx.api.fetch_status();
                    ctx.api.fetch_tgws_status();
                    if ctx.state.tab == TabId::Diag {
                        ctx.api.fetch_diag();
                    }
                }
                TIMER_PROBE => {
                    if ctx.state.probe.running {
                        ctx.api.fetch_probe_status(false);
                    } else {
                        ctx.sync_probe_timer();
                    }
                }
                TIMER_CARET => {
                    let mut dirty = ctx.state.expire_toast_if_needed();
                    if ctx.state.focused_input.is_some() {
                        if ctx.caret_timer_reset {
                            ctx.caret_timer_reset = false;
                            ctx.state.caret_visible = true;
                        } else {
                            ctx.state.caret_visible = !ctx.state.caret_visible;
                        }
                        dirty = true;
                    }
                    if dirty {
                        ctx.invalidate();
                    }
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_APP_API_RESULT => {
            ctx.on_api_results();
            LRESULT(0)
        }
        WM_CLOSE | WM_APP_SHUTDOWN => {
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
                let _ = KillTimer(Some(hwnd), TIMER_REFRESH);
                let _ = KillTimer(Some(hwnd), TIMER_PROBE);
                let _ = KillTimer(Some(hwnd), TIMER_CARET);
                let _ = DestroyWindow(hwnd);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn lparam_xy(lparam: LPARAM) -> (i32, i32) {
    let x = ((lparam.0 & 0xFFFF) as u16) as i16 as i32;
    let y = (((lparam.0 >> 16) & 0xFFFF) as u16) as i16 as i32;
    (x, y)
}

fn is_key_down(vk: i32) -> bool {
    unsafe { (GetKeyState(vk) as u16 & 0x8000) != 0 }
}

fn wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn apply_dark_dwm_attributes(hwnd: HWND) {
    const DWMWA_USE_IMMERSIVE_DARK_MODE_VAL: u32 = 20;
    const DWMWA_BORDER_COLOR_VAL: u32 = 34;
    const DWMWA_CAPTION_COLOR_VAL: u32 = 35;

    let dark: i32 = 1;
    let caption: u32 = 0x0017_0F0B; // #0B0F17
    let border: u32 = 0x0047_3125; // #253147

    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            windows::Win32::Graphics::Dwm::DWMWINDOWATTRIBUTE(
                DWMWA_USE_IMMERSIVE_DARK_MODE_VAL as i32,
            ),
            (&raw const dark).cast::<c_void>(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            windows::Win32::Graphics::Dwm::DWMWINDOWATTRIBUTE(DWMWA_CAPTION_COLOR_VAL as i32),
            (&raw const caption).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            windows::Win32::Graphics::Dwm::DWMWINDOWATTRIBUTE(DWMWA_BORDER_COLOR_VAL as i32),
            (&raw const border).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
    }
}

fn apply_window_icon(hwnd: HWND, zapret_dir: &Path) {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("zerodpi.ico"));
    }
    candidates.push(zapret_dir.join("zerodpi.ico"));
    if let Ok(la) = std::env::var("LOCALAPPDATA")
        && !la.trim().is_empty()
    {
        let root = PathBuf::from(la.trim()).join("ZeroDPI");
        let _ = std::fs::create_dir_all(&root);
        let fallback = root.join("zerodpi.ico");
        if !fallback.is_file() {
            let _ = std::fs::write(&fallback, crate::ui::FAVICON_ICO);
        }
        candidates.push(fallback);
    }
    for path in candidates {
        if !path.is_file() {
            continue;
        }
        let wpath: Vec<u16> = OsStr::new(&path)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let hicon = unsafe {
            LoadImageW(
                None,
                PCWSTR(wpath.as_ptr()),
                IMAGE_ICON,
                0,
                0,
                LR_LOADFROMFILE | LR_DEFAULTSIZE,
            )
        };
        if let Ok(handle) = hicon
            && !handle.is_invalid()
        {
            let ico = HICON(handle.0);
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_BIG_U32)),
                    Some(LPARAM(ico.0 as isize)),
                );
                let _ = windows::Win32::UI::WindowsAndMessaging::SendMessageW(
                    hwnd,
                    WM_SETICON,
                    Some(WPARAM(ICON_SMALL_U32)),
                    Some(LPARAM(ico.0 as isize)),
                );
            }
            break;
        }
    }
}

fn open_explorer_select(path: &str) {
    let _ = std::process::Command::new("explorer.exe")
        .arg(format!("/select,{path}"))
        .spawn();
}
