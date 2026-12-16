//! Geometry, UI hit targets, text input buffer, scrollbars, and Win32 clipboard helpers.

use windows::Win32::Foundation::{HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Self {
        Self { x, y, w, h }
    }

    pub fn right(self) -> f32 {
        self.x + self.w
    }

    pub fn bottom(self) -> f32 {
        self.y + self.h
    }

    pub fn contains(self, px: f32, py: f32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    pub fn inset(self, dx: f32, dy: f32) -> Self {
        Self {
            x: self.x + dx,
            y: self.y + dy,
            w: (self.w - 2.0 * dx).max(0.0),
            h: (self.h - 2.0 * dy).max(0.0),
        }
    }

    pub fn intersect(self, other: Self) -> Self {
        let x0 = self.x.max(other.x);
        let y0 = self.y.max(other.y);
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        Self::new(x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TabId {
    Home,
    Probe,
    Routes,
    Tgws,
    Diag,
    Qr,
    Settings,
}

impl TabId {
    pub const ALL: [TabId; 7] = [
        TabId::Home,
        TabId::Probe,
        TabId::Routes,
        TabId::Tgws,
        TabId::Diag,
        TabId::Qr,
        TabId::Settings,
    ];

    pub fn idx_prefix(self) -> Option<&'static str> {
        match self {
            TabId::Home => Some("01"),
            TabId::Probe => Some("02"),
            TabId::Routes => Some("03"),
            TabId::Tgws => Some("04"),
            TabId::Diag => Some("05"),
            TabId::Qr => Some("06"),
            TabId::Settings => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            TabId::Home => "ПУЛЬТ",
            TabId::Probe => "ПОДБОР",
            TabId::Routes => "МАРШРУТЫ",
            TabId::Tgws => "TG-WS",
            TabId::Diag => "ДИАГНОСТИКА",
            TabId::Qr => "QR",
            TabId::Settings => "⚙ НАСТРОЙКИ",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InputId {
    RouteDomain,
    VpnKey,
    VpnSearch,
    TgRelay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScrollId {
    Main,
    ProbeLog,
    ProbeMatrix,
    RoutesList,
    SingboxOut,
    DiagLog,
    HubOut,
    RollbackOut,
    VpnDropdown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonStyle {
    Default,
    Cta,
    Stop,
    Cyan,
    Warn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChipKind {
    Ok,
    Cyan,
    Blue,
    Amber,
    Bad,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccentBar {
    None,
    Ok,
    Cyan,
    Bad,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Ok,
    Warn,
    Err,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionId {
    OpenTab(TabId),
    ServiceStart,
    ServiceStop,
    ServiceReload,
    RollbackPreview(bool), // true = from probe tab, false = from settings tab
    ConfirmRollback,
    ConfirmUninstall,
    ModalConfirm,
    ModalCancel,
    SetProbeMode(bool), // false = quick, true = full
    StartProbe,
    StopProbe,
    ApplyStrategy(String),
    HubFetch,
    SetRouteLane(bool), // false = split, true = direct
    AddRoute,
    RemoveRoute { domain: String, lane: String },
    SaveVpnKey,
    ClearVpnKey,
    ToggleVpnReveal,
    ToggleVpnKeyEditor,
    OpenVpnPicker,
    CloseVpnPicker,
    SetVpnCountryFilter(String),
    RefreshVpnSub,
    PingVpnNodes,
    ToggleVpnSortByPing,
    SelectFastestVpnNode,
    SelectVpnNode(usize),
    ExportSingbox,
    CopySingbox,
    ConnectTg,
    CopyTgMtproto,
    CopyTgSocks,
    ToggleTgws,
    ProbeTgDcs,
    SaveTgRelay,
    ToggleTrace,
    ExportDiag,
    OpenLogsDir,
    RevealExportedDiag,
    RunDiag,
    RefreshDiagLogs,
    CopyDiagLogs,
    CopyQrCode,
    ReloadQr,
    ToggleSetting { key: &'static str, value: bool },
    CopyTrayToken,
    ToggleExtGuide,
    CheckUpdates,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HitKind {
    Action(ActionId),
    Input(InputId),
    ScrollArea(ScrollId),
    ScrollbarThumb(ScrollId),
    ModalScrim,
}

#[derive(Debug, Clone)]
pub struct HitRegion {
    pub rect: Rect,
    pub kind: HitKind,
    pub cursor_hand: bool,
    pub cursor_ibeam: bool,
    pub clip: Option<Rect>,
}

impl HitRegion {
    pub fn contains_clipped(&self, x: f32, y: f32) -> bool {
        if !self.rect.contains(x, y) {
            return false;
        }
        match self.clip {
            Some(c) => c.contains(x, y),
            None => true,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ScrollState {
    pub offset: f32,
    pub content_h: f32,
    pub view_h: f32,
}

impl ScrollState {
    pub fn max_offset(&self) -> f32 {
        (self.content_h - self.view_h).max(0.0)
    }

    pub fn clamp(&mut self) {
        let max_off = self.max_offset();
        if self.offset < 0.0 || !self.offset.is_finite() {
            self.offset = 0.0;
        } else if self.offset > max_off {
            self.offset = max_off;
        }
    }

    pub fn on_wheel(&mut self, delta_px: f32) -> bool {
        let prev = self.offset;
        self.offset += delta_px;
        self.clamp();
        (self.offset - prev).abs() > 0.25
    }

    pub fn scroll_to_bottom(&mut self) {
        self.offset = self.max_offset();
    }

    pub fn is_scrollable(&self) -> bool {
        self.content_h > self.view_h + 1.0
    }

    pub fn thumb_rect(&self, track: Rect) -> Option<Rect> {
        if !self.is_scrollable() || track.h <= 12.0 || self.content_h <= 0.0 {
            return None;
        }
        let ratio = (self.view_h / self.content_h).clamp(0.08, 1.0);
        let thumb_h = (track.h * ratio).max(24.0).min(track.h);
        let max_off = self.max_offset();
        let travel = (track.h - thumb_h).max(0.0);
        let frac = if max_off > 0.0 {
            (self.offset / max_off).clamp(0.0, 1.0)
        } else {
            0.0
        };
        Some(Rect::new(
            track.x,
            track.y + travel * frac,
            track.w,
            thumb_h,
        ))
    }
}

#[derive(Debug, Clone, Default)]
pub struct TextInputState {
    pub text: String,
    pub cursor: usize, // char index (0..=chars().count())
    pub anchor: usize, // selection anchor char index
    pub masked: bool,
    pub dirty: bool,
    pub scroll_x: f32,
}

impl TextInputState {
    pub fn new(masked: bool) -> Self {
        Self {
            masked,
            ..Self::default()
        }
    }

    pub fn char_len(&self) -> usize {
        self.text.chars().count()
    }

    fn byte_idx(&self, char_idx: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_idx)
            .map_or(self.text.len(), |(b, _)| b)
    }

    pub fn display_text(&self) -> String {
        if self.masked {
            "•".repeat(self.char_len())
        } else {
            self.text.clone()
        }
    }

    pub fn selection_range(&self) -> Option<(usize, usize)> {
        if self.cursor == self.anchor {
            None
        } else {
            Some((self.cursor.min(self.anchor), self.cursor.max(self.anchor)))
        }
    }

    pub fn selected_text(&self) -> Option<String> {
        let (a, b) = self.selection_range()?;
        let ba = self.byte_idx(a);
        let bb = self.byte_idx(b);
        Some(self.text[ba..bb].to_string())
    }

    pub fn delete_selection(&mut self) -> bool {
        let Some((a, b)) = self.selection_range() else {
            return false;
        };
        let ba = self.byte_idx(a);
        let bb = self.byte_idx(b);
        self.text.replace_range(ba..bb, "");
        self.cursor = a;
        self.anchor = a;
        self.dirty = true;
        true
    }

    pub fn insert_str(&mut self, s: &str) {
        let cleaned: String = s.chars().filter(|c| !c.is_control()).collect();
        if cleaned.is_empty() && self.selection_range().is_none() {
            return;
        }
        self.delete_selection();
        let bi = self.byte_idx(self.cursor);
        let added_chars = cleaned.chars().count();
        self.text.insert_str(bi, &cleaned);
        self.cursor += added_chars;
        self.anchor = self.cursor;
        self.dirty = true;
    }

    pub fn backspace(&mut self) {
        if self.delete_selection() {
            return;
        }
        if self.cursor == 0 {
            return;
        }
        let target = self.cursor - 1;
        let b0 = self.byte_idx(target);
        let b1 = self.byte_idx(self.cursor);
        self.text.replace_range(b0..b1, "");
        self.cursor = target;
        self.anchor = target;
        self.dirty = true;
    }

    pub fn delete(&mut self) {
        if self.delete_selection() {
            return;
        }
        let len = self.char_len();
        if self.cursor >= len {
            return;
        }
        let b0 = self.byte_idx(self.cursor);
        let b1 = self.byte_idx(self.cursor + 1);
        self.text.replace_range(b0..b1, "");
        self.dirty = true;
    }

    pub fn move_left(&mut self, keep_selection: bool) {
        if !keep_selection && let Some((a, _)) = self.selection_range() {
            self.cursor = a;
            self.anchor = a;
            return;
        }
        self.cursor = self.cursor.saturating_sub(1);
        if !keep_selection {
            self.anchor = self.cursor;
        }
    }

    pub fn move_right(&mut self, keep_selection: bool) {
        let len = self.char_len();
        if !keep_selection && let Some((_, b)) = self.selection_range() {
            self.cursor = b;
            self.anchor = b;
            return;
        }
        if self.cursor < len {
            self.cursor += 1;
        }
        if !keep_selection {
            self.anchor = self.cursor;
        }
    }

    pub fn move_home(&mut self, keep_selection: bool) {
        self.cursor = 0;
        if !keep_selection {
            self.anchor = 0;
        }
    }

    pub fn move_end(&mut self, keep_selection: bool) {
        self.cursor = self.char_len();
        if !keep_selection {
            self.anchor = self.cursor;
        }
    }

    pub fn select_all(&mut self) {
        self.anchor = 0;
        self.cursor = self.char_len();
    }

    pub fn set_cursor(&mut self, char_idx: usize, keep_selection: bool) {
        let clamped = char_idx.min(self.char_len());
        self.cursor = clamped;
        if !keep_selection {
            self.anchor = clamped;
        }
    }

    pub fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.anchor = 0;
        self.scroll_x = 0.0;
        self.dirty = false;
    }

    pub fn set_text_if_not_dirty(&mut self, val: &str) {
        if self.dirty {
            return;
        }
        if self.text != val {
            self.text = val.to_string();
            let len = self.char_len();
            self.cursor = len;
            self.anchor = len;
            self.scroll_x = 0.0;
        }
    }
}

const CF_UNICODETEXT_U32: u32 = 13;

pub fn clipboard_set_text(hwnd: HWND, text: &str) -> bool {
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(Some(hwnd)).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let Ok(hmem) = GlobalAlloc(GMEM_MOVEABLE, byte_len) else {
            let _ = CloseClipboard();
            return false;
        };
        let ptr = GlobalLock(hmem) as *mut u16;
        if ptr.is_null() {
            let _ = GlobalUnlock(hmem);
            let _ = windows::Win32::Foundation::GlobalFree(Some(hmem));
            let _ = CloseClipboard();
            return false;
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
        let _ = GlobalUnlock(hmem);
        let ok = SetClipboardData(CF_UNICODETEXT_U32, Some(HANDLE(hmem.0))).is_ok();
        if !ok {
            let _ = windows::Win32::Foundation::GlobalFree(Some(hmem));
        }
        let _ = CloseClipboard();
        ok
    }
}

pub fn clipboard_get_text(hwnd: HWND) -> Option<String> {
    unsafe {
        if OpenClipboard(Some(hwnd)).is_err() {
            return None;
        }
        let result = (|| {
            let handle = GetClipboardData(CF_UNICODETEXT_U32).ok()?;
            let hglobal = HGLOBAL(handle.0);
            let ptr = GlobalLock(hglobal) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < 65_536 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(hglobal);
            Some(text)
        })();
        let _ = CloseClipboard();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_input_utf8_cyrillic_editing_and_masking() {
        let mut inp = TextInputState::new(false);
        inp.insert_str("привет мир");
        assert_eq!(inp.text, "привет мир");
        assert_eq!(inp.cursor, 10);

        inp.move_left(false);
        inp.move_left(false);
        inp.move_left(false);
        inp.backspace(); // removes space at index 6
        assert_eq!(inp.text, "приветмир");
        assert_eq!(inp.cursor, 6);

        inp.move_home(true);
        assert_eq!(inp.selected_text().as_deref(), Some("привет"));
        inp.insert_str("x");
        assert_eq!(inp.text, "xмир");
        inp.move_home(false);
        inp.delete();
        assert_eq!(inp.text, "мир");

        inp.masked = true;
        assert_eq!(inp.display_text(), "•••");
        assert_eq!(inp.text, "мир");
    }

    #[test]
    fn scroll_state_clamps_wheel_and_computes_thumb() {
        let mut s = ScrollState {
            offset: 0.0,
            content_h: 500.0,
            view_h: 200.0,
        };
        assert!(s.is_scrollable());
        assert_eq!(s.max_offset(), 300.0);
        assert!(s.on_wheel(120.0));
        assert_eq!(s.offset, 120.0);
        assert!(s.on_wheel(999.0));
        assert_eq!(s.offset, 300.0);
        assert!(!s.on_wheel(50.0));

        let thumb = s.thumb_rect(Rect::new(10.0, 20.0, 6.0, 200.0)).unwrap();
        assert!((thumb.h - 80.0).abs() < 0.01);
        assert!((thumb.y - 140.0).abs() < 0.01);
    }

    #[test]
    fn rect_hit_respects_clip() {
        let region = HitRegion {
            rect: Rect::new(10.0, 10.0, 100.0, 40.0),
            kind: HitKind::Action(ActionId::ServiceReload),
            cursor_hand: true,
            cursor_ibeam: false,
            clip: Some(Rect::new(10.0, 20.0, 50.0, 30.0)),
        };
        assert!(!region.contains_clipped(15.0, 15.0)); // clipped above
        assert!(region.contains_clipped(20.0, 25.0));
        assert!(!region.contains_clipped(70.0, 25.0)); // clipped right
    }
}
