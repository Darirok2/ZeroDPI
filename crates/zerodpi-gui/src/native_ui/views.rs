//! Full 7-tab Tactical Deck layout & Direct2D rendering + hit-region collection.

use std::collections::HashMap;
use std::time::Instant;

use crate::native_ui::d2d::{D2dRenderer, FontKey, TextAlign, VertAlign};
use crate::native_ui::state::{
    AppState, ConfirmModal, build_vpn_filter_chips, classify_vpn_node_group, format_uptime_ru,
    is_candidate_applied, short_dc_err_reason,
};
use crate::native_ui::theme::{self, Rgba};
use crate::native_ui::widgets::{
    AccentBar, ActionId, ButtonStyle, ChipKind, HitKind, HitRegion, InputId, Rect, ScrollId, TabId,
    ToastKind,
};

pub struct FrameLayout {
    pub hits: Vec<HitRegion>,
    pub input_rects: HashMap<InputId, Rect>,
    pub scroll_rects: HashMap<ScrollId, Rect>,
    pub scroll_tracks: HashMap<ScrollId, Rect>,
}

impl FrameLayout {
    fn new() -> Self {
        Self {
            hits: Vec::with_capacity(96),
            input_rects: HashMap::new(),
            scroll_rects: HashMap::new(),
            scroll_tracks: HashMap::new(),
        }
    }

    pub fn hit_test(&self, x: f32, y: f32) -> Option<&HitRegion> {
        self.hits.iter().rev().find(|h| h.contains_clipped(x, y))
    }

    pub fn hover_scroll_target(&self, x: f32, y: f32) -> Vec<ScrollId> {
        let mut out = Vec::new();
        for h in self.hits.iter().rev() {
            if h.contains_clipped(x, y)
                && let HitKind::ScrollArea(id) = h.kind
                && !out.contains(&id)
            {
                out.push(id);
            }
        }
        out
    }
}

#[derive(Default)]
pub struct UiInteract {
    pub hover_hit: Option<HitKind>,
    pub pressed_hit: Option<HitKind>,
}

impl UiInteract {
    fn is_hovered(&self, kind: &HitKind) -> bool {
        self.hover_hit.as_ref() == Some(kind)
    }

    fn is_pressed(&self, kind: &HitKind) -> bool {
        self.pressed_hit.as_ref() == Some(kind)
    }
}

struct DrawCtx<'a> {
    d2d: &'a mut D2dRenderer,
    ui: &'a UiInteract,
    layout: &'a mut FrameLayout,
    clip: Option<Rect>,
}

impl<'a> DrawCtx<'a> {
    fn push_button(
        &mut self,
        rect: Rect,
        label: &str,
        style: ButtonStyle,
        action: ActionId,
        disabled: bool,
    ) {
        let kind = HitKind::Action(action);
        let hovered = !disabled && self.ui.is_hovered(&kind);
        let pressed = !disabled && self.ui.is_pressed(&kind);
        self.d2d
            .draw_button(rect, label, style, hovered, pressed, disabled);
        if !disabled {
            self.layout.hits.push(HitRegion {
                rect,
                kind,
                cursor_hand: true,
                cursor_ibeam: false,
                clip: self.clip,
            });
        }
    }

    fn push_toggle_opt(
        &mut self,
        rect: Rect,
        label: &str,
        active: bool,
        positive: bool,
        action: ActionId,
        disabled: bool,
    ) {
        let kind = HitKind::Action(action);
        let hovered = !disabled && self.ui.is_hovered(&kind);
        let (bg, border, fg) = if active {
            if positive {
                (theme::OK_BG, theme::OK_BORDER, theme::OK_TEXT)
            } else {
                (theme::BAD_BG, theme::BAD_BORDER, theme::BAD_TEXT)
            }
        } else {
            (
                Rgba::from_rgba(0, 0, 0, 0.0),
                if hovered {
                    theme::GRID_HI
                } else {
                    Rgba::from_rgba(0, 0, 0, 0.0)
                },
                if hovered { theme::TEXT } else { theme::MUTED },
            )
        };
        if bg.a > 0.0 {
            self.d2d.fill_rounded(rect, theme::R_SM, bg);
        }
        if border.a > 0.0 {
            self.d2d.stroke_rounded(rect, theme::R_SM, 1.0, border);
        }
        self.d2d.draw_text(
            rect,
            label,
            FontKey::Mono10Bold,
            fg,
            TextAlign::Center,
            VertAlign::Center,
            false,
        );
        if !disabled {
            self.layout.hits.push(HitRegion {
                rect,
                kind,
                cursor_hand: true,
                cursor_ibeam: false,
                clip: self.clip,
            });
        }
    }

    fn push_mode_opt(
        &mut self,
        rect: Rect,
        label: &str,
        active: bool,
        action: ActionId,
        disabled: bool,
    ) {
        let kind = HitKind::Action(action);
        let hovered = !disabled && self.ui.is_hovered(&kind);
        if active {
            self.d2d.fill_rounded(rect, theme::R_SM, theme::ACCENT_DIM);
            self.d2d
                .stroke_rounded(rect, theme::R_SM, 1.0, theme::ACCENT_BORDER);
        } else if hovered {
            self.d2d
                .stroke_rounded(rect, theme::R_SM, 1.0, theme::GRID_HI);
        }
        let fg = if active {
            theme::ACCENT
        } else if hovered {
            theme::TEXT
        } else {
            theme::MUTED
        };
        self.d2d.draw_text(
            rect,
            label,
            FontKey::Mono10Bold,
            fg,
            TextAlign::Center,
            VertAlign::Center,
            false,
        );
        if !disabled {
            self.layout.hits.push(HitRegion {
                rect,
                kind,
                cursor_hand: true,
                cursor_ibeam: false,
                clip: self.clip,
            });
        }
    }
}

pub fn render_app(
    d2d: &mut D2dRenderer,
    state: &mut AppState,
    ui: &UiInteract,
    win_w: f32,
    win_h: f32,
) -> FrameLayout {
    let mut layout = FrameLayout::new();
    let shell_w = (win_w - 28.0).clamp(320.0, theme::SHELL_MAX_W);
    let shell_x = ((win_w - shell_w) * 0.5).floor().max(10.0);
    let top_y = 12.0;

    let bar_h = draw_header(d2d, state, ui, &mut layout, shell_x, top_y, shell_w);

    let deck_y = top_y + bar_h + 12.0;
    let deck_h = (win_h - deck_y - 12.0).max(160.0);

    let sidebar_w = if shell_w >= 860.0 {
        theme::SIDEBAR_W
    } else {
        232.0
    };
    let gap = 14.0;
    draw_sidebar(
        d2d,
        state,
        ui,
        &mut layout,
        shell_x,
        deck_y,
        sidebar_w,
        deck_h,
    );

    let main_x = shell_x + sidebar_w + gap;
    let main_w = (shell_w - sidebar_w - gap).max(300.0);
    let main_rect = Rect::new(main_x, deck_y, main_w, deck_h);

    layout.scroll_rects.insert(ScrollId::Main, main_rect);
    layout.hits.push(HitRegion {
        rect: main_rect,
        kind: HitKind::ScrollArea(ScrollId::Main),
        cursor_hand: false,
        cursor_ibeam: false,
        clip: Some(main_rect),
    });

    let sb_w = 8.0;
    let show_main_sb = state
        .scrolls
        .get(&ScrollId::Main)
        .is_some_and(|s| s.content_h > main_rect.h + 2.0);
    let content_w = if show_main_sb {
        main_w - sb_w - 6.0
    } else {
        main_w
    };
    let scroll_off = state.scrolls.get(&ScrollId::Main).map_or(0.0, |s| s.offset);

    d2d.push_clip(main_rect);
    let mut ctx = DrawCtx {
        d2d,
        ui,
        layout: &mut layout,
        clip: Some(main_rect),
    };
    let content_h = match state.tab {
        TabId::Home => draw_tab_home(&mut ctx, state, main_x, deck_y - scroll_off, content_w),
        TabId::Probe => draw_tab_probe(&mut ctx, state, main_x, deck_y - scroll_off, content_w),
        TabId::Routes => draw_tab_routes(&mut ctx, state, main_x, deck_y - scroll_off, content_w),
        TabId::Tgws => draw_tab_tgws(&mut ctx, state, main_x, deck_y - scroll_off, content_w),
        TabId::Diag => draw_tab_diag(&mut ctx, state, main_x, deck_y - scroll_off, content_w),
        TabId::Qr => draw_tab_qr(&mut ctx, state, main_x, deck_y - scroll_off, content_w),
        TabId::Settings => {
            draw_tab_settings(&mut ctx, state, main_x, deck_y - scroll_off, content_w)
        }
    };
    d2d.pop_clip();

    if let Some(ms) = state.scrolls.get_mut(&ScrollId::Main) {
        ms.view_h = main_rect.h;
        ms.content_h = content_h.max(main_rect.h);
        ms.clamp();
        if ms.is_scrollable() {
            let track = Rect::new(
                main_rect.right() - sb_w,
                main_rect.y + 2.0,
                sb_w,
                (main_rect.h - 4.0).max(20.0),
            );
            let thumb_kind = HitKind::ScrollbarThumb(ScrollId::Main);
            let hovered = ui.is_hovered(&thumb_kind) || ui.is_pressed(&thumb_kind);
            d2d.draw_scrollbar(track, ms, hovered);
            layout.scroll_tracks.insert(ScrollId::Main, track);
            if let Some(tr) = ms.thumb_rect(track) {
                layout.hits.push(HitRegion {
                    rect: tr,
                    kind: thumb_kind,
                    cursor_hand: true,
                    cursor_ibeam: false,
                    clip: Some(main_rect),
                });
            }
        }
    }

    // Overlays: VPN picker modal -> Confirm modal -> Toast
    if state.tab == TabId::Routes && state.vpn_picker_open {
        draw_vpn_picker_modal(d2d, state, ui, &mut layout, win_w, win_h);
    }
    if let Some(modal) = state.confirm_modal.clone() {
        draw_confirm_modal(d2d, ui, &mut layout, &modal, win_w, win_h);
    }
    if let Some(ref toast) = state.toast
        && Instant::now() < toast.expires_at
    {
        draw_toast(d2d, &toast.msg, toast.kind, win_w, win_h);
    }

    layout
}

fn draw_header(
    d2d: &mut D2dRenderer,
    state: &AppState,
    ui: &UiInteract,
    layout: &mut FrameLayout,
    x: f32,
    y: f32,
    w: f32,
) -> f32 {
    let mut pill_widths = [0.0_f32; 7];
    let mut total_nav_w = 0.0_f32;
    for (i, tab) in TabId::ALL.iter().enumerate() {
        let pref_w = tab
            .idx_prefix()
            .map(|p| d2d.measure_text_width(p, FontKey::Mono105Bold) + 5.0)
            .unwrap_or(0.0);
        let lbl_w = d2d.measure_text_width(tab.label(), FontKey::Mono105Bold);
        pill_widths[i] = (pref_w + lbl_w + 20.0).ceil();
        total_nav_w += pill_widths[i] + if i > 0 { 6.0 } else { 0.0 };
    }

    let left_block_w = 240.0;
    let two_rows = w < left_block_w + total_nav_w + 40.0;
    let bar_h = if two_rows { 90.0 } else { theme::HEADER_H };
    let bar_rect = Rect::new(x, y, w, bar_h);
    d2d.draw_card(bar_rect, AccentBar::None);

    // Logo + title
    let logo_rect = Rect::new(x + 14.0, y + 11.0, 32.0, 32.0);
    d2d.draw_brand_logo(logo_rect);
    let zw = d2d.measure_text_width("Zero", FontKey::Mono15Bold);
    d2d.draw_text(
        Rect::new(x + 56.0, y + 9.0, zw + 2.0, 20.0),
        "Zero",
        FontKey::Mono15Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Center,
        false,
    );
    d2d.draw_text(
        Rect::new(x + 56.0 + zw, y + 9.0, 48.0, 20.0),
        "DPI",
        FontKey::Mono15Bold,
        theme::ACCENT,
        TextAlign::Left,
        VertAlign::Center,
        false,
    );
    let ver = if state.status.version.is_empty() {
        env!("CARGO_PKG_VERSION")
    } else {
        &state.status.version
    };
    d2d.draw_text(
        Rect::new(x + 56.0, y + 29.0, 195.0, 15.0),
        &format!("v{ver} · Ed25519 · Win32 Native"),
        FontKey::Mono10,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Center,
        true,
    );

    // Nav pills
    let nav_y = if two_rows { y + 51.0 } else { y + 13.0 };
    let mut nx = if two_rows {
        x + 14.0
    } else {
        (x + w - 14.0 - total_nav_w).max(x + left_block_w + 8.0)
    };
    let pill_h = 28.0;
    for (i, &tab) in TabId::ALL.iter().enumerate() {
        let pw = pill_widths[i];
        let pr = Rect::new(nx, nav_y, pw, pill_h);
        let active = state.tab == tab;
        let kind = HitKind::Action(ActionId::OpenTab(tab));
        let hovered = ui.is_hovered(&kind);
        let bg = if active {
            theme::ACCENT_ACTIVE
        } else {
            theme::PANEL_2
        };
        let border = if active || hovered {
            theme::ACCENT
        } else {
            theme::GRID_HI
        };
        d2d.fill_rounded(pr, theme::R_SM, bg);
        d2d.stroke_rounded(pr, theme::R_SM, 1.0, border);
        if active {
            d2d.fill_rect(
                Rect::new(pr.x + 1.0, pr.bottom() - 2.0, pr.w - 2.0, 2.0),
                theme::ACCENT,
            );
        }
        let mut tx = pr.x + 10.0;
        if let Some(pref) = tab.idx_prefix() {
            let pw_txt = d2d.measure_text_width(pref, FontKey::Mono105Bold);
            d2d.draw_text(
                Rect::new(tx, pr.y, pw_txt + 1.0, pr.h),
                pref,
                FontKey::Mono105Bold,
                if active {
                    theme::ACCENT
                } else {
                    theme::ACCENT_IDX
                },
                TextAlign::Left,
                VertAlign::Center,
                false,
            );
            tx += pw_txt + 5.0;
        }
        d2d.draw_text(
            Rect::new(tx, pr.y, (pr.right() - tx - 6.0).max(10.0), pr.h),
            tab.label(),
            FontKey::Mono105Bold,
            if active || hovered {
                theme::WHITE
            } else {
                theme::TEXT_NAV
            },
            TextAlign::Left,
            VertAlign::Center,
            false,
        );
        layout.hits.push(HitRegion {
            rect: pr,
            kind,
            cursor_hand: true,
            cursor_ibeam: false,
            clip: None,
        });
        nx += pw + 6.0;
    }

    bar_h
}

#[allow(clippy::too_many_arguments)]
fn draw_sidebar(
    d2d: &mut D2dRenderer,
    state: &AppState,
    ui: &UiInteract,
    layout: &mut FrameLayout,
    x: f32,
    y: f32,
    w: f32,
    _max_h: f32,
) {
    let online = state.last_service_online;
    let strat = if state.last_active_strategy.is_empty() {
        "builtin"
    } else {
        &state.last_active_strategy
    };
    let strat_disp = if !state.last_active_hash.is_empty()
        && !strat.to_ascii_lowercase().contains(&state.last_active_hash)
    {
        format!(
            "{strat} · {}",
            &state.last_active_hash[..state.last_active_hash.len().min(12)]
        )
    } else {
        strat.to_string()
    };

    // Card 01: Служба
    let c1 = Rect::new(x, y, w, 134.0);
    d2d.draw_card(
        c1,
        if online {
            AccentBar::Ok
        } else {
            AccentBar::Bad
        },
    );
    d2d.draw_section_header(
        Rect::new(x + 15.0, y + 12.0, w - 28.0, 20.0),
        "01 // СЛУЖБА",
        if online { "ACTIVE" } else { "OFFLINE" },
    );
    // Color the ACTIVE/OFFLINE state tag cleanly on right
    d2d.draw_text(
        Rect::new(x + w * 0.5, y + 12.0, w * 0.5 - 13.0, 16.0),
        if online { "ACTIVE" } else { "OFFLINE" },
        FontKey::Mono105Bold,
        if online {
            theme::OK_TEXT
        } else {
            theme::BAD_TEXT
        },
        TextAlign::Right,
        VertAlign::Top,
        false,
    );
    d2d.draw_text(
        Rect::new(x + 15.0, y + 38.0, w - 28.0, 22.0),
        if online {
            "Обход активен"
        } else {
            "Служба остановлена"
        },
        FontKey::Sans16Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    d2d.draw_text(
        Rect::new(x + 15.0, y + 62.0, w - 28.0, 16.0),
        &format!("{strat_disp} · WinDivert"),
        FontKey::Mono11,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    let btn_w = ((w - 28.0 - 7.0) * 0.5).floor();
    let mut ctx = DrawCtx {
        d2d,
        ui,
        layout,
        clip: None,
    };
    let svc_busy = state.busy.contains("service_action");
    ctx.push_button(
        Rect::new(x + 15.0, y + 89.0, btn_w, 32.0),
        if online {
            "Остановить"
        } else {
            "Запустить"
        },
        if online {
            ButtonStyle::Stop
        } else {
            ButtonStyle::Cta
        },
        if online {
            ActionId::ServiceStop
        } else {
            ActionId::ServiceStart
        },
        svc_busy,
    );
    ctx.push_button(
        Rect::new(x + 15.0 + btn_w + 7.0, y + 89.0, btn_w, 32.0),
        "Подбор",
        ButtonStyle::Cta,
        ActionId::OpenTab(TabId::Probe),
        false,
    );

    // Card 02: Телеметрия
    let c2_y = c1.bottom() + 11.0;
    let c2 = Rect::new(x, c2_y, w, 152.0);
    d2d.draw_card(c2, AccentBar::None);
    d2d.draw_section_header(
        Rect::new(x + 15.0, c2_y + 12.0, w - 28.0, 20.0),
        "02 // ТЕЛЕМЕТРИЯ",
        "LIVE",
    );
    let tel_w = ((w - 28.0 - 7.0) * 0.5).floor();
    let tel_h = 48.0;
    let tg_on = state.status.tgws_listening || state.tgws.listening;
    let tiles = [
        (
            "ПАКЕТОВ",
            state.status.service.packets_desynced.to_string(),
            theme::ACCENT,
        ),
        (
            "ТСПУ / РЕФЛЕКС",
            state.status.service.reflex_promoted_hosts.to_string(),
            theme::TEXT,
        ),
        (
            "TG WS",
            if tg_on { "OK (14443)" } else { "OFF" }.to_string(),
            if tg_on { theme::OK_TEXT } else { theme::MUTED },
        ),
        ("ИГРЫ", "LOCK".to_string(), theme::TEXT),
    ];
    for (idx, (k, v, col)) in tiles.iter().enumerate() {
        let col_i = (idx % 2) as f32;
        let row_i = (idx / 2) as f32;
        let tr = Rect::new(
            x + 15.0 + col_i * (tel_w + 7.0),
            c2_y + 40.0 + row_i * (tel_h + 7.0),
            tel_w,
            tel_h,
        );
        d2d.fill_rounded(tr, theme::R_SM, theme::INSET);
        d2d.stroke_rounded(tr, theme::R_SM, 1.0, theme::GRID);
        d2d.draw_text(
            Rect::new(tr.x + 8.0, tr.y + 6.0, tr.w - 16.0, 12.0),
            k,
            FontKey::Mono95,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        d2d.draw_text(
            Rect::new(tr.x + 8.0, tr.y + 21.0, tr.w - 16.0, 20.0),
            v,
            FontKey::Mono14Bold,
            *col,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
    }

    // Card 03: Узел и Хаб
    let c3_y = c2.bottom() + 11.0;
    let c3 = Rect::new(x, c3_y, w, 212.0);
    d2d.draw_card(c3, AccentBar::None);
    d2d.draw_section_header(
        Rect::new(x + 15.0, c3_y + 12.0, w - 28.0, 20.0),
        "03 // УЗЕЛ И ХАБ",
        "ED25519",
    );
    let admin_str = if state.status.is_admin {
        "Админ ✓"
    } else {
        "Нет прав админа"
    };
    let admin_col = if state.status.is_admin {
        theme::OK_TEXT
    } else {
        theme::WARN_TEXT
    };
    let dir_short = if state.status.zapret_dir_short.is_empty() {
        "."
    } else {
        &state.status.zapret_dir_short
    };
    let uptime_str = format_uptime_ru(state.status.service.uptime_secs);
    let rows = [
        ("Права", admin_str, admin_col),
        ("Каталог", dir_short, theme::TEXT),
        ("Режим работы", "WinDivert + TG-WS", theme::TEXT),
        ("Хаб", "zerodpi.space", theme::ACCENT),
        ("Аптайм", &uptime_str, theme::TEXT),
    ];
    for (i, (k, v, vc)) in rows.iter().enumerate() {
        let ry = c3_y + 40.0 + (i as f32) * 32.0;
        let rr = Rect::new(x + 15.0, ry, w - 28.0, 26.0);
        d2d.fill_rounded(rr, theme::R_SM, theme::INSET);
        d2d.stroke_rounded(rr, theme::R_SM, 1.0, theme::GRID);
        d2d.draw_text(
            Rect::new(rr.x + 9.0, rr.y, 92.0, rr.h),
            k,
            FontKey::Mono11,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Center,
            false,
        );
        d2d.draw_text(
            Rect::new(rr.x + 96.0, rr.y, (rr.w - 105.0).max(40.0), rr.h),
            v,
            FontKey::Mono11Bold,
            *vc,
            TextAlign::Right,
            VertAlign::Center,
            true,
        );
    }
}

fn draw_tab_home(ctx: &mut DrawCtx<'_>, state: &AppState, x: f32, y: f32, w: f32) -> f32 {
    let mut cy = y;
    let online = state.last_service_online;
    let strat = if state.last_active_strategy.is_empty() {
        "builtin"
    } else {
        &state.last_active_strategy
    };
    let strat_disp = if !state.last_active_hash.is_empty()
        && !strat.to_ascii_lowercase().contains(&state.last_active_hash)
    {
        format!(
            "{strat} · {}",
            &state.last_active_hash[..state.last_active_hash.len().min(12)]
        )
    } else {
        strat.to_string()
    };

    // Section 01: Активный профиль
    let c1_h = 152.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c1_h), AccentBar::Cyan);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "01 // АКТИВНЫЙ ПРОФИЛЬ",
        "ED25519",
    );
    let btn1_w = 154.0;
    let btn2_w = 172.0;
    let left_txt_w = (w - 30.0 - btn1_w - btn2_w - 20.0).max(120.0);
    ctx.d2d.draw_text(
        Rect::new(x + 15.0, cy + 38.0, left_txt_w, 22.0),
        &strat_disp,
        FontKey::Sans17Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.d2d.draw_text(
        Rect::new(x + 15.0, cy + 62.0, left_txt_w, 16.0),
        "Банк/Гос LOCK · Турбо-защита игр · откат при деградации",
        FontKey::Mono11,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    let bx1 = x + w - 15.0 - btn1_w - 8.0 - btn2_w;
    ctx.push_button(
        Rect::new(bx1, cy + 40.0, btn1_w, 32.0),
        "↻ Обновить списки",
        ButtonStyle::Default,
        ActionId::ServiceReload,
        state.busy.contains("service_reload"),
    );
    ctx.push_button(
        Rect::new(bx1 + btn1_w + 8.0, cy + 40.0, btn2_w, 32.0),
        "Запустить / Применить",
        ButtonStyle::Cta,
        ActionId::ServiceStart,
        state.busy.contains("service_action"),
    );

    let tg_on = state.tgws.listening || state.status.tgws_listening;
    let tg_text = if state.tgws.external {
        "ВНЕШНИЙ :14443"
    } else if tg_on {
        "127.0.0.1:14443 (ВКЛ)"
    } else {
        "ВЫКЛ"
    };
    let tg_col = if state.tgws.external {
        theme::WARN_TEXT
    } else if tg_on {
        theme::OK_TEXT
    } else {
        theme::MUTED
    };
    let m_w = ((w - 30.0 - 24.0) * 0.25).floor();
    let m_items = [
        (
            "ПАКЕТЫ",
            state.status.service.packets_seen.to_string(),
            theme::TEXT,
        ),
        (
            "DESYNC",
            state.status.service.packets_desynced.to_string(),
            theme::OK_TEXT,
        ),
        ("TG WS", tg_text.to_string(), tg_col),
        ("БАНК/ИГРЫ", "LOCK".to_string(), theme::OK_TEXT),
    ];
    for (i, (mk, mv, mc)) in m_items.iter().enumerate() {
        let mr = Rect::new(x + 15.0 + (i as f32) * (m_w + 8.0), cy + 88.0, m_w, 30.0);
        ctx.d2d.fill_rounded(mr, theme::R_SM, theme::INSET);
        ctx.d2d.stroke_rounded(mr, theme::R_SM, 1.0, theme::GRID);
        ctx.d2d.draw_text(
            Rect::new(mr.x + 9.0, mr.y, 78.0, mr.h),
            mk,
            FontKey::Mono11,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Center,
            false,
        );
        ctx.d2d.draw_text(
            Rect::new(mr.x + 82.0, mr.y, (mr.w - 91.0).max(30.0), mr.h),
            mv,
            FontKey::Mono11Bold,
            *mc,
            TextAlign::Right,
            VertAlign::Center,
            true,
        );
    }
    let seg_w = ((w - 30.0 - 27.0) / 10.0).floor();
    let seg_col = if online { theme::OK } else { theme::SEG_OFF };
    for i in 0..10 {
        let sr = Rect::new(
            x + 15.0 + (i as f32) * (seg_w + 3.0),
            cy + 129.0,
            seg_w,
            6.0,
        );
        ctx.d2d.fill_rounded(sr, 1.0, seg_col);
    }
    cy += c1_h + 12.0;

    // Section 02: Карта трафика (4 полосы)
    let c2_h = 266.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c2_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "02 // КАРТА ТРАФИКА (4 ПОЛОСЫ)",
        "КАК НА ANDROID",
    );
    let lanes = [
        (
            "Банки РФ, Госуслуги, игры",
            "Минимальный пинг, не затрагивается авторефлексом (Банк LOCK)",
            "DIRECT",
            ChipKind::Ok,
        ),
        (
            "YouTube, Discord, Web",
            "TLS Split + AutoTTL · локальная десинхронизация",
            "TLS SPLIT",
            ChipKind::Cyan,
        ),
        (
            "Telegram Desktop",
            "Встроенный WS-Proxy 127.0.0.1:14443",
            "TG-WS",
            ChipKind::Blue,
        ),
        (
            "IpBlocked (needs_tunnel)",
            "Только домены со строгой IP-блокировкой",
            "VPN / RELAY",
            ChipKind::Amber,
        ),
    ];
    for (i, (title, sub, chip_lbl, chip_kind)) in lanes.iter().enumerate() {
        let rr = Rect::new(x + 15.0, cy + 40.0 + (i as f32) * 54.0, w - 30.0, 47.0);
        ctx.d2d.fill_rounded(rr, theme::R_MD, theme::INSET);
        ctx.d2d.stroke_rounded(rr, theme::R_MD, 1.0, theme::GRID);
        let cw = ctx.d2d.measure_chip_width(chip_lbl);
        ctx.d2d
            .draw_chip(rr.right() - cw - 12.0, rr.y + 13.0, chip_lbl, *chip_kind);
        let tw = (rr.w - cw - 34.0).max(100.0);
        ctx.d2d.draw_text(
            Rect::new(rr.x + 12.0, rr.y + 6.0, tw, 18.0),
            title,
            FontKey::Sans13Bold,
            theme::TEXT,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        ctx.d2d.draw_text(
            Rect::new(rr.x + 12.0, rr.y + 25.0, tw, 16.0),
            sub,
            FontKey::Mono105,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
    }
    cy += c2_h + 12.0;

    // Section 03: Быстрые действия
    let c3_h = 114.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c3_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "03 // БЫСТРЫЕ ДЕЙСТВИЯ",
        "TG-WS & QR",
    );
    let col_w = ((w - 30.0 - 12.0) * 0.5).floor();
    let left_box = Rect::new(x + 15.0, cy + 41.0, col_w, 56.0);
    ctx.d2d.fill_rounded(left_box, theme::R_MD, theme::INSET);
    ctx.d2d
        .stroke_rounded(left_box, theme::R_MD, 1.0, theme::GRID);
    ctx.d2d.draw_text(
        Rect::new(
            left_box.x + 12.0,
            left_box.y + 9.0,
            (col_w - 236.0).max(80.0),
            18.0,
        ),
        "Telegram MTProto / WS",
        FontKey::Sans13Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.d2d.draw_text(
        Rect::new(
            left_box.x + 12.0,
            left_box.y + 29.0,
            (col_w - 236.0).max(80.0),
            16.0,
        ),
        "127.0.0.1:14443 · 1 клик",
        FontKey::Mono105,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.push_button(
        Rect::new(
            left_box.right() - 102.0 - 94.0 - 14.0,
            left_box.y + 12.0,
            114.0,
            32.0,
        ),
        "Подключить TG",
        ButtonStyle::Cta,
        ActionId::ConnectTg,
        state.busy.contains("tgws_connect"),
    );
    ctx.push_button(
        Rect::new(left_box.right() - 94.0, left_box.y + 12.0, 86.0, 32.0),
        "Настроить",
        ButtonStyle::Cyan,
        ActionId::OpenTab(TabId::Tgws),
        false,
    );

    let right_box = Rect::new(left_box.right() + 12.0, cy + 41.0, col_w, 56.0);
    ctx.d2d.fill_rounded(right_box, theme::R_MD, theme::INSET);
    ctx.d2d
        .stroke_rounded(right_box, theme::R_MD, 1.0, theme::GRID);
    ctx.d2d.draw_text(
        Rect::new(
            right_box.x + 12.0,
            right_box.y + 9.0,
            (col_w - 130.0).max(80.0),
            18.0,
        ),
        "Синхронизация QR",
        FontKey::Sans13Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.d2d.draw_text(
        Rect::new(
            right_box.x + 12.0,
            right_box.y + 29.0,
            (col_w - 130.0).max(80.0),
            16.0,
        ),
        "zdpi-qr1 · секреты скрыты",
        FontKey::Mono105,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.push_button(
        Rect::new(right_box.right() - 108.0, right_box.y + 12.0, 96.0, 32.0),
        "Открыть QR",
        ButtonStyle::Default,
        ActionId::OpenTab(TabId::Qr),
        false,
    );
    cy += c3_h;
    cy - y
}

fn draw_tab_probe(ctx: &mut DrawCtx<'_>, state: &mut AppState, x: f32, y: f32, w: f32) -> f32 {
    let mut cy = y;
    let has_matrix = !state.probe.domain_matrix.is_empty();
    let log_h = 136.0;
    let mat_h = 156.0;
    let c1_h = 248.0 + if has_matrix { mat_h + 28.0 } else { 0.0 };

    // Section 01: Автоподбор
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c1_h), AccentBar::Cyan);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "01 // АВТОПОДБОР СТРАТЕГИЙ",
        "БЕЗ ОЦЕНКИ ВРЕМЕНИ",
    );

    let sw_rect = Rect::new(x + 15.0, cy + 40.0, 250.0, 28.0);
    ctx.d2d.fill_rounded(sw_rect, theme::R_SM, theme::INSET);
    ctx.d2d
        .stroke_rounded(sw_rect, theme::R_SM, 1.0, theme::GRID);
    ctx.push_mode_opt(
        Rect::new(sw_rect.x + 2.0, sw_rect.y + 2.0, 122.0, 24.0),
        "БЫСТРЫЙ (12×3)",
        !state.probe_mode_full,
        ActionId::SetProbeMode(false),
        state.probe.running,
    );
    ctx.push_mode_opt(
        Rect::new(sw_rect.x + 126.0, sw_rect.y + 2.0, 122.0, 24.0),
        "ПОЛНЫЙ (24×8)",
        state.probe_mode_full,
        ActionId::SetProbeMode(true),
        state.probe.running,
    );

    let act_btn_w = 176.0;
    let sum_x = sw_rect.right() + 12.0;
    let sum_w = (w - 30.0 - 250.0 - act_btn_w - 24.0).max(80.0);
    let summary = if state.probe.status_line.is_empty() {
        "Готово к запуску автоподбора на вашей линии"
    } else {
        &state.probe.status_line
    };
    ctx.d2d.draw_text(
        Rect::new(sum_x, cy + 40.0, sum_w, 28.0),
        summary,
        FontKey::Mono11,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Center,
        true,
    );
    ctx.push_button(
        Rect::new(x + w - 15.0 - act_btn_w, cy + 38.0, act_btn_w, 32.0),
        if state.probe.running {
            "Остановить подбор"
        } else {
            "Запустить автоподбор"
        },
        if state.probe.running {
            ButtonStyle::Stop
        } else {
            ButtonStyle::Cta
        },
        if state.probe.running {
            ActionId::StopProbe
        } else {
            ActionId::StartProbe
        },
        false,
    );

    // Progress bar
    let pb = Rect::new(x + 15.0, cy + 80.0, w - 30.0, 8.0);
    ctx.d2d.fill_rounded(pb, theme::R_SM, theme::INSET);
    ctx.d2d.stroke_rounded(pb, theme::R_SM, 1.0, theme::GRID);
    let pct = if state.probe.running && state.probe.progress == 0 {
        10.0
    } else {
        (state.probe.progress as f32).clamp(0.0, 100.0)
    };
    if pct > 0.0 {
        ctx.d2d.fill_rounded(
            Rect::new(
                pb.x + 1.0,
                pb.y + 1.0,
                ((pb.w - 2.0) * pct / 100.0).max(2.0),
                pb.h - 2.0,
            ),
            1.0,
            theme::ACCENT,
        );
    }

    // Probe console
    let log_rect = Rect::new(x + 15.0, cy + 98.0, w - 30.0, log_h);
    let log_track = {
        let sc = state.scrolls.entry(ScrollId::ProbeLog).or_default();
        let hover_th = ctx
            .ui
            .is_hovered(&HitKind::ScrollbarThumb(ScrollId::ProbeLog));
        ctx.d2d.draw_scrollable_text_box(
            log_rect,
            &state.probe.lines,
            "Нажмите «Запустить автоподбор» (режим: Быстрый или Полный).",
            sc,
            theme::TEXT,
            FontKey::Mono11,
            hover_th,
        )
    };
    ctx.layout.scroll_rects.insert(ScrollId::ProbeLog, log_rect);
    ctx.layout.hits.push(HitRegion {
        rect: log_rect,
        kind: HitKind::ScrollArea(ScrollId::ProbeLog),
        cursor_hand: false,
        cursor_ibeam: false,
        clip: ctx.clip,
    });
    if let Some(track) = log_track {
        ctx.layout.scroll_tracks.insert(ScrollId::ProbeLog, track);
        if let Some(tr) = state
            .scrolls
            .get(&ScrollId::ProbeLog)
            .and_then(|s| s.thumb_rect(track))
        {
            ctx.layout.hits.push(HitRegion {
                rect: tr,
                kind: HitKind::ScrollbarThumb(ScrollId::ProbeLog),
                cursor_hand: true,
                cursor_ibeam: false,
                clip: ctx.clip,
            });
        }
    }

    if has_matrix {
        let my = log_rect.bottom() + 10.0;
        ctx.d2d.draw_text(
            Rect::new(x + 15.0, my, w - 30.0, 14.0),
            "МАТРИЦА ДОМЕНОВ (TOP-5)",
            FontKey::Mono105Bold,
            theme::ACCENT,
            TextAlign::Left,
            VertAlign::Top,
            false,
        );
        let mat_rect = Rect::new(x + 15.0, my + 18.0, w - 30.0, mat_h);
        let mat_track = {
            let sc = state.scrolls.entry(ScrollId::ProbeMatrix).or_default();
            let hover_th = ctx
                .ui
                .is_hovered(&HitKind::ScrollbarThumb(ScrollId::ProbeMatrix));
            ctx.d2d.draw_scrollable_text_box(
                mat_rect,
                &state.probe.domain_matrix,
                "",
                sc,
                theme::ACCENT,
                FontKey::Mono11,
                hover_th,
            )
        };
        ctx.layout
            .scroll_rects
            .insert(ScrollId::ProbeMatrix, mat_rect);
        ctx.layout.hits.push(HitRegion {
            rect: mat_rect,
            kind: HitKind::ScrollArea(ScrollId::ProbeMatrix),
            cursor_hand: false,
            cursor_ibeam: false,
            clip: ctx.clip,
        });
        if let Some(track) = mat_track {
            ctx.layout
                .scroll_tracks
                .insert(ScrollId::ProbeMatrix, track);
            if let Some(tr) = state
                .scrolls
                .get(&ScrollId::ProbeMatrix)
                .and_then(|s| s.thumb_rect(track))
            {
                ctx.layout.hits.push(HitRegion {
                    rect: tr,
                    kind: HitKind::ScrollbarThumb(ScrollId::ProbeMatrix),
                    cursor_hand: true,
                    cursor_ibeam: false,
                    clip: ctx.clip,
                });
            }
        }
    }
    cy += c1_h + 12.0;

    // Section 02: Strategies
    let online = state.last_service_online;
    let active_strat = &state.last_active_strategy;
    let active_hash = &state.last_active_hash;

    struct CandRow {
        rank_lbl: String,
        title: String,
        pct: Option<String>,
        sub: String,
        target_id: String,
        applied: bool,
        pinned: bool,
    }
    let mut rows: Vec<CandRow> = Vec::new();
    let mut any_applied = false;
    let meta_right = if !state.last_discovered.is_empty() {
        for (idx, c) in state.last_discovered.iter().enumerate() {
            let tid = if c.hash.is_empty() {
                c.name.clone()
            } else {
                c.hash.clone()
            };
            let app = is_candidate_applied(&c.hash, &c.name, active_strat, active_hash, online);
            if app {
                any_applied = true;
            }
            rows.push(CandRow {
                rank_lbl: format!("#{}", idx + 1),
                title: c.name.clone(),
                pct: Some(c.success.clone()),
                sub: format!(
                    "hash: {} · fitness: {} · {}",
                    if c.hash.is_empty() { "—" } else { &c.hash },
                    c.fitness,
                    c.techniques
                ),
                target_id: tid,
                applied: app,
                pinned: false,
            });
        }
        if state.last_discovered_from_cache {
            "ИЗ КЭША · 1-CLICK APPLY"
        } else {
            "РЕЗУЛЬТАТ ПОДБОРА · 1-CLICK APPLY"
        }
    } else {
        for (idx, b) in state.status.builtin_strategies.iter().enumerate() {
            let tid = if !b.hash.is_empty() {
                b.hash.clone()
            } else if !b.id.is_empty() {
                b.id.clone()
            } else {
                b.name.clone()
            };
            let app = is_candidate_applied(&b.hash, &b.name, active_strat, active_hash, online);
            if app {
                any_applied = true;
            }
            rows.push(CandRow {
                rank_lbl: format!("#{}", idx + 1),
                title: b.name.clone(),
                pct: None,
                sub: format!("branches: {} · builtin", b.branches),
                target_id: tid,
                applied: app,
                pinned: false,
            });
        }
        "СТАНДАРТНЫЕ · 1-CLICK APPLY"
    };

    if online && !any_applied && (!active_strat.is_empty() || !active_hash.is_empty()) {
        let short_h = if active_hash.is_empty() {
            "—".to_string()
        } else {
            active_hash.chars().take(12).collect()
        };
        let tech = if state.last_active_techniques.is_empty() {
            String::new()
        } else {
            format!(" · {}", state.last_active_techniques)
        };
        rows.insert(
            0,
            CandRow {
                rank_lbl: "★".to_string(),
                title: if active_strat.is_empty() {
                    "Активная стратегия".to_string()
                } else {
                    active_strat.clone()
                },
                pct: None,
                sub: format!("hash: {short_h} · активная стратегия службы{tech}"),
                target_id: String::new(),
                applied: true,
                pinned: true,
            },
        );
    }

    let strip_h = 56.0;
    let c2_h = 54.0 + (rows.len().max(1) as f32) * (strip_h + 8.0);
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c2_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "02 // ВСТРОЕННЫЕ И ЛОКАЛЬНЫЕ СТРАТЕГИИ",
        meta_right,
    );
    if rows.is_empty() {
        ctx.d2d.draw_text(
            Rect::new(x + 15.0, cy + 44.0, w - 30.0, 20.0),
            "Загрузка списка стратегий...",
            FontKey::Mono11,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Center,
            false,
        );
    } else {
        for (i, row) in rows.iter().enumerate() {
            let sr = Rect::new(
                x + 15.0,
                cy + 40.0 + (i as f32) * (strip_h + 8.0),
                w - 30.0,
                strip_h,
            );
            ctx.d2d.fill_rounded(sr, theme::R_MD, theme::INSET);
            ctx.d2d.stroke_rounded(sr, theme::R_MD, 1.0, theme::GRID);
            ctx.d2d.fill_rect(
                Rect::new(sr.x, sr.y + 1.0, 3.0, sr.h - 2.0),
                if row.applied {
                    theme::OK
                } else {
                    theme::GRID_HI
                },
            );
            ctx.d2d.draw_text(
                Rect::new(sr.x + 8.0, sr.y, 44.0, sr.h),
                &row.rank_lbl,
                FontKey::Mono17Bold,
                if row.applied {
                    theme::OK_TEXT
                } else {
                    theme::MUTED
                },
                TextAlign::Center,
                VertAlign::Center,
                false,
            );

            let btn_w = 122.0;
            let mid_x = sr.x + 58.0;
            let title_w = ctx.d2d.measure_text_width(&row.title, FontKey::Sans14Bold);
            let max_text_right = sr.right() - btn_w - 22.0;
            ctx.d2d.draw_text(
                Rect::new(mid_x, sr.y + 9.0, (max_text_right - mid_x).max(60.0), 20.0),
                &row.title,
                FontKey::Sans14Bold,
                theme::TEXT,
                TextAlign::Left,
                VertAlign::Top,
                true,
            );
            let mut badge_x = (mid_x + title_w + 8.0).min(max_text_right - 95.0);
            if let Some(ref pct) = row.pct {
                let pw = ctx.d2d.measure_text_width(pct, FontKey::Mono11Bold);
                ctx.d2d.draw_text(
                    Rect::new(badge_x, sr.y + 11.0, pw + 2.0, 18.0),
                    pct,
                    FontKey::Mono11Bold,
                    theme::OK_TEXT,
                    TextAlign::Left,
                    VertAlign::Top,
                    false,
                );
                badge_x += pw + 8.0;
            }
            if row.applied && badge_x + 76.0 <= max_text_right {
                ctx.d2d
                    .draw_chip(badge_x, sr.y + 8.0, "ПРИМЕНЕНА", ChipKind::Ok);
            }
            ctx.d2d.draw_text(
                Rect::new(mid_x, sr.y + 31.0, (max_text_right - mid_x).max(60.0), 16.0),
                &row.sub,
                FontKey::Mono105,
                theme::MUTED,
                TextAlign::Left,
                VertAlign::Top,
                true,
            );

            let is_applying = !row.target_id.is_empty()
                && state
                    .applying_strategy_id
                    .as_deref()
                    .is_some_and(|a| a == row.target_id);
            let blabel = if is_applying {
                "Применяю..."
            } else if row.applied {
                "ПРИМЕНЕНА"
            } else {
                "Применить"
            };
            ctx.push_button(
                Rect::new(sr.right() - btn_w - 12.0, sr.y + 12.0, btn_w, 32.0),
                blabel,
                if row.applied {
                    ButtonStyle::Cyan
                } else {
                    ButtonStyle::Default
                },
                ActionId::ApplyStrategy(row.target_id.clone()),
                row.applied || is_applying || row.pinned,
            );
        }
    }
    cy += c2_h + 12.0;

    // Section 03: Хаб и откат
    let hub_h = if state.hub_output.is_some() {
        136.0
    } else {
        0.0
    };
    let dry_h = if state.dry_run_output.is_some() {
        126.0
    } else {
        0.0
    };
    let c3_h = 88.0
        + if hub_h > 0.0 { hub_h + 8.0 } else { 0.0 }
        + if dry_h > 0.0 { dry_h + 8.0 } else { 0.0 };
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c3_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "03 // ХАБ И ОТКАТ",
        "ZERODPI.SPACE",
    );
    ctx.push_button(
        Rect::new(x + 15.0, cy + 41.0, 218.0, 32.0),
        "↓ Подтянуть с zerodpi.space",
        ButtonStyle::Cyan,
        ActionId::HubFetch,
        state.busy.contains("hub_fetch"),
    );
    ctx.push_button(
        Rect::new(x + 241.0, cy + 41.0, 148.0, 32.0),
        "Проверить линию",
        ButtonStyle::Default,
        ActionId::OpenTab(TabId::Diag),
        false,
    );
    ctx.push_button(
        Rect::new(x + w - 15.0 - 216.0, cy + 41.0, 216.0, 32.0),
        "Проверить откат (Dry-Run)",
        ButtonStyle::Warn,
        ActionId::RollbackPreview(true),
        state.busy.contains("service_action"),
    );
    let mut out_y = cy + 82.0;
    if let Some(ref hub_txt) = state.hub_output {
        let lines: Vec<String> = hub_txt.lines().map(ToString::to_string).collect();
        let hr = Rect::new(x + 15.0, out_y, w - 30.0, hub_h);
        let track = {
            let sc = state.scrolls.entry(ScrollId::HubOut).or_default();
            let hov = ctx
                .ui
                .is_hovered(&HitKind::ScrollbarThumb(ScrollId::HubOut));
            ctx.d2d.draw_scrollable_text_box(
                hr,
                &lines,
                "",
                sc,
                theme::ACCENT,
                FontKey::Mono11,
                hov,
            )
        };
        register_scroll_region(ctx, state, ScrollId::HubOut, hr, track);
        out_y += hub_h + 8.0;
    }
    if let Some(ref dry_txt) = state.dry_run_output {
        let lines: Vec<String> = dry_txt.lines().map(ToString::to_string).collect();
        let dr = Rect::new(x + 15.0, out_y, w - 30.0, dry_h);
        let track = {
            let sc = state.scrolls.entry(ScrollId::RollbackOut).or_default();
            let hov = ctx
                .ui
                .is_hovered(&HitKind::ScrollbarThumb(ScrollId::RollbackOut));
            ctx.d2d.draw_scrollable_text_box(
                dr,
                &lines,
                "",
                sc,
                theme::ACCENT,
                FontKey::Mono11,
                hov,
            )
        };
        register_scroll_region(ctx, state, ScrollId::RollbackOut, dr, track);
    }
    cy += c3_h;
    cy - y
}

fn draw_tab_routes(ctx: &mut DrawCtx<'_>, state: &mut AppState, x: f32, y: f32, w: f32) -> f32 {
    let mut cy = y;
    // Section 01: 4 полосы
    let c1_h = 114.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c1_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "01 // 4 ПОЛОСЫ ТРАФИКА",
        "КАК НА ANDROID",
    );
    let tw = ((w - 30.0 - 24.0) * 0.25).floor();
    let cnt_direct = if state.routes.direct.is_empty() {
        "Щит".to_string()
    } else {
        format!("Щит +{}", state.routes.direct.len())
    };
    let cnt_split = if state.routes.split.is_empty() {
        "База".to_string()
    } else {
        format!("База +{}", state.routes.split.len())
    };
    let cnt_vpn = if state.vpn.is_subscription {
        "ПОДПИСКА"
    } else if state.vpn.configured {
        "КЛЮЧ"
    } else {
        "НЕТ"
    };
    let lane_cards = [
        (
            "DIRECT",
            ChipKind::Ok,
            &cnt_direct,
            "Банки РФ, Госуслуги, игры",
        ),
        (
            "TLS SPLIT",
            ChipKind::Cyan,
            &cnt_split,
            "YouTube, Discord, Web",
        ),
        (
            "TG-WS",
            ChipKind::Blue,
            &"5 DC".to_string(),
            "WS 127.0.0.1:14443",
        ),
        (
            "VPN / RELAY",
            ChipKind::Amber,
            &cnt_vpn.to_string(),
            "Только IP-блоки",
        ),
    ];
    for (i, (c_lbl, c_kind, val, desc)) in lane_cards.iter().enumerate() {
        let tr = Rect::new(x + 15.0 + (i as f32) * (tw + 8.0), cy + 40.0, tw, 60.0);
        ctx.d2d.fill_rounded(tr, theme::R_MD, theme::INSET);
        ctx.d2d.stroke_rounded(tr, theme::R_MD, 1.0, theme::GRID);
        ctx.d2d.draw_chip(tr.x + 9.0, tr.y + 8.0, c_lbl, *c_kind);
        ctx.d2d.draw_text(
            Rect::new(tr.x + 10.0, tr.y + 8.0, tr.w - 19.0, 21.0),
            val,
            FontKey::Sans13Bold,
            theme::TEXT,
            TextAlign::Right,
            VertAlign::Center,
            true,
        );
        ctx.d2d.draw_text(
            Rect::new(tr.x + 9.0, tr.y + 35.0, tr.w - 18.0, 16.0),
            desc,
            FontKey::Sans11,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
    }
    cy += c1_h + 12.0;

    // Section 02: Домены и банковский щит
    let item_count = state.routes.split.len() + state.routes.direct.len();
    let list_h = if item_count == 0 {
        50.0
    } else {
        ((item_count as f32) * 44.0).clamp(50.0, 210.0)
    };
    let c2_h = 94.0 + list_h;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c2_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "02 // ДОМЕНЫ И БАНКОВСКИЙ ЩИТ",
        "БАНК LOCK",
    );
    let lane_btn_w = 188.0;
    let add_btn_w = 116.0;
    let dom_in_w = (w - 30.0 - lane_btn_w - add_btn_w - 16.0).max(120.0);
    let dom_rect = Rect::new(x + 15.0, cy + 40.0, dom_in_w, 32.0);
    ctx.layout
        .input_rects
        .insert(InputId::RouteDomain, dom_rect);
    let dom_kind = HitKind::Input(InputId::RouteDomain);
    let dom_hov = ctx.ui.is_hovered(&dom_kind);
    ctx.d2d.draw_text_input(
        dom_rect,
        &mut state.route_domain_in,
        "Введите домен, например x.com или openai.com",
        state.focused_input == Some(InputId::RouteDomain),
        state.caret_visible,
        dom_hov,
    );
    ctx.layout.hits.push(HitRegion {
        rect: dom_rect,
        kind: dom_kind,
        cursor_hand: false,
        cursor_ibeam: true,
        clip: ctx.clip,
    });

    // Lane switcher button (split vs direct)
    let lane_sw_rect = Rect::new(dom_rect.right() + 8.0, cy + 40.0, lane_btn_w, 32.0);
    ctx.d2d
        .fill_rounded(lane_sw_rect, theme::R_MD, theme::INSET);
    ctx.d2d
        .stroke_rounded(lane_sw_rect, theme::R_MD, 1.0, theme::GRID);
    ctx.push_mode_opt(
        Rect::new(lane_sw_rect.x + 2.0, lane_sw_rect.y + 2.0, 92.0, 28.0),
        "TLS SPLIT",
        !state.route_lane_direct,
        ActionId::SetRouteLane(false),
        false,
    );
    ctx.push_mode_opt(
        Rect::new(lane_sw_rect.x + 96.0, lane_sw_rect.y + 2.0, 90.0, 28.0),
        "DIRECT",
        state.route_lane_direct,
        ActionId::SetRouteLane(true),
        false,
    );
    ctx.push_button(
        Rect::new(lane_sw_rect.right() + 8.0, cy + 40.0, add_btn_w, 32.0),
        "+ Добавить",
        ButtonStyle::Cta,
        ActionId::AddRoute,
        state.busy.contains("add_route"),
    );

    // Scrollable routes list
    let lr = Rect::new(x + 15.0, cy + 80.0, w - 30.0, list_h);
    ctx.layout.scroll_rects.insert(ScrollId::RoutesList, lr);
    ctx.layout.hits.push(HitRegion {
        rect: lr,
        kind: HitKind::ScrollArea(ScrollId::RoutesList),
        cursor_hand: false,
        cursor_ibeam: false,
        clip: ctx.clip,
    });
    let r_off = {
        let sc = state.scrolls.entry(ScrollId::RoutesList).or_default();
        sc.view_h = list_h;
        sc.content_h = ((item_count.max(1) as f32) * 44.0 - 6.0).max(list_h);
        sc.clamp();
        sc.offset
    };
    let show_r_sb = state
        .scrolls
        .get(&ScrollId::RoutesList)
        .is_some_and(|s| s.is_scrollable());
    let row_w = if show_r_sb { lr.w - 14.0 } else { lr.w };
    let r_clip = ctx.clip.map_or(lr, |c| c.intersect(lr));
    ctx.d2d.push_clip(lr);
    if item_count == 0 {
        let er = Rect::new(lr.x, lr.y, row_w, 42.0);
        ctx.d2d.fill_rounded(er, theme::R_MD, theme::INSET);
        ctx.d2d.stroke_rounded(er, theme::R_MD, 1.0, theme::GRID);
        ctx.d2d.draw_text(
            Rect::new(er.x + 12.0, er.y, er.w - 84.0, er.h),
            "Пользовательские правила пока пусты",
            FontKey::Sans125,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Center,
            true,
        );
        let cw = ctx.d2d.measure_chip_width("AUTO");
        ctx.d2d
            .draw_chip(er.right() - cw - 12.0, er.y + 10.0, "AUTO", ChipKind::Ok);
    } else {
        let saved_clip = ctx.clip;
        ctx.clip = Some(r_clip);
        let items: Vec<(&str, &str, &str, ChipKind)> = state
            .routes
            .split
            .iter()
            .map(|d| (d.as_str(), "TLS SPLIT", "split", ChipKind::Cyan))
            .chain(
                state
                    .routes
                    .direct
                    .iter()
                    .map(|d| (d.as_str(), "DIRECT", "direct", ChipKind::Ok)),
            )
            .collect();
        for (i, (dom, lbl, raw_lane, ck)) in items.iter().enumerate() {
            let ry = lr.y + (i as f32) * 44.0 - r_off;
            if ry + 38.0 < lr.y || ry > lr.bottom() {
                continue;
            }
            let rr = Rect::new(lr.x, ry, row_w, 38.0);
            ctx.d2d.fill_rounded(rr, theme::R_MD, theme::INSET);
            ctx.d2d.stroke_rounded(rr, theme::R_MD, 1.0, theme::GRID);
            let cw = ctx.d2d.measure_chip_width(lbl);
            ctx.d2d.draw_text(
                Rect::new(rr.x + 12.0, rr.y, (rr.w - cw - 58.0).max(80.0), rr.h),
                dom,
                FontKey::Mono11Bold,
                theme::TEXT,
                TextAlign::Left,
                VertAlign::Center,
                true,
            );
            ctx.d2d
                .draw_chip(rr.right() - cw - 40.0, rr.y + 8.5, lbl, *ck);
            ctx.push_button(
                Rect::new(rr.right() - 32.0, rr.y + 7.0, 24.0, 24.0),
                "×",
                ButtonStyle::Default,
                ActionId::RemoveRoute {
                    domain: (*dom).to_string(),
                    lane: (*raw_lane).to_string(),
                },
                false,
            );
        }
        ctx.clip = saved_clip;
    }
    ctx.d2d.pop_clip();
    if let Some(sc) = state.scrolls.get(&ScrollId::RoutesList)
        && sc.is_scrollable()
    {
        let track = Rect::new(lr.right() - 8.0, lr.y + 2.0, 8.0, lr.h - 4.0);
        let hov = ctx
            .ui
            .is_hovered(&HitKind::ScrollbarThumb(ScrollId::RoutesList));
        ctx.d2d.draw_scrollbar(track, sc, hov);
        ctx.layout.scroll_tracks.insert(ScrollId::RoutesList, track);
        if let Some(tr) = sc.thumb_rect(track) {
            ctx.layout.hits.push(HitRegion {
                rect: tr,
                kind: HitKind::ScrollbarThumb(ScrollId::RoutesList),
                cursor_hand: true,
                cursor_ibeam: false,
                clip: ctx.clip,
            });
        }
    }
    cy += c2_h + 12.0;

    // Section 03: Личный VPN-ключ / Подписка (Вариант C — Happ Sheet)
    let has_sub = state.vpn.is_subscription;
    let has_nodes = !state.vpn.nodes.is_empty();
    let has_singbox = state.singbox_output.is_some();
    let singbox_h = if has_singbox { 136.0 } else { 0.0 };
    let show_input = !state.vpn.configured || state.vpn_key_editor_open;
    let body_h = if has_sub {
        48.0 + if show_input { 40.0 } else { 0.0 }
    } else if state.vpn.configured {
        40.0 + if show_input { 40.0 } else { 0.0 }
    } else {
        40.0
    };
    let c3_h = 114.0 + body_h + if has_singbox { singbox_h + 10.0 } else { 0.0 };
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c3_h), AccentBar::None);
    let badge_lbl = if state.vpn.configured {
        if has_sub {
            "ПОДПИСКА АКТИВНА"
        } else {
            "КЛЮЧ АКТИВЕН"
        }
    } else {
        "НЕ ЗАДАН"
    };
    let sec3_title = if has_sub {
        let sub_title = state
            .vpn
            .title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or(state.vpn.subscription_summary.as_deref())
            .unwrap_or("ПОДПИСКА");
        let short_title: String = sub_title.chars().take(24).collect();
        if has_nodes {
            format!(
                "03 // ЛИЧНАЯ ПОДПИСКА ({} · {} СЕРВЕРОВ)",
                short_title.to_ascii_uppercase(),
                state.vpn.nodes.len()
            )
        } else {
            format!(
                "03 // ЛИЧНАЯ ПОДПИСКА ({})",
                short_title.to_ascii_uppercase()
            )
        }
    } else {
        "03 // ЛИЧНЫЙ VPN-КЛЮЧ ДЛЯ NEEDS_TUNNEL".to_string()
    };
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        &sec3_title,
        badge_lbl,
    );
    if state.vpn.configured {
        ctx.d2d.draw_text(
            Rect::new(x + w * 0.55, cy + 12.0, w * 0.45 - 15.0, 16.0),
            badge_lbl,
            FontKey::Mono105Bold,
            theme::OK_TEXT,
            TextAlign::Right,
            VertAlign::Top,
            false,
        );
    }

    let mut vy = cy + 40.0;
    if has_sub {
        let del_w = 148.0;
        let ref_w = 112.0;
        let ping_w = 104.0;
        let trig_w = (w - 30.0 - del_w - ref_w - ping_w - 18.0).max(180.0);
        let trig_rect = Rect::new(x + 15.0, vy, trig_w, 40.0);
        let trig_kind = HitKind::Action(ActionId::OpenVpnPicker);
        let trig_hov = ctx.ui.is_hovered(&trig_kind);
        ctx.d2d.fill_rounded(
            trig_rect,
            theme::R_MD,
            if trig_hov {
                theme::PANEL_2
            } else {
                theme::INSET
            },
        );
        ctx.d2d.stroke_rounded(
            trig_rect,
            theme::R_MD,
            1.0,
            if trig_hov {
                theme::ACCENT
            } else {
                theme::ACCENT_BORDER
            },
        );
        let active_node = state
            .vpn
            .nodes
            .iter()
            .find(|n| n.selected || state.vpn.node_name.as_deref() == Some(n.name.as_str()));
        let active_name = active_node
            .map(|n| n.name.as_str())
            .or(state.vpn.node_name.as_deref())
            .unwrap_or("Сервер подписки");
        let sub_hint = if has_nodes {
            format!(
                "Нажмите, чтобы выбрать из {} серверов ▾",
                state.vpn.nodes.len()
            )
        } else {
            "Нажмите «↻ Обновить» для загрузки списка серверов".to_string()
        };
        let (ping_txt, ping_col) = match active_node.map(|n| (n.ping_tested, n.ping_ms)) {
            Some((_, Some(ms))) if ms < 120 => (format!("{ms} ms"), theme::OK_TEXT),
            Some((_, Some(ms))) if ms < 300 => (format!("{ms} ms"), theme::WARN_TEXT),
            Some((_, Some(ms))) => (format!("{ms} ms"), theme::BAD_TEXT),
            Some((true, None)) => ("таймаут".to_string(), theme::BAD_TEXT),
            _ => (String::new(), theme::MUTED_DIM),
        };
        let ping_pad = if ping_txt.is_empty() { 12.0 } else { 78.0 };
        ctx.d2d.draw_text(
            Rect::new(
                trig_rect.x + 11.0,
                trig_rect.y + 4.0,
                trig_rect.w - ping_pad - 11.0,
                18.0,
            ),
            active_name,
            FontKey::Mono11Bold,
            theme::ACCENT,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        ctx.d2d.draw_text(
            Rect::new(
                trig_rect.x + 11.0,
                trig_rect.y + 22.0,
                trig_rect.w - ping_pad - 11.0,
                14.0,
            ),
            &sub_hint,
            FontKey::Sans11,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        if !ping_txt.is_empty() {
            ctx.d2d.draw_text(
                Rect::new(trig_rect.right() - 74.0, trig_rect.y, 64.0, trig_rect.h),
                &ping_txt,
                FontKey::Mono11Bold,
                ping_col,
                TextAlign::Right,
                VertAlign::Center,
                true,
            );
        }
        ctx.layout.hits.push(HitRegion {
            rect: trig_rect,
            kind: trig_kind,
            cursor_hand: true,
            cursor_ibeam: false,
            clip: ctx.clip,
        });

        let ping_busy = state.busy.contains("vpn_ping");
        ctx.push_button(
            Rect::new(trig_rect.right() + 6.0, vy + 4.0, ping_w, 32.0),
            if ping_busy {
                "Пинг…"
            } else {
                "⚡ Пинг"
            },
            ButtonStyle::Cyan,
            ActionId::PingVpnNodes,
            ping_busy || !has_nodes,
        );
        ctx.push_button(
            Rect::new(trig_rect.right() + ping_w + 12.0, vy + 4.0, ref_w, 32.0),
            "↻ Обновить",
            ButtonStyle::Default,
            ActionId::RefreshVpnSub,
            state.busy.contains("vpn_refresh"),
        );
        ctx.push_button(
            Rect::new(
                trig_rect.right() + ping_w + ref_w + 18.0,
                vy + 4.0,
                del_w,
                32.0,
            ),
            "Удалить подписку",
            ButtonStyle::Stop,
            ActionId::ClearVpnKey,
            state.busy.contains("vpn_save"),
        );
        vy += 48.0;
    } else if state.vpn.configured {
        let del_w = 128.0;
        let sum_w = (w - 30.0 - del_w - 8.0).max(160.0);
        let box_r = Rect::new(x + 15.0, vy, sum_w, 32.0);
        ctx.d2d.fill_rounded(box_r, theme::R_MD, theme::INSET);
        ctx.d2d
            .stroke_rounded(box_r, theme::R_MD, 1.0, theme::OK_BORDER);
        let key_sum = state.vpn.summary.as_deref().unwrap_or("VPN-ключ настроен");
        ctx.d2d.draw_text(
            Rect::new(box_r.x + 10.0, box_r.y, box_r.w - 20.0, box_r.h),
            key_sum,
            FontKey::Mono11,
            theme::OK_TEXT,
            TextAlign::Left,
            VertAlign::Center,
            true,
        );
        ctx.push_button(
            Rect::new(box_r.right() + 8.0, vy, del_w, 32.0),
            "Удалить ключ",
            ButtonStyle::Stop,
            ActionId::ClearVpnKey,
            state.busy.contains("vpn_save"),
        );
        vy += 40.0;
    }

    if show_input {
        let eye_w = 34.0;
        let save_w = 136.0;
        let cancel_w = if state.vpn.configured { 88.0 } else { 0.0 };
        let gap_extra = if state.vpn.configured { 24.0 } else { 16.0 };
        let key_in_w = (w - 30.0 - eye_w - save_w - cancel_w - gap_extra).max(120.0);
        let key_rect = Rect::new(x + 15.0, vy, key_in_w, 32.0);
        ctx.layout.input_rects.insert(InputId::VpnKey, key_rect);
        let vk_kind = HitKind::Input(InputId::VpnKey);
        let vk_hov = ctx.ui.is_hovered(&vk_kind);
        state.vpn_key_in.masked = !state.vpn_reveal_secret;
        ctx.d2d.draw_text_input(
            key_rect,
            &mut state.vpn_key_in,
            "https://sub... · vless:// · trojan:// · hy2:// · ss:// · wg://",
            state.focused_input == Some(InputId::VpnKey),
            state.caret_visible,
            vk_hov,
        );
        ctx.layout.hits.push(HitRegion {
            rect: key_rect,
            kind: vk_kind,
            cursor_hand: false,
            cursor_ibeam: true,
            clip: ctx.clip,
        });
        ctx.push_button(
            Rect::new(key_rect.right() + 8.0, vy, eye_w, 32.0),
            if state.vpn_reveal_secret {
                "✕"
            } else {
                "👁"
            },
            ButtonStyle::Default,
            ActionId::ToggleVpnReveal,
            false,
        );
        ctx.push_button(
            Rect::new(key_rect.right() + 16.0 + eye_w, vy, save_w, 32.0),
            "Сохранить ключ",
            ButtonStyle::Cta,
            ActionId::SaveVpnKey,
            state.busy.contains("vpn_save"),
        );
        if state.vpn.configured {
            ctx.push_button(
                Rect::new(key_rect.right() + 24.0 + eye_w + save_w, vy, cancel_w, 32.0),
                "Отмена",
                ButtonStyle::Default,
                ActionId::ToggleVpnKeyEditor,
                false,
            );
        }
        vy += 40.0;
    }

    let summary_text = if state.vpn.configured {
        "Секреты подписки и ключей хранятся локально в config.yaml (не попадают в QR и отчёты)."
            .to_string()
    } else {
        "Ключ хранится локально в config.yaml (не попадает в QR и отчёты). Используется только для доменов с IP-блокировкой.".to_string()
    };
    ctx.d2d.draw_text(
        Rect::new(x + 15.0, vy + 2.0, w - 30.0, 18.0),
        &summary_text,
        FontKey::Mono105,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    let sep_y = vy + 24.0;
    ctx.d2d
        .draw_line(x + 15.0, sep_y, x + w - 15.0, sep_y, 1.0, theme::GRID);

    let exp_w = 148.0;
    let cp_w = 132.0;
    let repl_w = if state.vpn.configured { 208.0 } else { 0.0 };
    let right_reserved = exp_w
        + if has_singbox { cp_w + 8.0 } else { 0.0 }
        + if state.vpn.configured {
            repl_w + 8.0
        } else {
            0.0
        }
        + 16.0;
    ctx.d2d.draw_text(
        Rect::new(
            x + 15.0,
            sep_y + 10.0,
            (w - 30.0 - right_reserved).max(80.0),
            32.0,
        ),
        "Экспорт JSON-правил для sing-box / Happ",
        FontKey::Sans12,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Center,
        true,
    );
    let mut bx = x + w - 15.0 - exp_w;
    ctx.push_button(
        Rect::new(bx, sep_y + 10.0, exp_w, 32.0),
        "Экспорт sing-box",
        ButtonStyle::Cyan,
        ActionId::ExportSingbox,
        state.busy.contains("export_singbox"),
    );
    if has_singbox {
        bx -= cp_w + 8.0;
        ctx.push_button(
            Rect::new(bx, sep_y + 10.0, cp_w, 32.0),
            "Копировать JSON",
            ButtonStyle::Default,
            ActionId::CopySingbox,
            false,
        );
    }
    if state.vpn.configured {
        bx -= repl_w + 8.0;
        ctx.push_button(
            Rect::new(bx, sep_y + 10.0, repl_w, 32.0),
            if state.vpn_key_editor_open {
                "Скрыть ввод ключа"
            } else {
                "+ Заменить подписку / ключ"
            },
            ButtonStyle::Default,
            ActionId::ToggleVpnKeyEditor,
            false,
        );
    }

    if let Some(ref json_txt) = state.singbox_output {
        let lines: Vec<String> = json_txt.lines().map(ToString::to_string).collect();
        let jr = Rect::new(x + 15.0, sep_y + 50.0, w - 30.0, singbox_h);
        let track = {
            let sc = state.scrolls.entry(ScrollId::SingboxOut).or_default();
            let hov = ctx
                .ui
                .is_hovered(&HitKind::ScrollbarThumb(ScrollId::SingboxOut));
            ctx.d2d.draw_scrollable_text_box(
                jr,
                &lines,
                "",
                sc,
                theme::ACCENT,
                FontKey::Mono11,
                hov,
            )
        };
        register_scroll_region(ctx, state, ScrollId::SingboxOut, jr, track);
    }

    cy += c3_h;
    cy - y
}

fn draw_tab_tgws(ctx: &mut DrawCtx<'_>, state: &mut AppState, x: f32, y: f32, w: f32) -> f32 {
    let mut cy = y;
    let listening = state.tgws.listening;
    let is_ext = state.tgws.external;
    let err_line = if is_ext {
        Some((
            "Порт 127.0.0.1:14443 уже занят другим процессом. Закройте его, чтобы использовать встроенный прокси ZeroDPI.".to_string(),
            theme::WARN_TEXT,
        ))
    } else if let Some(ref err) = state.tgws.last_error {
        let has_ok = state.tgws.mtproto_tunneled > 0
            || state.tgws.tg_ws_tunneled > 0
            || state.tgws.dc24_healthy;
        if has_ok {
            Some((
                format!("Частично (DC2/DC4 работают): {err}"),
                theme::WARN_TEXT,
            ))
        } else {
            let dc24_err = state
                .tgws
                .dc_stats
                .iter()
                .find(|d| (d.dc == 2 || d.dc == 4) && d.ok == 0 && d.last_error.is_some())
                .and_then(|d| d.last_error.as_deref());
            let prefix = dc24_err
                .filter(|e| *e != err.as_str())
                .map(|e| format!("{e} · "))
                .unwrap_or_default();
            Some((format!("Последняя ошибка: {prefix}{err}"), theme::BAD_TEXT))
        }
    } else {
        None
    };

    let b1 = 192.0;
    let b2 = 176.0;
    let b3 = 174.0;
    let b4 = 166.0;
    let wrap_tg_btns = w - 30.0 < b1 + b2 + b3 + b4 + 24.0;

    // Section 01: Local Proxy
    let c1_h =
        186.0 + if err_line.is_some() { 22.0 } else { 0.0 } + if wrap_tg_btns { 40.0 } else { 0.0 };
    ctx.d2d.draw_card(Rect::new(x, cy, w, c1_h), AccentBar::Ok);
    let display_addr = if state.tgws.addr.is_empty() {
        "127.0.0.1:14443"
    } else {
        state.tgws.addr.as_str()
    };
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "01 // ЛОКАЛЬНЫЙ ПРОКСИ (MTPROTO + SOCKS5)",
        display_addr,
    );
    ctx.d2d.draw_text(
        Rect::new(x + 15.0, cy + 38.0, 194.0, 26.0),
        display_addr,
        FontKey::Mono20Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Center,
        false,
    );
    let chip_lbl = if is_ext {
        "ЗАНЯТ ДРУГИМ ПРОЦЕССОМ"
    } else if listening {
        if state.tgws.managed_by_service {
            "ВКЛЮЧЁН · ФОН"
        } else {
            "ВКЛЮЧЁН"
        }
    } else {
        "ОФФЛАЙН"
    };
    let chip_kind = if is_ext || !listening {
        ChipKind::Amber
    } else {
        ChipKind::Ok
    };
    ctx.d2d.draw_chip(x + 216.0, cy + 41.0, chip_lbl, chip_kind);
    ctx.d2d.draw_text(
        Rect::new(x + 15.0, cy + 68.0, w - 30.0, 16.0),
        "MTProto Obfuscated2 (рекомендуется) + SOCKS5 → DC2/DC4 (149.154.167.220) + WSS",
        FontKey::Mono11,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    let mut row_y = cy + 92.0;
    if let Some((ref msg, col)) = err_line {
        ctx.d2d.draw_text(
            Rect::new(x + 15.0, cy + 88.0, w - 30.0, 16.0),
            msg,
            FontKey::Mono105,
            col,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        row_y += 20.0;
    }

    let tg_btns = [
        (
            b1,
            "⚡ Подключить Telegram",
            ButtonStyle::Cyan,
            ActionId::ConnectTg,
            state.busy.contains("tgws_connect"),
        ),
        (
            b2,
            "Копировать tg://proxy",
            ButtonStyle::Default,
            ActionId::CopyTgMtproto,
            false,
        ),
        (
            b3,
            "Копировать tg://socks",
            ButtonStyle::Default,
            ActionId::CopyTgSocks,
            false,
        ),
        (
            b4,
            if is_ext {
                "Порт 14443 занят"
            } else if listening {
                "Остановить прокси"
            } else {
                "Запустить прокси"
            },
            if is_ext {
                ButtonStyle::Warn
            } else if listening {
                ButtonStyle::Stop
            } else {
                ButtonStyle::Cta
            },
            ActionId::ToggleTgws,
            is_ext || state.busy.contains("tgws_toggle"),
        ),
    ];
    let mut bx = x + 15.0;
    let mut by = row_y;
    for (bw, lbl, style, act, disabled) in tg_btns {
        if bx > x + 15.0 && bx + bw > x + w - 15.0 {
            bx = x + 15.0;
            by += 40.0;
        }
        ctx.push_button(Rect::new(bx, by, bw, 32.0), lbl, style, act, disabled);
        bx += bw + 8.0;
    }

    let m_y = by + 44.0;
    let m_w = ((w - 30.0 - 24.0) * 0.25).floor();
    let tg_metrics = [
        (
            "MTPROTO",
            state.tgws.mtproto_tunneled.to_string(),
            theme::OK_TEXT,
        ),
        (
            "WS ТУННЕЛЕЙ",
            state.tgws.tg_ws_tunneled.to_string(),
            theme::ACCENT,
        ),
        (
            "АКТИВНЫХ",
            state.tgws.active_connections.to_string(),
            theme::TEXT,
        ),
        ("ОШИБОК", state.tgws.ws_errors.to_string(), theme::WARN_TEXT),
    ];
    for (i, (k, v, vc)) in tg_metrics.iter().enumerate() {
        let mr = Rect::new(x + 15.0 + (i as f32) * (m_w + 8.0), m_y, m_w, 30.0);
        ctx.d2d.fill_rounded(mr, theme::R_SM, theme::INSET);
        ctx.d2d.stroke_rounded(mr, theme::R_SM, 1.0, theme::GRID);
        ctx.d2d.draw_text(
            Rect::new(mr.x + 9.0, mr.y, 92.0, mr.h),
            k,
            FontKey::Mono105,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Center,
            false,
        );
        ctx.d2d.draw_text(
            Rect::new(mr.x + 98.0, mr.y, (mr.w - 107.0).max(24.0), mr.h),
            v,
            FontKey::Mono11Bold,
            *vc,
            TextAlign::Right,
            VertAlign::Center,
            false,
        );
    }
    cy += c1_h + 12.0;

    // Section 02: DC1..DC5
    let c2_h = 148.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c2_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "02 // TELEGRAM DC1–DC5",
        "",
    );
    ctx.d2d.draw_text(
        Rect::new(x + w - 15.0 - 150.0 - 146.0, cy + 10.0, 140.0, 18.0),
        "KWS*.WEB.TELEGRAM.ORG",
        FontKey::Mono10,
        theme::MUTED,
        TextAlign::Right,
        VertAlign::Center,
        false,
    );
    let probing = state.busy.contains("tgws_probe");
    ctx.push_button(
        Rect::new(x + w - 15.0 - 148.0, cy + 6.0, 148.0, 24.0),
        if probing {
            "Проверка..."
        } else {
            "Проверить DC1–DC5"
        },
        ButtonStyle::Default,
        ActionId::ProbeTgDcs,
        probing,
    );

    let dcs: [(u8, &str, &str); 5] = [
        (1, "Miami", "kws1.web.telegram.org"),
        (2, "Amsterdam", "kws2.web.telegram.org"),
        (3, "Miami", "kws3.web.telegram.org"),
        (4, "Amsterdam", "kws4.web.telegram.org"),
        (5, "Singapore", "kws5.web.telegram.org"),
    ];
    let tile_w = ((w - 30.0 - 36.0) / 5.0).floor();
    for (i, &(dc, city, host)) in dcs.iter().enumerate() {
        let tr = Rect::new(
            x + 15.0 + (i as f32) * (tile_w + 9.0),
            cy + 40.0,
            tile_w,
            92.0,
        );
        let st = state.tgws.dc_stats.iter().find(|s| s.dc == dc);
        let pr = state.tg_probe_map.get(&dc);

        let mut status_txt = if probing {
            "проверка...".to_string()
        } else if dc == 2 || dc == 4 {
            "149.154.167.220".to_string()
        } else {
            "ожидание / WSS".to_string()
        };
        let mut status_col = if !probing && (dc == 2 || dc == 4) {
            theme::ACCENT
        } else {
            theme::MUTED
        };
        let mut border_col = if dc == 2 {
            Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.5)
        } else if dc == 4 {
            Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.35)
        } else {
            theme::GRID
        };

        if !probing {
            if let Some(st) = st
                && st.ok > 0
            {
                let lat = pr.and_then(|p| p.direct_ws_ms.or(p.split_ws_ms).or(p.relay_ws_ms));
                status_txt = match lat {
                    Some(ms) => format!("OK · {} ({ms}ms)", st.ok),
                    None => format!("OK · {}", st.ok),
                };
                status_col = theme::OK_TEXT;
                border_col = Rgba::from_rgba(0x22, 0xC5, 0x5E, 0.55);
            } else if let Some(pr) = pr {
                match pr.status.as_str() {
                    "DirectOk" => {
                        let ms = pr.direct_ws_ms.or(pr.direct_tcp_ms).unwrap_or(0);
                        status_txt = if ms > 0 {
                            format!("OK {ms}ms")
                        } else {
                            "OK".into()
                        };
                        status_col = theme::OK_TEXT;
                        border_col = Rgba::from_rgba(0x22, 0xC5, 0x5E, 0.55);
                    }
                    "SplitBypassOk" => {
                        let ms = pr.split_ws_ms.unwrap_or(0);
                        status_txt = if ms > 0 {
                            format!("SPLIT OK {ms}ms")
                        } else {
                            "SPLIT OK".into()
                        };
                        status_col = theme::OK_TEXT;
                        border_col = Rgba::from_rgba(0x22, 0xC5, 0x5E, 0.55);
                    }
                    "RelayRequired" => {
                        let ms = pr.relay_ws_ms.unwrap_or(0);
                        status_txt = if ms > 0 {
                            format!("РЕЛЕЙ OK {ms}ms")
                        } else {
                            "РЕЛЕЙ OK".into()
                        };
                        status_col = theme::ACCENT;
                        border_col = Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.55);
                    }
                    "Blocked" => {
                        status_txt = "TLS/СБРОС".into();
                        status_col = theme::BAD_TEXT;
                        border_col = theme::BAD_BORDER;
                    }
                    "Timeout" | "Error" => {
                        status_txt = "IP-БЛОК".into();
                        status_col = theme::BAD_TEXT;
                        border_col = theme::BAD_BORDER;
                    }
                    _ => {}
                }
            } else if let Some(st) = st
                && st.err > 0
            {
                let reason = short_dc_err_reason(st.last_error.as_deref());
                status_txt = if (dc == 1 || dc == 3 || dc == 5) && reason == "таймаут" {
                    format!("ОШ: {} (IP-блок)", st.err)
                } else {
                    format!("ОШ: {} ({reason})", st.err)
                };
                status_col = if dc == 2 || dc == 4 {
                    theme::WARN_TEXT
                } else {
                    theme::BAD_TEXT
                };
                border_col = theme::WARN_BORDER;
            }
        }

        ctx.d2d.fill_rounded(tr, theme::R_MD, theme::INSET);
        ctx.d2d.stroke_rounded(tr, theme::R_MD, 1.0, border_col);
        ctx.d2d.draw_text(
            Rect::new(tr.x + 10.0, tr.y + 8.0, tr.w - 20.0, 18.0),
            &format!("DC{dc}"),
            FontKey::Sans13Bold,
            theme::TEXT,
            TextAlign::Left,
            VertAlign::Top,
            false,
        );
        ctx.d2d.draw_text(
            Rect::new(tr.x + 10.0, tr.y + 27.0, tr.w - 20.0, 14.0),
            city,
            FontKey::Sans11,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        ctx.d2d.draw_text(
            Rect::new(tr.x + 10.0, tr.y + 44.0, tr.w - 20.0, 14.0),
            host,
            FontKey::Mono10,
            if dc == 2 || dc == 4 {
                theme::ACCENT
            } else {
                theme::MUTED_DIM
            },
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        ctx.d2d.draw_text(
            Rect::new(tr.x + 10.0, tr.y + 66.0, tr.w - 20.0, 16.0),
            &status_txt,
            FontKey::Mono10Bold,
            status_col,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
    }
    cy += c2_h + 12.0;

    // Section 03: WSS Relay
    let c3_h = 128.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c3_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "03 // WSS-РЕЛЕЙ ДЛЯ DC1 / DC3 / DC5 (ОПЦИОНАЛЬНО)",
        "CF WORKER / FALLBACK",
    );
    let save_w = 120.0;
    let relay_rect = Rect::new(
        x + 15.0,
        cy + 40.0,
        (w - 30.0 - save_w - 8.0).max(120.0),
        34.0,
    );
    ctx.layout.input_rects.insert(InputId::TgRelay, relay_rect);
    let rl_kind = HitKind::Input(InputId::TgRelay);
    let rl_hov = ctx.ui.is_hovered(&rl_kind);
    ctx.d2d.draw_text_input(
        relay_rect,
        &mut state.tg_relay_in,
        "wss://your-worker.workers.dev или cfproxy-домен",
        state.focused_input == Some(InputId::TgRelay),
        state.caret_visible,
        rl_hov,
    );
    ctx.layout.hits.push(HitRegion {
        rect: relay_rect,
        kind: rl_kind,
        cursor_hand: false,
        cursor_ibeam: true,
        clip: ctx.clip,
    });
    ctx.push_button(
        Rect::new(relay_rect.right() + 8.0, cy + 41.0, save_w, 32.0),
        "Сохранить",
        ButtonStyle::Cta,
        ActionId::SaveTgRelay,
        state.busy.contains("tgws_relay"),
    );
    ctx.d2d.draw_text_wrapped(
        Rect::new(x + 15.0, cy + 82.0, w - 30.0, 38.0),
        "DC2 и DC4 работают напрямую через 149.154.167.220. Если нужны каналы/медиа на заблокированных DC1, DC3 или DC5 — укажите свой WSS-релей (Cloudflare Worker); для DC2/DC4 останется прямой канал.",
        FontKey::Sans115,
        theme::MUTED,
    );
    cy += c3_h;
    cy - y
}

fn draw_tab_diag(ctx: &mut DrawCtx<'_>, state: &mut AppState, x: f32, y: f32, w: f32) -> f32 {
    let mut cy = y;
    // Section 01: Traffic recording & export
    let diag_btn_total = 188.0
        + 8.0
        + 174.0
        + 8.0
        + 174.0
        + if state.diag_export.is_some() {
            154.0
        } else {
            0.0
        };
    let wrap_diag_btns = w - 30.0 < diag_btn_total;
    let c1_h = 166.0 + if wrap_diag_btns { 40.0 } else { 0.0 };
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c1_h), AccentBar::Cyan);
    let trace_badge = if !state.trace.service_online && state.trace.error.is_some() {
        "СЛУЖБА ОФЛАЙН".to_string()
    } else if state.trace.enabled {
        format!(
            "ЗАПИСЬ · {}с · {} соб.",
            state.trace.remaining_secs, state.trace.captured
        )
    } else if state.trace.captured > 0 {
        format!("ЗАПИСЬ ВЫКЛ ({} в буфере)", state.trace.captured)
    } else {
        "ЗАПИСЬ ВЫКЛ".to_string()
    };
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "01 // ЗАПИСЬ ТРАФИКА И ОТЧЁТ",
        if state.trace.enabled {
            ""
        } else {
            &trace_badge
        },
    );
    if state.trace.enabled {
        ctx.d2d.draw_text(
            Rect::new(x + w * 0.5, cy + 12.0, w * 0.5 - 15.0, 16.0),
            &trace_badge,
            FontKey::Mono105Bold,
            theme::OK_TEXT,
            TextAlign::Right,
            VertAlign::Top,
            false,
        );
    }
    ctx.d2d.draw_text_wrapped(
        Rect::new(x + 15.0, cy + 38.0, w - 30.0, 38.0),
        "Чтобы не гадать, почему не открываются демки или звонок Discord: 1) нажмите Начать запись, 2) включите демку/звонок на 15–30 сек, 3) нажмите Собрать отчёт (.txt) и отправьте файл (VPN-ключи, подписки и токены вырезаются автоматически).",
        FontKey::Sans12,
        theme::MUTED,
    );
    let mut diag_btns: Vec<(f32, &str, ButtonStyle, ActionId, bool)> = vec![
        (
            188.0,
            if state.trace.enabled {
                "Остановить запись"
            } else {
                "Начать запись (3 мин)"
            },
            if state.trace.enabled {
                ButtonStyle::Stop
            } else {
                ButtonStyle::Cyan
            },
            ActionId::ToggleTrace,
            state.busy.contains("trace_toggle"),
        ),
        (
            174.0,
            "Собрать отчёт (.txt)",
            ButtonStyle::Cta,
            ActionId::ExportDiag,
            state.busy.contains("diag_export"),
        ),
        (
            174.0,
            "Открыть папку логов",
            ButtonStyle::Default,
            ActionId::OpenLogsDir,
            state.busy.contains("open_logs"),
        ),
    ];
    if state.diag_export.is_some() {
        diag_btns.push((
            146.0,
            "Показать .txt",
            ButtonStyle::Cyan,
            ActionId::RevealExportedDiag,
            false,
        ));
    }
    let mut bx = x + 15.0;
    let mut by = cy + 84.0;
    for (bw, lbl, style, act, disabled) in diag_btns {
        if bx > x + 15.0 && bx + bw > x + w - 15.0 {
            bx = x + 15.0;
            by += 40.0;
        }
        ctx.push_button(Rect::new(bx, by, bw, 32.0), lbl, style, act, disabled);
        bx += bw + 8.0;
    }
    let info_y = by + 44.0;
    let info_line = if let Some(ref exp) = state.diag_export {
        let kb = (exp.size_bytes / 1024).max(1);
        format!(
            "Отчёт сохранён: {} ({kb} КБ, строк трассировки: {})",
            exp.saved_path, exp.trace_lines
        )
    } else if !state.diag_logs.log_dirs.is_empty() {
        format!("Папки логов: {}", state.diag_logs.log_dirs.join(" · "))
    } else {
        "Папки логов: %ProgramData%\\ZeroDPI\\logs · <папка установки>\\logs".to_string()
    };
    ctx.d2d.draw_text(
        Rect::new(x + 15.0, info_y, w - 30.0, 20.0),
        &info_line,
        FontKey::Mono105,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    cy += c1_h + 12.0;

    // Section 02: Doctor
    let c2_h = 88.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c2_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "02 // ДИАГНОСТИКА КОНФЛИКТОВ И ЛИНИИ",
        "ZERODPI DOCTOR",
    );
    let doc_w = 158.0;
    ctx.d2d.draw_text_wrapped(
        Rect::new(x + 15.0, cy + 40.0, (w - 30.0 - doc_w - 14.0).max(120.0), 38.0),
        "Проверяет права, конфликты winws / GoodbyeDPI / WinDivert, фильтр портов, адаптеры, защиту игр Riot и связь с zerodpi.space.",
        FontKey::Sans12,
        theme::MUTED,
    );
    ctx.push_button(
        Rect::new(x + w - 15.0 - doc_w, cy + 41.0, doc_w, 32.0),
        if state.busy.contains("diag_run") {
            "Проверка..."
        } else {
            "Запустить Doctor"
        },
        ButtonStyle::Cta,
        ActionId::RunDiag,
        state.busy.contains("diag_run"),
    );
    cy += c2_h + 12.0;

    // Section 03: Log viewer
    let log_box_h = 280.0;
    let c3_h = 56.0 + log_box_h;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c3_h), AccentBar::None);
    let fname_suffix = state
        .diag_logs
        .file
        .as_deref()
        .map(|f| format!(" · {f}"))
        .unwrap_or_default();
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 22.0),
        &format!("03 // ЖУРНАЛ И РЕЗУЛЬТАТ ПРОВЕРКИ{fname_suffix}"),
        "",
    );
    ctx.push_button(
        Rect::new(x + w - 15.0 - 98.0 - 106.0, cy + 7.0, 98.0, 24.0),
        "Копировать",
        ButtonStyle::Default,
        ActionId::CopyDiagLogs,
        false,
    );
    ctx.push_button(
        Rect::new(x + w - 15.0 - 98.0, cy + 7.0, 98.0, 24.0),
        "↻ Обновить",
        ButtonStyle::Default,
        ActionId::RefreshDiagLogs,
        false,
    );

    let log_lines: Vec<String> = if let Some(ref doc) = state.diag_doctor_output {
        doc.lines().map(ToString::to_string).collect()
    } else {
        state.diag_logs.lines.clone()
    };
    let lr = Rect::new(x + 15.0, cy + 41.0, w - 30.0, log_box_h);
    let track = {
        let sc = state.scrolls.entry(ScrollId::DiagLog).or_default();
        let hov = ctx
            .ui
            .is_hovered(&HitKind::ScrollbarThumb(ScrollId::DiagLog));
        ctx.d2d.draw_scrollable_text_box(
            lr,
            &log_lines,
            "Логи пока пусты.",
            sc,
            theme::TEXT,
            FontKey::Mono11,
            hov,
        )
    };
    register_scroll_region(ctx, state, ScrollId::DiagLog, lr, track);
    cy += c3_h;
    cy - y
}

fn draw_tab_qr(ctx: &mut DrawCtx<'_>, state: &AppState, x: f32, y: f32, w: f32) -> f32 {
    let mut cy = y;
    let c1_h = 336.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c1_h), AccentBar::Cyan);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "01 // QR-КОД СИНХРОНИЗАЦИИ",
        "ZDPI-QR1",
    );
    let qr_rect = Rect::new(x + 15.0, cy + 40.0, 280.0, 280.0);
    ctx.d2d.draw_qr_code(qr_rect, state.qr_matrix.as_ref());

    let rx = qr_rect.right() + 22.0;
    let rw = (w - 30.0 - 280.0 - 22.0).max(160.0);
    ctx.d2d.draw_text(
        Rect::new(rx, cy + 72.0, rw, 22.0),
        "Перенос настроек на Android",
        FontKey::Sans17Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.d2d.draw_text_wrapped(
        Rect::new(rx, cy + 100.0, rw, 38.0),
        "Отсканируйте QR во вкладке «Синхр.» на телефоне — стратегия и 4 полосы перенесутся без приватных ключей.",
        FontKey::Sans125,
        theme::MUTED,
    );
    let code_box = Rect::new(rx, cy + 148.0, rw, 74.0);
    ctx.d2d.fill_rounded(code_box, theme::R_SM, theme::INSET);
    ctx.d2d
        .stroke_rounded(code_box, theme::R_SM, 1.0, theme::GRID);
    ctx.d2d.draw_text_wrapped(
        code_box.inset(10.0, 8.0),
        if state.qr.code.is_empty() {
            "—"
        } else {
            &state.qr.code
        },
        FontKey::Mono11,
        theme::ACCENT,
    );
    ctx.push_button(
        Rect::new(rx, cy + 234.0, 146.0, 32.0),
        "Копировать код",
        ButtonStyle::Cta,
        ActionId::CopyQrCode,
        state.qr.code.is_empty(),
    );
    ctx.push_button(
        Rect::new(rx + 154.0, cy + 234.0, 124.0, 32.0),
        "Обновить QR",
        ButtonStyle::Default,
        ActionId::ReloadQr,
        false,
    );
    ctx.d2d
        .draw_chip(rx + 288.0, cy + 239.0, "СЕКРЕТЫ СКРЫТЫ", ChipKind::Ok);
    cy += c1_h + 12.0;

    // Section 02: Состав пакета
    let c2_h = 98.0;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c2_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "02 // СОСТАВ ПАКЕТА",
        "SHA-256 OK",
    );
    let col3_w = ((w - 30.0 - 16.0) / 3.0).floor();
    let strat_lbl = if state.qr.strategy.is_empty() {
        "—"
    } else {
        &state.qr.strategy
    };
    let tun_lbl = format!("{} доменов", state.qr.needs_tunnel_count);
    let cells = [
        ("Стратегия", strat_lbl, theme::ACCENT),
        ("NEEDS_TUNNEL", &tun_lbl, theme::WARN_TEXT),
        ("Формат QR", "ZDPI-QR1", theme::TEXT),
    ];
    for (i, (k, v, vc)) in cells.iter().enumerate() {
        let cr = Rect::new(
            x + 15.0 + (i as f32) * (col3_w + 8.0),
            cy + 41.0,
            col3_w,
            42.0,
        );
        ctx.d2d.fill_rounded(cr, theme::R_MD, theme::INSET);
        ctx.d2d.stroke_rounded(cr, theme::R_MD, 1.0, theme::GRID);
        ctx.d2d.draw_text(
            Rect::new(cr.x + 12.0, cr.y, 110.0, cr.h),
            k,
            FontKey::Sans125,
            theme::TEXT,
            TextAlign::Left,
            VertAlign::Center,
            false,
        );
        ctx.d2d.draw_text(
            Rect::new(cr.x + 116.0, cr.y, (cr.w - 128.0).max(40.0), cr.h),
            v,
            FontKey::Mono11Bold,
            *vc,
            TextAlign::Right,
            VertAlign::Center,
            true,
        );
    }
    cy += c2_h;
    cy - y
}

fn draw_tab_settings(ctx: &mut DrawCtx<'_>, state: &mut AppState, x: f32, y: f32, w: f32) -> f32 {
    let mut cy = y;
    let guide_h = if state.ext_guide_open { 86.0 } else { 0.0 };
    let c1_h = 282.0 + guide_h;
    ctx.d2d
        .draw_card(Rect::new(x, cy, w, c1_h), AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(x + 15.0, cy + 12.0, w - 30.0, 20.0),
        "01 // ТЕЛЕМЕТРИЯ, ОБНОВЛЕНИЯ И РАСШИРЕНИЕ",
        "CONFIG.YAML",
    );

    let toggles = [
        (
            "Анонимная телеметрия (ASN + успех)",
            "Включена по умолчанию: отправляет обезличенный отчёт (ASN + успех стратегии) на zerodpi.space без ключей",
            "auto_report",
            state.settings.auto_report,
        ),
        (
            "Проверка обновлений при запуске",
            "Первичный источник: zerodpi.space, резерв: GitHub Releases",
            "check_updates",
            state.settings.check_updates,
        ),
        (
            "Широкие UDP-порты Discord (голос)",
            "Исправляет ошибку «Нет маршрута» в голосовых каналах. Игры, античиты и порты Riot (5000–5500, 7000–8500) исключены.",
            "discord_any_udp_port",
            state.settings.discord_any_udp_port,
        ),
    ];
    let mut ry = cy + 40.0;
    for (title, sub, key, val) in toggles {
        let rr = Rect::new(x + 15.0, ry, w - 30.0, 50.0);
        ctx.d2d.fill_rounded(rr, theme::R_MD, theme::INSET);
        ctx.d2d.stroke_rounded(rr, theme::R_MD, 1.0, theme::GRID);
        let sw_w = 114.0;
        ctx.d2d.draw_text(
            Rect::new(
                rr.x + 12.0,
                rr.y + 7.0,
                (rr.w - sw_w - 30.0).max(80.0),
                18.0,
            ),
            title,
            FontKey::Sans13Bold,
            theme::TEXT,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        ctx.d2d.draw_text(
            Rect::new(
                rr.x + 12.0,
                rr.y + 27.0,
                (rr.w - sw_w - 30.0).max(80.0),
                16.0,
            ),
            sub,
            FontKey::Mono105,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        let sw_box = Rect::new(rr.right() - sw_w - 10.0, rr.y + 11.0, sw_w, 28.0);
        ctx.d2d.fill_rounded(sw_box, theme::R_SM, theme::BG);
        ctx.d2d
            .stroke_rounded(sw_box, theme::R_SM, 1.0, theme::GRID);
        ctx.push_toggle_opt(
            Rect::new(sw_box.x + 2.0, sw_box.y + 2.0, 54.0, 24.0),
            "ВКЛ",
            val,
            true,
            ActionId::ToggleSetting { key, value: true },
            false,
        );
        ctx.push_toggle_opt(
            Rect::new(sw_box.x + 58.0, sw_box.y + 2.0, 54.0, 24.0),
            "ВЫКЛ",
            !val,
            false,
            ActionId::ToggleSetting { key, value: false },
            false,
        );
        ry += 57.0;
    }

    // Extension card inside section 01
    let ext_r = Rect::new(x + 15.0, ry, w - 30.0, 62.0 + guide_h);
    ctx.d2d.fill_rounded(ext_r, theme::R_MD, theme::INSET);
    ctx.d2d.stroke_rounded(ext_r, theme::R_MD, 1.0, theme::GRID);
    let tok_btn_w = 216.0;
    ctx.d2d.draw_text(
        Rect::new(
            ext_r.x + 12.0,
            ext_r.y + 8.0,
            (ext_r.w - tok_btn_w - 30.0).max(80.0),
            18.0,
        ),
        "Расширение для Chrome / Edge (опционально)",
        FontKey::Sans13Bold,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.d2d.draw_text(
        Rect::new(ext_r.x + 12.0, ext_r.y + 27.0, (ext_r.w - tok_btn_w - 30.0).max(80.0), 15.0),
        "Добавляет текущий сайт в обход или исключения в 1 клик. Для работы ZeroDPI ставить не обязательно.",
        FontKey::Mono105,
        theme::MUTED,
        TextAlign::Left,
        VertAlign::Top,
        true,
    );
    ctx.push_button(
        Rect::new(
            ext_r.right() - tok_btn_w - 10.0,
            ext_r.y + 10.0,
            tok_btn_w,
            30.0,
        ),
        "Копировать токен расширения",
        ButtonStyle::Cyan,
        ActionId::CopyTrayToken,
        state.busy.contains("tray_token"),
    );
    ctx.push_toggle_opt(
        Rect::new(ext_r.x + 10.0, ext_r.y + 42.0, 250.0, 18.0),
        if state.ext_guide_open {
            "▾ Скрыть инструкцию (4 шага)"
        } else {
            "▸ Как подключить расширение (4 шага)"
        },
        state.ext_guide_open,
        true,
        ActionId::ToggleExtGuide,
        false,
    );
    if state.ext_guide_open {
        let base_dir = if state.status.zapret_dir.is_empty() {
            "."
        } else {
            state.status.zapret_dir.trim_end_matches(['\\', '/'])
        };
        let guide = format!(
            "1. Запустите ZeroDPI Tray (мост 127.0.0.1:18499).\n\
             2. Откройте chrome://extensions или edge://extensions и включите Режим разработчика.\n\
             3. Нажмите «Загрузить распакованное расширение» и выберите: {base_dir}\\extensions\\browser\n\
             4. Нажмите «Копировать токен расширения» выше и вставьте его в окне расширения."
        );
        ctx.d2d.draw_text_wrapped(
            Rect::new(
                ext_r.x + 14.0,
                ext_r.y + 64.0,
                ext_r.w - 28.0,
                guide_h - 6.0,
            ),
            &guide,
            FontKey::Mono105,
            theme::MUTED,
        );
    }
    cy += c1_h + 12.0;

    // Bottom 2 columns: Updates & Recovery
    let col_w = ((w - 12.0) * 0.5).floor();
    let upd_out_h: f32 = if state.update_output.is_some() {
        64.0
    } else {
        0.0
    };
    let rb_out_h: f32 = if state.rollback_output.is_some() {
        112.0
    } else {
        0.0
    };
    let c2_h = (132.0 + upd_out_h).max(166.0 + rb_out_h);

    // Left: Updates
    let left_r = Rect::new(x, cy, col_w, c2_h);
    ctx.d2d.draw_card(left_r, AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(left_r.x + 15.0, left_r.y + 12.0, col_w - 30.0, 20.0),
        "02 // ПРОВЕРКА ОБНОВЛЕНИЙ",
        "ZERODPI.SPACE",
    );
    let vr = Rect::new(left_r.x + 15.0, left_r.y + 41.0, col_w - 30.0, 36.0);
    ctx.d2d.fill_rounded(vr, theme::R_MD, theme::INSET);
    ctx.d2d.stroke_rounded(vr, theme::R_MD, 1.0, theme::GRID);
    ctx.d2d.draw_text(
        Rect::new(vr.x + 12.0, vr.y, 140.0, vr.h),
        "Текущая версия",
        FontKey::Sans125,
        theme::TEXT,
        TextAlign::Left,
        VertAlign::Center,
        false,
    );
    let v_lbl = format!(
        "v{}",
        if state.settings.version.is_empty() {
            env!("CARGO_PKG_VERSION")
        } else {
            &state.settings.version
        }
    );
    ctx.d2d.draw_text(
        Rect::new(vr.x + 150.0, vr.y, (vr.w - 162.0).max(50.0), vr.h),
        &v_lbl,
        FontKey::Mono11Bold,
        theme::OK_TEXT,
        TextAlign::Right,
        VertAlign::Center,
        false,
    );
    ctx.push_button(
        Rect::new(left_r.x + 15.0, left_r.y + 87.0, col_w - 30.0, 32.0),
        if state.busy.contains("check_updates") {
            "Проверка..."
        } else {
            "Проверить обновления сейчас"
        },
        ButtonStyle::Cta,
        ActionId::CheckUpdates,
        state.busy.contains("check_updates"),
    );
    if let Some(ref upd) = state.update_output {
        let ubox = Rect::new(left_r.x + 15.0, left_r.y + 127.0, col_w - 30.0, 56.0);
        ctx.d2d.fill_rounded(ubox, theme::R_SM, theme::INSET);
        ctx.d2d.stroke_rounded(ubox, theme::R_SM, 1.0, theme::GRID);
        ctx.d2d
            .draw_text_wrapped(ubox.inset(8.0, 6.0), upd, FontKey::Mono105, theme::ACCENT);
    }

    // Right: Recovery
    let right_r = Rect::new(x + col_w + 12.0, cy, col_w, c2_h);
    ctx.d2d.draw_card(right_r, AccentBar::None);
    ctx.d2d.draw_section_header(
        Rect::new(right_r.x + 15.0, right_r.y + 12.0, col_w - 30.0, 20.0),
        "03 // РЕЗЕРВНОЕ ВОССТАНОВЛЕНИЕ",
        "ZAPRET BACKUP",
    );
    let busy_act = state.busy.contains("service_action");
    ctx.push_button(
        Rect::new(right_r.x + 15.0, right_r.y + 41.0, col_w - 30.0, 32.0),
        "Проверить откат (Dry-Run)",
        ButtonStyle::Default,
        ActionId::RollbackPreview(false),
        busy_act,
    );
    ctx.push_button(
        Rect::new(right_r.x + 15.0, right_r.y + 81.0, col_w - 30.0, 32.0),
        "Откатить и вернуть zapret",
        ButtonStyle::Warn,
        ActionId::ConfirmRollback,
        busy_act,
    );
    ctx.push_button(
        Rect::new(right_r.x + 15.0, right_r.y + 121.0, col_w - 30.0, 32.0),
        "Удалить службу ZeroDPI",
        ButtonStyle::Stop,
        ActionId::ConfirmUninstall,
        busy_act,
    );
    if let Some(ref rb) = state.rollback_output {
        let lines: Vec<String> = rb.lines().map(ToString::to_string).collect();
        let rr = Rect::new(right_r.x + 15.0, right_r.y + 161.0, col_w - 30.0, rb_out_h);
        let track = {
            let sc = state.scrolls.entry(ScrollId::RollbackOut).or_default();
            let hov = ctx
                .ui
                .is_hovered(&HitKind::ScrollbarThumb(ScrollId::RollbackOut));
            ctx.d2d.draw_scrollable_text_box(
                rr,
                &lines,
                "",
                sc,
                theme::ACCENT,
                FontKey::Mono105,
                hov,
            )
        };
        register_scroll_region(ctx, state, ScrollId::RollbackOut, rr, track);
    }

    cy += c2_h;
    cy - y
}

fn register_scroll_region(
    ctx: &mut DrawCtx<'_>,
    state: &AppState,
    id: ScrollId,
    rect: Rect,
    track: Option<Rect>,
) {
    ctx.layout.scroll_rects.insert(id, rect);
    ctx.layout.hits.push(HitRegion {
        rect,
        kind: HitKind::ScrollArea(id),
        cursor_hand: false,
        cursor_ibeam: false,
        clip: ctx.clip,
    });
    if let Some(tr_rect) = track {
        ctx.layout.scroll_tracks.insert(id, tr_rect);
        if let Some(thumb) = state.scrolls.get(&id).and_then(|s| s.thumb_rect(tr_rect)) {
            ctx.layout.hits.push(HitRegion {
                rect: thumb,
                kind: HitKind::ScrollbarThumb(id),
                cursor_hand: true,
                cursor_ibeam: false,
                clip: ctx.clip,
            });
        }
    }
}

fn draw_vpn_picker_modal(
    d2d: &mut D2dRenderer,
    state: &mut AppState,
    ui: &UiInteract,
    layout: &mut FrameLayout,
    win_w: f32,
    win_h: f32,
) {
    let full = Rect::new(0.0, 0.0, win_w, win_h);
    d2d.fill_rect(full, theme::SCRIM);
    layout.hits.push(HitRegion {
        rect: full,
        kind: HitKind::Action(ActionId::CloseVpnPicker),
        cursor_hand: false,
        cursor_ibeam: false,
        clip: None,
    });

    let mw = 740.0_f32.min(win_w - 48.0).max(460.0);
    let mh = 540.0_f32.min(win_h - 48.0).max(360.0);
    let mr = Rect::new(
        ((win_w - mw) * 0.5).floor(),
        ((win_h - mh) * 0.5).floor(),
        mw,
        mh,
    );
    d2d.fill_rounded(mr, theme::R_MD, theme::PANEL);
    d2d.stroke_rounded(mr, theme::R_MD, 1.5, theme::ACCENT);
    layout.hits.push(HitRegion {
        rect: mr,
        kind: HitKind::ModalScrim,
        cursor_hand: false,
        cursor_ibeam: false,
        clip: None,
    });

    let mut ctx = DrawCtx {
        d2d,
        ui,
        layout,
        clip: Some(mr),
    };

    // Modal header
    let title_src = state
        .vpn
        .title
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or(state.vpn.subscription_summary.as_deref())
        .unwrap_or("ПОДПИСКА");
    let title_hdr = format!(
        "ВЫБОР СЕРВЕРА // {} ({})",
        title_src
            .chars()
            .take(22)
            .collect::<String>()
            .to_ascii_uppercase(),
        state.vpn.nodes.len()
    );
    let close_w = 96.0;
    let reachable: Vec<u32> = state.vpn.nodes.iter().filter_map(|n| n.ping_ms).collect();
    let stats_txt = if let Some(best) = reachable.iter().copied().min() {
        format!("{} онлайн · лучший {best} ms", reachable.len())
    } else {
        "нажмите «⚡ Пинг»".to_string()
    };
    let stats_w = 188.0;
    ctx.d2d.draw_text(
        Rect::new(
            mr.x + 16.0,
            mr.y + 12.0,
            (mr.w - close_w - stats_w - 44.0).max(120.0),
            26.0,
        ),
        &title_hdr,
        FontKey::Mono11Bold,
        theme::ACCENT,
        TextAlign::Left,
        VertAlign::Center,
        true,
    );
    ctx.d2d.draw_text(
        Rect::new(
            mr.right() - close_w - stats_w - 22.0,
            mr.y + 12.0,
            stats_w,
            26.0,
        ),
        &stats_txt,
        FontKey::Mono105,
        if reachable.is_empty() {
            theme::MUTED
        } else {
            theme::OK_TEXT
        },
        TextAlign::Right,
        VertAlign::Center,
        true,
    );
    ctx.push_button(
        Rect::new(mr.right() - close_w - 14.0, mr.y + 10.0, close_w, 28.0),
        "✕ Закрыть",
        ButtonStyle::Default,
        ActionId::CloseVpnPicker,
        false,
    );

    // Country quick-filter chips (wrap up to 2 rows)
    let chips = build_vpn_filter_chips(&state.vpn.nodes);
    let mut chip_x = mr.x + 16.0;
    let mut chip_y = mr.y + 46.0;
    let mut chip_rows = 1usize;
    let chip_h = 26.0;
    for (key, label, cnt) in &chips {
        let lbl = format!("{label} ({cnt})");
        let cw = (ctx.d2d.measure_text_width(&lbl, FontKey::Mono105Bold) + 18.0).max(58.0);
        if chip_x + cw > mr.right() - 16.0 && chip_x > mr.x + 16.0 {
            if chip_rows >= 2 {
                break;
            }
            chip_x = mr.x + 16.0;
            chip_y += chip_h + 6.0;
            chip_rows += 1;
        }
        let active = state.vpn_country_filter == *key;
        let cr = Rect::new(chip_x, chip_y, cw, chip_h);
        ctx.push_button(
            cr,
            &lbl,
            if active {
                ButtonStyle::Cyan
            } else {
                ButtonStyle::Default
            },
            ActionId::SetVpnCountryFilter(key.clone()),
            false,
        );
        chip_x += cw + 6.0;
    }

    // Search + Ping + Sort + Best toolbar
    let tool_y = chip_y + chip_h + 10.0;
    let best_w = 102.0;
    let sort_w = 114.0;
    let ping_w = 96.0;
    let search_w = (mr.w - 32.0 - best_w - sort_w - ping_w - 18.0).max(140.0);
    let search_rect = Rect::new(mr.x + 16.0, tool_y, search_w, 32.0);
    ctx.layout
        .input_rects
        .insert(InputId::VpnSearch, search_rect);
    let vs_kind = HitKind::Input(InputId::VpnSearch);
    let vs_hov = ctx.ui.is_hovered(&vs_kind);
    ctx.d2d.draw_text_input(
        search_rect,
        &mut state.vpn_search_in,
        "Поиск по стране, названию, протоколу...",
        state.focused_input == Some(InputId::VpnSearch),
        state.caret_visible,
        vs_hov,
    );
    ctx.layout.hits.push(HitRegion {
        rect: search_rect,
        kind: vs_kind,
        cursor_hand: false,
        cursor_ibeam: true,
        clip: Some(mr),
    });
    let ping_busy = state.busy.contains("vpn_ping");
    ctx.push_button(
        Rect::new(search_rect.right() + 6.0, tool_y, ping_w, 32.0),
        if ping_busy {
            "Пинг…"
        } else {
            "⚡ Пинг"
        },
        ButtonStyle::Cyan,
        ActionId::PingVpnNodes,
        ping_busy || state.vpn.nodes.is_empty(),
    );
    ctx.push_button(
        Rect::new(search_rect.right() + ping_w + 12.0, tool_y, sort_w, 32.0),
        if state.vpn_sort_by_ping {
            "По пингу ↓"
        } else {
            "По списку"
        },
        if state.vpn_sort_by_ping {
            ButtonStyle::Cyan
        } else {
            ButtonStyle::Default
        },
        ActionId::ToggleVpnSortByPing,
        false,
    );
    let has_any_ping = !reachable.is_empty();
    ctx.push_button(
        Rect::new(
            search_rect.right() + ping_w + sort_w + 18.0,
            tool_y,
            best_w,
            32.0,
        ),
        "⚡ Лучший",
        ButtonStyle::Cta,
        ActionId::SelectFastestVpnNode,
        !has_any_ping || state.busy.contains("vpn_select"),
    );

    // Filtered + sorted server list inside modal
    let q = state.vpn_search_in.text.trim().to_lowercase();
    let country = state.vpn_country_filter.clone();
    let mut filtered: Vec<crate::native_ui::api_client::VpnNodeItem> = state
        .vpn
        .nodes
        .iter()
        .filter(|n| {
            let group_ok = country.is_empty()
                || classify_vpn_node_group(&n.name).is_some_and(|(k, _)| k == country);
            let q_ok = q.is_empty()
                || n.name.to_lowercase().contains(&q)
                || n.protocol.to_lowercase().contains(&q);
            group_ok && q_ok
        })
        .cloned()
        .collect();
    if state.vpn_sort_by_ping {
        filtered.sort_by_key(|n| {
            let bucket = match (n.ping_tested, n.ping_ms) {
                (_, Some(ms)) => (0u8, ms),
                (false, None) => (1u8, u32::MAX),
                (true, None) => (2u8, u32::MAX),
            };
            (bucket.0, bucket.1, n.index)
        });
    }

    let list_y = tool_y + 42.0;
    let list_r = Rect::new(
        mr.x + 16.0,
        list_y,
        mr.w - 32.0,
        (mr.bottom() - list_y - 16.0).max(120.0),
    );
    ctx.d2d.fill_rounded(list_r, theme::R_MD, theme::INSET);
    ctx.d2d
        .stroke_rounded(list_r, theme::R_MD, 1.0, theme::GRID);
    let inner_r = list_r.inset(5.0, 5.0);
    let item_h = 37.0;
    let row_count = filtered.len().max(1);
    let off = {
        let sc = state.scrolls.entry(ScrollId::VpnDropdown).or_default();
        sc.view_h = inner_r.h;
        sc.content_h = ((row_count as f32) * item_h).max(inner_r.h);
        sc.clamp();
        sc.offset
    };
    ctx.layout
        .scroll_rects
        .insert(ScrollId::VpnDropdown, list_r);
    ctx.layout.hits.push(HitRegion {
        rect: list_r,
        kind: HitKind::ScrollArea(ScrollId::VpnDropdown),
        cursor_hand: false,
        cursor_ibeam: false,
        clip: Some(inner_r),
    });

    ctx.d2d.push_clip(inner_r);
    if filtered.is_empty() {
        ctx.d2d.draw_text(
            Rect::new(inner_r.x + 10.0, inner_r.y + 8.0, inner_r.w - 20.0, 26.0),
            "Серверы по фильтру не найдены",
            FontKey::Mono11,
            theme::MUTED,
            TextAlign::Left,
            VertAlign::Center,
            true,
        );
    } else {
        for (vis_idx, n) in filtered.iter().enumerate() {
            let rr = Rect::new(
                inner_r.x,
                inner_r.y + (vis_idx as f32) * item_h - off,
                inner_r.w - 12.0,
                item_h - 4.0,
            );
            if rr.bottom() < inner_r.y || rr.y > inner_r.bottom() {
                continue;
            }
            let kind = HitKind::Action(ActionId::SelectVpnNode(n.index));
            let hov = ctx.ui.is_hovered(&kind);
            let sel = n.selected || state.vpn.node_name.as_deref() == Some(n.name.as_str());
            if sel {
                ctx.d2d.fill_rounded(rr, theme::R_SM, theme::ACCENT_ACTIVE);
                ctx.d2d
                    .stroke_rounded(rr, theme::R_SM, 1.0, theme::ACCENT_BORDER);
                ctx.d2d
                    .fill_rect(Rect::new(rr.x, rr.y + 3.0, 3.0, rr.h - 6.0), theme::ACCENT);
            } else if hov {
                ctx.d2d.fill_rounded(rr, theme::R_SM, theme::PANEL);
            } else {
                ctx.d2d.stroke_rounded(rr, theme::R_SM, 1.0, theme::GRID);
            }

            let ping_col_w = 72.0;
            let proto_col_w = 68.0;
            let name_w = (rr.w - ping_col_w - proto_col_w - 24.0).max(100.0);
            ctx.d2d.draw_text(
                Rect::new(rr.x + 12.0, rr.y, name_w, rr.h),
                &n.name,
                if sel {
                    FontKey::Mono11Bold
                } else {
                    FontKey::Mono11
                },
                if sel { theme::ACCENT } else { theme::TEXT },
                TextAlign::Left,
                VertAlign::Center,
                true,
            );
            ctx.d2d.draw_text(
                Rect::new(
                    rr.right() - ping_col_w - proto_col_w - 6.0,
                    rr.y,
                    proto_col_w,
                    rr.h,
                ),
                &n.protocol.to_ascii_uppercase(),
                FontKey::Mono10,
                if sel { theme::OK_TEXT } else { theme::MUTED },
                TextAlign::Right,
                VertAlign::Center,
                true,
            );
            let (ping_txt, ping_col) = match (n.ping_tested, n.ping_ms) {
                (_, Some(ms)) if ms < 120 => (format!("{ms} ms"), theme::OK_TEXT),
                (_, Some(ms)) if ms < 300 => (format!("{ms} ms"), theme::WARN_TEXT),
                (_, Some(ms)) => (format!("{ms} ms"), theme::BAD_TEXT),
                (true, None) => ("таймаут".to_string(), theme::BAD_TEXT),
                (false, None) => ("—".to_string(), theme::MUTED_DIM),
            };
            ctx.d2d.draw_text(
                Rect::new(rr.right() - ping_col_w - 10.0, rr.y, ping_col_w, rr.h),
                &ping_txt,
                FontKey::Mono105Bold,
                ping_col,
                TextAlign::Right,
                VertAlign::Center,
                true,
            );
            ctx.layout.hits.push(HitRegion {
                rect: rr,
                kind,
                cursor_hand: true,
                cursor_ibeam: false,
                clip: Some(inner_r),
            });
        }
    }
    ctx.d2d.pop_clip();
    if let Some(sc) = state.scrolls.get(&ScrollId::VpnDropdown)
        && sc.is_scrollable()
    {
        let track = Rect::new(inner_r.right() - 8.0, inner_r.y + 2.0, 8.0, inner_r.h - 4.0);
        let hov = ctx
            .ui
            .is_hovered(&HitKind::ScrollbarThumb(ScrollId::VpnDropdown));
        ctx.d2d.draw_scrollbar(track, sc, hov);
        ctx.layout
            .scroll_tracks
            .insert(ScrollId::VpnDropdown, track);
        if let Some(tr) = sc.thumb_rect(track) {
            ctx.layout.hits.push(HitRegion {
                rect: tr,
                kind: HitKind::ScrollbarThumb(ScrollId::VpnDropdown),
                cursor_hand: true,
                cursor_ibeam: false,
                clip: None,
            });
        }
    }
}

fn draw_confirm_modal(
    d2d: &mut D2dRenderer,
    ui: &UiInteract,
    layout: &mut FrameLayout,
    modal: &ConfirmModal,
    win_w: f32,
    win_h: f32,
) {
    let full = Rect::new(0.0, 0.0, win_w, win_h);
    d2d.fill_rect(full, theme::SCRIM);
    layout.hits.push(HitRegion {
        rect: full,
        kind: HitKind::ModalScrim,
        cursor_hand: false,
        cursor_ibeam: false,
        clip: None,
    });

    let mw = 460.0_f32.min(win_w - 40.0);
    let mh = 176.0;
    let mr = Rect::new(
        ((win_w - mw) * 0.5).floor(),
        ((win_h - mh) * 0.5).floor(),
        mw,
        mh,
    );
    d2d.draw_card(
        mr,
        if modal.danger {
            AccentBar::Bad
        } else {
            AccentBar::Cyan
        },
    );
    d2d.draw_section_header(
        Rect::new(mr.x + 16.0, mr.y + 12.0, mr.w - 32.0, 20.0),
        &modal.title,
        "ПОДТВЕРЖДЕНИЕ",
    );
    d2d.draw_text_wrapped(
        Rect::new(mr.x + 16.0, mr.y + 44.0, mr.w - 32.0, 68.0),
        &modal.body,
        FontKey::Sans13,
        theme::TEXT,
    );
    let mut ctx = DrawCtx {
        d2d,
        ui,
        layout,
        clip: None,
    };
    ctx.push_button(
        Rect::new(
            mr.right() - 16.0 - 116.0 - 8.0 - 150.0,
            mr.bottom() - 48.0,
            116.0,
            32.0,
        ),
        "Отмена",
        ButtonStyle::Default,
        ActionId::ModalCancel,
        false,
    );
    ctx.push_button(
        Rect::new(mr.right() - 16.0 - 150.0, mr.bottom() - 48.0, 150.0, 32.0),
        &modal.confirm_label,
        if modal.danger {
            ButtonStyle::Stop
        } else {
            ButtonStyle::Warn
        },
        ActionId::ModalConfirm,
        false,
    );
}

fn draw_toast(d2d: &mut D2dRenderer, msg: &str, kind: ToastKind, win_w: f32, win_h: f32) {
    let max_w = 450.0_f32.min(win_w - 36.0);
    let text_w = (d2d.measure_text_width(msg, FontKey::Mono115) + 28.0).clamp(160.0, max_w);
    let th = (d2d.measure_wrapped_height(msg, FontKey::Mono115, text_w - 26.0) + 18.0)
        .clamp(36.0, 110.0);
    let tr = Rect::new(win_w - text_w - 18.0, win_h - th - 18.0, text_w, th);
    let (border, fg) = match kind {
        ToastKind::Info => (theme::ACCENT, theme::TEXT),
        ToastKind::Ok => (theme::OK, theme::OK_TOAST_TEXT),
        ToastKind::Warn => (theme::WARN, theme::WARN_TOAST_TEXT),
        ToastKind::Err => (theme::BAD, theme::BAD_TEXT),
    };
    d2d.fill_rounded(tr, theme::R_MD, theme::PANEL_2);
    d2d.stroke_rounded(tr, theme::R_MD, 1.0, border);
    d2d.draw_text_wrapped(tr.inset(12.0, 9.0), msg, FontKey::Mono115, fg);
}
