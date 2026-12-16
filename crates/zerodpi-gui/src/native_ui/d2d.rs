//! Direct2D + DirectWrite hardware/WARP native renderer for Tactical Deck.

use std::collections::HashMap;

use anyhow::{Context, Result};
use windows::Win32::Foundation::{HWND, RECT};
use windows::Win32::Graphics::Direct2D::Common::{
    D2D_RECT_F, D2D_SIZE_U, D2D1_COLOR_F, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED,
    D2D1_GRADIENT_STOP,
};
use windows::Win32::Graphics::Direct2D::{
    D2D1_ANTIALIAS_MODE_ALIASED, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_ELLIPSE,
    D2D1_EXTEND_MODE_CLAMP, D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_GAMMA_2_2,
    D2D1_HWND_RENDER_TARGET_PROPERTIES, D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES,
    D2D1_PRESENT_OPTIONS_NONE, D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_ROUNDED_RECT, D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE,
    D2D1CreateFactory, ID2D1Brush, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1LinearGradientBrush,
    ID2D1PathGeometry, ID2D1SolidColorBrush,
};
use windows::Win32::Graphics::DirectWrite::{
    DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
    DWRITE_FONT_WEIGHT_BOLD, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_WEIGHT_SEMI_BOLD,
    DWRITE_HIT_TEST_METRICS, DWRITE_MEASURING_MODE_NATURAL, DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
    DWRITE_PARAGRAPH_ALIGNMENT_NEAR, DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING,
    DWRITE_TEXT_ALIGNMENT_TRAILING, DWRITE_TEXT_METRICS, DWRITE_TRIMMING,
    DWRITE_TRIMMING_GRANULARITY_CHARACTER, DWRITE_WORD_WRAPPING_NO_WRAP, DWRITE_WORD_WRAPPING_WRAP,
    DWriteCreateFactory, IDWriteFactory, IDWriteFontCollection, IDWriteInlineObject,
    IDWriteTextFormat, IDWriteTextLayout,
};
use windows::Win32::UI::WindowsAndMessaging::GetClientRect;
use windows::core::{BOOL, PCWSTR};
use windows_numerics::{Matrix3x2, Vector2};
use zerodpi_core::QrMatrix;

use crate::native_ui::theme::{self, Rgba};
use crate::native_ui::widgets::{
    AccentBar, ButtonStyle, ChipKind, Rect, ScrollState, TextInputState,
};

const D2DERR_RECREATE_TARGET_CODE: u32 = 0x8899_000C;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FontKey {
    Sans11,
    Sans115,
    Sans12,
    Sans125,
    Sans13,
    Sans13Bold,
    Sans14Bold,
    Sans16Bold,
    Sans17Bold,
    Mono95,
    Mono10,
    Mono10Bold,
    Mono105,
    Mono105Bold,
    Mono11,
    Mono11Bold,
    Mono115,
    Mono14Bold,
    Mono15Bold,
    Mono17Bold,
    Mono20Bold,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VertAlign {
    Top,
    Center,
}

pub struct D2dRenderer {
    d2d_factory: ID2D1Factory,
    dw_factory: IDWriteFactory,
    rt: Option<ID2D1HwndRenderTarget>,
    brush: Option<ID2D1SolidColorBrush>,
    logo_paths: Option<[ID2D1PathGeometry; 4]>,
    formats: HashMap<(FontKey, bool, TextAlign, VertAlign), IDWriteTextFormat>,
    ellipsis_signs: HashMap<(FontKey, bool, TextAlign, VertAlign), IDWriteInlineObject>,
    mono_family: String,
    sans_family: String,
    dpi: f32,
}

struct RtResources<'a> {
    rt: &'a ID2D1HwndRenderTarget,
    brush: &'a ID2D1SolidColorBrush,
}

impl D2dRenderer {
    pub fn new(initial_dpi: f32) -> Result<Self> {
        let d2d_factory: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)? };
        let dw_factory: IDWriteFactory =
            unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED)? };

        let mono_family = if has_system_font(&dw_factory, "Cascadia Mono") {
            "Cascadia Mono".to_string()
        } else {
            "Consolas".to_string()
        };
        let sans_family = if has_system_font(&dw_factory, "Segoe UI Variable Text") {
            "Segoe UI Variable Text".to_string()
        } else {
            "Segoe UI".to_string()
        };

        let mut renderer = Self {
            d2d_factory,
            dw_factory,
            rt: None,
            brush: None,
            logo_paths: None,
            formats: HashMap::new(),
            ellipsis_signs: HashMap::new(),
            mono_family,
            sans_family,
            dpi: initial_dpi.max(96.0),
        };
        renderer.logo_paths = build_logo_geometries(&renderer.d2d_factory).ok();
        Ok(renderer)
    }

    pub fn dpi(&self) -> f32 {
        self.dpi
    }

    pub fn set_dpi(&mut self, dpi: f32) {
        self.dpi = dpi.max(96.0);
        if let Some(ref rt) = self.rt {
            unsafe {
                rt.SetDpi(self.dpi, self.dpi);
            }
        }
    }

    pub fn discard_target(&mut self) {
        self.rt = None;
        self.brush = None;
    }

    pub fn resize(&mut self, width_px: u32, height_px: u32) {
        if let Some(ref rt) = self.rt {
            let sz = D2D_SIZE_U {
                width: width_px.max(1),
                height: height_px.max(1),
            };
            unsafe {
                if rt.Resize(&sz).is_err() {
                    self.discard_target();
                }
            }
        }
    }

    fn ensure_target(&mut self, hwnd: HWND) -> Result<()> {
        if self.rt.is_some() && self.brush.is_some() {
            return Ok(());
        }
        let mut rect = RECT::default();
        unsafe {
            let _ = GetClientRect(hwnd, &mut rect);
        }
        let w_px = (rect.right - rect.left).max(1) as u32;
        let h_px = (rect.bottom - rect.top).max(1) as u32;

        let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
            dpiX: self.dpi,
            dpiY: self.dpi,
            ..Default::default()
        };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES {
            hwnd,
            pixelSize: D2D_SIZE_U {
                width: w_px,
                height: h_px,
            },
            presentOptions: D2D1_PRESENT_OPTIONS_NONE,
        };
        let rt = unsafe {
            self.d2d_factory
                .CreateHwndRenderTarget(&rt_props, &hwnd_props)
                .context("CreateHwndRenderTarget failed")?
        };
        unsafe {
            rt.SetDpi(self.dpi, self.dpi);
            rt.SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
        }
        let brush = unsafe {
            rt.CreateSolidColorBrush(&theme::TEXT.to_d2d(), None)
                .context("CreateSolidColorBrush failed")?
        };
        self.rt = Some(rt);
        self.brush = Some(brush);
        Ok(())
    }

    pub fn begin_frame(&mut self, hwnd: HWND) -> Result<(f32, f32)> {
        self.ensure_target(hwnd)?;
        let mut rect = RECT::default();
        unsafe {
            let _ = GetClientRect(hwnd, &mut rect);
        }
        let w_dip = ((rect.right - rect.left).max(1) as f32) * 96.0 / self.dpi;
        let h_dip = ((rect.bottom - rect.top).max(1) as f32) * 96.0 / self.dpi;
        let rt = self.rt.as_ref().expect("render target initialized");
        unsafe {
            rt.BeginDraw();
            rt.SetTransform(&Matrix3x2::identity());
            rt.Clear(Some(&theme::BG.to_d2d()));
        }
        Ok((w_dip, h_dip))
    }

    pub fn end_frame(&mut self) -> Result<()> {
        let Some(ref rt) = self.rt else {
            return Ok(());
        };
        let res = unsafe { rt.EndDraw(None, None) };
        if let Err(err) = res {
            if err.code().0 as u32 == D2DERR_RECREATE_TARGET_CODE {
                self.discard_target();
                return Ok(());
            }
            return Err(err.into());
        }
        Ok(())
    }

    fn res(&self) -> Option<RtResources<'_>> {
        Some(RtResources {
            rt: self.rt.as_ref()?,
            brush: self.brush.as_ref()?,
        })
    }

    fn format(
        &mut self,
        key: FontKey,
        wrap: bool,
        align: TextAlign,
        valign: VertAlign,
        ellipsis: bool,
    ) -> Option<IDWriteTextFormat> {
        let cache_key = (key, wrap, align, valign);
        if !self.formats.contains_key(&cache_key) {
            let (is_mono, weight, size) = match key {
                FontKey::Sans11 => (false, DWRITE_FONT_WEIGHT_NORMAL, 11.0),
                FontKey::Sans115 => (false, DWRITE_FONT_WEIGHT_NORMAL, 11.5),
                FontKey::Sans12 => (false, DWRITE_FONT_WEIGHT_NORMAL, 12.0),
                FontKey::Sans125 => (false, DWRITE_FONT_WEIGHT_NORMAL, 12.5),
                FontKey::Sans13 => (false, DWRITE_FONT_WEIGHT_NORMAL, 13.0),
                FontKey::Sans13Bold => (false, DWRITE_FONT_WEIGHT_SEMI_BOLD, 13.0),
                FontKey::Sans14Bold => (false, DWRITE_FONT_WEIGHT_BOLD, 14.0),
                FontKey::Sans16Bold => (false, DWRITE_FONT_WEIGHT_BOLD, 16.0),
                FontKey::Sans17Bold => (false, DWRITE_FONT_WEIGHT_BOLD, 17.0),
                FontKey::Mono95 => (true, DWRITE_FONT_WEIGHT_NORMAL, 9.5),
                FontKey::Mono10 => (true, DWRITE_FONT_WEIGHT_NORMAL, 10.0),
                FontKey::Mono10Bold => (true, DWRITE_FONT_WEIGHT_BOLD, 10.0),
                FontKey::Mono105 => (true, DWRITE_FONT_WEIGHT_NORMAL, 10.5),
                FontKey::Mono105Bold => (true, DWRITE_FONT_WEIGHT_BOLD, 10.5),
                FontKey::Mono11 => (true, DWRITE_FONT_WEIGHT_NORMAL, 11.0),
                FontKey::Mono11Bold => (true, DWRITE_FONT_WEIGHT_BOLD, 11.0),
                FontKey::Mono115 => (true, DWRITE_FONT_WEIGHT_NORMAL, 11.5),
                FontKey::Mono14Bold => (true, DWRITE_FONT_WEIGHT_BOLD, 14.0),
                FontKey::Mono15Bold => (true, DWRITE_FONT_WEIGHT_BOLD, 15.0),
                FontKey::Mono17Bold => (true, DWRITE_FONT_WEIGHT_BOLD, 17.0),
                FontKey::Mono20Bold => (true, DWRITE_FONT_WEIGHT_BOLD, 20.0),
            };
            let family = if is_mono {
                &self.mono_family
            } else {
                &self.sans_family
            };
            let fam_w = to_wide_z(family);
            let loc_w = to_wide_z("ru-RU");
            let fmt = unsafe {
                self.dw_factory
                    .CreateTextFormat(
                        PCWSTR(fam_w.as_ptr()),
                        None::<&IDWriteFontCollection>,
                        weight,
                        DWRITE_FONT_STYLE_NORMAL,
                        DWRITE_FONT_STRETCH_NORMAL,
                        size,
                        PCWSTR(loc_w.as_ptr()),
                    )
                    .ok()?
            };
            unsafe {
                let _ = fmt.SetWordWrapping(if wrap {
                    DWRITE_WORD_WRAPPING_WRAP
                } else {
                    DWRITE_WORD_WRAPPING_NO_WRAP
                });
                let _ = fmt.SetTextAlignment(match align {
                    TextAlign::Left => DWRITE_TEXT_ALIGNMENT_LEADING,
                    TextAlign::Center => DWRITE_TEXT_ALIGNMENT_CENTER,
                    TextAlign::Right => DWRITE_TEXT_ALIGNMENT_TRAILING,
                });
                let _ = fmt.SetParagraphAlignment(match valign {
                    VertAlign::Top => DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                    VertAlign::Center => DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
                });
            }
            if let Ok(sign) = unsafe { self.dw_factory.CreateEllipsisTrimmingSign(&fmt) } {
                self.ellipsis_signs.insert(cache_key, sign);
            }
            self.formats.insert(cache_key, fmt);
        }
        let fmt = self.formats.get(&cache_key)?.clone();
        unsafe {
            if ellipsis {
                if let Some(sign) = self.ellipsis_signs.get(&cache_key) {
                    let trim = DWRITE_TRIMMING {
                        granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
                        delimiter: 0,
                        delimiterCount: 0,
                    };
                    let _ = fmt.SetTrimming(&trim, sign);
                }
            } else {
                let trim = DWRITE_TRIMMING::default();
                let _ = fmt.SetTrimming(&trim, None::<&IDWriteInlineObject>);
            }
        }
        Some(fmt)
    }

    pub fn push_clip(&self, rect: Rect) {
        if let Some(r) = self.res() {
            let dr = d2d_rect(rect);
            unsafe {
                r.rt.PushAxisAlignedClip(&dr, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            }
        }
    }

    pub fn pop_clip(&self) {
        if let Some(r) = self.res() {
            unsafe {
                r.rt.PopAxisAlignedClip();
            }
        }
    }

    pub fn fill_rect(&self, rect: Rect, color: Rgba) {
        if let Some(r) = self.res() {
            let dr = d2d_rect(rect);
            unsafe {
                r.brush.SetColor(&color.to_d2d());
                r.rt.FillRectangle(&dr, r.brush);
            }
        }
    }

    pub fn fill_rounded(&self, rect: Rect, radius: f32, color: Rgba) {
        if let Some(r) = self.res() {
            let rr = D2D1_ROUNDED_RECT {
                rect: d2d_rect(rect),
                radiusX: radius,
                radiusY: radius,
            };
            unsafe {
                r.brush.SetColor(&color.to_d2d());
                r.rt.FillRoundedRectangle(&rr, r.brush);
            }
        }
    }

    pub fn stroke_rounded(&self, rect: Rect, radius: f32, stroke_w: f32, color: Rgba) {
        if let Some(r) = self.res() {
            let half = 0.5 * stroke_w;
            let rr = D2D1_ROUNDED_RECT {
                rect: D2D_RECT_F {
                    left: rect.x + half,
                    top: rect.y + half,
                    right: (rect.right() - half).max(rect.x + half),
                    bottom: (rect.bottom() - half).max(rect.y + half),
                },
                radiusX: radius,
                radiusY: radius,
            };
            unsafe {
                r.brush.SetColor(&color.to_d2d());
                r.rt.DrawRoundedRectangle(&rr, r.brush, stroke_w, None);
            }
        }
    }

    pub fn draw_line(&self, x0: f32, y0: f32, x1: f32, y1: f32, stroke_w: f32, color: Rgba) {
        if let Some(r) = self.res() {
            unsafe {
                r.brush.SetColor(&color.to_d2d());
                r.rt.DrawLine(
                    Vector2 { X: x0, Y: y0 },
                    Vector2 { X: x1, Y: y1 },
                    r.brush,
                    stroke_w,
                    None,
                );
            }
        }
    }

    pub fn draw_card(&self, rect: Rect, accent: AccentBar) {
        self.fill_rounded(rect, theme::R_MD, theme::PANEL);
        self.stroke_rounded(rect, theme::R_MD, 1.0, theme::GRID);
        let accent_col = match accent {
            AccentBar::None => return,
            AccentBar::Ok => theme::OK,
            AccentBar::Cyan => theme::ACCENT,
            AccentBar::Bad => theme::BAD,
        };
        let bar = Rect::new(rect.x, rect.y + 1.0, 3.0, (rect.h - 2.0).max(0.0));
        self.fill_rect(bar, accent_col);
    }

    pub fn draw_section_header(&mut self, rect: Rect, left: &str, right: &str) {
        self.draw_text(
            Rect::new(rect.x, rect.y, (rect.w * 0.68).max(80.0), rect.h - 4.0),
            left,
            FontKey::Mono105Bold,
            theme::ACCENT,
            TextAlign::Left,
            VertAlign::Top,
            true,
        );
        if !right.is_empty() {
            self.draw_text(
                Rect::new(rect.x + rect.w * 0.4, rect.y, rect.w * 0.6, rect.h - 4.0),
                right,
                FontKey::Mono105,
                theme::MUTED,
                TextAlign::Right,
                VertAlign::Top,
                true,
            );
        }
        let ly = rect.bottom().floor() - 0.5;
        self.draw_line(rect.x, ly, rect.right(), ly, 1.0, theme::GRID);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_text(
        &mut self,
        rect: Rect,
        text: &str,
        font: FontKey,
        color: Rgba,
        align: TextAlign,
        valign: VertAlign,
        ellipsis: bool,
    ) {
        let Some(fmt) = self.format(font, false, align, valign, ellipsis) else {
            return;
        };
        let Some(r) = self.res() else {
            return;
        };
        let wide: Vec<u16> = text.encode_utf16().collect();
        let dr = d2d_rect(rect);
        unsafe {
            r.brush.SetColor(&color.to_d2d());
            r.rt.DrawText(
                &wide,
                &fmt,
                &dr,
                r.brush,
                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
    }

    pub fn draw_text_wrapped(&mut self, rect: Rect, text: &str, font: FontKey, color: Rgba) {
        let Some(fmt) = self.format(font, true, TextAlign::Left, VertAlign::Top, false) else {
            return;
        };
        let Some(r) = self.res() else {
            return;
        };
        let wide: Vec<u16> = text.encode_utf16().collect();
        let dr = d2d_rect(rect);
        unsafe {
            r.brush.SetColor(&color.to_d2d());
            r.rt.DrawText(
                &wide,
                &fmt,
                &dr,
                r.brush,
                windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
    }

    pub fn measure_text_width(&mut self, text: &str, font: FontKey) -> f32 {
        let Some(fmt) = self.format(font, false, TextAlign::Left, VertAlign::Top, false) else {
            return (text.chars().count() as f32) * 7.5;
        };
        let wide: Vec<u16> = text.encode_utf16().collect();
        let Ok(layout) = (unsafe { self.dw_factory.CreateTextLayout(&wide, &fmt, 4096.0, 200.0) })
        else {
            return (text.chars().count() as f32) * 7.5;
        };
        let mut metrics = DWRITE_TEXT_METRICS::default();
        if unsafe { layout.GetMetrics(&mut metrics) }.is_ok() {
            metrics.widthIncludingTrailingWhitespace.ceil()
        } else {
            (text.chars().count() as f32) * 7.5
        }
    }

    pub fn measure_wrapped_height(&mut self, text: &str, font: FontKey, max_w: f32) -> f32 {
        let w = max_w.max(32.0);
        let Some(fmt) = self.format(font, true, TextAlign::Left, VertAlign::Top, false) else {
            return 18.0;
        };
        let wide: Vec<u16> = text.encode_utf16().collect();
        let Ok(layout) = (unsafe { self.dw_factory.CreateTextLayout(&wide, &fmt, w, 16384.0) })
        else {
            return 18.0;
        };
        let mut metrics = DWRITE_TEXT_METRICS::default();
        if unsafe { layout.GetMetrics(&mut metrics) }.is_ok() {
            metrics.height.ceil().max(14.0)
        } else {
            18.0
        }
    }

    pub fn draw_chip(&mut self, x: f32, y: f32, label: &str, kind: ChipKind) -> f32 {
        let tw = self.measure_text_width(label, FontKey::Mono10Bold);
        let w = (tw + 16.0).ceil();
        let h = 21.0;
        let rect = Rect::new(x, y, w, h);
        let (bg, fg, border) = chip_colors(kind);
        self.fill_rounded(rect, theme::R_SM, bg);
        self.stroke_rounded(rect, theme::R_SM, 1.0, border);
        self.draw_text(
            rect,
            label,
            FontKey::Mono10Bold,
            fg,
            TextAlign::Center,
            VertAlign::Center,
            false,
        );
        w
    }

    pub fn measure_chip_width(&mut self, label: &str) -> f32 {
        (self.measure_text_width(label, FontKey::Mono10Bold) + 16.0).ceil()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_button(
        &mut self,
        rect: Rect,
        label: &str,
        style: ButtonStyle,
        hovered: bool,
        pressed: bool,
        disabled: bool,
    ) {
        let (mut bg, mut border, mut fg) = match style {
            ButtonStyle::Default => (theme::PANEL_2, theme::GRID_HI, theme::TEXT),
            ButtonStyle::Cta => (theme::CTA, theme::CTA, theme::WHITE),
            ButtonStyle::Stop => (theme::BAD_BG, theme::BAD_BORDER, theme::BAD_TEXT),
            ButtonStyle::Cyan => (theme::ACCENT_DIM, theme::ACCENT_BORDER, theme::ACCENT),
            ButtonStyle::Warn => (theme::WARN_BG, theme::WARN_BORDER, theme::WARN_TEXT),
        };
        if disabled {
            bg.a *= 0.48;
            border.a *= 0.45;
            fg.a *= 0.50;
        } else if pressed {
            match style {
                ButtonStyle::Cta => bg = theme::CTA_HOVER,
                _ => border = theme::ACCENT,
            }
        } else if hovered {
            match style {
                ButtonStyle::Cta => bg = theme::CTA_HOVER,
                ButtonStyle::Default => {
                    bg = theme::PANEL_2_HOVER;
                    border = theme::ACCENT;
                }
                _ => {
                    border = theme::ACCENT;
                }
            }
        }
        self.fill_rounded(rect, theme::R_MD, bg);
        self.stroke_rounded(rect, theme::R_MD, 1.0, border);
        self.draw_text(
            rect,
            label,
            FontKey::Mono105Bold,
            fg,
            TextAlign::Center,
            VertAlign::Center,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_text_input(
        &mut self,
        rect: Rect,
        inp: &mut TextInputState,
        placeholder: &str,
        focused: bool,
        caret_visible: bool,
        hovered: bool,
    ) {
        self.fill_rounded(rect, theme::R_MD, theme::INSET);
        let border = if focused {
            theme::ACCENT
        } else if hovered {
            theme::GRID_HI
        } else {
            theme::GRID
        };
        self.stroke_rounded(rect, theme::R_MD, 1.0, border);

        let pad_x = 10.0;
        let inner = rect.inset(pad_x, 3.0);
        if inner.w <= 8.0 {
            return;
        }
        let disp = inp.display_text();
        let Some(fmt) = self.format(
            FontKey::Mono115,
            false,
            TextAlign::Left,
            VertAlign::Center,
            false,
        ) else {
            return;
        };

        if disp.is_empty() && !focused {
            self.draw_text(
                inner,
                placeholder,
                FontKey::Mono115,
                theme::MUTED_DIM,
                TextAlign::Left,
                VertAlign::Center,
                true,
            );
            return;
        }

        self.push_clip(inner);
        if disp.is_empty() {
            if focused && caret_visible {
                let cx = (inner.x + 1.0).floor() + 0.5;
                self.draw_line(
                    cx,
                    inner.y + 5.0,
                    cx,
                    inner.bottom() - 5.0,
                    1.5,
                    theme::ACCENT,
                );
            }
            if !placeholder.is_empty() {
                self.draw_text(
                    Rect::new(inner.x + 4.0, inner.y, (inner.w - 4.0).max(0.0), inner.h),
                    placeholder,
                    FontKey::Mono115,
                    theme::MUTED_DIM,
                    TextAlign::Left,
                    VertAlign::Center,
                    true,
                );
            }
            self.pop_clip();
            return;
        }

        let wide: Vec<u16> = disp.encode_utf16().collect();
        let Ok(layout) = (unsafe {
            self.dw_factory
                .CreateTextLayout(&wide, &fmt, 16384.0, inner.h)
        }) else {
            self.pop_clip();
            return;
        };

        let char_offsets = utf16_offsets(&disp);
        let caret_u16 = char_offsets[inp.cursor.min(char_offsets.len() - 1)];
        let caret_x_in_layout = hit_test_pos_x(&layout, caret_u16);

        // Keep caret inside visible area
        if caret_x_in_layout - inp.scroll_x > inner.w - 4.0 {
            inp.scroll_x = (caret_x_in_layout - inner.w + 8.0).max(0.0);
        } else if caret_x_in_layout - inp.scroll_x < 0.0 {
            inp.scroll_x = (caret_x_in_layout - 8.0).max(0.0);
        }

        let draw_x = inner.x - inp.scroll_x;
        if let Some((sel_a, sel_b)) = inp.selection_range() {
            let x0 =
                draw_x + hit_test_pos_x(&layout, char_offsets[sel_a.min(char_offsets.len() - 1)]);
            let x1 =
                draw_x + hit_test_pos_x(&layout, char_offsets[sel_b.min(char_offsets.len() - 1)]);
            if x1 > x0 {
                self.fill_rect(
                    Rect::new(x0, inner.y + 3.0, x1 - x0, (inner.h - 6.0).max(0.0)),
                    theme::SEL_BG,
                );
            }
        }

        if let Some(r) = self.res() {
            unsafe {
                r.brush.SetColor(&theme::TEXT.to_d2d());
                r.rt.DrawTextLayout(
                    Vector2 {
                        X: draw_x,
                        Y: inner.y,
                    },
                    &layout,
                    r.brush,
                    windows::Win32::Graphics::Direct2D::D2D1_DRAW_TEXT_OPTIONS_NONE,
                );
            }
        }

        if focused && caret_visible {
            let cx = (draw_x + caret_x_in_layout).round() + 0.5;
            self.draw_line(
                cx,
                inner.y + 4.0,
                cx,
                inner.bottom() - 4.0,
                1.5,
                theme::ACCENT,
            );
        }
        self.pop_clip();
    }

    pub fn hit_test_input_char_idx(
        &mut self,
        inp: &TextInputState,
        rect: Rect,
        click_x: f32,
    ) -> usize {
        let disp = inp.display_text();
        if disp.is_empty() {
            return 0;
        }
        let inner = rect.inset(10.0, 3.0);
        let Some(fmt) = self.format(
            FontKey::Mono115,
            false,
            TextAlign::Left,
            VertAlign::Center,
            false,
        ) else {
            return inp.char_len();
        };
        let wide: Vec<u16> = disp.encode_utf16().collect();
        let Ok(layout) = (unsafe {
            self.dw_factory
                .CreateTextLayout(&wide, &fmt, 16384.0, inner.h)
        }) else {
            return inp.char_len();
        };
        let local_x = (click_x - (inner.x - inp.scroll_x)).max(0.0);
        let mut trailing = BOOL::default();
        let mut inside = BOOL::default();
        let mut htm = DWRITE_HIT_TEST_METRICS::default();
        if unsafe {
            layout.HitTestPoint(local_x, inner.h * 0.5, &mut trailing, &mut inside, &mut htm)
        }
        .is_err()
        {
            return inp.char_len();
        }
        let u16_pos = htm.textPosition + if trailing.as_bool() { 1 } else { 0 };
        let offsets = utf16_offsets(&disp);
        offsets
            .binary_search(&u16_pos)
            .unwrap_or_else(|idx| idx)
            .min(inp.char_len())
    }

    pub fn draw_scrollbar(&self, track: Rect, scroll: &ScrollState, hovered: bool) {
        let Some(thumb) = scroll.thumb_rect(track) else {
            return;
        };
        self.fill_rounded(track, 2.0, theme::SCROLL_TRACK);
        self.fill_rounded(
            thumb,
            2.0,
            if hovered {
                theme::SCROLL_THUMB_HI
            } else {
                theme::SCROLL_THUMB
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn draw_scrollable_text_box(
        &mut self,
        rect: Rect,
        lines: &[String],
        empty_placeholder: &str,
        scroll: &mut ScrollState,
        text_color: Rgba,
        font: FontKey,
        hover_thumb: bool,
    ) -> Option<Rect> {
        self.fill_rounded(rect, theme::R_SM, theme::LOG_BG);
        self.stroke_rounded(rect, theme::R_SM, 1.0, theme::GRID);

        let pad = 10.0;
        let sb_w = 8.0;
        let content_w = (rect.w - 2.0 * pad - sb_w - 4.0).max(40.0);
        let view_h = (rect.h - 2.0 * pad).max(16.0);

        let display_lines: Vec<&str> = if lines.is_empty() {
            vec![empty_placeholder]
        } else {
            lines.iter().map(String::as_str).collect()
        };

        let mut heights = Vec::with_capacity(display_lines.len());
        let mut total_h = 0.0_f32;
        for line in &display_lines {
            let h = if line.is_empty() {
                15.0
            } else {
                self.measure_wrapped_height(line, font, content_w)
            };
            total_h += h + 2.0;
            heights.push(h);
        }
        scroll.view_h = view_h;
        scroll.content_h = total_h.max(view_h);
        scroll.clamp();

        let clip_rect = Rect::new(rect.x + 1.0, rect.y + 1.0, rect.w - 2.0, rect.h - 2.0);
        self.push_clip(clip_rect);
        let mut cur_y = rect.y + pad - scroll.offset;
        let col = if lines.is_empty() {
            theme::MUTED
        } else {
            text_color
        };
        for (line, lh) in display_lines.iter().zip(heights.iter()) {
            let next_y = cur_y + *lh + 2.0;
            if next_y >= rect.y - 20.0 && cur_y <= rect.bottom() + 20.0 && !line.is_empty() {
                self.draw_text_wrapped(
                    Rect::new(rect.x + pad, cur_y, content_w, *lh + 2.0),
                    line,
                    font,
                    col,
                );
            }
            cur_y = next_y;
        }
        self.pop_clip();

        if scroll.is_scrollable() {
            let track = Rect::new(rect.right() - sb_w - 4.0, rect.y + 4.0, sb_w, rect.h - 8.0);
            self.draw_scrollbar(track, scroll, hover_thumb);
            Some(track)
        } else {
            None
        }
    }

    pub fn draw_brand_logo(&self, rect: Rect) {
        let Some(r) = self.res() else {
            return;
        };
        let dr = d2d_rect(rect);
        // Tile background gradient
        let bg_stops = [
            D2D1_GRADIENT_STOP {
                position: 0.0,
                color: Rgba::from_rgb(0x1A, 0x2B, 0x45).to_d2d(),
            },
            D2D1_GRADIENT_STOP {
                position: 0.65,
                color: Rgba::from_rgb(0x0E, 0x15, 0x23).to_d2d(),
            },
            D2D1_GRADIENT_STOP {
                position: 1.0,
                color: Rgba::from_rgb(0x09, 0x0D, 0x15).to_d2d(),
            },
        ];
        if let Ok(sc) = unsafe {
            r.rt.CreateGradientStopCollection(&bg_stops, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP)
        } {
            let rad_props = D2D1_RADIAL_GRADIENT_BRUSH_PROPERTIES {
                center: Vector2 {
                    X: rect.x + rect.w * 0.5,
                    Y: rect.y + rect.h * 0.22,
                },
                gradientOriginOffset: Vector2 { X: 0.0, Y: 0.0 },
                radiusX: rect.w * 0.78,
                radiusY: rect.h * 0.78,
            };
            if let Ok(rb) = unsafe { r.rt.CreateRadialGradientBrush(&rad_props, None, &sc) } {
                let rr = D2D1_ROUNDED_RECT {
                    rect: dr,
                    radiusX: 4.0,
                    radiusY: 4.0,
                };
                unsafe {
                    r.rt.FillRoundedRectangle(&rr, &rb);
                }
            } else {
                self.fill_rounded(rect, 4.0, theme::INSET);
            }
        } else {
            self.fill_rounded(rect, 4.0, theme::INSET);
        }

        // Subtle cyan center aura
        let aura = D2D1_ELLIPSE {
            point: Vector2 {
                X: rect.x + rect.w * 0.5,
                Y: rect.y + rect.h * 0.5,
            },
            radiusX: rect.w * 0.34,
            radiusY: rect.h * 0.34,
        };
        unsafe {
            r.brush
                .SetColor(&Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.14).to_d2d());
            r.rt.FillEllipse(&aura, r.brush);
        }

        if let Some(ref paths) = self.logo_paths {
            let sx = rect.w / 128.0;
            let sy = rect.h / 128.0;
            let xf = Matrix3x2 {
                M11: sx,
                M12: 0.0,
                M21: 0.0,
                M22: sy,
                M31: rect.x,
                M32: rect.y,
            };
            unsafe {
                r.rt.SetTransform(&xf);
            }
            let cyan_brush = create_linear_brush(
                r.rt,
                Rgba::from_rgb(0xA5, 0xF3, 0xFC),
                Rgba::from_rgb(0x22, 0xD3, 0xEE),
                Rgba::from_rgb(0x08, 0x91, 0xB2),
            );
            let blue_brush = create_linear_brush(
                r.rt,
                Rgba::from_rgb(0x60, 0xA5, 0xFA),
                Rgba::from_rgb(0x3B, 0x82, 0xF6),
                Rgba::from_rgb(0x1D, 0x4E, 0xD8),
            );
            unsafe {
                if let Some(ref cb) = cyan_brush {
                    r.rt.FillGeometry(&paths[0], cb, None::<&ID2D1Brush>);
                    r.rt.FillGeometry(&paths[1], cb, None::<&ID2D1Brush>);
                } else {
                    r.brush.SetColor(&theme::ACCENT.to_d2d());
                    r.rt.FillGeometry(&paths[0], r.brush, None::<&ID2D1Brush>);
                    r.rt.FillGeometry(&paths[1], r.brush, None::<&ID2D1Brush>);
                }
                if let Some(ref bb) = blue_brush {
                    r.rt.FillGeometry(&paths[2], bb, None::<&ID2D1Brush>);
                    r.rt.FillGeometry(&paths[3], bb, None::<&ID2D1Brush>);
                } else {
                    r.brush.SetColor(&theme::CTA.to_d2d());
                    r.rt.FillGeometry(&paths[2], r.brush, None::<&ID2D1Brush>);
                    r.rt.FillGeometry(&paths[3], r.brush, None::<&ID2D1Brush>);
                }
                r.rt.SetTransform(&Matrix3x2::identity());
            }
        }
        self.stroke_rounded(rect, 4.0, 1.0, Rgba::from_rgba(0xFF, 0xFF, 0xFF, 0.14));
    }

    pub fn draw_qr_code(&mut self, rect: Rect, matrix: Option<&QrMatrix>) {
        self.fill_rounded(rect, theme::R_MD, theme::WHITE);
        self.stroke_rounded(rect, theme::R_MD, 2.0, theme::ACCENT);

        let Some(qr) = matrix else {
            self.draw_text(
                rect,
                "Генерация...",
                FontKey::Mono115,
                theme::BG,
                TextAlign::Center,
                VertAlign::Center,
                false,
            );
            return;
        };

        let Some(r) = self.res() else {
            return;
        };
        let quiet = 3usize;
        let total_mods = qr.size + quiet * 2;
        let avail = (rect.w.min(rect.h) - 20.0).max(64.0);
        let mod_px = (avail / (total_mods as f32)).floor().max(1.0);
        let grid_px = mod_px * (qr.size as f32);
        let ox = (rect.x + (rect.w - grid_px) * 0.5).floor();
        let oy = (rect.y + (rect.h - grid_px) * 0.5).floor();

        unsafe {
            r.rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_ALIASED);
            r.brush.SetColor(&D2D1_COLOR_F {
                r: 0.0,
                g: 0.0,
                b: 0.0,
                a: 1.0,
            });
            for my in 0..qr.size {
                let y0 = oy + (my as f32) * mod_px;
                for mx in 0..qr.size {
                    if qr.get(mx, my) {
                        let x0 = ox + (mx as f32) * mod_px;
                        let cell = D2D_RECT_F {
                            left: x0,
                            top: y0,
                            right: x0 + mod_px,
                            bottom: y0 + mod_px,
                        };
                        r.rt.FillRectangle(&cell, r.brush);
                    }
                }
            }
            r.rt.SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        }
    }
}

fn chip_colors(kind: ChipKind) -> (Rgba, Rgba, Rgba) {
    match kind {
        ChipKind::Ok => (theme::OK_BG, theme::OK_TEXT, theme::OK_BORDER),
        ChipKind::Cyan => (theme::ACCENT_DIM, theme::ACCENT, theme::ACCENT_BORDER),
        ChipKind::Blue => (theme::BLUE_BG, theme::BLUE_TEXT, theme::BLUE_BORDER),
        ChipKind::Amber => (theme::WARN_BG, theme::WARN_TEXT, theme::WARN_BORDER),
        ChipKind::Bad => (theme::BAD_BG, theme::BAD_TEXT, theme::BAD_BORDER),
    }
}

fn d2d_rect(r: Rect) -> D2D_RECT_F {
    D2D_RECT_F {
        left: r.x,
        top: r.y,
        right: r.right(),
        bottom: r.bottom(),
    }
}

fn to_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn has_system_font(dw: &IDWriteFactory, family: &str) -> bool {
    let mut coll: Option<IDWriteFontCollection> = None;
    if unsafe { dw.GetSystemFontCollection(&mut coll, false) }.is_err() {
        return false;
    }
    let Some(coll) = coll else {
        return false;
    };
    let wide = to_wide_z(family);
    let mut idx = 0u32;
    let mut exists = BOOL::default();
    unsafe {
        coll.FindFamilyName(PCWSTR(wide.as_ptr()), &mut idx, &mut exists)
            .is_ok()
            && exists.as_bool()
    }
}

fn utf16_offsets(s: &str) -> Vec<u32> {
    let mut out = Vec::with_capacity(s.chars().count() + 1);
    let mut u16_acc = 0u32;
    out.push(0);
    for ch in s.chars() {
        u16_acc += ch.len_utf16() as u32;
        out.push(u16_acc);
    }
    out
}

fn hit_test_pos_x(layout: &IDWriteTextLayout, utf16_pos: u32) -> f32 {
    let mut px = 0.0_f32;
    let mut py = 0.0_f32;
    let mut htm = DWRITE_HIT_TEST_METRICS::default();
    if unsafe { layout.HitTestTextPosition(utf16_pos, false, &mut px, &mut py, &mut htm) }.is_ok() {
        px
    } else {
        0.0
    }
}

fn create_linear_brush(
    rt: &ID2D1HwndRenderTarget,
    c0: Rgba,
    c1: Rgba,
    c2: Rgba,
) -> Option<ID2D1LinearGradientBrush> {
    let stops = [
        D2D1_GRADIENT_STOP {
            position: 0.0,
            color: c0.to_d2d(),
        },
        D2D1_GRADIENT_STOP {
            position: 0.42,
            color: c1.to_d2d(),
        },
        D2D1_GRADIENT_STOP {
            position: 1.0,
            color: c2.to_d2d(),
        },
    ];
    let sc = unsafe {
        rt.CreateGradientStopCollection(&stops, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP)
            .ok()?
    };
    let props = D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES {
        startPoint: Vector2 { X: 21.0, Y: 21.0 },
        endPoint: Vector2 { X: 107.0, Y: 107.0 },
    };
    unsafe { rt.CreateLinearGradientBrush(&props, None, &sc).ok() }
}

fn build_logo_geometries(factory: &ID2D1Factory) -> Result<[ID2D1PathGeometry; 4]> {
    let polys: [&[(f32, f32)]; 4] = [
        &[
            (21.0, 54.0),
            (21.0, 37.0),
            (37.0, 21.0),
            (44.0, 21.0),
            (44.0, 34.0),
            (42.4, 34.0),
            (34.0, 42.4),
            (34.0, 67.0),
        ],
        &[
            (50.0, 21.0),
            (107.0, 21.0),
            (65.25, 62.75),
            (56.05, 53.55),
            (75.6, 34.0),
            (50.0, 34.0),
        ],
        &[
            (78.0, 107.0),
            (21.0, 107.0),
            (62.75, 65.25),
            (71.95, 74.45),
            (52.4, 94.0),
            (78.0, 94.0),
        ],
        &[
            (107.0, 74.0),
            (107.0, 91.0),
            (91.0, 107.0),
            (84.0, 107.0),
            (84.0, 94.0),
            (85.6, 94.0),
            (94.0, 85.6),
            (94.0, 61.0),
        ],
    ];
    let mut out = Vec::with_capacity(4);
    for pts in polys {
        let geom = unsafe { factory.CreatePathGeometry()? };
        let sink = unsafe { geom.Open()? };
        unsafe {
            sink.BeginFigure(
                Vector2 {
                    X: pts[0].0,
                    Y: pts[0].1,
                },
                D2D1_FIGURE_BEGIN_FILLED,
            );
            for &(x, y) in &pts[1..] {
                sink.AddLine(Vector2 { X: x, Y: y });
            }
            sink.EndFigure(D2D1_FIGURE_END_CLOSED);
            sink.Close()?;
        }
        out.push(geom);
    }
    Ok(out.try_into().expect("4 polygons"))
}
