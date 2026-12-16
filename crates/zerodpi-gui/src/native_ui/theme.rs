//! Tactical Deck color palette and layout metrics matching `ui.rs` 1-to-1.

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rgba {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Rgba {
    pub const fn from_rgb(r: u8, g: u8, b: u8) -> Self {
        Self {
            r: (r as f32) / 255.0,
            g: (g as f32) / 255.0,
            b: (b as f32) / 255.0,
            a: 1.0,
        }
    }

    pub const fn from_rgba(r: u8, g: u8, b: u8, a: f32) -> Self {
        Self {
            r: (r as f32) / 255.0,
            g: (g as f32) / 255.0,
            b: (b as f32) / 255.0,
            a,
        }
    }

    pub fn to_d2d(self) -> windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F {
        windows::Win32::Graphics::Direct2D::Common::D2D1_COLOR_F {
            r: self.r,
            g: self.g,
            b: self.b,
            a: self.a,
        }
    }
}

pub const BG: Rgba = Rgba::from_rgb(0x0B, 0x0F, 0x17);
pub const PANEL: Rgba = Rgba::from_rgb(0x13, 0x1A, 0x26);
pub const PANEL_2: Rgba = Rgba::from_rgb(0x1A, 0x23, 0x34);
pub const PANEL_2_HOVER: Rgba = Rgba::from_rgb(0x21, 0x2C, 0x41);
pub const INSET: Rgba = Rgba::from_rgb(0x0E, 0x14, 0x20);
pub const LOG_BG: Rgba = Rgba::from_rgb(0x08, 0x0C, 0x12);
pub const GRID: Rgba = Rgba::from_rgb(0x25, 0x31, 0x47);
pub const GRID_HI: Rgba = Rgba::from_rgb(0x34, 0x45, 0x63);

pub const TEXT: Rgba = Rgba::from_rgb(0xE6, 0xED, 0xF7);
pub const TEXT_NAV: Rgba = Rgba::from_rgb(0xCB, 0xD5, 0xE1);
pub const WHITE: Rgba = Rgba::from_rgb(0xFF, 0xFF, 0xFF);
pub const MUTED: Rgba = Rgba::from_rgb(0x8E, 0xA0, 0xB8);
pub const MUTED_DIM: Rgba = Rgba::from_rgb(0x6E, 0x82, 0x9F);

pub const ACCENT: Rgba = Rgba::from_rgb(0x22, 0xD3, 0xEE);
pub const ACCENT_DIM: Rgba = Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.12);
pub const ACCENT_ACTIVE: Rgba = Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.16);
pub const ACCENT_BORDER: Rgba = Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.45);
pub const ACCENT_IDX: Rgba = Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.65);

pub const CTA: Rgba = Rgba::from_rgb(0x3B, 0x82, 0xF6);
pub const CTA_HOVER: Rgba = Rgba::from_rgb(0x25, 0x63, 0xEB);

pub const OK: Rgba = Rgba::from_rgb(0x22, 0xC5, 0x5E);
pub const OK_TEXT: Rgba = Rgba::from_rgb(0x4A, 0xDE, 0x80);
pub const OK_TOAST_TEXT: Rgba = Rgba::from_rgb(0x86, 0xEF, 0xAC);
pub const OK_BG: Rgba = Rgba::from_rgba(0x22, 0xC5, 0x5E, 0.14);
pub const OK_BORDER: Rgba = Rgba::from_rgba(0x22, 0xC5, 0x5E, 0.42);

pub const WARN: Rgba = Rgba::from_rgb(0xF5, 0x9E, 0x0B);
pub const WARN_TEXT: Rgba = Rgba::from_rgb(0xFB, 0xBF, 0x24);
pub const WARN_TOAST_TEXT: Rgba = Rgba::from_rgb(0xFC, 0xD3, 0x4D);
pub const WARN_BG: Rgba = Rgba::from_rgba(0xF5, 0x9E, 0x0B, 0.14);
pub const WARN_BORDER: Rgba = Rgba::from_rgba(0xF5, 0x9E, 0x0B, 0.45);

pub const BAD: Rgba = Rgba::from_rgb(0xEF, 0x44, 0x44);
pub const BAD_TEXT: Rgba = Rgba::from_rgb(0xFC, 0xA5, 0xA5);
pub const BAD_BG: Rgba = Rgba::from_rgba(0xEF, 0x44, 0x44, 0.14);
pub const BAD_BORDER: Rgba = Rgba::from_rgba(0xEF, 0x44, 0x44, 0.48);

pub const BLUE_TEXT: Rgba = Rgba::from_rgb(0x93, 0xC5, 0xFD);
pub const BLUE_BG: Rgba = Rgba::from_rgba(0x3B, 0x82, 0xF6, 0.16);
pub const BLUE_BORDER: Rgba = Rgba::from_rgba(0x3B, 0x82, 0xF6, 0.45);

pub const SEG_OFF: Rgba = Rgba::from_rgb(0x1E, 0x28, 0x3B);
pub const SCRIM: Rgba = Rgba::from_rgba(0x04, 0x07, 0x0C, 0.72);
pub const SEL_BG: Rgba = Rgba::from_rgba(0x22, 0xD3, 0xEE, 0.28);
pub const SCROLL_TRACK: Rgba = Rgba::from_rgba(0x0E, 0x14, 0x20, 0.75);
pub const SCROLL_THUMB: Rgba = Rgba::from_rgb(0x34, 0x45, 0x63);
pub const SCROLL_THUMB_HI: Rgba = Rgba::from_rgb(0x47, 0x5E, 0x85);

pub const R_SM: f32 = 2.0;
pub const R_MD: f32 = 3.0;
pub const SHELL_MAX_W: f32 = 1320.0;
pub const SIDEBAR_W: f32 = 264.0;
pub const HEADER_H: f32 = 54.0;
