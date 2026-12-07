//! Design tokens of the Altor app (frontend/src/theme/mockup-tokens.css, fluentkit tokens.css and animations.css)
//! as plain Rust values, so a native UI paints the same colors, radii and motion without reading CSS.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    pub const fn rgb(hex: u32) -> Rgba {
        Rgba { r: (hex >> 16) as u8, g: (hex >> 8) as u8, b: hex as u8, a: 255 }
    }

    /// `alpha` is 0..=1 as in CSS `rgba()`.
    pub const fn rgba(r: u8, g: u8, b: u8, alpha: f32) -> Rgba {
        Rgba { r, g, b, a: (alpha * 255.0 + 0.5) as u8 }
    }

    /// 0xAARRGGBB.
    pub const fn to_u32(self) -> u32 {
        ((self.a as u32) << 24) | ((self.r as u32) << 16) | ((self.g as u32) << 8) | self.b as u32
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}

/// The semantic colors both apps need: dark and light values of the same name.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub app_bg: Rgba,
    pub surface: Rgba,
    pub surface_overlay: Rgba,
    pub overlay_border: Rgba,
    pub scrim: Rgba,
    pub text: Rgba,
    pub text_secondary: Rgba,
    pub text_disabled: Rgba,
    pub border: Rgba,
    pub hover: Rgba,
    pub accent: Rgba,
    pub on_accent: Rgba,
    pub danger: Rgba,
    pub ok: Rgba,
    pub warn: Rgba,
    pub plan: Rgba,
    pub code_bg: Rgba,
}

pub const DARK: Palette = Palette {
    app_bg: Rgba::rgb(0x1f242b),
    surface: Rgba::rgb(0x24262b),
    surface_overlay: Rgba::rgb(0x2c2e33),
    overlay_border: Rgba::rgba(255, 255, 255, 0.12),
    scrim: Rgba::rgba(0, 0, 0, 0.62),
    text: Rgba::rgb(0xffffff),
    text_secondary: Rgba::rgb(0x9d9d9d),
    text_disabled: Rgba::rgb(0x6f767f),
    border: Rgba::rgba(255, 255, 255, 0.08),
    hover: Rgba::rgba(255, 255, 255, 0.08),
    accent: Rgba::rgb(0x60cdff),
    on_accent: Rgba::rgb(0xffffff),
    danger: Rgba::rgb(0xff99a4),
    ok: Rgba::rgb(0x34d399),
    warn: Rgba::rgb(0xfbbf24),
    plan: Rgba::rgb(0xa78bfa),
    code_bg: Rgba::rgb(0x1e1e1e),
};

pub const LIGHT: Palette = Palette {
    app_bg: Rgba::rgb(0xeef1f9),
    surface: Rgba::rgb(0xfdfdfe),
    surface_overlay: Rgba::rgb(0xffffff),
    overlay_border: Rgba::rgba(15, 23, 42, 0.10),
    scrim: Rgba::rgba(0, 0, 0, 0.32),
    text: Rgba::rgb(0x1b1b1b),
    text_secondary: Rgba::rgb(0x5c5c5c),
    text_disabled: Rgba::rgb(0x767676),
    border: Rgba::rgba(20, 40, 90, 0.12),
    hover: Rgba::rgba(30, 50, 100, 0.063),
    accent: Rgba::rgb(0x005fb8),
    on_accent: Rgba::rgb(0xffffff),
    danger: Rgba::rgb(0xc42b1c),
    ok: Rgba::rgb(0x0f7b0f),
    warn: Rgba::rgb(0x9d5d00),
    plan: Rgba::rgb(0x6b4ed8),
    code_bg: Rgba::rgb(0xffffff),
};

pub const fn palette(mode: ThemeMode) -> &'static Palette {
    match mode {
        ThemeMode::Dark => &DARK,
        ThemeMode::Light => &LIGHT,
    }
}

/// Corner radii in px (fluentkit: control 4, button 6, card 8; overlay 10).
pub mod radius {
    pub const SM: f32 = 4.0;
    pub const MD: f32 = 6.0;
    pub const BASE: f32 = 8.0;
    pub const OVERLAY: f32 = 10.0;
}

/// Spacing scale in px (`--fk-space-*`).
pub mod space {
    pub const S1: f32 = 4.0;
    pub const S2: f32 = 8.0;
    pub const S3: f32 = 12.0;
    pub const S4: f32 = 14.0;
    pub const S5: f32 = 16.0;
    pub const S6: f32 = 24.0;
}

/// Type scale in px: `--ui-font-size` 14 and the steps derived from it.
pub mod font {
    pub const MD: f32 = 14.0;
    pub const XS: f32 = MD - 3.0;
    pub const SM: f32 = MD - 2.0;
    pub const LG: f32 = MD + 2.0;
    pub const XL: f32 = MD + 6.0;
    #[cfg(not(target_os = "macos"))]
    pub const SANS: &str = "Segoe UI Variable";
    #[cfg(target_os = "macos")]
    pub const SANS: &str = "SF Pro";
    /// The monospace face the app bundles, so it is the same on every OS.
    pub const MONO: &str = "JetBrains Mono";
}

/// Animation durations in ms (animations.css header comment).
pub mod motion {
    pub const MODAL_IN: u32 = 260;
    pub const MODAL_OUT: u32 = 190;
    pub const SCRIM: u32 = 200;
    pub const POP_IN: u32 = 180;
    pub const POP_OUT: u32 = 150;
    pub const DRAWER_IN: u32 = 260;
    pub const DRAWER_OUT: u32 = 200;
    pub const PAGE_IN: u32 = 320;
    pub const TAB_IN: u32 = 200;
    pub const PANEL_IN: u32 = 240;
    pub const PULSE: u32 = 1600;
}

/// A CSS `cubic-bezier(x1, y1, x2, y2)`.
#[derive(Clone, Copy, Debug)]
pub struct CubicBezier(pub f32, pub f32, pub f32, pub f32);

pub const EASE_OUT_EXPO: CubicBezier = CubicBezier(0.16, 1.0, 0.3, 1.0);
pub const EASE_SHEET: CubicBezier = CubicBezier(0.32, 0.72, 0.0, 1.0);
pub const EASE_STD: CubicBezier = CubicBezier(0.4, 0.0, 0.2, 1.0);
pub const EASE_SPRING: CubicBezier = CubicBezier(0.34, 1.3, 0.5, 1.0);
pub const EASE_EXIT: CubicBezier = CubicBezier(0.4, 0.0, 1.0, 1.0);

impl CubicBezier {
    /// Progress (y) along the curve at time fraction `t` (x), both 0..=1.
    pub fn at(self, t: f32) -> f32 {
        let t = t.clamp(0.0, 1.0);
        let CubicBezier(x1, y1, x2, y2) = self;
        let bez = |a: f32, b: f32, s: f32| 3.0 * a * s * (1.0 - s).powi(2) + 3.0 * b * s * s * (1.0 - s) + s.powi(3);
        // x(s) is monotone for CSS curves (x1, x2 within 0..=1), so bisection finds s for x = t.
        let (mut lo, mut hi) = (0.0f32, 1.0f32);
        for _ in 0..32 {
            let mid = (lo + hi) / 2.0;
            if bez(x1, x2, mid) < t {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        bez(y1, y2, (lo + hi) / 2.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entrance_curve_covers_most_of_the_way_early_and_settles_at_one() {
        assert!(EASE_OUT_EXPO.at(0.2) > 0.5);
        assert!((EASE_OUT_EXPO.at(1.0) - 1.0).abs() < 1e-3);
        assert!(EASE_STD.at(0.0).abs() < 1e-3);
    }
}
