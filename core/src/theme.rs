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

/// The semantic colors both apps need: dark and light values of the same name. `ui/theme.slint` carries the same
/// set for the Slint UI.
#[derive(Clone, Copy, Debug)]
pub struct Palette {
    /// Window ground.
    pub app_bg: Rgba,
    /// Hairline dividers.
    pub line: Rgba,
    pub card: Rgba,
    pub card_raised: Rgba,
    /// Buttons and other clickable controls, with their border.
    pub control: Rgba,
    pub control_border: Rgba,
    /// Text inputs, with their border.
    pub field: Rgba,
    pub field_border: Rgba,
    pub hover: Rgba,
    pub selected: Rgba,
    /// Segmented control: the track and the chosen segment.
    pub seg_track: Rgba,
    pub seg_on: Rgba,
    pub accent: Rgba,
    pub accent_border: Rgba,
    pub on_accent: Rgba,
    pub text: Rgba,
    pub text_secondary: Rgba,
    pub muted: Rgba,
    pub dim: Rgba,
    pub faint: Rgba,
    /// Group headings in the host list.
    pub bucket: Rgba,
    pub ok: Rgba,
    pub warn: Rgba,
    pub danger: Rgba,
    pub violet: Rgba,
    /// Dialogs, toasts and menus, with their border and the scrim behind a modal.
    pub surface_overlay: Rgba,
    pub overlay_border: Rgba,
    pub scrim: Rgba,
    pub sunken: Rgba,
    /// Terminal background.
    pub code_bg: Rgba,
    /// Selected text in the terminal.
    pub selection: Rgba,
    /// Tinted fills behind status pills and badges.
    pub accent_tint: Rgba,
    pub ok_tint: Rgba,
    pub warn_tint: Rgba,
    pub danger_tint: Rgba,
    pub danger_tint_border: Rgba,
    pub violet_tint: Rgba,
}

pub const DARK: Palette = Palette {
    app_bg: Rgba::rgb(0x1f242b),
    line: Rgba::rgba(255, 255, 255, 0.08),
    card: Rgba::rgba(255, 255, 255, 0.045),
    card_raised: Rgba::rgba(255, 255, 255, 0.055),
    control: Rgba::rgba(255, 255, 255, 0.09),
    control_border: Rgba::rgba(255, 255, 255, 0.13),
    field: Rgba::rgba(255, 255, 255, 0.055),
    field_border: Rgba::rgba(255, 255, 255, 0.10),
    hover: Rgba::rgba(255, 255, 255, 0.06),
    selected: Rgba::rgba(255, 255, 255, 0.075),
    seg_track: Rgba::rgba(255, 255, 255, 0.06),
    seg_on: Rgba::rgba(255, 255, 255, 0.14),
    accent: Rgba::rgb(0x60cdff),
    accent_border: Rgba::rgb(0x4fb3e0),
    on_accent: Rgba::rgb(0x003d5c),
    text: Rgba::rgb(0xffffff),
    text_secondary: Rgba::rgb(0xc8c8c8),
    muted: Rgba::rgb(0x9d9d9d),
    dim: Rgba::rgb(0x8b929c),
    faint: Rgba::rgb(0x6f767f),
    bucket: Rgba::rgb(0xe4e6ea),
    ok: Rgba::rgb(0x34d399),
    warn: Rgba::rgb(0xfbbf24),
    danger: Rgba::rgb(0xff99a4),
    violet: Rgba::rgb(0xa78bfa),
    surface_overlay: Rgba::rgb(0x252b33),
    overlay_border: Rgba::rgba(255, 255, 255, 0.12),
    scrim: Rgba::rgba(0, 0, 0, 0.62),
    sunken: Rgba::rgb(0x262c34),
    code_bg: Rgba::rgb(0x181c22),
    selection: Rgba::rgb(0x264f78),
    accent_tint: Rgba::rgba(96, 205, 255, 0.12),
    ok_tint: Rgba::rgba(52, 211, 153, 0.15),
    warn_tint: Rgba::rgba(251, 191, 36, 0.14),
    danger_tint: Rgba::rgba(255, 153, 164, 0.16),
    danger_tint_border: Rgba::rgba(255, 153, 164, 0.45),
    violet_tint: Rgba::rgba(167, 139, 250, 0.16),
};

/// The dark set mapped through the light theme's remap table; tints are the light base colour at the dark alpha.
pub const LIGHT: Palette = Palette {
    app_bg: Rgba::rgb(0xeef1f9),
    line: Rgba::rgba(0, 0, 0, 0.08),
    card: Rgba::rgba(255, 255, 255, 0.62),
    card_raised: Rgba::rgba(255, 255, 255, 0.70),
    control: Rgba::rgba(255, 255, 255, 0.72),
    control_border: Rgba::rgba(0, 0, 0, 0.11),
    field: Rgba::rgba(255, 255, 255, 0.70),
    field_border: Rgba::rgba(0, 0, 0, 0.09),
    hover: Rgba::rgba(30, 50, 100, 0.05),
    selected: Rgba::rgba(30, 50, 100, 0.063),
    seg_track: Rgba::rgba(30, 50, 100, 0.05),
    seg_on: Rgba::rgba(255, 255, 255, 0.85),
    accent: Rgba::rgb(0x005fb8),
    accent_border: Rgba::rgb(0x005fb8),
    on_accent: Rgba::rgb(0xffffff),
    text: Rgba::rgb(0x1b1b1b),
    text_secondary: Rgba::rgb(0x3b3b3b),
    muted: Rgba::rgb(0x5c5c5c),
    dim: Rgba::rgb(0x616161),
    faint: Rgba::rgb(0x767676),
    bucket: Rgba::rgb(0x1f1f1f),
    ok: Rgba::rgb(0x0f7b0f),
    warn: Rgba::rgb(0x9d5d00),
    danger: Rgba::rgb(0xc42b1c),
    violet: Rgba::rgb(0x6b4ed8),
    surface_overlay: Rgba::rgb(0xffffff),
    overlay_border: Rgba::rgba(0, 0, 0, 0.10),
    scrim: Rgba::rgba(0, 0, 0, 0.32),
    sunken: Rgba::rgb(0xf7f9fd),
    code_bg: Rgba::rgb(0xffffff),
    selection: Rgba::rgb(0xadd6ff),
    accent_tint: Rgba::rgba(0, 95, 184, 0.12),
    ok_tint: Rgba::rgba(15, 123, 15, 0.15),
    warn_tint: Rgba::rgba(157, 93, 0, 0.14),
    danger_tint: Rgba::rgba(196, 43, 28, 0.16),
    danger_tint_border: Rgba::rgba(196, 43, 28, 0.45),
    violet_tint: Rgba::rgba(107, 78, 216, 0.16),
};

pub const fn palette(mode: ThemeMode) -> &'static Palette {
    match mode {
        ThemeMode::Dark => &DARK,
        ThemeMode::Light => &LIGHT,
    }
}

/// Ground, text and selection colours of a terminal; the ANSI colours stay the same in every theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalTheme {
    pub name: &'static str,
    /// Also what the settings page paints as the theme's swatch.
    pub background: Rgba,
    pub foreground: Rgba,
    pub selection: Rgba,
}

pub const TERMINAL_THEMES: [TerminalTheme; 3] = [
    TerminalTheme { name: "Altor Dark", background: Rgba::rgb(0x181c22), foreground: Rgba::rgb(0xd4d4d4), selection: Rgba::rgb(0x264f78) },
    TerminalTheme { name: "Altor Light", background: Rgba::rgb(0xffffff), foreground: Rgba::rgb(0x1b1b1b), selection: Rgba::rgb(0xadd6ff) },
    TerminalTheme { name: "Solarized Dark", background: Rgba::rgb(0x002b36), foreground: Rgba::rgb(0x93a1a1), selection: Rgba::rgb(0x073642) },
];

/// The built-in theme called `name`; an unknown name (a theme a newer client saved) gives Altor Dark.
pub fn terminal_theme(name: &str) -> &'static TerminalTheme {
    TERMINAL_THEMES.iter().find(|t| t.name == name).unwrap_or(&TERMINAL_THEMES[0])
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

/// Type scale in px: `--ui-font-size` 13 and the steps derived from it.
pub mod font {
    pub const MD: f32 = 13.0;
    pub const XS: f32 = MD - 3.0;
    pub const SM: f32 = MD - 2.0;
    pub const LG: f32 = MD + 2.0;
    pub const XL: f32 = MD + 6.0;
    /// The name DirectWrite lists the variable Segoe UI under for body text: its system collection has no
    /// "Segoe UI Variable" family, only the Text / Small / Display optical sizes.
    #[cfg(not(target_os = "macos"))]
    pub const SANS: &str = "Segoe UI Variable Text";
    /// Empty: the system UI font.
    #[cfg(target_os = "macos")]
    pub const SANS: &str = "";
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

    #[test]
    fn unknown_terminal_theme_falls_back_to_altor_dark() {
        assert_eq!(terminal_theme("Solarized Dark").background, Rgba::rgb(0x002b36));
        assert_eq!(terminal_theme("No Such Theme").name, "Altor Dark");
    }
}
