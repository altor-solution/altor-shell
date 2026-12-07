//! Software text drawing for the code view, diff and terminal: monospace glyphs rasterized with swash into an RGBA
//! canvas that Slint shows as an `Image`. Everything is in physical pixels so the buffer follows the window's scale factor.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use altor_shell_core::theme::{Rgba, font};
use fontique::{Blob, Collection, CollectionOptions, FamilyId, FontStyle, FontWeight, FontWidth, GenericFamily, Script};
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use swash::scale::{Render, ScaleContext, Source, image::Content};
use swash::zeno::{Angle, Transform};
use swash::{FontRef, GlyphId};

pub type Rgb = [u8; 3];

pub fn rgb(c: Rgba) -> Rgb {
    [c.r, c.g, c.b]
}

const MONO_REGULAR: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");
const MONO_BOLD: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Bold.ttf");

/// Scripts the bundled font lacks whose system fallback the terminal asks for by name of script.
const FALLBACK_SCRIPTS: [&[u8; 4]; 4] = [b"Hani", b"Hira", b"Kana", b"Hang"];

/// The platform's symbol font (arrows, dingbats, technical symbols), which no script or generic family names.
#[cfg(windows)]
const SYMBOL_FAMILY: &str = "Segoe UI Symbol";
#[cfg(target_os = "macos")]
const SYMBOL_FAMILY: &str = "Apple Symbols";
#[cfg(not(any(windows, target_os = "macos")))]
const SYMBOL_FAMILY: &str = "Noto Sans Symbols 2";

struct FontFile {
    data: Blob<u8>,
    index: usize,
}

impl FontFile {
    fn bundled(data: &'static [u8]) -> FontFile {
        FontFile { data: Blob::new(Arc::new(data)), index: 0 }
    }

    fn font(&self) -> Option<FontRef<'_>> {
        FontRef::from_index(self.data.as_ref(), self.index)
    }
}

/// The installed font of `family` closest to `weight`, loaded.
fn installed_face(collection: &mut Collection, family: &str, weight: FontWeight) -> Option<FontFile> {
    let info = collection.family_by_name(family)?;
    let font = info.match_font(FontWidth::NORMAL, FontStyle::Normal, weight, false)?;
    let file = FontFile { data: font.load(None)?, index: font.index() as usize };
    file.font().is_some().then_some(file)
}

/// The bundled monospace font (regular and bold) plus system fallbacks for glyphs it lacks (symbols, CJK, emoji).
pub struct Fonts {
    regular: FontFile,
    bold: FontFile,
    fallback: Vec<FontFile>,
}

impl Fonts {
    /// Bundled JetBrains Mono first, then what the OS offers in this order: its monospace font, its symbol font, its
    /// UI font, the fonts it picks for Han, Hiragana, Katakana and Hangul, and its emoji font.
    pub fn load(family: Option<&str>) -> Rc<Fonts> {
        let mut collection = Collection::new(CollectionOptions { shared: false, system_fonts: true });
        // A requested family that is installed replaces the bundled face as primary; the bundled one then serves as
        // the first fallback. One that is not installed leaves the bundled face in place.
        let chosen = family.and_then(|name| installed_face(&mut collection, name, FontWeight::NORMAL).zip(installed_face(&mut collection, name, FontWeight::BOLD)));
        let mut families: Vec<FamilyId> = collection.generic_families(GenericFamily::Monospace).collect();
        families.extend(collection.family_id(SYMBOL_FAMILY));
        families.extend(collection.generic_families(GenericFamily::SystemUi));
        for script in FALLBACK_SCRIPTS {
            families.extend(collection.fallback_families(Script::from_bytes(*script)));
        }
        families.extend(collection.generic_families(GenericFamily::Emoji));

        let mut seen = HashSet::new();
        let mut fallback = Vec::new();
        for id in families {
            if !seen.insert(id) {
                continue;
            }
            let Some(family) = collection.family(id) else { continue };
            let Some(info) = family.default_font() else { continue };
            let Some(data) = info.load(None) else { continue };
            let file = FontFile { data, index: info.index() as usize };
            if file.font().is_some() {
                fallback.push(file);
            }
        }
        match chosen {
            Some((regular, bold)) => {
                fallback.insert(0, FontFile::bundled(MONO_REGULAR));
                Rc::new(Fonts { regular, bold, fallback })
            }
            None => Rc::new(Fonts { regular: FontFile::bundled(MONO_REGULAR), bold: FontFile::bundled(MONO_BOLD), fallback }),
        }
    }

    #[allow(dead_code)] // the settings page lists these
    /// Names the font picker offers: the bundled font first, then the OS's monospace families.
    pub fn monospace_families() -> Vec<String> {
        let mut collection = Collection::new(CollectionOptions { shared: false, system_fonts: true });
        let ids: Vec<FamilyId> = collection.generic_families(GenericFamily::Monospace).collect();
        let mut names = vec![font::MONO.to_owned()];
        for id in ids {
            if let Some(name) = collection.family_name(id)
                && !names.iter().any(|n| n == name)
            {
                names.push(name.to_owned());
            }
        }
        names
    }

    /// Faces to try for `style`, in order: the bundled face of that weight, then the fallbacks.
    fn chain(&self, style: u8) -> impl Iterator<Item = &FontFile> {
        let primary = if style & BOLD != 0 { &self.bold } else { &self.regular };
        std::iter::once(primary).chain(&self.fallback)
    }
}

pub struct Glyph {
    pub left: i32,
    pub top: i32,
    pub w: usize,
    pub h: usize,
    pub alpha: Vec<u8>,
}

pub const BOLD: u8 = 1;
pub const ITALIC: u8 = 2;

/// Glyphs of one monospace size, cached per (char, style).
pub struct MonoFont {
    fonts: Rc<Fonts>,
    ctx: ScaleContext,
    px: f32,
    pub cell_w: usize,
    pub ascent: f32,
    pub descent: f32,
    cache: HashMap<(char, u8), Option<Rc<Glyph>>>,
    lut: [u8; 256],
}

impl MonoFont {
    pub fn new(fonts: Rc<Fonts>, px: f32) -> MonoFont {
        let (cell_w, ascent, descent) = match fonts.regular.font() {
            Some(f) => {
                let m = f.metrics(&[]).scale(px);
                let adv = f.glyph_metrics(&[]).scale(px).advance_width(f.charmap().map('M'));
                (adv.round().max(1.0) as usize, m.ascent, m.descent)
            }
            None => ((px * 0.6).round() as usize, px * 0.9, px * 0.25),
        };
        // Light text on dark reads thin when coverage is linear; a mild curve restores the weight.
        let mut lut = [0u8; 256];
        for (i, v) in lut.iter_mut().enumerate() {
            *v = ((i as f32 / 255.0).powf(0.82) * 255.0).round() as u8;
        }
        MonoFont { fonts, ctx: ScaleContext::new(), px, cell_w, ascent, descent, cache: HashMap::new(), lut }
    }

    pub fn natural_height(&self) -> f32 {
        self.ascent + self.descent
    }

    pub fn glyph(&mut self, ch: char, style: u8) -> Option<Rc<Glyph>> {
        if let Some(hit) = self.cache.get(&(ch, style)) {
            return hit.clone();
        }
        let made = self.rasterize(ch, style).map(Rc::new);
        self.cache.insert((ch, style), made.clone());
        made
    }

    fn rasterize(&mut self, ch: char, style: u8) -> Option<Glyph> {
        let fonts = self.fonts.clone();
        for file in fonts.chain(style) {
            let Some(font) = file.font() else { continue };
            let id: GlyphId = font.charmap().map(ch);
            if id == 0 && ch != '\u{0}' {
                continue;
            }
            let mut scaler = self.ctx.builder(font).size(self.px).hint(false).build();
            let mut render = Render::new(&[Source::Outline]);
            render.format(swash::zeno::Format::Alpha);
            if style & ITALIC != 0 {
                render.transform(Some(Transform::skew(Angle::from_degrees(12.0), Angle::from_degrees(0.0))));
            }
            let img = render.render(&mut scaler, id)?;
            if img.content != Content::Mask || img.placement.width == 0 || img.placement.height == 0 {
                return Some(Glyph { left: 0, top: 0, w: 0, h: 0, alpha: Vec::new() });
            }
            let alpha = img.data.iter().map(|a| self.lut[*a as usize]).collect();
            return Some(Glyph { left: img.placement.left, top: img.placement.top, w: img.placement.width as usize, h: img.placement.height as usize, alpha });
        }
        None
    }
}

pub struct Canvas {
    pub w: usize,
    pub h: usize,
    px: Vec<u8>,
    clip: [i32; 4],
}

impl Canvas {
    pub fn new(w: usize, h: usize) -> Canvas {
        let (w, h) = (w.max(1), h.max(1));
        Canvas { w, h, px: vec![255; w * h * 4], clip: [0, 0, w as i32, h as i32] }
    }

    /// Limits every following draw to `x0..x1`, `y0..y1`; `None` lifts the limit.
    pub fn set_clip(&mut self, clip: Option<[i32; 4]>) {
        self.clip = match clip {
            Some([x0, y0, x1, y1]) => [x0.max(0), y0.max(0), x1.min(self.w as i32), y1.min(self.h as i32)],
            None => [0, 0, self.w as i32, self.h as i32],
        };
    }

    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: Rgb) {
        let [cx0, cy0, cx1, cy1] = self.clip;
        let (x0, x1, y0, y1) = (x.max(cx0), (x + w).min(cx1), y.max(cy0), (y + h).min(cy1));
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for yy in y0..y1 {
            let row = (yy as usize * self.w + x0 as usize) * 4;
            for px in self.px[row..row + (x1 - x0) as usize * 4].chunks_exact_mut(4) {
                px[0] = c[0];
                px[1] = c[1];
                px[2] = c[2];
                px[3] = 255;
            }
        }
    }

    /// Source-over a flat color with coverage `a` (0..=255).
    pub fn blend_rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: Rgb, a: u8) {
        let [cx0, cy0, cx1, cy1] = self.clip;
        let (x0, x1, y0, y1) = (x.max(cx0), (x + w).min(cx1), y.max(cy0), (y + h).min(cy1));
        if x0 >= x1 || y0 >= y1 || a == 0 {
            return;
        }
        let a = a as u32;
        for yy in y0..y1 {
            let row = (yy as usize * self.w + x0 as usize) * 4;
            for px in self.px[row..row + (x1 - x0) as usize * 4].chunks_exact_mut(4) {
                for k in 0..3 {
                    px[k] = ((px[k] as u32 * (255 - a) + c[k] as u32 * a + 127) / 255) as u8;
                }
            }
        }
    }

    /// Draws `g` with its pen origin at (`x`, baseline `y`).
    pub fn draw_glyph(&mut self, g: &Glyph, x: i32, y: i32, c: Rgb) {
        if g.w == 0 {
            return;
        }
        let [cx0, cy0, cx1, cy1] = self.clip;
        let (gx, gy) = (x + g.left, y - g.top);
        for row in 0..g.h as i32 {
            let yy = gy + row;
            if yy < cy0 || yy >= cy1 {
                continue;
            }
            for col in 0..g.w as i32 {
                let xx = gx + col;
                if xx < cx0 || xx >= cx1 {
                    continue;
                }
                let a = g.alpha[row as usize * g.w + col as usize] as u32;
                if a == 0 {
                    continue;
                }
                let i = (yy as usize * self.w + xx as usize) * 4;
                for k in 0..3 {
                    self.px[i + k] = ((self.px[i + k] as u32 * (255 - a) + c[k] as u32 * a + 127) / 255) as u8;
                }
            }
        }
    }

    /// A fresh Slint image of the whole canvas (the buffer is copied, so the canvas stays writable).
    pub fn to_image(&self) -> Image {
        let buf = SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(&self.px, self.w as u32, self.h as u32);
        Image::from_rgba8(buf)
    }

}

/// Box drawing, block elements and braille are drawn from geometry so rows join without the gaps a font leaves at a
/// custom line height (what `btop` graphs and TUI frames rely on). True when `ch` was handled.
pub fn draw_special(cv: &mut Canvas, ch: char, x: i32, y: i32, cw: i32, rh: i32, c: Rgb, scale: f32) -> bool {
    let code = ch as u32;
    let t_light = (scale.round() as i32).max(1);
    match code {
        0x2800..=0x28ff => {
            let bits = code - 0x2800;
            let (dw, dh) = ((cw / 5).max(1), (rh / 9).max(1));
            const POS: [(i32, i32); 8] = [(0, 0), (0, 1), (0, 2), (1, 0), (1, 1), (1, 2), (0, 3), (1, 3)];
            for (i, (col, row)) in POS.iter().enumerate() {
                if bits & (1 << i) != 0 {
                    let px = x + col * cw / 2 + (cw / 2 - dw) / 2;
                    let py = y + row * rh / 4 + (rh / 4 - dh) / 2;
                    cv.fill_rect(px, py, dw, dh, c);
                }
            }
            true
        }
        0x2580..=0x259f => {
            let (hw, hh) = (cw / 2, rh / 2);
            match code {
                0x2580 => cv.fill_rect(x, y, cw, hh, c),
                0x2581..=0x2587 => {
                    let h = rh * (code - 0x2580) as i32 / 8;
                    cv.fill_rect(x, y + rh - h, cw, h, c);
                }
                0x2588 => cv.fill_rect(x, y, cw, rh, c),
                0x2589..=0x258f => {
                    let w = cw * (0x2590 - code) as i32 / 8;
                    cv.fill_rect(x, y, w, rh, c);
                }
                0x2590 => cv.fill_rect(x + hw, y, cw - hw, rh, c),
                0x2591 => cv.blend_rect(x, y, cw, rh, c, 64),
                0x2592 => cv.blend_rect(x, y, cw, rh, c, 128),
                0x2593 => cv.blend_rect(x, y, cw, rh, c, 192),
                0x2594 => cv.fill_rect(x, y, cw, (rh / 8).max(1), c),
                0x2595 => cv.fill_rect(x + cw - (cw / 8).max(1), y, (cw / 8).max(1), rh, c),
                _ => {
                    // Quadrants: bit 0 upper-left, 1 upper-right, 2 lower-left, 3 lower-right.
                    let q = match code {
                        0x2596 => 0b0100,
                        0x2597 => 0b1000,
                        0x2598 => 0b0001,
                        0x2599 => 0b1101,
                        0x259a => 0b1001,
                        0x259b => 0b0111,
                        0x259c => 0b1011,
                        0x259d => 0b0010,
                        0x259e => 0b0110,
                        _ => 0b1110,
                    };
                    for (bit, (qx, qy)) in [(0, (0, 0)), (1, (hw, 0)), (2, (0, hh)), (3, (hw, hh))] {
                        if q & (1 << bit) != 0 {
                            cv.fill_rect(x + qx, y + qy, if qx == 0 { hw } else { cw - hw }, if qy == 0 { hh } else { rh - hh }, c);
                        }
                    }
                }
            }
            true
        }
        0x2500..=0x257f => {
            // (left, right, up, down) weights: 0 none, 1 light, 2 heavy; double lines draw heavy.
            let (l, r, u, d) = match code {
                0x2500 | 0x2504 | 0x2508 | 0x254c => (1, 1, 0, 0),
                0x2501 | 0x2505 | 0x2509 | 0x254d | 0x2550 => (2, 2, 0, 0),
                0x2502 | 0x2506 | 0x250a | 0x254e => (0, 0, 1, 1),
                0x2503 | 0x2507 | 0x250b | 0x254f | 0x2551 => (0, 0, 2, 2),
                0x250c | 0x256d => (0, 1, 0, 1),
                0x250f | 0x2554 => (0, 2, 0, 2),
                0x2510 | 0x256e => (1, 0, 0, 1),
                0x2513 | 0x2557 => (2, 0, 0, 2),
                0x2514 | 0x2570 => (0, 1, 1, 0),
                0x2517 | 0x255a => (0, 2, 2, 0),
                0x2518 | 0x256f => (1, 0, 1, 0),
                0x251b | 0x255d => (2, 0, 2, 0),
                0x251c => (0, 1, 1, 1),
                0x2523 | 0x2560 => (0, 2, 2, 2),
                0x2524 => (1, 0, 1, 1),
                0x252b | 0x2563 => (2, 0, 2, 2),
                0x252c => (1, 1, 0, 1),
                0x2533 | 0x2566 => (2, 2, 0, 2),
                0x2534 => (1, 1, 1, 0),
                0x253b | 0x2569 => (2, 2, 2, 0),
                0x253c => (1, 1, 1, 1),
                0x254b | 0x256c => (2, 2, 2, 2),
                0x2574 => (1, 0, 0, 0),
                0x2575 => (0, 0, 1, 0),
                0x2576 => (0, 1, 0, 0),
                0x2577 => (0, 0, 0, 1),
                _ => return false,
            };
            let (mx, my) = (x + cw / 2, y + rh / 2);
            let th = |w: i32| t_light * w;
            let hspan = |w: i32| th(w.max(1));
            if l > 0 {
                cv.fill_rect(x, my - th(l) / 2, mx - x + hspan(l.max(r)) / 2, th(l), c);
            }
            if r > 0 {
                cv.fill_rect(mx - hspan(l.max(r)) / 2, my - th(r) / 2, x + cw - mx + hspan(l.max(r)) / 2, th(r), c);
            }
            if u > 0 {
                cv.fill_rect(mx - th(u) / 2, y, th(u), my - y + hspan(u.max(d)) / 2, c);
            }
            if d > 0 {
                cv.fill_rect(mx - th(d) / 2, my - hspan(u.max(d)) / 2, th(d), y + rh - my + hspan(u.max(d)) / 2, c);
            }
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_block_paints_the_whole_cell_and_nothing_outside() {
        let mut cv = Canvas::new(20, 20);
        cv.fill_rect(0, 0, 20, 20, [0, 0, 0]);
        assert!(draw_special(&mut cv, '█', 5, 5, 8, 12, [255, 0, 0], 1.0));
        let at = |x: usize, y: usize| cv.px[(y * 20 + x) * 4];
        assert_eq!(at(5, 5), 255);
        assert_eq!(at(12, 16), 255);
        assert_eq!(at(4, 5), 0);
        assert_eq!(at(13, 5), 0);
    }

    #[test]
    fn clip_keeps_glyph_pixels_out_of_the_gutter() {
        let mut cv = Canvas::new(10, 10);
        cv.fill_rect(0, 0, 10, 10, [0, 0, 0]);
        cv.set_clip(Some([5, 0, 10, 10]));
        cv.fill_rect(0, 0, 10, 10, [200, 200, 200]);
        assert_eq!(cv.px[(3 * 10 + 2) * 4], 0);
        assert_eq!(cv.px[(3 * 10 + 7) * 4], 200);
    }

    #[test]
    fn a_family_that_is_not_installed_leaves_the_bundled_font_primary() {
        let fonts = Fonts::load(Some("No Such Family 7f3a"));
        assert!(fonts.regular.data.as_ref() == MONO_REGULAR);
        assert!(fonts.bold.data.as_ref() == MONO_BOLD);
        assert!(fonts.chain(0).count() > 1);
    }

    #[test]
    fn the_bundled_font_leads_the_font_picker() {
        assert_eq!(Fonts::monospace_families()[0], font::MONO);
    }
}
