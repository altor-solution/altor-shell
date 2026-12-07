//! The Terminal tab: a real shell on core's `Terminal`, painted cell by cell into a canvas (only rows whose cells,
//! selection or cursor changed are redrawn) that Slint shows as an image. Pointer, wheel and keys arrive from Slint.

use std::rc::Rc;
use std::time::{Duration, Instant};

use altor_shell_core::term::{CursorPos, Grid, GridCell, TermColors, Terminal};
use altor_shell_core::settings::{DEFAULT_TERMINAL_THEME, FONT_SIZE_DEFAULT};
use altor_shell_core::theme::{DARK, TerminalTheme, terminal_theme};
use slint::Image;
use swash::text::Codepoint;

use crate::text_raster::{BOLD, Canvas, Fonts, ITALIC, MonoFont, Rgb, draw_special, rgb};

const PAD_X: f32 = 10.0;
const PAD_Y: f32 = 6.0;
const SCROLLBAR_W: f32 = 8.0;
/// Row height as a multiple of the font size.
const ROW_H_RATIO: f32 = 1.5;

/// What a terminal looks like apart from its font face: text size and the theme's ground, text and selection colours.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look {
    /// Logical pixels.
    pub font_px: f32,
    pub bg: Rgb,
    pub fg: Rgb,
    pub selection: Rgb,
}

impl Look {
    pub fn new(font_px: f32, theme: &TerminalTheme) -> Look {
        Look { font_px, bg: rgb(theme.background), fg: rgb(theme.foreground), selection: rgb(theme.selection) }
    }
}

impl Default for Look {
    fn default() -> Look {
        Look::new(FONT_SIZE_DEFAULT, terminal_theme(DEFAULT_TERMINAL_THEME))
    }
}

/// Composition text: warn underline over a warn tint.
const PREEDIT_LINE: Rgb = [DARK.warn.r, DARK.warn.g, DARK.warn.b];
const PREEDIT_TINT: Rgb = [DARK.warn_tint.r, DARK.warn_tint.g, DARK.warn_tint.b];

pub const SHIFT: i32 = 1;
pub const CTRL: i32 = 2;
pub const ALT: i32 = 4;
/// Command on macOS. Never read as Ctrl: Cmd shortcuts belong to the app, not the shell.
pub const CMD: i32 = 8;

/// Slint's private-use key codes for the keys a shell needs.
mod k {
    pub const UP: char = '\u{F700}';
    pub const DOWN: char = '\u{F701}';
    pub const LEFT: char = '\u{F702}';
    pub const RIGHT: char = '\u{F703}';
    pub const F1: char = '\u{F704}';
    pub const F12: char = '\u{F70F}';
    pub const INSERT: char = '\u{F727}';
    pub const HOME: char = '\u{F729}';
    pub const END: char = '\u{F72B}';
    pub const PAGE_UP: char = '\u{F72C}';
    pub const PAGE_DOWN: char = '\u{F72D}';
}

fn arrow(code: char, mods: i32) -> Vec<u8> {
    let m = 1 + (mods & SHIFT != 0) as i32 + 2 * (mods & ALT != 0) as i32 + 4 * (mods & CTRL != 0) as i32;
    if m > 1 { format!("\x1b[1;{m}{code}").into_bytes() } else { format!("\x1b[{code}").into_bytes() }
}

/// The bytes a shell expects for one Slint key event; `None` for keys the terminal leaves alone (modifiers alone,
/// anything with Cmd held).
pub fn key_bytes(text: &str, mods: i32) -> Option<Vec<u8>> {
    if mods & CMD != 0 {
        return None;
    }
    let c = text.chars().next()?;
    let (shift, ctrl, alt) = (mods & SHIFT != 0, mods & CTRL != 0, mods & ALT != 0);
    Some(match c {
        // Shift, Control, Alt, AltGr, CapsLock, ShiftR, ControlR, Meta, MetaR: pressed on their own.
        '\u{10}'..='\u{18}' => return None,
        k::UP => arrow('A', mods),
        k::DOWN => arrow('B', mods),
        k::RIGHT => arrow('C', mods),
        k::LEFT => arrow('D', mods),
        k::HOME => arrow('H', mods),
        k::END => arrow('F', mods),
        k::PAGE_UP => b"\x1b[5~".to_vec(),
        k::PAGE_DOWN => b"\x1b[6~".to_vec(),
        k::INSERT => b"\x1b[2~".to_vec(),
        '\u{7f}' => b"\x1b[3~".to_vec(),
        '\u{8}' => vec![if ctrl { 0x08 } else { 0x7f }],
        '\n' | '\r' => b"\r".to_vec(),
        '\t' => if shift { b"\x1b[Z".to_vec() } else { b"\t".to_vec() },
        '\u{19}' => b"\x1b[Z".to_vec(),
        '\u{1b}' => vec![0x1b],
        k::F1..=k::F12 => match c as u32 - k::F1 as u32 {
            0 => b"\x1bOP".to_vec(),
            1 => b"\x1bOQ".to_vec(),
            2 => b"\x1bOR".to_vec(),
            3 => b"\x1bOS".to_vec(),
            4 => b"\x1b[15~".to_vec(),
            5 => b"\x1b[17~".to_vec(),
            6 => b"\x1b[18~".to_vec(),
            7 => b"\x1b[19~".to_vec(),
            8 => b"\x1b[20~".to_vec(),
            9 => b"\x1b[21~".to_vec(),
            10 => b"\x1b[23~".to_vec(),
            _ => b"\x1b[24~".to_vec(),
        },
        '\u{F700}'..='\u{F8FF}' => return None,
        c if c.is_ascii_alphabetic() && ctrl && !alt => vec![c.to_ascii_lowercase() as u8 - b'a' + 1],
        '[' if ctrl => vec![0x1b],
        '\\' if ctrl => vec![0x1c],
        ']' if ctrl => vec![0x1d],
        ' ' | '@' if ctrl => vec![0],
        _ => {
            let mut out = Vec::new();
            // Slint already delivers Ctrl+letter as the control character on some layouts.
            if alt && !ctrl {
                out.push(0x1b);
            }
            out.extend_from_slice(text.as_bytes());
            out
        }
    })
}

/// True for a key press that types text by itself (no Ctrl, Alt or Cmd; not Enter, Backspace, Tab, Escape, arrows or
/// function keys): what the hidden text field receives so the input method can compose it.
pub fn is_plain_text(text: &str, mods: i32) -> bool {
    let Some(c) = text.chars().next() else { return false };
    mods & (CTRL | ALT | CMD) == 0 && !c.is_control() && !('\u{F700}'..='\u{F8FF}').contains(&c)
}

/// Cells one character of composition text takes: none for a combining mark, two for an East Asian wide character.
fn cell_width(c: char) -> usize {
    if c.combining_class() != 0 {
        return 0;
    }
    let wide = matches!(c as u32,
        0x1100..=0x115F | 0x2E80..=0x303E | 0x3041..=0x33FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xA000..=0xA4CF
        | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF | 0xFE30..=0xFE4F | 0xFF00..=0xFF60 | 0xFFE0..=0xFFE6
        | 0x1F300..=0x1F64F | 0x1F900..=0x1F9FF | 0x20000..=0x3FFFD);
    if wide { 2 } else { 1 }
}

/// Where composition text sits on the cursor's line: at the cursor, moved left as far as needed to stay on screen.
/// Returns the first column and the width in cells.
fn preedit_span(text: &str, cursor_col: usize, cols: usize) -> (usize, usize) {
    let width: usize = text.chars().map(cell_width).sum();
    (cursor_col.min(cols.saturating_sub(width)), width)
}

fn trim_lines(s: &str) -> String {
    s.lines().map(str::trim_end).collect::<Vec<_>>().join("\n")
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || "_-./\\~:".contains(c)
}

/// Columns of the word under `at` (the cell itself when it is not part of one).
fn word_at(grid: &Grid, at: CursorPos) -> (CursorPos, CursorPos) {
    let ch = |c: usize| grid.cell(at.row, c).ch;
    if !is_word(ch(at.col)) {
        return (at, at);
    }
    let (mut a, mut b) = (at.col, at.col);
    while a > 0 && is_word(ch(a - 1)) {
        a -= 1;
    }
    while b + 1 < grid.cols && is_word(ch(b + 1)) {
        b += 1;
    }
    (CursorPos { row: at.row, col: a }, CursorPos { row: at.row, col: b })
}

/// `base` with its combining marks composed into one precomposed character where Unicode has one (NFC), so a
/// decomposed "ệ" draws as the font's own "ệ" glyph; marks with no composition are returned to be drawn on top.
fn compose(base: char, marks: &[char]) -> (char, Vec<char>) {
    let mut ordered = marks.to_vec();
    // Canonical order (by combining class) decides which marks compose first: e + circumflex + dot below needs the
    // dot below (class 220) before the circumflex (class 230).
    ordered.sort_by_key(|m| m.combining_class());
    let (mut ch, mut rest) = (base, Vec::new());
    for m in ordered {
        // A mark left over earlier blocks later marks of the same or a lower class from reaching the base.
        let blocked = rest.last().is_some_and(|r: &char| r.combining_class() == 0 || r.combining_class() >= m.combining_class());
        match (!blocked).then(|| <char as Codepoint>::compose(ch, m)).flatten() {
            Some(c) => ch = c,
            None => rest.push(m),
        }
    }
    (ch, rest)
}

fn fnv(h: &mut u64, v: u64) {
    *h = (*h ^ v).wrapping_mul(0x100000001b3);
}

fn row_hash(grid: &Grid, r: usize, sel: Option<(usize, usize)>, cursor: Option<usize>) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for c in 0..grid.cols {
        let cell = grid.cell(r, c);
        fnv(&mut h, cell.ch as u64 | (cell.bold as u64) << 32 | (cell.italic as u64) << 33 | (cell.underline as u64) << 34 | (cell.wide as u64) << 35);
        fnv(&mut h, u32::from_le_bytes([cell.fg.r, cell.fg.g, cell.fg.b, 0]) as u64 | (u32::from_le_bytes([cell.bg.r, cell.bg.g, cell.bg.b, 0]) as u64) << 32);
        for m in &cell.zerowidth {
            fnv(&mut h, *m as u64);
        }
    }
    fnv(&mut h, sel.map_or(u64::MAX, |(a, b)| (a as u64) << 20 | b as u64));
    fnv(&mut h, cursor.map_or(u64::MAX, |c| c as u64));
    h
}

pub struct TermView {
    fonts: Rc<Fonts>,
    font: MonoFont,
    look: Look,
    scale: f32,
    /// Logical size of the surface.
    size: (f32, f32),
    term: Option<Terminal>,
    error: Option<String>,
    cols: usize,
    rows: usize,
    cw: i32,
    rh: i32,
    pad_x: i32,
    pad_y: i32,
    base: i32,
    canvas: Canvas,
    hashes: Vec<u64>,
    force: bool,
    scrollbar: (usize, usize),
    grid: Option<Grid>,
    anchor: Option<CursorPos>,
    last_down: Option<(Instant, f32, f32, u8)>,
    image: Image,
    image_dirty: bool,
    last_push: Instant,
    /// Input-method composition not yet committed, and its caret (byte range; `None` hides the caret).
    preedit: String,
    preedit_caret: Option<(usize, usize)>,
    /// Where composition is drawn: the last cursor position the grid showed (programs hide the cursor at times).
    ime_at: CursorPos,
}

impl TermView {
    pub fn new(fonts: Rc<Fonts>) -> TermView {
        let look = Look::default();
        let font = MonoFont::new(fonts.clone(), look.font_px);
        let mut v = TermView {
            fonts,
            font,
            look,
            scale: 1.0,
            size: (0.0, 0.0),
            term: None,
            error: None,
            cols: 80,
            rows: 24,
            cw: 7,
            rh: 18,
            pad_x: 10,
            pad_y: 6,
            base: 13,
            canvas: Canvas::new(1, 1),
            hashes: Vec::new(),
            force: true,
            scrollbar: (0, 0),
            grid: None,
            anchor: None,
            last_down: None,
            image: Image::default(),
            image_dirty: false,
            last_push: Instant::now(),
            preedit: String::new(),
            preedit_caret: None,
            ime_at: CursorPos { row: 0, col: 0 },
        };
        v.metrics();
        v
    }

    fn metrics(&mut self) {
        self.font = MonoFont::new(self.fonts.clone(), self.look.font_px * self.scale);
        self.cw = self.font.cell_w as i32;
        self.rh = (self.look.font_px * ROW_H_RATIO * self.scale).round() as i32;
        self.pad_x = (PAD_X * self.scale).round() as i32;
        self.pad_y = (PAD_Y * self.scale).round() as i32;
        self.base = ((self.rh as f32 - self.font.natural_height()) / 2.0 + self.font.ascent).round() as i32;
    }

    /// Follows the surface: new logical size or scale factor. Resizes the shell to the cells that now fit.
    pub fn resize(&mut self, w: f32, h: f32, scale: f32) {
        if (self.scale - scale).abs() > 0.001 {
            self.scale = scale;
            self.metrics();
        } else if (self.size.0 - w).abs() < 0.5 && (self.size.1 - h).abs() < 0.5 {
            return;
        }
        self.size = (w, h);
        self.layout();
    }

    /// Text size or colours changed (settings): new cell metrics when the size moved, then every row repainted.
    pub fn set_look(&mut self, look: Look) {
        if self.look == look {
            return;
        }
        let resized = self.look.font_px != look.font_px;
        self.look = look;
        if resized {
            self.metrics();
            if self.size != (0.0, 0.0) {
                self.layout();
                return;
            }
        }
        self.force = true;
        self.hashes.clear();
        self.paint();
    }

    /// Fits the canvas, the cell grid and the shell to the surface size at the current metrics, and repaints.
    fn layout(&mut self) {
        let (w, h, scale) = (self.size.0, self.size.1, self.scale);
        let (pw, ph) = ((w * scale).round() as usize, (h * scale).round() as usize);
        self.canvas = Canvas::new(pw, ph);
        let sb = (SCROLLBAR_W * scale).round() as i32;
        self.cols = (((pw as i32 - 2 * self.pad_x - sb) / self.cw).max(2)) as usize;
        self.rows = (((ph as i32 - 2 * self.pad_y) / self.rh).max(1)) as usize;
        self.force = true;
        self.hashes.clear();
        if let Some(term) = self.term.as_mut() {
            term.resize(self.cols as u16, self.rows as u16);
        }
        if self.grid.is_some() || self.term.is_some() {
            self.grid = self.term.as_mut().map(|t| t.snapshot());
        }
        self.paint();
    }

    /// The picture as of now (forces the canvas into an image if it changed since the last one).
    pub fn image(&mut self) -> Image {
        if self.image_dirty {
            self.image = self.canvas.to_image();
            self.image_dirty = false;
            self.last_push = Instant::now();
        }
        self.image.clone()
    }

    /// A new image when the canvas changed and the previous one is at least a frame old: a burst of shell output
    /// then costs one texture upload per frame instead of one per chunk.
    pub fn image_if_due(&mut self) -> Option<Image> {
        (self.image_dirty && self.last_push.elapsed() >= Duration::from_millis(15)).then(|| self.image())
    }

    /// Opens the user's shell once the surface has a size.
    pub fn ensure_started(&mut self) {
        if self.term.is_some() || self.error.is_some() || self.size.0 < 10.0 {
            return;
        }
        match Terminal::spawn_local(self.cols as u16, self.rows as u16) {
            Ok(t) => self.term = Some(t),
            Err(e) => self.error = Some(e.to_string()),
        }
        self.force = true;
    }

    pub fn running(&self) -> bool {
        self.term.is_some()
    }

    /// The shell's terminal once it started. Output pumped through it directly is not painted until `refresh`.
    pub fn terminal_mut(&mut self) -> Option<&mut Terminal> {
        self.term.as_mut()
    }

    /// Repaints the whole picture from the terminal's current screen.
    pub fn refresh(&mut self) {
        self.force = true;
        match self.term.as_mut() {
            Some(term) => self.grid = Some(term.snapshot()),
            None => self.grid = None,
        }
        self.paint();
    }

    /// Pumps shell output; true when the picture changed and `image` was replaced.
    pub fn tick(&mut self) -> bool {
        let Some(term) = self.term.as_mut() else {
            if self.force && self.error.is_some() {
                self.paint();
                return true;
            }
            return false;
        };
        let fresh = term.pump();
        if !fresh && !self.force {
            return false;
        }
        self.grid = Some(term.snapshot());
        self.paint();
        true
    }

    fn paint(&mut self) {
        let sb_w = (SCROLLBAR_W * self.scale).round() as i32;
        let (w, h) = (self.canvas.w as i32, self.canvas.h as i32);
        if self.force {
            self.canvas.fill_rect(0, 0, w, h, self.look.bg);
            self.hashes.clear();
            self.scrollbar = (usize::MAX, 0);
        }
        let Some(grid) = self.grid.take() else {
            let msg = self.error.clone().unwrap_or_else(|| "Đang mở shell…".into());
            for (i, ch) in msg.chars().enumerate() {
                if let Some(g) = self.font.glyph(ch, 0) {
                    self.canvas.draw_glyph(&g, self.pad_x + i as i32 * self.cw, self.pad_y + self.base, [0x9d, 0x9d, 0x9d]);
                }
            }
            self.force = false;
            self.image_dirty = true;
            return;
        };
        if self.hashes.len() != grid.rows {
            self.hashes = vec![0; grid.rows];
            self.canvas.fill_rect(0, 0, w, h, self.look.bg);
        }
        if let Some(c) = grid.cursor {
            self.ime_at = c;
        }
        // The row under the composition repaints whenever the composition changes.
        let overlay = (!self.preedit.is_empty()).then_some(self.ime_at.row);
        let mut preedit_hash = 0xcbf29ce484222325u64;
        for ch in self.preedit.chars() {
            fnv(&mut preedit_hash, ch as u64);
        }
        fnv(&mut preedit_hash, self.preedit_caret.map_or(u64::MAX, |(a, b)| (a as u64) << 32 | b as u64));
        for r in 0..grid.rows.min(self.rows) {
            let sel = grid.selection.and_then(|s| {
                (r >= s.start.row && r <= s.end.row).then(|| (if r == s.start.row { s.start.col } else { 0 }, if r == s.end.row { s.end.col } else { grid.cols - 1 }))
            });
            let cur = grid.cursor.filter(|c| c.row == r).map(|c| c.col);
            let mut hash = row_hash(&grid, r, sel, cur);
            if overlay == Some(r) {
                fnv(&mut hash, preedit_hash);
            }
            if !self.force && self.hashes[r] == hash {
                continue;
            }
            self.hashes[r] = hash;
            self.paint_row(&grid, r, sel, cur);
            if overlay == Some(r) {
                self.paint_preedit();
            }
        }
        let (history, offset) = self.term.as_ref().map_or((0, 0), |t| (t.history_size(), t.display_offset()));
        if self.scrollbar != (history, offset) {
            self.scrollbar = (history, offset);
            let x = w - sb_w;
            self.canvas.fill_rect(x, 0, sb_w, h, self.look.bg);
            if history > 0 {
                let total = (history + grid.rows) as f32;
                let thumb_h = ((grid.rows as f32 / total) * h as f32).max(24.0 * self.scale);
                let top = ((history - offset.min(history)) as f32 / total * h as f32).min(h as f32 - thumb_h);
                self.canvas.blend_rect(x + 2, top as i32, sb_w - 4, thumb_h as i32, [0xff, 0xff, 0xff], 70);
            }
        }
        self.force = false;
        self.grid = Some(grid);
        self.image_dirty = true;
    }

    fn paint_row(&mut self, grid: &Grid, r: usize, sel: Option<(usize, usize)>, cur: Option<usize>) {
        let sb_w = (SCROLLBAR_W * self.scale).round() as i32;
        let y = self.pad_y + r as i32 * self.rh;
        let (w, cw, rh, base) = (self.canvas.w as i32 - sb_w, self.cw, self.rh, self.base);
        self.canvas.fill_rect(0, y, w, rh, self.look.bg);
        let scale = self.scale;
        // Cells on the engine's default colours show the theme's text and terminal ground instead.
        let (engine_bg, engine_fg) = (rgb(TermColors::default().bg), rgb(TermColors::default().fg));
        for c in 0..grid.cols {
            let cell: &GridCell = grid.cell(r, c);
            if cell.spacer {
                continue;
            }
            let x = self.pad_x + c as i32 * cw;
            let span = if cell.wide { 2 } else { 1 };
            let (mut fg, mut bg): (Rgb, Rgb) = (rgb(cell.fg), rgb(cell.bg));
            if fg == engine_fg {
                fg = self.look.fg;
            }
            if bg == engine_bg {
                bg = self.look.bg;
            }
            if bg != self.look.bg {
                self.canvas.fill_rect(x, y, cw * span, rh, bg);
            }
            if sel.is_some_and(|(a, b)| c >= a && c <= b) {
                self.canvas.fill_rect(x, y, cw * span, rh, self.look.selection);
                bg = self.look.selection;
            }
            if cur == Some(c) {
                self.canvas.fill_rect(x, y, cw * span, rh, self.look.fg);
                std::mem::swap(&mut fg, &mut bg);
                if fg == self.look.fg {
                    fg = self.look.bg;
                }
            }
            if (cell.ch != ' ' && cell.ch != '\0') || !cell.zerowidth.is_empty() {
                if !draw_special(&mut self.canvas, cell.ch, x, y, cw * span, rh, fg, scale) {
                    let style = if cell.bold { BOLD } else { 0 } | if cell.italic { ITALIC } else { 0 };
                    let (ch, marks) = compose(cell.ch, &cell.zerowidth);
                    if let Some(g) = self.font.glyph(ch, style) {
                        self.canvas.draw_glyph(&g, x, y + base, fg);
                    }
                    // Combining mark glyphs have no advance and sit left of their origin, over the preceding glyph: they
                    // are drawn from the end of the base character's cell.
                    for m in marks {
                        if let Some(g) = self.font.glyph(m, style) {
                            self.canvas.draw_glyph(&g, x + cw * span, y + base, fg);
                        }
                    }
                }
            }
            if cell.underline {
                self.canvas.fill_rect(x, y + base + 2, cw * span, (scale.round() as i32).max(1), fg);
            }
        }
    }

    /// The composition over the cells from the cursor on: warn-tinted and underlined, the active clause underlined
    /// twice as thick, the caret where the input method puts it. Drawn on the canvas only; the grid never sees it.
    fn paint_preedit(&mut self) {
        let sb_w = (SCROLLBAR_W * self.scale).round() as i32;
        let (cw, rh, base, scale) = (self.cw, self.rh, self.base, self.scale);
        let (start, width) = preedit_span(&self.preedit, self.ime_at.col, self.cols);
        let y = self.pad_y + self.ime_at.row as i32 * rh;
        let x0 = self.pad_x + start as i32 * cw;
        let span_w = width as i32 * cw;
        let line = (scale.round() as i32).max(1);
        let under = y + base + (3.0 * scale).round() as i32;
        let fg = self.look.fg;
        self.canvas.set_clip(Some([0, y, self.canvas.w as i32 - sb_w, y + rh]));
        self.canvas.fill_rect(x0, y, span_w, rh, self.look.bg);
        self.canvas.blend_rect(x0, y, span_w, rh, PREEDIT_TINT, DARK.warn_tint.a);
        self.canvas.fill_rect(x0, under, span_w, line, PREEDIT_LINE);
        let (a, b) = self.preedit_caret.unwrap_or((usize::MAX, usize::MAX));
        let text = std::mem::take(&mut self.preedit);
        let (mut x, mut caret_x) = (x0, None);
        for (i, ch) in text.char_indices() {
            if i == a {
                caret_x = Some(x);
            }
            let w = cell_width(ch) as i32 * cw;
            if a < b && (a..b).contains(&i) {
                self.canvas.fill_rect(x, under, w, 2 * line, PREEDIT_LINE);
            }
            if let Some(g) = self.font.glyph(ch, 0) {
                self.canvas.draw_glyph(&g, x, y + base, fg);
            }
            x += w;
        }
        match caret_x {
            Some(cx) => self.canvas.fill_rect(cx, y, line, rh, fg),
            // A caret after the text shows as the terminal's own block cursor.
            None if a == text.len() => self.canvas.fill_rect(x, y, cw, rh, self.look.fg),
            None => {}
        }
        self.preedit = text;
        self.canvas.set_clip(None);
    }

    /// Composition text from the input method; `caret` is a byte range in it (an active clause when not empty),
    /// `None` hides the caret. Only drawn: nothing reaches the shell until `ime_commit`.
    pub fn ime_preedit(&mut self, text: &str, caret: Option<(usize, usize)>) {
        if self.preedit == text && self.preedit_caret == caret {
            return;
        }
        self.preedit.replace_range(.., text);
        self.preedit_caret = caret;
        if self.grid.is_some() {
            self.paint();
        }
    }

    /// Text the input method committed: the composition ends and the text goes to the shell as typed.
    pub fn ime_commit(&mut self, text: &str) {
        self.ime_preedit("", None);
        if !text.is_empty() {
            self.send(text.as_bytes());
        }
    }

    /// Where the input method composes, in physical window pixels: the composition's cells (the cursor cell when
    /// nothing is composed) offset by the surface's logical `origin` in the window. The OS places its candidate
    /// window against this rectangle. Returns x, y, width, height.
    pub fn ime_cursor_rect(&self, origin_x: f32, origin_y: f32) -> [f32; 4] {
        let (start, width) = preedit_span(&self.preedit, self.ime_at.col, self.cols);
        [
            origin_x * self.scale + (self.pad_x + start as i32 * self.cw) as f32,
            origin_y * self.scale + (self.pad_y + self.ime_at.row as i32 * self.rh) as f32,
            (self.cw * width.max(1) as i32) as f32,
            self.rh as f32,
        ]
    }

    fn cell_at(&self, x: f32, y: f32) -> CursorPos {
        let (px, py) = ((x * self.scale) as i32, (y * self.scale) as i32);
        let col = ((px - self.pad_x) / self.cw).clamp(0, self.cols as i32 - 1) as usize;
        let row = ((py - self.pad_y) / self.rh).clamp(0, self.rows as i32 - 1) as usize;
        CursorPos { row, col }
    }

    /// Pointer events from Slint: `kind` 0 down, 1 move (button held), 2 up.
    pub fn pointer(&mut self, kind: i32, x: f32, y: f32) {
        let here = self.cell_at(x, y);
        let (Some(term), Some(grid)) = (self.term.as_mut(), self.grid.as_ref()) else { return };
        match kind {
            0 => {
                let n = match self.last_down {
                    Some((t, lx, ly, n)) if t.elapsed() < Duration::from_millis(450) && (lx - x).abs() < 5.0 && (ly - y).abs() < 5.0 => n % 3 + 1,
                    _ => 1,
                };
                self.last_down = Some((Instant::now(), x, y, n));
                term.clear_selection();
                self.anchor = Some(here);
                match n {
                    2 => {
                        let (a, b) = word_at(grid, here);
                        term.select(a, b);
                    }
                    3 => term.select(CursorPos { row: here.row, col: 0 }, CursorPos { row: here.row, col: grid.cols - 1 }),
                    _ => {}
                }
            }
            1 => {
                if self.last_down.is_some_and(|d| d.3 == 1) {
                    if let Some(a) = self.anchor.filter(|a| *a != here) {
                        term.select(a, here);
                    }
                }
            }
            _ => {
                self.anchor = None;
            }
        }
        self.force_rows();
    }

    fn force_rows(&mut self) {
        if let Some(term) = self.term.as_mut() {
            self.grid = Some(term.snapshot());
            self.paint();
        }
    }

    /// Wheel / touchpad: positive `dy` scrolls up into history.
    pub fn wheel(&mut self, dy: f32) {
        let Some(term) = self.term.as_mut() else { return };
        let lines = (dy / (self.look.font_px * ROW_H_RATIO)).round() as i32;
        let lines = if lines == 0 { dy.signum() as i32 } else { lines };
        term.scroll_display(lines);
        self.force_rows();
    }

    pub fn selected_text(&self) -> Option<String> {
        self.term.as_ref()?.selected_text().map(|s| trim_lines(&s))
    }

    pub fn clear_selection(&mut self) {
        if let Some(term) = self.term.as_mut() {
            term.clear_selection();
        }
        self.force_rows();
    }

    pub fn send(&mut self, bytes: &[u8]) {
        let Some(term) = self.term.as_mut() else { return };
        term.write(bytes);
        term.clear_selection();
        if term.display_offset() > 0 {
            term.scroll_display(0);
        }
    }

    /// Writes `text` as pasted input (line breaks become Enter).
    pub fn paste(&mut self, text: &str) {
        let bytes = text.replace("\r\n", "\r").replace('\n', "\r");
        self.send(bytes.as_bytes());
    }

    /// Page the scrollback with Shift+PageUp/PageDown; true when handled.
    pub fn page_scroll(&mut self, up: bool) -> bool {
        let Some(term) = self.term.as_mut() else { return false };
        let page = (self.rows.max(2) - 1) as i32;
        term.scroll_display(if up { page } else { -page });
        self.force_rows();
        true
    }

    /// One key press from the surface; true when the terminal used it.
    pub fn key(&mut self, text: &str, mods: i32) -> bool {
        let c = text.chars().next().unwrap_or('\0');
        let (ctrl, shift) = (mods & CTRL != 0, mods & SHIFT != 0);
        // Ctrl+C copies a selection and otherwise interrupts, as Windows Terminal does.
        if ctrl && matches!(c, 'c' | 'C' | '\u{3}') {
            if let Some(t) = self.selected_text() {
                copy_to_clipboard(&t);
                self.clear_selection();
                return true;
            }
        }
        if ctrl && matches!(c, 'v' | 'V' | '\u{16}') {
            if let Some(t) = read_clipboard() {
                self.paste(&t);
            }
            return true;
        }
        if shift && matches!(c, k::PAGE_UP | k::PAGE_DOWN) {
            return self.page_scroll(c == k::PAGE_UP);
        }
        match key_bytes(text, mods) {
            Some(bytes) => {
                self.send(&bytes);
                true
            }
            None => false,
        }
    }
}

fn copy_to_clipboard(text: &str) {
    if let Ok(mut cb) = arboard::Clipboard::new() {
        let _ = cb.set_text(text.to_string());
    }
}

fn read_clipboard() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

/// A view whose terminal runs over an in-memory transport instead of a shell: the returned buffer collects every byte
/// sent to the "shell", the sender feeds it output.
#[cfg(test)]
pub(crate) fn view_on_wire() -> (TermView, Rc<std::cell::RefCell<Vec<u8>>>, std::sync::mpsc::Sender<altor_shell_core::term::PtyEvent>) {
    use altor_shell_core::term::Transport;

    struct Wire(Rc<std::cell::RefCell<Vec<u8>>>);
    impl Transport for Wire {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            self.0.borrow_mut().extend_from_slice(bytes);
            Ok(())
        }
        fn resize(&mut self, _: u16, _: u16) -> std::io::Result<()> {
            Ok(())
        }
        fn close(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let mut v = TermView::new(Fonts::load(None));
    v.resize(800.0, 400.0, 1.0);
    let sent = Rc::new(std::cell::RefCell::new(Vec::new()));
    let (tx, rx) = std::sync::mpsc::channel();
    v.term = Some(Terminal::with_transport(Box::new(Wire(sent.clone())), rx, v.cols as u16, v.rows as u16));
    v.tick();
    (v, sent, tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use altor_shell_core::term::PtyEvent;
    use altor_shell_core::theme::Rgba;

    #[test]
    fn composing_sends_nothing_and_the_commit_reaches_the_shell_once() {
        let (mut v, sent, _tx) = view_on_wire();
        v.ime_preedit("Tiê", Some((4, 4)));
        v.ime_preedit("Tiế", Some((5, 5)));
        assert!(sent.borrow().is_empty(), "composition must not reach the shell");
        v.ime_commit("Tiếng");
        assert_eq!(String::from_utf8_lossy(&sent.borrow()), "Tiếng");
        assert!(v.preedit.is_empty(), "the commit ends the composition");
    }

    #[test]
    fn the_candidate_window_is_anchored_at_the_cursor_cell_in_window_pixels() {
        let (mut v, _sent, tx) = view_on_wire();
        v.resize(800.0, 400.0, 2.0);
        tx.send(PtyEvent::Data(b"ab\r\ncd".to_vec())).unwrap();
        v.tick();
        let (cw, rh) = (v.cw as f32, v.rh as f32);
        let (px, py) = (v.pad_x as f32, v.pad_y as f32);
        // Cursor after "cd": row 1, column 2. The surface sits at (100, 40) logical in the window, scale 2.
        assert_eq!(v.ime_cursor_rect(100.0, 40.0), [200.0 + px + 2.0 * cw, 80.0 + py + rh, cw, rh]);
        // While composing, the rectangle covers the composition: three wide characters take six cells.
        v.ime_preedit("日本語", None);
        assert_eq!(v.ime_cursor_rect(0.0, 0.0)[2], 6.0 * cw);
    }

    #[test]
    fn composition_stays_on_screen_and_counts_wide_and_combining_characters() {
        assert_eq!(preedit_span("日本語", 2, 80), (2, 6));
        assert_eq!(preedit_span("hoà", 78, 80), (77, 3), "shifted left so the last character stays visible");
        assert_eq!(preedit_span("e\u{302}", 5, 80), (5, 1), "a combining mark takes no cell");
    }

    #[test]
    fn the_hidden_text_field_gets_typed_text_and_the_shell_gets_editing_keys() {
        assert!(is_plain_text("a", 0));
        assert!(is_plain_text("ê", SHIFT));
        assert!(!is_plain_text("\u{8}", 0), "Backspace goes straight to the shell");
        assert!(!is_plain_text("\n", 0), "Enter goes straight to the shell");
        assert!(!is_plain_text("\u{F700}", 0), "arrows go straight to the shell");
        assert!(!is_plain_text("c", CTRL), "Ctrl chords go straight to the shell");
        assert!(!is_plain_text("", 0));
    }

    #[test]
    fn arrows_and_editing_keys_become_the_escape_sequences_a_shell_reads() {
        assert_eq!(key_bytes("\u{F700}", 0).unwrap(), b"\x1b[A");
        assert_eq!(key_bytes("\u{F703}", CTRL).unwrap(), b"\x1b[1;5C");
        assert_eq!(key_bytes("\u{7f}", 0).unwrap(), b"\x1b[3~");
        assert_eq!(key_bytes("\u{8}", 0).unwrap(), vec![0x7f]);
        assert_eq!(key_bytes("\n", 0).unwrap(), b"\r");
        assert_eq!(key_bytes("\t", SHIFT).unwrap(), b"\x1b[Z");
    }

    #[test]
    fn ctrl_letters_alt_letters_and_modifier_only_presses() {
        assert_eq!(key_bytes("c", CTRL).unwrap(), vec![3]);
        assert_eq!(key_bytes("x", ALT).unwrap(), vec![0x1b, b'x']);
        assert_eq!(key_bytes("é", 0).unwrap(), "é".as_bytes());
        assert!(key_bytes("\u{10}", 0).is_none(), "Shift alone types nothing");
    }

    #[test]
    fn command_shortcuts_never_reach_the_shell_as_control_characters() {
        assert!(key_bytes("c", CMD).is_none(), "Cmd+C must not interrupt the program");
        assert!(key_bytes("c", CMD | CTRL).is_none());
        assert_eq!(key_bytes("c", CTRL).unwrap(), vec![3], "physical Ctrl+C still interrupts");
    }

    #[test]
    fn a_word_selects_path_characters_but_stops_at_spaces() {
        let cells = |s: &str| -> Grid {
            let cell = |ch| GridCell { ch, fg: Rgba::rgb(0), bg: Rgba::rgb(0), bold: false, italic: false, underline: false, wide: false, spacer: false, zerowidth: Vec::new() };
            Grid { cols: s.chars().count(), rows: 1, cells: s.chars().map(cell).collect(), cursor: None, selection: None }
        };
        let g = cells("cd src/main.rs now");
        let (a, b) = word_at(&g, CursorPos { row: 0, col: 6 });
        assert_eq!((a.col, b.col), (3, 13));
    }

    #[test]
    fn decomposed_vietnamese_draws_as_one_precomposed_glyph() {
        // "ệ" typed as e + circumflex + dot below, in either mark order.
        assert_eq!(compose('e', &['\u{302}', '\u{323}']), ('ệ', vec![]));
        assert_eq!(compose('e', &['\u{323}', '\u{302}']), ('ệ', vec![]));
        assert_eq!(compose('a', &['\u{301}']), ('á', vec![]));
        // A mark with no precomposed form stays a separate mark over its base.
        assert_eq!(compose('q', &['\u{301}']), ('q', vec!['\u{301}']));
    }

    #[test]
    fn copied_terminal_lines_lose_trailing_spaces() {
        assert_eq!(trim_lines("one   \ntwo \n"), "one\ntwo");
    }
}
