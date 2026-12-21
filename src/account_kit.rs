//! The Emergency Kit: one printed page with what a new device needs to open an account's vault, except the master
//! password. It holds the Secret Key, so it is written only where the user chooses and wiped from memory after.

use altor_shell_core::account::add_device_uri;
use altor_shell_core::secret_key::SecretKey;
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};
use qrcode::{Color, QrCode};
use slint::{Rgb8Pixel, SharedPixelBuffer};
use zeroize::{Zeroize, Zeroizing};

use crate::account::is_altor_cloud;

/// White modules a scanner needs around a QR code.
const QUIET_ZONE: usize = 4;
/// Pixels per module of the QR code shown on screen.
const SCREEN_MODULE: usize = 4;

// The page, in points (A4).
const PAGE_W: f32 = 595.0;
const PAGE_H: f32 = 842.0;
const MARGIN: f32 = 56.0;
/// Side of the QR code with its quiet zone.
const QR_SIDE: f32 = 176.0;
const SANS: Name = Name(b"Sans");
const BOLD: Name = Name(b"Bold");
const MONO: Name = Name(b"Mono");
const MONO_BOLD: Name = Name(b"MonoBold");
/// Characters of an 11 pt monospace line that fit left of the QR code.
const VALUE_CHARS: usize = 44;
/// Enough for the page: a buffer that grows leaves its old content behind unwiped.
const PAGE_BYTES: usize = 128 * 1024;

/// The Emergency Kit of `login` on `server` as a PDF. `created` is its date as printed. Text in the file is not
/// compressed, and characters outside ASCII are left to the QR code: the standard PDF fonts have few of them.
pub fn emergency_kit_pdf(server: &str, login: &str, secret_key: &SecretKey, created: &str) -> Zeroizing<Vec<u8>> {
    let mut page = Content::with_capacity(PAGE_BYTES);
    let mut y = 764.0;
    text(&mut page, BOLD, 22.0, MARGIN, y, "Altor Shell Emergency Kit");
    y -= 22.0;
    let note = "Keep this page private: anyone with it and your master password can open your vault.";
    text(&mut page, SANS, 10.0, MARGIN, y, &format!("Created {created}. {note}"));

    let qr_top = y - 14.0;
    if let Some(modules) = qr_modules(&add_device_uri(server, login, secret_key)) {
        draw_qr(&mut page, &modules, PAGE_W - MARGIN - QR_SIDE, qr_top);
    }

    y -= 44.0;
    for (label, value) in [("SERVER", server), ("LOGIN", login)] {
        heading(&mut page, y, label);
        for line in lines(value, VALUE_CHARS) {
            y -= 16.0;
            text(&mut page, MONO, 11.0, MARGIN, y, &line);
        }
        y -= 28.0;
    }
    // Under the QR code, across the page.
    y = y.min(qr_top - QR_SIDE - 14.0);
    heading(&mut page, y, "SECRET KEY");
    y -= 21.0;
    text(&mut page, MONO_BOLD, 15.0, MARGIN, y, &secret_key.display());
    y -= 34.0;
    heading(&mut page, y, "MASTER PASSWORD");
    y -= 15.0;
    text(&mut page, SANS, 10.0, MARGIN, y, "Write it here if you want to. Leave it blank to keep it only in your head.");
    y -= 48.0;
    page.set_line_width(1.0).rect(MARGIN, y, PAGE_W - 2.0 * MARGIN, 38.0).stroke();
    y -= 28.0;
    page.set_line_width(0.5).move_to(MARGIN, y).line_to(PAGE_W - MARGIN, y).stroke();
    y -= 26.0;
    text(&mut page, BOLD, 12.0, MARGIN, y, "To sign in on a new device");
    let place = if is_altor_cloud(server) { "Altor Cloud" } else { "Self-hosted" };
    for (n, step) in [
        format!("Install Altor Shell and choose {place}."),
        "Enter your login, your master password and the Secret Key above.".to_owned(),
        "Or scan the QR code: it holds the server, login and Secret Key, never your password.".to_owned(),
        "Lost this page? Open Settings > Account on a signed-in device to see the key again.".to_owned(),
    ]
    .iter()
    .enumerate()
    {
        y -= 19.0;
        text(&mut page, SANS, 10.5, MARGIN, y, &format!("{}.  {step}", n + 1));
    }

    let content = Zeroizing::new(page.finish().into_vec());
    let [catalog, pages, sheet, stream, sans, bold, mono, mono_bold] = [1, 2, 3, 4, 5, 6, 7, 8].map(Ref::new);
    let mut pdf = Pdf::with_capacity(content.len() + 4096);
    pdf.catalog(catalog).pages(pages);
    pdf.pages(pages).kids([sheet]).count(1);
    let mut p = pdf.page(sheet);
    p.media_box(Rect::new(0.0, 0.0, PAGE_W, PAGE_H)).parent(pages).contents(stream);
    let faces = [(SANS, sans, "Helvetica"), (BOLD, bold, "Helvetica-Bold"), (MONO, mono, "Courier"), (MONO_BOLD, mono_bold, "Courier-Bold")];
    let mut resources = p.resources();
    let mut fonts = resources.fonts();
    for (name, id, _) in faces {
        fonts.pair(name, id);
    }
    fonts.finish();
    resources.finish();
    p.finish();
    for (_, id, face) in faces {
        pdf.type1_font(id).base_font(Name(face.as_bytes()));
    }
    pdf.stream(stream, &content);
    Zeroizing::new(pdf.finish())
}

fn text(page: &mut Content, font: Name, size: f32, x: f32, y: f32, words: &str) {
    page.begin_text().set_font(font, size).next_line(x, y).show(Str(words.as_bytes())).end_text();
}

fn heading(page: &mut Content, y: f32, words: &str) {
    page.set_fill_gray(0.4);
    text(page, BOLD, 8.5, MARGIN, y, words);
    page.set_fill_gray(0.0);
}

/// `value` in ASCII, cut into lines of at most `max` characters.
fn lines(value: &str, max: usize) -> Vec<String> {
    let chars: Vec<char> = value.chars().map(|c| if c.is_ascii() && !c.is_ascii_control() { c } else { '?' }).collect();
    chars.chunks(max).map(|line| line.iter().collect()).collect()
}

/// A QR code's modules, row by row: `true` is dark. The quiet zone is not included.
struct Modules {
    width: usize,
    dark: Vec<bool>,
}

impl Drop for Modules {
    fn drop(&mut self) {
        self.dark.zeroize();
    }
}

/// `None` when `text` is longer than a QR code holds (about 2,300 characters).
fn qr_modules(text: &str) -> Option<Modules> {
    let code = QrCode::new(text).ok()?;
    Some(Modules { width: code.width(), dark: code.to_colors().into_iter().map(|c| c == Color::Dark).collect() })
}

/// Draws the code into the square of [`QR_SIDE`] whose top left corner is `x`, `top`, the quiet zone included. In the
/// file, a rectangle is a run of dark modules: column, row, length, 1.
fn draw_qr(page: &mut Content, code: &Modules, x: f32, top: f32) {
    let module = QR_SIDE / (code.width + 2 * QUIET_ZONE) as f32;
    let inset = QUIET_ZONE as f32 * module;
    page.save_state().transform([module, 0.0, 0.0, -module, x + inset, top - inset]);
    for (row, cells) in code.dark.chunks(code.width).enumerate() {
        let mut col = 0;
        for run in cells.chunk_by(|a, b| a == b) {
            if run[0] {
                page.rect(col as f32, row as f32, run.len() as f32, 1.0);
            }
            col += run.len();
        }
    }
    page.fill_nonzero().restore_state();
}

/// `text` as a QR code to show on screen, black on white whatever the theme; empty when it is too long for one.
#[allow(dead_code, reason = "for the dialogs that show a code to scan")]
pub fn qr_image(text: &str) -> SharedPixelBuffer<Rgb8Pixel> {
    let Some(code) = qr_modules(text) else { return SharedPixelBuffer::new(0, 0) };
    let side = (code.width + 2 * QUIET_ZONE) * SCREEN_MODULE;
    let mut image = SharedPixelBuffer::new(side as u32, side as u32);
    for (i, pixel) in image.make_mut_slice().iter_mut().enumerate() {
        let at = |pixels: usize| (pixels / SCREEN_MODULE).checked_sub(QUIET_ZONE).filter(|n| *n < code.width);
        let dark = matches!((at(i % side), at(i / side)), (Some(col), Some(row)) if code.dark[row * code.width + col]);
        *pixel = if dark { Rgb8Pixel::new(0, 0, 0) } else { Rgb8Pixel::new(255, 255, 255) };
    }
    image
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_ui::format_secret_key;

    const SERVER: &str = "https://sync.example.net";
    const LOGIN: &str = "alice@example.net";

    fn kit(key: &SecretKey) -> String {
        String::from_utf8_lossy(&emergency_kit_pdf(SERVER, LOGIN, key, "2026-12-21")).into_owned()
    }

    /// The dark modules the page draws, read back from its rectangles.
    fn drawn_modules(pdf: &str) -> std::collections::BTreeSet<(usize, usize)> {
        let (_, after) = pdf.split_once(" cm\n").unwrap();
        let (rects, _) = after.split_once("\nf\n").unwrap();
        let runs = rects.lines().map(|line| line.split(' ').take(4).map(|n| n.parse::<usize>().unwrap()).collect::<Vec<_>>());
        runs.flat_map(|run| (run[0]..run[0] + run[2]).map(move |col| (col, run[1]))).collect()
    }

    #[test]
    fn the_kit_holds_what_a_new_device_needs_and_its_code_is_the_add_device_link() {
        let key = SecretKey::generate().unwrap();
        let pdf = kit(&key);
        for value in [SERVER, LOGIN, key.display().as_str()] {
            assert!(pdf.contains(&format!("({value})")), "a line of its own on the page");
        }

        let link = QrCode::new(add_device_uri(SERVER, LOGIN, &key).as_str()).unwrap();
        let width = link.width();
        let expected = link.to_colors().into_iter().enumerate().filter(|(_, c)| *c == Color::Dark).map(|(i, _)| (i % width, i / width)).collect();
        assert_eq!(drawn_modules(&pdf), expected);
    }

    #[test]
    fn the_secret_key_on_the_kit_reads_back_as_the_same_key() {
        let key = SecretKey::generate().unwrap();
        let pdf = kit(&key);
        let start = pdf.find("(A1-").unwrap() + 1;
        let printed = pdf[start..].split(')').next().unwrap();
        // Typed from the page: as printed, and in lower case without its dashes, as the sign-in form groups it.
        for typed in [printed.to_owned(), format_secret_key(&printed.to_lowercase().replace('-', " "))] {
            assert_eq!(SecretKey::parse(&typed).unwrap().display(), key.display());
        }
    }
}
