//! The Keychain page: private keys. Stub hooks until the page fills them.
#![allow(dead_code)]

use std::path::Path;
use std::rc::Rc;

use crate::app_ctx::AppCtx;

pub fn install(_ctx: &Rc<AppCtx>) {}

pub fn refresh(_ctx: &Rc<AppCtx>, _ids: &[String]) {}

/// Ctrl/Cmd+V on the Keychain page with no dialog open. True when the clipboard text was taken as a key; false lets
/// the paste go on to whatever has focus.
pub fn on_paste(_ctx: &Rc<AppCtx>, _text: &str) -> bool {
    false
}

/// A file was dropped on the window while the Keychain page is shown. True when it was taken.
pub fn on_dropped_file(_ctx: &Rc<AppCtx>, _path: &Path) -> bool {
    false
}
