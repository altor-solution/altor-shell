//! The Port Forwarding page. Stub hooks until the page fills them.
#![allow(dead_code)]

use std::rc::Rc;

use altor_shell_core::ssh::ConnKey;

use crate::app_ctx::AppCtx;

pub fn install(_ctx: &Rc<AppCtx>) {}

pub fn refresh(_ctx: &Rc<AppCtx>, _ids: &[String]) {}

/// The vault was opened (also at launch with the remembered key).
pub fn on_unlocked(_ctx: &Rc<AppCtx>) {}

/// The terminal status strip's forward summary for the shown tab's connection; `None` hides it.
pub fn status_text_for(_ctx: &Rc<AppCtx>, _key: &ConnKey) -> Option<String> {
    None
}
