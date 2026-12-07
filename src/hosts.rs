//! The Hosts page: list, search, editor and connect. The hooks below are called by `main`, `ssh_session` and
//! `app_ctx`; each stays a no-op until the page fills it.
#![allow(dead_code)]

use std::rc::Rc;

use altor_shell_core::ssh::{HostId, OsId};

use crate::app_ctx::AppCtx;

pub fn install(_ctx: &Rc<AppCtx>) {}

/// Vault items changed; `ids` lists them (empty: any).
pub fn refresh(_ctx: &Rc<AppCtx>, _ids: &[String]) {}

/// The title-bar search text changed while the Hosts page is the shown page.
pub fn on_search(_ctx: &Rc<AppCtx>, _text: &str) {}

/// Enter in the search field. True when the page handled it (a host was opened); false falls back to quick connect.
pub fn on_search_enter(_ctx: &Rc<AppCtx>, _text: &str) -> bool {
    false
}

/// A connected host reported its operating system.
pub fn on_os_detected(_ctx: &Rc<AppCtx>, _host: HostId, _os: OsId) {}

/// Forward badges (`AppCtx::forward_badges`) changed.
pub fn on_forwards_changed(_ctx: &Rc<AppCtx>) {}

pub fn select_host(_ctx: &Rc<AppCtx>, _host: HostId) {}
