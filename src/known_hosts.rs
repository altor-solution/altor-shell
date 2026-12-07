//! The Known Hosts page and the store host-key checks are answered from. Stub hooks until the page fills them.
#![allow(dead_code)]

use std::path::PathBuf;
use std::rc::Rc;

use altor_shell_core::known_hosts::{HostKeyStore, JsonHostKeyStore};
use altor_shell_core::settings as core_settings;

use crate::app_ctx::AppCtx;
use crate::vault_ui::VaultCell;

pub fn install(_ctx: &Rc<AppCtx>) {}

pub fn refresh(_ctx: &Rc<AppCtx>, _ids: &[String]) {}

/// The vault was opened (also at launch with the remembered key).
pub fn on_unlocked(_ctx: &Rc<AppCtx>) {}

/// The title-bar search text changed while the Known Hosts page is the shown page.
pub fn on_search(_ctx: &Rc<AppCtx>, _text: &str) {}

/// The store the SSH session checks host keys against; an error when it cannot be opened, in which case every host
/// key is refused.
pub fn initial_store(_vault: VaultCell) -> Result<Box<dyn HostKeyStore>, String> {
    core_settings::default_path()
        .map(|p| p.with_file_name("known_hosts.json"))
        .ok_or_else(|| "no home directory".to_string())
        .and_then(|path: PathBuf| JsonHostKeyStore::open(path).map_err(|e| e.to_string()))
        .map(|store| Box::new(store) as Box<dyn HostKeyStore>)
}
