//! What every page module (`hosts`, `keychain`, `forwards`, `known_hosts`) is handed: the window, the open vault,
//! the tabs and the SSH session, plus the cross-page state they exchange. Created once in `main` and shared as
//! `Rc<AppCtx>`.
//!
//! Hooks take `&Rc<AppCtx>` and must not hold a `RefCell` borrow of the vault, the tabs or the session across a call
//! into another page module.

#![allow(dead_code)] // Handles the page modules take up as they are filled in.

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use altor_shell_core::ssh::HostId;
use slint::{ComponentHandle, Weak};

use crate::ssh_session::SshSession;
use crate::tabs::Tabs;
use crate::vault_ui::VaultCell;
use crate::{App, Nav, Page, Shared, forwards, hosts, keychain, known_hosts};

/// What the Hosts page shows about a host's port forwards.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForwardBadge {
    pub running: bool,
    pub error: bool,
}

pub struct AppCtx {
    pub app: Weak<App>,
    /// The open vault, `None` while locked.
    pub vault: VaultCell,
    pub tabs: Rc<RefCell<Tabs>>,
    pub ssh: Rc<RefCell<SshSession>>,
    /// Forward state per host, written by the Port Forwarding page and read by the Hosts page.
    pub forward_badges: RefCell<HashMap<HostId, ForwardBadge>>,
    /// What the terminal callbacks share; needed to put a newly opened tab on screen.
    pub shared: Shared,
}

impl AppCtx {
    pub fn new(ui: &App, shared: &Shared, vault: VaultCell) -> Rc<AppCtx> {
        Rc::new(AppCtx {
            app: ui.as_weak(),
            vault,
            tabs: shared.tabs.clone(),
            ssh: shared.ssh.clone(),
            forward_badges: RefCell::default(),
            shared: shared.clone(),
        })
    }

    /// The vault page shown (or last shown) in the content area.
    pub fn page(&self) -> Page {
        self.app.upgrade().map_or(Page::Hosts, |ui| ui.global::<Nav>().get_page())
    }

    pub fn set_page(&self, page: Page) {
        if let Some(ui) = self.app.upgrade() {
            ui.global::<Nav>().set_page(page);
        }
    }

    /// Vault items changed (a local edit, or a sync pull): every page re-reads them. `ids` are the items touched;
    /// empty means "anything may have changed".
    pub fn notify_items_changed(self: &Rc<Self>, ids: &[String]) {
        hosts::refresh(self, ids);
        keychain::refresh(self, ids);
        forwards::refresh(self, ids);
        known_hosts::refresh(self, ids);
    }

    /// A saved host's tab changed state, or one opened or closed: the Hosts page redraws its status.
    pub fn notify_tabs_changed(self: &Rc<Self>) {
        hosts::on_tabs_changed(self);
    }

    /// A forward started, stopped or failed: the Hosts page redraws its badges.
    pub fn notify_forwards_changed(self: &Rc<Self>) {
        hosts::on_forwards_changed(self);
    }
}
