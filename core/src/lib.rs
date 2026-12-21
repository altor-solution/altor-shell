//! UI-free core of altor-shell: the terminal engine, the local PTY transport and the design tokens.

pub mod account;
pub mod backup;
pub mod forward;
pub mod keys;
pub mod known_hosts;
pub mod pty;
pub mod secret_key;
pub mod settings;
pub mod sftp;
pub mod sftp_edit;
pub mod sftp_transfer;
pub mod ssh;
pub mod store;
pub mod sync;
pub mod term;
pub mod theme;
pub mod vault;
