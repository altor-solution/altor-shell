//! altor-server: self-hosted sync server for altor-shell vaults.

pub mod api;
pub mod store;

pub use api::{AppState, build_app};
