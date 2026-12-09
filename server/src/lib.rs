//! altor-server: self-hosted sync server for altor-shell vaults.

pub mod admin;
pub mod api;
pub mod auth;
pub mod control;
pub mod store;
pub mod tenants;

pub use api::{AccountsState, AppState, build_accounts_app, build_app};
