//! Operator API for accounts mode: create and inspect accounts, enable/disable them, reissue
//! setup codes, delete them through trash, and reset them. It runs on its own listener
//! (`serve --admin-bind`, off by default) behind its own bearer token; none of these routes
//! exists on the public router. The delete and reset flows here are also what the CLI runs.
//!
//! Nothing here logs a request: responses carry setup codes.

use std::sync::Arc;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tower_governor::governor::GovernorConfigBuilder;
use tower_governor::{GovernorError, GovernorLayer};

use crate::api::{error_response, internal};
use crate::auth::{ClientIpKey, blocking, invalid_request, rate_limited};
use crate::control::{
    AccountDetail, AccountStatus, Control, ControlError, DeleteOutcome, ResetOutcome, SetupCode, SetupCodeOutcome,
    StatusChange, normalise_login,
};
use crate::tenants::{MoveOutcome, TenantRegistry};

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const ADMIN_BODY_LIMIT_BYTES: usize = 4 * 1024;
/// Per client address: a burst of 5, then 5 requests per second.
const ADMIN_BURST: u32 = 5;
const ADMIN_REPLENISH_MS: u64 = 200;

#[derive(Clone)]
pub struct AdminState {
    pub control: Arc<Control>,
    pub tenants: Arc<TenantRegistry>,
    /// Days a deleted or reset vault stays in trash; reported as `purge_after`.
    pub trash_grace_days: u32,
}

pub fn build_admin_app(state: AdminState) -> Router {
    build_admin_app_with_maintenance(state).0
}

/// `build_admin_app` plus the call that forgets idle clients of its rate limit, which a
/// long-running server runs periodically (`Maintenance::and_forget`).
pub fn build_admin_app_with_maintenance(state: AdminState) -> (Router, Arc<dyn Fn() + Send + Sync>) {
    let routes = Router::new()
        .route("/admin/v1/accounts", post(create_account).get(find_account))
        .route("/admin/v1/accounts/{id}", get(get_account).patch(patch_account).delete(delete_account_route))
        .route("/admin/v1/accounts/{id}/setup-code", post(new_setup_code))
        .route("/admin/v1/accounts/{id}/reset", post(reset_account_route))
        .route("/admin/v1/accounts/{id}/totp", delete(totp_off_route))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_admin));
    // Outermost, so token guessing is limited too. Keyed like the public limit: an IPv6
    // client rotating through its /64 shares one budget.
    let config = GovernorConfigBuilder::default()
        .per_millisecond(ADMIN_REPLENISH_MS)
        .burst_size(ADMIN_BURST)
        .key_extractor(ClientIpKey { behind_proxy: false })
        .finish()
        .expect("burst and period are non-zero");
    let limiter = config.limiter().clone();
    let app = routes
        .layer(GovernorLayer::new(config).error_handler(|e| match e {
            GovernorError::TooManyRequests { wait_time, .. } => rate_limited(wait_time),
            other => internal(other),
        }))
        .layer(DefaultBodyLimit::max(ADMIN_BODY_LIMIT_BYTES))
        .with_state(state);
    (app, Arc::new(move || limiter.retain_recent()))
}

/// Accepts only `Authorization: Bearer <admin token>`; a session token never matches.
async fn require_admin(State(state): State<AdminState>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned);
    let Some(token) = presented else { return unauthorized() };
    let control = state.control.clone();
    match blocking(move || control.admin_token_matches(&token)).await {
        Ok(true) => next.run(req).await,
        Ok(false) => unauthorized(),
        Err(resp) => resp,
    }
}

fn unauthorized() -> Response {
    error_response(StatusCode::UNAUTHORIZED, "unauthorized")
}

fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found")
}

/// `altor://setup?server=…&login=…&code=…`, every value percent-encoded except RFC 3986
/// unreserved characters, so the link stays one whitespace-free token.
pub fn setup_link(public_url: &str, login: &str, code: &str) -> String {
    let escape = |value: &str| -> String {
        value
            .bytes()
            .map(|b| match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
                _ => format!("%{b:02X}"),
            })
            .collect()
    };
    format!("altor://setup?server={}&login={}&code={code}", escape(public_url), escape(login))
}

/// Outcome of `delete_account`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deletion {
    pub deleted_at: i64,
    /// The tenant file could not be moved yet; the move is recorded and retried.
    pub move_pending: bool,
}

/// Deletes an account: status `deleted` and sessions revoked in one control transaction, then
/// the tenant file into `trash/<id>-<ts>-delete/`. A refused move does not fail the delete: it
/// stays recorded and the purge timer, `purge-trash` or the next startup finish it. `None`
/// for an unknown id.
pub fn delete_account(
    control: &Control,
    tenants: &TenantRegistry,
    account_id: &str,
) -> Result<Option<Deletion>, ControlError> {
    let (deleted_at, entry) = match control.delete_account(account_id)? {
        DeleteOutcome::Unknown => return Ok(None),
        DeleteOutcome::Deleted { deleted_at, trash_entry } => (deleted_at, trash_entry),
    };
    let move_pending = entry.is_some_and(|entry| move_still_pending(control, tenants, account_id, &entry));
    Ok(Some(Deletion { deleted_at, move_pending }))
}

/// Outcome of `reset_account`.
#[derive(Debug)]
pub enum Reset {
    Done { setup_code: SetupCode, at: i64, move_pending: bool },
    NotActive,
    Unknown,
}

/// Resets an active or disabled account (forgotten password, no unlocked device): the control
/// transaction wipes vault and credentials and issues a new setup code, then the old tenant
/// file goes to `trash/<id>-<ts>-reset/`. Registration with the new code waits until that move
/// is done, so a new tenant file never appears beside the old one.
pub fn reset_account(control: &Control, tenants: &TenantRegistry, account_id: &str) -> Result<Reset, ControlError> {
    Ok(match control.reset_account(account_id)? {
        ResetOutcome::Unknown => Reset::Unknown,
        ResetOutcome::NotActive => Reset::NotActive,
        ResetOutcome::Reset { setup_code, trash_entry, at } => {
            let move_pending = move_still_pending(control, tenants, account_id, &trash_entry);
            Reset::Done { setup_code, at, move_pending }
        }
    })
}

/// Runs the recorded move. The control change is already committed, so a failure here only
/// means the move is retried later; it is logged, never returned.
fn move_still_pending(control: &Control, tenants: &TenantRegistry, account_id: &str, entry: &str) -> bool {
    match tenants.finish_pending_move(control, account_id, entry) {
        Ok(outcome) => outcome == MoveOutcome::Pending,
        Err(e) => {
            tracing::error!("moving the tenant of account {account_id} to trash failed: {e}");
            true
        }
    }
}

#[derive(Deserialize)]
struct CreateRequest {
    login: String,
}

/// `GET /admin/v1/accounts?login=`: how a caller that lost the reply of a create (its retry gets
/// `409 login_taken`) finds the account's id to issue a new setup code or delete it.
#[derive(Deserialize)]
struct FindQuery {
    login: String,
}

#[derive(Serialize)]
struct CreatedAccount {
    id: String,
    login: String,
    setup_code: String,
    setup_url: Option<String>,
}

#[derive(Serialize)]
struct IssuedCode {
    setup_code: String,
    setup_url: Option<String>,
}

#[derive(Serialize)]
struct AccountBody {
    id: String,
    login: String,
    status: &'static str,
    created_at: i64,
    devices: i64,
    storage_bytes: u64,
    trash_pending: Option<String>,
}

impl AccountBody {
    fn new(account: AccountDetail, storage_bytes: u64) -> Self {
        Self {
            id: account.id,
            login: account.login,
            status: account.status.as_str(),
            created_at: account.created_at,
            devices: account.devices,
            storage_bytes,
            trash_pending: account.trash_pending,
        }
    }
}

#[derive(Deserialize)]
struct PatchRequest {
    status: String,
}

#[derive(Serialize)]
struct DeletedBody {
    purge_after: i64,
}

#[derive(Serialize)]
struct ResetBody {
    setup_code: String,
    setup_url: Option<String>,
    purge_after: i64,
}

impl AdminState {
    fn purge_after(&self, at: i64) -> i64 {
        at + i64::from(self.trash_grace_days) * DAY_MS
    }
}

fn setup_url(public_url: Option<&str>, login: &str, code: &str) -> Option<String> {
    public_url.map(|url| setup_link(url, login, code))
}

async fn create_account(State(state): State<AdminState>, body: Result<Json<CreateRequest>, JsonRejection>) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let control = state.control.clone();
    let created = blocking(move || -> Result<_, ControlError> {
        match control.add_account(&body.login) {
            Ok(account) => Ok(Ok((account, control.public_url()?))),
            Err(e @ (ControlError::InvalidLogin | ControlError::LoginTaken(_))) => Ok(Err(e)),
            Err(e) => Err(e),
        }
    })
    .await;
    match created {
        Ok(Ok((account, public_url))) => {
            let setup_url = setup_url(public_url.as_deref(), &account.login, &account.setup_code.code);
            let body =
                CreatedAccount { id: account.id, login: account.login, setup_code: account.setup_code.code, setup_url };
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Ok(Err(ControlError::InvalidLogin)) => error_response(StatusCode::BAD_REQUEST, "invalid_login"),
        Ok(Err(_)) => error_response(StatusCode::CONFLICT, "login_taken"),
        Err(resp) => resp,
    }
}

async fn find_account(State(state): State<AdminState>, query: Result<Query<FindQuery>, QueryRejection>) -> Response {
    let Ok(Query(query)) = query else { return invalid_request() };
    let Ok(login) = normalise_login(&query.login) else { return not_found() };
    account_reply(&state, move |control| control.account_by_login(&login)).await
}

async fn get_account(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    account_reply(&state, move |control| control.account(&id)).await
}

/// The account `find` returns, with its storage size, or 404.
async fn account_reply<F>(state: &AdminState, find: F) -> Response
where
    F: FnOnce(&Control) -> Result<Option<AccountDetail>, ControlError> + Send + 'static,
{
    let (control, tenants) = (state.control.clone(), state.tenants.clone());
    let found = blocking(move || -> Result<_, ControlError> {
        Ok(find(&control)?.map(|account| {
            let bytes = tenants.storage_bytes(&account.id);
            AccountBody::new(account, bytes)
        }))
    })
    .await;
    match found {
        Ok(Some(body)) => Json(body).into_response(),
        Ok(None) => not_found(),
        Err(resp) => resp,
    }
}

/// `active` or `disabled` only: `deleted` is reached through DELETE, which also moves the
/// vault to trash. Disabling revokes every session of the account at once.
async fn patch_account(
    State(state): State<AdminState>,
    Path(id): Path<String>,
    body: Result<Json<PatchRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let change = match body.status.as_str() {
        "active" => StatusChange::Enable,
        "disabled" => StatusChange::Disable,
        _ => return error_response(StatusCode::BAD_REQUEST, "invalid_status"),
    };
    let (control, tenants) = (state.control.clone(), state.tenants.clone());
    let patched = blocking(move || -> Result<_, ControlError> {
        let Some(account) = control.account(&id)? else { return Ok(None) };
        match control.set_status(&account.login, change) {
            Ok(_) => {}
            Err(ControlError::AccountDeleted(_)) => return Ok(Some(None)),
            Err(e) => return Err(e),
        }
        let Some(account) = control.account(&id)? else { return Ok(None) };
        let bytes = tenants.storage_bytes(&account.id);
        Ok(Some(Some(AccountBody::new(account, bytes))))
    })
    .await;
    match patched {
        Ok(Some(Some(body))) => Json(body).into_response(),
        Ok(Some(None)) => error_response(StatusCode::CONFLICT, "not_active"),
        Ok(None) => not_found(),
        Err(resp) => resp,
    }
}

/// A new setup code for an account still waiting for setup (the old one lost, expired, or
/// burnt by a failed registration); every earlier code stops working.
async fn new_setup_code(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    let control = state.control.clone();
    let issued = blocking(move || -> Result<_, ControlError> {
        let Some(account) = control.account(&id)? else { return Ok(None) };
        let outcome = control.replace_setup_code(&id)?;
        Ok(Some((outcome, account.login, control.public_url()?)))
    })
    .await;
    match issued {
        Ok(Some((SetupCodeOutcome::Issued(code), login, public_url))) => {
            let setup_url = setup_url(public_url.as_deref(), &login, &code.code);
            (StatusCode::CREATED, Json(IssuedCode { setup_code: code.code, setup_url })).into_response()
        }
        Ok(Some((SetupCodeOutcome::NotPending(AccountStatus::Deleted), ..))) => {
            error_response(StatusCode::CONFLICT, "not_active")
        }
        Ok(Some((SetupCodeOutcome::NotPending(_), ..))) => error_response(StatusCode::CONFLICT, "already_set_up"),
        Ok(Some((SetupCodeOutcome::Unknown, ..)) | None) => not_found(),
        Err(resp) => resp,
    }
}

async fn delete_account_route(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    let (control, tenants) = (state.control.clone(), state.tenants.clone());
    match blocking(move || delete_account(&control, &tenants, &id)).await {
        Ok(Some(deletion)) => {
            let body = DeletedBody { purge_after: state.purge_after(deletion.deleted_at) };
            (StatusCode::ACCEPTED, Json(body)).into_response()
        }
        Ok(None) => not_found(),
        Err(resp) => resp,
    }
}

async fn totp_off_route(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    let control = state.control.clone();
    let account_id = id.clone();
    match blocking(move || control.totp_off_by_id(&account_id)).await {
        Ok(true) => {
            tracing::info!("admin turned off two-step verification for account {id}");
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => not_found(),
        Err(resp) => resp,
    }
}

async fn reset_account_route(State(state): State<AdminState>, Path(id): Path<String>) -> Response {
    let (control, tenants) = (state.control.clone(), state.tenants.clone());
    let reset = blocking(move || -> Result<_, ControlError> {
        let reset = reset_account(&control, &tenants, &id)?;
        let login = match &reset {
            Reset::Done { .. } => control.account(&id)?.map(|a| a.login),
            _ => None,
        };
        Ok((reset, login, control.public_url()?))
    })
    .await;
    match reset {
        Ok((Reset::Done { setup_code, at, .. }, login, public_url)) => {
            let setup_url = login.and_then(|login| setup_url(public_url.as_deref(), &login, &setup_code.code));
            let body = ResetBody { setup_code: setup_code.code, setup_url, purge_after: state.purge_after(at) };
            (StatusCode::CREATED, Json(body)).into_response()
        }
        Ok((Reset::NotActive, ..)) => error_response(StatusCode::CONFLICT, "not_active"),
        Ok((Reset::Unknown, ..)) => not_found(),
        Err(resp) => resp,
    }
}
