//! HTTP API of the sync server.

use std::sync::Arc;

use altor_proto::{ErrorBody, PushItem, ServerInfo, VAULT_ID_HEADER, VaultDoc};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use base64::Engine as _;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::auth;
use crate::control::{Control, Pepper};
use crate::store::{PutOutcome, Store, StoreError, VaultRefusal, hash_token};
use crate::tenants::TenantRegistry;

const BODY_LIMIT_BYTES: usize = 8 * 1024 * 1024;
/// Auth bodies are small (a vault doc at most); a tight cap keeps unauthenticated input cheap.
const AUTH_BODY_LIMIT_BYTES: usize = 16 * 1024;
const MAX_ITEM_ID_CHARS: usize = 64;
const MAX_ITEM_KIND_CHARS: usize = 32;
/// Where the running server's source is offered (AGPL-3.0 network use).
const SOURCE_URL: &str = "https://github.com/altor-solution/altor-shell";

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
}

pub fn build_app(state: AppState) -> Router {
    let authed = Router::new()
        .route("/v1/vault", get(get_vault).put(put_vault))
        .route("/v1/items", get(get_items).post(post_items))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_bearer));
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/info", get(|| async { info("token") }))
        .merge(authed)
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .with_state(state)
}

#[derive(Clone)]
pub struct AccountsState {
    pub control: Arc<Control>,
    pub tenants: Arc<TenantRegistry>,
    pub pepper: Arc<Pepper>,
    /// Behind a reverse proxy every peer is the proxy: take the client address from
    /// `X-Forwarded-For` instead, for the per-IP and per-network limits.
    pub behind_proxy: bool,
}

/// Accounts mode: per-account sessions route vault and items requests to the caller's tenant.
pub fn build_accounts_app(state: AccountsState) -> Router {
    build_accounts_app_with_maintenance(state).0
}

/// `build_accounts_app` plus the clean-up a long-running server runs beside it.
pub fn build_accounts_app_with_maintenance(state: AccountsState) -> (Router, auth::Maintenance) {
    let session = middleware::from_fn_with_state(state.clone(), auth::require_session);
    let signed_in_auth = Router::new()
        .route("/v1/auth/logout", post(auth::logout))
        .route("/v1/auth/change-credentials", post(auth::change_credentials))
        .route("/v1/auth/totp/enroll", post(auth::totp_enroll))
        .route("/v1/auth/totp/confirm", post(auth::totp_confirm))
        .route("/v1/auth/totp/disable", post(auth::totp_disable))
        .route_layer(session.clone());
    let auth_routes = Router::new()
        .route("/v1/auth/prelogin", post(auth::prelogin))
        .route("/v1/auth/register", post(auth::register))
        .route("/v1/auth/login", post(auth::login))
        .merge(signed_in_auth);
    let (auth_routes, forget_idle_clients) = auth::limit_per_ip(auth_routes, state.behind_proxy);
    let auth_routes = auth_routes.layer(DefaultBodyLimit::max(AUTH_BODY_LIMIT_BYTES));
    let maintenance = auth::Maintenance::new(state.control.clone(), forget_idle_clients);
    let authed = Router::new()
        .route("/v1/devices", get(auth::list_devices))
        .route("/v1/devices/{id}", delete(auth::revoke_device))
        .route("/v1/vault", get(auth::get_vault).put(refuse_vault_upload))
        .route("/v1/items", get(get_items).post(post_items))
        .route_layer(session);
    let app = Router::new()
        .route("/v1/health", get(health))
        .route("/v1/info", get(|| async { info("accounts") }))
        .merge(auth_routes)
        .merge(authed)
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .with_state(state);
    (app, maintenance)
}

fn info(mode: &str) -> Json<ServerInfo> {
    Json(ServerInfo { mode: mode.to_owned(), source: SOURCE_URL.to_owned() })
}

/// In accounts mode the vault document only changes together with the credentials it is
/// wrapped under, through `/v1/auth/change-credentials`.
async fn refuse_vault_upload() -> Response {
    error_response(StatusCode::CONFLICT, "use_change_credentials")
}

pub(crate) fn error_response(status: StatusCode, error: &str) -> Response {
    (status, Json(ErrorBody { error: error.to_owned() })).into_response()
}

pub(crate) fn internal(err: impl std::fmt::Display) -> Response {
    tracing::error!("request failed: {err}");
    error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal")
}

/// Runs a blocking store call off the async executor.
async fn blocking<T, F>(store: Arc<Store>, f: F) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
{
    match tokio::task::spawn_blocking(move || f(&store)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(internal(e)),
        Err(e) => Err(internal(e)),
    }
}

/// Token mode: checks the single access token and hands the one store to the handlers.
async fn require_bearer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = presented else {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let stored = match blocking(state.store.clone(), |s| s.token_hash()).await {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    let ok = stored.is_some_and(|h| h.ct_eq(&hash_token(token)).into());
    if !ok {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    req.extensions_mut().insert(state.store);
    next.run(req).await
}

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn get_vault(Extension(store): Extension<Arc<Store>>) -> Response {
    match blocking(store, |s| s.get_vault()).await {
        Ok(Some(doc)) => Json(doc).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "no_vault"),
        Err(resp) => resp,
    }
}

async fn put_vault(Extension(store): Extension<Arc<Store>>, Json(doc): Json<VaultDoc>) -> Response {
    let stored = doc.clone();
    match blocking(store, move |s| s.put_vault(&doc)).await {
        Ok(PutOutcome::Stored) => Json(stored).into_response(),
        Ok(PutOutcome::VaultMismatch) => error_response(StatusCode::CONFLICT, "vault_mismatch"),
        Ok(PutOutcome::Stale(current)) => (StatusCode::CONFLICT, Json(current)).into_response(),
        Err(resp) => resp,
    }
}

#[derive(Deserialize)]
struct SinceQuery {
    since: i64,
}

/// The vault id the client syncs against; items are refused without it.
fn vault_id_header(headers: &HeaderMap) -> Result<String, Response> {
    headers
        .get(VAULT_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| error_response(StatusCode::BAD_REQUEST, "missing_vault_id"))
}

fn refusal_response(refusal: VaultRefusal) -> Response {
    match refusal {
        VaultRefusal::NoVault => error_response(StatusCode::CONFLICT, "no_vault"),
        VaultRefusal::Mismatch => error_response(StatusCode::CONFLICT, "vault_mismatch"),
    }
}

fn valid_item(item: &PushItem) -> bool {
    let id_len = item.id.chars().count();
    let kind_len = item.kind.chars().count();
    (1..=MAX_ITEM_ID_CHARS).contains(&id_len)
        && kind_len <= MAX_ITEM_KIND_CHARS
        && base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT
            .decode(&item.ciphertext)
            .is_ok()
}

async fn get_items(
    Extension(store): Extension<Arc<Store>>,
    headers: HeaderMap,
    query: Result<Query<SinceQuery>, QueryRejection>,
) -> Response {
    let vault_id = match vault_id_header(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let since = match query {
        Ok(Query(q)) if q.since >= 0 => q.since,
        _ => return error_response(StatusCode::BAD_REQUEST, "invalid_since"),
    };
    match blocking(store, move |s| s.items_since(&vault_id, since)).await {
        Ok(Ok(page)) => Json(page).into_response(),
        Ok(Err(refusal)) => refusal_response(refusal),
        Err(resp) => resp,
    }
}

async fn post_items(Extension(store): Extension<Arc<Store>>, headers: HeaderMap, Json(items): Json<Vec<PushItem>>) -> Response {
    let vault_id = match vault_id_header(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !items.iter().all(valid_item) {
        return error_response(StatusCode::BAD_REQUEST, "invalid_item");
    }
    match blocking(store, move |s| s.apply_batch(&vault_id, &items)).await {
        Ok(Ok(result)) => Json(result).into_response(),
        Ok(Err(refusal)) => refusal_response(refusal),
        Err(resp) => resp,
    }
}
