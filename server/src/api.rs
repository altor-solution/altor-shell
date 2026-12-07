//! HTTP API of the sync server.

use std::sync::Arc;

use altor_proto::{ErrorBody, PushItem, VAULT_ID_HEADER, VaultDoc};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::Engine as _;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use crate::store::{PutOutcome, Store, StoreError, VaultRefusal, hash_token};

const BODY_LIMIT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ITEM_ID_CHARS: usize = 64;
const MAX_ITEM_KIND_CHARS: usize = 32;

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
        .merge(authed)
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .with_state(state)
}

fn error_response(status: StatusCode, error: &str) -> Response {
    (status, Json(ErrorBody { error: error.to_owned() })).into_response()
}

fn internal(err: impl std::fmt::Display) -> Response {
    tracing::error!("request failed: {err}");
    error_response(StatusCode::INTERNAL_SERVER_ERROR, "internal")
}

/// Runs a blocking store call off the async executor.
async fn blocking<T, F>(state: &AppState, f: F) -> Result<T, Response>
where
    T: Send + 'static,
    F: FnOnce(&Store) -> Result<T, StoreError> + Send + 'static,
{
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || f(&store)).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(internal(e)),
        Err(e) => Err(internal(e)),
    }
}

async fn require_bearer(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = presented else {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let stored = match blocking(&state, |s| s.token_hash()).await {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    let ok = stored.is_some_and(|h| h.ct_eq(&hash_token(token)).into());
    if !ok {
        return error_response(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    next.run(req).await
}

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn get_vault(State(state): State<AppState>) -> Response {
    match blocking(&state, |s| s.get_vault()).await {
        Ok(Some(doc)) => Json(doc).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "no_vault"),
        Err(resp) => resp,
    }
}

async fn put_vault(State(state): State<AppState>, Json(doc): Json<VaultDoc>) -> Response {
    let stored = doc.clone();
    match blocking(&state, move |s| s.put_vault(&doc)).await {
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
    State(state): State<AppState>,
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
    match blocking(&state, move |s| s.items_since(&vault_id, since)).await {
        Ok(Ok(page)) => Json(page).into_response(),
        Ok(Err(refusal)) => refusal_response(refusal),
        Err(resp) => resp,
    }
}

async fn post_items(State(state): State<AppState>, headers: HeaderMap, Json(items): Json<Vec<PushItem>>) -> Response {
    let vault_id = match vault_id_header(&headers) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !items.iter().all(valid_item) {
        return error_response(StatusCode::BAD_REQUEST, "invalid_item");
    }
    match blocking(&state, move |s| s.apply_batch(&vault_id, &items)).await {
        Ok(Ok(result)) => Json(result).into_response(),
        Ok(Err(refusal)) => refusal_response(refusal),
        Err(resp) => resp,
    }
}
