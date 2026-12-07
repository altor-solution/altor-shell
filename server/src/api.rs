//! HTTP API of the sync server.

use std::sync::Arc;

use altor_proto::{ErrorBody, VaultDoc};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use subtle::ConstantTimeEq;

use crate::store::{PutOutcome, Store, StoreError, hash_token};

const BODY_LIMIT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<Store>,
}

pub fn build_app(state: AppState) -> Router {
    let authed = Router::new()
        .route("/v1/vault", get(get_vault).put(put_vault))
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
