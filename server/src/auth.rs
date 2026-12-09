//! Accounts-mode sign-in: prelogin, register, login, logout, credential change, devices, and
//! the session middleware every signed-in route sits behind.
//!
//! Nothing here logs a request: auth bodies carry auth keys and setup codes. Failures are
//! logged through `api::internal`, which records the error only.

use std::fmt::Display;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use altor_proto::{
    ChangeCredentialsRequest, DeviceInfo, LoginRequest, PreloginRequest, RegisterRequest, Session, TotpConfirmRequest,
    TotpDisableRequest, TotpEnrollRequest, TotpEnrollResponse, VAULT_DOC_VERSION, VaultDoc,
};
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use serde_json::Value;
use tower_governor::governor::GovernorConfigBuilder;
use tower_governor::key_extractor::KeyExtractor;
use tower_governor::{GovernorError, GovernorLayer};

use crate::api::{AccountsState, error_response, internal};
use crate::control::{
    self, ChangeOutcome, Control, ControlError, CredentialChange, LoginAttempt, LoginGate, LoginOutcome, NewSession,
    SESSION_TOKEN_PREFIX, TotpEnrollOutcome, TotpOutcome,
};
use crate::store::hash_token;
use crate::tenants::{CreateOutcome, MoveOutcome, TenantError, TenantRegistry};

/// Minimum Argon2id cost for a version-2 vault. The same numbers as the client's own floor
/// (core `KDF_FLOOR_V2`): a vault below it would be refused by every client later, so it is
/// refused at registration instead. Duplicated because the server does not depend on core.
const KDF_FLOOR_M: u64 = 65_536;
const KDF_FLOOR_T: u64 = 3;
const KDF_FLOOR_P: u64 = 4;
const SK_ID_LEN: usize = 6;
const MAX_DEVICE_NAME_CHARS: usize = 64;
const MAX_DEVICE_FIELD_CHARS: usize = 32;
/// Added before verifying when a login is past its hourly failure ceiling.
const SLOW_LOGIN_DELAY: Duration = Duration::from_secs(2);
/// Per-IP limit on `/v1/auth/*`: a burst of 10, then one request per 6 seconds.
const AUTH_BURST: u32 = 10;
const AUTH_REPLENISH_SECS: u64 = 6;
/// How often idle per-IP limiter entries are forgotten and dead sign-in rows deleted.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(60);

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Who a session-authenticated request comes from; inserted by `require_session`.
#[derive(Debug, Clone)]
pub struct AuthCtx {
    pub account_id: String,
    pub device_id: String,
    pub token_hash: [u8; 32],
}

/// Runs blocking control/tenant work off the async executor; any error is a 500.
pub(crate) async fn blocking<T, E, F>(f: F) -> Result<T, Response>
where
    T: Send + 'static,
    E: Display + Send + 'static,
    F: FnOnce() -> Result<T, E> + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(internal(e)),
        Err(e) => Err(internal(e)),
    }
}

pub(crate) fn invalid_request() -> Response {
    error_response(StatusCode::BAD_REQUEST, "invalid_request")
}

fn unauthorized() -> Response {
    error_response(StatusCode::UNAUTHORIZED, "unauthorized")
}

pub(crate) fn rate_limited(retry_after_secs: u64) -> Response {
    let mut resp = error_response(StatusCode::TOO_MANY_REQUESTS, "rate_limited");
    resp.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(retry_after_secs.max(1)));
    resp
}

fn retry_secs(ms: i64) -> u64 {
    u64::try_from((ms + 999) / 1000).unwrap_or(1).max(1)
}

fn session_body(session: NewSession) -> Json<Session> {
    Json(Session { session_token: session.token, expires_at: session.expires_at })
}

/// One `--trusted-proxies` entry: an address range in CIDR notation (`10.0.0.0/8`, `fd00::/8`)
/// or a single address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyNet {
    addr: IpAddr,
    prefix: u8,
}

impl ProxyNet {
    /// `ip` must be canonical (an IPv4-mapped IPv6 address as IPv4), as `client_ip` makes it.
    fn contains(&self, ip: IpAddr) -> bool {
        let (net, ip, width) = match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => (u128::from(u32::from(net)), u128::from(u32::from(ip)), 32),
            (IpAddr::V6(net), IpAddr::V6(ip)) => (u128::from(net), u128::from(ip), 128),
            _ => return false,
        };
        // Equal above the host bits; a /0 shifts everything out and matches any address.
        (net ^ ip).checked_shr(width - u32::from(self.prefix)).unwrap_or(0) == 0
    }
}

impl FromStr for ProxyNet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (addr, prefix) = match s.trim().split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (s.trim(), None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| format!("{s:?} is not an IP address or CIDR range"))?;
        // Client addresses are compared in canonical form, so a mapped range would never match.
        if addr.to_canonical() != addr {
            return Err(format!("{s:?}: write IPv4 addresses and ranges as IPv4"));
        }
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => width,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|p| *p <= width)
                .ok_or_else(|| format!("{s:?} has an invalid prefix length"))?,
        };
        Ok(Self { addr, prefix })
    }
}

/// The proxies trusted to append honest `X-Forwarded-For` entries, carried as a request
/// extension. Absent or empty: only the direct peer is trusted.
#[derive(Debug, Clone)]
struct TrustedProxies(Arc<[ProxyNet]>);

/// Makes `--behind-proxy` walk `X-Forwarded-For` past `proxies` (see `client_ip`). Without it,
/// only the direct peer is trusted.
pub fn trust_proxies(app: Router, proxies: Vec<ProxyNet>) -> Router {
    app.layer(Extension(TrustedProxies(proxies.into())))
}

/// The client's address: the TCP peer or, behind a proxy, the `X-Forwarded-For` entry the
/// trusted proxies vouch for. Entries are walked right to left, each appended by the hop after
/// it; the first one that is not a trusted proxy is the client, and everything to its left can
/// be forged. With no trusted list the direct peer is the only trusted hop, so the last entry
/// is the client. A peer outside a given list is the client itself: its header is ignored.
fn client_ip(headers: &HeaderMap, extensions: &Extensions, behind_proxy: bool) -> Option<IpAddr> {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_canonical());
    if !behind_proxy {
        return peer;
    }
    let trusted: &[ProxyNet] = extensions.get::<TrustedProxies>().map_or(&[], |t| &t.0);
    let is_trusted = |ip: IpAddr| trusted.iter().any(|net| net.contains(ip));
    if !trusted.is_empty() && !peer.is_some_and(is_trusted) {
        return peer;
    }
    let mut client = peer;
    'walk: for value in headers.get_all("x-forwarded-for").iter().rev() {
        let Ok(value) = value.to_str() else { break };
        for entry in value.rsplit(',') {
            // An entry that is not an address ends the walk at the hop that appended it.
            let Ok(ip) = entry.trim().parse::<IpAddr>() else { break 'walk };
            client = Some(ip.to_canonical());
            if !is_trusted(ip.to_canonical()) {
                break 'walk;
            }
        }
    }
    client
}

/// The network a client address belongs to: /24 for IPv4, /56 for IPv6 (a usual end-user
/// allocation), so the hosts of one network share a sign-in counter.
fn client_net(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/56", s[0], s[1], s[2], s[3] & 0xff00)
        }
    }
}

pub(crate) struct ClientIp(IpAddr);

impl FromRequestParts<AccountsState> for ClientIp {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AccountsState) -> Result<Self, Response> {
        client_ip(&parts.headers, &parts.extensions, state.behind_proxy)
            .map(ClientIp)
            .ok_or_else(|| internal("request carries no client address"))
    }
}

/// Rate-limit key for the per-IP governor: the client address the sign-in counters use, or
/// for IPv6 its /64. One host usually holds a whole /64, so a client rotating through it must
/// not get a fresh budget per address.
#[derive(Clone)]
pub(crate) struct ClientIpKey {
    pub(crate) behind_proxy: bool,
}

impl KeyExtractor for ClientIpKey {
    type Key = IpAddr;

    fn extract<T>(&self, req: &axum::http::Request<T>) -> Result<IpAddr, GovernorError> {
        client_ip(req.headers(), req.extensions(), self.behind_proxy)
            .map(|ip| match ip {
                IpAddr::V4(_) => ip,
                IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX))),
            })
            .ok_or(GovernorError::UnableToExtractKey)
    }
}

/// Wraps the auth routes in the per-IP limit; a refusal is the usual `rate_limited` body.
/// Also returns a call that forgets clients whose budget is full again, which the limiter
/// never does on its own.
pub(crate) fn limit_per_ip(
    router: Router<AccountsState>,
    behind_proxy: bool,
) -> (Router<AccountsState>, Arc<dyn Fn() + Send + Sync>) {
    let config = GovernorConfigBuilder::default()
        .per_second(AUTH_REPLENISH_SECS)
        .burst_size(AUTH_BURST)
        .key_extractor(ClientIpKey { behind_proxy })
        .finish()
        .expect("burst and period are non-zero");
    let limiter = config.limiter().clone();
    let router = router.layer(GovernorLayer::new(config).error_handler(|e| match e {
        GovernorError::TooManyRequests { wait_time, .. } => rate_limited(wait_time),
        other => internal(other),
    }));
    (router, Arc::new(move || limiter.retain_recent()))
}

/// Accounts-mode clean-up `serve` runs in the background: forgets idle per-IP limiter entries
/// and deletes dead sign-in counters and sessions, so neither grows without bound.
pub struct Maintenance {
    control: Arc<Control>,
    forget_idle_clients: Arc<dyn Fn() + Send + Sync>,
}

impl Maintenance {
    pub(crate) fn new(control: Arc<Control>, forget_idle_clients: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self { control, forget_idle_clients }
    }

    /// Also forgets the idle clients of another limiter, e.g. the admin listener's.
    pub fn and_forget(self, other: Arc<dyn Fn() + Send + Sync>) -> Self {
        let first = self.forget_idle_clients;
        let forget_idle_clients: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            first();
            other();
        });
        Self { control: self.control, forget_idle_clients }
    }

    /// Runs once a minute until the runtime shuts down.
    pub async fn run(self) {
        let mut tick = tokio::time::interval(MAINTENANCE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            (self.forget_idle_clients)();
            let control = self.control.clone();
            match tokio::task::spawn_blocking(move || control.purge_expired()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => tracing::error!("deleting expired sign-in data failed: {e}"),
                Err(e) => tracing::error!("deleting expired sign-in data failed: {e}"),
            }
        }
    }
}

fn decode_auth_key(encoded: &str) -> Option<[u8; 32]> {
    base64::engine::general_purpose::STANDARD.decode(encoded).ok()?.try_into().ok()
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

fn valid_device(d: &DeviceInfo) -> bool {
    is_uuid(&d.id)
        && d.name.chars().count() <= MAX_DEVICE_NAME_CHARS
        && d.platform.chars().count() <= MAX_DEVICE_FIELD_CHARS
        && d.app_version.chars().count() <= MAX_DEVICE_FIELD_CHARS
}

/// The server cannot check the doc MAC (it has no vault key), only that the doc has the shape
/// clients accept; it is then stored and served exactly as received.
fn check_doc(doc: &VaultDoc) -> Result<(), Response> {
    let shape_ok = doc.version == VAULT_DOC_VERSION
        && !doc.mac.is_empty()
        && base64::engine::general_purpose::STANDARD.decode(&doc.mac).is_ok();
    if !shape_ok {
        return Err(invalid_request());
    }
    let p = &doc.kdf_params;
    let num = |key: &str| p.get(key).and_then(Value::as_u64);
    let strong = num("kdf_version") == Some(2)
        && p.get("sk_id").and_then(Value::as_str).is_some_and(|id| id.chars().count() == SK_ID_LEN)
        && num("m").is_some_and(|m| m >= KDF_FLOOR_M)
        && num("t").is_some_and(|t| t >= KDF_FLOOR_T)
        && num("p").is_some_and(|lanes| lanes >= KDF_FLOOR_P);
    if !strong {
        return Err(error_response(StatusCode::BAD_REQUEST, "weak_kdf"));
    }
    Ok(())
}

pub(crate) async fn prelogin(
    State(state): State<AccountsState>,
    body: Result<Json<PreloginRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let Ok(login) = control::normalise_login(&body.login) else { return invalid_request() };
    let control = state.control.clone();
    match blocking(move || control.prelogin(&login)).await {
        Ok(answer) => Json(answer).into_response(),
        Err(resp) => resp,
    }
}

/// Claims the setup code first, in its own statement, so of two registrations with one code
/// exactly one goes on. Every later failure deletes the tenant file this request made, then
/// gives the code back. Claim to rollback run as one blocking task, which finishes even when
/// the client disconnects: a dropped request can neither burn the code nor strand a tenant file.
pub(crate) async fn register(
    State(state): State<AccountsState>,
    ClientIp(ip): ClientIp,
    body: Result<Json<RegisterRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let (Ok(login), Some(auth_key)) = (control::normalise_login(&body.login), decode_auth_key(&body.auth_key)) else {
        return invalid_request();
    };
    if !valid_device(&body.device) {
        return invalid_request();
    }
    // Refused before the code is touched, so a rejected request leaves it usable.
    if let Err(resp) = check_doc(&body.vault) {
        return resp;
    }
    let RegisterRequest { setup_code, vault: doc, device, .. } = body;

    let (control, tenants, pepper, ip) =
        (state.control.clone(), state.tenants.clone(), state.pepper.clone(), ip.to_string());
    let registered = blocking(move || -> Result<_, BoxError> {
        let held = tenants.lock();
        let Some(account_id) = control.claim_setup_code(&login, &setup_code)? else {
            return Ok(Registration::InvalidCode);
        };
        // After a reset the old tenant file must be in trash before a new one is made under the
        // same id. A move still refused creates nothing and gives the code back.
        let moved = match control.trash_pending(&account_id) {
            Ok(None) => Ok(true),
            Ok(Some(entry)) => tenants
                .finish_pending_move_locked(&held, &control, &account_id, &entry)
                .map(|outcome| outcome == MoveOutcome::Moved)
                .map_err(BoxError::from),
            Err(e) => Err(BoxError::from(e)),
        };
        if !matches!(moved, Ok(true)) {
            if let Err(rollback) = control.release_setup_code(&setup_code) {
                tracing::error!("register rollback: cannot release setup code: {rollback}");
            }
            return moved.map(|_| Registration::TryAgain);
        }
        let activated = match create_fresh_tenant(&tenants, &account_id, &doc) {
            Err(e) => Err(BoxError::from(e)),
            Ok(()) => control.activate_account(&pepper, &account_id, &auth_key, &doc, &device, &ip).map_err(|e| {
                // The file is this request's own; it goes before the code is given back, so a
                // registration claiming the code next never finds it.
                if let Err(rollback) = tenants.remove_created(&account_id) {
                    tracing::error!("register rollback: cannot delete tenant file: {rollback}");
                }
                BoxError::from(e)
            }),
        };
        if activated.is_err()
            && let Err(rollback) = control.release_setup_code(&setup_code)
        {
            tracing::error!("register rollback: cannot release setup code: {rollback}");
        }
        activated.map(Registration::Done)
    })
    .await;
    match registered {
        Ok(Registration::Done(session)) => (StatusCode::CREATED, session_body(session)).into_response(),
        Ok(Registration::InvalidCode) => error_response(StatusCode::UNAUTHORIZED, "invalid_setup_code"),
        Ok(Registration::TryAgain) => error_response(StatusCode::SERVICE_UNAVAILABLE, "try_again"),
        Err(resp) => resp,
    }
}

enum Registration {
    Done(NewSession),
    InvalidCode,
    /// The account's old tenant file is still waiting to be moved to trash.
    TryAgain,
}

/// Creates the tenant file of a `pending_setup` account whose setup code was just claimed,
/// with `TenantRegistry::lock` held. A file already there is left over from an attempt that died
/// midway, so it is deleted and made again instead of refusing the account for good.
fn create_fresh_tenant(tenants: &TenantRegistry, account_id: &str, doc: &VaultDoc) -> Result<(), TenantError> {
    if tenants.create(account_id, doc)? == CreateOutcome::Created {
        return Ok(());
    }
    tenants.remove_created(account_id)?;
    match tenants.create(account_id, doc)? {
        CreateOutcome::Created => Ok(()),
        _ => Err(TenantError::Io(std::io::Error::other("a deleted tenant file is back"))),
    }
}

/// Every failure (unknown login, wrong key, account not active) is the same 401 body after the
/// same work. Counters are keyed on login + client network, so failures from elsewhere cannot
/// lock the owner out; the per-login ceiling only slows attempts down.
pub(crate) async fn login(
    State(state): State<AccountsState>,
    ClientIp(ip): ClientIp,
    body: Result<Json<LoginRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let Some(auth_key) = decode_auth_key(&body.auth_key) else { return invalid_request() };
    if !valid_device(&body.device) {
        return invalid_request();
    }
    // A login that cannot exist is answered and counted like any unknown one.
    let login = control::normalise_login(&body.login).unwrap_or_else(|_| body.login.trim().to_ascii_lowercase());
    let net = client_net(ip);

    let control = state.control.clone();
    let gate = blocking(move || -> Result<_, ControlError> {
        let net_key = control.keyed_hash(format!("login\0{login}\0{net}").as_bytes())?;
        let global_key = control.keyed_hash(format!("login-global\0{login}").as_bytes())?;
        let gate = control.login_gate(&net_key, &global_key)?;
        Ok((login, net_key, global_key, gate))
    })
    .await;
    let (login, net_key, global_key) = match gate {
        Ok((.., LoginGate::Locked { retry_after_ms })) => return rate_limited(retry_secs(retry_after_ms)),
        Ok((login, net_key, global_key, LoginGate::Open { slow })) => {
            if slow {
                tokio::time::sleep(SLOW_LOGIN_DELAY).await;
            }
            (login, net_key, global_key)
        }
        Err(resp) => return resp,
    };

    let (control, pepper, device, ip, totp) =
        (state.control.clone(), state.pepper.clone(), body.device, ip.to_string(), body.totp);
    let outcome = blocking(move || {
        let attempt = LoginAttempt {
            login: &login,
            auth_key: &auth_key,
            net_key: &net_key,
            global_key: &global_key,
            device: &device,
            ip: &ip,
            totp: totp.as_deref(),
        };
        control.login(&pepper, &attempt)
    })
    .await;
    match outcome {
        Ok(LoginOutcome::SignedIn(session)) => session_body(session).into_response(),
        Ok(LoginOutcome::Invalid) => error_response(StatusCode::UNAUTHORIZED, "invalid_credentials"),
        Ok(LoginOutcome::Locked { retry_after_ms }) => rate_limited(retry_secs(retry_after_ms)),
        Ok(LoginOutcome::TotpRequired) => error_response(StatusCode::UNAUTHORIZED, "totp_required"),
        Ok(LoginOutcome::InvalidTotp) => error_response(StatusCode::UNAUTHORIZED, "invalid_totp"),
        Err(resp) => resp,
    }
}

/// Counter key for failures on one session, `HMAC(server_secret, "session\0" + token hash)`:
/// the same counter wrong old keys at credential change count on.
fn session_counter_key(control: &Control, token_hash: &[u8; 32]) -> Result<[u8; 32], ControlError> {
    let mut scope = b"session\0".to_vec();
    scope.extend_from_slice(token_hash);
    control.keyed_hash(&scope)
}

fn totp_response(outcome: Result<TotpOutcome, Response>) -> Response {
    match outcome {
        Ok(TotpOutcome::Done) => StatusCode::NO_CONTENT.into_response(),
        Ok(TotpOutcome::InvalidCredentials) => error_response(StatusCode::UNAUTHORIZED, "invalid_credentials"),
        Ok(TotpOutcome::InvalidCode) => error_response(StatusCode::BAD_REQUEST, "invalid_totp"),
        Ok(TotpOutcome::AlreadyOn) => error_response(StatusCode::CONFLICT, "totp_enabled"),
        Ok(TotpOutcome::Locked { retry_after_ms }) => rate_limited(retry_secs(retry_after_ms)),
        Err(resp) => resp,
    }
}

/// Session-authenticated like credential change: failures count on the calling session only,
/// and the per-login lock is not consulted.
pub(crate) async fn totp_enroll(
    State(state): State<AccountsState>,
    Extension(ctx): Extension<AuthCtx>,
    body: Result<Json<TotpEnrollRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let Some(auth_key) = decode_auth_key(&body.auth_key) else { return invalid_request() };
    let (control, pepper) = (state.control.clone(), state.pepper.clone());
    let outcome = blocking(move || -> Result<_, ControlError> {
        let session_key = session_counter_key(&control, &ctx.token_hash)?;
        control.totp_enroll(&pepper, &ctx.account_id, &session_key, &auth_key)
    })
    .await;
    match outcome {
        Ok(TotpEnrollOutcome::Enrolled(enrolment)) => {
            Json(TotpEnrollResponse { otpauth_uri: enrolment.otpauth_uri, secret: enrolment.secret }).into_response()
        }
        Ok(TotpEnrollOutcome::InvalidCredentials) => error_response(StatusCode::UNAUTHORIZED, "invalid_credentials"),
        Ok(TotpEnrollOutcome::AlreadyOn) => error_response(StatusCode::CONFLICT, "totp_enabled"),
        Ok(TotpEnrollOutcome::Locked { retry_after_ms }) => rate_limited(retry_secs(retry_after_ms)),
        Err(resp) => resp,
    }
}

pub(crate) async fn totp_confirm(
    State(state): State<AccountsState>,
    Extension(ctx): Extension<AuthCtx>,
    body: Result<Json<TotpConfirmRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let (control, pepper) = (state.control.clone(), state.pepper.clone());
    totp_response(
        blocking(move || -> Result<_, ControlError> {
            let session_key = session_counter_key(&control, &ctx.token_hash)?;
            control.totp_confirm(&pepper, &ctx.account_id, &session_key, &body.code)
        })
        .await,
    )
}

pub(crate) async fn totp_disable(
    State(state): State<AccountsState>,
    Extension(ctx): Extension<AuthCtx>,
    body: Result<Json<TotpDisableRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let Some(auth_key) = decode_auth_key(&body.auth_key) else { return invalid_request() };
    let (control, pepper) = (state.control.clone(), state.pepper.clone());
    totp_response(
        blocking(move || -> Result<_, ControlError> {
            let session_key = session_counter_key(&control, &ctx.token_hash)?;
            control.totp_disable(&pepper, &ctx.account_id, &session_key, &auth_key, &body.code)
        })
        .await,
    )
}

pub(crate) async fn logout(State(state): State<AccountsState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let control = state.control.clone();
    match blocking(move || control.logout(&ctx.token_hash)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(resp) => resp,
    }
}

pub(crate) async fn change_credentials(
    State(state): State<AccountsState>,
    Extension(ctx): Extension<AuthCtx>,
    body: Result<Json<ChangeCredentialsRequest>, JsonRejection>,
) -> Response {
    let Ok(Json(body)) = body else { return invalid_request() };
    let (Some(old_key), Some(new_key)) = (decode_auth_key(&body.old_auth_key), decode_auth_key(&body.new_auth_key))
    else {
        return invalid_request();
    };
    if let Err(resp) = check_doc(&body.vault) {
        return resp;
    }
    let (control, pepper) = (state.control.clone(), state.pepper.clone());
    let (doc, sign_out_other_devices) = (body.vault, body.sign_out_other_devices);
    let outcome = blocking(move || -> Result<_, ControlError> {
        let mut scope = b"session\0".to_vec();
        scope.extend_from_slice(&ctx.token_hash);
        let session_key = control.keyed_hash(&scope)?;
        let change = CredentialChange {
            account_id: &ctx.account_id,
            token_hash: &ctx.token_hash,
            session_key: &session_key,
            old_auth_key: &old_key,
            new_auth_key: &new_key,
            doc: &doc,
            sign_out_other_devices,
        };
        let outcome = control.change_credentials(&pepper, &change)?;
        Ok((outcome, doc))
    })
    .await;
    match outcome {
        // The stored doc is the one sent, byte for byte.
        Ok((ChangeOutcome::Changed, doc)) => Json(doc).into_response(),
        Ok((ChangeOutcome::InvalidCredentials, _)) => error_response(StatusCode::UNAUTHORIZED, "invalid_credentials"),
        Ok((ChangeOutcome::Locked { retry_after_ms }, _)) => rate_limited(retry_secs(retry_after_ms)),
        Ok((ChangeOutcome::VaultMismatch, _)) => error_response(StatusCode::CONFLICT, "vault_mismatch"),
        Ok((ChangeOutcome::Stale, _)) => error_response(StatusCode::CONFLICT, "stale"),
        Err(resp) => resp,
    }
}

pub(crate) async fn list_devices(State(state): State<AccountsState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let control = state.control.clone();
    match blocking(move || control.devices(&ctx.account_id, &ctx.device_id)).await {
        Ok(devices) => Json(devices).into_response(),
        Err(resp) => resp,
    }
}

/// Another account's device and an unknown id get the same 404: no signal across accounts.
pub(crate) async fn revoke_device(
    State(state): State<AccountsState>,
    Extension(ctx): Extension<AuthCtx>,
    Path(device_id): Path<String>,
) -> Response {
    let control = state.control.clone();
    match blocking(move || control.revoke_device(&ctx.account_id, &device_id)).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => error_response(StatusCode::NOT_FOUND, "not_found"),
        Err(resp) => resp,
    }
}

/// The vault doc comes from the control database, where it changes atomically with the
/// credentials; served exactly as stored (`version` and `mac` included).
pub(crate) async fn get_vault(State(state): State<AccountsState>, Extension(ctx): Extension<AuthCtx>) -> Response {
    let control = state.control.clone();
    match blocking(move || control.vault_doc(&ctx.account_id)).await {
        Ok(Some(doc)) => Json(doc).into_response(),
        Ok(None) => error_response(StatusCode::NOT_FOUND, "no_vault"),
        Err(resp) => resp,
    }
}

/// Resolves `Authorization: Bearer alts_…` to the caller's account and tenant store. Only a
/// definite "no live session" is a 401: clients treat 401 as signed out and drop the session,
/// so a database or tenant-file fault must surface as a 500 instead.
pub(crate) async fn require_session(State(state): State<AccountsState>, mut req: Request, next: Next) -> Response {
    let token_hash = {
        let presented = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .filter(|t| t.starts_with(SESSION_TOKEN_PREFIX));
        let Some(token) = presented else { return unauthorized() };
        hash_token(token)
    };
    let (control, tenants) = (state.control.clone(), state.tenants.clone());
    let found = blocking(move || -> Result<_, BoxError> {
        let Some(info) = control.session(&token_hash)? else { return Ok(None) };
        let store = tenants.get(&info.account_id)?;
        Ok(Some((info, store)))
    })
    .await;
    match found {
        Ok(Some((info, store))) => {
            req.extensions_mut().insert(store);
            req.extensions_mut().insert(AuthCtx { account_id: info.account_id, device_id: info.device_id, token_hash });
            next.run(req).await
        }
        Ok(None) => unauthorized(),
        Err(resp) => resp,
    }
}
