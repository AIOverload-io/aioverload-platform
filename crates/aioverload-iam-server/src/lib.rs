//! The deployable IAM API: token exchange, delegations, NATS credentials,
//! principal, role and API-key administration, the audit query — all behind
//! the guard, deny by default — plus the committed OpenAPI contract and the
//! Cedar policy generator that turns route contracts into the authorization
//! data.
//!
//! The binary is a thin shell around this library: it loads the layered
//! configuration, connects the store, syncs the generated contracts, reloads
//! the policy store and serves the router; the integration tests drive the
//! same router over real HTTP against real Postgres.

pub mod admin;
pub mod db;
pub mod http;
pub mod openapi;
pub mod policy_gen;
pub mod state;

use std::sync::Arc;

use aioverload_iam::guard::{Guard, RouteContract};
use aioverload_shared::SharedResult;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;

use crate::state::AppState;

/// A JSON error response.
pub fn error_json(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(json!({ "error": message.into() }))).into_response()
}

/// The infrastructure routes reachable without an action/resource contract:
/// the OpenAPI document itself. Everything else goes through the guard.
pub fn public_routes() -> Vec<(String, String)> {
    vec![("GET".to_string(), "/openapi.json".to_string())]
}

/// Serves the assembled OpenAPI document.
async fn serve_openapi() -> Response {
    match openapi::api_doc_json() {
        Ok(doc) => (StatusCode::OK, Json(doc)).into_response(),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Assembles the guard over the state: the contracts parsed from the OpenAPI
/// document, the token authority, the principal source, the authorizer over
/// the hot-reloadable policy store, and the fan-out audit sink.
///
/// # Errors
///
/// Returns an error when the route contracts cannot be parsed from the
/// document — a route without a declared contract is a build-time mistake.
pub fn build_guard(state: &AppState) -> SharedResult<Arc<Guard>> {
    let contracts: Vec<RouteContract> = openapi::contracts()?;
    let source: Arc<dyn aioverload_iam::guard::PrincipalSource> = Arc::new(state.store.clone());
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> = state.audit.clone();
    Ok(Arc::new(Guard::new(
        contracts,
        state.tokens.clone(),
        source,
        state.authorizer.clone(),
        audit,
        public_routes(),
        crate::state::SERVICE_NAME,
    )))
}

/// The whole API behind the guard: the nine planned routes plus the public
/// OpenAPI document. A route mounted here without a declared contract is
/// denied by the guard before any handler logic runs.
///
/// # Errors
///
/// Returns an error when the guard cannot be assembled (contract drift).
pub fn router(state: Arc<AppState>) -> SharedResult<axum::Router> {
    let guard = build_guard(&state)?;
    let app = axum::Router::new()
        .route("/v0/tokens/exchange", axum::routing::post(http::exchange))
        .route(
            "/v0/delegations",
            axum::routing::post(http::create_delegation),
        )
        .route(
            "/v0/nats-credentials",
            axum::routing::post(http::mint_nats_credentials),
        )
        .route("/v0/principals", get(admin::list_principals))
        .route(
            "/v0/principals",
            axum::routing::post(admin::create_principal),
        )
        .route("/v0/principals/{id}", get(admin::read_principal))
        .route(
            "/v0/principals/{id}/roles",
            axum::routing::post(admin::assign_roles),
        )
        .route("/v0/api-keys", axum::routing::post(admin::create_api_key))
        .route("/v0/audit", get(admin::query_audit))
        .route("/openapi.json", get(serve_openapi))
        .layer(axum::middleware::from_fn_with_state(
            guard,
            aioverload_iam::guard::guard_middleware,
        ))
        .with_state(state);
    Ok(app)
}

/// Reloads the Cedar policy store from the database. Failed reloads keep the
/// last good snapshot; the caller decides whether that is fatal (boot) or
/// survivable (the interval loop, which logs and waits).
///
/// # Errors
///
/// Returns an error when the schema or a policy cannot be loaded or parsed.
pub async fn reload_policies(state: &AppState) -> SharedResult<()> {
    let (schema, policies) = policy_gen::load_from_store(&state.store).await?;
    state.policies.reload(&schema, &policies)
}
