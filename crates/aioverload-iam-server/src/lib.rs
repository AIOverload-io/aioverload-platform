//! The deployable IAM API: token exchange, delegations, NATS credentials,
//! command proofs, per-deployment credentials (provision, possession renewal,
//! revocation — ADR-0021), principal, role, scope and API-key administration,
//! the audit query — all behind the guard, deny by default — plus the
//! committed OpenAPI contract and the Cedar policy generator that turns route
//! contracts into the authorization data.
//!
//! The binary is a thin shell around this library: it loads the layered
//! configuration, connects the store, syncs the generated contracts, reloads
//! the policy store and serves the router; the integration tests drive the
//! same router over real HTTP against real Postgres.

pub mod admin;
pub mod audit_retention;
pub mod db;
pub mod deployment_credentials;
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
    // This service owns the delegation data, so it resolves Delegation
    // attributes from its own store — the same composition a service owning
    // environments or sessions will use for its kinds.
    let attributes: Arc<dyn aioverload_iam::resource::AttributeResolver> =
        Arc::new(state.store.clone());
    Ok(Arc::new(
        Guard::new(
            contracts,
            state.tokens.clone(),
            source,
            state.authorizer.clone(),
            audit,
            public_routes(),
            crate::state::SERVICE_NAME,
        )
        .attributes(Some(attributes)),
    ))
}

/// The whole API behind the guard: the nineteen planned routes plus the public
/// OpenAPI document. A route mounted here without a declared contract is
/// denied by the guard before any handler logic runs.
///
/// # Errors
///
/// Returns an error when the guard cannot be assembled (contract drift).
pub fn router(state: Arc<AppState>) -> SharedResult<axum::Router> {
    router_with_extra(state, axum::Router::new())
}

/// [`router`] with extra routes grafted in *before* the guard layer — the
/// test seam proving that an undeclared route is denied no matter where it
/// was mounted. Handlers of the extra router take the same state.
///
/// # Errors
///
/// Returns an error when the guard cannot be assembled (contract drift).
pub fn router_with_extra(
    state: Arc<AppState>,
    extra: axum::Router<Arc<AppState>>,
) -> SharedResult<axum::Router> {
    let guard = build_guard(&state)?;
    let app = axum::Router::new()
        .route("/v0/tokens/exchange", axum::routing::post(http::exchange))
        .route(
            "/v0/delegations",
            axum::routing::post(http::create_delegation),
        )
        .route("/v0/delegations/{id}", get(http::read_delegation))
        .route(
            "/v0/delegations/{id}/revoke",
            axum::routing::post(http::revoke_delegation),
        )
        .route(
            "/v0/nats-credentials",
            axum::routing::post(http::mint_nats_credentials),
        )
        .route(
            "/v0/command-proofs",
            axum::routing::post(http::mint_command_proof),
        )
        .route(
            "/v0/deployment-credentials",
            axum::routing::post(deployment_credentials::provision_deployment_credential),
        )
        .route(
            "/v0/deployment-credentials/{id}/renew",
            axum::routing::post(deployment_credentials::renew_deployment_credential),
        )
        .route(
            "/v0/deployment-credentials/{id}/revoke",
            axum::routing::post(deployment_credentials::revoke_deployment_credential),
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
        .route(
            "/v0/principals/{id}/scopes",
            axum::routing::post(admin::assign_scopes),
        )
        .route(
            "/v0/principals/{id}/disable",
            axum::routing::post(admin::disable_principal),
        )
        .route(
            "/v0/principals/{id}/enable",
            axum::routing::post(admin::enable_principal),
        )
        .route("/v0/api-keys", axum::routing::post(admin::create_api_key))
        .route(
            "/v0/api-keys/{id}/revoke",
            axum::routing::post(admin::revoke_api_key),
        )
        .route("/v0/audit", get(admin::query_audit))
        .route("/openapi.json", get(serve_openapi))
        .merge(extra)
        .layer(axum::middleware::from_fn_with_state(
            guard,
            aioverload_iam::guard::guard_middleware,
        ))
        .with_state(state);
    // outside the guard: the span and the request id cover denials too
    Ok(aioverload_shared::http::instrument_requests(app))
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

/// Subscribes to the platform audit subjects (`iam.v0.audit.>`) and persists
/// every *other* service's audit events — the store behind `GET /v0/audit`.
/// This service's own events are already persisted by [`state::ServerAudit`] before
/// they are published, so their bus echo is skipped: no double write, no
/// misleading warn. No-op when NATS is not configured: the trail then
/// persists this service's own decisions only.
pub fn spawn_audit_subscriber(state: std::sync::Arc<AppState>) {
    use futures::StreamExt;

    let Some(publisher) = state.audit.publisher() else {
        aioverload_shared::tracing::info!(
            "no NATS configured; the audit trail persists locally only"
        );
        return;
    };
    let bus = publisher.bus().clone();
    let store = state.store.clone();
    tokio::spawn(async move {
        let filter = match aioverload_events::subject::SubjectFilter::new("iam.v0.audit.>") {
            Ok(filter) => filter,
            Err(error) => {
                aioverload_shared::tracing::error!(error = %error, "the audit subscription filter is invalid");
                return;
            }
        };
        let mut events = match bus.subscribe::<aioverload_iam::AuditEvent>(&filter).await {
            Ok(events) => events,
            Err(error) => {
                aioverload_shared::tracing::warn!(error = %error, "the audit subscription failed to start");
                return;
            }
        };
        aioverload_shared::tracing::info!(
            "subscribed to iam.v0.audit.> to persist the platform audit trail"
        );
        while let Some(received) = events.next().await {
            match received {
                Ok(received) => {
                    let event = received.envelope.payload;
                    // This service persists its own events before publishing
                    // them (the guard fails closed otherwise), so its own
                    // bus echo is already on the trail: skip it instead of
                    // writing it twice. Foreign events — other services'
                    // decisions — are the subscriber's actual work, and the
                    // idempotent insert covers their echoes and redeliveries.
                    if event.source == crate::state::SERVICE_NAME {
                        aioverload_shared::tracing::trace!(
                            decision_id = %event.decision_id,
                            "skipping this service's own audit echo"
                        );
                        continue;
                    }
                    match store.insert_audit(&event).await {
                        Ok(()) => {}
                        Err(error) => {
                            aioverload_shared::tracing::warn!(
                                error = %error,
                                decision_id = %event.decision_id,
                                "an audit event could not be persisted"
                            );
                        }
                    }
                }
                Err(error) => {
                    aioverload_shared::tracing::warn!(error = %error, "an audit event could not be parsed");
                }
            }
        }
    });
}
