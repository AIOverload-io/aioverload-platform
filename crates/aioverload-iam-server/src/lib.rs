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
pub mod bootstrap;
pub mod db;
pub mod deployment_credentials;
pub mod http;
pub mod openapi;
pub mod outbox;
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

/// Assembles the guard over the state: the contracts parsed from the OpenAPI
/// document, the token authority, the principal source, the authorizer over
/// the hot-reloadable policy store, and the fan-out audit sink. Every route
/// on this router passes the guard; public health and OpenAPI documents are
/// owned by the hosting `aioverload-app`.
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
            Vec::new(),
            crate::state::SERVICE_NAME,
        )
        .attributes(Some(attributes)),
    ))
}

/// The guarded IAM `/v0` API: every route when `read_only` is `false`, or
/// only the public token-exchange door and the read routes when `read_only`
/// is `true` (passive data-protection mode).
///
/// # Errors
///
/// Returns an error when the guard cannot be assembled (contract drift).
pub fn router(state: Arc<AppState>, read_only: bool) -> SharedResult<axum::Router> {
    router_with_extra(state, read_only, axum::Router::new())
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
    read_only: bool,
    extra: axum::Router<Arc<AppState>>,
) -> SharedResult<axum::Router> {
    let guard = build_guard(&state)?;
    let reads = axum::Router::new()
        .route("/v0/tokens/exchange", axum::routing::post(http::exchange))
        .route("/v0/delegations/{id}", get(http::read_delegation))
        .route("/v0/principals", get(admin::list_principals))
        .route("/v0/principals/{id}", get(admin::read_principal))
        .route("/v0/audit", get(admin::query_audit));
    let routes = if read_only {
        reads
    } else {
        reads
            .route(
                "/v0/delegations",
                axum::routing::post(http::create_delegation),
            )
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
            .route(
                "/v0/principals",
                axum::routing::post(admin::create_principal),
            )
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
    };
    let app = routes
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

/// Consumes the platform audit stream (`IAM_AUDIT`, `iam.v0.audit.>`) through
/// a shared durable JetStream consumer and persists every *other* service's
/// audit events — the store behind `GET /v0/audit`. Multiple IAM workers
/// share the durable consumer (competing pull consumers, at-least-once), and
/// `audit_insert.sql`'s `ON CONFLICT (id) DO NOTHING` makes redeliveries
/// idempotent. This service's own events already committed with their
/// `iam_outbox` row, so their echo is acked without a second write. No-op
/// when NATS is not configured.
pub fn spawn_audit_subscriber(
    state: std::sync::Arc<AppState>,
) -> Option<tokio::task::JoinHandle<()>> {
    use futures::StreamExt;

    let Some(publisher) = state.audit.publisher() else {
        aioverload_shared::tracing::info!(
            "no NATS configured; the audit trail persists locally only"
        );
        return None;
    };
    let bus = publisher.bus().clone();
    let store = state.store.clone();
    Some(tokio::spawn(async move {
        if let Err(error) =
            aioverload_events::outbox::ensure_events_stream(&bus, "IAM_AUDIT", &["iam.v0.audit.>"])
                .await
        {
            aioverload_shared::tracing::error!(error = %error, "the IAM_AUDIT stream could not be ensured");
            return;
        }
        let filter = match aioverload_events::subject::SubjectFilter::new("iam.v0.audit.>") {
            Ok(filter) => filter,
            Err(error) => {
                aioverload_shared::tracing::error!(error = %error, "the audit subscription filter is invalid");
                return;
            }
        };
        let stream = match bus.jetstream().get_stream("IAM_AUDIT").await {
            Ok(stream) => stream,
            Err(error) => {
                aioverload_shared::tracing::warn!(error = %error, "the IAM_AUDIT stream could not be opened");
                return;
            }
        };
        let consumer = match stream
            .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
                "iam-audit-writer",
                Some(filter),
            ))
            .await
        {
            Ok(consumer) => consumer,
            Err(error) => {
                aioverload_shared::tracing::warn!(error = %error, "the audit durable consumer failed to start");
                return;
            }
        };
        let mut events = match consumer.messages::<aioverload_iam::AuditEvent>().await {
            Ok(events) => events,
            Err(error) => {
                aioverload_shared::tracing::warn!(error = %error, "the audit pull failed to start");
                return;
            }
        };
        aioverload_shared::tracing::info!(
            "consuming IAM_AUDIT (iam.v0.audit.>) to persist the platform audit trail"
        );
        while let Some(received) = events.next().await {
            match received {
                Ok(message) => {
                    let event = &message.envelope.payload;
                    if event.source == crate::state::SERVICE_NAME {
                        let _ = message.ack().await;
                        continue;
                    }
                    match store.insert_audit(event).await {
                        Ok(()) => {
                            if let Err(error) = message.ack().await {
                                aioverload_shared::tracing::warn!(error = %error, "an audit ack failed; the event will be redelivered idempotently");
                            }
                        }
                        Err(error) => {
                            aioverload_shared::tracing::warn!(
                                error = %error,
                                decision_id = %event.decision_id,
                                "an audit event could not be persisted; it will be redelivered"
                            );
                        }
                    }
                }
                Err(error) => {
                    aioverload_shared::tracing::warn!(error = %error, "an audit message could not be parsed");
                    if let Some(malformed) = error.malformed()
                        && let Err(skip_error) = malformed.skip().await
                    {
                        aioverload_shared::tracing::warn!(error = %skip_error, "skipping a malformed audit message failed");
                    }
                }
            }
        }
    }))
}
