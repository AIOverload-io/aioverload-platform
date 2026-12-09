//! The github trigger's ingress handler (ADR-0022 §3, §4): the vendor half
//! of the public webhook boundary. `POST /webhooks/github` sits outside the
//! IAM guard (GitHub holds no PASETO); the neutral HMAC verification runs
//! before anything else. Exactly one trigger: the `issues` webhook event,
//! action `labeled`, with `payload.label.name == config.triage_label`, on a
//! configured installation — everything else is ignored. There is no second
//! trigger: a human applies the triage label, which bounds volume, makes
//! every run auditable to a deliberate act, and gives a re-drive path
//! (re-label = new delivery = new Job).
//!
//! Responses (the neutral vocabulary): `ping` → 200; filtered-out → 202;
//! started → 202; start failure → 502. GitHub does **not** automatically
//! redeliver after a 502/timeout — it marks the delivery failed; re-delivery
//! is manual (UI/API) or a new label = a new Job.
//!
//! `POST /webhooks/github/verify` is the API gateway's forwardAuth target
//! (ADR-0032 §4): the same HMAC verification over the same raw body, 200 or
//! 401, and nothing else — no ledger, no command, no external call. It stays
//! internal: the gateway routes only the exact `POST /webhooks/github`
//! publicly, and the webhook route re-verifies behind the gateway
//! (defense-in-depth).

use std::sync::Arc;

use aioverload_shared::tracing;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::Value;

use crate::ingress::{self, IngressStatus};
use crate::start::{StartClient, StartRequest};
use crate::store::ConnectorStore;
use crate::{ids, start};

/// Everything the ingress needs.
pub struct TriggerState {
    /// The delivery ledger.
    pub store: ConnectorStore,
    /// The idempotent start client.
    pub start: StartClient,
    /// The connector configuration.
    pub config: Arc<crate::github::config::GithubConnectorConfig>,
}

/// The ingress router: the public webhook route, the gateway's internal
/// verification endpoint and the health probe.
pub fn router(state: Arc<TriggerState>) -> axum::Router {
    axum::Router::new()
        .route("/webhooks/github", post(webhook))
        .route("/webhooks/github/verify", post(verify))
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::extract::DefaultBodyLimit::max(ingress::BODY_LIMIT))
        .with_state(state)
}

/// The configured webhook secret, or empty when unset — verification fails
/// closed either way.
fn webhook_secret(state: &TriggerState) -> &str {
    state
        .config
        .github
        .webhook_secret
        .as_ref()
        .map(|secret| secret.expose())
        .unwrap_or_default()
}

/// The gateway's forwardAuth target (ADR-0032 §4): verifies the raw-body
/// HMAC exactly like the webhook route — same primitive, same secret, same
/// body cap — and answers 200 or 401. The gateway never routes it publicly
/// (the webhook router forwards only the exact `POST /webhooks/github`).
/// No ledger write, no command, no external call, no delivery logging: the
/// real webhook route re-verifies behind it, so a probe here proves nothing
/// about acceptance.
async fn verify(
    State(state): State<Arc<TriggerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let signature = headers
        .get("x-hub-signature-256")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if ingress::verify_hmac_sha256(webhook_secret(&state), &body, signature) {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    }
}

/// One webhook delivery. The HMAC runs before anything else; the ledger is
/// audit and fast path, never a gate.
async fn webhook(
    State(state): State<Arc<TriggerState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let delivery_id = headers
        .get("x-github-delivery")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let event = headers
        .get("x-github-event")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .to_string();
    // the HMAC is the authentication and runs before anything else
    let signature = headers
        .get("x-hub-signature-256")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !ingress::verify_hmac_sha256(webhook_secret(&state), &body, signature) {
        // the warning never carries the body
        tracing::warn!(%delivery_id, %event, "a webhook delivery failed the HMAC verification");
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if delivery_id.is_empty() {
        return (StatusCode::BAD_REQUEST, "missing X-GitHub-Delivery").into_response();
    }
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(payload) => payload,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "the delivery body is not JSON").into_response();
        }
    };
    if event == "ping" {
        return StatusCode::OK.into_response();
    }

    let installation_id = payload["installation"]["id"].as_u64();
    let repository_id = payload["repository"]["id"].as_u64();
    let repository = payload["repository"]["full_name"].as_str();
    let action = payload["action"].as_str();
    // the ledger records every verified delivery; a write failure is logged
    // and never gates the flow
    if let Err(error) = state
        .store
        .record_delivery(
            &delivery_id,
            &event,
            action,
            installation_id,
            repository_id,
            repository,
        )
        .await
    {
        tracing::warn!(error = %error, %delivery_id, "the delivery ledger write failed; the flow carries on");
    }

    // the one trigger: issues.labeled with the configured triage label, on a
    // configured installation — everything else is ignored
    let triage_label = &state.config.github.triage_label;
    let labelled = action == Some("labeled")
        && payload["label"]["name"].as_str() == Some(triage_label.as_str());
    let installation_configured = installation_id.is_some_and(|id| {
        state
            .config
            .github
            .installation_ids()
            .unwrap_or_default()
            .contains(&id)
    });
    if event != "issues" || !labelled || !installation_configured {
        if let Err(error) = state
            .store
            .mark_delivery(&delivery_id, "ignored", None, None, None)
            .await
        {
            tracing::warn!(error = %error, %delivery_id, "the delivery ledger mark failed");
        }
        return StatusCode::from_u16(IngressStatus::Ignored.code())
            .unwrap_or(StatusCode::ACCEPTED)
            .into_response();
    }

    // the fast path: only a terminal started/ignored row short-circuits; an
    // absent, pending or failed row — or a read failure — always re-drives
    // the idempotent start
    match state.store.delivery(&delivery_id).await {
        Ok(Some(row)) if row.status == "started" || row.status == "ignored" => {
            return StatusCode::OK.into_response();
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(error = %error, %delivery_id, "the delivery ledger read failed; re-driving the idempotent start");
        }
    }

    let request = match build_start(&state, &delivery_id, &payload) {
        Ok(request) => request,
        Err(error) => {
            tracing::warn!(error = %error, %delivery_id, "the delivery payload is incomplete");
            return (
                StatusCode::BAD_REQUEST,
                "the delivery payload is incomplete",
            )
                .into_response();
        }
    };
    let job_id = request.job_id;
    match state.start.start(&request).await {
        Ok(execution_id) => {
            if let Err(error) = state
                .store
                .mark_delivery(
                    &delivery_id,
                    "started",
                    Some(&execution_id.to_string()),
                    Some(job_id),
                    None,
                )
                .await
            {
                // a write failure after a successful start never changes the 202
                tracing::warn!(error = %error, %delivery_id, "the delivery ledger mark failed after the start");
            }
            StatusCode::from_u16(IngressStatus::Started.code())
                .unwrap_or(StatusCode::ACCEPTED)
                .into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, %delivery_id, "the workflow start failed; GitHub marks the delivery failed (no automatic redelivery)");
            if let Err(mark_error) = state
                .store
                .mark_delivery(&delivery_id, "failed", None, None, Some(&error.to_string()))
                .await
            {
                tracing::warn!(error = %mark_error, %delivery_id, "the delivery ledger mark failed");
            }
            (StatusCode::BAD_GATEWAY, "the workflow start failed").into_response()
        }
    }
}

/// Builds the start request of one `issues.labeled` delivery: deterministic
/// WorkItem/Job ids, the issue coordinates as the execution input.
fn build_start(
    state: &Arc<TriggerState>,
    delivery_id: &str,
    payload: &Value,
) -> Result<StartRequest, String> {
    let installation_id = payload["installation"]["id"]
        .as_u64()
        .ok_or("the delivery carries no installation id")?;
    let repository_id = payload["repository"]["id"]
        .as_u64()
        .ok_or("the delivery carries no repository id")?;
    let issue_number = payload["issue"]["number"]
        .as_u64()
        .ok_or("the delivery carries no issue number")?;
    Ok(StartRequest {
        name: state.config.workflow.name.clone(),
        version: state.config.workflow.version,
        delivery_id: delivery_id.to_string(),
        input: serde_json::json!({
            "installation_id": installation_id,
            "repository": payload["repository"]["full_name"],
            "repository_id": repository_id,
            "issue_number": issue_number,
            "issue_title": payload["issue"]["title"],
            "issue_body": payload["issue"]["body"],
            "issue_url": payload["issue"]["html_url"],
            "label": payload["label"]["name"],
            "delivery_id": delivery_id,
        }),
        job_id: ids::job_id(delivery_id),
        correlation_id: ids::workitem_id(installation_id, repository_id, issue_number),
        causation_id: ids::job_id(delivery_id),
    })
}

/// The start bound, re-exported for the binary's documentation.
pub const START_BOUND: std::time::Duration = start::START_BOUND;
