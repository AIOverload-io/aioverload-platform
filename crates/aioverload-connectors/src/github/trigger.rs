//! The github trigger's ingress handler (ADR-0022 §4, ADR-0035 §6,
//! ADR-0036): the vendor half of the public webhook boundary. `POST
//! /webhooks/github` sits outside the IAM guard (GitHub holds no PASETO);
//! the neutral HMAC verification runs before anything else. Exactly one
//! trigger family remains — the import family (ADR-0035 §6):
//! `issues.opened` / `edited` / `closed` / `reopened`, on a configured
//! installation, resolved against the operator catalog by exact
//! owner_repo/installation match — an unknown repository is a deterministic
//! durable `failed` + 202 (no command), a known repository without
//! `import_issues` is an ignored 202, and an opted-in one drives the
//! guarded workitems import command after its bounded JetStream PublishAck.
//! Every other delivery — `labeled`, `unlabeled`, every other action and
//! every other event — is ignored 202 like any filtered delivery: the
//! legacy `issues.labeled[triage_label]` workflow-starting trigger is
//! removed (ADR-0036), so a label-only change drifts the imported labels
//! until the next family event — documented, accepted.
//!
//! Responses (the neutral vocabulary): `ping` → 200; filtered-out → 202;
//! durably accepted → 202; a terminally ledgered redelivery → 200; a
//! publish failure → 502. GitHub does **not** automatically redeliver
//! after a 502/timeout — it marks the delivery failed; re-delivery is
//! manual (UI/API) or a new family event.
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
use axum::routing::post;
use serde_json::Value;

use crate::ids;
use crate::import::{ImportClient, ImportRequest};
use crate::ingress::{self, IngressStatus};
use crate::store::ConnectorStore;

/// Everything the ingress needs.
pub struct TriggerState {
    /// The delivery ledger.
    pub store: ConnectorStore,
    /// The durable import client (ADR-0035 §6).
    pub import: ImportClient,
    /// The connector configuration.
    pub config: Arc<crate::github::config::GithubConnectorConfig>,
}

/// The webhook ingress router: `POST /webhooks/github` and the gateway's
/// internal `POST /webhooks/github/verify` when `read_only` is `false`; only
/// the side-effect-free HMAC verification endpoint when `read_only` is
/// `true` (passive data-protection mode). The health probe belongs to the
/// hosting `aioverload-app`.
pub fn router(state: Arc<TriggerState>, read_only: bool) -> axum::Router {
    let routes = if read_only {
        axum::Router::new().route("/webhooks/github/verify", post(verify))
    } else {
        axum::Router::new()
            .route("/webhooks/github", post(webhook))
            .route("/webhooks/github/verify", post(verify))
    };
    let app = routes
        .layer(axum::extract::DefaultBodyLimit::max(ingress::BODY_LIMIT))
        .with_state(state);
    // the ingress is the vendor boundary: no IAM guard, but the request id and
    // the span still cover every delivery, rejected or not
    aioverload_shared::http::instrument_requests(app)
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

    // the one trigger family (ADR-0035 §6, ADR-0036): issues.opened/edited/
    // closed/reopened on a configured installation — every other delivery
    // is ignored
    let installation_configured = installation_id.is_some_and(|id| {
        state
            .config
            .github
            .installation_ids()
            .unwrap_or_default()
            .contains(&id)
    });
    if crate::github::import::is_import_action(&event, action) && installation_configured {
        return handle_import(
            &state,
            &delivery_id,
            &payload,
            installation_id.expect("the installation is configured"),
            repository,
        )
        .await;
    }

    // everything outside the import family — labeled, unlabeled, every
    // other action and every other event — is ignored (ADR-0036 §4)
    if let Err(error) = state
        .store
        .mark_delivery(&delivery_id, "ignored", None, None, None)
        .await
    {
        tracing::warn!(error = %error, %delivery_id, "the delivery ledger mark failed");
    }
    StatusCode::from_u16(IngressStatus::Ignored.code())
        .unwrap_or(StatusCode::ACCEPTED)
        .into_response()
}

/// One import-family delivery (ADR-0035 §6): the catalog resolves the
/// repository by exact owner_repo + installation; an unknown repository is
/// a deterministic durable `failed` + 202 (no command — and the 202 is
/// never sent unless the failure is durably recorded), a known repository
/// without `import_issues` is an ignored 202, and an opted-in one maps the
/// issue and publishes the guarded import command. The 202 of the opted-in
/// path answers the JetStream PublishAck ONLY — "durably accepted", never
/// "imported": the business outcome is the workitems service's journaled
/// record, never awaited here.
async fn handle_import(
    state: &Arc<TriggerState>,
    delivery_id: &str,
    payload: &Value,
    installation_id: u64,
    repository: Option<&str>,
) -> Response {
    let accepted =
        StatusCode::from_u16(IngressStatus::Accepted.code()).unwrap_or(StatusCode::ACCEPTED);
    let matched = repository.and_then(|full_name| {
        state
            .config
            .github
            .catalog_entry(installation_id, full_name)
    });
    let Some((key, entry)) = matched else {
        // an uncatalogued repository on an import action: the deterministic
        // durable failure — and the 202 must not be sent unless the failure
        // is actually recorded; a ledger-write failure is a retryable 502,
        // never an unaudited false success
        let reason = "the delivery's repository is not in the connector catalog";
        if let Err(error) = state
            .store
            .mark_delivery(delivery_id, "failed", None, None, Some(reason))
            .await
        {
            tracing::warn!(error = %error, %delivery_id, "the uncatalogued delivery's failure could not be recorded");
            return (
                StatusCode::BAD_GATEWAY,
                "the delivery failure could not be recorded",
            )
                .into_response();
        }
        return accepted.into_response();
    };
    if !entry.import_issues {
        // a known repository that does not import: ignored, exactly like
        // every filtered-out delivery — a ledger write failure is logged
        // and never gates the flow
        if let Err(error) = state
            .store
            .mark_delivery(delivery_id, "ignored", None, None, None)
            .await
        {
            tracing::warn!(error = %error, %delivery_id, "the delivery ledger mark failed");
        }
        return accepted.into_response();
    }

    // the fast path: only a terminal ignored/accepted row short-circuits;
    // an absent, pending or failed row — or a read failure — always
    // re-drives the idempotent publish
    match state.store.delivery(delivery_id).await {
        Ok(Some(row)) if row.status == "ignored" || row.status == "accepted" => {
            return StatusCode::OK.into_response();
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(error = %error, %delivery_id, "the delivery ledger read failed; re-driving the idempotent import");
        }
    }

    let action = payload["action"].as_str().unwrap_or_default();
    let upsert = match crate::github::import::build_upsert(key, action, payload) {
        Ok(upsert) => upsert,
        Err(error) => {
            tracing::warn!(error = %error, %delivery_id, "the delivery payload is incomplete");
            return (
                StatusCode::BAD_REQUEST,
                "the delivery payload is incomplete",
            )
                .into_response();
        }
    };
    let external_id = upsert["external_id"]
        .as_str()
        .expect("the mapping validated the external id");
    let request = ImportRequest {
        delivery_id: delivery_id.to_string(),
        item_id: ids::external_item_id(crate::github::import::PROVIDER, key, external_id),
        payload: upsert,
    };
    match state.import.publish(&request).await {
        Ok(()) => {
            // durably accepted: the ledger records `accepted` — a terminal
            // fast-path vocabulary that means the PublishAck arrived, never
            // that the issue was imported. A write failure after the ack is
            // logged and never changes the 202 (the ADR-0022 §5 rule): the
            // command is durable, and a redelivery re-publishes the SAME
            // envelope — the workitems journal replays it, never duplicates
            if let Err(error) = state
                .store
                .mark_delivery(delivery_id, "accepted", None, None, None)
                .await
            {
                tracing::warn!(error = %error, %delivery_id, "the delivery ledger mark failed after the durable accept");
            }
            accepted.into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, %delivery_id, "the import publish failed; GitHub marks the delivery failed (no automatic redelivery)");
            if let Err(mark_error) = state
                .store
                .mark_delivery(delivery_id, "failed", None, None, Some(&error.to_string()))
                .await
            {
                tracing::warn!(error = %mark_error, %delivery_id, "the delivery ledger mark failed");
            }
            (StatusCode::BAD_GATEWAY, "the import publish failed").into_response()
        }
    }
}
