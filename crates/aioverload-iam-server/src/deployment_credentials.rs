//! Per-deployment NATS credentials (ADR-0021): provision, renew, revoke.
//!
//! One binding per launcher-generated `deployment_id` — first-writer-wins,
//! public metadata only (migration 0002: never a seed, a JWT or an API key).
//! Ownership is derived, never caller-asserted: a d1 binding's owner is the
//! verified caller (or the owner a `deployment-provisioner` service names —
//! the NATS-originated composition path, never an org-admin call), a d2
//! binding's owner is always the delegation's delegator and its agent derives
//! only from the `delegation_id`. The exact subject allow lists are computed
//! server-side from the deployment id, the shape and the session coordinate;
//! no caller ever supplies a subject list.
//!
//! Renewal is public because the possession proof authenticates: the current
//! user JWT plus a stable-seed signature over the deployment id and a fresh
//! timestamp, verified against the binding — rate-limited per origin and
//! audited. An expired-but-unrevoked JWT may renew; revocation is the cut.
//! Revocation updates the binding (and the d2 delegation) and pushes the
//! account `revocations` — the transport cut the spike measured at ~13 ms.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use aioverload_iam::audit::{AuditKind, AuditSink};
use aioverload_iam::authorizer::Authenticated;
use aioverload_iam::nats_creds::{NatsScope, UserIdentity, decode_jwt_claims};
use aioverload_iam::principal::Principal;
use aioverload_shared::tracing;
use axum::Json;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error_json;
use crate::state::{AppState, OperatorState, SERVICE_NAME};

/// How long a revocation entry stays in the rebuilt account JWT after the
/// last minted user JWT expired: a margin over clock skew and the server's
/// one-second expiry granularity (ADR-0021 §5 — pruned only after the
/// affected user JWTs have expired, never before).
const PRUNE_MARGIN_SECONDS: i64 = 120;

/// The two deployment shapes (ADR-0019 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// An external containerized agent; the bridge relays to it.
    D1,
    /// The platform's own harness; the bridge relays to the session face.
    D2,
}

impl Shape {
    fn parse(raw: &str) -> Result<Shape, Box<Response>> {
        match raw {
            "d1" => Ok(Shape::D1),
            "d2" => Ok(Shape::D2),
            other => Err(Box::new(error_json(
                StatusCode::BAD_REQUEST,
                format!("the shape must be `d1` or `d2`, not `{other}`"),
            ))),
        }
    }

    fn as_str(&self) -> &'static str {
        match self {
            Shape::D1 => "d1",
            Shape::D2 => "d2",
        }
    }
}

/// A provision request: the launcher-generated deployment id and its
/// coordinates. The owner is derived, never asserted: d1 binds the verified
/// caller (a `deployment-provisioner` service may name the owner it verified
/// out of band); d2 derives owner and agent from the delegation alone.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProvisionRequest {
    /// The launcher-generated deployment id; bound first-writer-wins.
    pub deployment_id: Uuid,
    /// The deployment shape: `d1` or `d2`.
    pub shape: String,
    /// d2 only: the delegation the agent identity derives from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<Uuid>,
    /// d2 only: the harness session coordinate the subjects are computed from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<Uuid>,
    /// d1 service path only: the owner the provisioning service verified.
    /// Must match the delegation's delegator for d2; never an `agent_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_id: Option<Uuid>,
}

/// A minted deployment credential: the secrets travel to the caller exactly
/// once and are never persisted, logged or audited — the hand-written
/// [`Debug`](std::fmt::Debug) redacts them.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct ProvisionResponse {
    /// The bound deployment id.
    pub deployment_id: Uuid,
    /// The stable user nkey public key (the JWT subject across renewals).
    pub user_public_key: String,
    /// The account-signed user JWT.
    pub jwt: String,
    /// The user nkey seed — shown exactly once, held in bridge memory only.
    pub seed: String,
    /// When the user JWT expires.
    pub expires_at: DateTime<Utc>,
    /// d2 only: the agent's API key (`aio_<uuid>_<secret>`) — shown exactly
    /// once; the platform never sees an org-admin call for it (ADR-0021 §3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
}

impl std::fmt::Debug for ProvisionResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionResponse")
            .field("deployment_id", &self.deployment_id)
            .field("user_public_key", &self.user_public_key)
            .field("jwt", &"<redacted>")
            .field("seed", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("api_key", &self.api_key.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// A renewal request: the possession proof. The current user JWT (expired is
/// fine — revocation is the cut) plus the stable-seed signature over
/// [`aioverload_iam::nats_creds::renewal_signing_input`]. The JWT and the
/// signature are bearer material inside the proof window: redacted from
/// [`Debug`](std::fmt::Debug).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct RenewRequest {
    /// The current user JWT of the deployment.
    pub jwt: String,
    /// The caller's unix timestamp; must sit within the accepted skew.
    pub timestamp: i64,
    /// The base64url nkey signature over the domain-separated
    /// `deployment_id` + `timestamp` bytes.
    pub signature: String,
}

impl std::fmt::Debug for RenewRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewRequest")
            .field("jwt", &"<redacted>")
            .field("timestamp", &self.timestamp)
            .field("signature", &"<redacted>")
            .finish()
    }
}

/// A renewed credential: a fresh JWT on the same stable user key. No seed —
/// the holder keeps it. The JWT is redacted from [`Debug`](std::fmt::Debug).
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct RenewResponse {
    /// The fresh account-signed user JWT.
    pub jwt: String,
    /// When the fresh JWT expires.
    pub expires_at: DateTime<Utc>,
    /// The stable user nkey public key — unchanged across renewals.
    pub user_public_key: String,
}

impl std::fmt::Debug for RenewResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewResponse")
            .field("jwt", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("user_public_key", &self.user_public_key)
            .finish()
    }
}

/// The exact subjects of one deployment — the bridge's measured set
/// (ADR-0019 §4): its own command/event subtree, the audit trail, the
/// JetStream API calls the committed bridge makes, and for d2 the harness
/// session leg. Computed server-side; a caller never supplies subjects.
fn deployment_subjects(
    deployment_id: Uuid,
    shape: Shape,
    session_id: Option<Uuid>,
) -> (Vec<String>, Vec<String>) {
    let mut publish = vec![
        format!("bridge.v0.deployment.{deployment_id}.evt.>"),
        "iam.v0.audit.>".to_string(),
        "$JS.API.STREAM.INFO.BRIDGE_CMD".to_string(),
        "$JS.API.STREAM.INFO.BRIDGE_EVT".to_string(),
        "$JS.API.CONSUMER.INFO.BRIDGE_CMD.>".to_string(),
        "$JS.API.CONSUMER.CREATE.BRIDGE_CMD.>".to_string(),
        "$JS.API.CONSUMER.MSG.NEXT.BRIDGE_CMD.>".to_string(),
    ];
    let mut subscribe = vec![
        format!("bridge.v0.deployment.{deployment_id}.cmd.>"),
        "_INBOX.>".to_string(),
    ];
    if shape == Shape::D2
        && let Some(session_id) = session_id
    {
        publish.push(format!("harness.v0.session.{session_id}.cmd.>"));
        subscribe.push(format!("harness.v0.session.{session_id}.evt.>"));
    }
    (publish, subscribe)
}

/// Whether the caller may provision or revoke for owners it names — the
/// least-privilege service path (ADR-0021 refinement), never an org-admin
/// requirement; an org-admin passes as everywhere.
fn provisions_for_others(caller: &Principal) -> bool {
    caller.roles.contains("deployment-provisioner") || caller.roles.contains("org-admin")
}

/// Provisions one deployment credential: binds the deployment id
/// first-writer-wins and returns the minted secrets exactly once.
///
/// The guard proves the caller is signed in; the handler derives the owner —
/// the caller (d1), the owner a `deployment-provisioner` names (the
/// NATS-originated service path), or the delegation's delegator (d2) — and
/// computes the exact subjects server-side. A duplicate deployment id is a
/// conflict: the freshly minted secrets are dropped, never replayed.
#[utoipa::path(
    post,
    path = "/v0/deployment-credentials",
    operation_id = "provision_deployment_credential",
    tag = "deployments",
    request_body = ProvisionRequest,
    responses(
        (status = 201, description = "The binding and the minted credential, shown once", body = ProvisionResponse),
        (status = 400, description = "The shape or the coordinates are invalid"),
        (status = 401, description = "No or invalid bearer token"),
        (status = 403, description = "Not the owner, the delegator or a deployment provisioner"),
        (status = 409, description = "A credential already exists for this deployment id"),
        (status = 503, description = "Operator credentials are not configured on this server"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.deployment_credential.provision",
            "access": "signed_in",
            "resource": {"kind": "DeploymentCredential", "selector": {"from": "caller"}},
            "who": {"roles": ["org-admin", "deployment-provisioner"], "self_resource": true}
        }))
    )
)]
pub async fn provision_deployment_credential(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Json(request): Json<ProvisionRequest>,
) -> Response {
    let Some(operator) = &state.operator else {
        return error_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "operator credentials are not configured on this server",
        );
    };
    let shape = match Shape::parse(&request.shape) {
        Ok(shape) => shape,
        Err(response) => return *response,
    };

    // The owner is derived, never caller-asserted (ADR-0021 §3).
    let privileged = provisions_for_others(&caller);
    let (owner_id, delegation_id, agent_id, session_id) = match shape {
        Shape::D1 => {
            if request.delegation_id.is_some() || request.session_id.is_some() {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "delegation_id and session_id are only meaningful for d2",
                );
            }
            let owner_id = request.owner_id.unwrap_or(caller.id);
            if owner_id != caller.id && !privileged {
                let reason = "only a deployment provisioner provisions for another owner";
                audit_deny(
                    &state,
                    &caller,
                    "iam.deployment_credential.provision",
                    request.deployment_id,
                    reason,
                )
                .await;
                return error_json(StatusCode::FORBIDDEN, reason);
            }
            // A provisioner-named owner must exist: a clean 4xx here instead
            // of the foreign-key violation surfacing as a 500 at insert.
            if owner_id != caller.id {
                match state.store.principal(owner_id).await {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        return error_json(
                            StatusCode::BAD_REQUEST,
                            "the named owner is not a known principal",
                        );
                    }
                    Err(error) => {
                        return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
                    }
                }
            }
            (owner_id, None, None, None)
        }
        Shape::D2 => {
            let Some(delegation_id) = request.delegation_id else {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "a d2 provision requires the delegation_id",
                );
            };
            let Some(session_id) = request.session_id else {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "a d2 provision requires the harness session_id",
                );
            };
            let delegation = match state.store.delegation(delegation_id).await {
                Ok(Some(delegation)) => delegation,
                Ok(None) => {
                    // Uniform with the foreign case: no oracle on which
                    // delegations exist for other principals.
                    let reason = "the delegation is unknown or belongs to another principal";
                    audit_deny(
                        &state,
                        &caller,
                        "iam.deployment_credential.provision",
                        request.deployment_id,
                        reason,
                    )
                    .await;
                    return error_json(StatusCode::FORBIDDEN, reason);
                }
                Err(error) => {
                    return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
                }
            };
            if caller.id != delegation.delegator_id && !privileged {
                let reason = "the delegation is unknown or belongs to another principal";
                audit_deny(
                    &state,
                    &caller,
                    "iam.deployment_credential.provision",
                    request.deployment_id,
                    reason,
                )
                .await;
                return error_json(StatusCode::FORBIDDEN, reason);
            }
            if delegation.revoked_at.is_some() {
                return error_json(StatusCode::FORBIDDEN, "the delegation was revoked");
            }
            if delegation.expires_at <= Utc::now() {
                return error_json(StatusCode::FORBIDDEN, "the delegation expired");
            }
            // The owner is always the delegation's delegator; a caller-named
            // owner may only repeat it, never redirect it.
            if let Some(owner_id) = request.owner_id
                && owner_id != delegation.delegator_id
            {
                return error_json(
                    StatusCode::BAD_REQUEST,
                    "owner_id must be the delegation's delegator (or be omitted)",
                );
            }
            (
                delegation.delegator_id,
                Some(delegation.id),
                Some(delegation.agent_id),
                Some(session_id),
            )
        }
    };

    let (publish, subscribe) = deployment_subjects(request.deployment_id, shape, session_id);
    let scope = NatsScope {
        publish: publish.clone(),
        subscribe: subscribe.clone(),
    };
    let credentials = match operator.custody.mint_deployment_user(
        owner_id,
        UserIdentity::Fresh,
        &scope,
        operator.user_ttl,
    ) {
        Ok(credentials) => credentials,
        Err(error) => {
            tracing::error!(error = %error, "the deployment user JWT could not be minted");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the deployment credential could not be minted",
            );
        }
    };
    let Some(seed) = credentials.user_seed.clone() else {
        // A fresh mint always carries the seed; fail closed if that ever
        // changes rather than handing out an unusable credential.
        tracing::error!("a fresh deployment mint returned no seed");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the deployment credential could not be minted",
        );
    };

    // d2: the agent's API key, created by IAM itself — the ADR-0019
    // transient org-admin provisioning is retired (ADR-0021 §3).
    let mut api_key_plaintext = None;
    let mut api_key_row = None;
    if let Some(agent_id) = agent_id {
        let generated = match aioverload_iam::apikey::generate() {
            Ok(generated) => generated,
            Err(error) => {
                return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
            }
        };
        let secret = match aioverload_iam::apikey::parse(&generated.plaintext) {
            Ok((_, secret)) => secret.to_string(),
            Err(error) => {
                return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
            }
        };
        let hash = match state.hasher.hash(&secret) {
            Ok(hash) => hash,
            Err(error) => {
                return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
            }
        };
        api_key_row = Some((
            generated.id,
            format!("deployment-{}", request.deployment_id),
            hash,
        ));
        api_key_plaintext = Some((agent_id, generated.plaintext));
    }

    let new = crate::db::NewDeploymentCredential {
        deployment_id: request.deployment_id,
        owner_id,
        shape: shape.as_str().to_string(),
        delegation_id,
        agent_id,
        session_id,
        user_public_key: credentials.user_public_key.clone(),
        publish_subjects: publish,
        subscribe_subjects: subscribe,
        expires_at: credentials.expires_at,
        api_key: api_key_row,
    };
    let created = match state.store.create_deployment_credential(&new).await {
        Ok(created) => created,
        Err(error) => {
            return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
        }
    };
    if !created {
        // First-writer-wins: a duplicate is a conflict; the minted secrets
        // are dropped, never replayed.
        audit_deny(
            &state,
            &caller,
            "iam.deployment_credential.provision",
            request.deployment_id,
            "a deployment credential already exists for this deployment id",
        )
        .await;
        return error_json(
            StatusCode::CONFLICT,
            "a deployment credential already exists for this deployment id",
        );
    }

    let mut event = aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
        .for_principal(owner_id)
        .with_action("iam.deployment_credential.provision")
        .with_resource(format!("DeploymentCredential::{}", request.deployment_id))
        .with_reason(format!(
            "{} deployment credential provisioned with server-computed subjects",
            shape.as_str()
        ))
        .with_context("shape", shape.as_str())
        .with_context("actor_id", caller.id.to_string())
        .with_context("user_public_key", credentials.user_public_key.clone());
    if let Some(delegation_id) = delegation_id {
        event = event.with_context("delegation_id", delegation_id.to_string());
    }
    if let Some(agent_id) = agent_id {
        event = event.with_context("agent_id", agent_id.to_string());
    }
    if let Err(error) = state.audit.audit(&event).await {
        tracing::error!(error = %error, "the provision could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the deployment credential could not be recorded",
        );
    }

    (
        StatusCode::CREATED,
        Json(ProvisionResponse {
            deployment_id: request.deployment_id,
            user_public_key: credentials.user_public_key,
            jwt: credentials.user_jwt,
            seed,
            expires_at: credentials.expires_at,
            api_key: api_key_plaintext.map(|(_, plaintext)| plaintext),
        }),
    )
        .into_response()
}

/// Renews one deployment credential by possession proof. Public because the
/// proof authenticates: the current JWT names the binding's stable user key
/// and the seed signature proves possession of it — rate-limited per origin,
/// audited, and bounded by a timestamp skew window. An expired-but-unrevoked
/// JWT may renew (revocation is the cut, ADR-0021 §4); the fresh JWT keeps
/// the same stable user public key and no seed ever travels back.
#[utoipa::path(
    post,
    path = "/v0/deployment-credentials/{id}/renew",
    operation_id = "renew_deployment_credential",
    tag = "deployments",
    params(("id" = Uuid, Path, description = "The deployment id")),
    request_body = RenewRequest,
    responses(
        (status = 200, description = "The fresh JWT on the same stable user key", body = RenewResponse),
        (status = 400, description = "The proof is malformed"),
        (status = 403, description = "The proof does not verify, is stale, or the credential was revoked"),
        (status = 404, description = "No such deployment credential"),
        (status = 429, description = "Too many attempts from this origin"),
        (status = 503, description = "Operator credentials are not configured on this server"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.deployment_credential.renew",
            "access": "public",
            "publicBecause": "the possession proof authenticates: the current user JWT plus a stable-seed signature over the deployment id and a fresh timestamp, verified against the stored binding; requests are rate-limited per origin and every attempt is audited; an expired-but-unrevoked JWT may renew — revocation is the cut (ADR-0021 §4)",
            "resource": {"kind": "DeploymentCredential", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
pub async fn renew_deployment_credential(
    State(state): State<Arc<AppState>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    Path(id): Path<Uuid>,
    Json(request): Json<RenewRequest>,
) -> Response {
    let Some(operator) = &state.operator else {
        return error_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "operator credentials are not configured on this server",
        );
    };
    if !operator.renew_rate.allow(remote.ip()) {
        audit_public_deny(
            &state,
            "iam.deployment_credential.renew",
            id,
            "too many renewal attempts from this origin",
        )
        .await;
        return error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; wait a minute",
        );
    }
    let binding = match state.store.deployment_credential(id).await {
        Ok(Some(binding)) => binding,
        Ok(None) => return error_json(StatusCode::NOT_FOUND, "unknown deployment credential"),
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    if binding.revoked_at.is_some() {
        audit_public_deny(
            &state,
            "iam.deployment_credential.renew",
            id,
            "the deployment credential was revoked",
        )
        .await;
        return error_json(
            StatusCode::FORBIDDEN,
            "the deployment credential was revoked",
        );
    }

    // The JWT names the identity; the seed signature proves possession. The
    // JWT's own signature and expiry are deliberately not checked here — an
    // expired-but-unrevoked JWT may renew (ADR-0021 §4).
    let claims = match decode_jwt_claims(&request.jwt) {
        Ok(claims) => claims,
        Err(_) => {
            return error_json(StatusCode::BAD_REQUEST, "the renewal JWT is malformed");
        }
    };
    let proof_valid = claims["sub"].as_str() == Some(binding.user_public_key.as_str())
        && (Utc::now().timestamp() - request.timestamp).abs() <= operator.renew_max_skew_seconds
        && aioverload_iam::nats_creds::verify_renewal_proof(
            &binding.user_public_key,
            id,
            request.timestamp,
            &request.signature,
        )
        .is_ok();
    if !proof_valid {
        // Uniform: a wrong key, a stale timestamp and a bad signature are
        // the same denial — no oracle on which half failed.
        let reason = "the possession proof is invalid or stale";
        audit_public_deny(&state, "iam.deployment_credential.renew", id, reason).await;
        return error_json(StatusCode::FORBIDDEN, reason);
    }

    let scope = NatsScope {
        publish: binding.publish_subjects.clone(),
        subscribe: binding.subscribe_subjects.clone(),
    };
    let credentials = match operator.custody.mint_deployment_user(
        binding.owner_id,
        UserIdentity::Public(&binding.user_public_key),
        &scope,
        operator.user_ttl,
    ) {
        Ok(credentials) => credentials,
        Err(error) => {
            tracing::error!(error = %error, "the renewal JWT could not be minted");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the deployment credential could not be renewed",
            );
        }
    };
    // The revocation-pruning horizon moves with the fresh JWT; a concurrent
    // revocation fails the renewal honestly.
    match state
        .store
        .touch_deployment_credential_expiry(id, credentials.expires_at)
        .await
    {
        Ok(true) => {}
        Ok(false) => {
            return error_json(
                StatusCode::FORBIDDEN,
                "the deployment credential was revoked",
            );
        }
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }

    let event = aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
        .for_principal(binding.owner_id)
        .with_action("iam.deployment_credential.renew")
        .with_resource(format!("DeploymentCredential::{id}"))
        .with_reason("renewed by possession proof")
        .with_context("user_public_key", binding.user_public_key.clone())
        .with_context("source", remote.to_string());
    if let Err(error) = state.audit.audit(&event).await {
        tracing::error!(error = %error, "the renewal could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the deployment credential could not be renewed",
        );
    }

    (
        StatusCode::OK,
        Json(RenewResponse {
            jwt: credentials.user_jwt,
            expires_at: credentials.expires_at,
            user_public_key: credentials.user_public_key,
        }),
    )
        .into_response()
}

/// Revokes one deployment credential: the binding (and the d2 delegation)
/// first — the guard-level cut — then the account `revocations` push, the
/// transport cut. Idempotent and repairing: re-revoking an already-revoked
/// binding retries the push, so a failed transport cut is repaired by
/// calling revoke again. A push failure is honest: `502`, the binding stays
/// revoked, and the message says exactly what did and did not happen.
///
/// The who-contract is the owner gate (the binding's owner — the d2
/// delegator — or an org admin) plus the `deployment-provisioner` service
/// arm, so the NATS-originated path can clean up what it provisioned.
#[utoipa::path(
    post,
    path = "/v0/deployment-credentials/{id}/revoke",
    operation_id = "revoke_deployment_credential",
    tag = "deployments",
    params(("id" = Uuid, Path, description = "The deployment id")),
    responses(
        (status = 204, description = "The credential, revoked — idempotent: an already-revoked credential answers the same state"),
        (status = 401, description = "No or invalid bearer token"),
        (status = 403, description = "Not the owner, an org admin or a deployment provisioner"),
        (status = 502, description = "Revoked in IAM, but the transport revocation could not be pushed; retry to repair"),
        (status = 503, description = "Operator credentials are not configured on this server"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.deployment_credential.revoke",
            "access": "signed_in",
            "resource": {"kind": "DeploymentCredential", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin", "deployment-provisioner"], "self_resource": false, "owner": true}
        }))
    )
)]
pub async fn revoke_deployment_credential(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    let Some(operator) = &state.operator else {
        return error_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "operator credentials are not configured on this server",
        );
    };
    // The guard's owner gate already proved the caller is the binding's
    // owner (the d2 delegator), an org admin or a deployment provisioner.
    let binding = match state.store.deployment_credential(id).await {
        Ok(Some(binding)) => binding,
        Ok(None) => return error_json(StatusCode::NOT_FOUND, "unknown deployment credential"),
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let revoked_at = match state.store.revoke_deployment_credential(id).await {
        Ok(revoked_at) => revoked_at,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    // d2: the delegation dies with the binding — the chained exchange refuses
    // to renew it from the next call (ADR-0019/ADR-0021).
    if let Some(delegation_id) = binding.delegation_id
        && let Err(error) = state.store.revoke_delegation(delegation_id).await
    {
        return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
    }

    // The transport cut. The push is rebuilt from the binding table, so an
    // idempotent replay repairs a previously failed push.
    let pushed = rebuild_and_push(&state, operator).await;
    let mut event = match (&revoked_at, &pushed) {
        (Some(_), Ok(())) => aioverload_iam::AuditEvent::new(AuditKind::Revoked, SERVICE_NAME)
            .for_principal(binding.owner_id)
            .with_action("iam.deployment_credential.revoke")
            .with_resource(format!("DeploymentCredential::{id}"))
            .with_reason("the deployment credential was revoked"),
        (None, Ok(())) => aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
            .for_principal(binding.owner_id)
            .with_action("iam.deployment_credential.revoke")
            .with_resource(format!("DeploymentCredential::{id}"))
            .with_reason("the deployment credential was already revoked"),
        (_, Err(_)) => aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
            .for_principal(binding.owner_id)
            .with_action("iam.deployment_credential.revoke")
            .with_resource(format!("DeploymentCredential::{id}"))
            .with_reason(
                "the credential is revoked in IAM but the transport revocation could not be pushed",
            ),
    }
    .with_context("actor_id", caller.id.to_string())
    .with_context("user_public_key", binding.user_public_key.clone());
    if let Some(revoked_at) = &revoked_at {
        event = event.with_context("revoked_at", revoked_at.to_rfc3339());
    }
    if let Err(error) = state.audit.audit(&event).await {
        tracing::error!(error = %error, "the revocation could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the deployment credential revocation could not be recorded",
        );
    }
    if let Err(error) = pushed {
        tracing::error!(error = %error, deployment = %id, "the transport revocation could not be pushed");
        return error_json(
            StatusCode::BAD_GATEWAY,
            "the credential is revoked in IAM but the transport revocation could not be pushed; retry the revoke to repair",
        );
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Rebuilds the platform account JWT from the binding table and pushes it,
/// serialized so two concurrent revocations cannot lose one entry between
/// the read and the push. Revocation entries are pruned only after the last
/// minted user JWT of the binding has expired (plus a margin), never before.
async fn rebuild_and_push(
    state: &AppState,
    operator: &OperatorState,
) -> aioverload_shared::SharedResult<()> {
    let _guard = operator.push_lock.lock().await;
    let rows = state.store.deployment_revocations().await?;
    let now = Utc::now();
    let mut revocations = BTreeMap::new();
    for row in rows {
        let Some(revoked_at) = row.revoked_at else {
            continue;
        };
        if row.expires_at + chrono::Duration::seconds(PRUNE_MARGIN_SECONDS) > now {
            revocations.insert(row.user_public_key, revoked_at.timestamp());
        }
    }
    let account_jwt = operator.custody.build_account_jwt(&revocations)?;
    aioverload_iam::operator::push_account_jwt(
        &operator.url,
        &operator.custody,
        &account_jwt,
        operator.push_retries,
        operator.push_retry_delay,
    )
    .await
}

/// Audits a handler-level denial of a signed-in caller. Best effort, like
/// every handler deny.
async fn audit_deny(state: &AppState, caller: &Principal, action: &str, id: Uuid, reason: &str) {
    if let Err(error) = state
        .audit
        .audit(
            &aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action(action)
                .with_resource(format!("DeploymentCredential::{id}"))
                .with_reason(reason),
        )
        .await
    {
        aioverload_shared::tracing::warn!(error = %error, "a handler deny could not be audited");
    }
}

/// Audits a denial on the public renewal door, where no principal exists yet.
async fn audit_public_deny(state: &AppState, action: &str, id: Uuid, reason: &str) {
    if let Err(error) = state
        .audit
        .audit(
            &aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .with_action(action)
                .with_resource(format!("DeploymentCredential::{id}"))
                .with_reason(reason),
        )
        .await
    {
        aioverload_shared::tracing::warn!(error = %error, "a handler deny could not be audited");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET_JWT: &str = "header.secret-claims.secret-signature";
    const SECRET_SEED: &str = "SUASECRETSEEDVALUE";
    const SECRET_KEY: &str = "aio_0192c0de-0000-7000-8000-000000000000_secretpart";
    const SECRET_SIG: &str = "c2VjcmV0LXNpZ25hdHVyZQ";

    #[test]
    fn the_provision_response_debug_redacts_every_secret() {
        let response = ProvisionResponse {
            deployment_id: Uuid::now_v7(),
            user_public_key: "UPUBLICKEY".to_string(),
            jwt: SECRET_JWT.to_string(),
            seed: SECRET_SEED.to_string(),
            expires_at: Utc::now(),
            api_key: Some(SECRET_KEY.to_string()),
        };
        let debug = format!("{response:?}");
        assert!(debug.contains("UPUBLICKEY"), "{debug}");
        assert!(debug.contains("<redacted>"), "{debug}");
        for secret in [SECRET_JWT, SECRET_SEED, SECRET_KEY] {
            assert!(!debug.contains(secret), "the Debug must redact: {debug}");
        }
    }

    #[test]
    fn the_renew_request_debug_redacts_the_proof() {
        let request = RenewRequest {
            jwt: SECRET_JWT.to_string(),
            timestamp: 1_700_000_000,
            signature: SECRET_SIG.to_string(),
        };
        let debug = format!("{request:?}");
        assert!(debug.contains("1700000000"), "{debug}");
        assert!(!debug.contains(SECRET_JWT), "{debug}");
        assert!(!debug.contains(SECRET_SIG), "{debug}");
    }

    #[test]
    fn the_renew_response_debug_redacts_the_jwt() {
        let response = RenewResponse {
            jwt: SECRET_JWT.to_string(),
            expires_at: Utc::now(),
            user_public_key: "UPUBLICKEY".to_string(),
        };
        let debug = format!("{response:?}");
        assert!(debug.contains("UPUBLICKEY"), "{debug}");
        assert!(!debug.contains(SECRET_JWT), "{debug}");
    }
}
