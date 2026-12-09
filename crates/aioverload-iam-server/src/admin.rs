//! Principal, role, scope and API-key management for org admins, and the
//! audit query — every route through the IAM guard, every change audited.
//!
//! Role and scope grants and revocations are data: the generated policies
//! read `principal.roles` fresh from the store on every request, and every
//! freshness path reads scopes per request — so a revocation takes effect
//! at the very next decision. A scope revocation additionally narrows every
//! delegation the principal minted: a delegation's effective scopes are
//! its grants intersected with the delegator's current scopes (F3).

use std::sync::Arc;

use aioverload_iam::audit::{AuditKind, AuditSink};
use aioverload_iam::authorizer::Authenticated;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::db::DelegationSummaryRow;
use crate::error_json;
use crate::state::{AppState, SERVICE_NAME};

/// A principal summary, as listings show it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PrincipalSummary {
    /// The principal id.
    pub id: Uuid,
    /// The kind: `human`, `machine` or `agent`.
    pub kind: String,
    /// The unique name.
    pub name: String,
    /// Whether disabled: disabled principals are denied everywhere.
    pub disabled: bool,
    /// When the principal was created.
    pub created_at: DateTime<Utc>,
}

/// A principal creation request.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreatePrincipalRequest {
    /// The kind to create.
    pub kind: String,
    /// The unique name.
    pub name: String,
    /// The local password (humans only; hashed with argon2id).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Roles to grant immediately.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Scopes to grant immediately.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Whether to create the principal disabled.
    #[serde(default)]
    pub disabled: bool,
}

/// One delegation concerning a principal, as principal reads show it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DelegationSummary {
    /// The delegation id.
    pub id: Uuid,
    /// The agent the delegation was minted for.
    pub agent_id: Uuid,
    /// The delegator.
    pub delegator_id: Uuid,
    /// The delegated scopes.
    pub scopes: Vec<String>,
    /// When it was issued.
    pub issued_at: DateTime<Utc>,
    /// When it expires.
    pub expires_at: DateTime<Utc>,
    /// When it was revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// A principal with its roles, scopes and delegations.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PrincipalDetail {
    /// The principal id.
    pub id: Uuid,
    /// The kind.
    pub kind: String,
    /// The unique name.
    pub name: String,
    /// Whether disabled.
    pub disabled: bool,
    /// The roles held, fresh from the store.
    pub roles: Vec<String>,
    /// The scopes held (agents: their active delegation's scopes).
    pub scopes: Vec<String>,
    /// The delegations that concern this principal.
    pub delegations: Vec<DelegationSummary>,
}

/// A role grant/revoke request.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SetRolesRequest {
    /// Roles to grant; unknown roles are rejected.
    #[serde(default)]
    pub grant: Vec<String>,
    /// Roles to revoke.
    #[serde(default)]
    pub revoke: Vec<String>,
}

/// The roles a principal holds after a change.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RolesResponse {
    /// The principal.
    pub principal_id: Uuid,
    /// The roles held now.
    pub roles: Vec<String>,
}

/// A scope grant/revoke request.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SetScopesRequest {
    /// Scopes to grant; unknown scopes are rejected.
    #[serde(default)]
    pub grant: Vec<String>,
    /// Scopes to revoke; revoking a scope the principal does not hold is a
    /// replay no-op.
    #[serde(default)]
    pub revoke: Vec<String>,
}

/// The scopes a principal holds after a change.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScopesResponse {
    /// The principal.
    pub principal_id: Uuid,
    /// The scopes held now.
    pub scopes: Vec<String>,
}

/// An API key creation request.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateApiKeyRequest {
    /// The principal the key belongs to.
    pub principal_id: Uuid,
    /// A name for the key.
    pub name: String,
}

/// A freshly minted API key: the plaintext is shown exactly once; only the
/// argon2id hash is stored.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyResponse {
    /// The key id.
    pub id: Uuid,
    /// The principal the key belongs to.
    pub principal_id: Uuid,
    /// The key name.
    pub name: String,
    /// The plaintext key — write it down now, it will never be shown again.
    pub plaintext: String,
}

/// The state of an API key as the revoke route surfaces it: metadata and
/// the revocation state — never the stored hash, never a plaintext (the
/// plaintext exists exactly once, at creation).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApiKeyState {
    /// The key id.
    pub id: Uuid,
    /// The principal the key belongs to.
    pub principal_id: Uuid,
    /// The key name.
    pub name: String,
    /// When the key was created.
    pub created_at: DateTime<Utc>,
    /// When the key was last used successfully.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
    /// Whether the key was revoked — the exchange denies a revoked key.
    pub revoked: bool,
    /// When the key was revoked, when it was.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// The lifecycle state of a principal, as the disable/enable routes answer
/// it: the identity and its disabled flag — the one bit every freshness
/// path (the exchange, the guard, every service's principal self-read)
/// reads per request.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PrincipalLifecycleResponse {
    /// The principal id.
    pub id: Uuid,
    /// The kind: `human`, `machine` or `agent`.
    pub kind: String,
    /// The unique name.
    pub name: String,
    /// Whether disabled: disabled principals are denied everywhere.
    pub disabled: bool,
}

impl From<crate::db::PrincipalRow> for PrincipalLifecycleResponse {
    fn from(row: crate::db::PrincipalRow) -> Self {
        PrincipalLifecycleResponse {
            id: row.id,
            kind: row.kind,
            name: row.name,
            disabled: row.disabled,
        }
    }
}

/// The audit query parameters.
#[derive(Debug, Clone, Deserialize, utoipa::IntoParams)]
pub struct AuditQuery {
    /// Filter by kind: `allow`, `deny`, `delegated` or `revoked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Filter by principal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<Uuid>,
    /// Filter by action, e.g. `iam.principal.list`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Only events that occurred at or after this RFC 3339 timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<DateTime<Utc>>,
    /// Page size (default 50, maximum 500).
    #[serde(default)]
    pub limit: Option<i64>,
    /// Page offset.
    #[serde(default)]
    pub offset: Option<i64>,
}

/// One audit event, as the query returns it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditEntry {
    /// The audit id (the decision id).
    pub id: Uuid,
    /// When it occurred.
    pub occurred_at: DateTime<Utc>,
    /// The kind: `allow`, `deny`, `delegated` or `revoked`.
    pub kind: String,
    /// The action.
    pub action: String,
    /// The resource, as `Type::id`.
    pub resource: String,
    /// The principal, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<Uuid>,
    /// The reason, when recorded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The emitting source.
    pub source: String,
    /// The context (actor, origin, method, path, ...).
    pub context: serde_json::Value,
}

/// One page of the audit trail.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditPage {
    /// The events, newest first.
    pub entries: Vec<AuditEntry>,
}

/// Lists the principals known to the platform.
#[utoipa::path(
    get,
    path = "/v0/principals",
    operation_id = "list_principals",
    tag = "admin",
    responses(
        (status = 200, description = "Humans, machines and agents", body = [PrincipalSummary]),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.principal.list",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "literal", "id": "all"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn list_principals(State(state): State<Arc<AppState>>) -> Response {
    match state.store.principals().await {
        Ok(rows) => (
            StatusCode::OK,
            Json(
                rows.into_iter()
                    .map(|row| PrincipalSummary {
                        id: row.id,
                        kind: row.kind,
                        name: row.name,
                        disabled: row.disabled,
                        created_at: row.created_at,
                    })
                    .collect::<Vec<_>>(),
            ),
        )
            .into_response(),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Creates a human, machine or agent principal.
#[utoipa::path(
    post,
    path = "/v0/principals",
    operation_id = "create_principal",
    tag = "admin",
    request_body = CreatePrincipalRequest,
    responses(
        (status = 201, description = "The created principal", body = PrincipalDetail),
        (status = 400, description = "Invalid kind, name, roles or scopes"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.principal.create",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "literal", "id": "new"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn create_principal(
    State(state): State<Arc<AppState>>,
    Authenticated(actor): Authenticated,
    Json(request): Json<CreatePrincipalRequest>,
) -> Response {
    if !matches!(request.kind.as_str(), "human" | "machine" | "agent") {
        return error_json(
            StatusCode::BAD_REQUEST,
            "the kind must be human, machine or agent",
        );
    }
    let password_hash = match &request.password {
        Some(password) if !password.is_empty() => match state.hasher.hash(password) {
            Ok(hash) => Some(hash),
            Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        },
        _ => {
            if request.kind == "human" {
                return error_json(StatusCode::BAD_REQUEST, "humans need a password");
            }
            None
        }
    };

    let id = Uuid::now_v7();
    if let Err(error) = state
        .store
        .create_principal(
            id,
            &request.kind,
            &request.name,
            request.disabled,
            password_hash.as_deref(),
            None,
        )
        .await
    {
        return error_json(StatusCode::BAD_REQUEST, error.to_string());
    }
    if let Err(error) = state.store.grant_roles(id, &request.roles).await {
        return error_json(StatusCode::BAD_REQUEST, error.to_string());
    }
    if let Err(error) = state.store.grant_scopes(id, &request.scopes).await {
        return error_json(StatusCode::BAD_REQUEST, error.to_string());
    }
    // Every issuance is audited — the creation names what was granted: the
    // initial roles and scopes, so the trail answers who got what from whom.
    let audit = state
        .audit
        .audit(
            &aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
                .for_principal(id)
                .with_action("iam.principal.create")
                .with_resource(format!("Principal::{id}"))
                .with_reason(format!(
                    "{} principal `{}` created with roles [{}] and scopes [{}]",
                    request.kind,
                    request.name,
                    request.roles.join(", "),
                    request.scopes.join(", ")
                ))
                .with_context("kind", request.kind.clone())
                .with_context("roles", request.roles.join(", "))
                .with_context("scopes", request.scopes.join(", "))
                .with_context("actor_id", actor.id.to_string()),
        )
        .await;
    if let Err(error) = audit {
        tracing::error!(error = %error, "the principal creation could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the principal creation could not be recorded",
        );
    }
    match principal_detail(&state, id).await {
        Ok(detail) => (StatusCode::CREATED, Json(detail)).into_response(),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Reads one principal with its roles and delegations.
#[utoipa::path(
    get,
    path = "/v0/principals/{id}",
    operation_id = "read_principal",
    tag = "admin",
    params(("id" = Uuid, Path, description = "The principal id")),
    responses(
        (status = 200, description = "The principal, its roles and delegations", body = PrincipalDetail),
        (status = 404, description = "Unknown principal"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.principal.read",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": true}
        }))
    )
)]
pub async fn read_principal(State(state): State<Arc<AppState>>, Path(id): Path<Uuid>) -> Response {
    match principal_detail(&state, id).await {
        Ok(Some(detail)) => (StatusCode::OK, Json(detail)).into_response(),
        Ok(None) => error_json(StatusCode::NOT_FOUND, "unknown principal"),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Grants or revokes roles for a principal; the next decision already sees
/// the change.
///
/// The revocation half rides the same last-admin guard as the disable path:
/// revoking `org-admin` from the last enabled org-admin would lock the
/// organization out, so the fresh target state, the enabled-org-admin count
/// and the delete run inside the store's advisory-lock critical section
/// (shared with the disable, one serialized decision per cut) and the
/// refusal answers `409`, audited as a deny naming the rule. When both a
/// grant and a refused revocation are supplied, the grant has already
/// committed and is audited — no requested role is silently lost, and the
/// admin count never moves. A revocation of a role the principal does not
/// hold stays an idempotent no-op success.
#[utoipa::path(
    post,
    path = "/v0/principals/{id}/roles",
    operation_id = "assign_roles",
    tag = "admin",
    params(("id" = Uuid, Path, description = "The principal id")),
    request_body = SetRolesRequest,
    responses(
        (status = 200, description = "The roles held after the change", body = RolesResponse),
        (status = 400, description = "Unknown role"),
        (status = 404, description = "Unknown principal"),
        (status = 409, description = "Refused: the revocation would strip org-admin from the last enabled org-admin"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.role.assign",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn assign_roles(
    State(state): State<Arc<AppState>>,
    Authenticated(actor): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<SetRolesRequest>,
) -> Response {
    if state.store.principal(id).await.ok().flatten().is_none() {
        return error_json(StatusCode::NOT_FOUND, "unknown principal");
    }
    if let Err(error) = state.store.grant_roles(id, &request.grant).await {
        return error_json(StatusCode::BAD_REQUEST, error.to_string());
    }
    if !request.grant.is_empty() {
        // The grant is an issuance: the audit event records the granted
        // roles — who received which roles from whom.
        let audit = state
            .audit
            .audit(
                &aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
                    .for_principal(id)
                    .with_action("iam.role.assign")
                    .with_resource(format!("Principal::{id}"))
                    .with_reason(format!("roles granted: [{}]", request.grant.join(", ")))
                    .with_context("roles", request.grant.join(", "))
                    .with_context("actor_id", actor.id.to_string()),
            )
            .await;
        if let Err(error) = audit {
            tracing::error!(error = %error, "the role grant could not be audited");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the role grant could not be recorded",
            );
        }
    }
    if !request.revoke.is_empty() {
        // The last-admin lockout guard, the disable path's own discipline:
        // the fresh target state, the count and the delete are one
        // serialized transaction under the shared advisory lock, so no
        // revocation — alone or racing a disable — can leave the
        // organization with zero enabled org-admins. The grant above has
        // already committed: a refused revocation loses no requested role.
        let guarded = match state.store.revoke_roles_guarded(id, &request.revoke).await {
            Ok(guarded) => guarded,
            Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
        };
        match guarded {
            crate::db::GuardedRoleRevoke::RefusedLastAdmin => {
                let reason = "refusing to revoke org-admin from the last enabled org-admin: the organization would be locked out";
                audit_deny(
                    &state,
                    aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                        .for_principal(actor.id)
                        .with_action("iam.role.assign")
                        .with_resource(format!("Principal::{id}"))
                        .with_reason(reason),
                )
                .await;
                return error_json(StatusCode::CONFLICT, reason);
            }
            crate::db::GuardedRoleRevoke::Unknown => {
                return error_json(StatusCode::NOT_FOUND, "unknown principal");
            }
            crate::db::GuardedRoleRevoke::Revoked => {}
        }
        let audit = state
            .audit
            .audit(
                &aioverload_iam::AuditEvent::new(AuditKind::Revoked, SERVICE_NAME)
                    .for_principal(id)
                    .with_action("iam.role.assign")
                    .with_resource(format!("Principal::{id}"))
                    .with_reason(format!("roles revoked: [{}]", request.revoke.join(", ")))
                    .with_context("actor_id", actor.id.to_string()),
            )
            .await;
        if let Err(error) = audit {
            tracing::error!(error = %error, "the revocation could not be audited");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the revocation could not be recorded",
            );
        }
    }

    let roles = match state.store.roles(id).await {
        Ok(roles) => roles,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    (
        StatusCode::OK,
        Json(RolesResponse {
            principal_id: id,
            roles,
        }),
    )
        .into_response()
}

/// Grants or revokes scopes for a principal — the F3 governance cut. Scopes
/// are NATS subject permissions, data like roles: the generated policies
/// read them fresh from the store on every decision, so a change takes
/// effect at the very next one. Idempotent: re-granting a held scope inserts
/// nothing (no-op), revoking an absent scope deletes nothing (no-op) —
/// neither is an error, and the answer is the fresh post-write state.
///
/// A revocation narrows every delegation the principal minted: a
/// delegation's effective scopes are its grants intersected with the
/// delegator's *current* scopes, so the revocation strips the scope from
/// each of those delegations at their next read — the introspection route,
/// the guard's chain check and the NATS credential mint all see the
/// narrowed set.
///
/// No self rule is needed, deliberately. Unlike the F2 self-disable (a
/// lockout: the token dies at its next decision with no way back), a
/// self-scope-revoke cannot lock the acting admin out of anything but the
/// revoked subject itself: this route arms on the org-admin *role*, not on
/// scopes, so the caller keeps every administrative ability — including
/// re-granting the scope through this very route. And a machine may
/// legitimately cut its own compromised scopes (the F1 adjudication on
/// self-revoke, symmetric here).
#[utoipa::path(
    post,
    path = "/v0/principals/{id}/scopes",
    operation_id = "assign_scopes",
    tag = "admin",
    params(("id" = Uuid, Path, description = "The principal id")),
    request_body = SetScopesRequest,
    responses(
        (status = 200, description = "The scopes held after the change", body = ScopesResponse),
        (status = 400, description = "Unknown scope"),
        (status = 404, description = "Unknown principal"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.scope.assign",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn assign_scopes(
    State(state): State<Arc<AppState>>,
    Authenticated(actor): Authenticated,
    Path(id): Path<Uuid>,
    Json(request): Json<SetScopesRequest>,
) -> Response {
    if state.store.principal(id).await.ok().flatten().is_none() {
        return error_json(StatusCode::NOT_FOUND, "unknown principal");
    }
    if !request.grant.is_empty() {
        if let Err(error) = state.store.grant_scopes(id, &request.grant).await {
            return error_json(StatusCode::BAD_REQUEST, error.to_string());
        }
        // The grant is an issuance: the audit event records the granted
        // scopes — who received which scopes from whom.
        let audit = state
            .audit
            .audit(
                &aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
                    .for_principal(id)
                    .with_action("iam.scope.assign")
                    .with_resource(format!("Principal::{id}"))
                    .with_reason(format!("scopes granted: [{}]", request.grant.join(", ")))
                    .with_context("scopes", request.grant.join(", "))
                    .with_context("actor_id", actor.id.to_string()),
            )
            .await;
        if let Err(error) = audit {
            tracing::error!(error = %error, "the scope grant could not be audited");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the scope grant could not be recorded",
            );
        }
    }
    if !request.revoke.is_empty() {
        if let Err(error) = state.store.revoke_scopes(id, &request.revoke).await {
            return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
        }
        // The revocation is the cut the trail must name: what was pulled,
        // from whom, by whom.
        let audit = state
            .audit
            .audit(
                &aioverload_iam::AuditEvent::new(AuditKind::Revoked, SERVICE_NAME)
                    .for_principal(id)
                    .with_action("iam.scope.assign")
                    .with_resource(format!("Principal::{id}"))
                    .with_reason(format!("scopes revoked: [{}]", request.revoke.join(", ")))
                    .with_context("scopes", request.revoke.join(", "))
                    .with_context("actor_id", actor.id.to_string()),
            )
            .await;
        if let Err(error) = audit {
            tracing::error!(error = %error, "the scope revocation could not be audited");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the scope revocation could not be recorded",
            );
        }
    }

    // The answer is the fresh state, re-read after the writes — the roles
    // pattern — so a replay never answers stale data.
    let scopes = match state.store.scopes(id).await {
        Ok(scopes) => scopes,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    (
        StatusCode::OK,
        Json(ScopesResponse {
            principal_id: id,
            scopes,
        }),
    )
        .into_response()
}

/// Disables one principal mid-life — the F2 lifecycle cut. Every freshness
/// path honors the flag from its next read: the exchange refuses the
/// principal outright, the guard denies every decision of a still-valid
/// token, and every service that reads principal state through the
/// self-read fails closed. Idempotent, first writer wins: disabling an
/// already-disabled principal answers the same state without moving
/// anything.
///
/// The who-contract is the org-admin role arm alone (the self arm stays
/// off: a self-disable is a lockout, refused below), so Cedar would allow
/// an org admin to disable itself — the handler narrows that out, the
/// same narrowing the delegation revocation applies to the agent. Two
/// refusals, both `409` and audited as denies: the caller's own principal
/// (its token would die at the next decision), and the last enabled
/// org-admin (the organization could never administer itself again — the
/// bootstrap runs only while no org-admin exists at all). The second is
/// defense in depth: with the baseline policy an org-admin-only,
/// no-self-disable route can never reach it, but the policy store is
/// hot-reloadable data, and a widened manual policy must still not be
/// able to lock the organization out. The count and the update run inside
/// the store's advisory-lock critical section (F3, closing the F1+F2
/// residual simultaneous two-last-admins window): one serialized
/// transaction per disable, so two concurrent cuts can never both pass the
/// count.
#[utoipa::path(
    post,
    path = "/v0/principals/{id}/disable",
    operation_id = "disable_principal",
    tag = "admin",
    params(("id" = Uuid, Path, description = "The principal id")),
    responses(
        (status = 200, description = "The principal, disabled — idempotent: an already-disabled principal answers the same state", body = PrincipalLifecycleResponse),
        (status = 401, description = "No or invalid bearer token"),
        (status = 403, description = "Not an org admin"),
        (status = 404, description = "Unknown principal"),
        (status = 409, description = "Refused: the caller's own principal, or the last enabled org-admin"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.principal.disable",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn disable_principal(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    // The target must exist: disabling an unknown principal is a 404, never
    // an audited one — the same existence check the enable path runs. The
    // last-admin decision itself reads the target's FRESH state inside the
    // guarded transaction below.
    let exists = match state.store.principal(id).await {
        Ok(target) => target.is_some(),
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    if !exists {
        return error_json(StatusCode::NOT_FOUND, "unknown principal");
    }
    // Safety rule 1 — no self-disable: the caller's own token would die at
    // its next decision; a lockout dressed as an audit event.
    if caller.id == id {
        let reason = "refusing to disable the caller's own principal: a self-disable is a lockout";
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.principal.disable")
                .with_resource(format!("Principal::{id}"))
                .with_reason(reason),
        )
        .await;
        return error_json(StatusCode::CONFLICT, reason);
    }
    // Safety rule 2 + the write, one serialized transaction: the last-admin
    // count is decided on the target's fresh state under the advisory lock,
    // in the same transaction as the update — two concurrent disables can
    // never both pass the count (the F1+F2 residual window, closed in F3).
    // With the baseline policy the caller itself always stands beside the
    // target, so the refusal can only fire under a widened manual policy —
    // exactly what it protects the organization from.
    let guarded = match state.store.disable_principal_guarded(id).await {
        Ok(guarded) => guarded,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    match guarded {
        crate::db::GuardedDisable::RefusedLastAdmin => {
            let reason = "refusing to disable the last enabled org-admin: the organization would be locked out";
            audit_deny(
                &state,
                aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                    .for_principal(caller.id)
                    .with_action("iam.principal.disable")
                    .with_resource(format!("Principal::{id}"))
                    .with_reason(reason),
            )
            .await;
            return error_json(StatusCode::CONFLICT, reason);
        }
        crate::db::GuardedDisable::Unknown => {
            return error_json(StatusCode::NOT_FOUND, "unknown principal");
        }
        crate::db::GuardedDisable::Disabled | crate::db::GuardedDisable::AlreadyDisabled => {}
    }
    // Every call is audited: the effective cut as `revoked` — the audit
    // kind for authority pulled from a principal — and the idempotent
    // replay as the allow it is.
    let event = match guarded {
        crate::db::GuardedDisable::Disabled => {
            aioverload_iam::AuditEvent::new(AuditKind::Revoked, SERVICE_NAME)
                .for_principal(id)
                .with_action("iam.principal.disable")
                .with_resource(format!("Principal::{id}"))
                .with_reason("the principal was disabled")
        }
        _ => aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
            .for_principal(id)
            .with_action("iam.principal.disable")
            .with_resource(format!("Principal::{id}"))
            .with_reason("the principal was already disabled"),
    }
    .with_context("actor_id", caller.id.to_string());
    if let Err(error) = state.audit.audit(&event).await {
        tracing::error!(error = %error, "the principal disable could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the principal disable could not be recorded",
        );
    }
    // The response is the fresh state, re-read after the write — the
    // revoke pattern — so a concurrent flip during the write or an
    // idempotent replay never answers stale state.
    match state.store.principal(id).await {
        Ok(Some(fresh)) => (
            StatusCode::OK,
            Json(PrincipalLifecycleResponse::from(fresh)),
        )
            .into_response(),
        Ok(None) => error_json(StatusCode::NOT_FOUND, "unknown principal"),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Enables one principal: the restoration beside the F2 cut, same posture
/// — every freshness path reads the flag per request, so the principal is
/// admitted again from its next decision. Idempotent, first writer wins:
/// enabling an already-enabled principal answers the same state. No
/// self rule is needed: a disabled principal's every guarded decision
/// already fails, so only an enabled org admin can reach here — and an
/// enabled caller enabling itself changes nothing.
#[utoipa::path(
    post,
    path = "/v0/principals/{id}/enable",
    operation_id = "enable_principal",
    tag = "admin",
    params(("id" = Uuid, Path, description = "The principal id")),
    responses(
        (status = 200, description = "The principal, enabled — idempotent: an already-enabled principal answers the same state", body = PrincipalLifecycleResponse),
        (status = 401, description = "No or invalid bearer token"),
        (status = 403, description = "Not an org admin"),
        (status = 404, description = "Unknown principal"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.principal.enable",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn enable_principal(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    // The target must exist: enabling an unknown principal is a 404, never
    // an idempotent 200 — and never an audited one.
    let exists = match state.store.principal(id).await {
        Ok(target) => target.is_some(),
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    if !exists {
        return error_json(StatusCode::NOT_FOUND, "unknown principal");
    }
    let enabled = match state.store.enable_principal(id).await {
        Ok(enabled) => enabled,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    // Both the effective enable and the idempotent replay are allows — the
    // principal stands enabled either way.
    let event = if enabled.is_some() {
        aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
            .for_principal(id)
            .with_action("iam.principal.enable")
            .with_resource(format!("Principal::{id}"))
            .with_reason("the principal was enabled")
    } else {
        aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
            .for_principal(id)
            .with_action("iam.principal.enable")
            .with_resource(format!("Principal::{id}"))
            .with_reason("the principal was already enabled")
    }
    .with_context("actor_id", caller.id.to_string());
    if let Err(error) = state.audit.audit(&event).await {
        tracing::error!(error = %error, "the principal enable could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the principal enable could not be recorded",
        );
    }
    // The response is the fresh state, re-read after the write — the
    // revoke pattern — so a concurrent flip during the write or an
    // idempotent replay never answers stale state.
    match state.store.principal(id).await {
        Ok(Some(fresh)) => (
            StatusCode::OK,
            Json(PrincipalLifecycleResponse::from(fresh)),
        )
            .into_response(),
        Ok(None) => error_json(StatusCode::NOT_FOUND, "unknown principal"),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Creates a machine API key and returns it once; only the argon2id hash is
/// stored.
#[utoipa::path(
    post,
    path = "/v0/api-keys",
    operation_id = "create_api_key",
    tag = "admin",
    request_body = CreateApiKeyRequest,
    responses(
        (status = 201, description = "The key, shown once", body = ApiKeyResponse),
        (status = 404, description = "Unknown principal"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.apikey.create",
            "access": "signed_in",
            "resource": {"kind": "ApiKey", "selector": {"from": "literal", "id": "new"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn create_api_key(
    State(state): State<Arc<AppState>>,
    Authenticated(actor): Authenticated,
    Json(request): Json<CreateApiKeyRequest>,
) -> Response {
    if state
        .store
        .principal(request.principal_id)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        return error_json(StatusCode::NOT_FOUND, "unknown principal");
    }
    let generated = match aioverload_iam::apikey::generate() {
        Ok(generated) => generated,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    // Only the secret part is hashed: the id travels in the plaintext so
    // verification can find the row without scanning.
    let (_, secret) = match aioverload_iam::apikey::parse(&generated.plaintext) {
        Ok(parsed) => parsed,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let hash = match state.hasher.hash(secret) {
        Ok(hash) => hash,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    if let Err(error) = state
        .store
        .create_api_key(generated.id, request.principal_id, &request.name, &hash)
        .await
    {
        return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
    }
    // The issuance is audited with the key's id — the secret travels to the
    // caller exactly once and never enters the trail.
    let audit = state
        .audit
        .audit(
            &aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
                .for_principal(request.principal_id)
                .with_action("iam.apikey.create")
                .with_resource(format!("ApiKey::{}", generated.id))
                .with_reason(format!(
                    "api key `{}` issued for {}",
                    request.name, request.principal_id
                ))
                .with_context("key_id", generated.id.to_string())
                .with_context("principal_id", request.principal_id.to_string())
                .with_context("actor_id", actor.id.to_string()),
        )
        .await;
    if let Err(error) = audit {
        tracing::error!(error = %error, "the api key issuance could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the api key issuance could not be recorded",
        );
    }
    (
        StatusCode::CREATED,
        Json(ApiKeyResponse {
            id: generated.id,
            principal_id: request.principal_id,
            name: request.name,
            plaintext: generated.plaintext,
        }),
    )
        .into_response()
}

/// Revokes one API key — the F1 lifecycle cut, the write path the schema
/// always had. The exchange denies the key from its next attempt: the
/// freshness posture of every cut in this service, no token is
/// invalidated mid-flight, every next decision reads the flag. Idempotent,
/// first writer wins: revoking an already-revoked key succeeds again
/// without moving the recorded revocation time.
///
/// The who-contract is the owner gate — the key's principal (the natural
/// first responder to its own leaked key) or an org admin — with the owner
/// resolved from this service's own store, never from client input. No
/// narrowing is needed beyond the gate: the owner set of a key is exactly
/// the principal it belongs to, and an agent acting through a delegation
/// can only ever reach its *own* keys through the owner arm, never its
/// delegator's.
#[utoipa::path(
    post,
    path = "/v0/api-keys/{id}/revoke",
    operation_id = "revoke_api_key",
    tag = "admin",
    params(("id" = Uuid, Path, description = "The api key id")),
    responses(
        (status = 200, description = "The key, revoked — idempotent: an already-revoked key answers the same state", body = ApiKeyState),
        (status = 401, description = "No or invalid bearer token"),
        (status = 403, description = "Not the key's principal or an org admin"),
        (status = 404, description = "No such api key"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.apikey.revoke",
            "access": "signed_in",
            "resource": {"kind": "ApiKey", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
pub async fn revoke_api_key(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    // The guard's owner gate already proved the key exists and the caller
    // is its principal or an org admin; the row is loaded for the audit.
    let key = match state.store.api_key(id).await {
        Ok(Some(key)) => key,
        Ok(None) => return error_json(StatusCode::NOT_FOUND, "unknown api key"),
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let revoked_at = match state.store.revoke_api_key(id).await {
        Ok(revoked_at) => revoked_at,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    // Every call is audited: the effective revocation as `revoked`, the
    // idempotent replay as the allow it is — neither carries the secret,
    // only the parties and the recorded time.
    let mut event = match &revoked_at {
        Some(_) => aioverload_iam::AuditEvent::new(AuditKind::Revoked, SERVICE_NAME)
            .for_principal(key.principal_id)
            .with_action("iam.apikey.revoke")
            .with_resource(format!("ApiKey::{id}"))
            .with_reason("the api key was revoked"),
        None => aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
            .for_principal(key.principal_id)
            .with_action("iam.apikey.revoke")
            .with_resource(format!("ApiKey::{id}"))
            .with_reason("the api key was already revoked"),
    }
    .with_context("principal_id", key.principal_id.to_string())
    .with_context("actor_id", caller.id.to_string());
    if let Some(revoked_at) = &revoked_at {
        event = event.with_context("revoked_at", revoked_at.to_rfc3339());
    }
    if let Err(error) = state.audit.audit(&event).await {
        tracing::error!(error = %error, "the api key revocation could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the api key revocation could not be recorded",
        );
    }
    // The response is the fresh state, re-read so the idempotent replay
    // surfaces the original revocation time, not this call's.
    match state.store.api_key(id).await {
        Ok(Some(key)) => (
            StatusCode::OK,
            Json(ApiKeyState {
                id: key.id,
                principal_id: key.principal_id,
                name: key.name,
                created_at: key.created_at,
                last_used_at: key.last_used_at,
                revoked: key.revoked_at.is_some(),
                revoked_at: key.revoked_at,
            }),
        )
            .into_response(),
        Ok(None) => error_json(StatusCode::NOT_FOUND, "unknown api key"),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Searches the audit events every service published.
#[utoipa::path(
    get,
    path = "/v0/audit",
    operation_id = "query_audit",
    tag = "admin",
    params(AuditQuery),
    responses(
        (status = 200, description = "The audit trail, newest first", body = AuditPage),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.audit.query",
            "access": "signed_in",
            "resource": {"kind": "Audit", "selector": {"from": "literal", "id": "iam"}},
            "who": {"roles": ["org-admin"], "self_resource": false}
        }))
    )
)]
pub async fn query_audit(
    State(state): State<Arc<AppState>>,
    Query(query): Query<AuditQuery>,
) -> Response {
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    let offset = query.offset.unwrap_or(0).max(0);
    match state
        .store
        .audit(
            query.kind.as_deref(),
            query.principal_id,
            query.action.as_deref(),
            query.since,
            limit,
            offset,
        )
        .await
    {
        Ok(rows) => (
            StatusCode::OK,
            Json(AuditPage {
                entries: rows
                    .into_iter()
                    .map(|row| AuditEntry {
                        id: row.id,
                        occurred_at: row.occurred_at,
                        kind: row.kind,
                        action: row.action,
                        resource: row.resource,
                        principal_id: row.principal_id,
                        reason: row.reason,
                        source: row.source,
                        context: row.context,
                    })
                    .collect(),
            }),
        )
            .into_response(),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Loads the full principal detail, when the principal exists.
async fn principal_detail(state: &AppState, id: Uuid) -> SharedResult<Option<PrincipalDetail>> {
    let Some(row) = state.store.principal(id).await? else {
        return Ok(None);
    };
    let delegations: Vec<DelegationSummary> = state
        .store
        .delegations_for(id)
        .await?
        .into_iter()
        .map(summary_from_row)
        .collect();
    Ok(Some(PrincipalDetail {
        id: row.id,
        kind: row.kind,
        name: row.name,
        disabled: row.disabled,
        roles: row.roles.unwrap_or_default(),
        scopes: row.scopes.unwrap_or_default(),
        delegations,
    }))
}

/// Audits a handler-level denial. Best effort: the response is already a
/// deny, so an audit failure is warned about, never swallowed silently.
async fn audit_deny(state: &AppState, event: aioverload_iam::AuditEvent) {
    if let Err(error) = state.audit.audit(&event).await {
        tracing::warn!(
            error = %error,
            kind = ?event.kind,
            action = %event.action,
            "a handler deny could not be audited"
        );
    }
}

/// Converts a delegation row into its response shape.
fn summary_from_row(row: DelegationSummaryRow) -> DelegationSummary {
    DelegationSummary {
        id: row.id,
        agent_id: row.agent_id,
        delegator_id: row.delegator_id,
        scopes: row.scopes,
        issued_at: row.issued_at,
        expires_at: row.expires_at,
        revoked_at: row.revoked_at,
    }
}
