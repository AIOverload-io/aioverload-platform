//! Principal, role and API-key management for org admins, and the audit
//! query — every route through the IAM guard, every change audited.
//!
//! Role grants and revocations are data: the generated policies read
//! `principal.roles` fresh from the store on every request, so a revocation
//! takes effect at the very next decision.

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
        if let Err(error) = state.store.revoke_roles(id, &request.revoke).await {
            return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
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
