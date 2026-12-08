//! The authentication routes — token exchange, delegations, NATS
//! credential minting and command proofs — each declaring its action
//! contract with its OpenAPI annotation and passing through the IAM guard.
//!
//! The exchange is the only public door, and it honors its `publicBecause`:
//! argon2id proofs, per-origin rate limiting, tokens that expire within
//! minutes, and every attempt audited. Delegations mint an agent principal
//! with a *strictly smaller* scope subset of the caller. An agent may name
//! the delegation it acts through at exchange time (ADR-0019): the token
//! then carries the on-behalf-of chain and the delegation's fresh scopes —
//! never an implicit pick among several delegations. Revoking a delegation
//! is the delegator's (or an org admin's) cut: the guard's per-request
//! introspection denies the chain from the next call, and the chained
//! exchange refuses to renew it. NATS credentials derive their subject
//! permissions from the target principal's scopes. A delegation's loaded
//! scopes are always its EFFECTIVE scopes — its grants narrowed to the
//! delegator's current scopes (F3): when a delegator loses a scope, every
//! delegation they minted stops granting it at the next read, on every face
//! (the exchange, the introspection, the guard chains, the NATS mint). Command proofs bind the
//! caller — never another principal — to one exact command subject and one
//! exact payload hash for at most sixty seconds.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aioverload_iam::audit::{AuditKind, AuditSink};
use aioverload_iam::authorizer::Authenticated;
use aioverload_iam::principal::{Actor, validate_delegation_scopes};
use aioverload_iam::token::TokenRequest;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use axum::Json;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error_json;
use crate::state::{AppState, SERVICE_NAME};

/// The exchange request: an API key, or a username and password.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExchangeRequest {
    /// A machine API key (`aio_<uuid>_<secret>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// The login name, for humans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The local password, for humans.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// The delegation the agent acts through (ADR-0019): the issued token
    /// carries the on-behalf-of chain and the delegation's fresh scopes.
    /// Meaningful for an agent principal only, always validated against the
    /// store — never an implicit pick among several delegations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation_id: Option<Uuid>,
}

/// A successful token exchange.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TokenResponse {
    /// The opaque PASETO v4 public token.
    pub token: String,
    /// When the token expires.
    pub expires_at: DateTime<Utc>,
    /// The principal the token speaks for.
    pub principal_id: Uuid,
    /// The principal kind.
    pub kind: String,
    /// The scopes the token grants.
    pub scopes: Vec<String>,
}

/// A delegation request: mint an agent for a strictly smaller scope subset.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateDelegationRequest {
    /// The name of the agent principal to create.
    pub agent_name: String,
    /// The scopes to delegate — a proper subset of the caller's scopes.
    pub scopes: Vec<String>,
    /// How long the delegation lives, in seconds (bounded by the service
    /// configuration); defaults to the maximum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// A minted delegation: the agent, the record and its token.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DelegationResponse {
    /// The agent principal.
    pub agent_id: Uuid,
    /// The delegation record.
    pub delegation_id: Uuid,
    /// The agent's short-lived token, carrying the on-behalf-of chain.
    pub token: String,
    /// When the delegation (and the token) expires.
    pub expires_at: DateTime<Utc>,
    /// The delegated scopes — a strictly smaller subset of the caller's.
    pub scopes: Vec<String>,
}

/// A delegation as consumers verify it: the parties, the scopes, the
/// lifetime, the state — the piece a consumer-side guard needs to verify a
/// delegation chain before trusting an agent acting on behalf of a
/// principal.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct DelegationIntrospection {
    /// The delegation id.
    pub delegation_id: Uuid,
    /// The delegator the agent acts on behalf of.
    pub delegator_id: Uuid,
    /// The agent holding the delegation.
    pub agent_id: Uuid,
    /// The delegation's effective scopes: its grants narrowed to the
    /// delegator's CURRENT scopes (F3) — what the delegation grants now.
    /// A scope the delegator no longer holds never appears here, whatever
    /// the record was minted with.
    pub scopes: Vec<String>,
    /// When the delegation was issued.
    pub created_at: DateTime<Utc>,
    /// When the delegation expires.
    pub expires_at: DateTime<Utc>,
    /// Whether the delegation was revoked.
    pub revoked: bool,
    /// When the delegation was revoked, when it was.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// The target of a NATS credentials mint.
#[derive(Debug, Clone, Deserialize, utoipa::IntoParams)]
pub struct NatsCredentialsQuery {
    /// The principal to mint credentials for; defaults to the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<Uuid>,
}

/// Minted NATS credentials: the artifacts plus the ready-to-use file.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NatsCredentialsResponse {
    /// The principal the credentials belong to.
    pub principal_id: Uuid,
    /// The account public key (nkey).
    pub account_public_key: String,
    /// The account nkey seed — shown exactly once.
    pub account_seed: String,
    /// The scoped account JWT.
    pub account_jwt: String,
    /// The standard NATS credentials file content (JWT + seed).
    pub credentials_file: String,
    /// When the credentials expire.
    pub expires_at: DateTime<Utc>,
}

/// A command proof request: bind a short-lived PASETO proof to one exact
/// command subject and one exact payload hash (ADR-0016).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CommandProofRequest {
    /// The exact NATS command subject the proof is bound to
    /// (`<domain>.v0.<kind>.<resource_id>.cmd.<verb>`, ADR-0016); becomes
    /// the `aud` claim. Validated as a versioned platform subject with the
    /// `.cmd.` infix — no wildcards, no plain event subjects.
    pub subject: String,
    /// The lowercase hex sha256 of the exact payload bytes to be published;
    /// becomes the `payload_hash` claim. The consumer recomputes it over the
    /// received bytes, so a proof never transfers to another payload.
    pub payload_hash: String,
    /// How long the proof lives, in seconds; defaults to the configured
    /// maximum and is clamped to it (60 seconds by default — the replay
    /// window of a proof is its ttl).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// A minted command proof. The proof is a credential until expiry: it is
/// returned here and never logged or persisted anywhere.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CommandProofResponse {
    /// The opaque PASETO v4 public proof token.
    pub proof: String,
    /// Unique proof id (the `jti` claim) — the consumer's replay-cache key.
    pub token_id: Uuid,
    /// When the proof expires.
    pub expires_at: DateTime<Utc>,
    /// The exact subject the proof is bound to (the `aud` claim).
    pub subject: String,
    /// The payload hash the proof is bound to (the `payload_hash` claim).
    pub payload_hash: String,
}

/// Exchanges an API key or a password for a short-lived token.
///
/// Public because it must work before anyone is authenticated; keys are
/// argon2id-hashed, requests are rate-limited, tokens expire within minutes
/// and every exchange is audited.
///
/// An agent principal may name the delegation it acts through
/// (`delegation_id`, ADR-0019): the delegation must belong to the
/// authenticated agent and be active, unrevoked and unexpired, and the
/// issued token then carries the on-behalf-of chain and the delegation's
/// fresh scopes. Without the field the behavior is exactly the historical
/// one — no delegation is ever picked implicitly.
#[utoipa::path(
    post,
    path = "/v0/tokens/exchange",
    operation_id = "exchange_token",
    tag = "auth",
    request_body = ExchangeRequest,
    responses(
        (status = 200, description = "The token and its principal", body = TokenResponse),
        (status = 400, description = "No usable credential was provided, or a delegation was named for a non-agent principal"),
        (status = 401, description = "The credential was wrong"),
        (status = 403, description = "The principal is disabled, or the named delegation is unknown, foreign, revoked or expired"),
        (status = 429, description = "Too many attempts from this origin"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.token.exchange",
            "access": "public",
            "publicBecause": "it must work before anyone is authenticated; keys are argon2id-hashed, requests are rate-limited, tokens expire within minutes and every exchange is audited",
            "resource": {"kind": "Token", "selector": {"from": "caller"}},
            "who": {"roles": [], "self_resource": false}
        }))
    )
)]
pub async fn exchange(
    State(state): State<Arc<AppState>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    Json(request): Json<ExchangeRequest>,
) -> Response {
    if !state.rate.allow(remote.ip()) {
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .with_action("iam.token.exchange")
                .with_resource("Token::rate-limited")
                .with_reason("too many exchange attempts from this origin")
                .with_context("source", remote.to_string()),
        )
        .await;
        return error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts; wait a minute",
        );
    }

    match authenticate(&state, &request).await {
        Ok(Ok(record)) => {
            // The chained exchange (ADR-0019): an agent naming its
            // delegation gets the on-behalf-of chain and the delegation's
            // fresh scopes — validated against the store, never picked
            // implicitly, and refused the moment the delegation is revoked
            // (which is also what stops a revoked delegation's renewal).
            let mut on_behalf_of = None;
            let mut scopes = record.scopes.clone();
            if let Some(delegation_id) = request.delegation_id {
                match chained_exchange(&state, &record, delegation_id).await {
                    Ok(Ok((actor, delegation_scopes))) => {
                        on_behalf_of = Some(actor);
                        scopes = delegation_scopes;
                    }
                    Ok(Err(denied)) => {
                        audit_deny(
                            &state,
                            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                                .for_principal(record.id)
                                .with_action("iam.token.exchange")
                                .with_resource("Token::exchange")
                                .with_reason(denied.reason.clone())
                                .with_context("source", remote.to_string())
                                .with_context("delegation_id", delegation_id.to_string()),
                        )
                        .await;
                        return error_json(denied.status, denied.reason);
                    }
                    Err(error) => {
                        tracing::error!(error = %error, "the delegation could not be checked");
                        return error_json(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "the delegation could not be checked",
                        );
                    }
                }
            }
            let issued = match state.tokens.issue(TokenRequest {
                subject: record.id,
                kind: record.kind,
                scopes: &scopes,
                on_behalf_of: on_behalf_of.clone(),
                audience: None,
                payload_hash: None,
                ttl: state.config.token_ttl(),
            }) {
                Ok(issued) => issued,
                Err(error) => {
                    tracing::error!(error = %error, "the token could not be minted");
                    return error_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "the token could not be minted",
                    );
                }
            };
            let mut event = aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
                .for_principal(record.id)
                .with_action("iam.token.exchange")
                .with_resource(format!("Token::{}", record.id))
                .with_reason("credentials proven with argon2id")
                .with_context("kind", record.kind.to_string())
                .with_context("source", remote.to_string());
            if let Some(actor) = &on_behalf_of {
                event = event.with_context("actor_id", actor.id.to_string());
                if let Some(delegation_id) = actor.delegation_id {
                    event = event.with_context("delegation_id", delegation_id.to_string());
                }
            }
            let audit = state.audit.audit(&event).await;
            if let Err(error) = audit {
                tracing::error!(error = %error, "the token exchange could not be audited");
                return error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the token could not be minted",
                );
            }
            (
                StatusCode::OK,
                Json(TokenResponse {
                    token: issued.token,
                    expires_at: issued.expires_at,
                    principal_id: record.id,
                    kind: record.kind.to_string(),
                    scopes,
                }),
            )
                .into_response()
        }
        Ok(Err(denied)) => {
            audit_deny(
                &state,
                aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                    .with_action("iam.token.exchange")
                    .with_resource("Token::exchange")
                    .with_reason(denied.reason.clone())
                    .with_context("source", remote.to_string()),
            )
            .await;
            error_json(denied.status, denied.reason)
        }
        Err(error) => {
            tracing::error!(error = %error, "the authentication could not be checked");
            error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the authentication could not be checked",
            )
        }
    }
}

/// Why an authentication attempt failed.
struct Denied {
    status: StatusCode,
    reason: String,
}

/// Proves one exchange request's credential and returns the fresh principal
/// record behind it.
async fn authenticate(
    state: &AppState,
    request: &ExchangeRequest,
) -> SharedResult<Result<aioverload_iam::guard::PrincipalRecord, Denied>> {
    if let Some(key) = &request.api_key {
        let (id, secret) = match aioverload_iam::apikey::parse(key) {
            Ok(parsed) => parsed,
            Err(error) => {
                return Ok(Err(Denied {
                    status: StatusCode::UNAUTHORIZED,
                    reason: error.to_string(),
                }));
            }
        };
        let Some(row) = state.store.api_key(id).await? else {
            // Timing equalization: an unknown key id must cost the same
            // argon2id verification as a known one, or the response time
            // enumerates which key ids exist.
            let _ = state.hasher.verify_dummy(secret)?;
            return Ok(Err(Denied {
                status: StatusCode::UNAUTHORIZED,
                reason: "the api key is unknown or wrong".to_string(),
            }));
        };
        if row.revoked_at.is_some() {
            return Ok(Err(Denied {
                status: StatusCode::UNAUTHORIZED,
                reason: "the api key was revoked".to_string(),
            }));
        }
        if !state.hasher.verify(secret, &row.hash)? {
            return Ok(Err(Denied {
                status: StatusCode::UNAUTHORIZED,
                reason: "the api key is unknown or wrong".to_string(),
            }));
        }
        let row = state
            .store
            .principal(row.principal_id)
            .await?
            .ok_or_else(|| "the api key speaks for an unknown principal".to_string())?;
        if row.disabled {
            return Ok(Err(Denied {
                status: StatusCode::FORBIDDEN,
                reason: "the principal is disabled".to_string(),
            }));
        }
        let _ = state.store.touch_api_key(id).await;
        return Ok(Ok(row.into_record()?));
    }

    if let (Some(username), Some(password)) = (&request.username, &request.password) {
        let Some(row) = state.store.principal_by_name(username).await? else {
            // Timing equalization: an unknown username must cost the same
            // argon2id verification as a known one, or the response time
            // enumerates which accounts exist.
            let _ = state.hasher.verify_dummy(password)?;
            return Ok(Err(Denied {
                status: StatusCode::UNAUTHORIZED,
                reason: "unknown principal or wrong password".to_string(),
            }));
        };
        let Some(stored) = row.password_hash.as_deref() else {
            // The named principal exists but has no password (a machine or
            // an agent): burn the same cost, keep the same message.
            let _ = state.hasher.verify_dummy(password)?;
            return Ok(Err(Denied {
                status: StatusCode::UNAUTHORIZED,
                reason: "unknown principal or wrong password".to_string(),
            }));
        };
        if !state.hasher.verify(password, stored)? {
            return Ok(Err(Denied {
                status: StatusCode::UNAUTHORIZED,
                reason: "unknown principal or wrong password".to_string(),
            }));
        }
        if row.disabled {
            return Ok(Err(Denied {
                status: StatusCode::FORBIDDEN,
                reason: "the principal is disabled".to_string(),
            }));
        }
        let record = crate::db::PrincipalRow {
            id: row.id,
            kind: row.kind,
            name: row.name,
            disabled: row.disabled,
            roles: row.roles,
            scopes: row.scopes,
        };
        return Ok(Ok(record.into_record()?));
    }

    Ok(Err(Denied {
        status: StatusCode::BAD_REQUEST,
        reason: "provide an api_key, or a username and password".to_string(),
    }))
}

/// Validates the delegation an agent named at exchange time (ADR-0019): it
/// must belong to the authenticated agent and be active, unrevoked and
/// unexpired. Returns the on-behalf-of actor and the delegation's fresh
/// scopes — the delegation record is the source of truth, never the token's
/// claims, and never an implicit pick among several delegations.
async fn chained_exchange(
    state: &AppState,
    record: &aioverload_iam::guard::PrincipalRecord,
    delegation_id: Uuid,
) -> SharedResult<Result<(Actor, Vec<String>), Denied>> {
    if record.kind != aioverload_iam::principal::PrincipalKind::Agent {
        return Ok(Err(Denied {
            status: StatusCode::BAD_REQUEST,
            reason: "a delegation_id is only meaningful for an agent principal".to_string(),
        }));
    }
    let Some(delegation) = state.store.delegation(delegation_id).await? else {
        return Ok(Err(Denied {
            status: StatusCode::FORBIDDEN,
            reason: "the delegation is unknown or belongs to another principal".to_string(),
        }));
    };
    if delegation.agent_id != record.id {
        // Uniform with the unknown case: no oracle on which delegations
        // exist for other agents.
        return Ok(Err(Denied {
            status: StatusCode::FORBIDDEN,
            reason: "the delegation is unknown or belongs to another principal".to_string(),
        }));
    }
    if delegation.revoked_at.is_some() {
        return Ok(Err(Denied {
            status: StatusCode::FORBIDDEN,
            reason: "the delegation was revoked".to_string(),
        }));
    }
    if delegation.expires_at <= Utc::now() {
        return Ok(Err(Denied {
            status: StatusCode::FORBIDDEN,
            reason: "the delegation expired".to_string(),
        }));
    }
    let delegator_kind = delegation
        .delegator_kind
        .parse()
        .map_err(|e| format!("the stored delegator kind is invalid: {e}"))?;
    Ok(Ok((
        Actor {
            id: delegation.delegator_id,
            kind: delegator_kind,
            delegation_id: Some(delegation.id),
        },
        // The effective scopes; a NULL (never a real row) narrows to the
        // empty set — the chained token grants nothing.
        delegation.scopes.unwrap_or_default(),
    )))
}

/// Mints a delegated agent token: the agent acts on behalf of the caller
/// with a strictly smaller subset of the caller's scopes. The caller is a
/// human or a machine — never an agent (ADR-0030: a v0 delegation has
/// exactly one level).
#[utoipa::path(
    post,
    path = "/v0/delegations",
    operation_id = "create_delegation",
    tag = "auth",
    request_body = CreateDelegationRequest,
    responses(
        (status = 201, description = "The delegation and its agent token", body = DelegationResponse),
        (status = 400, description = "The caller is an agent (a v0 delegation has exactly one level), or the requested scopes are not a strictly smaller subset of the caller's"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.delegation.create",
            "access": "signed_in",
            "resource": {"kind": "Delegation", "selector": {"from": "caller"}},
            "who": {"roles": [], "self_resource": true}
        }))
    )
)]
pub async fn create_delegation(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Json(request): Json<CreateDelegationRequest>,
) -> Response {
    // ADR-0030: one level only — an agent never mints a delegation. The
    // refusal is audited like the over-scope refusal below; no row is
    // created.
    if caller.kind == aioverload_iam::principal::PrincipalKind::Agent {
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.delegation.create")
                .with_resource("Delegation::rejected")
                .with_reason(
                    "an agent cannot be a delegator: a v0 delegation has exactly one level",
                ),
        )
        .await;
        return error_json(
            StatusCode::BAD_REQUEST,
            "an agent cannot be a delegator: a v0 delegation has exactly one level",
        );
    }
    let requested: std::collections::BTreeSet<String> = request.scopes.iter().cloned().collect();
    let held: std::collections::BTreeSet<String> = caller.scopes.clone();
    if let Err(error) = validate_delegation_scopes(&held, &requested) {
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.delegation.create")
                .with_resource("Delegation::rejected")
                .with_reason(error.to_string()),
        )
        .await;
        return error_json(StatusCode::BAD_REQUEST, error.to_string());
    }

    let ttl = request
        .ttl_seconds
        .map(Duration::from_secs)
        .unwrap_or_else(|| state.config.max_delegation_ttl())
        .min(state.config.max_delegation_ttl());
    let agent_id = Uuid::now_v7();
    let delegation_id = Uuid::now_v7();

    if let Err(error) = state
        .store
        .create_principal(
            agent_id,
            "agent",
            &request.agent_name,
            false,
            None,
            Some(caller.id),
        )
        .await
    {
        return error_json(StatusCode::BAD_REQUEST, error.to_string());
    }
    // The boot validates that the maximum is representable; a clamped
    // request ttl then always converts. The conversion is still handled —
    // never assumed — so a broken value surfaces as an audited error, not a
    // panic on the request path.
    let expires_at = match chrono::Duration::from_std(ttl) {
        Ok(delta) => Utc::now() + delta,
        Err(error) => {
            audit_deny(
                &state,
                aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                    .for_principal(caller.id)
                    .with_action("iam.delegation.create")
                    .with_resource("Delegation::rejected")
                    .with_reason(format!("the delegation ttl is out of range: {error}")),
            )
            .await;
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the delegation ttl is out of range",
            );
        }
    };
    if let Err(error) = state
        .store
        .create_delegation(
            delegation_id,
            agent_id,
            caller.id,
            &request.scopes,
            expires_at,
        )
        .await
    {
        return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string());
    }

    let issued = match state.tokens.issue(TokenRequest {
        subject: agent_id,
        kind: aioverload_iam::principal::PrincipalKind::Agent,
        scopes: &request.scopes,
        on_behalf_of: Some(Actor {
            id: caller.id,
            kind: caller.kind,
            delegation_id: Some(delegation_id),
        }),
        audience: None,
        payload_hash: None,
        ttl,
    }) {
        Ok(issued) => issued,
        Err(error) => {
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("the delegated token could not be minted: {error}"),
            );
        }
    };

    let audit = state
        .audit
        .audit(
            &aioverload_iam::AuditEvent::new(AuditKind::Delegated, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.delegation.create")
                .with_resource(format!("Delegation::{delegation_id}"))
                .with_reason(format!(
                    "agent {} acts on behalf of {} with the strictly smaller subset [{}]",
                    agent_id,
                    caller.id,
                    request.scopes.join(", ")
                ))
                .with_context("agent_id", agent_id.to_string())
                .with_context("delegation_id", delegation_id.to_string())
                .with_context("actor_id", caller.id.to_string()),
        )
        .await;
    if let Err(error) = audit {
        tracing::error!(error = %error, "the delegation could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the delegation could not be recorded",
        );
    }

    (
        StatusCode::CREATED,
        Json(DelegationResponse {
            agent_id,
            delegation_id,
            token: issued.token,
            expires_at: issued.expires_at,
            scopes: request.scopes,
        }),
    )
        .into_response()
}

/// Reads one delegation: introspection for consumers — the delegator, the
/// agent, the scopes, the expiry and the revoked state, so a guard can verify
/// a delegation chain (`act.delegation_id` → here) before trusting an agent
/// acting on behalf of a principal. The scopes are the delegation's
/// EFFECTIVE scopes: its grants narrowed to the delegator's current scopes
/// (F3) — when a delegator loses a scope, every delegation they minted
/// stops granting it here, at the next read, and every consumer riding this
/// route (the consumer-side guard chain checks, the events command guard's
/// delegation source, the workitems assignment validation) fails closed on
/// the narrowed set.
///
/// The who-contract is a two-party self-resource plus two service roles: the
/// delegator, the delegated agent (the resource's owners, resolved from the
/// store, never from client input), an org admin, or a `delegation-reader`
/// service (ADR-0025 amendment — least-privilege read of delegation metadata
/// for assignment validation, never a write).
#[utoipa::path(
    get,
    path = "/v0/delegations/{id}",
    operation_id = "read_delegation",
    tag = "auth",
    params(("id" = Uuid, Path, description = "The delegation id")),
    responses(
        (status = 200, description = "The delegation: delegator, agent, scopes, expiry and revoked state", body = DelegationIntrospection),
        (status = 401, description = "No or invalid bearer token"),
        (status = 403, description = "Not the delegator, the delegated agent, an org admin or a delegation reader"),
        (status = 404, description = "No such delegation"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.delegation.read",
            "access": "signed_in",
            "resource": {"kind": "Delegation", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin", "delegation-reader"], "self_resource": false, "owner": true}
        }))
    )
)]
pub async fn read_delegation(
    State(state): State<Arc<AppState>>,
    Authenticated(_caller): Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    match state.store.introspection(id).await {
        Ok(Some(row)) => (
            StatusCode::OK,
            Json(DelegationIntrospection {
                delegation_id: row.id,
                delegator_id: row.delegator_id,
                agent_id: row.agent_id,
                // The effective scopes; a NULL (never a real row) narrows
                // to the empty set — the delegation grants nothing.
                scopes: row.scopes.unwrap_or_default(),
                created_at: row.issued_at,
                expires_at: row.expires_at,
                revoked: row.revoked_at.is_some(),
                revoked_at: row.revoked_at,
            }),
        )
            .into_response(),
        Ok(None) => error_json(StatusCode::NOT_FOUND, "unknown delegation"),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Revokes one delegation: the delegator's (or an org admin's) cut of the
/// authority it granted (ADR-0019). The guard's per-request introspection
/// denies the chain from the next call, the chained exchange refuses to
/// renew it, and agent scope derivation filters it — one write, every
/// freshness path honors it.
///
/// Idempotent, first writer wins: revoking an already-revoked delegation
/// succeeds again without moving the recorded revocation time.
///
/// The who-contract is the owner gate (the delegation's parties or an org
/// admin), and the handler narrows it: revocation is the delegator's or an
/// org admin's — never the agent's own.
#[utoipa::path(
    post,
    path = "/v0/delegations/{id}/revoke",
    operation_id = "revoke_delegation",
    tag = "auth",
    params(("id" = Uuid, Path, description = "The delegation id")),
    responses(
        (status = 200, description = "The delegation, revoked — idempotent: an already-revoked delegation answers the same state", body = DelegationIntrospection),
        (status = 401, description = "No or invalid bearer token"),
        (status = 403, description = "Not the delegator or an org admin"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.delegation.revoke",
            "access": "signed_in",
            "resource": {"kind": "Delegation", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": false, "owner": true}
        }))
    )
)]
pub async fn revoke_delegation(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Path(id): Path<Uuid>,
) -> Response {
    // The guard's owner gate already proved the delegation exists and the
    // caller is one of its parties or an org admin. Revocation is narrower:
    // the delegator or an org admin — the agent never cuts its own chain
    // here (its token simply dies with the delegation).
    let row = match state.store.introspection(id).await {
        Ok(Some(row)) => row,
        Ok(None) => return error_json(StatusCode::NOT_FOUND, "unknown delegation"),
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let admin = caller.roles.contains("org-admin");
    if !admin && caller.id != row.delegator_id {
        let reason = "only the delegator or an org admin revokes a delegation";
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.delegation.revoke")
                .with_resource(format!("Delegation::{id}"))
                .with_reason(reason),
        )
        .await;
        return error_json(StatusCode::FORBIDDEN, reason);
    }
    let revoked_at = match state.store.revoke_delegation(id).await {
        Ok(revoked_at) => revoked_at,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    // Every call is audited: the effective revocation as `revoked`, the
    // idempotent replay as the allow it is — neither carries anything
    // secret, only the parties and the actor.
    let mut event = match &revoked_at {
        Some(_) => aioverload_iam::AuditEvent::new(AuditKind::Revoked, SERVICE_NAME)
            .for_principal(row.delegator_id)
            .with_action("iam.delegation.revoke")
            .with_resource(format!("Delegation::{id}"))
            .with_reason("the delegation was revoked"),
        None => aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
            .for_principal(row.delegator_id)
            .with_action("iam.delegation.revoke")
            .with_resource(format!("Delegation::{id}"))
            .with_reason("the delegation was already revoked"),
    }
    .with_context("agent_id", row.agent_id.to_string())
    .with_context("delegator_id", row.delegator_id.to_string())
    .with_context("actor_id", caller.id.to_string());
    if let Some(revoked_at) = &revoked_at {
        event = event.with_context("revoked_at", revoked_at.to_rfc3339());
    }
    if let Err(error) = state.audit.audit(&event).await {
        tracing::error!(error = %error, "the delegation revocation could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the delegation revocation could not be recorded",
        );
    }
    // The response is the fresh state, re-read so the idempotent replay
    // surfaces the original revocation time, not this call's.
    match state.store.introspection(id).await {
        Ok(Some(row)) => (
            StatusCode::OK,
            Json(DelegationIntrospection {
                delegation_id: row.id,
                delegator_id: row.delegator_id,
                agent_id: row.agent_id,
                // The effective scopes; a NULL (never a real row) narrows
                // to the empty set — the delegation grants nothing.
                scopes: row.scopes.unwrap_or_default(),
                created_at: row.issued_at,
                expires_at: row.expires_at,
                revoked: row.revoked_at.is_some(),
                revoked_at: row.revoked_at,
            }),
        )
            .into_response(),
        Ok(None) => error_json(StatusCode::NOT_FOUND, "unknown delegation"),
        Err(error) => error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    }
}

/// Mints scoped NATS credentials: a fresh nkey and an account JWT whose
/// subject permissions derive from the principal's scopes.
#[utoipa::path(
    post,
    path = "/v0/nats-credentials",
    operation_id = "mint_nats_credentials",
    tag = "auth",
    params(NatsCredentialsQuery),
    responses(
        (status = 200, description = "The scoped credentials", body = NatsCredentialsResponse),
        (status = 404, description = "The target principal is unknown"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.nats.mint",
            "access": "signed_in",
            "resource": {"kind": "NatsCredentials", "selector": {"from": "query_param", "name": "principal_id"}},
            "who": {"roles": ["org-admin"], "self_resource": true}
        }))
    )
)]
pub async fn mint_nats_credentials(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Query(target): Query<NatsCredentialsQuery>,
) -> Response {
    // ADR-0021: on an operator-mode deployment the legacy self-signed shape is
    // invalid — the server refuses it at CONNECT — so minting it would be a
    // silent lie. The route is honestly retired; the deployment routes are
    // the credential path. Without an operator the legacy behavior stands
    // (the non-operator mode).
    if state.operator.is_some() {
        return error_json(
            StatusCode::GONE,
            "the legacy self-signed mint is retired on operator-mode deployments; use POST /v0/deployment-credentials (ADR-0021)",
        );
    }
    let target_id = target.principal_id.unwrap_or(caller.id);
    let row = state.store.principal(target_id).await.unwrap_or_else(|error| {
        tracing::error!(error = %error, principal = %target_id, "the principal could not be loaded");
        None
    });
    let Some(record) = row.map(|row| row.into_record()).transpose().ok().flatten() else {
        return error_json(StatusCode::NOT_FOUND, "the target principal is unknown");
    };

    let subjects = match state.store.scope_subjects(&record.scopes).await {
        Ok(subjects) => subjects,
        Err(error) => return error_json(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
    };
    let mut scope = aioverload_iam::nats_creds::NatsScope::empty();
    for row in &subjects {
        if row.direction == "publish" {
            scope = scope.publishing(row.subject.clone());
        } else {
            scope = scope.subscribing(row.subject.clone());
        }
    }
    // The request-reply inbox pattern: every scoped principal may subscribe
    // to its own inbox subjects.
    scope = scope.subscribing("_INBOX.>");

    let credentials =
        match aioverload_iam::nats_creds::mint(record.id, &scope, state.config.nats_creds_ttl()) {
            Ok(credentials) => credentials,
            Err(error) => {
                return error_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("the credentials could not be minted: {error}"),
                );
            }
        };

    let audit = state
        .audit
        .audit(
            &aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
                .for_principal(record.id)
                .with_action("iam.nats.mint")
                .with_resource(format!("NatsCredentials::{}", record.id))
                .with_reason(format!(
                    "subjects derived from scopes [{}]",
                    record.scopes.join(", ")
                ))
                .with_context("actor_id", caller.id.to_string()),
        )
        .await;
    if let Err(error) = audit {
        tracing::error!(error = %error, "the credentials mint could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the credentials could not be minted",
        );
    }

    (
        StatusCode::OK,
        Json(NatsCredentialsResponse {
            principal_id: record.id,
            account_public_key: credentials.account_public_key,
            account_seed: credentials.account_seed,
            account_jwt: credentials.account_jwt,
            credentials_file: credentials.credentials_file,
            expires_at: credentials.expires_at,
        }),
    )
        .into_response()
}

/// Mints a command proof: a short-lived PASETO token binding the caller to
/// one exact command subject and one exact payload hash (ADR-0016).
///
/// The proof is an ordinary platform token — same authority, same identity,
/// same delegation chain — plus the `aud` and `payload_hash` claims. The
/// caller can only ever prove *itself*: the subject of the proof is the
/// guard-verified principal, the delegation chain (`act`) is the one the
/// guard verified against the store, and there is no request field to name
/// another principal. The proof is a credential until expiry: it is returned
/// once and never logged or persisted.
#[utoipa::path(
    post,
    path = "/v0/command-proofs",
    operation_id = "mint_command_proof",
    tag = "auth",
    request_body = CommandProofRequest,
    responses(
        (status = 200, description = "The command proof", body = CommandProofResponse),
        (status = 400, description = "The subject, the payload hash or the ttl is invalid"),
        (status = 401, description = "No or invalid bearer token"),
    ),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.command_proof.mint",
            "access": "signed_in",
            "resource": {"kind": "CommandProof", "selector": {"from": "caller"}},
            "who": {"roles": [], "self_resource": true}
        }))
    )
)]
pub async fn mint_command_proof(
    State(state): State<Arc<AppState>>,
    Authenticated(caller): Authenticated,
    Json(request): Json<CommandProofRequest>,
) -> Response {
    // The proof binds to exactly one subject: a valid versioned platform
    // subject — wildcards and empty segments never parse, so a proof can
    // never name a subtree.
    let subject = match aioverload_events::subject::Subject::parse(&request.subject) {
        Ok(subject) => subject,
        Err(error) => {
            audit_deny(
                &state,
                aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                    .for_principal(caller.id)
                    .with_action("iam.command_proof.mint")
                    .with_resource("CommandProof::rejected")
                    .with_reason(error.to_string()),
            )
            .await;
            return error_json(StatusCode::BAD_REQUEST, error.to_string());
        }
    };
    // ADR-0016: command subjects are `<domain>.v0.<kind>.<resource_id>.cmd.<verb>`;
    // a proof binds to a command subject, never to a plain event subject.
    let is_command = subject
        .event()
        .split_once(".cmd.")
        .is_some_and(|(before, verb)| !before.is_empty() && !verb.is_empty());
    if !is_command {
        let reason = format!(
            "the subject `{}` is not a command subject (`<domain>.v0.<kind>.<resource_id>.cmd.<verb>`)",
            request.subject
        );
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.command_proof.mint")
                .with_resource("CommandProof::rejected")
                .with_reason(reason.clone()),
        )
        .await;
        return error_json(StatusCode::BAD_REQUEST, reason);
    }
    if request.payload_hash.len() != 64
        || !request
            .payload_hash
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    {
        let reason =
            "the payload hash must be the lowercase hex sha256 of the payload (64 characters)";
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.command_proof.mint")
                .with_resource("CommandProof::rejected")
                .with_reason(reason),
        )
        .await;
        return error_json(StatusCode::BAD_REQUEST, reason);
    }
    let max_ttl = state.config.command_proof_max_ttl();
    let ttl = request
        .ttl_seconds
        .map(Duration::from_secs)
        .unwrap_or(max_ttl)
        .min(max_ttl);
    if ttl.is_zero() {
        let reason = "the proof ttl must be at least one second";
        audit_deny(
            &state,
            aioverload_iam::AuditEvent::new(AuditKind::Deny, SERVICE_NAME)
                .for_principal(caller.id)
                .with_action("iam.command_proof.mint")
                .with_resource("CommandProof::rejected")
                .with_reason(reason),
        )
        .await;
        return error_json(StatusCode::BAD_REQUEST, reason);
    }

    let scopes: Vec<String> = caller.scopes.iter().cloned().collect();
    let issued = match state.tokens.issue(TokenRequest {
        subject: caller.id,
        kind: caller.kind,
        scopes: &scopes,
        on_behalf_of: caller.on_behalf_of.clone(),
        audience: Some(&request.subject),
        payload_hash: Some(&request.payload_hash),
        ttl,
    }) {
        Ok(issued) => issued,
        Err(error) => {
            tracing::error!(error = %error, "the command proof could not be minted");
            return error_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the command proof could not be minted",
            );
        }
    };

    // The mint is audited with its binding — never with the proof itself.
    let mut event = aioverload_iam::AuditEvent::new(AuditKind::Allow, SERVICE_NAME)
        .for_principal(caller.id)
        .with_action("iam.command_proof.mint")
        .with_resource(format!("CommandProof::{}", caller.id))
        .with_reason(format!(
            "bound to subject `{}` for {}s",
            request.subject,
            ttl.as_secs()
        ));
    if let Some(actor) = &caller.on_behalf_of {
        event = event.with_context("actor_id", actor.id.to_string());
    }
    if let Err(error) = state.audit.audit(&event).await {
        // Fail closed: a mint that cannot be audited does not hand out the
        // proof.
        tracing::error!(error = %error, "the command proof mint could not be audited");
        return error_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            "the command proof could not be minted",
        );
    }

    (
        StatusCode::OK,
        Json(CommandProofResponse {
            proof: issued.token,
            token_id: issued.token_id,
            expires_at: issued.expires_at,
            subject: request.subject,
            payload_hash: request.payload_hash,
        }),
    )
        .into_response()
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
