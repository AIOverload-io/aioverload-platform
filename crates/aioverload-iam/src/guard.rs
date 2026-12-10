//! The HTTP guard: every request becomes a Cedar decision, or a denial.
//!
//! Routes declare their action/resource contract; the guard turns each
//! incoming request into the single
//! [`Authorizer::authorize`](crate::authorizer::Authorizer::authorize) call
//! and refuses everything else:
//!
//! 1. the contract registry resolves the `(method, path)` pair — a route
//!    without a declared contract is **denied** (`403`) before any handler
//!    logic runs;
//! 2. `public` routes (declared `access: public`, with their `publicBecause`)
//!    pass through — the token exchange honors its own rate limit, argon2id
//!    proof and audit;
//! 3. `signed-in` routes verify the bearer token, load fresh principal data
//!    through [`PrincipalSource`], check the delegation chain for agents, and
//!    evaluate the Cedar decision with the on-behalf-of actor as context;
//! 4. every decision — allow, deny, invalid token, undeclared route — is
//!    audited; an allow whose audit fails is downgraded to a deny (fail
//!    closed).
//!
//! The infrastructure routes (the OpenAPI document) are declared in the
//! guard's public list; they are the only requests that reach a handler
//! without a contract.
//!
//! # Examples
//!
//! Wiring the guard into an axum router:
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use axum::routing::get;
//! # async fn openapi() -> &'static str { "{}" }
//! # async fn make_router(guard: Arc<aioverload_iam::guard::Guard>) -> axum::Router {
//! let router = axum::Router::new()
//!     .route("/v0/ping", get(|| async { "pong" }))
//!     .route("/openapi.json", get(openapi))
//!     .layer(axum::middleware::from_fn_with_state(
//!         guard,
//!         aioverload_iam::guard::guard_middleware,
//!     ));
//! # router
//! # }
//! ```

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::SharedResult;
use crate::audit::{AuditEvent, AuditKind, AuditSink, BoxFuture};
use crate::authorizer::{AuthContext, Authorizer, Resource, bearer_token};
use crate::principal::{Actor, Principal, PrincipalKind};
use crate::token::TokenAuthority;

/// How a route may be accessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    /// Public: reachable before any authentication exists; the contract's
    /// `publicBecause` (rate limiting, argon2id proof, short-lived tokens,
    /// audit) is honored by the handler.
    Public,
    /// Signed-in: requires a valid bearer token and an allow from Cedar.
    SignedIn,
}

/// Where the resource id of a route's contract comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "from")]
pub enum ResourceSelector {
    /// A fixed id, e.g. `all` for collections or `new` for creations.
    Literal {
        /// The fixed resource id.
        id: String,
    },
    /// A path parameter of the route template.
    PathParam {
        /// The parameter name in the path template.
        name: String,
    },
    /// An optional query parameter; absent means the caller itself.
    QueryParam {
        /// The query parameter name.
        name: String,
    },
    /// The authenticated caller's own principal id.
    Caller,
}

/// The resource of a route's contract: its Cedar entity type and where its id
/// comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSpec {
    /// The Cedar entity type name, e.g. `Principal`, `Delegation`.
    pub kind: String,
    /// Where the resource id comes from.
    pub selector: ResourceSelector,
}

/// Who a route is for, as the policy generator turns it into Cedar
/// conditions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Who {
    /// Roles that grant access; any of them suffices.
    #[serde(default)]
    pub roles: Vec<String>,
    /// Whether the principal itself may act when it is the resource (the
    /// resource id equals the caller's id).
    #[serde(default)]
    pub self_resource: bool,
    /// Whether the resource owners may act: the principals the owning
    /// service's [`crate::resource::AttributeResolver`] names as the
    /// resource's owners, e.g. an environment's creator, a delegation's
    /// delegator and agent. Never derived from client input.
    ///
    /// Declare `owner` only on per-request resource routes (a path or query
    /// param id): on a literal-id collection route the resolver fails to
    /// parse the literal as a uuid and denies — fail-closed and
    /// misdeclare-safe, but an accidental trip.
    #[serde(default)]
    pub owner: bool,
    /// Whether the resource members may act: the principals the owning
    /// service's [`crate::resource::AttributeResolver`] names as the
    /// resource's members, e.g. a project's members beside its owner. Never
    /// derived from client input.
    ///
    /// The same fit as [`Who::owner`]: declare `members` only on
    /// per-request resource routes (a path or query param id) — a
    /// to-be-created resource on a collection route has no resolvable id,
    /// so no member set can be resolved for it.
    #[serde(default)]
    pub members: bool,
}

/// The action/resource contract a route declares with its OpenAPI annotation.
///
/// This is the data the policy generator consumes and the guard enforces;
/// parsed from the `x-aioverload-contract` extension of the operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteContract {
    /// The HTTP method, e.g. `GET`; filled by the contract parser from the
    /// operation's position in the document.
    #[serde(default)]
    pub method: String,
    /// The path template in OpenAPI syntax, e.g. `/v0/principals/{id}`;
    /// filled by the contract parser.
    #[serde(default)]
    pub path: String,
    /// Stable operation id, e.g. `read_principal`; filled by the contract
    /// parser from the operation's `operationId`.
    #[serde(default)]
    pub operation_id: String,
    /// The action id, e.g. `iam.principal.read`.
    pub action: String,
    /// The resource of the contract.
    pub resource: ResourceSpec,
    /// The access mode.
    pub access: Access,
    /// Who the route is for.
    pub who: Who,
}

impl RouteContract {
    /// The audit name of the route: `METHOD path`.
    #[must_use]
    pub fn route_name(&self) -> String {
        format!("{} {}", self.method, self.path)
    }
}

/// A resolved route: the contract plus the concrete path parameters.
#[derive(Debug)]
pub struct ResolvedRoute<'a> {
    /// The matched contract.
    pub contract: &'a RouteContract,
    /// The concrete values of the path template's `{param}` segments.
    pub path_params: BTreeMap<String, String>,
}

/// The registry of route contracts, resolved by method and path.
#[derive(Debug, Clone, Default)]
pub struct RouteRegistry {
    contracts: Vec<RouteContract>,
}

impl RouteRegistry {
    /// An empty registry: every route denies.
    #[must_use]
    pub fn new() -> Self {
        RouteRegistry {
            contracts: Vec::new(),
        }
    }

    /// Builds a registry from parsed contracts, in declaration order.
    #[must_use]
    pub fn from_contracts(contracts: Vec<RouteContract>) -> Self {
        RouteRegistry { contracts }
    }

    /// Every declared contract, in declaration order.
    #[must_use]
    pub fn contracts(&self) -> &[RouteContract] {
        &self.contracts
    }

    /// Resolves a concrete `(method, path)` to its contract and path params.
    #[must_use]
    pub fn resolve(&self, method: &str, path: &str) -> Option<ResolvedRoute<'_>> {
        self.contracts
            .iter()
            .filter(|contract| contract.method.eq_ignore_ascii_case(method))
            .find_map(|contract| {
                let path_params = match_template(&contract.path, path)?;
                Some(ResolvedRoute {
                    contract,
                    path_params,
                })
            })
    }
}

/// Matches a concrete path against an OpenAPI-style template, collecting the
/// `{param}` segments. Returns `None` on any mismatch.
fn match_template(template: &str, path: &str) -> Option<BTreeMap<String, String>> {
    let mut params = BTreeMap::new();
    let mut template_segments = template.trim_matches('/').split('/');
    let mut path_segments = path.trim_matches('/').split('/');
    loop {
        match (template_segments.next(), path_segments.next()) {
            (None, None) => return Some(params),
            (Some(template_segment), Some(path_segment)) => {
                if let Some(name) = template_segment
                    .strip_prefix('{')
                    .and_then(|segment| segment.strip_suffix('}'))
                {
                    if path_segment.is_empty() {
                        return None;
                    }
                    params.insert(name.to_string(), path_segment.to_string());
                } else if template_segment != path_segment {
                    return None;
                }
            }
            _ => return None,
        }
    }
}

/// A one-line query parameter parser: values are ids and simple tokens here,
/// never percent-encoded forms.
fn query_param(uri: &axum::http::Uri, name: &str) -> Option<String> {
    let query = uri.query()?;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            return Some(value.to_string());
        }
    }
    None
}

/// Fresh principal data, as the guard loads it per request. Implemented by
/// the host over its store; the library stays storage-free.
pub trait PrincipalSource: Send + Sync {
    /// Loads a principal by id: fresh roles, fresh scopes (for agents, the
    /// scopes of their active delegation), and the disabled flag.
    ///
    /// `Ok(None)` means the id matches no principal.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot answer; the guard fails closed.
    fn load(&self, id: Uuid) -> BoxFuture<'_, SharedResult<Option<PrincipalRecord>>>;

    /// Loads a delegation record by id, for the on-behalf-of chain check.
    ///
    /// The record's scopes are the delegation's **effective scopes**: its
    /// grants narrowed to the delegator's *current* scopes (the host's
    /// source of truth decides the narrowing, F3) — a delegator losing a
    /// scope strips it from every delegation they minted at the next read.
    /// A missing or failed read denies, never widens.
    ///
    /// `Ok(None)` means the delegation id matches no record.
    ///
    /// # Errors
    ///
    /// Returns an error when the store cannot answer; the guard fails closed.
    fn delegation(&self, id: Uuid) -> BoxFuture<'_, SharedResult<Option<DelegationRecord>>>;
}

/// A principal as loaded per request by the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalRecord {
    /// The principal id.
    pub id: Uuid,
    /// The kind.
    pub kind: PrincipalKind,
    /// The name.
    pub name: String,
    /// Fresh roles.
    pub roles: Vec<String>,
    /// Fresh scopes (for agents: the scopes of their active delegation).
    pub scopes: Vec<String>,
    /// Whether the principal is administratively disabled.
    pub disabled: bool,
}

/// A delegation record, as loaded for the chain check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRecord {
    /// The delegation id.
    pub id: Uuid,
    /// The agent the delegation was minted for.
    pub agent_id: Uuid,
    /// The delegator.
    pub delegator_id: Uuid,
    /// The kind of the delegator.
    pub delegator_kind: PrincipalKind,
    /// The delegation's effective scopes: its grants narrowed to the
    /// delegator's *current* scopes (F3) — what the delegation grants now;
    /// a scope the delegator no longer holds never appears here. A v0
    /// delegator is a human or a machine (ADR-0030); a legacy row whose
    /// delegator is an agent reads as the empty set, fail closed.
    pub scopes: Vec<String>,
    /// When the delegation expires.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// Whether the delegation was revoked.
    pub revoked: bool,
}

/// Everything the guard needs to decide: the contracts, the token authority,
/// the principal source, the authorizer and the audit sink.
pub struct Guard {
    registry: RouteRegistry,
    authority: Arc<TokenAuthority>,
    source: Arc<dyn PrincipalSource>,
    authorizer: Arc<Authorizer>,
    audit: Arc<dyn AuditSink>,
    /// The resource attribute resolver of the owning service, when this
    /// composition guards owner or member routes. `None` denies every
    /// `who.owner` and `who.members` contract — fail closed.
    attributes: Option<Arc<dyn crate::resource::AttributeResolver>>,
    /// Infrastructure routes reachable without a contract, e.g.
    /// `("GET", "/openapi.json")`. Everything else denies.
    public: Vec<(String, String)>,
    /// The service name audit events are attributed to.
    service: String,
}

impl Guard {
    /// Assembles the guard.
    #[must_use]
    pub fn new(
        contracts: Vec<RouteContract>,
        authority: Arc<TokenAuthority>,
        source: Arc<dyn PrincipalSource>,
        authorizer: Arc<Authorizer>,
        audit: Arc<dyn AuditSink>,
        public: Vec<(String, String)>,
        service: impl Into<String>,
    ) -> Self {
        Guard {
            registry: RouteRegistry::from_contracts(contracts),
            authority,
            source,
            authorizer,
            audit,
            attributes: None,
            public,
            service: service.into(),
        }
    }

    /// Registers the resource attribute resolver of the owning service —
    /// the composition step owner- and member-gated routes need. Without it
    /// every `who.owner` and `who.members` contract denies: fail closed.
    /// Call it with the owning service's resolver when the guarded routes
    /// gate on ownership or membership.
    #[must_use]
    pub fn attributes(
        mut self,
        attributes: Option<Arc<dyn crate::resource::AttributeResolver>>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    /// The registry of declared contracts.
    #[must_use]
    pub fn registry(&self) -> &RouteRegistry {
        &self.registry
    }

    /// Whether the pair is a declared public infrastructure route.
    fn is_public_infrastructure(&self, method: &str, path: &str) -> bool {
        self.public.iter().any(|(public_method, public_path)| {
            public_method.eq_ignore_ascii_case(method) && public_path == path
        })
    }

    /// Builds and audits the deny event for a request.
    async fn audit(&self, kind: AuditKind, event: AuditEvent) -> SharedResult<()> {
        self.audit.audit(&event).await.inspect_err(|error| {
            tracing::warn!(kind = ?kind, error = %error, "the audit sink rejected an event");
        })
    }

    /// The full guard decision for one request, extracted for tests.
    async fn decide(
        &self,
        method: &str,
        path: &str,
        uri: &axum::http::Uri,
        headers: &HeaderMap,
        remote: Option<SocketAddr>,
    ) -> GuardDecision {
        if self.is_public_infrastructure(method, path) {
            return GuardDecision::PassThrough;
        }
        let Some(resolved) = self.registry.resolve(method, path) else {
            return GuardDecision::Undeclared;
        };
        let contract = resolved.contract;
        if contract.access == Access::Public {
            // The declared public door: rate limiting, credential proof and
            // audit are the handler's contract, audited there.
            return GuardDecision::PassThrough;
        }

        let token = match bearer_token(headers) {
            Ok(token) => token,
            Err(error) => return GuardDecision::NoToken(error.to_string()),
        };
        let claims = match self.authority.verify(&token) {
            Ok(claims) => claims,
            Err(error) => return GuardDecision::BadToken(error.to_string()),
        };

        let record = match self.source.load(claims.subject).await {
            Ok(Some(record)) => record,
            Ok(None) => return GuardDecision::UnknownPrincipal(claims.subject),
            Err(error) => {
                return GuardDecision::SourceError {
                    action: contract.action.to_string(),
                    reason: error.to_string(),
                };
            }
        };

        let context = AuthContext {
            actor: claims.on_behalf_of.clone(),
            source: remote
                .map(|address| address.to_string())
                .unwrap_or_default(),
            method: method.to_string(),
            path: path.to_string(),
        };

        // Agents act through a delegation: the named delegation must exist,
        // be unrevoked and unexpired, and the token's scopes must still be a
        // subset of what it grants.
        let mut scopes = record.scopes.clone();
        let mut actor = claims.on_behalf_of.clone();
        if let Some(chain) = &claims.on_behalf_of
            && let Some(delegation_id) = chain.delegation_id
        {
            match self.source.delegation(delegation_id).await {
                Ok(Some(delegation)) => {
                    if delegation.revoked {
                        return GuardDecision::Denied {
                            principal_id: Some(claims.subject),
                            action: contract.action.to_string(),
                            resource: resource_name(contract, uri, &claims.subject),
                            reason: "the delegation was revoked".into(),
                            context,
                        };
                    }
                    if delegation.expires_at <= chrono::Utc::now() {
                        return GuardDecision::Denied {
                            principal_id: Some(claims.subject),
                            action: contract.action.to_string(),
                            resource: resource_name(contract, uri, &claims.subject),
                            reason: "the delegation expired".into(),
                            context,
                        };
                    }
                    // Fresh scopes: the delegation record is the source
                    // of truth over the token's claims.
                    scopes = delegation.scopes.clone();
                    actor = Some(Actor {
                        id: delegation.delegator_id,
                        kind: delegation.delegator_kind,
                        delegation_id: Some(delegation.id),
                    });
                }
                Ok(None) => {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, &claims.subject),
                        reason: "the delegation no longer exists".into(),
                        context,
                    };
                }
                Err(error) => {
                    return GuardDecision::SourceError {
                        action: contract.action.to_string(),
                        reason: error.to_string(),
                    };
                }
            }
        }

        let principal = Principal {
            id: record.id,
            kind: record.kind,
            name: record.name,
            roles: record.roles.iter().cloned().collect(),
            scopes: scopes.iter().cloned().collect(),
            on_behalf_of: actor,
            disabled: record.disabled,
        };
        let principal_id = principal.id;
        let mut resource =
            match resolve_resource(contract, &resolved.path_params, uri, principal_id) {
                Ok(resource) => resource,
                Err(error) => {
                    return GuardDecision::SourceError {
                        action: contract.action.to_string(),
                        reason: error.to_string(),
                    };
                }
            };
        let mut context = context;
        context.actor = principal.on_behalf_of.clone();
        // Owner- and member-gated contracts resolve the resource's
        // attributes from the owning service at decision time — never from
        // client input. Every failure denies; an audited deny can only be
        // wrong about *denying*.
        if contract.who.owner || contract.who.members {
            match self.attributes.as_ref() {
                None => {
                    return GuardDecision::Denied {
                        principal_id: Some(principal_id),
                        action: contract.action.to_string(),
                        resource: format!("{}::{}", resource.kind, resource.id),
                        reason: "the route gates on resource ownership or membership but no attribute resolver is registered"
                            .to_string(),
                        context,
                    }
                }
                Some(resolver) => match resolver.resolve(&resource.kind, &resource.id).await {
                    Ok(Some(attributes)) => resource.attributes = Some(attributes),
                    Ok(None) => {
                        return GuardDecision::Denied {
                            principal_id: Some(principal_id),
                            action: contract.action.to_string(),
                            resource: format!("{}::{}", resource.kind, resource.id),
                            reason: "the resource is unknown to the attribute resolver".into(),
                            context,
                        }
                    }
                    Err(error) => {
                        return GuardDecision::SourceError {
                            action: contract.action.to_string(),
                            reason: format!("the resource attributes could not be resolved: {error}"),
                        }
                    }
                },
            }
        }
        let decision = self
            .authorizer
            .authorize(&principal, &contract.action, &resource, &context)
            .await;
        if decision.allowed {
            GuardDecision::Allowed {
                principal,
                action: contract.action.to_string(),
                resource: format!("{}::{}", resource.kind, resource.id),
                reason: decision.reason,
                context,
            }
        } else {
            GuardDecision::Denied {
                principal_id: Some(principal_id),
                action: contract.action.to_string(),
                resource: format!("{}::{}", resource.kind, resource.id),
                reason: decision.reason,
                context,
            }
        }
    }
}

/// The guard's verdict for one request, before it becomes a response.
#[derive(Debug)]
enum GuardDecision {
    /// Infrastructure route or declared public route: no guard decision.
    PassThrough,
    /// No declared contract for the route.
    Undeclared,
    /// No bearer token where one is required.
    NoToken(String),
    /// The token failed verification.
    BadToken(String),
    /// The token's subject matches no principal.
    UnknownPrincipal(Uuid),
    /// A data source the decision needed failed (the principal source, the
    /// resource attribute resolver); fail closed. The action names what was
    /// being attempted for the audit trail.
    SourceError { action: String, reason: String },
    /// Cedar (or the guard) denied.
    Denied {
        /// The principal, when known.
        principal_id: Option<Uuid>,
        /// The action.
        action: String,
        /// The resource as `Type::id`.
        resource: String,
        /// Why.
        reason: String,
        /// The context.
        context: AuthContext,
    },
    /// Cedar allowed; the principal travels on to the handler.
    Allowed {
        /// The enriched principal.
        principal: Principal,
        /// The action.
        action: String,
        /// The resource as `Type::id`.
        resource: String,
        /// The satisfying policies.
        reason: String,
        /// The context.
        context: AuthContext,
    },
}

/// Resolves a contract's resource from the request.
fn resolve_resource(
    contract: &RouteContract,
    path_params: &BTreeMap<String, String>,
    uri: &axum::http::Uri,
    caller: Uuid,
) -> SharedResult<Resource> {
    let id = match &contract.resource.selector {
        ResourceSelector::Literal { id } => id.clone(),
        ResourceSelector::PathParam { name } => path_params
            .get(name)
            .cloned()
            .ok_or_else(|| format!("the path parameter `{name}` is missing"))?,
        ResourceSelector::QueryParam { name } => {
            query_param(uri, name).unwrap_or_else(|| caller.to_string())
        }
        ResourceSelector::Caller => caller.to_string(),
    };
    Ok(Resource::new(contract.resource.kind.clone(), id))
}

/// The audit resource name for early denials, before a resource resolves.
fn resource_name(contract: &RouteContract, uri: &axum::http::Uri, caller: &Uuid) -> String {
    match resolve_resource(contract, &BTreeMap::new(), uri, *caller) {
        Ok(resource) => format!("{}::{}", resource.kind, resource.id),
        Err(_) => contract.route_name(),
    }
}

/// The guard middleware: run it with
/// `axum::middleware::from_fn_with_state(guard, guard_middleware)`, and serve
/// with `into_make_service_with_connect_info::<SocketAddr>()` so the origin
/// address reaches the audit trail.
///
/// Deny by default, audit everything, fail closed.
pub async fn guard_middleware(
    State(guard): State<Arc<Guard>>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    mut request: Request,
    next: Next,
) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let uri = request.uri().clone();
    // built once: every denial below reports this request, whatever the reason
    let denial = DenialContext::of(&request, &method, &path);
    let decision = guard
        .decide(&method, &path, &uri, request.headers(), Some(remote))
        .await;
    let span = tracing::debug_span!("iam.guard", method = %method, path = %path);
    async {
        match decision {
            GuardDecision::PassThrough => next.run(request).await,
            GuardDecision::Undeclared => {
                let reason = format!(
                    "no action/resource contract is declared for {method} {path}; undeclared routes are denied"
                );
                let event = AuditEvent::new(AuditKind::Deny, &guard.service)
                    .with_action("iam.route.undeclared")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone())
                    .with_context("method", &method)
                    .with_context("path", &path)
                    .with_context("source", remote.to_string());
                if let Err(error) = guard.audit(AuditKind::Deny, event).await {
                    tracing::error!(error = %error, "undeclared-route deny could not be audited");
                }
                denied(&denial, StatusCode::FORBIDDEN, reason)
            }
            GuardDecision::NoToken(reason) | GuardDecision::BadToken(reason) => {
                let event = AuditEvent::new(AuditKind::Deny, &guard.service)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone())
                    .with_context("method", &method)
                    .with_context("path", &path)
                    .with_context("source", remote.to_string());
                if let Err(error) = guard.audit(AuditKind::Deny, event).await {
                    tracing::error!(error = %error, "authentication deny could not be audited");
                }
                denied(&denial, StatusCode::UNAUTHORIZED, reason)
            }
            GuardDecision::UnknownPrincipal(id) => {
                let reason = "the token speaks for an unknown principal".to_string();
                let event = AuditEvent::new(AuditKind::Deny, &guard.service)
                    .for_principal(id)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone())
                    .with_context("method", &method)
                    .with_context("path", &path)
                    .with_context("source", remote.to_string());
                if let Err(error) = guard.audit(AuditKind::Deny, event).await {
                    tracing::error!(error = %error, "unknown-principal deny could not be audited");
                }
                denied(&denial, StatusCode::UNAUTHORIZED, reason)
            }
            GuardDecision::SourceError { action, reason } => {
                let event = AuditEvent::new(AuditKind::Deny, &guard.service)
                    .with_action(action.clone())
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone())
                    .with_context("method", &method)
                    .with_context("path", &path)
                    .with_context("source", remote.to_string());
                if let Err(error) = guard.audit(AuditKind::Deny, event).await {
                    tracing::error!(error = %error, "source-error deny could not be audited");
                }
                denied(&denial, StatusCode::SERVICE_UNAVAILABLE, reason)
            }
            GuardDecision::Denied {
                principal_id,
                action,
                resource,
                reason,
                context,
            } => {
                let mut event = AuditEvent::new(AuditKind::Deny, &guard.service)
                    .with_action(action.clone())
                    .with_resource(resource)
                    .with_reason(reason.clone())
                    .with_context("method", &method)
                    .with_context("path", &path)
                    .with_context("source", remote.to_string());
                if let Some(id) = principal_id {
                    event = event.for_principal(id);
                }
                if let Some(actor) = &context.actor {
                    event = event.with_context("actor_id", actor.id.to_string());
                }
                if let Err(error) = guard.audit(AuditKind::Deny, event).await {
                    tracing::error!(error = %error, "authorization deny could not be audited");
                }
                denied(&denial, StatusCode::FORBIDDEN, reason)
            }
            GuardDecision::Allowed {
                principal,
                action,
                resource,
                reason,
                context,
            } => {
                let mut event = AuditEvent::new(AuditKind::Allow, &guard.service)
                    .for_principal(principal.id)
                    .with_action(action)
                    .with_resource(resource)
                    .with_reason(reason)
                    .with_context("method", &method)
                    .with_context("path", &path)
                    .with_context("source", remote.to_string());
                if let Some(actor) = &context.actor {
                    event = event.with_context("actor_id", actor.id.to_string());
                }
                if let Err(error) = guard.audit(AuditKind::Allow, event).await {
                    // Fail closed: a decision that cannot be audited is not
                    // allowed to stand.
                    return denied(
                        &denial,
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("the allow could not be audited, so it was withdrawn: {error}"),
                    );
                }
                request.extensions_mut().insert(principal);
                next.run(request).await
            }
        }
    }
    .instrument(span)
    .await
}

/// The request a denial answers: its id and its route, so the line is joinable
/// whatever the filter. Built once at middleware entry, because the guard's own
/// span is `debug` — at a `warn` filter this context is all an operator sees.
struct DenialContext<'a> {
    /// The id `instrument_requests` assigned (`aioverload_shared::http`).
    request_id: String,
    /// The request method, borrowed from the middleware's own local.
    method: &'a str,
    /// The request path, borrowed from the middleware's own local.
    path: &'a str,
}

impl<'a> DenialContext<'a> {
    /// Takes the method and path the middleware already holds, so a request
    /// costs no second copy of either — the id is the only value read off the
    /// request, and the only allocation here. The id is empty when the router
    /// is served without `instrument_requests`.
    fn of(request: &Request, method: &'a str, path: &'a str) -> Self {
        DenialContext {
            request_id: request
                .extensions()
                .get::<aioverload_shared::http::RequestId>()
                .map(|id| id.as_str().to_owned())
                .unwrap_or_default(),
            method,
            path,
        }
    }
}

/// A JSON denial response.
fn denied(denial: &DenialContext<'_>, status: StatusCode, reason: String) -> Response {
    // warn, not debug: a denial is a fact of security, not detail; the id and
    // the route make it joinable at any filter
    tracing::warn!(
        status = %status,
        reason = %reason,
        method = %denial.method,
        path = %denial.path,
        request_id = %denial.request_id,
        "the guard denied a request"
    );
    (status, axum::Json(json!({ "error": reason }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_match_with_params() {
        let params = match_template("/v0/principals/{id}/roles", "/v0/principals/42/roles");
        assert_eq!(
            params
                .as_ref()
                .map(|params| params.get("id").map(String::as_str)),
            Some(Some("42"))
        );
        assert!(match_template("/v0/principals", "/v0/principals").is_some());
        assert!(match_template("/v0/principals", "/v0/principals/7").is_none());
        assert!(match_template("/v0/principals/7", "/v0/principals").is_none());
        assert!(match_template("/v0/principals/{id}", "/v0/audit").is_none());
        assert!(match_template("/v0", "/v0").is_some());
        assert!(match_template("/", "/").is_some());
    }

    #[test]
    fn templates_reject_empty_params() {
        assert!(match_template("/v0/principals/{id}", "/v0/principals/").is_none());
    }

    fn contract(method: &str, path: &str) -> RouteContract {
        RouteContract {
            method: method.to_string(),
            path: path.to_string(),
            operation_id: "test".to_string(),
            action: "iam.test".to_string(),
            resource: ResourceSpec {
                kind: "Principal".to_string(),
                selector: ResourceSelector::Literal {
                    id: "all".to_string(),
                },
            },
            access: Access::SignedIn,
            who: Who {
                roles: vec!["org-admin".to_string()],
                self_resource: false,
                owner: false,
                members: false,
            },
        }
    }

    #[test]
    fn registry_resolves_methods_and_params() {
        let registry = RouteRegistry::from_contracts(vec![
            contract("GET", "/v0/principals"),
            contract("GET", "/v0/principals/{id}"),
        ]);
        let resolved = registry.resolve("GET", "/v0/principals");
        assert!(resolved.is_some());
        let resolved = registry.resolve("get", "/v0/principals");
        assert!(resolved.is_some(), "method matching is case-insensitive");
        let resolved = registry
            .resolve("GET", "/v0/principals/0192-uuid")
            .expect("the parameterized route resolves");
        assert_eq!(
            resolved.path_params.get("id").map(String::as_str),
            Some("0192-uuid")
        );
        assert!(registry.resolve("POST", "/v0/principals").is_none());
        assert!(registry.resolve("GET", "/v0/undeclared").is_none());
    }

    #[test]
    fn empty_registry_denies_everything() {
        let registry = RouteRegistry::new();
        assert!(registry.resolve("GET", "/v0/principals").is_none());
        assert!(registry.contracts().is_empty());
    }

    #[test]
    fn contracts_roundtrip_through_the_extension_json() -> SharedResult<()> {
        let contract = RouteContract {
            method: "POST".to_string(),
            path: "/v0/nats-credentials".to_string(),
            operation_id: "mint_nats_credentials".to_string(),
            action: "iam.nats.mint".to_string(),
            resource: ResourceSpec {
                kind: "NatsCredentials".to_string(),
                selector: ResourceSelector::QueryParam {
                    name: "principal_id".to_string(),
                },
            },
            access: Access::SignedIn,
            who: Who {
                roles: vec!["org-admin".to_string()],
                self_resource: true,
                owner: false,
                members: false,
            },
        };
        let json = serde_json::to_value(&contract)?;
        assert_eq!(json["access"], "signed_in");
        assert_eq!(json["resource"]["selector"]["from"], "query_param");
        let parsed: RouteContract = serde_json::from_value(json)?;
        assert_eq!(parsed, contract);
        Ok(())
    }

    #[test]
    fn query_parameters_are_parsed_minimally() -> SharedResult<()> {
        let uri: axum::http::Uri = "/v0/nats-credentials?principal_id=abc&other=1".parse()?;
        assert_eq!(query_param(&uri, "principal_id").as_deref(), Some("abc"));
        assert_eq!(query_param(&uri, "missing"), None);
        let bare: axum::http::Uri = "/v0/nats-credentials".parse()?;
        assert_eq!(query_param(&bare, "principal_id"), None);
        Ok(())
    }
}
