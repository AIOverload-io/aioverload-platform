//! The platform guard wiring: how a service that is not the iam server
//! mounts the real iam guard over its own routes.
//!
//! Everything here composes iam's pieces — its [`RouteRegistry`], its
//! [`Authorizer`] (the Cedar decision), its [`AuditEvent`] bus sink, its
//! [`Principal`] enrichment — with the two pieces iam's API surface does
//! not provide to a foreign service:
//!
//! 1. **Token verification with iam's own public-key verifier.** iam
//!    ships [`TokenVerifier`] —
//!    public-key-only PASETO v4 verification, the same type its
//!    `TokenAuthority` holds and delegates to, so issuer and consumer
//!    verify identically by construction (ADR-0012). The workflows service
//!    constructs it from the platform's published public key
//!    (`guard.token_public_key`, base64); the signing secret never
//!    leaves iam. iam's `Guard::new` still takes the concrete
//!    `TokenAuthority` — constructible only from a matching signing
//!    pair — so a public-key-only consumer cannot compose it; this
//!    module remains the composition, now verifying with iam's own
//!    verifier instead of a consumer-side copy.
//! 2. **Fresh principal data.** iam's
//!    [`PrincipalSource`](aioverload_iam::guard::PrincipalSource) trait
//!    is host-implemented over the host's store; the workflows service has no
//!    principals store, and the trait carries no caller credential for
//!    an HTTP lookup. iam's own contract answers the wiring: `GET
//!    /v0/principals/{id}` is `org-admin` **or self**, so the caller's
//!    own bearer token is exactly the privilege needed to read the
//!    caller's fresh record. [`IamPrincipalSource`] performs that
//!    self-read per request — fresh roles, fresh scopes, the disabled
//!    flag, straight from iam's source of truth, and iam audits the
//!    read like any other decision.
//!
//! The middleware ([`guard_middleware`]) mirrors iam's
//! `aioverload_iam::guard::guard_middleware` decision for decision:
//! public infrastructure passes, an undeclared route is denied `403`
//! before any handler logic runs, authentication failures are `401`,
//! principal-source failures fail closed (`503`), every decision —
//! allow and deny — lands on the audit bus, and an allow that cannot be
//! audited is withdrawn. The integration test proves the observable
//! behavior against the real iam server over real tokens.
//!
//! **Delegated agent tokens pass — through a verified chain.** iam's
//! introspection route (`GET /v0/delegations/{id}`, ADR-0012) lets the
//! workflows verify a delegation the way iam's own guard does through its
//! store: [`IamDelegationSource`] reads the record per request with the
//! caller's own token, and the guard checks the whole chain — the
//! delegation exists, is unrevoked and unexpired, the token's agent and
//! delegator match the record, and the token's scopes are a subset of
//! the delegation's. Any failure denies, audited with the reason
//! naming it.
//!
//! **How a valid agent then exercises the delegator's authority**
//! (the launcher's core flow): the decision principal is the
//! **delegator** — evaluate-on-behalf-of. An agent acts on behalf of a
//! principal with a strictly smaller subset of its authority, so the
//! Cedar evaluation anchors on the delegator (owner clauses name
//! owners, and the delegator is who the agent acts for), with the
//! delegator's **roles stripped** (roles are not delegated — no admin
//! escalation through a chain) and the **delegation's fresh scopes**
//! on the principal (the record is the source of truth over the
//! token's claims, mirroring iam's own guard). The acting agent's
//! identity is never lost: the audit events name the token's subject —
//! the agent — as the principal, the delegator as the actor, and the
//! delegation record id, and the handler receives the substituted
//! principal, so an environment created by an agent is owned by its
//! delegator. iam's own guard keeps the agent as the Cedar principal,
//! which works there because both parties are owners of a delegation
//! resource; an environment's owner is its creator alone, so the
//! substitution is what makes ownership reachable for delegated
//! agents within the committed policy vocabulary.
//!
//! [`RouteRegistry`]: aioverload_iam::guard::RouteRegistry
//! [`Authorizer`]: aioverload_iam::authorizer::Authorizer
//! [`AuditEvent`]: aioverload_iam::audit::AuditEvent
//! [`Principal`]: aioverload_iam::principal::Principal

use std::sync::Arc;
use std::time::Duration;

use aioverload_iam::audit::AuditEvent;
use aioverload_shared::SharedResult;
use std::str::FromStr;
use uuid::Uuid;

pub use aioverload_iam::token::{TokenClaims, TokenVerifier};

/// The assembled guard state: everything a decision needs, the
/// consumer-side twin of iam's `aioverload_iam::guard::Guard`.
pub struct GuardState {
    /// The registry of this service's route contracts — iam's own type,
    /// built from this service's OpenAPI document.
    registry: aioverload_iam::guard::RouteRegistry,
    /// The verify-only half of the platform token authority.
    tokens: TokenVerifier,
    /// The per-request principal loader, reading iam with the caller's
    /// token.
    principals: IamPrincipalSource,
    /// The per-request delegation loader, reading iam's introspection
    /// route with the caller's own token — the chain verification.
    delegations: IamDelegationSource,
    /// The Cedar decision engine over the committed baseline.
    authorizer: Arc<aioverload_iam::authorizer::Authorizer>,
    /// The audit sink: the platform bus publisher, whose events iam's
    /// subscriber persists into the queryable trail.
    audit: Arc<dyn aioverload_iam::audit::AuditSink>,
    /// The resource attribute resolver of the owning service, when this
    /// composition guards owner or member routes. `None` denies every
    /// `who.owner` and `who.members` contract — fail closed (ADR-0012).
    attributes: Option<Arc<dyn aioverload_iam::resource::AttributeResolver>>,
    /// Infrastructure routes reachable without a contract, e.g.
    /// `("GET", "/openapi.json")`. Everything else denies.
    public: Vec<(String, String)>,
}

impl GuardState {
    /// Assembles the guard state.
    #[must_use]
    pub fn new(
        contracts: Vec<aioverload_iam::guard::RouteContract>,
        tokens: TokenVerifier,
        principals: IamPrincipalSource,
        delegations: IamDelegationSource,
        authorizer: Arc<aioverload_iam::authorizer::Authorizer>,
        audit: Arc<dyn aioverload_iam::audit::AuditSink>,
        public: Vec<(String, String)>,
    ) -> Self {
        GuardState {
            registry: aioverload_iam::guard::RouteRegistry::from_contracts(contracts),
            tokens,
            principals,
            delegations,
            authorizer,
            audit,
            attributes: None,
            public,
        }
    }

    /// Registers the resource attribute resolver of the owning service —
    /// the composition step owner- and member-gated routes need
    /// (ADR-0012). Without it every `who.owner` and `who.members`
    /// contract denies: fail closed.
    #[must_use]
    pub fn attributes(
        mut self,
        attributes: Option<Arc<dyn aioverload_iam::resource::AttributeResolver>>,
    ) -> Self {
        self.attributes = attributes;
        self
    }

    /// The registry of declared contracts.
    #[must_use]
    pub fn registry(&self) -> &aioverload_iam::guard::RouteRegistry {
        &self.registry
    }

    /// Whether the pair is a declared public infrastructure route.
    fn is_public_infrastructure(&self, method: &str, path: &str) -> bool {
        self.public.iter().any(|(public_method, public_path)| {
            public_method.eq_ignore_ascii_case(method) && public_path == path
        })
    }

    /// The full guard decision for one request, extracted for tests —
    /// iam's `Guard::decide` mirrored decision for decision, with the
    /// chain verified through iam's introspection route instead of a
    /// store, and the owner attributes resolved from this service's
    /// own data.
    async fn decide(
        &self,
        method: &str,
        path: &str,
        uri: &axum::http::Uri,
        headers: &axum::http::HeaderMap,
        remote: Option<std::net::SocketAddr>,
    ) -> GuardDecision {
        if self.is_public_infrastructure(method, path) {
            return GuardDecision::PassThrough;
        }
        let Some(resolved) = self.registry.resolve(method, path) else {
            return GuardDecision::Undeclared;
        };
        let contract = resolved.contract;
        if contract.access == aioverload_iam::guard::Access::Public {
            return GuardDecision::PassThrough;
        }

        let Ok(token) = aioverload_iam::authorizer::bearer_token(headers) else {
            return GuardDecision::NoToken;
        };
        let Ok(claims) = self.tokens.verify(&token) else {
            return GuardDecision::BadToken;
        };

        // Agents act through a delegation; a chain that cannot even be
        // looked up is denied before anything else — never guessed at.
        let chain = match &claims.on_behalf_of {
            None if claims.kind == aioverload_iam::principal::PrincipalKind::Agent => {
                return GuardDecision::Denied {
                    principal_id: Some(claims.subject),
                    action: contract.action.to_string(),
                    resource: resource_name(contract, uri, claims.subject),
                    reason: "an agent always acts through a delegation; the token names none"
                        .to_string(),
                    context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                };
            }
            Some(actor) if actor.delegation_id.is_none() => {
                return GuardDecision::Denied {
                    principal_id: Some(claims.subject),
                    action: contract.action.to_string(),
                    resource: resource_name(contract, uri, claims.subject),
                    reason:
                        "the token names an actor without a delegation record id — the chain cannot be verified"
                            .to_string(),
                    context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                };
            }
            Some(actor) => actor
                .delegation_id
                .map(|delegation_id| (actor.clone(), delegation_id)),
            None => None,
        };

        let record = match self.principals.load(claims.subject, &token).await {
            Ok(record) => record,
            Err(error) => {
                return GuardDecision::SourceError {
                    action: contract.action.to_string(),
                    reason: format!("the principal read from the iam API failed: {error}"),
                };
            }
        };
        let Some(record) = record else {
            return GuardDecision::UnknownPrincipal(claims.subject);
        };

        // The delegation chain: verify it against iam's fresh record,
        // then exercise the delegator's authority — never the agent's
        // own (an agent holds no roles), and never more than the
        // delegation grants.
        let principal = match chain {
            None => aioverload_iam::principal::Principal {
                id: record.id,
                kind: record.kind,
                name: record.name,
                roles: record.roles.iter().cloned().collect(),
                scopes: record.scopes.iter().cloned().collect(),
                on_behalf_of: None,
                disabled: record.disabled,
            },
            Some((actor, delegation_id)) => {
                let delegation = match self.delegations.load(delegation_id, &token).await {
                    Ok(Some(delegation)) => delegation,
                    Ok(None) => {
                        return GuardDecision::Denied {
                            principal_id: Some(claims.subject),
                            action: contract.action.to_string(),
                            resource: resource_name(contract, uri, claims.subject),
                            reason: "the delegation no longer exists".to_string(),
                            context: early_context(
                                claims.on_behalf_of.clone(),
                                remote,
                                method,
                                path,
                            ),
                        };
                    }
                    Err(error) => {
                        return GuardDecision::SourceError {
                            action: contract.action.to_string(),
                            reason: error.to_string(),
                        };
                    }
                };
                if delegation.revoked {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason: "the delegation was revoked".to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if delegation.expires_at <= chrono::Utc::now() {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason: "the delegation expired".to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if delegation.agent_id != claims.subject {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason:
                            "the token's agent does not match its delegation — the chain is broken"
                                .to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if delegation.delegator_id != actor.id {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason:
                            "the token's delegator does not match its delegation — the chain is broken"
                                .to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                if !claims
                    .scopes
                    .iter()
                    .all(|scope| delegation.scopes.contains(scope))
                {
                    return GuardDecision::Denied {
                        principal_id: Some(claims.subject),
                        action: contract.action.to_string(),
                        resource: resource_name(contract, uri, claims.subject),
                        reason: "the token's scopes exceed its delegation".to_string(),
                        context: early_context(claims.on_behalf_of.clone(), remote, method, path),
                    };
                }
                // Evaluate on behalf of: the delegator is the authority
                // being exercised, so the decision anchors on the
                // delegator — owner clauses name owners, and the agent
                // acts for the delegator, not for itself. Roles are
                // never delegated (they are stripped, so a delegation
                // cannot carry org-admin through), and the delegation's
                // fresh scopes ride the principal (the record is the
                // source of truth over the token's claims).
                aioverload_iam::principal::Principal {
                    id: delegation.delegator_id,
                    kind: actor.kind,
                    name: record.name,
                    roles: std::collections::BTreeSet::new(),
                    scopes: delegation.scopes.iter().cloned().collect(),
                    on_behalf_of: Some(aioverload_iam::principal::Actor {
                        id: delegation.delegator_id,
                        kind: actor.kind,
                        delegation_id: Some(delegation.delegation_id),
                    }),
                    disabled: record.disabled,
                }
            }
        };
        let subject = claims.subject;
        let principal_id = principal.id;
        let delegation_id = claims.on_behalf_of.as_ref().and_then(|a| a.delegation_id);
        let Ok(mut resource) = resolve_resource(contract, &resolved.path_params, uri, principal_id)
        else {
            return GuardDecision::SourceError {
                action: contract.action.to_string(),
                reason: "the route's resource id could not be resolved from the request"
                    .to_string(),
            };
        };
        let context = aioverload_iam::authorizer::AuthContext {
            actor: principal.on_behalf_of.clone(),
            source: remote
                .map(|address| address.to_string())
                .unwrap_or_default(),
            method: method.to_string(),
            path: path.to_string(),
        };
        // Owner- and member-gated contracts resolve the resource's
        // attributes from the owning service at decision time — never
        // from client input. Every failure denies; attributes can only
        // grant the owner and members arms, never widen beyond them
        // (ADR-0012).
        if contract.who.owner || contract.who.members {
            match self.attributes.as_ref() {
                None => {
                    return GuardDecision::Denied {
                        principal_id: Some(subject),
                        action: contract.action.to_string(),
                        resource: format!("{}::{}", resource.kind, resource.id),
                        reason:
                            "the route gates on resource ownership or membership but no attribute resolver is registered"
                                .to_string(),
                        context,
                    };
                }
                Some(resolver) => match resolver.resolve(&resource.kind, &resource.id).await {
                    Ok(Some(attributes)) => resource.attributes = Some(attributes),
                    Ok(None) => {
                        return GuardDecision::Denied {
                            principal_id: Some(subject),
                            action: contract.action.to_string(),
                            resource: format!("{}::{}", resource.kind, resource.id),
                            reason: "the resource is unknown to the attribute resolver".to_string(),
                            context,
                        };
                    }
                    Err(error) => {
                        return GuardDecision::SourceError {
                            action: contract.action.to_string(),
                            reason: format!(
                                "the resource attributes could not be resolved: {error}"
                            ),
                        };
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
                subject,
                delegation_id,
                action: contract.action.to_string(),
                resource: format!("{}::{}", resource.kind, resource.id),
                reason: decision.reason,
                context,
            }
        } else {
            GuardDecision::Denied {
                principal_id: Some(subject),
                action: contract.action.to_string(),
                resource: format!("{}::{}", resource.kind, resource.id),
                reason: decision.reason,
                context,
            }
        }
    }
}

/// The guard's verdict for one request, before it becomes a response —
/// iam's decision shapes, one-for-one.
#[derive(Debug)]
enum GuardDecision {
    /// Infrastructure route or declared public route: no guard decision.
    PassThrough,
    /// No declared contract for the route.
    Undeclared,
    /// No bearer token where one is required.
    NoToken,
    /// The token failed verification.
    BadToken,
    /// The token's subject matches no principal iam knows.
    UnknownPrincipal(Uuid),
    /// A data source the decision needed failed — the principal source,
    /// the delegation introspection, the resource attribute resolver.
    /// Fail closed; the action names what was being attempted.
    SourceError {
        /// The action that was being attempted.
        action: String,
        /// Why the source failed.
        reason: String,
    },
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
        context: aioverload_iam::authorizer::AuthContext,
    },
    /// Cedar allowed; the principal travels on to the handler.
    Allowed {
        /// The enriched principal the decision evaluated — for a
        /// delegated agent, the substituted delegator principal.
        principal: aioverload_iam::principal::Principal,
        /// The token's subject: the principal that presented the
        /// credential (the agent, for a delegated token) — audit
        /// attribution never follows the substitution.
        subject: Uuid,
        /// The delegation record id, for a delegated token.
        delegation_id: Option<Uuid>,
        /// The action.
        action: String,
        /// The resource as `Type::id`.
        resource: String,
        /// The satisfying policies.
        reason: String,
        /// The context.
        context: aioverload_iam::authorizer::AuthContext,
    },
}

/// The audit resource name for early denials, before a resource
/// resolves — iam's own `resource_name`, mirrored.
fn resource_name(
    contract: &aioverload_iam::guard::RouteContract,
    uri: &axum::http::Uri,
    caller: Uuid,
) -> String {
    match resolve_resource(contract, &std::collections::BTreeMap::new(), uri, caller) {
        Ok(resource) => format!("{}::{}", resource.kind, resource.id),
        Err(_) => contract.route_name(),
    }
}

/// The context for early denials (before any principal loads) — iam's
/// shape, with the on-behalf-of actor the token named, when it did.
fn early_context(
    actor: Option<aioverload_iam::principal::Actor>,
    remote: Option<std::net::SocketAddr>,
    method: &str,
    path: &str,
) -> aioverload_iam::authorizer::AuthContext {
    aioverload_iam::authorizer::AuthContext {
        actor,
        source: remote
            .map(|address| address.to_string())
            .unwrap_or_default(),
        method: method.to_string(),
        path: path.to_string(),
    }
}

/// Resolves a contract's resource from the request — the consumer-side
/// mirror of iam's private `resolve_resource`: the same selectors, the
/// same fallbacks.
fn resolve_resource(
    contract: &aioverload_iam::guard::RouteContract,
    path_params: &std::collections::BTreeMap<String, String>,
    uri: &axum::http::Uri,
    caller: Uuid,
) -> SharedResult<aioverload_iam::authorizer::Resource> {
    let id = match &contract.resource.selector {
        aioverload_iam::guard::ResourceSelector::Literal { id } => id.clone(),
        aioverload_iam::guard::ResourceSelector::PathParam { name } => path_params
            .get(name)
            .cloned()
            .ok_or_else(|| format!("the path parameter `{name}` is missing"))?,
        aioverload_iam::guard::ResourceSelector::QueryParam { name } => {
            query_param(uri, name).unwrap_or_else(|| caller.to_string())
        }
        aioverload_iam::guard::ResourceSelector::Caller => caller.to_string(),
    };
    Ok(aioverload_iam::authorizer::Resource::new(
        contract.resource.kind.clone(),
        id,
    ))
}

/// A one-line query parameter parser: values are ids and simple tokens
/// here, never percent-encoded forms — iam's own `query_param`, mirrored.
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

/// The public infrastructure routes reachable without a contract: the
/// OpenAPI document and the health probe. Everything else goes through
/// the guard.
#[must_use]
pub fn public_routes() -> Vec<(String, String)> {
    vec![
        ("GET".to_string(), "/openapi.json".to_string()),
        ("GET".to_string(), "/healthz".to_string()),
    ]
}

/// The guard middleware: the consumer-side twin of iam's
/// `guard_middleware`, mirroring it decision for decision. Run it with
/// `axum::middleware::from_fn_with_state(guard, guard_middleware)` and
/// serve with `into_make_service_with_connect_info::<SocketAddr>()` so
/// the origin address reaches the audit trail.
///
/// Deny by default, audit everything, fail closed: a route without a
/// declared contract is denied before any handler logic runs, an allow
/// that cannot be audited is withdrawn, and the guard-verified principal
/// travels to handlers through the request extensions (iam's
/// `Authenticated` extractor reads it there).
pub async fn guard_middleware(
    axum::extract::State(guard): axum::extract::State<Arc<GuardState>>,
    axum::extract::ConnectInfo(remote): axum::extract::ConnectInfo<std::net::SocketAddr>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use aioverload_iam::audit::{AuditEvent, AuditKind};

    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let uri = request.uri().clone();
    // built once: every denial below reports this request, whatever the reason
    let denial = DenialContext::of(&request, &method, &path);
    let decision = guard
        .decide(&method, &path, &uri, request.headers(), Some(remote))
        .await;
    let span =
        aioverload_shared::tracing::debug_span!("workitems.guard", method = %method, path = %path);
    aioverload_shared::tracing::instrument::Instrument::instrument(async {
        // The request-shaped fields every event carries; each branch clones
        // the base and adds its decision fields.
        let base = |kind: AuditKind| {
            AuditEvent::new(kind, SERVICE)
                .with_context("method", method.as_str())
                .with_context("path", path.as_str())
                .with_context("source", remote.to_string())
        };

        match decision {
            GuardDecision::PassThrough => next.run(request).await,
            GuardDecision::Undeclared => {
                let reason = format!(
                    "no action/resource contract is declared for {method} {path}; undeclared routes are denied"
                );
                let event = base(AuditKind::Deny)
                    .with_action("iam.route.undeclared")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&denial, &guard, event, axum::http::StatusCode::FORBIDDEN, reason).await
            }
            GuardDecision::NoToken => {
                let reason = "the request carries no Authorization header".to_string();
                let event = base(AuditKind::Deny)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&denial, &guard, event, axum::http::StatusCode::UNAUTHORIZED, reason).await
            }
            GuardDecision::BadToken => {
                let reason =
                    "the bearer token failed verification (wrong key, tampered or expired)"
                        .to_string();
                let event = base(AuditKind::Deny)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&denial, &guard, event, axum::http::StatusCode::UNAUTHORIZED, reason).await
            }
            GuardDecision::UnknownPrincipal(id) => {
                let reason = "the token speaks for an unknown principal".to_string();
                let event = base(AuditKind::Deny)
                    .for_principal(id)
                    .with_action("iam.route.authentication")
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(&denial, &guard, event, axum::http::StatusCode::UNAUTHORIZED, reason).await
            }
            GuardDecision::SourceError { action, reason } => {
                let event = base(AuditKind::Deny)
                    .with_action(action)
                    .with_resource(format!("{method} {path}"))
                    .with_reason(reason.clone());
                audit_deny(
                    &denial,
                    &guard,
                    event,
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    reason,
                )
                .await
            }
            GuardDecision::Denied {
                principal_id,
                action,
                resource,
                reason,
                context,
            } => {
                let mut event = base(AuditKind::Deny)
                    .with_action(action)
                    .with_resource(resource)
                    .with_reason(reason.clone());
                if let Some(id) = principal_id {
                    event = event.for_principal(id);
                }
                if let Some(actor) = &context.actor {
                    event = event.with_context("actor_id", actor.id.to_string());
                    if let Some(delegation_id) = actor.delegation_id {
                        event =
                            event.with_context("delegation_id", delegation_id.to_string());
                    }
                }
                audit_deny(&denial, &guard, event, axum::http::StatusCode::FORBIDDEN, reason).await
            }
            GuardDecision::Allowed {
                principal,
                subject,
                delegation_id,
                action,
                resource,
                reason,
                context,
            } => {
                let mut event = AuditEvent::new(AuditKind::Allow, SERVICE)
                    .for_principal(subject)
                    .with_action(action)
                    .with_resource(resource)
                    .with_reason(reason)
                    .with_context("method", method.as_str())
                    .with_context("path", path.as_str())
                    .with_context("source", remote.to_string());
                if let Some(actor) = &context.actor {
                    event = event.with_context("actor_id", actor.id.to_string());
                }
                if let Some(delegation_id) = delegation_id {
                    event = event.with_context("delegation_id", delegation_id.to_string());
                }
                if let Err(error) = guard.audit.audit(&event).await {
                    // Fail closed: a decision that cannot be audited is
                    // not allowed to stand.
                    return denied(
                        &denial,
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        format!("the allow could not be audited, so it was withdrawn: {error}"),
                    );
                }
                request.extensions_mut().insert(principal);
                next.run(request).await
            }
        }
    }, span)
    .await
}

/// Audits a deny and answers with the status; an audit failure is logged —
/// the decision was deny either way.
async fn audit_deny(
    denial: &DenialContext<'_>,
    guard: &GuardState,
    event: AuditEvent,
    status: axum::http::StatusCode,
    reason: String,
) -> axum::response::Response {
    if let Err(error) = guard.audit.audit(&event).await {
        aioverload_shared::tracing::error!(error = %error, "a deny could not be audited");
    }
    denied(denial, status, reason)
}

/// The request a denial answers: its id and its route, so the line is joinable
/// whatever the filter. Built once at middleware entry — the guard's own span
/// is `debug`, so at a `warn` filter this context is all an operator sees.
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
    fn of(request: &axum::extract::Request, method: &'a str, path: &'a str) -> Self {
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

/// A JSON denial response — iam's shape: `{"error": reason}`.
fn denied(
    denial: &DenialContext<'_>,
    status: axum::http::StatusCode,
    reason: String,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    // warn, not debug: a denial is a fact of security, not detail; the id and
    // the route make it joinable at any filter
    aioverload_shared::tracing::warn!(
        status = %status,
        reason = %reason,
        method = %denial.method,
        path = %denial.path,
        request_id = %denial.request_id,
        "the guard denied a request"
    );
    (status, axum::Json(serde_json::json!({ "error": reason }))).into_response()
}

/// The service name audit events are attributed to.
pub const SERVICE: &str = "workitems-service";

/// The committed Cedar schema, generated from this service's route
/// contracts by iam's policy generator (`UPDATE_CONTRACTS=1 cargo test`
/// regenerates; the drift test fails when either side changes).
const CEDAR_SCHEMA: &str = include_str!("../contracts/cedar/schema.json");

/// The committed Cedar baseline policies, same generator, same drift
/// test. The format is iam's `render_baseline`: `// id`-commented,
/// `@id`-annotated policy blocks.
const CEDAR_BASELINE: &str = include_str!("../contracts/cedar/baseline.cedar");

/// The committed Cedar authorization data: the schema and the baseline
/// policies generated from this service's own route contracts — the
/// same contracts the registry resolves, the same generator iam's server
/// runs over its own document.
///
/// # Errors
///
/// Returns an error when the committed artifacts are malformed or carry
/// no policies — a build-time mistake, caught here instead of at the
/// first decision.
pub fn committed_cedar()
-> SharedResult<(serde_json::Value, Vec<aioverload_iam::policy::PolicyText>)> {
    let schema: serde_json::Value = serde_json::from_str(CEDAR_SCHEMA)
        .map_err(|e| format!("the committed Cedar schema is malformed: {e}"))?;
    let policies = parse_baseline(CEDAR_BASELINE)?;
    Ok((schema, policies))
}

/// Parses the committed baseline format — iam's `render_baseline` output:
/// one block per policy, `// <id>` comment, `@id("<id>")` annotation, the
/// Cedar source, a blank line between blocks.
///
/// # Errors
///
/// Returns an error when a block is malformed or the annotation and the
/// comment disagree.
fn parse_baseline(text: &str) -> SharedResult<Vec<aioverload_iam::policy::PolicyText>> {
    let mut policies = Vec::new();
    let mut id: Option<String> = None;
    let mut cedar = String::new();
    for line in text.lines() {
        if let Some(commented) = line.strip_prefix("// ") {
            if let Some(finished) = id.take() {
                policies.push(aioverload_iam::policy::PolicyText {
                    id: finished,
                    cedar: cedar.trim_end().to_string(),
                });
                cedar.clear();
            }
            id = Some(commented.trim().to_string());
            continue;
        }
        if let Some(rest) = line.trim().strip_prefix("@id(\"") {
            let annotated = rest
                .strip_suffix("\")")
                .ok_or_else(|| "a policy @id annotation is not closed".to_string())?;
            let expected = id
                .as_ref()
                .ok_or_else(|| "a policy block has no id comment".to_string())?;
            if expected != annotated {
                return Err(
                    format!("the policy block `{expected}` is annotated `{annotated}`").into(),
                );
            }
            continue;
        }
        if id.is_some() {
            cedar.push_str(line);
            cedar.push('\n');
        }
    }
    if let Some(finished) = id.take() {
        policies.push(aioverload_iam::policy::PolicyText {
            id: finished,
            cedar: cedar.trim_end().to_string(),
        });
    }
    if policies.is_empty() {
        return Err("the committed Cedar baseline carries no policies".into());
    }
    Ok(policies)
}

/// Fresh principal data from the iam API, loaded per request with the
/// caller's own credential.
///
/// iam's `GET /v0/principals/{id}` contract is `org-admin` **or self**, so
/// the caller's bearer token is exactly the privilege needed to read the
/// caller's own record — no service account, no extra roles, no cached
/// copy that could go stale: roles, scopes and the disabled flag are read
/// from iam's source of truth for every decision, and iam audits the read
/// like any other decision.
pub struct IamPrincipalSource {
    /// The HTTP client, built with the two timeouts below so a hung or
    /// slow iam fails fast instead of stalling every guarded request.
    http: reqwest::Client,
    /// The iam API base URL, e.g. `http://127.0.0.1:8080`.
    base: reqwest::Url,
    /// The connect timeout for every iam read — two seconds by
    /// default, configurable as `guard.iam_connect_timeout_ms`.
    connect_timeout: Duration,
    /// The total timeout for every iam read — five seconds by default,
    /// configurable as `guard.iam_timeout_ms`. On expiry the read
    /// errors and the guard fails closed with `503`.
    timeout: Duration,
}

impl IamPrincipalSource {
    /// Builds the source for an iam API at `iam_url`, with a
    /// `connect_timeout` and a total `timeout` for every read. Both are
    /// short by design (the daemon defaults to two and five seconds): a
    /// hung iam fails fast per request — the read errors, the guard
    /// fails closed with `503` — rather than stalling the request.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
    pub fn new(iam_url: &str, connect_timeout: Duration, timeout: Duration) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(iam_url)
            .map_err(|e| format!("the configured iam URL `{iam_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{iam_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamPrincipalSource {
            http,
            base,
            connect_timeout,
            timeout,
        })
    }

    /// The connect timeout applied to every iam read.
    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// The total timeout applied to every iam read.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The iam API base URL the source reads from.
    #[must_use]
    pub fn base(&self) -> &reqwest::Url {
        &self.base
    }

    /// Loads one principal's fresh record with the caller's own token.
    ///
    /// `Ok(None)` means iam knows no principal with this id; every other
    /// failure — iam unreachable, the self-read denied, a malformed
    /// response — is an error, and the guard fails closed on it.
    ///
    /// # Errors
    ///
    /// Returns an error when iam cannot answer or refuses the read.
    pub async fn load(
        &self,
        id: Uuid,
        bearer: &str,
    ) -> SharedResult<Option<aioverload_iam::guard::PrincipalRecord>> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .extend(["v0", "principals", &id.to_string()]);
        let response = self
            .http
            .get(url)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e:?}"))?;
        match response.status() {
            reqwest::StatusCode::OK => {
                let detail: PrincipalDetail = response
                    .json()
                    .await
                    .map_err(|e| format!("the iam API returned a malformed principal: {e}"))?;
                if detail.id != id {
                    return Err(format!(
                        "the iam API answered for principal `{}`, not `{id}`",
                        detail.id
                    )
                    .into());
                }
                let kind = aioverload_iam::principal::PrincipalKind::from_str(&detail.kind)
                    .map_err(|e| format!("the iam API returned an unknown principal kind: {e}"))?;
                Ok(Some(aioverload_iam::guard::PrincipalRecord {
                    id: detail.id,
                    kind,
                    name: detail.name,
                    roles: detail.roles,
                    scopes: detail.scopes,
                    disabled: detail.disabled,
                }))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            status => Err(format!(
                "iam refused the principal read for `{id}`: {status} — the guard fails closed"
            )
            .into()),
        }
    }
}

/// Fresh delegation records from the iam API, loaded per request with
/// the caller's own credential.
///
/// iam's `GET /v0/delegations/{id}` introspection route (ADR-0012) is
/// the consumer's window into the delegation chain: its who-contract
/// admits the delegator, the delegated agent, or an org admin, so an
/// agent's own bearer token is exactly the privilege needed to read its
/// own delegation — the same self-read principle
/// [`IamPrincipalSource`] uses for principals. The guard verifies the
/// whole chain against the fresh record per request: revocation and
/// expiry are visible the moment they happen, with no cached copy to
/// go stale. A revoked delegation stays readable to its parties — a
/// consumer guard must be able to see the revoked state to enforce it.
pub struct IamDelegationSource {
    /// The HTTP client, built with the same short timeouts as the
    /// principal source: a hung iam fails fast per request instead of
    /// stalling every guarded request.
    http: reqwest::Client,
    /// The iam API base URL, e.g. `http://127.0.0.1:8080`.
    base: reqwest::Url,
    /// The connect timeout for every introspection read.
    connect_timeout: Duration,
    /// The total timeout for every introspection read.
    timeout: Duration,
}

impl IamDelegationSource {
    /// Builds the source for an iam API at `iam_url`, with the same
    /// `connect_timeout` and total `timeout` pattern as the principal
    /// source — normally the same configured values.
    ///
    /// # Errors
    ///
    /// Returns an error when the URL is invalid or the HTTP client cannot
    /// be built.
    pub fn new(iam_url: &str, connect_timeout: Duration, timeout: Duration) -> SharedResult<Self> {
        let mut base = reqwest::Url::parse(iam_url)
            .map_err(|e| format!("the configured iam URL `{iam_url}` is invalid: {e}"))?;
        base.path_segments_mut()
            .map_err(|_| format!("the configured iam URL `{iam_url}` is invalid"))?
            .pop_if_empty();
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            .timeout(timeout)
            .build()
            .map_err(|e| format!("failed to build the iam API client: {e}"))?;
        Ok(IamDelegationSource {
            http,
            base,
            connect_timeout,
            timeout,
        })
    }

    /// The connect timeout applied to every introspection read.
    #[must_use]
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// The total timeout applied to every introspection read.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// The iam API base URL the source reads from.
    #[must_use]
    pub fn base(&self) -> &reqwest::Url {
        &self.base
    }

    /// Loads one delegation's fresh record with the caller's own token.
    ///
    /// `Ok(None)` means iam knows no delegation with this id (iam's
    /// introspection answers `403` uniformly for a forbidden and an
    /// unknown id, so `None` surfaces through the refused read as a
    /// fail-closed error, exactly like the principal source); every
    /// other failure — iam unreachable, the read refused, a malformed
    /// response — is an error the guard fails closed on.
    ///
    /// # Errors
    ///
    /// Returns an error when iam cannot answer or refuses the read.
    pub async fn load(&self, id: Uuid, bearer: &str) -> SharedResult<Option<DelegationDetail>> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| "the iam URL has no path segments".to_string())?
            .extend(["v0", "delegations", &id.to_string()]);
        let response = self
            .http
            .get(url)
            .bearer_auth(bearer)
            .send()
            .await
            .map_err(|e| format!("the iam API is unreachable: {e}"))?;
        match response.status() {
            reqwest::StatusCode::OK => {
                let detail: DelegationDetail = response
                    .json()
                    .await
                    .map_err(|e| format!("the iam API returned a malformed delegation: {e}"))?;
                if detail.delegation_id != id {
                    return Err(format!(
                        "the iam API answered for delegation `{}`, not `{id}`",
                        detail.delegation_id
                    )
                    .into());
                }
                Ok(Some(detail))
            }
            reqwest::StatusCode::NOT_FOUND => Ok(None),
            status => Err(format!(
                "iam refused the delegation read for `{id}`: {status} — the guard fails closed"
            )
            .into()),
        }
    }
}

/// The iam API's delegation representation, `GET /v0/delegations/{id}`
/// — iam's `DelegationIntrospection`, mirrored field for field.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct DelegationDetail {
    /// The delegation id.
    pub delegation_id: Uuid,
    /// The delegator the agent acts on behalf of.
    pub delegator_id: Uuid,
    /// The agent holding the delegation.
    pub agent_id: Uuid,
    /// The delegated scopes — the strictly smaller subset.
    pub scopes: Vec<String>,
    /// When the delegation was issued.
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// When the delegation expires.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// Whether the delegation was revoked.
    pub revoked: bool,
    /// When the delegation was revoked, when it was.
    #[serde(default)]
    pub revoked_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// The iam API's principal representation, `GET /v0/principals/{id}`.
#[derive(Debug, Clone, serde::Deserialize)]
struct PrincipalDetail {
    id: Uuid,
    kind: String,
    name: String,
    disabled: bool,
    roles: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_service_name_is_the_workitems_service() {
        assert_eq!(SERVICE, "workitems-service");
    }

    #[test]
    fn public_infrastructure_routes_pass_through() {
        let public = public_routes();
        assert!(
            public
                .iter()
                .any(|(m, p)| m == "GET" && p == "/openapi.json")
        );
        assert!(public.iter().any(|(m, p)| m == "GET" && p == "/healthz"));
    }
}

#[cfg(test)]
mod cedar_tests {
    use super::*;

    /// The committed Cedar schema and baseline live at `contracts/cedar/`;
    /// regenerate with `UPDATE_CONTRACTS=1 cargo test`.
    #[test]
    fn the_committed_cedar_matches_the_generator() -> SharedResult<()> {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        // the HTTP route contracts plus the record-proposal action contract
        // (in iam's route-contract shape), so the baseline covers both faces
        let mut contracts = crate::openapi::contracts()?;
        contracts.extend(crate::action::action_contracts().iter().map(|contract| {
            aioverload_iam::guard::RouteContract {
                method: "NATS".to_string(),
                path: contract
                    .filter()
                    .expect("the contract filter builds")
                    .to_string(),
                operation_id: contract.action.clone(),
                action: contract.action.clone(),
                resource: aioverload_iam::guard::ResourceSpec {
                    kind: contract.resource_kind.clone(),
                    selector: aioverload_iam::guard::ResourceSelector::Literal {
                        id: "subject".to_string(),
                    },
                },
                access: aioverload_iam::guard::Access::SignedIn,
                who: aioverload_iam::guard::Who {
                    roles: contract.who.roles.clone(),
                    self_resource: false,
                    owner: contract.who.owner,
                    ..aioverload_iam::guard::Who::default()
                },
            }
        }));
        // the import_external command contract, mapped explicitly (ADR-0035
        // §9): the committed commands.json is a drift-gated document, NOT a
        // policy_gen input — without this the import action would be absent
        // from the baseline and every import command would deny
        contracts.push(crate::commands::import_policy_contract());
        let generated = aioverload_iam::policy_gen::generate(&contracts)?;
        if std::env::var("UPDATE_CONTRACTS").is_ok() {
            std::fs::create_dir_all(root.join("contracts/cedar"))?;
            std::fs::write(
                root.join("contracts/cedar/schema.json"),
                serde_json::to_string_pretty(&generated.schema)? + "\n",
            )?;
            std::fs::write(
                root.join("contracts/cedar/baseline.cedar"),
                aioverload_iam::policy_gen::render_baseline(&generated.policies),
            )?;
            return Ok(());
        }
        let committed_schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
            root.join("contracts/cedar/schema.json"),
        )?)?;
        assert_eq!(
            committed_schema, generated.schema,
            "the committed Cedar schema drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        let committed_baseline =
            std::fs::read_to_string(root.join("contracts/cedar/baseline.cedar"))?;
        assert_eq!(
            committed_baseline,
            aioverload_iam::policy_gen::render_baseline(&generated.policies),
            "the committed Cedar baseline drifted; regenerate with UPDATE_CONTRACTS=1 cargo test"
        );
        Ok(())
    }
}
