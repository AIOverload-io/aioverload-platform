//! The authorizer: one pure decision function behind every gate.
//!
//! [`Authorizer::authorize`] is the only way the platform answers *who may do
//! what, on which resource, with whom*:
//!
//! - **who**: the [`Principal`] — its kind, fresh roles and scopes;
//! - **what**: the action id, e.g. `iam.principal.list`;
//! - **which resource**: the [`Resource`] — a Cedar entity type and id;
//! - **with whom**: the [`AuthContext`] — the on-behalf-of actor of the
//!   delegation chain, the request origin, method and path.
//!
//! The decision is pure: no I/O, no clock, no database — the guard loads fresh
//! principal data before calling it. Everything routes through the Cedar
//! policy store ([`crate::policy`]); deny is the default on every path:
//! disabled principal, malformed entities, schema violations, policy parse
//! drift — all deny.
//!
//! The module also carries the axum extractor [`Authenticated`]: handlers
//! receive the guard-verified principal through it, so no service ever
//! checks permissions its own way.

use std::str::FromStr;
use std::sync::Arc;

use aioverload_shared::tracing;
use aioverload_shared::tracing::instrument::Instrument;
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use cedar_policy::Authorizer as CedarAuthorizer;
use cedar_policy::{Context, Entities, EntityId, EntityTypeName, Request};
use serde_json::json;

use crate::SharedResult;
use crate::policy::PolicyStore;
use crate::principal::{Actor, Principal};

/// The Cedar namespace of every generated entity type and action.
pub const NAMESPACE: &str = "AiOverload";

/// The resource of a decision: a Cedar entity type, its id, and the
/// attributes the owning service resolved for it at decision time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// The Cedar entity type name, e.g. `Principal`, `Delegation`.
    pub kind: String,
    /// The entity id, e.g. a principal uuid, `all` for collections, `new` for
    /// creations.
    pub id: String,
    /// The attributes the owning service's resolver produced, when the
    /// contract's `who` needed them; the pure decision consumes, never
    /// fetches.
    pub attributes: Option<crate::resource::ResourceAttributes>,
}

impl Resource {
    /// Builds a resource from its entity type name and id, with no
    /// attributes — the shape non-owner routes use.
    #[must_use]
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Resource {
            kind: kind.into(),
            id: id.into(),
            attributes: None,
        }
    }

    /// Builds a resource carrying the attributes the owning service
    /// resolved for it — the shape owner- and member-gated routes use.
    #[must_use]
    pub fn with_attributes(
        kind: impl Into<String>,
        id: impl Into<String>,
        attributes: crate::resource::ResourceAttributes,
    ) -> Self {
        Resource {
            kind: kind.into(),
            id: id.into(),
            attributes: Some(attributes),
        }
    }
}

/// The context of a decision — the "with whom" plus where the request came
/// from. Carried into the Cedar context so policies can reason about the
/// delegation chain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthContext {
    /// The on-behalf-of actor of the delegation chain, present for agent
    /// requests.
    pub actor: Option<Actor>,
    /// The request origin (remote address), when known.
    pub source: String,
    /// The HTTP method of the request.
    pub method: String,
    /// The path of the request.
    pub path: String,
}

/// The outcome of an authorization: the decision plus why, for the audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// Whether the request is allowed.
    pub allowed: bool,
    /// The ids of the Cedar policies that determined the decision, joined.
    pub reason: String,
    /// Policy engine errors encountered, if any (each is also a deny).
    pub errors: Vec<String>,
}

impl Decision {
    /// An allow decision with the satisfying policy ids.
    #[must_use]
    pub fn allow(reason: impl Into<String>) -> Self {
        Decision {
            allowed: true,
            reason: reason.into(),
            errors: Vec::new(),
        }
    }

    /// A deny decision with a reason for the audit trail.
    #[must_use]
    pub fn deny(reason: impl Into<String>) -> Self {
        Decision {
            allowed: false,
            reason: reason.into(),
            errors: Vec::new(),
        }
    }
}

/// Evaluates every authorization decision through the Cedar policy store.
#[derive(Clone)]
pub struct Authorizer {
    store: Arc<PolicyStore>,
}

impl Authorizer {
    /// Wraps a policy store; the store is shared with the guard and the
    /// hot-reload loop.
    #[must_use]
    pub fn new(store: Arc<PolicyStore>) -> Self {
        Authorizer { store }
    }

    /// The policy store this authorizer evaluates against.
    #[must_use]
    pub fn store(&self) -> &Arc<PolicyStore> {
        &self.store
    }

    /// The single decision function: principal, action, resource, context.
    ///
    /// Pure — no I/O, no clock, no database; the guard loads fresh principal
    /// data before calling it. Deny by default on every failure path.
    pub async fn authorize(
        &self,
        principal: &Principal,
        action: &str,
        resource: &Resource,
        context: &AuthContext,
    ) -> Decision {
        async {
            if principal.disabled {
                return Decision::deny("the principal is disabled");
            }
            let snapshot = self.store.snapshot();
            let entities = match entities_for(principal, resource, snapshot.schema()) {
                Ok(entities) => entities,
                Err(error) => return Decision::deny(format!("invalid entities: {error}")),
            };
            let action_uid = match entity_uid("Action", action) {
                Ok(uid) => uid,
                Err(error) => return Decision::deny(format!("invalid action: {error}")),
            };
            let cedar_context = match Context::from_json_str(
                &context_json(context),
                snapshot.schema().map(|schema| (schema, &action_uid)),
            ) {
                Ok(context) => context,
                Err(error) => return Decision::deny(format!("invalid context: {error}")),
            };
            let principal_uid = match entity_uid(principal.entity_type(), &principal.id.to_string())
            {
                Ok(uid) => uid,
                Err(error) => return Decision::deny(format!("invalid principal: {error}")),
            };
            let resource_uid = match entity_uid(&resource.kind, &resource.id) {
                Ok(uid) => uid,
                Err(error) => return Decision::deny(format!("invalid resource: {error}")),
            };
            let request = match Request::new(
                principal_uid,
                action_uid,
                resource_uid,
                cedar_context,
                snapshot.schema(),
            ) {
                Ok(request) => request,
                Err(error) => {
                    // Schema validation: the action does not accept this
                    // principal/resource shape, or the route's declared
                    // contract drifted from the schema.
                    return Decision::deny(format!(
                        "the request violates the policy schema: {error}"
                    ));
                }
            };
            let response =
                CedarAuthorizer::new().is_authorized(&request, snapshot.policies(), &entities);
            let reason: Vec<String> = response
                .diagnostics()
                .reason()
                .map(|id| id.to_string())
                .collect();
            let errors: Vec<String> = response
                .diagnostics()
                .errors()
                .map(|error| error.to_string())
                .collect();
            match response.decision() {
                cedar_policy::Decision::Allow => Decision {
                    allowed: true,
                    reason: reason.join(","),
                    errors,
                },
                cedar_policy::Decision::Deny => Decision {
                    allowed: false,
                    reason: if reason.is_empty() {
                        "no policy permits this request".to_string()
                    } else {
                        format!("denied by policies {}", reason.join(","))
                    },
                    errors,
                },
            }
        }
        .instrument(tracing::debug_span!(
            "iam.authorize",
            action = action,
            resource = %format!("{}::{}", resource.kind, resource.id),
            principal_kind = principal.kind.to_string(),
        ))
        .await
    }
}

/// Builds the two entities of a decision — the principal and the resource —
/// validated against the snapshot's schema when one is loaded.
fn entities_for(
    principal: &Principal,
    resource: &Resource,
    schema: Option<&cedar_policy::Schema>,
) -> SharedResult<Entities> {
    let mut principal_attrs = json!({
        "id": principal.id.to_string(),
        "name": principal.name,
        "kind": principal.kind.to_string(),
        "roles": principal.roles.iter().cloned().collect::<Vec<_>>(),
        "scopes": principal.scopes.iter().cloned().collect::<Vec<_>>(),
        "disabled": principal.disabled,
    });
    if let Some(actor) = &principal.on_behalf_of {
        principal_attrs["delegator_id"] = json!(actor.id.to_string());
    }
    let mut resource_attrs = json!({ "id": resource.id });
    if let Some(attributes) = &resource.attributes {
        // The owning service resolved these at decision time; the schema
        // declares `owner` and `members` optional, and a policy referencing
        // an absent attribute fails closed (the clause cannot be satisfied).
        // Each attribute rides the entity only when the resolver named
        // somebody in it: an empty set stays absent — the deny shape — and a
        // kind whose routes declare only one arm never receives the other,
        // because the schema would reject an undeclared attribute and turn
        // every decision on the resource into a deny.
        if !attributes.owner.is_empty() {
            resource_attrs["owner"] = json!(
                attributes
                    .owner
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
            );
        }
        if !attributes.members.is_empty() {
            resource_attrs["members"] = json!(
                attributes
                    .members
                    .iter()
                    .map(|id| id.to_string())
                    .collect::<Vec<_>>()
            );
        }
    }
    let entities = json!([
        {
            "uid": { "type": format!("{NAMESPACE}::{}", principal.entity_type()), "id": principal.id.to_string() },
            "attrs": principal_attrs,
            "parents": [],
        },
        {
            "uid": { "type": format!("{NAMESPACE}::{}", resource.kind), "id": resource.id },
            "attrs": resource_attrs,
            "parents": [],
        }
    ]);
    Entities::from_json_value(entities, schema)
        .map_err(|e| format!("principal or resource entity violates the schema: {e}").into())
}

/// Builds a fully-qualified Cedar entity uid.
fn entity_uid(type_name: &str, id: &str) -> SharedResult<cedar_policy::EntityUid> {
    let name = EntityTypeName::from_str(&format!("{NAMESPACE}::{type_name}"))
        .map_err(|e| format!("the entity type `{type_name}` is invalid: {e}"))?;
    let id = EntityId::from_str(id).map_err(|e| format!("the entity id `{id}` is invalid: {e}"))?;
    Ok(cedar_policy::EntityUid::from_type_name_and_id(name, id))
}

/// Serializes the authorization context for Cedar.
fn context_json(context: &AuthContext) -> String {
    let actor_id = context
        .actor
        .as_ref()
        .map(|actor| actor.id.to_string())
        .unwrap_or_default();
    let actor_kind = context
        .actor
        .as_ref()
        .map(|actor| actor.kind.to_string())
        .unwrap_or_default();
    json!({
        "actor_id": actor_id,
        "actor_kind": actor_kind,
        "source": context.source,
        "method": context.method,
        "path": context.path,
    })
    .to_string()
}

/// Extracts the bearer token from an `Authorization` header.
///
/// # Errors
///
/// Returns an error when the header is missing or not a `Bearer` token.
pub fn bearer_token(headers: &HeaderMap) -> SharedResult<String> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)
        .ok_or_else(|| "the request carries no Authorization header".to_string())?;
    let value = value
        .to_str()
        .map_err(|_| "the Authorization header is not valid UTF-8".to_string())?;
    let token = value
        .strip_prefix("Bearer ")
        .ok_or_else(|| "the Authorization header is not a Bearer token".to_string())?;
    if token.is_empty() {
        return Err("the Bearer token is empty".into());
    }
    Ok(token.to_string())
}

/// The error returned when a handler asks for a principal the guard did not
/// provide: the request is unauthenticated, or it bypassed the guard.
#[derive(Debug)]
pub struct Unauthenticated {
    /// Human-readable explanation for the response body.
    pub message: String,
}

impl Unauthenticated {
    /// Builds the error with a message.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Unauthenticated {
            message: message.into(),
        }
    }
}

impl IntoResponse for Unauthenticated {
    fn into_response(self) -> Response {
        let body = json!({ "error": self.message });
        (StatusCode::UNAUTHORIZED, axum::Json(body)).into_response()
    }
}

/// The extractor handing handlers the guard-verified principal.
///
/// The guard middleware verifies the bearer token, loads fresh principal data
/// and runs the Cedar decision; when it allows, the enriched [`Principal`] is
/// inserted into the request extensions — this extractor is how handlers
/// receive it. A request that reaches a handler without a guard-verified
/// principal fails here with `401`: there is no other way to obtain a
/// principal, so no service grows its own permission check.
///
/// # Examples
///
/// ```
/// # use aioverload_iam::authorizer::Authenticated;
/// # use aioverload_iam::principal::Principal;
/// async fn me(principal: Authenticated) -> String {
///     principal.0.name
/// }
/// ```
#[derive(Debug, Clone)]
pub struct Authenticated(pub Principal);

impl<S> FromRequestParts<S> for Authenticated
where
    S: Send + Sync,
{
    type Rejection = Unauthenticated;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .map(Authenticated)
            .ok_or_else(|| {
                Unauthenticated::new(
                    "the request carries no guard-verified principal; a route cannot run without the guard",
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyStore;
    use crate::principal::PrincipalKind;
    use std::collections::BTreeSet;
    use uuid::Uuid;

    /// The schema/policy shape the server's generator produces, minimal.
    fn fixture() -> (serde_json::Value, Vec<crate::policy::PolicyText>) {
        let schema = serde_json::json!({
            "AiOverload": {
                "commonTypes": {
                    "RequestContext": {
                        "type": "Record",
                        "attributes": {
                            "actor_id": { "type": "String" },
                            "actor_kind": { "type": "String" },
                            "source": { "type": "String" },
                            "method": { "type": "String" },
                            "path": { "type": "String" }
                        }
                    }
                },
                "entityTypes": {
                    "Human": {
                        "shape": {
                            "type": "Record",
                            "attributes": {
                                "id": { "type": "String" },
                                "name": { "type": "String" },
                                "kind": { "type": "String" },
                                "roles": { "type": "Set", "element": { "type": "String" } },
                                "scopes": { "type": "Set", "element": { "type": "String" } },
                                "disabled": { "type": "Boolean" },
                                "delegator_id": { "type": "String", "required": false }
                            }
                        }
                    },
                    "Machine": { "shape": { "type": "Record", "attributes": {} } },
                    "Agent": { "shape": { "type": "Record", "attributes": {} } },
                    "Widget": { "shape": { "type": "Record", "attributes": { "id": { "type": "String" } } } }
                },
                "actions": {
                    "widget.view": {
                        "appliesTo": {
                            "principalTypes": ["Human"],
                            "resourceTypes": ["Widget"],
                            "context": { "type": "RequestContext" }
                        }
                    }
                }
            }
        });
        let policies = vec![crate::policy::PolicyText {
            id: "widget-viewer".to_string(),
            cedar: r#"
                permit(
                    principal is AiOverload::Human,
                    action == AiOverload::Action::"widget.view",
                    resource is AiOverload::Widget
                )
                when { principal.roles.contains("viewer") || resource.id == principal.id };
            "#
            .to_string(),
        }];
        (schema, policies)
    }

    fn principal(kind: PrincipalKind, roles: &[&str]) -> Principal {
        let mut principal = Principal::new(Uuid::now_v7(), kind, "tester");
        principal.roles = roles.iter().map(|role| role.to_string()).collect();
        principal
    }

    #[tokio::test]
    async fn allow_when_a_policy_permits() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        let (schema, policies) = fixture();
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);
        let decision = authorizer
            .authorize(
                &principal(PrincipalKind::Human, &["viewer"]),
                "widget.view",
                &Resource::new("Widget", "any"),
                &AuthContext::default(),
            )
            .await;
        assert!(decision.allowed);
        assert_eq!(decision.reason, "widget-viewer");
        Ok(())
    }

    #[tokio::test]
    async fn deny_by_default_when_no_policy_matches() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        let (schema, policies) = fixture();
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);
        let decision = authorizer
            .authorize(
                &principal(PrincipalKind::Human, &["nobody"]),
                "widget.view",
                &Resource::new("Widget", "any"),
                &AuthContext::default(),
            )
            .await;
        assert!(!decision.allowed);
        assert!(
            decision.reason.contains("no policy permits"),
            "reason explains the deny: {}",
            decision.reason
        );
        Ok(())
    }

    #[tokio::test]
    async fn deny_on_an_empty_store() {
        let authorizer = Authorizer::new(Arc::new(PolicyStore::new()));
        let decision = authorizer
            .authorize(
                &principal(PrincipalKind::Human, &["viewer"]),
                "widget.view",
                &Resource::new("Widget", "any"),
                &AuthContext::default(),
            )
            .await;
        assert!(!decision.allowed, "a fresh store denies everything");
    }

    #[tokio::test]
    async fn deny_for_unknown_actions_and_resources() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        let (schema, policies) = fixture();
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);
        for (action, kind) in [("widget.steal", "Widget"), ("widget.view", "Vault")] {
            let decision = authorizer
                .authorize(
                    &principal(PrincipalKind::Human, &["viewer"]),
                    action,
                    &Resource::new(kind, "any"),
                    &AuthContext::default(),
                )
                .await;
            assert!(!decision.allowed, "`{action}` on `{kind}` must deny");
            assert!(
                decision.reason.contains("violates the policy schema")
                    || decision.reason.contains("no policy permits")
                    || decision.reason.contains("invalid context")
                    || decision.reason.contains("invalid entities"),
                "reason: {}",
                decision.reason
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn deny_for_wrong_principal_kind() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        let (schema, policies) = fixture();
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);
        let machine = principal(PrincipalKind::Machine, &["viewer"]);
        let decision = authorizer
            .authorize(
                &machine,
                "widget.view",
                &Resource::new("Widget", "any"),
                &AuthContext::default(),
            )
            .await;
        assert!(!decision.allowed, "the schema only admits humans here");
        Ok(())
    }

    #[tokio::test]
    async fn deny_for_disabled_principals() {
        let authorizer = Authorizer::new(Arc::new(PolicyStore::new()));
        let mut disabled = principal(PrincipalKind::Human, &["viewer"]);
        disabled.disabled = true;
        let decision = authorizer
            .authorize(
                &disabled,
                "widget.view",
                &Resource::new("Widget", "any"),
                &AuthContext::default(),
            )
            .await;
        assert!(!decision.allowed);
        assert!(decision.reason.contains("disabled"));
    }

    #[tokio::test]
    async fn the_context_reaches_policies() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        let schema = serde_json::json!({
            "AiOverload": {
                "commonTypes": {
                    "RequestContext": {
                        "type": "Record",
                        "attributes": {
                            "actor_id": { "type": "String" },
                            "actor_kind": { "type": "String" },
                            "source": { "type": "String" },
                            "method": { "type": "String" },
                            "path": { "type": "String" }
                        }
                    }
                },
                "entityTypes": {
                    "Human": {
                        "shape": {
                            "type": "Record",
                            "attributes": {
                                "id": { "type": "String" },
                                "name": { "type": "String" },
                                "kind": { "type": "String" },
                                "roles": { "type": "Set", "element": { "type": "String" } },
                                "scopes": { "type": "Set", "element": { "type": "String" } },
                                "disabled": { "type": "Boolean" }
                            }
                        }
                    },
                    "Widget": { "shape": { "type": "Record", "attributes": { "id": { "type": "String" } } } }
                },
                "actions": {
                    "widget.view": {
                        "appliesTo": {
                            "principalTypes": ["Human"],
                            "resourceTypes": ["Widget"],
                            "context": { "type": "RequestContext" }
                        }
                    }
                }
            }
        });
        let policies = vec![crate::policy::PolicyText {
            id: "internal-only".to_string(),
            cedar: r#"
                permit(
                    principal is AiOverload::Human,
                    action == AiOverload::Action::"widget.view",
                    resource is AiOverload::Widget
                )
                when { context.source == "10.0.0.1" };
            "#
            .to_string(),
        }];
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);
        let viewer = principal(PrincipalKind::Human, &["viewer"]);

        let internal = AuthContext {
            source: "10.0.0.1".to_string(),
            ..AuthContext::default()
        };
        assert!(
            authorizer
                .authorize(
                    &viewer,
                    "widget.view",
                    &Resource::new("Widget", "x"),
                    &internal
                )
                .await
                .allowed
        );

        let external = AuthContext {
            source: "203.0.113.9".to_string(),
            ..AuthContext::default()
        };
        assert!(
            !authorizer
                .authorize(
                    &viewer,
                    "widget.view",
                    &Resource::new("Widget", "x"),
                    &external
                )
                .await
                .allowed
        );
        Ok(())
    }

    #[tokio::test]
    async fn bearer_token_extraction() -> SharedResult<()> {
        let mut headers = HeaderMap::new();
        assert!(bearer_token(&headers).is_err());
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Basic xyz"),
        );
        assert!(bearer_token(&headers).is_err());
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer v4.public.token"),
        );
        assert_eq!(bearer_token(&headers)?, "v4.public.token");
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer "),
        );
        assert!(bearer_token(&headers).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn scopes_ride_on_the_principal_entity() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        let schema = serde_json::json!({
            "AiOverload": {
                "commonTypes": {
                    "RequestContext": { "type": "Record", "attributes": {
                        "actor_id": { "type": "String" }, "actor_kind": { "type": "String" },
                        "source": { "type": "String" }, "method": { "type": "String" },
                        "path": { "type": "String" } } }
                },
                "entityTypes": {
                    "Machine": {
                        "shape": { "type": "Record", "attributes": {
                            "id": { "type": "String" }, "name": { "type": "String" },
                            "kind": { "type": "String" },
                            "roles": { "type": "Set", "element": { "type": "String" } },
                            "scopes": { "type": "Set", "element": { "type": "String" } },
                            "disabled": { "type": "Boolean" } } }
                    },
                    "Widget": { "shape": { "type": "Record", "attributes": { "id": { "type": "String" } } } }
                },
                "actions": {
                    "widget.view": { "appliesTo": {
                        "principalTypes": ["Machine"],
                        "resourceTypes": ["Widget"],
                        "context": { "type": "RequestContext" } } }
                }
            }
        });
        let policies = vec![crate::policy::PolicyText {
            id: "scoped".to_string(),
            cedar: r#"
                permit(
                    principal is AiOverload::Machine,
                    action == AiOverload::Action::"widget.view",
                    resource is AiOverload::Widget
                )
                when { principal.scopes.contains("events.run") };
            "#
            .to_string(),
        }];
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);

        let mut scoped = principal(PrincipalKind::Machine, &[]);
        scoped.scopes = BTreeSet::from(["events.run".to_string()]);
        assert!(
            authorizer
                .authorize(
                    &scoped,
                    "widget.view",
                    &Resource::new("Widget", "x"),
                    &AuthContext::default()
                )
                .await
                .allowed
        );

        let unscoped = principal(PrincipalKind::Machine, &[]);
        assert!(
            !authorizer
                .authorize(
                    &unscoped,
                    "widget.view",
                    &Resource::new("Widget", "x"),
                    &AuthContext::default()
                )
                .await
                .allowed
        );
        Ok(())
    }

    /// The members arm mirrors the owner arm over the real Cedar engine:
    /// the resolved members allow, everybody else denies, an empty or
    /// absent members attribute can only deny — and the role arm stays
    /// alive when it does.
    #[tokio::test]
    async fn the_members_arm_decides_over_real_cedar() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        // The schema and policy policy_gen emits for a `who.members`
        // contract with an org-admin role: the kind declares `members`
        // optional, and only the members clause beside the roles.
        let schema = serde_json::json!({
            "AiOverload": {
                "commonTypes": {
                    "RequestContext": { "type": "Record", "attributes": {
                        "actor_id": { "type": "String" }, "actor_kind": { "type": "String" },
                        "source": { "type": "String" }, "method": { "type": "String" },
                        "path": { "type": "String" } } }
                },
                "entityTypes": {
                    "Human": { "shape": { "type": "Record", "attributes": {
                        "id": { "type": "String" }, "name": { "type": "String" },
                        "kind": { "type": "String" },
                        "roles": { "type": "Set", "element": { "type": "String" } },
                        "scopes": { "type": "Set", "element": { "type": "String" } },
                        "disabled": { "type": "Boolean" } } } },
                    "Project": { "shape": { "type": "Record", "attributes": {
                        "id": { "type": "String" },
                        "members": {
                            "type": "Set",
                            "element": { "type": "String" },
                            "required": false
                        } } } }
                },
                "actions": {
                    "project.open": { "appliesTo": {
                        "principalTypes": ["Human"],
                        "resourceTypes": ["Project"],
                        "context": { "type": "RequestContext" } } }
                }
            }
        });
        let policies = vec![crate::policy::PolicyText {
            id: "project-open".to_string(),
            cedar: r#"
                permit(
                    principal,
                    action == AiOverload::Action::"project.open",
                    resource is AiOverload::Project
                )
                when { principal.roles.contains("org-admin") || resource.members.contains(principal.id) };
            "#
            .to_string(),
        }];
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);

        let member = principal(PrincipalKind::Human, &[]);
        let foreign = principal(PrincipalKind::Human, &[]);
        let admin = principal(PrincipalKind::Human, &["org-admin"]);
        let project = Uuid::now_v7().to_string();
        let with_members = |members: &[Uuid]| {
            Resource::with_attributes(
                "Project",
                project.clone(),
                crate::resource::ResourceAttributes {
                    owner: Vec::new(),
                    members: members.to_vec(),
                },
            )
        };

        // The resolver names the caller as a member: allowed.
        assert!(
            authorizer
                .authorize(
                    &member,
                    "project.open",
                    &with_members(&[member.id]),
                    &AuthContext::default()
                )
                .await
                .allowed,
            "a resolved member is allowed"
        );
        // The resolver names somebody else: denied.
        assert!(
            !authorizer
                .authorize(
                    &foreign,
                    "project.open",
                    &with_members(&[member.id]),
                    &AuthContext::default()
                )
                .await
                .allowed,
            "a foreign principal is denied"
        );
        // An empty members set — the resource members nobody — denies...
        assert!(
            !authorizer
                .authorize(
                    &member,
                    "project.open",
                    &with_members(&[]),
                    &AuthContext::default()
                )
                .await
                .allowed,
            "an empty members set denies"
        );
        // ...and so does an absent attribute: the clause cannot fire. In
        // both shapes the role arm stays alive — the org-admin passes.
        let unresolved = Resource::new("Project", project.clone());
        assert!(
            !authorizer
                .authorize(
                    &member,
                    "project.open",
                    &unresolved,
                    &AuthContext::default()
                )
                .await
                .allowed,
            "no resolved members means no member can be proven"
        );
        assert!(
            authorizer
                .authorize(&admin, "project.open", &unresolved, &AuthContext::default())
                .await
                .allowed,
            "the role arm needs no attributes"
        );
        assert!(
            authorizer
                .authorize(
                    &admin,
                    "project.open",
                    &with_members(&[]),
                    &AuthContext::default()
                )
                .await
                .allowed,
            "the role arm stays alive on attribute trouble"
        );
        Ok(())
    }

    /// The conformance premise of the entity feed: a members set on a kind
    /// whose schema declares only `owner` is a schema conformance error —
    /// Cedar rejects the undeclared attribute and the decision denies.
    /// The feed therefore carries each attribute only when the resolver
    /// named somebody, and a kind never receives an arm its routes do not
    /// declare: an undeclared attribute can only deny.
    #[tokio::test]
    async fn an_undeclared_members_attribute_denies() -> SharedResult<()> {
        let store = Arc::new(PolicyStore::new());
        // The schema of an owner-only kind: `Widget` declares `owner`, and
        // no members clause exists anywhere for it.
        let schema = serde_json::json!({
            "AiOverload": {
                "commonTypes": {
                    "RequestContext": { "type": "Record", "attributes": {
                        "actor_id": { "type": "String" }, "actor_kind": { "type": "String" },
                        "source": { "type": "String" }, "method": { "type": "String" },
                        "path": { "type": "String" } } }
                },
                "entityTypes": {
                    "Human": { "shape": { "type": "Record", "attributes": {
                        "id": { "type": "String" }, "name": { "type": "String" },
                        "kind": { "type": "String" },
                        "roles": { "type": "Set", "element": { "type": "String" } },
                        "scopes": { "type": "Set", "element": { "type": "String" } },
                        "disabled": { "type": "Boolean" } } } },
                    "Widget": { "shape": { "type": "Record", "attributes": {
                        "id": { "type": "String" },
                        "owner": {
                            "type": "Set",
                            "element": { "type": "String" },
                            "required": false
                        } } } }
                },
                "actions": {
                    "widget.stash": { "appliesTo": {
                        "principalTypes": ["Human"],
                        "resourceTypes": ["Widget"],
                        "context": { "type": "RequestContext" } } }
                }
            }
        });
        let policies = vec![crate::policy::PolicyText {
            id: "widget-stash".to_string(),
            cedar: r#"
                permit(
                    principal,
                    action == AiOverload::Action::"widget.stash",
                    resource is AiOverload::Widget
                )
                when { resource.owner.contains(principal.id) };
            "#
            .to_string(),
        }];
        store.reload(&schema, &policies)?;
        let authorizer = Authorizer::new(store);
        let owner = principal(PrincipalKind::Human, &[]);
        let widget = Uuid::now_v7().to_string();

        // The control: the declared owner attribute still allows.
        let declared = Resource::with_attributes(
            "Widget",
            widget.clone(),
            crate::resource::ResourceAttributes::owned_by([owner.id]),
        );
        assert!(
            authorizer
                .authorize(&owner, "widget.stash", &declared, &AuthContext::default())
                .await
                .allowed,
            "the owner arm still decides over the declared attribute"
        );

        // The premise: a non-empty members set on the owner-only kind makes
        // the entity violate the schema — Cedar rejects the undeclared
        // attribute and the decision denies, never widens.
        let undeclared = Resource::with_attributes(
            "Widget",
            widget,
            crate::resource::ResourceAttributes {
                owner: vec![owner.id],
                members: vec![Uuid::now_v7()],
            },
        );
        let decision = authorizer
            .authorize(&owner, "widget.stash", &undeclared, &AuthContext::default())
            .await;
        assert!(
            !decision.allowed,
            "an undeclared members attribute can only deny"
        );
        assert!(
            decision.reason.contains("invalid entities"),
            "the deny names the entity conformance failure: {}",
            decision.reason
        );
        Ok(())
    }
}
