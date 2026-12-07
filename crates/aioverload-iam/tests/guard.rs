//! Guard security tests against the committed Cedar contracts: the
//! fail-closed promises of the middleware, proven over real HTTP calls into
//! the layer — a decision that cannot be audited is not allowed to stand,
//! and the same request flows when the audit trail is healthy.
//!
//! The store is loaded with the *committed* contracts under
//! `contracts/cedar/` — the same data the service syncs into Postgres — so
//! these tests exercise the real authorization surface, not a fixture.

use std::sync::Arc;
use std::time::Duration;

use aioverload_iam::guard::{DelegationRecord, PrincipalRecord, PrincipalSource, ResourceSelector};
use aioverload_iam::{
    Access, AuditEvent, AuditSink, Authorizer, BoxFuture, Guard, PolicyStore, PrincipalKind,
    ResourceSpec, RouteContract, SharedResult, TokenAuthority, TokenRequest, Who,
};
use tower::util::ServiceExt;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The crate root: the committed contracts moved into this crate with
/// the monorepo flatten (ADR-0024 Round B), so no `..` anymore.
fn workspace_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).to_path_buf()
}

/// Loads the committed Cedar contracts: the schema JSON and the baseline
/// policies split back into their `@id`-annotated units. Same shape as the
/// policy tests' loader — the committed data is the fixture.
fn committed_contracts() -> TestResult<(serde_json::Value, Vec<aioverload_iam::policy::PolicyText>)>
{
    use aioverload_iam::policy::PolicyText;
    let root = workspace_root();
    let schema: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(
        root.join("contracts/cedar/schema.json"),
    )?)?;
    let baseline = std::fs::read_to_string(root.join("contracts/cedar/baseline.cedar"))?;
    let mut policies = Vec::new();
    for block in baseline.split("\n\n") {
        let trimmed = block.trim();
        if trimmed.is_empty() {
            continue;
        }
        let id = trimmed
            .lines()
            .find_map(|line| {
                line.strip_prefix("@id(\"")?
                    .strip_suffix("\")")?
                    .parse::<String>()
                    .ok()
            })
            .ok_or_else(|| format!("a baseline block misses its @id: {trimmed}"))?;
        policies.push(PolicyText {
            id,
            cedar: trimmed.lines().skip(2).collect::<Vec<_>>().join("\n"),
        });
    }
    Ok((schema, policies))
}

/// An audit sink that always fails: the broken trail.
struct BrokenSink;

impl AuditSink for BrokenSink {
    fn audit<'a>(&'a self, _event: &'a AuditEvent) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(std::future::ready(Err("the audit store is down".into())))
    }
}

/// An audit sink that records every event: the healthy trail.
struct RecordingSink(std::sync::Mutex<Vec<AuditEvent>>);

impl AuditSink for RecordingSink {
    fn audit<'a>(&'a self, event: &'a AuditEvent) -> BoxFuture<'a, SharedResult<()>> {
        self.0
            .lock()
            .expect("the recording sink")
            .push(event.clone());
        Box::pin(std::future::ready(Ok(())))
    }
}

/// A principal source answering with one fixed record: the org-admin behind
/// the token, with no delegation.
struct FixedSource(PrincipalRecord);

impl PrincipalSource for FixedSource {
    fn load(&self, _id: Uuid) -> BoxFuture<'_, SharedResult<Option<PrincipalRecord>>> {
        Box::pin(std::future::ready(Ok(Some(self.0.clone()))))
    }

    fn delegation(&self, _id: Uuid) -> BoxFuture<'_, SharedResult<Option<DelegationRecord>>> {
        Box::pin(std::future::ready(Ok(None)))
    }
}

/// One guarded app: a single route whose contract is allowed for org-admins
/// by the committed Cedar baseline (`iam.principal.list` on a Principal
/// resource), guarded by the real middleware with the given audit sink.
fn guarded_app(audit: Arc<dyn AuditSink>) -> TestResult<(axum::Router, String)> {
    let (store, _) = {
        let store = Arc::new(PolicyStore::new());
        let (schema, policies) = committed_contracts()?;
        store.reload(&schema, &policies)?;
        (store, ())
    };
    let authorizer = Arc::new(Authorizer::new(store));
    let authority = Arc::new(TokenAuthority::generate()?);
    let principal_id = Uuid::now_v7();
    let record = PrincipalRecord {
        id: principal_id,
        kind: PrincipalKind::Human,
        name: "auditor".to_string(),
        roles: vec!["org-admin".to_string()],
        scopes: Vec::new(),
        disabled: false,
    };
    let source = Arc::new(FixedSource(record));
    let contract = RouteContract {
        method: "GET".to_string(),
        path: "/guard/check".to_string(),
        operation_id: "guard_check".to_string(),
        action: "iam.principal.list".to_string(),
        resource: ResourceSpec {
            kind: "Principal".to_string(),
            selector: ResourceSelector::Literal {
                id: "all".to_string(),
            },
        },
        access: Access::SignedIn,
        who: Who {
            roles: Vec::new(),
            self_resource: false,
            owner: false,
            members: false,
        },
    };
    let guard = Arc::new(Guard::new(
        vec![contract],
        authority.clone(),
        source,
        authorizer,
        audit,
        Vec::new(),
        "iam-test",
    ));
    let app = axum::Router::new()
        .route("/guard/check", axum::routing::get(|| async { "checked" }))
        .layer(axum::middleware::from_fn_with_state(
            guard,
            aioverload_iam::guard::guard_middleware,
        ));
    let issued = authority.issue(TokenRequest {
        subject: principal_id,
        kind: PrincipalKind::Human,
        scopes: &[],
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;
    Ok((app, issued.token))
}

/// A GET on the guarded route with the given bearer token. The real server
/// supplies the connect info through `into_make_service_with_connect_info`;
/// a one-shot request carries it as a manually inserted extension.
async fn request(app: axum::Router, token: &str) -> TestResult<(axum::http::StatusCode, String)> {
    let mut request = axum::http::Request::builder()
        .method("GET")
        .uri("/guard/check")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())?;
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:42424".parse::<std::net::SocketAddr>()?,
    ));
    let response = app.oneshot(request).await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test]
async fn an_unauditable_allow_is_withdrawn() -> TestResult {
    let (app, token) = guarded_app(Arc::new(BrokenSink))?;

    // The Cedar policies would allow this org-admin request — but the audit
    // sink is broken, so the allow is withdrawn instead of standing
    // unaudited: the response is a failure, never the handler's 200.
    let (status, body) = request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "an allow that cannot be audited must not stand"
    );
    assert!(
        body.contains("withdrawn"),
        "the withdrawal says so: {status} {body}"
    );
    Ok(())
}

#[tokio::test]
async fn the_same_request_flows_when_the_trail_is_healthy() -> TestResult {
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) = guarded_app(sink.clone())?;

    // The control: with a working sink the same request reaches the handler.
    let (status, body) = request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "a healthy audit trail must not block an allowed request: {body}"
    );
    assert_eq!(body, "checked", "the handler ran");

    // And the decision was audited as an allow with the contract's action.
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Allow
                && event.action == "iam.principal.list"),
        "the allow must be on the trail"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The ownership vocabulary: a minimal owner route behind every resolver
// posture. The schema and policy mirror what policy_gen generates for a
// `who.owner` contract.
// ---------------------------------------------------------------------------

/// A resolver serving `Widget` resources with one fixed owner.
struct OwnedResolver(Uuid);

impl aioverload_iam::AttributeResolver for OwnedResolver {
    fn resolve(
        &self,
        kind: &str,
        _id: &str,
    ) -> aioverload_iam::BoxFuture<
        '_,
        aioverload_iam::SharedResult<Option<aioverload_iam::ResourceAttributes>>,
    > {
        let kind = kind.to_string();
        Box::pin(async move {
            match kind.as_str() {
                "Widget" => Ok(Some(aioverload_iam::ResourceAttributes::owned_by([self.0]))),
                other => Err(format!("no attributes are served for kind `{other}`").into()),
            }
        })
    }
}

/// A resolver whose data source always fails.
struct FailingResolver;

impl aioverload_iam::AttributeResolver for FailingResolver {
    fn resolve(
        &self,
        _kind: &str,
        _id: &str,
    ) -> aioverload_iam::BoxFuture<
        '_,
        aioverload_iam::SharedResult<Option<aioverload_iam::ResourceAttributes>>,
    > {
        Box::pin(std::future::ready(Err(
            "the owning service's store is unreachable".into(),
        )))
    }
}

/// A resolver that knows nothing: every resource is unknown.
struct UnknownResolver;

impl aioverload_iam::AttributeResolver for UnknownResolver {
    fn resolve(
        &self,
        _kind: &str,
        _id: &str,
    ) -> aioverload_iam::BoxFuture<
        '_,
        aioverload_iam::SharedResult<Option<aioverload_iam::ResourceAttributes>>,
    > {
        Box::pin(std::future::ready(Ok(None)))
    }
}

/// The minimal schema and policy an owner route gets — the same shape
/// policy_gen emits for `who.owner`.
fn owner_store() -> TestResult<Arc<PolicyStore>> {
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
                            "disabled": { "type": "Boolean" },
                            "delegator_id": { "type": "String", "required": false }
                        }
                    }
                },
                "Widget": {
                    "shape": {
                        "type": "Record",
                        "attributes": {
                            "id": { "type": "String" },
                            "owner": {
                                "type": "Set",
                                "element": { "type": "String" },
                                "required": false
                            }
                        }
                    }
                }
            },
            "actions": {
                "iam.guard.owner-check": {
                    "appliesTo": {
                        "principalTypes": ["Human"],
                        "resourceTypes": ["Widget"],
                        "context": { "type": "RequestContext" }
                    }
                }
            }
        }
    });
    let policies = [aioverload_iam::policy::PolicyText {
        id: "iam.guard.owner-check".to_string(),
        cedar: "permit(principal,\n    action == AiOverload::Action::\"iam.guard.owner-check\",\n    resource is AiOverload::Widget)\nwhen { resource.owner.contains(principal.id) };".to_string(),
    }];
    store.reload(&schema, &policies)?;
    Ok(store)
}

/// One owner-gated app: `GET /guard/widget` whose contract names the Widget
/// with `who.owner`, behind the given resolver posture, speaking for one
/// role-less principal.
fn owner_guarded_app(
    audit: Arc<dyn AuditSink>,
    resolver: Option<Arc<dyn aioverload_iam::AttributeResolver>>,
    principal_id: Uuid,
) -> TestResult<(axum::Router, String)> {
    let authorizer = Arc::new(Authorizer::new(owner_store()?));
    let authority = Arc::new(TokenAuthority::generate()?);
    let record = PrincipalRecord {
        id: principal_id,
        kind: PrincipalKind::Human,
        name: "widget-user".to_string(),
        roles: Vec::new(),
        scopes: Vec::new(),
        disabled: false,
    };
    let source = Arc::new(FixedSource(record));
    let contract = RouteContract {
        method: "GET".to_string(),
        path: "/guard/widget/{id}".to_string(),
        operation_id: "guard_owner_check".to_string(),
        action: "iam.guard.owner-check".to_string(),
        resource: ResourceSpec {
            kind: "Widget".to_string(),
            selector: ResourceSelector::PathParam {
                name: "id".to_string(),
            },
        },
        access: Access::SignedIn,
        who: Who {
            roles: Vec::new(),
            self_resource: false,
            owner: true,
            members: false,
        },
    };
    let guard = Arc::new(
        Guard::new(
            vec![contract],
            authority.clone(),
            source,
            authorizer,
            audit,
            Vec::new(),
            "iam-test",
        )
        .attributes(resolver),
    );
    let app = axum::Router::new()
        .route(
            "/guard/widget/{id}",
            axum::routing::get(|| async { "the widget" }),
        )
        .layer(axum::middleware::from_fn_with_state(
            guard,
            aioverload_iam::guard::guard_middleware,
        ));
    let issued = authority.issue(TokenRequest {
        subject: principal_id,
        kind: PrincipalKind::Human,
        scopes: &[],
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;
    Ok((app, issued.token))
}

/// A GET on the owner-gated route, speaking for the widget `w-42`.
async fn owner_request(
    app: axum::Router,
    token: &str,
) -> TestResult<(axum::http::StatusCode, String)> {
    let mut request = axum::http::Request::builder()
        .method("GET")
        .uri("/guard/widget/w-42")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())?;
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:42424".parse::<std::net::SocketAddr>()?,
    ));
    let response = app.oneshot(request).await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test]
async fn owner_routes_allow_the_resolved_owner() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) =
        owner_guarded_app(sink.clone(), Some(Arc::new(OwnedResolver(caller))), caller)?;

    // The resolver names the caller as the widget's owner: allowed.
    let (status, body) = owner_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "the resolved owner passes: {body}"
    );
    assert_eq!(body, "the widget", "the handler ran");

    // And the allow is on the trail with the route's action.
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Allow
                && event.action == "iam.guard.owner-check"),
        "the owner allow is audited"
    );
    Ok(())
}

#[tokio::test]
async fn owner_routes_deny_everyone_but_the_resolved_owner() -> TestResult {
    // The resolver names somebody else as the owner.
    let caller = Uuid::now_v7();
    let other = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) =
        owner_guarded_app(sink.clone(), Some(Arc::new(OwnedResolver(other))), caller)?;

    let (status, body) = owner_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "a non-owner is denied: {body}"
    );
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny),
        "the owner denial is audited"
    );
    Ok(())
}

#[tokio::test]
async fn a_failing_attribute_resolver_fails_closed_and_names_the_reason() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) = owner_guarded_app(sink.clone(), Some(Arc::new(FailingResolver)), caller)?;

    // The owning service's data source is down: deny (fail closed), never a
    // silent allow through a missing attribute.
    let (status, body) = owner_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "a broken resolver fails closed: {body}"
    );

    // The denial is on the trail, names the resolution failure, and — as the
    // middleware writes source-failure events — names the attempted action.
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny
                && event.action == "iam.guard.owner-check"
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("could not be resolved"))),
        "the audited deny names the action and the attribute failure: {:?}",
        recorded
            .iter()
            .map(|event| (event.action.clone(), event.reason.clone()))
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[tokio::test]
async fn a_missing_attribute_resolver_fails_closed() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    // No resolver registered at all: every owner contract denies.
    let (app, token) = owner_guarded_app(sink.clone(), None, caller)?;

    let (status, body) = owner_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "an unregistered resolver denies: {body}"
    );
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("no attribute resolver"))),
        "the audited deny names the missing resolver"
    );
    Ok(())
}

#[tokio::test]
async fn an_unknown_resource_fails_closed() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    // The resolver answers Ok(None): the resource is unknown to it.
    let (app, token) = owner_guarded_app(sink.clone(), Some(Arc::new(UnknownResolver)), caller)?;

    let (status, body) = owner_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "an unknown resource denies: {body}"
    );
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("unknown to the attribute resolver"))),
        "the audited deny names the unknown resource"
    );
    Ok(())
}

#[tokio::test]
async fn an_empty_owner_set_denies() -> TestResult {
    // The resource is known but owns nobody.
    struct UnownedResolver;
    impl aioverload_iam::AttributeResolver for UnownedResolver {
        fn resolve(
            &self,
            _kind: &str,
            _id: &str,
        ) -> aioverload_iam::BoxFuture<
            '_,
            aioverload_iam::SharedResult<Option<aioverload_iam::ResourceAttributes>>,
        > {
            Box::pin(std::future::ready(Ok(Some(
                aioverload_iam::ResourceAttributes::empty(),
            ))))
        }
    }
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) = owner_guarded_app(sink.clone(), Some(Arc::new(UnownedResolver)), caller)?;

    let (status, body) = owner_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "an empty owner set denies: {body}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The membership vocabulary: the same resolver postures behind a members
// route. The schema and policy mirror what policy_gen generates for a
// `who.members` contract with an org-admin role arm — the project-route
// shape of ADR-0029.
// ---------------------------------------------------------------------------

/// A resolver serving `Widget` resources with one fixed member set beside
/// an owner nobody matches.
struct MemberResolver(Vec<Uuid>);

impl aioverload_iam::AttributeResolver for MemberResolver {
    fn resolve(
        &self,
        kind: &str,
        _id: &str,
    ) -> aioverload_iam::BoxFuture<
        '_,
        aioverload_iam::SharedResult<Option<aioverload_iam::ResourceAttributes>>,
    > {
        let kind = kind.to_string();
        let members = self.0.clone();
        Box::pin(async move {
            match kind.as_str() {
                "Widget" => Ok(Some(aioverload_iam::ResourceAttributes {
                    owner: Vec::new(),
                    members,
                })),
                other => Err(format!("no attributes are served for kind `{other}`").into()),
            }
        })
    }
}

/// The minimal schema and policy a members route gets — the same shape
/// policy_gen emits for `who.members` beside an org-admin role arm.
fn members_store() -> TestResult<Arc<PolicyStore>> {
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
                            "disabled": { "type": "Boolean" },
                            "delegator_id": { "type": "String", "required": false }
                        }
                    }
                },
                "Widget": {
                    "shape": {
                        "type": "Record",
                        "attributes": {
                            "id": { "type": "String" },
                            "members": {
                                "type": "Set",
                                "element": { "type": "String" },
                                "required": false
                            }
                        }
                    }
                }
            },
            "actions": {
                "iam.guard.members-check": {
                    "appliesTo": {
                        "principalTypes": ["Human"],
                        "resourceTypes": ["Widget"],
                        "context": { "type": "RequestContext" }
                    }
                }
            }
        }
    });
    let policies = [aioverload_iam::policy::PolicyText {
        id: "iam.guard.members-check".to_string(),
        cedar: "permit(principal,\n    action == AiOverload::Action::\"iam.guard.members-check\",\n    resource is AiOverload::Widget)\nwhen { principal.roles.contains(\"org-admin\") || resource.members.contains(principal.id) };".to_string(),
    }];
    store.reload(&schema, &policies)?;
    Ok(store)
}

/// One member-gated app: `GET /guard/widget/{id}` whose contract names the
/// Widget with `who.members` beside the org-admin role arm, behind the
/// given resolver posture, speaking for the given principal.
fn members_guarded_app(
    audit: Arc<dyn AuditSink>,
    resolver: Option<Arc<dyn aioverload_iam::AttributeResolver>>,
    principal_id: Uuid,
    roles: Vec<String>,
) -> TestResult<(axum::Router, String)> {
    let authorizer = Arc::new(Authorizer::new(members_store()?));
    let authority = Arc::new(TokenAuthority::generate()?);
    let record = PrincipalRecord {
        id: principal_id,
        kind: PrincipalKind::Human,
        name: "widget-user".to_string(),
        roles,
        scopes: Vec::new(),
        disabled: false,
    };
    let source = Arc::new(FixedSource(record));
    let contract = RouteContract {
        method: "GET".to_string(),
        path: "/guard/widget/{id}".to_string(),
        operation_id: "guard_members_check".to_string(),
        action: "iam.guard.members-check".to_string(),
        resource: ResourceSpec {
            kind: "Widget".to_string(),
            selector: ResourceSelector::PathParam {
                name: "id".to_string(),
            },
        },
        access: Access::SignedIn,
        who: Who {
            roles: vec!["org-admin".to_string()],
            self_resource: false,
            owner: false,
            members: true,
        },
    };
    let guard = Arc::new(
        Guard::new(
            vec![contract],
            authority.clone(),
            source,
            authorizer,
            audit,
            Vec::new(),
            "iam-test",
        )
        .attributes(resolver),
    );
    let app = axum::Router::new()
        .route(
            "/guard/widget/{id}",
            axum::routing::get(|| async { "the widget" }),
        )
        .layer(axum::middleware::from_fn_with_state(
            guard,
            aioverload_iam::guard::guard_middleware,
        ));
    let issued = authority.issue(TokenRequest {
        subject: principal_id,
        kind: PrincipalKind::Human,
        scopes: &[],
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(60),
    })?;
    Ok((app, issued.token))
}

/// A GET on the member-gated route, speaking for the widget `w-42`.
async fn members_request(
    app: axum::Router,
    token: &str,
) -> TestResult<(axum::http::StatusCode, String)> {
    let mut request = axum::http::Request::builder()
        .method("GET")
        .uri("/guard/widget/w-42")
        .header("authorization", format!("Bearer {token}"))
        .body(axum::body::Body::empty())?;
    request.extensions_mut().insert(axum::extract::ConnectInfo(
        "127.0.0.1:42424".parse::<std::net::SocketAddr>()?,
    ));
    let response = app.oneshot(request).await?;
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

#[tokio::test]
async fn members_routes_allow_the_resolved_member() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) = members_guarded_app(
        sink.clone(),
        Some(Arc::new(MemberResolver(vec![caller]))),
        caller,
        Vec::new(),
    )?;

    // The resolver names the caller as the widget's member: allowed,
    // without any role.
    let (status, body) = members_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "the resolved member passes: {body}"
    );
    assert_eq!(body, "the widget", "the handler ran");

    // And the allow is on the trail with the route's action.
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Allow
                && event.action == "iam.guard.members-check"),
        "the member allow is audited"
    );
    Ok(())
}

#[tokio::test]
async fn members_routes_deny_everyone_but_the_resolved_member() -> TestResult {
    // The resolver names somebody else as the member.
    let caller = Uuid::now_v7();
    let other = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) = members_guarded_app(
        sink.clone(),
        Some(Arc::new(MemberResolver(vec![other]))),
        caller,
        Vec::new(),
    )?;

    let (status, body) = members_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "a non-member is denied: {body}"
    );
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny),
        "the member denial is audited"
    );
    Ok(())
}

#[tokio::test]
async fn members_routes_fail_closed_on_a_failing_resolver() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    let (app, token) = members_guarded_app(
        sink.clone(),
        Some(Arc::new(FailingResolver)),
        caller,
        Vec::new(),
    )?;

    // The owning service's data source is down: deny (fail closed), never a
    // silent allow through a missing attribute.
    let (status, body) = members_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "a broken resolver fails closed: {body}"
    );

    // The denial is on the trail and names the resolution failure.
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny
                && event.action == "iam.guard.members-check"
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("could not be resolved"))),
        "the audited deny names the action and the attribute failure: {:?}",
        recorded
            .iter()
            .map(|event| (event.action.clone(), event.reason.clone()))
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[tokio::test]
async fn members_routes_fail_closed_without_a_resolver() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    // No resolver registered at all: every members contract denies.
    let (app, token) = members_guarded_app(sink.clone(), None, caller, Vec::new())?;

    let (status, body) = members_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "an unregistered resolver denies: {body}"
    );
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("no attribute resolver"))),
        "the audited deny names the missing resolver"
    );
    Ok(())
}

#[tokio::test]
async fn members_routes_fail_closed_on_an_unknown_resource() -> TestResult {
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));
    // The resolver answers Ok(None): the resource is unknown to it.
    let (app, token) = members_guarded_app(
        sink.clone(),
        Some(Arc::new(UnknownResolver)),
        caller,
        Vec::new(),
    )?;

    let (status, body) = members_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "an unknown resource denies: {body}"
    );
    let recorded = sink.0.lock().expect("the recording sink");
    assert!(
        recorded
            .iter()
            .any(|event| event.kind == aioverload_iam::AuditKind::Deny
                && event
                    .reason
                    .as_deref()
                    .is_some_and(|reason| reason.contains("unknown to the attribute resolver"))),
        "the audited deny names the unknown resource"
    );
    Ok(())
}

#[tokio::test]
async fn an_empty_members_set_denies_but_the_role_arm_stays_alive() -> TestResult {
    // The resource is known but members nobody.
    struct MemberlessResolver;
    impl aioverload_iam::AttributeResolver for MemberlessResolver {
        fn resolve(
            &self,
            _kind: &str,
            _id: &str,
        ) -> aioverload_iam::BoxFuture<
            '_,
            aioverload_iam::SharedResult<Option<aioverload_iam::ResourceAttributes>>,
        > {
            Box::pin(std::future::ready(Ok(Some(
                aioverload_iam::ResourceAttributes::empty(),
            ))))
        }
    }
    let resolver: Arc<dyn aioverload_iam::AttributeResolver> = Arc::new(MemberlessResolver);
    let caller = Uuid::now_v7();
    let sink = Arc::new(RecordingSink(std::sync::Mutex::new(Vec::new())));

    // A role-less caller is denied: the members arm cannot fire on an
    // empty set — fail closed.
    let (app, token) =
        members_guarded_app(sink.clone(), Some(resolver.clone()), caller, Vec::new())?;
    let (status, body) = members_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::FORBIDDEN,
        "an empty members set denies: {body}"
    );

    // The org-admin passes on the same empty-attribute resource: the role
    // arm stays alive when the members attribute is absent.
    let admin = Uuid::now_v7();
    let (app, token) = members_guarded_app(
        sink.clone(),
        Some(resolver),
        admin,
        vec!["org-admin".to_string()],
    )?;
    let (status, body) = members_request(app, &token).await?;
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "the role arm needs no members: {body}"
    );
    Ok(())
}
