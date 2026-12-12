//! ADR-0021 end-to-end: per-deployment credentials against a real
//! operator-mode `nats:2.12.4` (trusted operator, full resolver) and a real
//! Postgres — provision, possession renewal, revocation with the live
//! transport cut, the least-privilege service path, and the no-secret
//! guarantees (database, audit, responses).
//!
//! Each test boots its own stack and drives the real guarded router over
//! HTTP; NATS clients use the events bus with the in-memory `AuthCredential`,
//! exactly like the bridge will.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aioverload_events::bus::{AuthCredential, BusOptions, EventBus};
use aioverload_events::events::EventEnvelope;
use aioverload_events::stream::StreamSpec;
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_iam::nats_creds::{NatsScope, UserIdentity, decode_jwt_claims, sign_renewal_proof};
use aioverload_iam::operator::{BootstrapMaterial, generate_bootstrap, push_account_jwt};
use aioverload_iam::policy::PolicyStore;
use aioverload_iam::token::TokenAuthority;
use aioverload_iam_server::policy_gen;
use aioverload_iam_server::state::{AppState, Config, OperatorConfig, RedactedSeed, ServerAudit};
use serde_json::{Value, json};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::Nats;
use testcontainers_modules::postgres::Postgres;
use tokio::net::TcpListener;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// How long to wait for a bus message or a connection-state change.
const WAIT_TIMEOUT: Duration = Duration::from_secs(25);

/// One operator-mode API under test.
struct OperatorApi {
    /// The bound base URL.
    base: String,
    /// The test Postgres URL, for direct binding-row checks.
    db_url: String,
    /// The operator-mode NATS URL.
    nats_url: String,
    /// The generated operator material (test-side custody and monitor users).
    material: BootstrapMaterial,
    /// Holds the containers alive.
    _postgres: ContainerAsync<Postgres>,
    /// Holds the NATS container alive.
    _nats: ContainerAsync<Nats>,
    /// The server task's join handle.
    server: tokio::task::JoinHandle<TestResult<()>>,
}

impl Drop for OperatorApi {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// A bearer token with its principal id.
struct Token {
    /// The opaque token.
    token: String,
    /// The principal it speaks for.
    principal_id: Uuid,
}

/// Boots Postgres, an operator-mode NATS (SYS account seeded, the platform
/// account pushed the production way) and the guarded API with the operator
/// section configured.
async fn start_operator_api(tune: impl FnOnce(&mut Config)) -> TestResult<(OperatorApi, Token)> {
    let postgres = Postgres::default().with_tag("16-alpine").start().await?;
    let pg_port = postgres.get_host_port_ipv4(5432).await?;
    let db_url = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres");

    let material = generate_bootstrap()?;
    let nats = Nats::default()
        .with_tag("2.12.4")
        .with_copy_to(
            format!("/tmp/nats-resolver/{}.jwt", material.sys_account_public_key),
            material.sys_account_jwt.clone().into_bytes(),
        )
        .with_copy_to(
            "/etc/nats/operator-test.conf",
            material
                .render_server_config("/tmp/nats-resolver")
                .into_bytes(),
        )
        .with_cmd(["-c", "/etc/nats/operator-test.conf"])
        .start()
        .await?;
    let nats_port = nats.get_host_port_ipv4(4222).await?;
    let nats_url = format!("nats://127.0.0.1:{nats_port}");

    // The initial account push, exactly as `operator-push` does it.
    let custody = material.custody()?;
    let account_jwt = custody.build_account_jwt(&Default::default())?;
    push_account_jwt(
        &nats_url,
        &custody,
        &account_jwt,
        5,
        Duration::from_millis(500),
    )
    .await?;

    let mut config = Config::default();
    config.db.url = db_url.clone();
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 100;
    config.operator = Some(OperatorConfig {
        url: nats_url.clone(),
        account_public_key: material.account_public_key.clone(),
        account_signing_seed: RedactedSeed(material.account_signing_seed.clone()),
        operator_seed: RedactedSeed(material.operator_seed.clone()),
        sys_account_seed: RedactedSeed(material.sys_account_seed.clone()),
        user_ttl_seconds: 900,
        push_retries: 3,
        push_retry_delay_ms: 200,
        renew_rate_limit_per_minute: 100,
        renew_max_skew_seconds: 300,
    });
    tune(&mut config);
    config.validate()?;

    let pool = aioverload_iam_server::db::connect(&config.db.url).await?;
    aioverload_iam_server::db::migrate(&pool).await?;
    let store = aioverload_iam_server::db::Store::new(pool);

    let tokens = Arc::new(TokenAuthority::generate()?);
    let policies = Arc::new(PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(store.clone(), None));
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

    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&state).await?;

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

    let app = aioverload_iam_server::router(state.clone(), false)?;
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

    let api = OperatorApi {
        base: format!("http://{addr}"),
        db_url,
        nats_url,
        material,
        _postgres: postgres,
        _nats: nats,
        server,
    };
    let admin = sign_in(&api.base, "admin", &admin_password).await?;
    Ok((api, admin))
}

/// Signs in with a username/password.
async fn sign_in(base: &str, username: &str, password: &str) -> TestResult<Token> {
    let (status, body) = call(
        base,
        reqwest::Method::POST,
        "/v0/tokens/exchange",
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await?;
    assert_eq!(status, 200, "the sign-in must succeed: {body}");
    Ok(Token {
        token: body["token"].as_str().expect("the token").to_string(),
        principal_id: body["principal_id"].as_str().expect("the id").parse()?,
    })
}

/// One JSON call; returns the status and the parsed body (null when empty).
async fn call(
    base: &str,
    method: reqwest::Method,
    path: &str,
    token: Option<&Token>,
    body: Option<Value>,
) -> TestResult<(u16, Value)> {
    let client = reqwest::Client::new();
    let mut request = client.request(method, format!("{base}{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(&token.token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await?;
    let status = response.status().as_u16();
    let text = response.text().await?;
    let value: Value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(&text)?
    };
    Ok((status, value))
}

/// Creates a human with a password and optional scopes, and signs them in.
async fn create_human(
    api: &OperatorApi,
    admin: &Token,
    name: &str,
    scopes: &[&str],
) -> TestResult<Token> {
    let (status, body) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/principals",
        Some(admin),
        Some(json!({
            "kind": "human",
            "name": name,
            "password": "owner-password",
            "scopes": scopes,
        })),
    )
    .await?;
    assert_eq!(status, 201, "the human must be created: {body}");
    sign_in(&api.base, name, "owner-password").await
}

/// Connects a deployment user to the operator-mode bus, the way the bridge
/// will: the in-memory credential, nothing on disk.
async fn connect_user(nats_url: &str, jwt: &str, seed: &str) -> TestResult<EventBus> {
    EventBus::connect(
        BusOptions::new(nats_url)
            .with_name("deployment-credential-test")
            .with_auth_credential(AuthCredential::new(jwt, seed)),
    )
    .await
}

/// A monitor user of the platform account with wildcard grants, for the
/// delivery-side half of the ACL proofs.
async fn connect_monitor(api: &OperatorApi) -> TestResult<EventBus> {
    let custody = api.material.custody()?;
    let monitor = custody.mint_deployment_user(
        Uuid::nil(),
        UserIdentity::Fresh,
        &NatsScope::empty().publishing(">").subscribing(">"),
        Duration::from_secs(3600),
    )?;
    connect_user(
        &api.nats_url,
        &monitor.user_jwt,
        monitor.user_seed.as_deref().expect("a fresh mint seed"),
    )
    .await
}

/// Whether the bus is currently connected.
fn connected(bus: &EventBus) -> bool {
    bus.connection_state() == async_nats::connection::State::Connected
}

/// Proves a fresh subscription is registered before the publish under test
/// fires: the server processes one connection's operations in order, so a
/// barrier published on the SUBSCRIBER's own connection comes back only once
/// its SUB is active. `flush()` is no substitute — unlike the PING/PONG
/// flush of other NATS clients, async-nats 0.50's flush only drains the
/// client's write buffer (its `Command::Flush` enqueues no PING), so a
/// cross-connection publish can overtake the SUB (the publisher_identity.rs
/// pattern, observed as a starved receive under load).
async fn await_subscription(
    bus: &EventBus,
    events: &mut async_nats::Subscriber,
    barrier_subject: &str,
) -> TestResult {
    bus.client()
        .publish(barrier_subject.to_string(), "barrier".into())
        .await?;
    let message = tokio::time::timeout(WAIT_TIMEOUT, futures::StreamExt::next(events))
        .await
        .map_err(|_| format!("the barrier on `{barrier_subject}` never came back"))?
        .ok_or_else(|| {
            format!("the subscription stream ended before the barrier on `{barrier_subject}`")
        })?;
    assert_eq!(
        message.payload.as_ref(),
        b"barrier",
        "the barrier must be the first message on `{barrier_subject}`"
    );
    Ok(())
}

/// Polls a condition until it holds or the timeout elapses.
async fn wait_for(
    what: &str,
    timeout: Duration,
    mut condition: impl FnMut() -> bool,
) -> TestResult {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("timed out after {timeout:?} waiting for {what}").into())
}

/// Reads one binding row as JSON text, for the no-secret-in-the-database
/// proofs.
async fn binding_row_json(db_url: &str, deployment_id: Uuid) -> TestResult<String> {
    let pool = sqlx::PgPool::connect(db_url).await?;
    let row: (String,) = sqlx::query_as(
        "SELECT row_to_json(d)::text FROM deployment_credentials d WHERE deployment_id = $1",
    )
    .bind(deployment_id)
    .fetch_one(&pool)
    .await?;
    pool.close().await;
    Ok(row.0)
}

/// Provisions a d1 deployment for the caller and returns the response body.
async fn provision_d1(api: &OperatorApi, owner: &Token, deployment_id: Uuid) -> TestResult<Value> {
    let (status, body) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(owner),
        Some(json!({ "deployment_id": deployment_id, "shape": "d1" })),
    )
    .await?;
    assert_eq!(status, 201, "the d1 provision must succeed: {body}");
    Ok(body)
}

/// The exact publish/subscribe lists a d1 bridge gets (ADR-0019 §4).
fn d1_subjects(deployment_id: Uuid) -> (Vec<String>, Vec<String>) {
    (
        vec![
            format!("bridge.v0.deployment.{deployment_id}.evt.>"),
            "iam.v0.audit.>".to_string(),
            "$JS.API.STREAM.INFO.BRIDGE_CMD".to_string(),
            "$JS.API.STREAM.INFO.BRIDGE_EVT".to_string(),
            "$JS.API.CONSUMER.INFO.BRIDGE_CMD.>".to_string(),
            "$JS.API.CONSUMER.CREATE.BRIDGE_CMD.>".to_string(),
            "$JS.API.CONSUMER.MSG.NEXT.BRIDGE_CMD.>".to_string(),
        ],
        vec![
            format!("bridge.v0.deployment.{deployment_id}.cmd.>"),
            "_INBOX.>".to_string(),
        ],
    )
}

// ---------------------------------------------------------------------------
// Provision
// ---------------------------------------------------------------------------

/// D1: the owner self-provisions; the minted user works on the real bus with
/// exactly the server-computed subjects; no IAM principal, no API key, no
/// secret in the binding row.
#[tokio::test]
async fn d1_provision_binds_the_caller_and_enforces_the_exact_subjects() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(&api, &admin, "owner-d1", &[]).await?;
    let deployment_id = Uuid::now_v7();

    let principals_before = call(
        &api.base,
        reqwest::Method::GET,
        "/v0/principals",
        Some(&admin),
        None,
    )
    .await?
    .1
    .as_array()
    .map(Vec::len)
    .unwrap_or_default();

    let body = provision_d1(&api, &owner, deployment_id).await?;
    assert_eq!(body["deployment_id"], json!(deployment_id.to_string()));
    assert!(
        body.get("api_key").is_none(),
        "a d1 provision returns no API key: {body}"
    );
    let jwt = body["jwt"].as_str().expect("the jwt").to_string();
    let seed = body["seed"].as_str().expect("the seed").to_string();
    let user_public_key = body["user_public_key"]
        .as_str()
        .expect("the key")
        .to_string();

    // The JWT carries exactly the server-computed subjects — no caller list.
    let claims = decode_jwt_claims(&jwt)?;
    let (publish, subscribe) = d1_subjects(deployment_id);
    assert_eq!(claims["nats"]["type"], "user");
    assert_eq!(claims["sub"], json!(user_public_key));
    assert_eq!(
        claims["nats"]["issuer_account"],
        json!(api.material.account_public_key)
    );
    assert_eq!(claims["nats"]["pub"]["allow"], json!(publish));
    assert_eq!(claims["nats"]["sub"]["allow"], json!(subscribe));

    // The credential works on the real bus, confined to its subjects.
    let user = connect_user(&api.nats_url, &jwt, &seed).await?;
    let monitor = connect_monitor(&api).await?;
    let evt_filter = SubjectFilter::new(format!("bridge.v0.deployment.{deployment_id}.evt.>"))?;
    let mut monitor_events = monitor.client().subscribe(evt_filter.to_string()).await?;
    // The subscription must be proven live before the cross-connection
    // publish under test fires; flush alone cannot order them.
    monitor.client().flush().await?;
    await_subscription(
        &monitor,
        &mut monitor_events,
        &format!("bridge.v0.deployment.{deployment_id}.evt.barrier"),
    )
    .await?;
    user.client()
        .publish(
            format!("bridge.v0.deployment.{deployment_id}.evt.status"),
            "up".into(),
        )
        .await?;
    let message = tokio::time::timeout(WAIT_TIMEOUT, futures::StreamExt::next(&mut monitor_events))
        .await
        .expect("the allowed publish must arrive")
        .expect("the monitor subscription stays open");
    assert_eq!(message.payload.as_ref(), b"up");

    // A publish outside the allow list never arrives — with the barrier
    // proving the subscription live first, so the denial cannot false-pass
    // on an unregistered SUB.
    let harness_filter = SubjectFilter::new("harness.v0.session.>")?;
    let mut monitor_harness = monitor
        .client()
        .subscribe(harness_filter.to_string())
        .await?;
    monitor.client().flush().await?;
    await_subscription(&monitor, &mut monitor_harness, "harness.v0.session.barrier").await?;
    user.client()
        .publish("harness.v0.session.deadbeef.cmd.message", "nope".into())
        .await?;
    assert!(
        tokio::time::timeout(
            Duration::from_millis(700),
            futures::StreamExt::next(&mut monitor_harness)
        )
        .await
        .is_err(),
        "a d1 credential must never publish on the harness leg"
    );

    // No IAM principal and no API key were created for the deployment.
    let principals_after = call(
        &api.base,
        reqwest::Method::GET,
        "/v0/principals",
        Some(&admin),
        None,
    )
    .await?
    .1
    .as_array()
    .map(Vec::len)
    .unwrap_or_default();
    assert_eq!(
        principals_before, principals_after,
        "a d1 deployment creates no IAM principal"
    );

    // The binding row holds no secret.
    let row = binding_row_json(&api.db_url, deployment_id).await?;
    assert!(!row.contains(&seed), "the seed must never be stored: {row}");
    assert!(!row.contains(&jwt), "the JWT must never be stored: {row}");
    assert!(
        row.contains(&user_public_key),
        "the public key is the binding: {row}"
    );
    Ok(())
}

/// D2: the owner derives from the delegation, the agent from the delegation
/// alone, and the returned API key works through the chained exchange — no
/// org-admin call anywhere (the caller is a plain human).
#[tokio::test]
async fn d2_provision_derives_owner_and_agent_from_the_delegation() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(&api, &admin, "owner-d2", &["events.run", "events.sandbox"]).await?;
    let (status, delegation) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/delegations",
        Some(&owner),
        Some(json!({ "agent_name": "deployment-agent", "scopes": ["events.run"] })),
    )
    .await?;
    assert_eq!(status, 201, "the delegation must be created: {delegation}");
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;
    let agent_id: Uuid = delegation["agent_id"]
        .as_str()
        .expect("the agent id")
        .parse()?;

    let deployment_id = Uuid::now_v7();
    let session_id = Uuid::now_v7();
    let (status, body) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({
            "deployment_id": deployment_id,
            "shape": "d2",
            "delegation_id": delegation_id,
            "session_id": session_id,
        })),
    )
    .await?;
    assert_eq!(status, 201, "the d2 provision must succeed: {body}");
    let api_key = body["api_key"]
        .as_str()
        .expect("a d2 provision returns the agent API key")
        .to_string();

    // The subjects include the harness session leg, computed from the
    // session coordinate — never from a caller list.
    let claims = decode_jwt_claims(body["jwt"].as_str().expect("the jwt"))?;
    let publish = claims["nats"]["pub"]["allow"]
        .as_array()
        .expect("the publish list")
        .iter()
        .filter_map(|s| s.as_str().map(str::to_string))
        .collect::<Vec<_>>();
    assert!(
        publish.contains(&format!("harness.v0.session.{session_id}.cmd.>")),
        "the d2 leg is in the allow list: {publish:?}"
    );

    // The binding derived owner and agent from the delegation alone.
    let row = binding_row_json(&api.db_url, deployment_id).await?;
    assert!(
        row.contains(&format!("\"owner_id\":\"{}\"", owner.principal_id)),
        "the owner is the delegator: {row}"
    );
    assert!(
        row.contains(&format!("\"agent_id\":\"{agent_id}\"")),
        "the agent derives from the delegation: {row}"
    );

    // The API key works through the chained exchange: the token carries the
    // delegation's fresh scopes — minted without any org-admin call.
    let (status, exchanged) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/tokens/exchange",
        None,
        Some(json!({ "api_key": api_key, "delegation_id": delegation_id.to_string() })),
    )
    .await?;
    assert_eq!(status, 200, "the agent key must exchange: {exchanged}");
    assert_eq!(exchanged["scopes"], json!(["events.run"]));
    Ok(())
}

/// The least-privilege service path: a machine with the `deployment-provisioner`
/// role provisions (and revokes) for a named owner — never an org-admin; a
/// machine without the role and a plain human naming another owner are denied.
#[tokio::test]
async fn the_service_path_provisions_for_a_named_owner_without_org_admin() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(&api, &admin, "owner-svc", &[]).await?;

    // The launcher-like service: a machine with the provisioner role only.
    let (status, machine) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/principals",
        Some(&admin),
        Some(json!({ "kind": "machine", "name": "launcher-svc" })),
    )
    .await?;
    assert_eq!(status, 201, "the machine must be created: {machine}");
    let machine_id: Uuid = machine["id"].as_str().expect("the id").parse()?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/principals/{machine_id}/roles"),
        Some(&admin),
        Some(json!({ "grant": ["deployment-provisioner"], "revoke": [] })),
    )
    .await?;
    assert_eq!(status, 200, "the provisioner role must be granted");
    let (status, key) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/api-keys",
        Some(&admin),
        Some(json!({ "principal_id": machine_id, "name": "launcher" })),
    )
    .await?;
    assert_eq!(status, 201, "the machine key must be created: {key}");
    let (status, exchanged) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/tokens/exchange",
        None,
        Some(json!({ "api_key": key["plaintext"].as_str().expect("the key") })),
    )
    .await?;
    assert_eq!(status, 200, "the machine must sign in: {exchanged}");
    let machine_token = Token {
        token: exchanged["token"].as_str().expect("the token").to_string(),
        principal_id: machine_id,
    };

    // The service provisions for the verified owner it names.
    let deployment_id = Uuid::now_v7();
    let (status, body) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&machine_token),
        Some(json!({
            "deployment_id": deployment_id,
            "shape": "d1",
            "owner_id": owner.principal_id,
        })),
    )
    .await?;
    assert_eq!(status, 201, "the service path must provision: {body}");
    let row = binding_row_json(&api.db_url, deployment_id).await?;
    assert!(
        row.contains(&format!("\"owner_id\":\"{}\"", owner.principal_id)),
        "the binding names the verified owner: {row}"
    );

    // The service revokes what it provisioned.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/revoke"),
        Some(&machine_token),
        None,
    )
    .await?;
    assert_eq!(status, 204, "the service path must revoke");

    // A provisioner naming a nonexistent owner gets a clean 4xx, never the
    // foreign-key violation surfacing as a 500.
    let (status, body) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&machine_token),
        Some(json!({
            "deployment_id": Uuid::now_v7(),
            "shape": "d1",
            "owner_id": Uuid::now_v7(),
        })),
    )
    .await?;
    assert_eq!(status, 400, "an unknown owner must be a clean 4xx: {body}");

    // A machine WITHOUT the role may not name another owner.
    let (status, plain_machine) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/principals",
        Some(&admin),
        Some(json!({ "kind": "machine", "name": "plain-svc" })),
    )
    .await?;
    assert_eq!(status, 201, "{plain_machine}");
    let plain_id: Uuid = plain_machine["id"].as_str().expect("the id").parse()?;
    let (status, plain_key) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/api-keys",
        Some(&admin),
        Some(json!({ "principal_id": plain_id, "name": "plain" })),
    )
    .await?;
    assert_eq!(status, 201, "{plain_key}");
    let (status, exchanged) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/tokens/exchange",
        None,
        Some(json!({ "api_key": plain_key["plaintext"].as_str().expect("the key") })),
    )
    .await?;
    assert_eq!(status, 200, "{exchanged}");
    let plain_token = Token {
        token: exchanged["token"].as_str().expect("the token").to_string(),
        principal_id: plain_id,
    };
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&plain_token),
        Some(json!({
            "deployment_id": Uuid::now_v7(),
            "shape": "d1",
            "owner_id": owner.principal_id,
        })),
    )
    .await?;
    assert_eq!(status, 403, "a service without the role must be denied");

    // A plain human may not name another owner either.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({
            "deployment_id": Uuid::now_v7(),
            "shape": "d1",
            "owner_id": admin.principal_id,
        })),
    )
    .await?;
    assert_eq!(status, 403, "a caller may not provision for another owner");
    Ok(())
}

/// Spoofed coordinates and duplicates are rejected honestly: no caller
/// subjects, no caller owner for d2, no foreign or dead delegation, and a
/// duplicate deployment id is a conflict that replays no secret.
#[tokio::test]
async fn provisioning_rejects_spoofed_coordinates_and_duplicates() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(
        &api,
        &admin,
        "owner-spoof",
        &["events.run", "events.sandbox"],
    )
    .await?;
    let other = create_human(&api, &admin, "other-spoof", &["events.run"]).await?;
    let (status, delegation) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/delegations",
        Some(&owner),
        Some(json!({ "agent_name": "spoof-agent", "scopes": ["events.run"] })),
    )
    .await?;
    assert_eq!(status, 201, "{delegation}");
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;

    // d2 with an owner that is not the delegator.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({
            "deployment_id": Uuid::now_v7(),
            "shape": "d2",
            "delegation_id": delegation_id,
            "session_id": Uuid::now_v7(),
            "owner_id": other.principal_id,
        })),
    )
    .await?;
    assert_eq!(status, 400, "a mismatched owner_id must be rejected");

    // d2 naming someone else's delegation.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&other),
        Some(json!({
            "deployment_id": Uuid::now_v7(),
            "shape": "d2",
            "delegation_id": delegation_id,
            "session_id": Uuid::now_v7(),
        })),
    )
    .await?;
    assert_eq!(status, 403, "a foreign delegation must be denied");

    // d2 naming an unknown delegation — uniform with the foreign case.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({
            "deployment_id": Uuid::now_v7(),
            "shape": "d2",
            "delegation_id": Uuid::now_v7(),
            "session_id": Uuid::now_v7(),
        })),
    )
    .await?;
    assert_eq!(
        status, 403,
        "an unknown delegation must be denied uniformly"
    );

    // d1 with d2 coordinates, and an unknown shape.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({
            "deployment_id": Uuid::now_v7(),
            "shape": "d1",
            "delegation_id": delegation_id,
        })),
    )
    .await?;
    assert_eq!(status, 400, "d1 must reject a delegation_id");
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({ "deployment_id": Uuid::now_v7(), "shape": "d3" })),
    )
    .await?;
    assert_eq!(status, 400, "an unknown shape must be rejected");

    // A duplicate deployment id: conflict, and no secret is replayed.
    let deployment_id = Uuid::now_v7();
    let first = provision_d1(&api, &owner, deployment_id).await?;
    let (status, duplicate) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({ "deployment_id": deployment_id, "shape": "d1" })),
    )
    .await?;
    assert_eq!(status, 409, "a duplicate must conflict: {duplicate}");
    assert!(
        duplicate.get("jwt").is_none(),
        "no JWT is replayed: {duplicate}"
    );
    assert!(
        duplicate.get("seed").is_none(),
        "no seed is replayed: {duplicate}"
    );
    assert_ne!(
        first["user_public_key"], duplicate["user_public_key"],
        "the conflict carries no credential material"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Renew
// ---------------------------------------------------------------------------

/// Renewal by possession: the stable identity survives, an
/// expired-but-unrevoked JWT renews, the fresh credential works on the bus,
/// and no seed ever travels back.
#[tokio::test]
async fn renewal_by_possession_keeps_the_identity_and_accepts_expired_jwts() -> TestResult {
    // A two-second user TTL so the expiry half of the proof runs fast.
    let (api, admin) = start_operator_api(|config| {
        if let Some(operator) = &mut config.operator {
            operator.user_ttl_seconds = 2;
        }
    })
    .await?;
    let owner = create_human(&api, &admin, "owner-renew", &[]).await?;
    let deployment_id = Uuid::now_v7();
    let body = provision_d1(&api, &owner, deployment_id).await?;
    let jwt = body["jwt"].as_str().expect("the jwt").to_string();
    let seed = body["seed"].as_str().expect("the seed").to_string();
    let user_public_key = body["user_public_key"]
        .as_str()
        .expect("the key")
        .to_string();

    // A fresh possession renewal: same identity, fresh JWT, no seed back.
    let timestamp = chrono::Utc::now().timestamp();
    let signature = sign_renewal_proof(&seed, deployment_id, timestamp)?;
    let (status, renewed) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/renew"),
        None,
        Some(json!({ "jwt": jwt, "timestamp": timestamp, "signature": signature })),
    )
    .await?;
    assert_eq!(status, 200, "the renewal must succeed: {renewed}");
    assert_eq!(renewed["user_public_key"], json!(user_public_key));
    assert!(
        renewed.get("seed").is_none(),
        "a renewal never returns a seed: {renewed}"
    );
    assert_ne!(renewed["jwt"], json!(jwt), "the JWT is fresh");

    // Wait out the ORIGINAL jwt, then renew with the expired one — the
    // possession proof is the authenticator; expiry alone does not cut.
    tokio::time::sleep(Duration::from_millis(2600)).await;
    let timestamp = chrono::Utc::now().timestamp();
    let signature = sign_renewal_proof(&seed, deployment_id, timestamp)?;
    let (status, renewed_again) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/renew"),
        None,
        Some(json!({ "jwt": jwt, "timestamp": timestamp, "signature": signature })),
    )
    .await?;
    assert_eq!(
        status, 200,
        "an expired-but-unrevoked JWT must renew: {renewed_again}"
    );
    assert_eq!(renewed_again["user_public_key"], json!(user_public_key));

    // The renewed credential connects to the real bus.
    let renewed_jwt = renewed_again["jwt"].as_str().expect("the renewed jwt");
    let bus = connect_user(&api.nats_url, renewed_jwt, &seed).await?;
    assert!(connected(&bus), "the renewed credential must connect");
    Ok(())
}

/// Renewal denials: wrong seed, stale timestamp, a proof bound to another
/// deployment, a malformed JWT, an unknown binding — and the rate limit.
#[tokio::test]
async fn renewal_rejects_bad_proofs_and_is_rate_limited() -> TestResult {
    let (api, admin) = start_operator_api(|config| {
        if let Some(operator) = &mut config.operator {
            operator.renew_rate_limit_per_minute = 6;
        }
    })
    .await?;
    let owner = create_human(&api, &admin, "owner-deny", &[]).await?;
    let deployment_id = Uuid::now_v7();
    let body = provision_d1(&api, &owner, deployment_id).await?;
    let jwt = body["jwt"].as_str().expect("the jwt").to_string();
    let seed = body["seed"].as_str().expect("the seed").to_string();
    let renew_path = format!("/v0/deployment-credentials/{deployment_id}/renew");

    // A signature from the wrong seed.
    let wrong_seed = {
        let custody = api.material.custody()?;
        let other = custody.mint_deployment_user(
            Uuid::nil(),
            UserIdentity::Fresh,
            &NatsScope::empty(),
            Duration::from_secs(60),
        )?;
        other.user_seed.expect("a fresh mint seed")
    };
    let timestamp = chrono::Utc::now().timestamp();
    let wrong = sign_renewal_proof(&wrong_seed, deployment_id, timestamp)?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &renew_path,
        None,
        Some(json!({ "jwt": jwt, "timestamp": timestamp, "signature": wrong })),
    )
    .await?;
    assert_eq!(status, 403, "a wrong seed must be denied");

    // A stale timestamp.
    let stale = timestamp - 4000;
    let signature = sign_renewal_proof(&seed, deployment_id, stale)?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &renew_path,
        None,
        Some(json!({ "jwt": jwt, "timestamp": stale, "signature": signature })),
    )
    .await?;
    assert_eq!(status, 403, "a stale proof must be denied");

    // A proof bound to another deployment id.
    let signature = sign_renewal_proof(&seed, Uuid::now_v7(), timestamp)?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &renew_path,
        None,
        Some(json!({ "jwt": jwt, "timestamp": timestamp, "signature": signature })),
    )
    .await?;
    assert_eq!(status, 403, "a proof for another deployment must be denied");

    // A malformed JWT.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &renew_path,
        None,
        Some(json!({ "jwt": "not-a-jwt", "timestamp": timestamp, "signature": "xx" })),
    )
    .await?;
    assert_eq!(status, 400, "a malformed JWT must be rejected");

    // An unknown deployment id.
    let signature = sign_renewal_proof(&seed, Uuid::now_v7(), timestamp)?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{}/renew", Uuid::now_v7()),
        None,
        Some(json!({ "jwt": jwt, "timestamp": timestamp, "signature": signature })),
    )
    .await?;
    assert_eq!(status, 404, "an unknown binding must 404");

    // The rate limit: 6 per minute configured, two spent above — the next
    // valid-proof attempts exhaust the window.
    let mut last = 0;
    for _ in 0..6 {
        let timestamp = chrono::Utc::now().timestamp();
        let signature = sign_renewal_proof(&seed, deployment_id, timestamp)?;
        let (status, _) = call(
            &api.base,
            reqwest::Method::POST,
            &renew_path,
            None,
            Some(json!({ "jwt": jwt, "timestamp": timestamp, "signature": signature })),
        )
        .await?;
        last = status;
        if status == 429 {
            break;
        }
    }
    assert_eq!(last, 429, "the renewal door is rate-limited");
    Ok(())
}

// ---------------------------------------------------------------------------
// Revoke
// ---------------------------------------------------------------------------

/// Revocation pushes the transport cut: the live connection of the revoked
/// deployment drops and stays down, the second deployment is untouched, the
/// revoke is idempotent, and the revoked credential never renews again.
#[tokio::test]
async fn revoke_disconnects_the_live_deployment_and_leaves_the_second_untouched() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(&api, &admin, "owner-revoke", &[]).await?;
    let deployment_a = Uuid::now_v7();
    let deployment_b = Uuid::now_v7();
    let body_a = provision_d1(&api, &owner, deployment_a).await?;
    let body_b = provision_d1(&api, &owner, deployment_b).await?;

    let bus_a = connect_user(
        &api.nats_url,
        body_a["jwt"].as_str().expect("jwt a"),
        body_a["seed"].as_str().expect("seed a"),
    )
    .await?;
    let bus_b = connect_user(
        &api.nats_url,
        body_b["jwt"].as_str().expect("jwt b"),
        body_b["seed"].as_str().expect("seed b"),
    )
    .await?;

    // Both deployments work before the cut.
    let monitor = connect_monitor(&api).await?;
    let filter_b = SubjectFilter::new(format!("bridge.v0.deployment.{deployment_b}.evt.>"))?;
    let mut events_b = monitor.client().subscribe(filter_b.to_string()).await?;
    monitor.client().flush().await?;
    await_subscription(
        &monitor,
        &mut events_b,
        &format!("bridge.v0.deployment.{deployment_b}.evt.barrier"),
    )
    .await?;
    bus_b
        .client()
        .publish(
            format!("bridge.v0.deployment.{deployment_b}.evt.status"),
            "up".into(),
        )
        .await?;
    tokio::time::timeout(WAIT_TIMEOUT, futures::StreamExt::next(&mut events_b))
        .await
        .expect("b must deliver before the revoke")
        .expect("the subscription stays open");

    // The owner revokes A.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_a}/revoke"),
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 204, "the owner must revoke");

    // A's live connection drops and stays down (past the one-second expiry
    // granularity, reconnects with the revoked JWT keep being refused).
    wait_for("A's connection to drop", WAIT_TIMEOUT, || {
        !connected(&bus_a)
    })
    .await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !connected(&bus_a),
        "the revoked deployment must stay disconnected"
    );
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !connected(&bus_a),
        "reconnects with the revoked JWT keep being refused"
    );

    // B is untouched: it still delivers and still renews.
    bus_b
        .client()
        .publish(
            format!("bridge.v0.deployment.{deployment_b}.evt.status"),
            "still-up".into(),
        )
        .await?;
    let message = tokio::time::timeout(WAIT_TIMEOUT, futures::StreamExt::next(&mut events_b))
        .await
        .expect("b must keep delivering after a's revoke")
        .expect("the subscription stays open");
    assert_eq!(message.payload.as_ref(), b"still-up");
    let timestamp = chrono::Utc::now().timestamp();
    let signature = sign_renewal_proof(
        body_b["seed"].as_str().expect("seed b"),
        deployment_b,
        timestamp,
    )?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_b}/renew"),
        None,
        Some(json!({
            "jwt": body_b["jwt"].as_str().expect("jwt b"),
            "timestamp": timestamp,
            "signature": signature,
        })),
    )
    .await?;
    assert_eq!(status, 200, "the surviving deployment must still renew");

    // The revoked credential never renews; the revoke is idempotent.
    let timestamp = chrono::Utc::now().timestamp();
    let signature = sign_renewal_proof(
        body_a["seed"].as_str().expect("seed a"),
        deployment_a,
        timestamp,
    )?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_a}/renew"),
        None,
        Some(json!({
            "jwt": body_a["jwt"].as_str().expect("jwt a"),
            "timestamp": timestamp,
            "signature": signature,
        })),
    )
    .await?;
    assert_eq!(status, 403, "a revoked credential must never renew");
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_a}/revoke"),
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 204, "the revoke is idempotent");

    // A stranger may not revoke B.
    let stranger = create_human(&api, &admin, "stranger", &[]).await?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_b}/revoke"),
        Some(&stranger),
        None,
    )
    .await?;
    assert_eq!(status, 403, "a stranger must not revoke");
    Ok(())
}

/// Revoking a d2 deployment also revokes its delegation: the chained
/// exchange refuses the agent's API key from then on.
#[tokio::test]
async fn d2_revoke_also_revokes_the_delegation() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(
        &api,
        &admin,
        "owner-d2rev",
        &["events.run", "events.sandbox"],
    )
    .await?;
    let (status, delegation) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/delegations",
        Some(&owner),
        Some(json!({ "agent_name": "d2rev-agent", "scopes": ["events.run"] })),
    )
    .await?;
    assert_eq!(status, 201, "{delegation}");
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;

    let deployment_id = Uuid::now_v7();
    let (status, body) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/deployment-credentials",
        Some(&owner),
        Some(json!({
            "deployment_id": deployment_id,
            "shape": "d2",
            "delegation_id": delegation_id,
            "session_id": Uuid::now_v7(),
        })),
    )
    .await?;
    assert_eq!(status, 201, "{body}");
    let api_key = body["api_key"].as_str().expect("the api key").to_string();

    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/revoke"),
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 204, "the owner must revoke");

    // The delegation is revoked with the binding.
    let (status, introspected) = call(
        &api.base,
        reqwest::Method::GET,
        &format!("/v0/delegations/{delegation_id}"),
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 200, "{introspected}");
    assert_eq!(
        introspected["revoked"],
        json!(true),
        "the delegation dies with the binding: {introspected}"
    );

    // The agent's chained exchange is refused from now on.
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/tokens/exchange",
        None,
        Some(json!({ "api_key": api_key, "delegation_id": delegation_id.to_string() })),
    )
    .await?;
    assert_eq!(status, 403, "the revoked delegation must not exchange");
    Ok(())
}

/// A failed transport push is honest: `502`, the binding stays revoked (the
/// guard-level cut holds), and the message says exactly what happened.
#[tokio::test]
async fn a_failed_push_is_honest_and_the_binding_stays_revoked() -> TestResult {
    // The operator section points at a dead bus with a tiny retry budget.
    let (api, admin) = start_operator_api(|config| {
        if let Some(operator) = &mut config.operator {
            operator.url = "nats://127.0.0.1:1".to_string();
            operator.push_retries = 1;
            operator.push_retry_delay_ms = 50;
        }
    })
    .await?;
    // The fixture pushes the initial account against the live container
    // first; the tune then points the SERVED config at a dead bus, so the
    // revoke's transport push is the part that fails.
    let owner = create_human(&api, &admin, "owner-pushfail", &[]).await?;
    let deployment_id = Uuid::now_v7();
    let body = provision_d1(&api, &owner, deployment_id).await?;
    let seed = body["seed"].as_str().expect("the seed").to_string();

    let (status, error) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/revoke"),
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 502, "a failed push must be honest: {error}");
    assert!(
        error["error"]
            .as_str()
            .unwrap_or_default()
            .contains("revoked in IAM"),
        "the message says what did and did not happen: {error}"
    );

    // The binding is revoked regardless: renewal is denied.
    let timestamp = chrono::Utc::now().timestamp();
    let signature = sign_renewal_proof(&seed, deployment_id, timestamp)?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/renew"),
        None,
        Some(json!({
            "jwt": body["jwt"].as_str().expect("the jwt"),
            "timestamp": timestamp,
            "signature": signature,
        })),
    )
    .await?;
    assert_eq!(status, 403, "the guard-level cut holds without the push");
    Ok(())
}

// ---------------------------------------------------------------------------
// Mode separation and the no-secret guarantee
// ---------------------------------------------------------------------------

/// Operator mode retires the legacy self-signed mint honestly, and no secret
/// minted in this suite ever reaches the audit trail.
#[tokio::test]
async fn operator_mode_retires_the_legacy_mint_and_audits_no_secret() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(&api, &admin, "owner-audit", &[]).await?;

    // The legacy route is retired, not silently lying.
    let (status, body) = call(
        &api.base,
        reqwest::Method::POST,
        "/v0/nats-credentials",
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 410, "the legacy mint must be gone: {body}");

    // Provision, renew and revoke one deployment, collecting every secret.
    let deployment_id = Uuid::now_v7();
    let provisioned = provision_d1(&api, &owner, deployment_id).await?;
    let jwt = provisioned["jwt"].as_str().expect("the jwt").to_string();
    let seed = provisioned["seed"].as_str().expect("the seed").to_string();
    let timestamp = chrono::Utc::now().timestamp();
    let signature = sign_renewal_proof(&seed, deployment_id, timestamp)?;
    let (status, renewed) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/renew"),
        None,
        Some(json!({ "jwt": jwt, "timestamp": timestamp, "signature": signature })),
    )
    .await?;
    assert_eq!(status, 200, "{renewed}");
    let renewed_jwt = renewed["jwt"]
        .as_str()
        .expect("the renewed jwt")
        .to_string();
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/revoke"),
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 204);

    // The audit trail carries the actions — and none of the secrets.
    let (status, audit) = call(
        &api.base,
        reqwest::Method::GET,
        "/v0/audit?limit=200",
        Some(&admin),
        None,
    )
    .await?;
    assert_eq!(status, 200, "{audit}");
    let rendered = audit.to_string();
    for action in [
        "iam.deployment_credential.provision",
        "iam.deployment_credential.renew",
        "iam.deployment_credential.revoke",
    ] {
        assert!(rendered.contains(action), "the trail names {action}");
    }
    for secret in [&jwt, &seed, &renewed_jwt] {
        assert!(
            !rendered.contains(secret.as_str()),
            "no secret may reach the audit trail"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Regression: the platform account JWT carries the JetStream limits
// ---------------------------------------------------------------------------

/// The bridge/launcher assembly finding: an account JWT without JetStream
/// limits disables JetStream for the account — stream creation fails
/// (`JetStream not enabled for account`, 10039) and a revoke rebuild/push
/// removes the platform streams. The platform account JWT now carries
/// `mem_storage: -1` / `disk_storage: -1`; the SYS seed JWT never does (the
/// server fatals at boot when the system account enables JetStream — every
/// fixture boot in this suite proves it starts).
#[tokio::test]
async fn a_revoke_rebuild_preserves_the_platform_streams() -> TestResult {
    let (api, admin) = start_operator_api(|_| ()).await?;
    let owner = create_human(&api, &admin, "owner-js", &[]).await?;

    // A platform stream, created the way the platform creates its streams —
    // through the events JetStream wrapper (a wildcard user of the platform
    // account stands in for the platform here). Before the fix this very
    // call failed with `JetStream not enabled for account` (10039).
    let monitor = connect_monitor(&api).await?;
    let jetstream = monitor.jetstream();
    let spec = StreamSpec::new(
        "REVOKE_SURVIVAL",
        vec![SubjectFilter::new("bridge.v0.deployment.*.evt.>")?],
    );
    jetstream
        .create_stream(&spec)
        .await
        .expect("JetStream must be enabled on the platform account");
    let subject = Subject::new("bridge", Version::V0, "deployment.before.evt.status")?;
    jetstream
        .publish(&subject, &EventEnvelope::new("test", json!({ "n": 1 })))
        .await
        .expect("the stream stores before the rebuild");

    // Provision and revoke a deployment: the revoke rebuilds the account JWT
    // (with the revocation) and pushes it — the exact path that stripped the
    // JetStream limits.
    let deployment_id = Uuid::now_v7();
    provision_d1(&api, &owner, deployment_id).await?;
    let (status, _) = call(
        &api.base,
        reqwest::Method::POST,
        &format!("/v0/deployment-credentials/{deployment_id}/revoke"),
        Some(&owner),
        None,
    )
    .await?;
    assert_eq!(status, 204, "the revoke must succeed");

    // The stream survived the rebuild: it still exists and still stores
    // (a JetStream publish returns after the server's storage ack).
    jetstream
        .get_stream("REVOKE_SURVIVAL")
        .await
        .expect("the platform stream must survive a revoke rebuild");
    let subject = Subject::new("bridge", Version::V0, "deployment.after.evt.status")?;
    jetstream
        .publish(&subject, &EventEnvelope::new("test", json!({ "n": 2 })))
        .await
        .expect("the stream still stores after the rebuild");
    Ok(())
}
