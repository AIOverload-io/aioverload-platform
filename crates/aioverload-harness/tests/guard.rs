//! Full-stack session API tests: the real router, the real guard, the
//! real store and events over real Postgres and NATS containers driven
//! through bollard — and the REAL iam server in process, booted exactly
//! the way the launcher's integration tests boot it. The ADR-0012
//! adoption proven end-to-end over a real HTTP socket: owner-gated
//! session routes through the harness's own attribute resolver,
//! delegation-chain verification through iam's introspection route,
//! evaluate-on-behalf-of substitution with roles stripped, and audit
//! attribution read back from iam's own query surface.
//!
//! The provider behind the message turn is scripted: session creation
//! connects the committed `ollama` profile (pure client construction —
//! no network), the test then swaps in the scripted provider, and the
//! turn runs deterministically. Real-provider behavior stays
//! config-time, not test-time. The tokens are real: every request
//! carries a token exchanged through iam's own door, and the broken
//! chains are minted locally with the very authority the stack booted
//! iam with.

mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use common::Containers;
use futures::StreamExt;
use futures::stream::Stream;
use uuid::Uuid;

use aioverload_harness::agent_loop::TurnLimits;
use aioverload_harness::guard::{
    GuardState, IamDelegationSource, IamPrincipalSource, SERVICE, SessionAttributeResolver,
    TokenVerifier, public_routes,
};
use aioverload_harness::http::{AppState, CreateSessionRequest, SendMessageRequest};
use aioverload_harness::permissions::ToolGate;
use aioverload_harness::providers::{
    ModelCatalog, ModelItem, ModelRegistry, ScriptedProvider, ScriptedStep, TokenUsage,
};
use aioverload_harness::session::{RolloutLog, SessionEvents, SessionStore};
use aioverload_harness::tools::ToolRegistry;
use aioverload_iam::audit::AuditPublisher;
use aioverload_iam::principal::{Actor, PrincipalKind};
use aioverload_iam::token::TokenAuthority;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A platform bearer token with the principal it speaks for.
struct Token {
    /// The opaque PASETO token.
    token: String,
    /// The principal id.
    principal_id: Uuid,
}

/// One full stack: the containers, the real iam in process, the real
/// router behind the real guard, and the iam-side pieces the matrix
/// probes (the signing authority, the iam database pool, iam's URL).
struct Stack {
    /// The served harness API's base URL.
    base: String,
    /// The iam API base URL (the real iam, in process).
    iam_base: String,
    /// The daemon's state, for the scripted-provider swap.
    state: Arc<AppState>,
    /// The iam database pool, for the record-side chain probes.
    iam_pool: sqlx::PgPool,
    /// The platform signing authority the stack booted iam with — for
    /// locally minted broken chains.
    authority: Arc<TokenAuthority>,
    /// The bootstrap admin's token.
    admin: Token,
    /// The bus the audit events and session events travel on.
    bus: aioverload_events::EventBus,
    /// The containers this run started; the guard's Drop is the single
    /// cleanup path, success and panic alike.
    _containers: Containers,
    _server: tokio::task::JoinHandle<()>,
    _iam_server: tokio::task::JoinHandle<TestResult<()>>,
    _iam_relay: tokio::task::JoinHandle<()>,
    _iam_relay_stop: tokio::sync::watch::Sender<bool>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self._server.abort();
        self._iam_server.abort();
        self._iam_relay.abort();
    }
}

/// Assembles the full stack and serves it on ephemeral ports: one
/// Postgres container holding both databases (`postgres` for the harness
/// store, `iam` for iam's), one NATS, the real iam server in process,
/// and the harness daemon behind the adopted guard.
async fn stack() -> TestResult<Stack> {
    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let mut containers = Containers::connect().await?;
    let (_, harness_db_url) = common::start_postgres(&mut containers, &run).await?;
    let (_, nats_url) = common::start_nats(&mut containers, &run).await?;

    // iam's database beside the harness's on the one container — each
    // keeps its own migration history (sqlx tracks one per database)
    let admin_db = sqlx::PgPool::connect(&harness_db_url).await?;
    sqlx::query("CREATE DATABASE \"iam\"")
        .execute(&admin_db)
        .await
        .ok();
    admin_db.close().await;
    let iam_db_url = format!("{}/iam", harness_db_url.trim_end_matches("/postgres"));

    // --- the real iam server, exactly the way its own api tests boot it
    use aioverload_iam_server::policy_gen;
    use aioverload_iam_server::state::{AppState as IamState, Config, SERVICE_NAME, ServerAudit};

    let pool = aioverload_iam_server::db::connect(&iam_db_url).await?;
    aioverload_iam_server::db::migrate(&pool).await?;
    let iam_pool = pool.clone();
    let iam_store = aioverload_iam_server::db::Store::new(pool);

    let authority = TokenAuthority::generate()?;
    let (signing_secret, signing_public) = authority.to_config();

    let mut config = Config::default();
    config.db.url = iam_db_url.clone();
    config.token.ttl_seconds = 900;
    config.token.signing_key = Some(signing_secret);
    config.token.signing_public_key = Some(signing_public.clone());
    config.policy.reload_seconds = 3600;
    config.exchange.rate_limit_per_minute = 1000;
    config.nats.url = Some(nats_url.clone());
    config.validate()?;

    let authority = Arc::new(authority);
    let iam_bus = aioverload_events::EventBus::connect(nats_url.as_str()).await?;
    let publisher = AuditPublisher::new(iam_bus.clone(), SERVICE_NAME);
    let tokens = authority.clone();
    let policies = Arc::new(aioverload_iam::policy::PolicyStore::new());
    let audit = Arc::new(ServerAudit::new(iam_store.clone(), Some(publisher)));
    let iam_state = Arc::new(IamState::new(
        config,
        iam_store.pool().clone(),
        tokens,
        policies,
        audit,
        // Unified-workspace adaptation (ADR-0024 Round C): iam-server's
        // AppState::new gained `operator: Option<Arc<OperatorState>>` after
        // the iam revision this suite was published against.
        None,
    ));

    let contracts = aioverload_iam_server::openapi::contracts()?;
    let generated = policy_gen::generate(&contracts)?;
    policy_gen::sync_to_store(&iam_state.store, &generated).await?;
    aioverload_iam_server::reload_policies(&iam_state).await?;

    // the day-one bootstrap admin
    let admin_password = "harness-test-admin".to_string();
    if !iam_state.store.has_org_admin().await? {
        let hash = iam_state.hasher.hash(&admin_password)?;
        let id = Uuid::now_v7();
        iam_state
            .store
            .create_principal(id, "human", "admin", false, Some(&hash), None)
            .await?;
        iam_state
            .store
            .grant_roles(id, &["org-admin".to_string()])
            .await?;
    }
    // a plain human with two scopes — the delegator-to-be (the
    // delegation must be a strictly smaller subset of her scopes)
    let alice_password = "harness-test-alice".to_string();
    if iam_state.store.principal_by_name("alice").await?.is_none() {
        let hash = iam_state.hasher.hash(&alice_password)?;
        let id = Uuid::now_v7();
        iam_state
            .store
            .create_principal(id, "human", "alice", false, Some(&hash), None)
            .await?;
        iam_state
            .store
            .grant_scopes(
                id,
                &["events.session".to_string(), "events.agent".to_string()],
            )
            .await?;
    }
    // iam persists every OTHER service's audit events off the bus
    aioverload_iam_server::spawn_audit_subscriber(iam_state.clone());
    aioverload_events::outbox::ensure_events_stream(&iam_bus, "IAM_AUDIT", &["iam.v0.audit.>"])
        .await?;
    let (iam_relay_stop, iam_relay_stopping) = tokio::sync::watch::channel(false);
    let iam_relay = aioverload_events::outbox::spawn_relay(
        aioverload_events::outbox::OutboxRelay::new(
            iam_state.store.clone(),
            iam_bus,
            "harness-guard-test-iam",
        )
        .with_poll_interval(Duration::from_millis(25)),
        iam_relay_stopping,
    );
    let iam_router = aioverload_iam_server::router(iam_state.clone(), false)?;
    let iam_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let iam_addr = iam_listener.local_addr()?;
    let iam_server = tokio::spawn(async move {
        axum::serve(
            iam_listener,
            iam_router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .map_err(|e| format!("the iam server failed: {e}"))?;
        Ok(())
    });
    let iam_base = format!("http://{iam_addr}");

    // --- the harness daemon over the same bus and guard -----------------
    let pool = aioverload_harness::session::connect(&harness_db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let store = SessionStore::new(pool);

    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str()).with_name("harness-guard-test"),
    )
    .await?;
    let rollout_dir = std::env::temp_dir().join(format!("harness-rollout-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&rollout_dir)?;
    let local = object_store::local::LocalFileSystem::new_with_prefix(&rollout_dir)?;
    let rollout = RolloutLog::new(local);
    let events = Arc::new(SessionEvents::connected(
        store.clone(),
        bus.clone(),
        Some(rollout),
        aioverload_harness::EventsQuotaConfig::default(),
    ));

    // the tools and the runtime Cedar policies over them; no sandbox
    // daemon is configured — these tests exercise the guard, not the
    // sandbox backends
    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    let mcp = Arc::new(aioverload_harness::tools::mcp::McpHost::empty());
    let registry = Arc::new(ToolRegistry::new(catalog, mcp, None, 60));
    let routes = aioverload_harness::openapi::contracts()?;
    let contracts = aioverload_harness::permissions::cedar_contracts(routes, registry.catalog());
    let policy_store = aioverload_harness::permissions::policy_store(&contracts)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));

    // the audit sink: the real bus publisher, the same one the daemon uses
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> =
        Arc::new(AuditPublisher::new(bus.clone(), SERVICE));
    let gate = ToolGate::new(authorizer.clone(), audit.clone());

    // the adopted guard: contracts, generated policies, iam's public key,
    // fresh principals and delegations from the real iam, and the
    // session-ownership resolver over this service's own store
    let read_timeouts = (Duration::from_secs(2), Duration::from_secs(5));
    let guard_state = Arc::new(
        GuardState::new(
            aioverload_harness::openapi::contracts()?,
            TokenVerifier::from_public_key(&signing_public)?,
            IamPrincipalSource::new(&iam_base, read_timeouts.0, read_timeouts.1)?,
            IamDelegationSource::new(&iam_base, read_timeouts.0, read_timeouts.1)?,
            authorizer,
            audit,
            public_routes(),
        )
        .attributes(Some(Arc::new(SessionAttributeResolver::new(store.clone())))),
    );

    // the daemon state: the real store, events, registry, gate, models
    let models = Arc::new(ModelRegistry::new(ModelCatalog::load_committed()?));
    let state = Arc::new(AppState::new(
        store.clone(),
        events,
        registry,
        gate,
        models,
        TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 8_000,
        },
    ));

    // the real router behind the guard, served as the daemon serves it:
    // the `/v0` paths live in the routes, matching the contracts
    let service = aioverload_harness::http::router(state.clone(), guard_state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            service.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let mut stack = Stack {
        base: format!("http://{addr}"),
        iam_base,
        state,
        iam_pool,
        authority,
        admin: Token {
            token: String::new(),
            principal_id: Uuid::now_v7(),
        },
        bus,
        _containers: containers,
        _server: server,
        _iam_server: iam_server,
        _iam_relay: iam_relay,
        _iam_relay_stop: iam_relay_stop,
    };
    // the admin's real token through iam's own door
    stack.admin = stack.exchange_password("admin", &admin_password).await?;
    Ok(stack)
}

impl Stack {
    /// Exchanges credentials for a real token through iam's own door.
    async fn exchange_password(&self, username: &str, password: &str) -> TestResult<Token> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/tokens/exchange", self.iam_base))
            .json(&serde_json::json!({ "username": username, "password": password }))
            .send()
            .await?;
        let status = response.status();
        let body: serde_json::Value = response.json().await?;
        if !status.is_success() {
            return Err(format!("the exchange for `{username}` failed: {status} {body}").into());
        }
        Ok(Token {
            token: body["token"].as_str().expect("the token").to_string(),
            principal_id: body["principal_id"]
                .as_str()
                .expect("the principal id")
                .parse()?,
        })
    }

    /// One create-session call; answers the created record.
    async fn create_session(&self, token: &str, tools: &[&str]) -> TestResult<serde_json::Value> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/sessions", self.base))
            .bearer_auth(token)
            .json(&CreateSessionRequest {
                provider_profile: "ollama".to_string(),
                model: "llama3".to_string(),
                system_prompt: "you are under test".to_string(),
                env_id: None,
                tools: tools.iter().map(|tool| tool.to_string()).collect(),
                session_id: None,
            })
            .send()
            .await?;
        let status = response.status();
        let body: serde_json::Value = response.json().await?;
        assert_eq!(status, 201, "the session is created: {body}");
        Ok(body)
    }

    /// Mints a delegation through iam's own door; answers the response.
    async fn mint_delegation(
        &self,
        token: &str,
        agent_name: &str,
        scopes: &[&str],
    ) -> TestResult<serde_json::Value> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/delegations", self.iam_base))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "agent_name": agent_name,
                "scopes": scopes,
                "ttl_seconds": 900,
            }))
            .send()
            .await?;
        let status = response.status();
        let body: serde_json::Value = response.json().await?;
        assert!(
            status.is_success(),
            "iam mints the delegation `{agent_name}`: {status} {body}"
        );
        Ok(body)
    }

    /// Reads iam's own audit trail (the query surface only an org-admin
    /// may read) and answers the entries. The default page is the latest
    /// fifty; the matrix generates more, so the maximal page is asked.
    async fn iam_audit(&self) -> TestResult<Vec<serde_json::Value>> {
        let response = reqwest::Client::new()
            .get(format!("{}/v0/audit?limit=500", self.iam_base))
            .bearer_auth(&self.admin.token)
            .send()
            .await?;
        assert!(
            response.status().is_success(),
            "the admin reads iam's audit trail"
        );
        let audit: serde_json::Value = response.json().await?;
        Ok(audit["entries"].as_array().cloned().unwrap_or_default())
    }

    /// The harness's own decisions on iam's trail.
    async fn harness_audit(&self) -> TestResult<Vec<serde_json::Value>> {
        Ok(self
            .iam_audit()
            .await?
            .into_iter()
            .filter(|event| event["source"].as_str() == Some(SERVICE))
            .collect())
    }

    /// Creates a plain human principal through iam's admin door, so the
    /// principal exists for a password exchange.
    async fn create_human(
        &self,
        name: &str,
        password: &str,
        roles: &[&str],
        scopes: &[&str],
    ) -> TestResult<()> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/principals", self.iam_base))
            .bearer_auth(&self.admin.token)
            .json(&serde_json::json!({
                "kind": "human",
                "name": name,
                "password": password,
                "roles": roles,
                "scopes": scopes,
            }))
            .send()
            .await?;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::CREATED,
            "the admin creates the principal `{name}`: {}",
            response.text().await?
        );
        Ok(())
    }
}

/// Collects the next `count` envelopes from a subscription, asserting
/// every payload carries the envelope's source.
async fn collect_envelopes(
    subscription: &mut (
             impl Stream<Item = TestResult<aioverload_events::Received<serde_json::Value>>> + Unpin
         ),
    count: usize,
) -> TestResult<Vec<(String, serde_json::Value)>> {
    let mut seen = Vec::new();
    while seen.len() < count {
        let received = tokio::time::timeout(Duration::from_secs(10), subscription.next())
            .await
            .map_err(|_| "the bus went quiet before the expected events arrived")?
            .ok_or("the bus closed before the expected events arrived")?;
        let received = received?;
        seen.push((received.subject.to_string(), received.envelope.payload));
    }
    Ok(seen)
}

/// The session subjects the subscription saw, `count` envelopes in.
async fn session_subjects(
    sessions: &mut (
             impl Stream<Item = TestResult<aioverload_events::Received<serde_json::Value>>> + Unpin
         ),
    count: usize,
) -> TestResult<(Vec<String>, Vec<serde_json::Value>)> {
    let envelopes = collect_envelopes(sessions, count).await?;
    Ok(envelopes.into_iter().unzip())
}

/// The full happy stack: health, create, a scripted message turn, stop,
/// read, event replay — with the session events and the audit allows on
/// the bus, over real tokens exchanged through iam.
#[tokio::test]
async fn the_session_api_serves_the_full_stack() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let token = &stack.admin.token;

    // the health probe answers without a token
    let response = http.get(format!("{}/healthz", stack.base)).send().await?;
    assert_eq!(response.status(), 200, "healthz is public");

    // subscribe before the traffic: session events and audit decisions
    let session_filter = aioverload_events::subject::SubjectFilter::new("harness.v0.session.*")?;
    let mut sessions = stack
        .bus
        .subscribe::<serde_json::Value>(&session_filter)
        .await?;
    let audit_filter = aioverload_events::subject::SubjectFilter::new("iam.v0.audit.*")?;
    let mut audits = stack
        .bus
        .subscribe::<serde_json::Value>(&audit_filter)
        .await?;

    // create: the committed ollama profile connects (pure construction,
    // no network), the echo tool resolves
    let session = stack.create_session(token, &["echo"]).await?;
    let session_id = session["id"].as_str().expect("the session id");
    assert_eq!(session["status"], "active");
    assert_eq!(session["provider_profile"], "ollama");
    assert_eq!(session["model"], "llama3");
    assert_eq!(
        session["tools"],
        serde_json::json!(["echo"]),
        "the declared tools resolve onto the record"
    );

    // swap in the scripted provider: the turn answers without a network
    let scripted = Arc::new(ScriptedProvider::new(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(aioverload_harness::providers::ModelToolCall {
                id: "call_http".into(),
                name: "echo".into(),
                arguments: serde_json::json!({"message": "over http"}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("the tool said: over http".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(Uuid::parse_str(session_id)?, scripted);

    // message: one turn, streamed as NDJSON events
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&SendMessageRequest {
            content: "use the echo tool".to_string(),
            command_id: None,
        })
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the turn streams");
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        content_type.contains("application/x-ndjson"),
        "the turn is an NDJSON stream: {content_type}"
    );
    let body = response.text().await?;
    let mut kinds = Vec::new();
    for line in body.lines().filter(|line| !line.is_empty()) {
        let event: serde_json::Value = serde_json::from_str(line)?;
        kinds.push(
            event["data"]["kind"]
                .as_str()
                .expect("the kind")
                .to_string(),
        );
    }
    assert!(
        kinds.contains(&"tool_call".to_string())
            && kinds.contains(&"tool_result".to_string())
            && kinds.contains(&"agent_message".to_string())
            && kinds.contains(&"exit".to_string()),
        "the stream carries the turn's taxonomy: {kinds:?} in {body}"
    );
    let exit_line = body
        .lines()
        .find(|line| line.contains("\"exit\""))
        .expect("the exit line");
    let exit: serde_json::Value = serde_json::from_str(exit_line)?;
    assert_eq!(exit["data"]["data"]["reason"], "answered", "{exit_line}");

    // stop: no turn is running anymore
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/stop", stack.base))
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<serde_json::Value>().await?["stopped"],
        false
    );

    // read: the record is back, unchanged in shape
    let response = http
        .get(format!("{}/v0/sessions/{session_id}", stack.base))
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let record: serde_json::Value = response.json().await?;
    assert_eq!(record["id"], session_id);
    assert_eq!(record["status"], "active");

    // replay: the stored history, in taxonomy order
    let response = http
        .get(format!("{}/v0/sessions/{session_id}/events", stack.base))
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let replay = response.text().await?;
    let mut replayed = Vec::new();
    for line in replay.lines().filter(|line| !line.is_empty()) {
        let event: serde_json::Value = serde_json::from_str(line)?;
        replayed.push(
            event["data"]["kind"]
                .as_str()
                .expect("the kind")
                .to_string(),
        );
    }
    assert_eq!(
        replayed,
        [
            "started",
            "message",
            "tool_call",
            "tool_result",
            "agent_message",
            "exit"
        ],
        "the replay is the stored turn, in order"
    );

    // the bus carried the session taxonomy
    let (subjects, _payloads) = session_subjects(&mut sessions, 6).await?;
    for expected in [
        "harness.v0.session.started",
        "harness.v0.session.message",
        "harness.v0.session.tool_call",
        "harness.v0.session.tool_result",
        "harness.v0.session.agent_message",
        "harness.v0.session.exit",
    ] {
        assert!(
            subjects.iter().any(|s| s == expected),
            "`{expected}` never travelled the bus: {subjects:?}"
        );
    }

    // and the audit trail carries the allows — the route allows and
    // the tool's allow; the bus also carries iam's own self-read audits,
    // so the harness's events are filtered by their source
    let envelopes = collect_envelopes(&mut audits, 6).await?;
    let harness_actions: Vec<&str> = envelopes
        .iter()
        .filter(|(_, payload)| payload["source"] == SERVICE)
        .map(|(_, payload)| payload["action"].as_str().expect("the action"))
        .collect();
    for expected in [
        "harness.sessions.create",
        "harness.sessions.message",
        "harness.tool.echo",
    ] {
        assert!(
            harness_actions.contains(&expected),
            "the allow for `{expected}` never travelled the audit bus: {harness_actions:?}"
        );
    }
    assert!(
        envelopes
            .iter()
            .filter(|(_, payload)| payload["source"] == SERVICE)
            .all(|(_, payload)| payload["kind"] == "allow"),
        "every audited harness decision on this path was an allow"
    );
    Ok(())
}

/// A session already running a turn refuses a second message with
/// `409 Conflict`: the registration is one atomic check-and-insert, so a
/// racing sender is told a turn is running instead of silently evicting
/// it — and the retried message, after the stop, loses nothing.
#[tokio::test]
async fn a_running_turn_refuses_a_second_message_with_a_conflict() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let token = &stack.admin.token;

    // a session with the scripted provider swapped in
    let session = stack.create_session(token, &["echo"]).await?;
    let session_id = session["id"].as_str().expect("the session id");
    let id = Uuid::parse_str(session_id)?;
    let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
        ModelItem::Text("the turn that waited".into()),
        ModelItem::Done(TokenUsage::default()),
    ])]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(id, scripted);

    // occupy the session with a turn the API did not start
    let (live, _receiver) = tokio::sync::broadcast::channel(16);
    stack
        .state
        .turns
        .try_register(
            id,
            aioverload_harness::agent_loop::TurnHandle {
                cancel: tokio_util::sync::CancellationToken::new(),
                live,
            },
        )
        .expect("the occupying turn registers");

    // the second message is refused with the running turn's 409
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&SendMessageRequest {
            content: "let me run too".to_string(),
            command_id: None,
        })
        .send()
        .await?;
    assert_eq!(response.status(), 409, "a running turn refuses the race");
    let refused: serde_json::Value = response.json().await?;
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|error| error.contains("already runs a turn")),
        "the refusal names the running turn: {refused}"
    );

    // the stop route reaches the occupying turn; the refused message
    // then loses nothing — the session takes its turn
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/stop", stack.base))
        .bearer_auth(token)
        .send()
        .await?;
    assert_eq!(
        response.json::<serde_json::Value>().await?["stopped"],
        true,
        "the occupying turn answers to the stop"
    );
    // the decoy was never a spawned turn: nothing removes it on its own
    stack.state.turns.remove(id);

    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&SendMessageRequest {
            content: "now it runs".to_string(),
            command_id: None,
        })
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the retried message streams");
    let body = response.text().await?;
    assert!(
        body.lines().any(|line| line.contains("\"exit\"")),
        "the retried turn completes: {body}"
    );
    Ok(())
}

/// The ADR-0012 adoption matrix over the real iam: ownership (owner arm,
/// foreign 403 uniform, admin role arm, unknown-resource posture), the
/// delegated chain (valid chain allow with audit attribution, the
/// agent-created session belonging to its delegator, the admin-delegator
/// roles-stripping proof) and the broken chains (chainless, expired,
/// revoked, subject, delegator, scope) — every deny fail-closed and
/// audited, the attribution read back from iam's own query surface.
#[tokio::test]
async fn the_adopted_guard_decides_over_real_tokens() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let admin = &stack.admin.token;

    // the cast: alice the delegator, bob the stranger
    let alice = stack
        .exchange_password("alice", "harness-test-alice")
        .await?;
    stack
        .create_human("bob", "harness-test-bob", &[], &[])
        .await?;
    let bob = stack.exchange_password("bob", "harness-test-bob").await?;

    // --- the ownership matrix (ADR-0012, consumer-side) ---------------
    let alice_session = stack.create_session(&alice.token, &["echo"]).await?;
    let alice_session_id = alice_session["id"].as_str().expect("the session id");
    let admin_session = stack.create_session(admin, &["echo"]).await?;
    let admin_session_id = admin_session["id"].as_str().expect("the session id");

    // alice reads her own session: the owner arm through the harness's
    // own resolver over its own store
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "alice reads her session: {}",
        response.text().await?
    );

    // bob cannot read alice's session: no role, not her resource
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(&bob.token)
        .send()
        .await?;
    assert_eq!(response.status(), 403, "bob is denied on alice's session");

    // the admin reads alice's session: the org-admin role arm
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(admin)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the admin reads alice's session: {}",
        response.text().await?
    );

    // an unknown session id denies 403 too — the resolver's unknown
    // posture, uniform with the foreign deny: no existence oracle
    let response = http
        .get(format!("{}/v0/sessions/{}", stack.base, Uuid::now_v7()))
        .bearer_auth(&bob.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "an unknown session denies like a foreign one"
    );

    // alice stops her own session (no turn runs): the owner arm reaches
    // the handler; bob's stop is denied
    let response = http
        .post(format!(
            "{}/v0/sessions/{alice_session_id}/stop",
            stack.base
        ))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(response.status(), 200, "alice stops her own session");
    let response = http
        .post(format!(
            "{}/v0/sessions/{alice_session_id}/stop",
            stack.base
        ))
        .bearer_auth(&bob.token)
        .send()
        .await?;
    assert_eq!(response.status(), 403, "bob cannot stop alice's session");

    // --- the delegated chain (the org reference pattern) --------------
    // a real delegation minted by iam for alice: the agent acts on
    // behalf of alice with a strictly smaller subset of her scopes
    let delegation = stack
        .mint_delegation(&alice.token, "harness-guard-agent", &["events.session"])
        .await?;
    let agent_token = delegation["token"].as_str().expect("the agent token");
    let agent_id: Uuid = delegation["agent_id"]
        .as_str()
        .expect("the agent id")
        .parse()?;
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;

    // the delegated agent reads alice's session: the chain verifies, the
    // decision anchors on the delegator (alice, the owner) with roles
    // stripped and the delegation's scopes riding the principal
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(agent_token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the delegated agent passes the owner-gated route for its delegator: {}",
        response.text().await?
    );

    // the delegated agent cannot read the admin's session: the
    // substituted principal is alice, not an admin
    let response = http
        .get(format!("{}/v0/sessions/{admin_session_id}", stack.base))
        .bearer_auth(agent_token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the delegated agent inherits no roles"
    );

    // the agent CREATES a session: the handler sees the substituted
    // principal, so the record belongs to the delegator
    let agent_session = stack.create_session(agent_token, &["echo"]).await?;
    assert_eq!(
        agent_session["principal_id"],
        alice.principal_id.to_string(),
        "the agent-created session belongs to the delegator — the substituted principal reached the handler"
    );
    let agent_session_id = agent_session["id"].as_str().expect("the session id");

    // the delegator reads the agent-created session: the owner arm,
    // over the session the agent created for her
    let response = http
        .get(format!("{}/v0/sessions/{agent_session_id}", stack.base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the delegator reads the session her agent created: {}",
        response.text().await?
    );

    // the audit attribution on iam's own trail: the create's allow row
    // names the agent as the caller, the delegator as the accountable
    // actor, and the delegation record
    let entries = stack.iam_audit().await?;
    let agent = agent_id.to_string();
    let create = entries
        .iter()
        .find(|event| {
            event["action"].as_str() == Some("harness.sessions.create")
                && event["kind"].as_str() == Some("allow")
                && event["principal_id"].as_str() == Some(agent.as_str())
        })
        .unwrap_or_else(|| panic!("the agent's create allow is on iam's trail: {entries:?}"));
    let delegator = alice.principal_id.to_string();
    assert_eq!(
        create["context"]["actor_id"].as_str(),
        Some(delegator.as_str()),
        "the allow row names the delegator as the accountable actor"
    );
    let record = delegation_id.to_string();
    assert_eq!(
        create["context"]["delegation_id"].as_str(),
        Some(record.as_str()),
        "the allow row names the delegation"
    );

    // --- the admin-delegator case: roles stripped, pinned live --------
    // an agent whose delegator IS an org-admin: if roles leaked onto the
    // substituted principal, the admin's agent would clear the role arm
    // on ANY session; the foreign read below pins that they never do
    stack
        .create_human(
            "harness-admin-delegator",
            "harness-test-admin-delegator",
            &["org-admin"],
            &["events.session", "events.agent"],
        )
        .await?;
    let delegator = stack
        .exchange_password("harness-admin-delegator", "harness-test-admin-delegator")
        .await?;
    let admin_delegator_id = delegator.principal_id;
    let delegator_session = stack.create_session(&delegator.token, &["echo"]).await?;
    let delegator_session_id = delegator_session["id"]
        .as_str()
        .expect("the delegator's session id");
    let admin_delegation = stack
        .mint_delegation(&delegator.token, "harness-admin-agent", &["events.session"])
        .await?;
    let admin_agent_token = admin_delegation["token"]
        .as_str()
        .expect("the admin's agent token");
    let admin_agent_id: Uuid = admin_delegation["agent_id"]
        .as_str()
        .expect("the admin's agent id")
        .parse()?;
    let admin_delegation_id: Uuid = admin_delegation["delegation_id"]
        .as_str()
        .expect("the admin's delegation id")
        .parse()?;

    // alice's session is not the admin-delegator's: the owner arm cannot
    // match, and the 403 proves the role arm is dead for the substituted
    // principal
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(admin_agent_token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the org-admin's delegated agent reads no role into alice's session"
    );

    // a role-only surface — iam's own audit query, org-admin-only, no
    // owner arm: the substitution denies there too
    let response = http
        .get(format!("{}/v0/audit", stack.iam_base))
        .bearer_auth(admin_agent_token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the admin's delegated agent is denied on the role-only surface"
    );

    // the delegator's own session is where the owner arm matches: the
    // agent passes for its delegator, and the allow row carries the
    // attribution — the agent decided, the delegator is accountable
    let response = http
        .get(format!("{}/v0/sessions/{delegator_session_id}", stack.base))
        .bearer_auth(admin_agent_token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the admin's delegated agent reads the delegator's own session (the owner arm): {}",
        response.text().await?
    );
    let entries = stack.iam_audit().await?;
    let agent = admin_agent_id.to_string();
    let resource = format!("HarnessSession::{delegator_session_id}");
    let attributed = entries
        .iter()
        .find(|event| {
            event["action"].as_str() == Some("harness.sessions.read")
                && event["kind"].as_str() == Some("allow")
                && event["principal_id"].as_str() == Some(agent.as_str())
                && event["resource"].as_str() == Some(resource.as_str())
        })
        .unwrap_or_else(|| {
            panic!("the substituted allow is attributed to the agent on iam's trail: {entries:?}")
        });
    let delegator = admin_delegator_id.to_string();
    assert_eq!(
        attributed["context"]["actor_id"].as_str(),
        Some(delegator.as_str()),
        "the allow row names the delegator as the accountable actor"
    );
    let record = admin_delegation_id.to_string();
    assert_eq!(
        attributed["context"]["delegation_id"].as_str(),
        Some(record.as_str()),
        "the allow row names the delegation"
    );

    // --- the broken chains (fail-closed) ------------------------------
    // (a) an agent token with no on-behalf-of chain: the test holds the
    // signing authority (it booted iam), so it can mint the one shape
    // iam would never issue — the harness's guard denies before anything
    // loads
    let chainless = stack.authority.issue(aioverload_iam::token::TokenRequest {
        subject: Uuid::now_v7(),
        kind: PrincipalKind::Agent,
        scopes: &["events.session".to_string()],
        on_behalf_of: None,
        audience: None,
        payload_hash: None,
        ttl: Duration::from_secs(600),
    })?;
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(&chainless.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "the chainless agent token denies fail-closed"
    );
    let reason = response.json::<serde_json::Value>().await?["error"]
        .as_str()
        .expect("the reason")
        .to_string();
    assert!(
        reason.contains("acts through a delegation"),
        "the deny names the break: {reason}"
    );

    // (b) a delegation whose RECORD expired while its token still
    // verifies: iam's own guard denies the agent's introspection self-read
    // naming the expiry, and the harness's source fails closed — the
    // layered deny either way, never a pass
    let aged = stack
        .mint_delegation(&alice.token, "harness-guard-aged", &["events.session"])
        .await?;
    let aged_token = aged["token"].as_str().expect("the aged token").to_string();
    let aged_id: Uuid = aged["delegation_id"].as_str().expect("the id").parse()?;
    sqlx::query("UPDATE delegations SET expires_at = now() - interval '1 hour' WHERE id = $1")
        .bind(aged_id)
        .execute(&stack.iam_pool)
        .await?;
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(&aged_token)
        .send()
        .await?;
    let status = response.status();
    assert!(
        status == reqwest::StatusCode::FORBIDDEN
            || status == reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "the aged delegation denies fail-closed, at iam's chain check or the harness's source: {status}"
    );
    assert_ne!(
        status,
        reqwest::StatusCode::OK,
        "no broken chain ever passes"
    );
    let entries = stack.iam_audit().await?;
    assert!(
        entries.iter().any(|event| event["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("the delegation expired")),
        "iam's own trail names the expired delegation: {entries:?}"
    );

    // (c) a revoked delegation: the record is the source of truth, aged
    // the same way behind iam's back
    let revoked = stack
        .mint_delegation(&alice.token, "harness-guard-revoked", &["events.session"])
        .await?;
    let revoked_token = revoked["token"]
        .as_str()
        .expect("the revoked token")
        .to_string();
    let revoked_id: Uuid = revoked["delegation_id"].as_str().expect("the id").parse()?;
    sqlx::query("UPDATE delegations SET revoked_at = now() WHERE id = $1")
        .bind(revoked_id)
        .execute(&stack.iam_pool)
        .await?;
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth(&revoked_token)
        .send()
        .await?;
    let status = response.status();
    assert!(
        status == reqwest::StatusCode::FORBIDDEN
            || status == reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "the revoked delegation denies fail-closed: {status}"
    );
    assert_ne!(
        status,
        reqwest::StatusCode::OK,
        "no broken chain ever passes"
    );
    let entries = stack.iam_audit().await?;
    assert!(
        entries.iter().any(|event| event["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("the delegation was revoked")),
        "iam's own trail names the revoked delegation: {entries:?}"
    );

    // (d)-(f) tokens minted locally against alice's REAL delegation D:
    // the subject, the delegator and the scopes disagree with the
    // record. iam's own guard does not compare these — the consumer's
    // chain verification does (ADR-0012, the launcher/sandbox pattern),
    // so the break is named on the HARNESS's trail. The probes still
    // pass iam's gate (the caller is a party of D, so iam answers the
    // introspection read), which is exactly what makes the comparisons
    // reachable: the subject case is carried by alice herself — an
    // owner of D, but not its agent.
    let mismatch_cases: Vec<(&str, String)> = vec![
        (
            "the token's agent does not match its delegation",
            stack
                .authority
                .issue(aioverload_iam::token::TokenRequest {
                    subject: alice.principal_id,
                    kind: PrincipalKind::Human,
                    scopes: &["events.session".to_string()],
                    on_behalf_of: Some(Actor {
                        id: alice.principal_id,
                        kind: PrincipalKind::Human,
                        delegation_id: Some(delegation_id),
                    }),
                    ttl: Duration::from_secs(600),

                    audience: None,
                    payload_hash: None,
                })?
                .token,
        ),
        (
            "the token's delegator does not match its delegation",
            stack
                .authority
                .issue(aioverload_iam::token::TokenRequest {
                    subject: agent_id,
                    kind: PrincipalKind::Agent,
                    scopes: &["events.session".to_string()],
                    on_behalf_of: Some(Actor {
                        id: Uuid::now_v7(),
                        kind: PrincipalKind::Human,
                        delegation_id: Some(delegation_id),
                    }),
                    ttl: Duration::from_secs(600),

                    audience: None,
                    payload_hash: None,
                })?
                .token,
        ),
        (
            "the token's scopes exceed its delegation",
            stack
                .authority
                .issue(aioverload_iam::token::TokenRequest {
                    subject: agent_id,
                    kind: PrincipalKind::Agent,
                    scopes: &["events.session".to_string(), "events.agent".to_string()],
                    on_behalf_of: Some(Actor {
                        id: alice.principal_id,
                        kind: PrincipalKind::Human,
                        delegation_id: Some(delegation_id),
                    }),
                    ttl: Duration::from_secs(600),

                    audience: None,
                    payload_hash: None,
                })?
                .token,
        ),
    ];
    for (named, token) in mismatch_cases {
        let response = http
            .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
            .bearer_auth(&token)
            .send()
            .await?;
        let status = response.status();
        assert!(
            status == reqwest::StatusCode::FORBIDDEN,
            "the chain broken on `{named}` denies at the harness's comparison: {status}"
        );
        let entries = stack.harness_audit().await?;
        assert!(
            entries
                .iter()
                .any(|event| event["reason"].as_str().unwrap_or_default().contains(named)),
            "the harness's trail names the break `{named}`: {entries:?}"
        );
    }

    // the harness's own trail: the broken chains all denied through its
    // source, the fail-closed reason audited with the attempted action
    let harness_events = stack.harness_audit().await?;
    assert!(
        harness_events
            .iter()
            .any(|event| event["kind"].as_str() == Some("deny")
                && event["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("fails closed")),
        "the harness's fail-closed denies are on the trail: {harness_events:?}"
    );

    // --- the infrastructure and denial shapes --------------------------
    // undeclared route: denied before any handler logic
    let response = http
        .get(format!("{}/v0/undeclared", stack.base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(response.status(), 403);

    // no token: 401
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .send()
        .await?;
    assert_eq!(response.status(), 401);

    // a garbage token: 401
    let response = http
        .get(format!("{}/v0/sessions/{alice_session_id}", stack.base))
        .bearer_auth("v4.public.garbage")
        .send()
        .await?;
    assert_eq!(response.status(), 401);

    // the public infrastructure answers without any token
    let response = http.get(format!("{}/healthz", stack.base)).send().await?;
    assert_eq!(response.status(), 200);
    let response = http
        .get(format!("{}/openapi.json", stack.base))
        .send()
        .await?;
    assert_eq!(response.status(), 200);

    Ok(())
}

/// The session commands are idempotent over HTTP (ADR-0016): a double
/// create replays the created session (201 then 200, same record), a
/// double message replays the turn's stored events byte for byte (one
/// turn, never two), a double stop replays the recorded flag — and
/// different content under the same id is a 409.
#[tokio::test]
async fn idempotent_commands_replay_over_http() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let token = &stack.admin.token;

    // double create: the same client-generated id and content
    let session_id = Uuid::now_v7();
    let body = serde_json::json!({
        "provider_profile": "ollama",
        "model": "llama3",
        "system_prompt": "you are under test",
        "tools": ["echo"],
        "session_id": session_id,
    });
    let response = http
        .post(format!("{}/v0/sessions", stack.base))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the first create executes");
    let created: serde_json::Value = response.json().await?;
    assert_eq!(created["id"], session_id.to_string());

    let response = http
        .post(format!("{}/v0/sessions", stack.base))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the redelivery replays");
    let replayed: serde_json::Value = response.json().await?;
    assert_eq!(replayed, created, "the stored record, verbatim");

    // different content under the same id: an honest conflict
    let mut different = body.clone();
    different["model"] = serde_json::json!("mistral-small");
    let response = http
        .post(format!("{}/v0/sessions", stack.base))
        .bearer_auth(token)
        .json(&different)
        .send()
        .await?;
    assert_eq!(response.status(), 409, "different content conflicts");

    // double message: one turn, the stored events replayed byte for byte
    let scripted = Arc::new(ScriptedProvider::new(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(aioverload_harness::providers::ModelToolCall {
                id: "call_idem".into(),
                name: "echo".into(),
                arguments: serde_json::json!({"message": "once only"}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("the tool said: once only".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);
    let command_id = Uuid::now_v7();
    let message = serde_json::json!({"content": "run once", "command_id": command_id});
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&message)
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the first message runs the turn");
    let first_stream = response.text().await?;
    assert!(first_stream.contains("\"exit\""), "{first_stream}");

    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&message)
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the redelivery replays the turn");
    let replayed_stream = response.text().await?;
    assert_eq!(
        replayed_stream, first_stream,
        "the replay is the stored turn, byte for byte"
    );

    // exactly one turn ran: one user message in the stored history
    let response = http
        .get(format!("{}/v0/sessions/{session_id}/events", stack.base))
        .bearer_auth(token)
        .send()
        .await?;
    let history = response.text().await?;
    let user_messages = history
        .lines()
        .filter(|line| line.contains("\"message\"") && line.contains("run once"))
        .count();
    assert_eq!(user_messages, 1, "one turn, never two: {history}");

    // double stop: the recorded flag replays
    let stop_id = Uuid::now_v7();
    let stop = serde_json::json!({"command_id": stop_id});
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/stop", stack.base))
        .bearer_auth(token)
        .json(&stop)
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let first_stop: serde_json::Value = response.json().await?;
    assert_eq!(first_stop["stopped"], false, "no turn was running");
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/stop", stack.base))
        .bearer_auth(token)
        .json(&stop)
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the double stop replays");
    let second_stop: serde_json::Value = response.json().await?;
    assert_eq!(second_stop, first_stop, "the recorded outcome, verbatim");
    Ok(())
}

/// A journaled message that meets a running turn (another command's)
/// gets the 409 and stays retryable: once the session frees, the same
/// command id takes over and runs — the journal never strands it.
#[tokio::test]
async fn a_journaled_message_conflicts_with_a_running_turn_then_retries() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let token = &stack.admin.token;

    let session = stack.create_session(token, &["echo"]).await?;
    let session_id = session["id"].as_str().expect("the session id");
    let id = Uuid::parse_str(session_id)?;
    let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
        ModelItem::Text("the retried turn".into()),
        ModelItem::Done(TokenUsage::default()),
    ])]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(id, scripted);

    // occupy the session with a turn another command owns
    let (live, _receiver) = tokio::sync::broadcast::channel(16);
    stack
        .state
        .turns
        .try_register(
            id,
            aioverload_harness::agent_loop::TurnHandle {
                cancel: tokio_util::sync::CancellationToken::new(),
                live,
            },
        )
        .expect("the occupying turn registers");

    let command_id = Uuid::now_v7();
    let message = serde_json::json!({"content": "wait for the session", "command_id": command_id});
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&message)
        .send()
        .await?;
    assert_eq!(response.status(), 409, "the running turn refuses the race");

    // the occupying turn ends; the same command id is retried and runs
    stack.state.turns.remove(id);
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&message)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the transient refusal is taken over and re-run: {}",
        response.status()
    );
    let body = response.text().await?;
    assert!(
        body.contains("the retried turn"),
        "the retried command ran its turn: {body}"
    );
    Ok(())
}

/// A journaled message whose provider cannot connect fails 400 (the
/// mapping is unchanged) but leaves the command transiently failed — the
/// turn never started — so once the provider is corrected the same
/// command id retries immediately, without waiting out the lease.
#[tokio::test]
async fn a_provider_failure_leaves_the_command_retryable() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let token = &stack.admin.token;

    // a session whose profile no longer resolves — the restart shape:
    // the catalog or the credential changed while the daemon was down,
    // so the lazy reconnect fails at message time
    let session_id = Uuid::now_v7();
    stack
        .state
        .store
        .insert_session(&aioverload_harness::session::SessionRecord {
            id: session_id,
            principal_id: stack.admin.principal_id,
            provider_profile: "no-such-profile".to_string(),
            model: "gone".to_string(),
            system_prompt: String::new(),
            env_id: None,
            tools: vec!["echo".to_string()],
            status: aioverload_harness::session::SessionStatus::Active,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .await?;

    let command_id = Uuid::now_v7();
    let message = serde_json::json!({"content": "run when fixable", "command_id": command_id});
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&message)
        .send()
        .await?;
    assert_eq!(response.status(), 400, "the provider failure maps to 400");
    let refused: serde_json::Value = response.json().await?;
    assert!(
        refused["error"]
            .as_str()
            .is_some_and(|error| error.contains("no model profile")),
        "the failure names the profile: {refused}"
    );

    // the correction: a provider is available again (the test's scripted
    // stand-in, the way every turn test swaps one in)
    let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
        ModelItem::Text("fixed and ran".into()),
        ModelItem::Done(TokenUsage::default()),
    ])]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);

    // the same command id retries immediately — no lease wait, no 409
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&message)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        200,
        "the transient failure is taken over at once: {}",
        response.status()
    );
    let body = response.text().await?;
    assert!(
        body.contains("fixed and ran") && body.contains("\"exit\""),
        "the retried command ran its turn: {body}"
    );

    // and the completed command replays from then on
    let response = http
        .post(format!("{}/v0/sessions/{session_id}/messages", stack.base))
        .bearer_auth(token)
        .json(&message)
        .send()
        .await?;
    assert_eq!(response.status(), 200, "the completed command replays");
    let replayed = response.text().await?;
    assert_eq!(replayed, body, "the stored turn, byte for byte");
    Ok(())
}
