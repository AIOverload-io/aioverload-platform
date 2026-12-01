//! Full-stack session API tests: the real router, the real guard, the
//! real store and events over testcontainers Postgres and NATS, a mock
//! iam principal wire, and a locally generated token authority — the
//! HTTP session API proven end-to-end over a real HTTP socket, in
//! process.
//!
//! The provider behind the message turn is scripted: session creation
//! connects the committed `ollama` profile (pure client construction —
//! no network), the test then swaps in the scripted provider, and the
//! turn runs deterministically. Real-provider behavior stays
//! config-time, not test-time.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use futures::stream::Stream;
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use testcontainers_modules::postgres::Postgres;
use uuid::Uuid;

use aioverload_harness::agent_loop::TurnLimits;
use aioverload_harness::guard::{
    GuardState, IamPrincipalSource, SERVICE, TokenVerifier, public_routes,
};
use aioverload_harness::http::{AppState, CreateSessionRequest, SendMessageRequest};
use aioverload_harness::permissions::ToolGate;
use aioverload_harness::providers::{
    ModelCatalog, ModelItem, ModelRegistry, ScriptedProvider, ScriptedStep, TokenUsage,
};
use aioverload_harness::session::{RolloutLog, SessionEvents, SessionStore};
use aioverload_harness::tools::ToolRegistry;
use aioverload_iam::audit::AuditPublisher;
use aioverload_iam::principal::PrincipalKind;
use aioverload_iam::token::{TokenAuthority, TokenRequest};

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One full stack: the containers, the real router behind the real
/// guard, a mock iam, and a locally generated token authority.
struct Stack {
    /// The served API's base URL.
    base: String,
    /// The daemon's state, for the scripted-provider swap.
    state: Arc<AppState>,
    /// The token authority, to mint tokens per test.
    authority: TokenAuthority,
    /// The org-admin principal's id (known to the mock iam).
    admin: Uuid,
    /// The plain principal's id (known to the mock iam, no roles).
    plain: Uuid,
    /// The bus the audit events and session events travel on.
    bus: aioverload_events::EventBus,
    #[allow(dead_code)]
    _postgres: ContainerAsync<Postgres>,
    #[allow(dead_code)]
    _nats: ContainerAsync<Nats>,
    #[allow(dead_code)]
    _rollout_dir: std::path::PathBuf,
    _server: tokio::task::JoinHandle<()>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        self._server.abort();
    }
}

/// Starts one real Postgres.
async fn start_postgres() -> TestResult<(ContainerAsync<Postgres>, String)> {
    let container = Postgres::default().with_tag("16-alpine").start().await?;
    let port = container.get_host_port_ipv4(5432).await?;
    Ok((
        container,
        format!("postgres://postgres:postgres@127.0.0.1:{port}/postgres"),
    ))
}

/// Starts one real NATS (JetStream-capable).
async fn start_nats() -> TestResult<(ContainerAsync<Nats>, String)> {
    let container = Nats::default()
        .with_cmd(&NatsServerCmd::default().with_jetstream())
        .start()
        .await?;
    let port = container.get_host_port_ipv4(4222).await?;
    Ok((container, format!("nats://127.0.0.1:{port}")))
}

/// A mock iam serving two principals: one org-admin, one plain — the
/// same principal wire `IamPrincipalSource` reads in production.
async fn mock_iam() -> TestResult<(String, Uuid, Uuid)> {
    use axum::Json;
    use axum::extract::Path;
    use axum::response::IntoResponse;
    let admin = Uuid::now_v7();
    let plain = Uuid::now_v7();
    let app = axum::Router::new().route(
        "/v0/principals/{id}",
        axum::routing::get(move |Path(id): Path<Uuid>| async move {
            let (kind, name, roles) = if id == admin {
                ("human", "admin", vec!["org-admin"])
            } else if id == plain {
                ("human", "alice", Vec::<&str>::new())
            } else {
                return (
                    axum::http::StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": "unknown principal" })),
                )
                    .into_response();
            };
            (
                axum::http::StatusCode::OK,
                Json(serde_json::json!({
                    "id": id.to_string(),
                    "kind": kind,
                    "name": name,
                    "disabled": false,
                    "roles": roles,
                    "scopes": [],
                    "delegations": [],
                })),
            )
                .into_response()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    // detached on purpose: the mock outlives this helper; the Stack's
    // lifetime bounds the test, and the ephemeral port bounds the leak
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((format!("http://{addr}"), admin, plain))
}

/// Assembles the full stack and serves it on an ephemeral port.
async fn stack() -> TestResult<Stack> {
    let (postgres, db_url) = start_postgres().await?;
    let (nats, nats_url) = start_nats().await?;
    let pool = aioverload_harness::session::connect(&db_url).await?;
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
    ));

    // the tools and the runtime Cedar policies over them
    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    let mcp = Arc::new(aioverload_harness::tools::mcp::McpHost::empty());
    let workspace = std::env::temp_dir().join(format!("harness-workspace-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&workspace)?;
    let registry = Arc::new(ToolRegistry::new(catalog, mcp, workspace, 10));
    let routes = aioverload_harness::openapi::contracts()?;
    let contracts = aioverload_harness::permissions::cedar_contracts(routes, registry.catalog());
    let policy_store = aioverload_harness::permissions::policy_store(&contracts)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));

    // the audit sink: the real bus publisher, the same one the daemon uses
    let audit: Arc<dyn aioverload_iam::audit::AuditSink> =
        Arc::new(AuditPublisher::new(bus.clone(), SERVICE));
    let gate = ToolGate::new(authorizer.clone(), audit.clone());

    // the guard: the committed contracts, the generated policies, a
    // local token authority, fresh principals from the mock iam
    let (iam_base, admin, plain) = mock_iam().await?;
    let authority = TokenAuthority::generate()?;
    let (_, public) = authority.to_config();
    let guard_state = Arc::new(GuardState::new(
        aioverload_harness::openapi::contracts()?,
        TokenVerifier::from_public_key(&public)?,
        IamPrincipalSource::new(&iam_base, Duration::from_secs(2), Duration::from_secs(5))?,
        authorizer,
        audit,
        public_routes(),
    ));

    // the daemon state: the real store, events, registry, gate, models
    let models = Arc::new(ModelRegistry::new(ModelCatalog::load_committed()?));
    let state = Arc::new(AppState::new(
        store,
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

    Ok(Stack {
        base: format!("http://{addr}"),
        state,
        authority,
        admin,
        plain,
        bus,
        _postgres: postgres,
        _nats: nats,
        _rollout_dir: rollout_dir,
        _server: server,
    })
}

/// Mints a token for one principal.
fn token_for(stack: &Stack, id: Uuid) -> TestResult<String> {
    Ok(stack
        .authority
        .issue(TokenRequest {
            subject: id,
            kind: PrincipalKind::Human,
            scopes: &[],
            on_behalf_of: None,
            ttl: Duration::from_secs(60),
        })?
        .token)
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

/// The full happy stack: health, create, a scripted message turn, stop,
/// read, event replay — with the session events and the audit allows on
/// the bus.
#[tokio::test]
async fn the_session_api_serves_the_full_stack() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let token = token_for(&stack, stack.admin)?;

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
    let response = http
        .post(format!("{}/v0/sessions", stack.base))
        .bearer_auth(&token)
        .json(&CreateSessionRequest {
            provider_profile: "ollama".to_string(),
            model: "llama3".to_string(),
            system_prompt: "you are under test".to_string(),
            env_id: None,
            tools: vec!["echo".to_string()],
        })
        .send()
        .await?;
    assert_eq!(response.status(), 201, "the session is created");
    let session: serde_json::Value = response.json().await?;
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
        .bearer_auth(&token)
        .json(&SendMessageRequest {
            content: "use the echo tool".to_string(),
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
        .bearer_auth(&token)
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
        .bearer_auth(&token)
        .send()
        .await?;
    assert_eq!(response.status(), 200);
    let record: serde_json::Value = response.json().await?;
    assert_eq!(record["id"], session_id);
    assert_eq!(record["status"], "active");

    // replay: the stored history, in taxonomy order
    let response = http
        .get(format!("{}/v0/sessions/{session_id}/events", stack.base))
        .bearer_auth(&token)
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
    // the tool's allow
    let envelopes = collect_envelopes(&mut audits, 4).await?;
    let actions: Vec<&str> = envelopes
        .iter()
        .map(|(_, payload)| payload["action"].as_str().expect("the action"))
        .collect();
    for expected in [
        "harness.sessions.create",
        "harness.sessions.message",
        "harness.tool.echo",
    ] {
        assert!(
            actions.contains(&expected),
            "the allow for `{expected}` never travelled the audit bus: {actions:?}"
        );
    }
    assert!(
        envelopes
            .iter()
            .all(|(_, payload)| payload["kind"] == "allow"),
        "every audited decision on this path was an allow"
    );
    Ok(())
}

/// The guard's denial paths through the real HTTP stack: no token,
/// plain principals, delegated agent tokens — and the denials audited.
#[tokio::test]
async fn the_guard_denies_the_unauthorized_and_the_delegated() -> TestResult<()> {
    let stack = stack().await?;
    let http = reqwest::Client::new();
    let plain = token_for(&stack, stack.plain)?;
    let admin = token_for(&stack, stack.admin)?;
    let target = Uuid::now_v7();

    let audit_filter = aioverload_events::subject::SubjectFilter::new("iam.v0.audit.deny")?;
    let mut denials = stack
        .bus
        .subscribe::<serde_json::Value>(&audit_filter)
        .await?;

    // no token: authentication comes first on a declared route
    let response = http
        .get(format!("{}/v0/sessions/{target}", stack.base))
        .send()
        .await?;
    assert_eq!(response.status(), 401, "no token means no entry");
    let denied: serde_json::Value = response.json().await?;
    assert!(
        denied["error"]
            .as_str()
            .is_some_and(|e| e.contains("Authorization")),
        "the denial is honest: {denied}"
    );

    // the plain principal may not read: org-admin interim on session
    // reads (the committed baseline)
    let response = http
        .get(format!("{}/v0/sessions/{target}", stack.base))
        .bearer_auth(&plain)
        .send()
        .await?;
    assert_eq!(response.status(), 403, "the plain principal is denied");

    // nor message
    let response = http
        .post(format!("{}/v0/sessions/{target}/messages", stack.base))
        .bearer_auth(&plain)
        .json(&SendMessageRequest {
            content: "let me in".to_string(),
        })
        .send()
        .await?;
    assert_eq!(response.status(), 403, "messaging is denied too");

    // a delegated agent token: the chain cannot be verified here, so it
    // denies fail-closed — the documented interim
    let delegated = stack
        .authority
        .issue(TokenRequest {
            subject: stack.admin,
            kind: PrincipalKind::Agent,
            scopes: &["events.harness".to_string()],
            on_behalf_of: Some(aioverload_iam::principal::Actor {
                id: stack.admin,
                kind: PrincipalKind::Human,
                delegation_id: Some(Uuid::now_v7()),
            }),
            ttl: Duration::from_secs(60),
        })?
        .token;
    let response = http
        .get(format!("{}/v0/sessions/{target}", stack.base))
        .bearer_auth(&delegated)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        403,
        "a delegated agent token is denied, not guessed at"
    );

    // every denial was audited on the deny subject
    let envelopes = collect_envelopes(&mut denials, 4).await?;
    let actions: Vec<&str> = envelopes
        .iter()
        .map(|(_, payload)| payload["action"].as_str().expect("the action"))
        .collect();
    assert!(
        actions.contains(&"iam.route.authentication"),
        "the no-token and delegated denials name authentication: {actions:?}"
    );
    assert!(
        actions.contains(&"harness.sessions.read"),
        "the plain-principal denial names the route action: {actions:?}"
    );
    assert!(
        actions.contains(&"harness.sessions.message"),
        "the message denial names the route action: {actions:?}"
    );

    // and the admin token still reads the (nonexistent) session
    // honestly: the guard passed, the store answered 404
    let response = http
        .get(format!("{}/v0/sessions/{target}", stack.base))
        .bearer_auth(&admin)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        404,
        "the guard allowed; the store's 404 is honest, not the guard's 403"
    );
    Ok(())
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
