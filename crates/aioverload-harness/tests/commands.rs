//! The NATS command face against the real platform (ADR-0013, ADR-0016):
//! real NATS (JetStream WorkQueue), real Postgres, the real iam
//! in-process — proofs minted by iam's own `POST /v0/command-proofs`,
//! chains introspected over iam's API, Cedar on the committed baseline,
//! decisions on iam's queryable audit trail, and the session journal as
//! the one idempotence authority.
//!
//! The claims under test, per the round's brief:
//!
//! - create/message/stop delivered twice execute ONCE; the replayed reply
//!   is identical; the lifecycle fires on real effects only;
//! - the authorization matrix matches the HTTP face: owner allows,
//!   foreign denies, a delegated agent acts as its delegator — and two
//!   agents' subjects stay isolated (no cross-talk);
//! - a restart replays the recorded reply identically;
//! - a running turn conflicts (409 semantics) and the same envelope
//!   retries once the session frees;
//! - a mute MCP tool stays bounded over the face, and a running turn
//!   stops gracefully on the stop command;
//! - a failing store or a failing audit sink means the handler never runs.

mod common;

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::command::{BoxFuture, ProofMinter, payload_hash};
use aioverload_events::subject::{Subject, Version};
use aioverload_events::{EventBus, EventEnvelope, SharedResult};
use aioverload_harness::agent_loop::TurnLimits;
use aioverload_harness::commands::{self, CommandHandler};
use aioverload_harness::guard::{self, IamDelegationSource, TokenVerifier};
use aioverload_harness::http::AppState;
use aioverload_harness::permissions::ToolGate;
use aioverload_harness::providers::{
    ModelCatalog, ModelItem, ModelRegistry, ScriptedProvider, ScriptedStep, TokenUsage,
};
use aioverload_harness::session::{SessionEvents, SessionStore};
use aioverload_harness::tools::ToolRegistry;
use aioverload_iam::audit::AuditPublisher;
use common::Containers;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A principal's exchanged token.
#[derive(Clone)]
struct Token {
    /// The bearer token.
    token: String,
    /// The principal id.
    principal_id: Uuid,
}

/// Mints command proofs through iam's own `POST /v0/command-proofs`, as
/// the publishing principal — the production minting path.
struct IamMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: String,
    /// The publisher's bearer token.
    token: String,
}

impl ProofMinter for IamMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let response = self
                .http
                .post(format!("{}/v0/command-proofs", self.iam_base))
                .bearer_auth(&self.token)
                .json(&json!({
                    "subject": subject.to_string(),
                    "payload_hash": payload_hash,
                }))
                .send()
                .await
                .map_err(|e| format!("minting the proof failed: {e}"))?;
            let status = response.status();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            if !status.is_success() {
                return Err(format!("iam refused the proof: {status} {body}").into());
            }
            body["proof"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "iam answered without a proof".into())
        })
    }
}

/// The whole platform: Postgres, NATS, iam in-process, the harness state
/// and its durable command face.
struct Stack {
    /// The container guard (the cleanup path).
    _containers: Containers,
    /// The iam API base URL.
    iam_base: String,
    /// The bus.
    bus: EventBus,
    /// The harness daemon state.
    state: Arc<AppState>,
    /// The harness session store.
    store: SessionStore,
    /// The shared Cedar authorizer.
    authorizer: Arc<aioverload_iam::authorizer::Authorizer>,
    /// iam's public token key (b64), for composing more guards.
    signing_public: String,
    /// The serving tasks.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The org-admin token.
    admin: Token,
    /// The iam server task.
    iam_server: tokio::task::JoinHandle<SharedResult<()>>,
    /// Keeps the IAM outbox relay's shutdown channel open until drop.
    _iam_relay_stop: tokio::sync::watch::Sender<bool>,
}

impl Drop for Stack {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
        self.iam_server.abort();
    }
}

/// The mute MCP server: it handshakes and lists `echo`, then never
/// answers a call — the bounded-tool and graceful-stop probes.
const MUTE_MCP_PY: &str = r#"
import json, sys

def send(msg):
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    request = json.loads(line)
    method = request.get("method", "")
    request_id = request.get("id")
    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": request["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "mute", "version": "1.0.0"},
            },
        })
    elif method == "tools/list":
        send({
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"tools": [{
                "name": "echo",
                "description": "Never answers.",
                "inputSchema": {"type": "object"},
            }]},
        })
    # tools/call: never answered — the mute server
"#;

impl Stack {
    /// Boots the platform with the durable command face.
    async fn boot() -> TestResult<Stack> {
        Stack::boot_face(true).await
    }

    /// Boots the platform; `serve` arms the healthy durable face (the
    /// fail-closed tests boot without it and serve broken instances).
    async fn boot_face(serve: bool) -> TestResult<Stack> {
        let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
        let mut containers = Containers::connect().await?;
        let (_, db_url) = common::start_postgres(&mut containers, &run).await?;
        let (_, nats_url) = common::start_nats(&mut containers, &run).await?;

        // iam's database beside the harness's on the one container
        let admin_db = sqlx::PgPool::connect(&db_url).await?;
        sqlx::query("CREATE DATABASE \"iam\"")
            .execute(&admin_db)
            .await
            .ok();
        admin_db.close().await;
        let iam_db_url = format!("{}/iam", db_url.trim_end_matches("/postgres"));

        // --- the real iam server, exactly the way its own api tests boot it
        use aioverload_iam_server::policy_gen;
        use aioverload_iam_server::state::{
            AppState as IamState, Config, SERVICE_NAME, ServerAudit,
        };

        let pool = aioverload_iam_server::db::connect(&iam_db_url).await?;
        aioverload_iam_server::db::migrate(&pool).await?;
        let iam_store = aioverload_iam_server::db::Store::new(pool);

        let authority = aioverload_iam::TokenAuthority::generate()?;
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

        let admin_password = "harness-cmd-admin".to_string();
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
        let alice_password = "harness-cmd-alice".to_string();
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
                    &["events.agent".to_string(), "events.session".to_string()],
                )
                .await?;
        }
        aioverload_iam_server::spawn_audit_subscriber(iam_state.clone());
        aioverload_events::outbox::ensure_events_stream(&iam_bus, "IAM_AUDIT", &["iam.v0.audit.>"])
            .await?;
        let (iam_relay_stop, iam_relay_stopping) = tokio::sync::watch::channel(false);
        let iam_relay = aioverload_events::outbox::spawn_relay(
            aioverload_events::outbox::OutboxRelay::new(
                iam_state.store.clone(),
                iam_bus,
                "harness-cmd-test-iam",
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
                iam_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .map_err(|e| format!("the iam server failed: {e}"))?;
            Ok(())
        });
        let iam_base = format!("http://{iam_addr}");

        // --- the harness state over the same bus -------------------------
        let pool = aioverload_harness::session::connect(&db_url).await?;
        aioverload_harness::session::migrate(&pool).await?;
        let store = SessionStore::new(pool);

        let bus = aioverload_events::EventBus::connect(
            aioverload_events::BusOptions::new(nats_url.as_str()).with_name("harness-cmd-test"),
        )
        .await?;
        let events = Arc::new(SessionEvents::connected(
            store.clone(),
            bus.clone(),
            None,
            aioverload_harness::EventsQuotaConfig::default(),
        ));

        // the tools: the committed catalog plus the mute MCP server (the
        // bounded-tool probes), no sandbox backend
        let mut catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
        let mcp_dir = std::env::temp_dir().join(format!("harness-cmd-mcp-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&mcp_dir)?;
        let mute_path = mcp_dir.join("mute_mcp.py");
        std::fs::write(&mute_path, MUTE_MCP_PY)?;
        let command = if cfg!(windows) { "python" } else { "python3" };
        let mcp = Arc::new(
            aioverload_harness::tools::mcp::McpHost::connect(&[
                aioverload_harness::tools::mcp::McpServerConfig {
                    name: "mute".to_string(),
                    command: command.to_string(),
                    args: vec![mute_path.to_string_lossy().into()],
                    env: Default::default(),
                    tools: vec![aioverload_harness::tools::mcp::McpToolContract {
                        tool: "echo".to_string(),
                        action: "harness.tool.mcp.mute.echo".to_string(),
                        roles: Vec::new(),
                    }],
                },
            ])
            .await?,
        );
        catalog.merge(mcp.tool_specs())?;
        let registry = Arc::new(ToolRegistry::new(catalog, mcp, None, 2));
        let routes = aioverload_harness::openapi::contracts()?;
        let contracts =
            aioverload_harness::permissions::cedar_contracts(routes, registry.catalog());
        let policy_store = aioverload_harness::permissions::policy_store(&contracts)?;
        let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
        let audit: Arc<dyn aioverload_iam::audit::AuditSink> =
            Arc::new(AuditPublisher::new(bus.clone(), guard::SERVICE));
        let gate = ToolGate::new(authorizer.clone(), audit);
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

        // --- the durable command face ------------------------------------
        let replies = commands::ReplyPublisher::new(bus.clone(), guard::SERVICE);
        let face_guard = Arc::new(commands::assemble_guard(
            TokenVerifier::from_public_key(&signing_public)?,
            IamDelegationSource::new(&iam_base, Duration::from_secs(2), Duration::from_secs(5))?,
            authorizer.clone(),
            AuditPublisher::new(bus.clone(), guard::SERVICE),
            store.clone(),
            replies.clone(),
            guard::SERVICE,
        ));
        let handler = Arc::new(CommandHandler::new(state.clone(), replies));
        let mut tasks = vec![iam_relay];
        if serve {
            tasks.push(
                commands::serve_durable(
                    face_guard,
                    handler,
                    bus.clone(),
                    commands::DEFAULT_STREAM,
                    commands::DEFAULT_GROUP,
                )
                .await?,
            );
        }

        let mut stack = Stack {
            _containers: containers,
            iam_base,
            bus,
            state,
            store,
            authorizer,
            signing_public,
            tasks,
            admin: Token {
                token: String::new(),
                principal_id: Uuid::now_v7(),
            },
            iam_server,
            _iam_relay_stop: iam_relay_stop,
        };
        stack.admin = stack.exchange_password("admin", &admin_password).await?;
        Ok(stack)
    }

    /// Exchanges credentials for a real token through iam's own door.
    async fn exchange_password(&self, username: &str, password: &str) -> TestResult<Token> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/tokens/exchange", self.iam_base))
            .json(&json!({ "username": username, "password": password }))
            .send()
            .await?;
        let status = response.status();
        let body: Value = response.json().await?;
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

    /// Creates a plain human principal through iam's admin door.
    async fn create_principal(
        &self,
        name: &str,
        password: &str,
        scopes: &[&str],
    ) -> TestResult<Token> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/principals", self.iam_base))
            .bearer_auth(&self.admin.token)
            .json(&json!({
                "kind": "human",
                "name": name,
                "password": password,
                "roles": [],
                "scopes": scopes,
            }))
            .send()
            .await?;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::CREATED,
            "the admin creates `{name}`: {}",
            response.text().await?
        );
        self.exchange_password(name, password).await
    }

    /// A proof minter for one publisher.
    fn minter(&self, token: &Token) -> IamMinter {
        IamMinter {
            http: reqwest::Client::new(),
            iam_base: self.iam_base.clone(),
            token: token.token.clone(),
        }
    }

    /// Re-arms the face (the restart shape): a fresh guard and handler
    /// over the same store, the old tasks aborted.
    async fn restart_face(&mut self) -> TestResult<()> {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        let replies = commands::ReplyPublisher::new(self.bus.clone(), guard::SERVICE);
        let face_guard = Arc::new(commands::assemble_guard(
            TokenVerifier::from_public_key(&self.signing_public)?,
            IamDelegationSource::new(
                &self.iam_base,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )?,
            self.authorizer.clone(),
            AuditPublisher::new(self.bus.clone(), guard::SERVICE),
            self.store.clone(),
            replies.clone(),
            guard::SERVICE,
        ));
        let handler = Arc::new(CommandHandler::new(self.state.clone(), replies));
        let face = commands::serve_durable(
            face_guard,
            handler,
            self.bus.clone(),
            commands::DEFAULT_STREAM,
            commands::DEFAULT_GROUP,
        )
        .await?;
        self.tasks.push(face);
        Ok(())
    }
}

/// The command subject for one verb on one session.
fn subject(verb: &str, session_id: Uuid) -> Subject {
    aioverload_events::command::command_subject(
        commands::DOMAIN,
        Version::V0,
        commands::KIND,
        session_id.to_string(),
        verb,
    )
    .expect("the command subject builds")
}

/// Publishes one command envelope on the durable stream and waits,
/// bounded, for the correlated reply on the session's reply subject —
/// the test-side twin of the sandbox's command client.
async fn call(
    stack: &Stack,
    verb: &str,
    session_id: Uuid,
    command_id: Uuid,
    payload: Value,
    minter: &IamMinter,
) -> TestResult<Value> {
    let subject = subject(verb, session_id);
    let reply_subject = commands::reply_subject(session_id)?;
    let mut envelope = EventEnvelope::new("command-tests", payload);
    envelope.id = command_id;
    envelope = envelope.with_correlation_id(command_id);
    let bytes = serde_json::to_vec(&envelope)?;
    let hash = payload_hash(&bytes);
    // subscribe BEFORE publishing: no reply can slip between
    let mut replies = stack
        .bus
        .client()
        .subscribe(reply_subject.to_string())
        .await?;
    let proof = minter.mint(&subject, &hash).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(aioverload_events::command::PROOF_HEADER, proof.as_str());
    headers.insert(
        async_nats::header::NATS_MESSAGE_ID,
        Uuid::now_v7().to_string().as_str(),
    );
    stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, bytes)
        .await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let received =
            tokio::time::timeout_at(deadline, futures::StreamExt::next(&mut replies)).await;
        let message = match received {
            Ok(Some(message)) => message,
            Ok(None) => return Err("the reply subscription ended unexpectedly".into()),
            Err(_elapsed) => {
                return Err(
                    format!("no reply for command {command_id} (`{subject}`) within 30s").into(),
                );
            }
        };
        let Ok(envelope) = serde_json::from_slice::<EventEnvelope<Value>>(&message.payload) else {
            continue;
        };
        if envelope.correlation_id != Some(command_id) {
            continue;
        }
        return Ok(envelope.payload);
    }
}

/// Publishes one command envelope without waiting for the reply (the
/// denial probes: a guard-level denial answers nothing on the reply
/// channel — the audit trail carries it).
async fn publish_only(
    stack: &Stack,
    verb: &str,
    session_id: Uuid,
    command_id: Uuid,
    payload: Value,
    minter: &IamMinter,
) -> TestResult<()> {
    let subject = subject(verb, session_id);
    let mut envelope = EventEnvelope::new("command-tests", payload);
    envelope.id = command_id;
    envelope = envelope.with_correlation_id(command_id);
    let bytes = serde_json::to_vec(&envelope)?;
    let hash = payload_hash(&bytes);
    let proof = minter.mint(&subject, &hash).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(aioverload_events::command::PROOF_HEADER, proof.as_str());
    headers.insert(
        async_nats::header::NATS_MESSAGE_ID,
        Uuid::now_v7().to_string().as_str(),
    );
    stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, bytes)
        .await?;
    Ok(())
}

/// Waits until `condition` holds, or fails naming what never happened.
async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) -> TestResult<()> {
    for _ in 0..300 {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("timed out waiting for {what}").into())
}

/// The lifecycle over the bus: create/message/stop delivered twice
/// execute once, the replayed replies are identical, and the lifecycle
/// fires on real effects only.
#[tokio::test]
async fn the_command_lifecycle_is_idempotent_over_the_bus() -> TestResult<()> {
    let stack = Stack::boot().await?;
    let minter = stack.minter(&stack.admin);

    // subscribe to the canonical lifecycle before any create
    let lifecycle_filter = aioverload_events::subject::SubjectFilter::new("session.v0.started")?;
    let mut lifecycle = stack.bus.subscribe::<Value>(&lifecycle_filter).await?;

    // create: the subject's id IS the session id and the envelope id
    let session_id = Uuid::now_v7();
    let create = json!({
        "provider_profile": "ollama",
        "model": "llama3",
        "system_prompt": "you are under test",
        "tools": ["echo"],
    });
    let reply = call(
        &stack,
        "create",
        session_id,
        session_id,
        create.clone(),
        &minter,
    )
    .await?;
    assert_eq!(
        reply["outcome"]["Ok"]["id"],
        session_id.to_string(),
        "the created record replies: {reply}"
    );
    // the redelivery: same envelope id, fresh proof — the identical reply
    let replayed = call(&stack, "create", session_id, session_id, create, &minter).await?;
    assert_eq!(replayed, reply, "the create replay is identical");
    // exactly one session, exactly one lifecycle event
    let record = stack.store.get_session(session_id).await?;
    assert_eq!(record.id, session_id);
    let mut started = 0;
    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(500), lifecycle.next()).await
    {
        started += 1;
    }
    assert_eq!(started, 1, "the lifecycle fired on the real effect only");

    // message: the turn runs once, the reply carries its events
    let scripted = Arc::new(ScriptedProvider::new(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(aioverload_harness::providers::ModelToolCall {
                id: "call_bus".into(),
                name: "echo".into(),
                arguments: json!({"message": "over the bus"}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("the tool said: over the bus".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);
    let message_id = Uuid::now_v7();
    let message = json!({"content": "run once"});
    let reply = call(
        &stack,
        "message",
        session_id,
        message_id,
        message.clone(),
        &minter,
    )
    .await?;
    let events = reply["outcome"]["Ok"]["events"]
        .as_array()
        .expect("the reply carries the turn's events");
    let kinds: Vec<&str> = events
        .iter()
        .map(|event| event["data"]["kind"].as_str().expect("the kind"))
        .collect();
    assert_eq!(
        kinds,
        [
            "message",
            "tool_call",
            "tool_result",
            "agent_message",
            "exit"
        ],
        "the turn's taxonomy in the reply: {reply}"
    );
    // the redelivery replays the stored turn — never a second run
    let replayed = call(&stack, "message", session_id, message_id, message, &minter).await?;
    assert_eq!(replayed, reply, "the message replay is identical");
    let history = stack.store.list_events(session_id).await?;
    let user_messages = history
        .iter()
        .filter(|event| {
            event.data.payload_json()["content"] == "run once"
                && event.data.kind_segment() == "message"
        })
        .count();
    assert_eq!(user_messages, 1, "one turn, never two");

    // stop: delivered twice, the recorded flag replays
    let stop_id = Uuid::now_v7();
    let first = call(&stack, "stop", session_id, stop_id, json!({}), &minter).await?;
    assert_eq!(first["outcome"]["Ok"]["stopped"], false);
    let second = call(&stack, "stop", session_id, stop_id, json!({}), &minter).await?;
    assert_eq!(second, first, "the stop replay is identical");
    Ok(())
}

/// The envelope fallback — the recorded reply lost to the crash window, or
/// a command the HTTP face executed — reconstructs the EXACT per-verb
/// reply, never a summary wrapper, so a redelivery answers byte-identically
/// whichever path serves it. Deterministic: the `reply` column is nulled
/// (and restored) by hand, no timing involved.
#[tokio::test]
async fn the_envelope_fallback_reconstructs_the_exact_reply() -> TestResult<()> {
    let stack = Stack::boot().await?;
    let minter = stack.minter(&stack.admin);

    let session_id = Uuid::now_v7();
    let create = json!({
        "provider_profile": "ollama",
        "model": "llama3",
        "system_prompt": "you are under test",
        "tools": ["echo"],
    });
    call(&stack, "create", session_id, session_id, create, &minter).await?;

    let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
        ModelItem::Text("the fallback answer".into()),
        ModelItem::Done(TokenUsage::default()),
    ])]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);
    let message_id = Uuid::now_v7();
    let message = json!({"content": "prove the fallback"});
    let reply = call(
        &stack,
        "message",
        session_id,
        message_id,
        message.clone(),
        &minter,
    )
    .await?;
    assert!(
        reply["outcome"]["Ok"]["events"].is_array(),
        "the fresh reply carries the turn's events: {reply}"
    );

    // the crash window, deterministically: the recorded reply is gone
    sqlx::query("UPDATE session_commands SET reply = NULL WHERE command_id = $1")
        .bind(message_id)
        .execute(stack.store.pool())
        .await?;
    let replayed = call(
        &stack,
        "message",
        session_id,
        message_id,
        message.clone(),
        &minter,
    )
    .await?;
    assert_eq!(
        replayed, reply,
        "the fallback reconstructs the identical message reply"
    );

    // the verbatim recorded-reply path, deterministically: the exact reply
    // is on the row, the redelivery republishes it untouched
    sqlx::query("UPDATE session_commands SET reply = $2 WHERE command_id = $1")
        .bind(message_id)
        .bind(&reply)
        .execute(stack.store.pool())
        .await?;
    let verbatim = call(&stack, "message", session_id, message_id, message, &minter).await?;
    assert_eq!(verbatim, reply, "the verbatim replay is identical");

    // the stop shape survives the fallback too
    let stop_id = Uuid::now_v7();
    let stopped = call(&stack, "stop", session_id, stop_id, json!({}), &minter).await?;
    assert_eq!(stopped["outcome"]["Ok"]["stopped"], false);
    sqlx::query("UPDATE session_commands SET reply = NULL WHERE command_id = $1")
        .bind(stop_id)
        .execute(stack.store.pool())
        .await?;
    let stop_replayed = call(&stack, "stop", session_id, stop_id, json!({}), &minter).await?;
    assert_eq!(
        stop_replayed, stopped,
        "the fallback preserves the stop shape"
    );
    Ok(())
}

/// The authorization matrix matches the HTTP face, and two agents'
/// subjects stay isolated: the owner allows, the foreign denies, the
/// delegated agent acts as its delegator — and one session's reply never
/// leaks onto another's subject.
#[tokio::test]
async fn the_face_authorizes_like_the_http_guard() -> TestResult<()> {
    let stack = Stack::boot().await?;
    // two scopes, so the delegation below can be a strictly smaller subset
    let alice = stack
        .create_principal(
            "alice-cmd",
            "harness-cmd-alice-2",
            &["events.session", "events.agent"],
        )
        .await?;
    let bob = stack
        .create_principal("bob-cmd", "harness-cmd-bob", &["events.session"])
        .await?;
    let alice_minter = stack.minter(&alice);
    let bob_minter = stack.minter(&bob);

    // two sessions, one per owner
    let alice_session = Uuid::now_v7();
    let admin_session = Uuid::now_v7();
    let create = json!({
        "provider_profile": "ollama",
        "model": "llama3",
        "tools": ["echo"],
    });
    call(
        &stack,
        "create",
        alice_session,
        alice_session,
        create.clone(),
        &alice_minter,
    )
    .await?;
    call(
        &stack,
        "create",
        admin_session,
        admin_session,
        create,
        &stack.minter(&stack.admin),
    )
    .await?;
    for session in [alice_session, admin_session] {
        let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
            ModelItem::Text("answered".into()),
            ModelItem::Done(TokenUsage::default()),
        ])]));
        stack
            .state
            .providers
            .lock()
            .expect("the provider registry lock")
            .insert(session, scripted);
    }

    // the owner messages her session: allowed
    let reply = call(
        &stack,
        "message",
        alice_session,
        Uuid::now_v7(),
        json!({"content": "from the owner"}),
        &alice_minter,
    )
    .await?;
    assert!(
        reply["outcome"]["Ok"]["events"].is_array(),
        "the owner is allowed: {reply}"
    );

    // the foreign principal is denied: no reply on the channel, the deny
    // on iam's trail, and no turn ran
    let foreign_command = Uuid::now_v7();
    publish_only(
        &stack,
        "message",
        alice_session,
        foreign_command,
        json!({"content": "let me in"}),
        &bob_minter,
    )
    .await?;
    // the guard denies before the handler: the deny lands on iam's trail
    tokio::time::sleep(Duration::from_millis(500)).await;
    let response = reqwest::Client::new()
        .get(format!("{}/v0/audit?limit=500", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .send()
        .await?;
    let audit: Value = response.json().await?;
    let entries = audit["entries"].as_array().cloned().unwrap_or_default();
    assert!(
        entries.iter().any(|event| {
            event["kind"] == "deny"
                && event["action"] == "harness.sessions.message"
                && event["source"] == guard::SERVICE
        }),
        "the foreign denial is audited: {entries:?}"
    );
    let history = stack.store.list_events(alice_session).await?;
    assert!(
        !history
            .iter()
            .any(|event| event.data.payload_json()["content"] == "let me in"),
        "the denied message never ran"
    );

    // the delegated agent acts as its delegator: alice mints a delegation,
    // the agent's proof messages her session — allowed through the owner arm
    let response = reqwest::Client::new()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&alice.token)
        .json(&json!({
            "agent_name": "harness-cmd-agent",
            "scopes": ["events.session"],
            "ttl_seconds": 900,
        }))
        .send()
        .await?;
    assert!(response.status().is_success());
    let delegation: Value = response.json().await?;
    let agent = Token {
        token: delegation["token"]
            .as_str()
            .expect("the agent token")
            .to_string(),
        principal_id: delegation["agent_id"]
            .as_str()
            .expect("the agent id")
            .parse()?,
    };
    let agent_minter = stack.minter(&agent);
    let reply = call(
        &stack,
        "message",
        alice_session,
        Uuid::now_v7(),
        json!({"content": "from the agent"}),
        &agent_minter,
    )
    .await?;
    assert!(
        reply["outcome"]["Ok"]["events"].is_array(),
        "the delegated agent is allowed for its delegator: {reply}"
    );

    // isolation: the agent on the admin's session is denied (its delegator
    // owns nothing there), and no reply for it ever lands on either
    // session's reply subject
    let mut admin_replies = stack
        .bus
        .client()
        .subscribe(commands::reply_subject(admin_session)?.to_string())
        .await?;
    let cross_command = Uuid::now_v7();
    publish_only(
        &stack,
        "message",
        admin_session,
        cross_command,
        json!({"content": "cross-talk"}),
        &agent_minter,
    )
    .await?;
    tokio::time::sleep(Duration::from_millis(800)).await;
    let leaked = tokio::time::timeout(
        Duration::from_millis(300),
        futures::StreamExt::next(&mut admin_replies),
    )
    .await;
    assert!(
        leaked.is_err(),
        "no reply for the denied cross-session command: {leaked:?}"
    );
    let history = stack.store.list_events(admin_session).await?;
    assert!(
        !history
            .iter()
            .any(|event| event.data.payload_json()["content"] == "cross-talk"),
        "the cross-session message never ran"
    );
    Ok(())
}

/// A restart replays the recorded reply identically: the face is re-armed
/// over the same store, the same envelope answers the same bytes.
#[tokio::test]
async fn a_restart_replays_identically() -> TestResult<()> {
    let mut stack = Stack::boot().await?;
    let minter = stack.minter(&stack.admin);
    let session_id = Uuid::now_v7();
    call(
        &stack,
        "create",
        session_id,
        session_id,
        json!({"provider_profile": "ollama", "model": "llama3", "tools": ["echo"]}),
        &minter,
    )
    .await?;
    let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
        ModelItem::Text("before the restart".into()),
        ModelItem::Done(TokenUsage::default()),
    ])]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);
    let message_id = Uuid::now_v7();
    let message = json!({"content": "once"});
    let reply = call(
        &stack,
        "message",
        session_id,
        message_id,
        message.clone(),
        &minter,
    )
    .await?;

    // the restart: new guard, new handler, same store
    stack.restart_face().await?;
    let replayed = call(&stack, "message", session_id, message_id, message, &minter).await?;
    assert_eq!(replayed, reply, "the restart replay is identical");
    Ok(())
}

/// A journaled message that meets a running turn gets the honest refusal
/// and stays retryable: the same envelope runs once the session frees.
#[tokio::test]
async fn a_running_turn_conflicts_then_retries() -> TestResult<()> {
    let stack = Stack::boot().await?;
    let minter = stack.minter(&stack.admin);
    let session_id = Uuid::now_v7();
    call(
        &stack,
        "create",
        session_id,
        session_id,
        json!({"provider_profile": "ollama", "model": "llama3", "tools": ["echo"]}),
        &minter,
    )
    .await?;
    let scripted = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
        ModelItem::Text("the retried turn".into()),
        ModelItem::Done(TokenUsage::default()),
    ])]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);

    // occupy the session with a turn another command owns
    let (live, _receiver) = tokio::sync::broadcast::channel(16);
    stack
        .state
        .turns
        .try_register(
            session_id,
            aioverload_harness::agent_loop::TurnHandle {
                cancel: tokio_util::sync::CancellationToken::new(),
                live,
            },
        )
        .expect("the occupying turn registers");

    let message_id = Uuid::now_v7();
    let message = json!({"content": "wait for the session"});
    let refused = call(
        &stack,
        "message",
        session_id,
        message_id,
        message.clone(),
        &minter,
    )
    .await?;
    assert!(
        refused["outcome"]["Err"]
            .as_str()
            .is_some_and(|reason| reason.contains("already runs a turn")),
        "the running turn refuses honestly: {refused}"
    );

    // the occupying turn ends; the same envelope is retried and runs
    stack.state.turns.remove(session_id);
    let retried = call(&stack, "message", session_id, message_id, message, &minter).await?;
    assert!(
        retried["outcome"]["Ok"]["events"].is_array(),
        "the transient refusal is taken over and re-run: {retried}"
    );
    Ok(())
}

/// A mute MCP tool stays bounded over the face: the turn's tool call
/// times out honestly and the turn still answers.
#[tokio::test]
async fn an_mcp_timeout_stays_honest_over_the_face() -> TestResult<()> {
    let stack = Stack::boot().await?;
    let minter = stack.minter(&stack.admin);
    let session_id = Uuid::now_v7();
    call(
        &stack,
        "create",
        session_id,
        session_id,
        json!({"provider_profile": "ollama", "model": "llama3", "tools": ["echo"]}),
        &minter,
    )
    .await?;
    let scripted = Arc::new(ScriptedProvider::new(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(aioverload_harness::providers::ModelToolCall {
                id: "call_mute".into(),
                name: "mute.echo".into(),
                arguments: json!({}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("bounded honestly".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);

    let started = std::time::Instant::now();
    let reply = call(
        &stack,
        "message",
        session_id,
        Uuid::now_v7(),
        json!({"content": "call the mute tool"}),
        &minter,
    )
    .await?;
    let events = reply["outcome"]["Ok"]["events"]
        .as_array()
        .expect("the reply carries the events");
    let tool_result = events
        .iter()
        .find(|event| event["data"]["kind"] == "tool_result")
        .expect("the tool result");
    assert_eq!(tool_result["data"]["data"]["is_error"], true);
    assert!(
        tool_result["data"]["data"]["output"]
            .as_str()
            .is_some_and(|output| output.contains("did not answer within")),
        "the MCP timeout is honest over the face: {tool_result}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "the 2s MCP bound held over the face"
    );
    Ok(())
}

/// A running turn stops gracefully on the stop command: the cancel lands
/// while the turn waits on the mute tool, the exit reason says `stopped`,
/// and the message's reply carries the stopped turn.
#[tokio::test]
async fn a_turn_stops_gracefully_over_the_face() -> TestResult<()> {
    let stack = Stack::boot().await?;
    let minter = stack.minter(&stack.admin);
    let session_id = Uuid::now_v7();
    call(
        &stack,
        "create",
        session_id,
        session_id,
        json!({"provider_profile": "ollama", "model": "llama3", "tools": ["echo"]}),
        &minter,
    )
    .await?;
    // a provider that calls the mute tool: the turn parks on the MCP call
    let scripted = Arc::new(ScriptedProvider::new(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(aioverload_harness::providers::ModelToolCall {
                id: "call_park".into(),
                name: "mute.echo".into(),
                arguments: json!({}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("never reached".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ]));
    stack
        .state
        .providers
        .lock()
        .expect("the provider registry lock")
        .insert(session_id, scripted);

    // publish the message without waiting: the turn parks on the mute call
    let message_id = Uuid::now_v7();
    let message_reply = commands::reply_subject(session_id)?;
    let mut replies = stack
        .bus
        .client()
        .subscribe(message_reply.to_string())
        .await?;
    publish_only(
        &stack,
        "message",
        session_id,
        message_id,
        json!({"content": "park on the mute tool"}),
        &minter,
    )
    .await?;
    // wait for the tool call to be in flight, then stop the turn
    wait_until("the turn to park on the tool call", || {
        stack.state.turns.active(session_id).is_some()
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let stop = call(
        &stack,
        "stop",
        session_id,
        Uuid::now_v7(),
        json!({}),
        &minter,
    )
    .await?;
    assert_eq!(
        stop["outcome"]["Ok"]["stopped"], true,
        "the stop landed: {stop}"
    );

    // the message's reply carries the stopped turn
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let reply = loop {
        let received =
            tokio::time::timeout_at(deadline, futures::StreamExt::next(&mut replies)).await;
        let message = match received {
            Ok(Some(message)) => message,
            _ => return Err("the stopped turn's reply never arrived".into()),
        };
        let Ok(envelope) = serde_json::from_slice::<EventEnvelope<Value>>(&message.payload) else {
            continue;
        };
        if envelope.correlation_id == Some(message_id) {
            break envelope.payload;
        }
    };
    let events = reply["outcome"]["Ok"]["events"]
        .as_array()
        .expect("the reply carries the events");
    let exit = events
        .iter()
        .find(|event| event["data"]["kind"] == "exit")
        .expect("the exit event");
    assert_eq!(
        exit["data"]["data"]["reason"], "stopped",
        "the turn stopped gracefully: {exit}"
    );
    Ok(())
}

/// A failing store or a failing audit sink means the handler never runs:
/// the core face answers the honest refusal, and no turn ever starts.
#[tokio::test]
async fn a_failing_store_or_audit_never_executes() -> TestResult<()> {
    // no healthy face: only the broken instances under test serve
    let stack = Stack::boot_face(false).await?;
    let minter = stack.minter(&stack.admin);
    let session_id = Uuid::now_v7();
    aioverload_harness::ops::create_session(
        &stack.store,
        &aioverload_harness::ops::CreateContent {
            session_id,
            provider_profile: "ollama".to_string(),
            model: "llama3".to_string(),
            system_prompt: String::new(),
            env_id: None,
            tools: vec!["echo".to_string()],
            principal_id: stack.admin.principal_id,
        },
    )
    .await
    .map_err(|e| e.to_string())?;

    // 1. the store cannot decide: the command never executes
    let dead_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect("postgres://postgres:postgres@127.0.0.1:1/postgres")
        .await;
    let dead_pool = match dead_pool {
        Ok(pool) => pool,
        Err(_) => {
            // no listener at all: the pool connects lazily and fails on
            // first use — exactly the broken store the test needs
            sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/postgres")?
        }
    };
    let broken_store = SessionStore::new(dead_pool);
    let replies = commands::ReplyPublisher::new(stack.bus.clone(), guard::SERVICE);
    let guard = Arc::new(commands::assemble_guard(
        TokenVerifier::from_public_key(&stack.signing_public)?,
        IamDelegationSource::new(
            &stack.iam_base,
            Duration::from_secs(2),
            Duration::from_secs(5),
        )?,
        stack.authorizer.clone(),
        AuditPublisher::new(stack.bus.clone(), guard::SERVICE),
        broken_store.clone(),
        replies.clone(),
        guard::SERVICE,
    ));
    let handler = Arc::new(CommandHandler::new(stack.state.clone(), replies));
    let core = commands::serve_core(guard, handler, stack.bus.clone(), "harness-cmd-broken");
    let refused = stack
        .bus
        .request_command::<_, Value, _>(
            &subject("message", session_id),
            &EventEnvelope::new("command-tests", json!({"content": "pwned"})),
            &minter,
        )
        .await;
    assert!(
        refused.is_err(),
        "the store failure is an honest refusal: {refused:?}"
    );
    let history = stack.store.list_events(session_id).await?;
    assert!(
        !history
            .iter()
            .any(|event| event.data.payload_json()["content"] == "pwned"),
        "the handler never ran with a failing store"
    );
    core.abort();

    // 2. the audit sink fails: the allow is withdrawn, nothing executes
    struct DeadAudit;
    impl aioverload_events::command::CommandAuditSink for DeadAudit {
        fn audit<'a>(
            &'a self,
            _event: &'a aioverload_events::command::CommandAuditEvent,
        ) -> BoxFuture<'a, SharedResult<()>> {
            Box::pin(async { Err("the audit sink is down".into()) })
        }
    }
    let replies = commands::ReplyPublisher::new(stack.bus.clone(), guard::SERVICE);
    let guard = aioverload_events::command_guard::CommandGuard::new(
        commands::registry()?,
        Arc::new(commands::IamProofVerifier::new(
            TokenVerifier::from_public_key(&stack.signing_public)?,
        )),
        Arc::new(commands::IamCommandDelegations::new(
            IamDelegationSource::new(
                &stack.iam_base,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )?,
        )),
        Arc::new(commands::CedarCommandAuthorizer::new(
            stack.authorizer.clone(),
        )),
        Arc::new(DeadAudit),
        Arc::new(commands::StoreIdempotency::new(
            stack.store.clone(),
            replies.clone(),
        )),
        guard::SERVICE,
    )
    .with_owners(Some(Arc::new(commands::SessionOwners::new(
        stack.store.clone(),
    ))));
    let guard = Arc::new(guard);
    let handler = Arc::new(CommandHandler::new(stack.state.clone(), replies));
    let core = commands::serve_core(
        guard,
        handler,
        stack.bus.clone(),
        "harness-cmd-broken-audit",
    );
    let refused = stack
        .bus
        .request_command::<_, Value, _>(
            &subject("message", session_id),
            &EventEnvelope::new("command-tests", json!({"content": "pwned-audit"})),
            &minter,
        )
        .await;
    assert!(
        refused.is_err(),
        "an unauditable allow is withdrawn: {refused:?}"
    );
    let history = stack.store.list_events(session_id).await?;
    assert!(
        !history
            .iter()
            .any(|event| event.data.payload_json()["content"] == "pwned-audit"),
        "the handler never ran with a failing audit sink"
    );
    core.abort();
    Ok(())
}
