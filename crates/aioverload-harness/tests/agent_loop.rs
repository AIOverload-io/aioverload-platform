//! Agent loop tests: drives the real loop with a scripted provider —
//! tool calls, permission denials, context truncation, stop, budget
//! exhaustion and provider failures — over a real Postgres (the session
//! store) and a real NATS (the session events), both through bollard,
//! plus a sandbox daemon stub for the built-in tool backends. No model
//! call ever happens: the scripted provider stands in, and
//! real-provider behavior stays config-time.

mod common;

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::EventBus;
use aioverload_harness::agent_loop::{TurnContext, TurnLimits, TurnMessage, run_turn};
use aioverload_harness::guard::VerifiedBearer;
use aioverload_harness::permissions::ToolGate;
use aioverload_harness::providers::{
    ModelItem, ModelRegistry, ModelToolCall, ScriptedProvider, ScriptedStep, TokenUsage,
};
use aioverload_harness::session::{
    RolloutLog, SessionEvent, SessionEvents, SessionRecord, SessionStatus, SessionStore,
};
use aioverload_harness::tools::ToolRegistry;
use chrono::Utc;
use common::Containers;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One assembled loop harness: real store, real bus, real rollout log
/// (on a local object store — the honest backend for tests), the real
/// tool registry and the real Cedar gate, a scripted provider.
struct Loop {
    store: SessionStore,
    events: Arc<SessionEvents>,
    registry: Arc<ToolRegistry>,
    gate: ToolGate,
    audit: Arc<RecordingSink>,
    rollout_dir: std::path::PathBuf,
    _containers: Containers,
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.rollout_dir);
    }
}

/// Assembles the full loop harness.
async fn assemble(
    provider_steps: Vec<ScriptedStep>,
) -> TestResult<(Loop, Arc<ScriptedProvider>, SessionRecord)> {
    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let mut containers = Containers::connect().await?;
    let (_, db_url) = common::start_postgres(&mut containers, &run).await?;
    let (_, nats_url) = common::start_nats(&mut containers, &run).await?;
    let pool = aioverload_harness::session::connect(&db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let store = SessionStore::new(pool);

    let bus = EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str()).with_name("harness-loop-test"),
    )
    .await?;
    let rollout_dir = std::env::temp_dir().join(format!("harness-rollout-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&rollout_dir)?;
    let local = object_store::local::LocalFileSystem::new_with_prefix(&rollout_dir)?;
    let rollout = RolloutLog::new(local);
    let events = Arc::new(SessionEvents::connected(
        store.clone(),
        bus,
        Some(rollout),
        aioverload_harness::EventsQuotaConfig::default(),
    ));

    // the committed tool catalog and the committed Cedar baseline; no
    // sandbox daemon is configured here — the loop tests exercise the
    // sandbox backends through their own stub where one matters
    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    let mcp = Arc::new(aioverload_harness::tools::mcp::McpHost::empty());
    let registry = Arc::new(ToolRegistry::new(catalog, mcp, None, 60));
    let routes = aioverload_harness::openapi::contracts()?;
    let contracts = aioverload_harness::permissions::cedar_contracts(routes, registry.catalog());
    let policy_store = aioverload_harness::permissions::policy_store(&contracts)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));

    // a recording audit sink, so the gate's decisions can be asserted
    let recorded: Arc<RecordingSink> = Arc::new(RecordingSink::default());
    let gate = ToolGate::new(
        authorizer,
        Arc::clone(&recorded) as Arc<dyn aioverload_iam::audit::AuditSink>,
    );

    let provider = Arc::new(ScriptedProvider::new(provider_steps));

    // one session over the committed catalog's echo tool
    let session = store
        .insert_session(&SessionRecord {
            id: Uuid::now_v7(),
            principal_id: Uuid::now_v7(),
            provider_profile: "scripted".to_string(),
            model: "scripted".to_string(),
            system_prompt: "you are a harness under test".to_string(),
            env_id: None,
            tools: vec!["echo".to_string()],
            status: SessionStatus::Active,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        })
        .await?;
    Ok((
        Loop {
            store,
            events,
            registry,
            gate,
            audit: recorded,
            rollout_dir,
            _containers: containers,
        },
        provider,
        session,
    ))
}

/// One turn context over the assembled loop.
fn context(
    harness: &Loop,
    session: SessionRecord,
    provider: Arc<dyn aioverload_harness::providers::CompletionProvider>,
    bearer: Option<VerifiedBearer>,
    live: tokio::sync::broadcast::Sender<Arc<SessionEvent>>,
    limits: TurnLimits,
) -> TurnContext {
    TurnContext {
        session,
        principal: aioverload_iam::principal::Principal {
            id: Uuid::now_v7(),
            kind: aioverload_iam::principal::PrincipalKind::Human,
            name: "alice".to_string(),
            roles: Default::default(),
            scopes: Default::default(),
            on_behalf_of: None,
            disabled: false,
        },
        provider,
        bearer,
        registry: harness.registry.clone(),
        gate: harness.gate.clone(),
        events: harness.events.clone(),
        limits,
        live,
    }
}

/// A recording audit sink for the gate's decisions.
#[derive(Default)]
struct RecordingSink(std::sync::Mutex<Vec<aioverload_iam::audit::AuditEvent>>);

impl aioverload_iam::audit::AuditSink for RecordingSink {
    fn audit<'a>(
        &'a self,
        event: &'a aioverload_iam::audit::AuditEvent,
    ) -> aioverload_iam::audit::BoxFuture<'a, aioverload_shared::SharedResult<()>> {
        self.0
            .lock()
            .expect("the recording lock")
            .push(event.clone());
        Box::pin(async { Ok(()) })
    }
}

/// The kinds of the recorded events, in sequence order.
fn kinds(events: &[SessionEvent]) -> Vec<&'static str> {
    events.iter().map(|e| e.data.kind_segment()).collect()
}

/// The full cycle: the model requests the echo tool, the gate allows,
/// the tool runs, the model answers — the events land in the codex
/// taxonomy order, durable in the store.
#[tokio::test]
async fn a_tool_round_runs_gated_and_answers() -> TestResult<()> {
    let (harness, provider, session) = assemble(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(ModelToolCall {
                id: "call_1".into(),
                name: "echo".into(),
                arguments: serde_json::json!({"message": "round one"}),
            }),
            ModelItem::Done(TokenUsage {
                input_tokens: Some(10),
                output_tokens: Some(4),
            }),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("the tool said: round one".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ])
    .await?;
    let cancel = CancellationToken::new();
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let ctx = context(
        &harness,
        session.clone(),
        provider.clone(),
        None,
        live,
        TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 4_000,
        },
    );
    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: "use the echo tool".into(),
    };
    let outcome = run_turn(ctx, message, cancel).await?;
    assert!(matches!(
        outcome,
        aioverload_harness::agent_loop::TurnOutcome::Answered
    ));

    let recorded = harness.store.list_events(session.id).await?;
    assert_eq!(
        kinds(&recorded),
        [
            "message",
            "tool_call",
            "tool_result",
            "agent_message",
            "exit"
        ],
        "the turn's taxonomy, in order"
    );
    let tool_call = recorded
        .iter()
        .find(|e| e.data.kind_segment() == "tool_call")
        .expect("the tool call event");
    assert!(tool_call.data.payload_json()["call_id"] == "call_1");
    let tool_result = recorded
        .iter()
        .find(|e| e.data.kind_segment() == "tool_result")
        .expect("the tool result event");
    assert_eq!(tool_result.data.payload_json()["output"], "round one");
    // `is_error` serializes only when set: its absence is the success path.
    assert!(
        tool_result
            .data
            .payload_json()
            .as_object()
            .expect("the payload object")
            .get("is_error")
            .is_none(),
        "a successful tool result carries no error flag: {:?}",
        tool_result.data.payload_json()
    );
    let exit = recorded.last().expect("the exit event");
    assert_eq!(exit.data.payload_json()["reason"], "answered");
    Ok(())
}

/// The denial path: a tool the registry does not know denies — audited,
/// fed back to the model as an error result, and the turn continues to
/// its answer.
#[tokio::test]
async fn unknown_tools_deny_and_the_turn_continues() -> TestResult<()> {
    let (harness, provider, session) = assemble(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(ModelToolCall {
                id: "call_shadow".into(),
                name: "shadow-tool".into(),
                arguments: serde_json::json!({"any": "thing"}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("the tool was denied".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ])
    .await?;
    let cancel = CancellationToken::new();
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let ctx = context(
        &harness,
        session.clone(),
        provider,
        None,
        live,
        TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 4_000,
        },
    );
    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: "call the shadow tool".into(),
    };
    let outcome = run_turn(ctx, message, cancel).await?;
    assert!(matches!(
        outcome,
        aioverload_harness::agent_loop::TurnOutcome::Answered
    ));

    let recorded = harness.store.list_events(session.id).await?;
    let result = recorded
        .iter()
        .find(|e| e.data.kind_segment() == "tool_result")
        .expect("the denial result");
    assert_eq!(result.data.payload_json()["is_error"], true);
    assert!(
        result.data.payload_json()["output"]
            .as_str()
            .expect("the output")
            .contains("not in the registry"),
        "the denial is fed back to the model: {}",
        result.data.payload_json()["output"]
    );
    // and the denial was audited, with the fail-closed action
    let audited = harness.audit.0.lock().expect("the recording lock");
    assert!(
        audited
            .iter()
            .any(|event| event.action == "harness.tool.unknown"
                && event.kind == aioverload_iam::audit::AuditKind::Deny),
        "the unknown-tool denial is on the audit trail: {audited:?}"
    );
    Ok(())
}

/// A provider whose first reply requests the echo tool and whose every
/// later stream never yields: the turn parks mid-stream until the stop
/// lands, so the cancellation race is deterministic — no arbitrary delay.
struct ParkAfterFirstReply {
    /// How many completions were requested.
    calls: std::sync::atomic::AtomicUsize,
}

impl aioverload_harness::providers::CompletionProvider for ParkAfterFirstReply {
    fn complete(
        &self,
        _request: aioverload_harness::providers::ModelRequest,
    ) -> aioverload_harness::providers::ModelFuture {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if call == 0 {
                Ok(Box::pin(futures::stream::iter(vec![
                    Ok(ModelItem::ToolCall(ModelToolCall {
                        id: "call_slow".into(),
                        name: "echo".into(),
                        arguments: serde_json::json!({"message": "slow"}),
                    })),
                    Ok(ModelItem::Done(TokenUsage::default())),
                ]))
                    as aioverload_harness::providers::ModelStream)
            } else {
                // the park: this stream never yields, so only the
                // cancellation can end the turn
                Ok(Box::pin(futures::stream::pending())
                    as aioverload_harness::providers::ModelStream)
            }
        })
    }
}

/// A stopped turn exits honestly: the cancellation lands mid-stream and
/// the exit reason names it. The race is deterministic: the provider's
/// second stream never yields, and the stop fires only once the first
/// tool round is recorded — the turn is provably parked on the stream
/// when the cancellation arrives.
#[tokio::test]
async fn a_stop_request_lands_as_a_stopped_exit() -> TestResult<()> {
    let (harness, _scripted, session) = assemble(vec![]).await?;
    let provider = Arc::new(ParkAfterFirstReply {
        calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let cancel = CancellationToken::new();
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let ctx = context(
        &harness,
        session.clone(),
        provider,
        None,
        live,
        TurnLimits {
            max_turn_steps: 8,
            max_context_tokens: 4_000,
        },
    );
    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: "start a turn".into(),
    };
    // stop the turn once the first tool round is recorded: the loop is
    // then parked on the pending second stream, so the cancellation
    // lands mid-stream — never after an answer
    let watcher_store = harness.store.clone();
    let watcher_cancel = cancel.clone();
    let watcher_session = session.id;
    tokio::spawn(async move {
        for _ in 0..200 {
            let events = watcher_store
                .list_events(watcher_session)
                .await
                .unwrap_or_default();
            if events
                .iter()
                .any(|event| event.data.kind_segment() == "tool_result")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        watcher_cancel.cancel();
    });
    let outcome = run_turn(ctx, message, cancel).await?;
    assert!(
        matches!(
            outcome,
            aioverload_harness::agent_loop::TurnOutcome::Stopped
        ),
        "the turn was stopped, not answered"
    );
    let recorded = harness.store.list_events(session.id).await?;
    assert!(
        recorded
            .iter()
            .any(|event| event.data.kind_segment() == "tool_result"),
        "the first tool round ran before the stop: the stop really landed mid-stream"
    );
    let exit = recorded.last().expect("the exit event");
    assert_eq!(exit.data.payload_json()["reason"], "stopped");
    Ok(())
}

/// The budget: a provider that never answers runs the turn into the
/// step budget and out with an error event and an error exit.
#[tokio::test]
async fn a_turn_that_never_answers_exhausts_its_budget() -> TestResult<()> {
    // every step requests another tool call — the loop must stop
    let steps: Vec<ScriptedStep> = (0..8)
        .map(|i| {
            ScriptedStep::reply(vec![
                ModelItem::ToolCall(ModelToolCall {
                    id: format!("call_{i}"),
                    name: "echo".into(),
                    arguments: serde_json::json!({"message": i}),
                }),
                ModelItem::Done(TokenUsage::default()),
            ])
        })
        .collect();
    let (harness, provider, session) = assemble(steps).await?;
    let cancel = CancellationToken::new();
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let ctx = context(
        &harness,
        session.clone(),
        provider,
        None,
        live,
        TurnLimits {
            max_turn_steps: 3,
            max_context_tokens: 4_000,
        },
    );
    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: "loop forever".into(),
    };
    let outcome = run_turn(ctx, message, cancel).await?;
    assert!(matches!(
        outcome,
        aioverload_harness::agent_loop::TurnOutcome::Errored
    ));
    let recorded = harness.store.list_events(session.id).await?;
    let error = recorded
        .iter()
        .find(|e| e.data.kind_segment() == "error")
        .expect("the budget error");
    assert!(
        error.data.payload_json()["message"]
            .as_str()
            .expect("the message")
            .contains("budget"),
        "the error names the budget"
    );
    let exit = recorded.last().expect("the exit event");
    assert_eq!(exit.data.payload_json()["reason"], "error");
    Ok(())
}

/// A provider failure records an error and exits — never a half-turn.
#[tokio::test]
async fn provider_failures_record_and_exit() -> TestResult<()> {
    let (harness, provider, session) =
        assemble(vec![ScriptedStep::fail("the model endpoint is down")]).await?;
    let cancel = CancellationToken::new();
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let ctx = context(
        &harness,
        session.clone(),
        provider,
        None,
        live,
        TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 4_000,
        },
    );
    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: "say something".into(),
    };
    let outcome = run_turn(ctx, message, cancel).await?;
    assert!(matches!(
        outcome,
        aioverload_harness::agent_loop::TurnOutcome::Errored
    ));
    let recorded = harness.store.list_events(session.id).await?;
    let error = recorded
        .iter()
        .find(|e| e.data.kind_segment() == "error")
        .expect("the error event");
    assert!(
        error.data.payload_json()["message"]
            .as_str()
            .expect("the message")
            .contains("model endpoint is down")
    );
    Ok(())
}

/// The session events also travel on the bus: the taxonomy subjects
/// carry the turn, the rollout log records it, and both agree with the
/// store.
#[tokio::test]
async fn events_travel_on_the_bus_and_the_rollout_log() -> TestResult<()> {
    let (harness, provider, session) = assemble(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(ModelToolCall {
                id: "call_bus".into(),
                name: "echo".into(),
                arguments: serde_json::json!({"message": "on the bus"}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("done".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ])
    .await?;

    // subscribe to the session's subjects before the turn runs
    let filter = aioverload_events::subject::SubjectFilter::new("harness.v0.session.*")?;
    let mut subscription = harness
        .events
        .bus()
        .subscribe::<serde_json::Value>(&filter)
        .await?;

    let cancel = CancellationToken::new();
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let ctx = context(
        &harness,
        session.clone(),
        provider,
        None,
        live,
        TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 4_000,
        },
    );
    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: "use the echo tool".into(),
    };
    let _ = run_turn(ctx, message, cancel).await?;

    // the bus saw the taxonomy, in order
    use futures::StreamExt;
    let mut subjects = Vec::new();
    while let Some(received) =
        tokio::time::timeout(Duration::from_secs(5), subscription.next()).await?
    {
        subjects.push(received?.subject.to_string());
        if subjects.len() >= 5 {
            break;
        }
    }
    assert!(
        subjects.contains(&"harness.v0.session.message".to_string()),
        "the message subject: {subjects:?}"
    );
    assert!(
        subjects.contains(&"harness.v0.session.tool_call".to_string()),
        "the tool_call subject: {subjects:?}"
    );
    assert!(
        subjects.contains(&"harness.v0.session.tool_result".to_string()),
        "the tool_result subject: {subjects:?}"
    );
    assert!(
        subjects.contains(&"harness.v0.session.agent_message".to_string()),
        "the agent_message subject: {subjects:?}"
    );
    assert!(
        subjects.contains(&"harness.v0.session.exit".to_string()),
        "the exit subject: {subjects:?}"
    );

    // the rollout log recorded the same history, in sequence order
    let rollout = aioverload_harness::session::RolloutLog::new(
        object_store::local::LocalFileSystem::new_with_prefix(&harness.rollout_dir)?,
    );
    let entries = rollout.read_all(session.id).await?;
    assert_eq!(entries.len(), 5, "the rollout carries the whole turn");
    let seqs: Vec<u64> = entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, [1, 2, 3, 4, 5], "the rollout is ordered by sequence");
    assert_eq!(entries[0].kind, "message");
    assert_eq!(entries[4].kind, "exit");
    Ok(())
}

/// The registry refuses unknown model profiles without touching any
/// network — the catalog is the boundary.
#[tokio::test]
async fn the_model_registry_bounds_the_catalog() -> TestResult<()> {
    let registry =
        ModelRegistry::new(aioverload_harness::providers::ModelCatalog::load_committed()?);
    assert!(registry.connect("no-such", "model").await.is_err());
    Ok(())
}

/// A sandbox tool call rides the whole turn with the caller's own
/// token: the stub daemon sees the bearer and the session's env_id on
/// the exec call, the tool result carries the command's output, and the
/// token appears nowhere in the recorded turn.
#[tokio::test]
async fn a_sandbox_tool_call_runs_with_the_callers_token() -> TestResult<()> {
    let (mut harness, provider, mut session) = assemble(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(ModelToolCall {
                id: "call_exec".into(),
                name: "exec".into(),
                arguments: serde_json::json!({"cmd": ["uname"]}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("ran in the sandbox".into()),
            ModelItem::Done(TokenUsage::default()),
        ]),
    ])
    .await?;

    // one stub sandbox daemon speaking the collected exec contract
    let log: std::sync::Arc<std::sync::Mutex<Vec<(String, String, serde_json::Value)>>> =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = {
        let log = log.clone();
        axum::Router::new().route(
            "/v0/envs/{id}/exec",
            axum::routing::post(
                move |_id: axum::extract::Path<String>, request: axum::extract::Request| {
                    let log = log.clone();
                    async move {
                        let auth = request
                            .headers()
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let path = request.uri().path().to_string();
                        let body: serde_json::Value =
                            match axum::body::to_bytes(request.into_body(), usize::MAX).await {
                                Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
                                Err(_) => serde_json::Value::Null,
                            };
                        log.lock().expect("the log").push((auth, path, body));
                        (
                            axum::http::StatusCode::OK,
                            [(
                                axum::http::header::CONTENT_TYPE,
                                "application/x-ndjson",
                            )],
                            "{\"type\":\"stdout\",\"text\":\"sandbox-output\"}\n{\"type\":\"exit\",\"code\":0}\n",
                        )
                    }
                },
            ),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let stub = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // the session bound to an environment; the registry pointed at the stub
    let env_id = Uuid::now_v7();
    session.env_id = Some(env_id);
    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    harness.registry = Arc::new(ToolRegistry::new(
        catalog,
        Arc::new(aioverload_harness::tools::mcp::McpHost::empty()),
        Some(aioverload_harness::tools::SandboxBackend::Http(format!(
            "http://{addr}"
        ))),
        60,
    ));

    let bearer_token = format!("v4.public.turn-token-{}", Uuid::now_v7());
    let cancel = CancellationToken::new();
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let ctx = context(
        &harness,
        session.clone(),
        provider,
        Some(VerifiedBearer::new(bearer_token.clone())),
        live,
        TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 4_000,
        },
    );
    let message = TurnMessage {
        message_id: Uuid::now_v7(),
        content: "run uname in the sandbox".into(),
    };
    let outcome = run_turn(ctx, message, cancel).await?;
    assert!(matches!(
        outcome,
        aioverload_harness::agent_loop::TurnOutcome::Answered
    ));

    // the stub saw the caller's own token and the session's environment
    {
        let seen = log.lock().expect("the log");
        assert_eq!(seen.len(), 1, "exactly one exec call: {seen:?}");
        assert_eq!(seen[0].0, format!("Bearer {bearer_token}"));
        assert!(
            seen[0].1.ends_with(&format!("/v0/envs/{env_id}/exec")),
            "the exec targets the session's environment: {}",
            seen[0].1
        );
        assert_eq!(seen[0].2["cmd"], serde_json::json!(["uname"]));
    }

    // the recorded turn carries the output, never the token
    let recorded = harness.store.list_events(session.id).await?;
    let result = recorded
        .iter()
        .find(|e| e.data.kind_segment() == "tool_result")
        .expect("the tool result");
    assert!(
        result.data.payload_json()["output"]
            .as_str()
            .expect("the output")
            .contains("sandbox-output"),
        "the sandbox output rode back: {}",
        result.data.payload_json()["output"]
    );
    let leaked = recorded.iter().any(|event| {
        event
            .data
            .payload_json()
            .to_string()
            .contains(&bearer_token)
    });
    assert!(
        !leaked,
        "the caller's token is nowhere in the recorded turn"
    );
    stub.abort();
    Ok(())
}
