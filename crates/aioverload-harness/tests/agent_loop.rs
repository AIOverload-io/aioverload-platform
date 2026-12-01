//! Agent loop tests: drives the real loop with a scripted provider —
//! tool calls, permission denials, context truncation, stop, budget
//! exhaustion and provider failures — over a real Postgres (the session
//! store) and a real NATS (the session events), both through
//! testcontainers. No model call ever happens: the scripted provider
//! stands in, and real-provider behavior stays config-time.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::EventBus;
use aioverload_harness::agent_loop::{TurnContext, TurnLimits, TurnMessage, run_turn};
use aioverload_harness::permissions::ToolGate;
use aioverload_harness::providers::{
    ModelItem, ModelRegistry, ModelToolCall, ScriptedProvider, ScriptedStep, TokenUsage,
};
use aioverload_harness::session::{
    RolloutLog, SessionEvent, SessionEvents, SessionRecord, SessionStatus, SessionStore,
};
use aioverload_harness::tools::ToolRegistry;
use chrono::Utc;
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use testcontainers_modules::postgres::Postgres;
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
    _postgres: ContainerAsync<Postgres>,
    _nats: ContainerAsync<Nats>,
}

impl Drop for Loop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.rollout_dir);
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

/// Starts one real NATS (JetStream-capable, same module as the events
/// repo's tests).
async fn start_nats() -> TestResult<(ContainerAsync<Nats>, String)> {
    let container = Nats::default()
        .with_cmd(&NatsServerCmd::default().with_jetstream())
        .start()
        .await?;
    let port = container.get_host_port_ipv4(4222).await?;
    Ok((container, format!("nats://127.0.0.1:{port}")))
}

/// Assembles the full loop harness.
async fn assemble(
    provider_steps: Vec<ScriptedStep>,
) -> TestResult<(Loop, Arc<ScriptedProvider>, SessionRecord)> {
    let (postgres, db_url) = start_postgres().await?;
    let (nats, nats_url) = start_nats().await?;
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
    let events = Arc::new(SessionEvents::connected(store.clone(), bus, Some(rollout)));

    // the committed tool catalog and the committed Cedar baseline
    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    let mcp = Arc::new(aioverload_harness::tools::mcp::McpHost::empty());
    let registry = Arc::new(ToolRegistry::new(
        catalog,
        mcp,
        std::path::PathBuf::from("/tmp"),
        10,
    ));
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
            _postgres: postgres,
            _nats: nats,
        },
        provider,
        session,
    ))
}

/// One turn context over the assembled loop.
fn context(
    harness: &Loop,
    session: SessionRecord,
    provider: Arc<ScriptedProvider>,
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

/// A stopped turn exits honestly: the cancellation lands mid-stream and
/// the exit reason names it.
#[tokio::test]
async fn a_stop_request_lands_as_a_stopped_exit() -> TestResult<()> {
    let (harness, provider, session) = assemble(vec![
        ScriptedStep::reply(vec![
            ModelItem::ToolCall(ModelToolCall {
                id: "call_slow".into(),
                name: "echo".into(),
                arguments: serde_json::json!({"message": "slow"}),
            }),
            ModelItem::Done(TokenUsage::default()),
        ]),
        ScriptedStep::reply(vec![
            ModelItem::Text("never reached".into()),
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
    // stop the turn right after it starts
    let stopped = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        stopped.cancel();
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
