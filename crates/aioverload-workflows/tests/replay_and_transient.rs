//! Real-Postgres/DBOS/NATS reproductions for M2a review fixes B2 and B3:
//! canonical `jsonb`-ordered input hashing, logical equality fallback against
//! DBOS's pinned input for legacy noncanonical hashes, exact numeric replay
//! boundaries, and transient `engine.start` failures left reclaimable so the
//! same deterministic envelope heals after engine recovery.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_events::command::{CommandOutcome, CommandReply};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::Version;
use aioverload_iam::audit::AuditPublisher;
use aioverload_workflows::SERVICE;
use aioverload_workflows::canonical::{canonical_input_hash, logical_json_eq};
use aioverload_workflows::commands::{self, CommandHandler, IamProofMinter, ReplyPublisher};
use aioverload_workflows::contracts::StartExecutionRequest;
use aioverload_workflows::definition::WorkflowDefinition;
use aioverload_workflows::engine::{Engine, EngineConfig};
use aioverload_workflows::interpreter::InterpreterDeps;
use aioverload_workflows::ops::{OpError, Ops};
use aioverload_workflows::store::Store;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

fn hold_with_approval(name: &str, approver: Uuid) -> WorkflowDefinition {
    serde_json::from_value(json!({
        "name": name,
        "version": 1,
        "steps": [
            { "id": "gate", "kind": "approval", "timeout_secs": 300,
              "approval": { "approver": approver, "prompt": "Approve" } },
            { "id": "hold", "kind": "wait", "timeout_secs": 300,
              "wait": { "type": "event", "topic": "never" } }
        ]
    }))
    .expect("the definition parses")
}

struct InProcess {
    store: Store,
    ops: Arc<Ops>,
    guard: Arc<aioverload_events::command_guard::CommandGuard>,
    handler: Arc<CommandHandler>,
    engine: Engine,
}

async fn wire_in_process(
    stack: &Stack,
    service_token: &str,
    engine: Engine,
    lease: Duration,
    nak_delay: Duration,
) -> TestResult<InProcess> {
    aioverload_workflows::store::migrate(&stack.pool).await?;
    let store = Store::new(stack.pool.clone(), lease);
    let minter = Arc::new(IamProofMinter::new(&stack.iam_base, service_token)?);
    let deps = Arc::new(InterpreterDeps {
        bus: stack.bus.clone(),
        minter,
        launcher: aioverload_workflows::effects::LauncherReader::new(
            "http://127.0.0.1:1",
            service_token,
        ),
        store: Store::new(stack.pool.clone(), Duration::from_secs(30)),
    });
    let ops = Ops::new(store.clone(), engine.clone(), deps);
    let (schema, policies) = aioverload_workflows::guard::committed_cedar()?;
    let policy_store = Arc::new(aioverload_iam::policy::PolicyStore::new());
    policy_store.reload(&schema, &policies)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let replies = ReplyPublisher::new(stack.bus.clone(), SERVICE);
    let guard = Arc::new(
        commands::assemble_guard(
            aioverload_workflows::guard::TokenVerifier::from_public_key(&stack.public_key)?,
            aioverload_workflows::guard::IamDelegationSource::new(
                &stack.iam_base,
                Duration::from_secs(2),
                Duration::from_secs(5),
            )?,
            authorizer,
            Arc::new(AuditPublisher::new(stack.bus.clone(), SERVICE)),
            store.clone(),
            replies.clone(),
            SERVICE,
        )
        .with_nak_delay(nak_delay),
    );
    let handler = Arc::new(CommandHandler::new(ops.clone(), store.clone()));
    Ok(InProcess {
        store,
        ops,
        guard,
        handler,
        engine,
    })
}

async fn boot_engine(stack: &Stack, service_token: &str, version: &str) -> TestResult<Engine> {
    let minter = Arc::new(IamProofMinter::new(&stack.iam_base, service_token)?);
    let deps = Arc::new(InterpreterDeps {
        bus: stack.bus.clone(),
        minter,
        launcher: aioverload_workflows::effects::LauncherReader::new(
            "http://127.0.0.1:1",
            service_token,
        ),
        store: Store::new(stack.pool.clone(), Duration::from_secs(30)),
    });
    Engine::boot(
        &EngineConfig {
            app_name: "aioverload-workflows".into(),
            app_version: version.into(),
            database_url: stack.db_url.clone(),
            replica: Default::default(),
        },
        deps,
    )
    .await
}

async fn execution_count(stack: &Stack, execution_id: Uuid) -> TestResult<i64> {
    let (count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE execution_id = $1")
            .bind(execution_id.to_string())
            .fetch_one(&stack.pool)
            .await?;
    Ok(count)
}

async fn engine_count(stack: &Stack, execution_id: Uuid) -> TestResult<i64> {
    let (count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM dbos.workflow_status WHERE workflow_uuid = $1")
            .bind(execution_id.to_string())
            .fetch_one(&stack.pool)
            .await?;
    Ok(count)
}

#[tokio::test(flavor = "multi_thread")]
async fn inline_write_then_postgres_jsonb_read_replays_over_nats_without_conflict() -> TestResult {
    let stack = boot().await?;
    let (service_token, machine_id) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let engine = boot_engine(&stack, &service_token, "jsonb-v1").await?;
    let wired = wire_in_process(
        &stack,
        &service_token,
        engine.clone(),
        Duration::from_secs(30),
        Duration::from_millis(200),
    )
    .await?;
    let consumer_task = commands::serve_durable(
        wired.guard.clone(),
        wired.handler.clone(),
        stack.bus.clone(),
        commands::DEFAULT_STREAM,
        commands::DEFAULT_DURABLE,
    )
    .await?;
    let definition = hold_with_approval("jsonb-roundtrip", machine_id);
    wired
        .ops
        .publish_definition(&definition, machine_id)
        .await?;

    // Insertion order (`title`, `nested`, `count`, `big`, `items`) differs
    // from Postgres jsonb's (length, bytes) order (`big`, `count`, `items`,
    // `title`, `nested`), and `1e2` normalizes to `100.0` through serde_json.
    let inline_input: Value = serde_json::from_str(
        r#"{"title":"retry","nested":{"z":1,"aa":2,"a":3,"á":4},"count":1e2,"big":9007199254740993,"items":[1,2.5,"x"]}"#,
    )?;
    let execution_id = Uuid::now_v7();
    let started = wired
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "jsonb-roundtrip".into(),
                version: 1,
                execution_id: Some(execution_id.to_string()),
                input: inline_input.clone(),
                job_id: Some(execution_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: Some(machine_id),
            },
            machine_id,
        )
        .await?;
    assert!(!started.replayed);

    // A REAL Postgres jsonb write + read on the inline input.
    let from_jsonb: Value = sqlx::query_scalar("SELECT $1::jsonb")
        .bind(&inline_input)
        .fetch_one(&stack.pool)
        .await?;
    assert_ne!(
        serde_json::to_string(&from_jsonb)?,
        serde_json::to_string(&inline_input)?,
        "the jsonb round-trip really reordered keys / normalized notation"
    );
    assert!(logical_json_eq(&from_jsonb, &inline_input));

    let outcome = nats_command(
        &stack,
        &service_token,
        "execution",
        &execution_id.to_string(),
        "start",
        json!({
            "name": "jsonb-roundtrip",
            "version": 1,
            "execution_id": execution_id,
            "input": from_jsonb,
            "job_id": execution_id,
            "initiator_id": machine_id,
        }),
    )
    .await?;
    assert_eq!(outcome["Ok"]["replayed"], true, "{outcome}");
    assert_eq!(execution_count(&stack, execution_id).await?, 1);
    assert_eq!(engine_count(&stack, execution_id).await?, 1);

    // Reverse direction: a jsonb-read input written first, then an inline
    // insertion-ordered replay, also replays.
    let reverse_id = Uuid::now_v7();
    let first = wired
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "jsonb-roundtrip".into(),
                version: 1,
                execution_id: Some(reverse_id.to_string()),
                input: from_jsonb.clone(),
                job_id: Some(reverse_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: Some(machine_id),
            },
            machine_id,
        )
        .await?;
    assert!(!first.replayed);
    let outcome = nats_command(
        &stack,
        &service_token,
        "execution",
        &reverse_id.to_string(),
        "start",
        json!({
            "name": "jsonb-roundtrip",
            "version": 1,
            "execution_id": reverse_id,
            "input": inline_input,
            "job_id": reverse_id,
            "initiator_id": machine_id,
        }),
    )
    .await?;
    assert_eq!(outcome["Ok"]["replayed"], true, "{outcome}");
    assert_eq!(execution_count(&stack, reverse_id).await?, 1);

    consumer_task.abort();
    wired.engine.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn existing_old_hash_uses_dbos_pinned_input_and_genuine_difference_conflicts() -> TestResult {
    let stack = boot().await?;
    let (service_token, machine_id) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let engine = boot_engine(&stack, &service_token, "oldhash-v1").await?;
    let wired = wire_in_process(
        &stack,
        &service_token,
        engine.clone(),
        Duration::from_secs(30),
        Duration::from_millis(200),
    )
    .await?;
    let definition = hold_with_approval("old-hash", machine_id);
    wired
        .ops
        .publish_definition(&definition, machine_id)
        .await?;

    let input = json!({"a": 1, "nested": {"x": 2, "y": 3}, "big": 9_007_199_254_740_993_u64});
    let execution_id = Uuid::now_v7();
    wired
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "old-hash".into(),
                version: 1,
                execution_id: Some(execution_id.to_string()),
                input: input.clone(),
                job_id: Some(execution_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: Some(machine_id),
            },
            machine_id,
        )
        .await?;

    // Simulate a row written before canonical hashing whose stored hash
    // differs from the canonical hash (legacy insertion-order serialization).
    let legacy_hash = aioverload_events::command::payload_hash(
        br#"{"nested":{"y":3,"x":2},"big":9007199254740993,"a":1}"#,
    );
    assert_ne!(legacy_hash, canonical_input_hash(&input).expect("hash"));
    sqlx::query("UPDATE executions SET input_hash = $2 WHERE execution_id = $1")
        .bind(execution_id.to_string())
        .bind(&legacy_hash)
        .execute(&stack.pool)
        .await?;

    // The same logical input (even with another key order and 1.0 for 1)
    // replays through the DBOS pinned-input fallback.
    let equivalent =
        json!({"nested": {"y": 3.0, "x": 2}, "big": 9_007_199_254_740_993_u64, "a": 1.0});
    let replayed = wired
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "old-hash".into(),
                version: 1,
                execution_id: Some(execution_id.to_string()),
                input: equivalent,
                job_id: Some(execution_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: Some(machine_id),
            },
            machine_id,
        )
        .await?;
    assert!(replayed.replayed);
    let (stored_hash,): (String,) =
        sqlx::query_as("SELECT input_hash FROM executions WHERE execution_id = $1")
            .bind(execution_id.to_string())
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(stored_hash, legacy_hash, "the old row is never rewritten");

    // A genuine difference — including a >2^53 integer change — conflicts.
    let divergent = json!({"a": 1, "nested": {"x": 2, "y": 3}, "big": 9_007_199_254_740_992_u64});
    let conflict = wired
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "old-hash".into(),
                version: 1,
                execution_id: Some(execution_id.to_string()),
                input: divergent,
                job_id: Some(execution_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: Some(machine_id),
            },
            machine_id,
        )
        .await;
    assert!(
        matches!(conflict, Err(OpError::Conflict(ref msg)) if msg.contains("different content")),
        "a genuine >2^53 difference conflicts: {conflict:?}"
    );
    assert_eq!(execution_count(&stack, execution_id).await?, 1);
    assert_eq!(engine_count(&stack, execution_id).await?, 1);

    // Fail-safe: a claimed projection row with no authoritative DBOS input
    // cannot be adopted on a hash mismatch.
    let orphan_id = Uuid::now_v7();
    assert!(
        wired
            .store
            .insert_execution(&aioverload_workflows::store::ExecutionInsert {
                execution_id: orphan_id.to_string(),
                definition_name: "old-hash".into(),
                definition_version: 1,
                owner_id: machine_id,
                job_id: Some(orphan_id),
                correlation_id: Uuid::now_v7(),
                causation_id: Uuid::now_v7(),
                input_hash: "legacy-unknown".into(),
                initiator_id: Some(machine_id),
            })
            .await?
    );
    let orphan = wired
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "old-hash".into(),
                version: 1,
                execution_id: Some(orphan_id.to_string()),
                input: json!({"a": 1}),
                job_id: Some(orphan_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: Some(machine_id),
            },
            machine_id,
        )
        .await;
    assert!(
        matches!(orphan, Err(OpError::Conflict(ref msg)) if msg.contains("no authoritative engine input")),
        "an orphan row with no DBOS input fails safely: {orphan:?}"
    );
    assert_eq!(engine_count(&stack, orphan_id).await?, 0);

    wired.engine.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn numeric_boundary_replays_accept_equivalence_and_reject_collisions() -> TestResult {
    let stack = boot().await?;
    let (service_token, machine_id) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let engine = boot_engine(&stack, &service_token, "num-v1").await?;
    let wired = wire_in_process(
        &stack,
        &service_token,
        engine.clone(),
        Duration::from_secs(30),
        Duration::from_millis(200),
    )
    .await?;
    let definition = hold_with_approval("numbers", machine_id);
    wired
        .ops
        .publish_definition(&definition, machine_id)
        .await?;

    let cases: Vec<(&str, Value, Value, bool)> = vec![
        ("exp-int", json!({"n": 100}), json!({"n": 1e2}), true),
        ("exp-float", json!({"n": 1e2}), json!({"n": 100}), true),
        ("neg-zero", json!({"n": -0.0}), json!({"n": 0}), true),
        (
            "2pow53-exact",
            json!({"n": 9_007_199_254_740_992_u64}),
            json!({"n": 9_007_199_254_740_992.0}),
            true,
        ),
        (
            "2pow53-plus1-collision",
            json!({"n": 9_007_199_254_740_993_u64}),
            json!({"n": 9_007_199_254_740_992.0}),
            false,
        ),
        (
            "u64max-collision",
            json!({"n": u64::MAX}),
            json!({"n": 18_446_744_073_709_551_616.0}),
            false,
        ),
        (
            "i64min-max",
            json!({"n": i64::MIN}),
            json!({"n": i64::MAX}),
            false,
        ),
        (
            "nested-order",
            json!({"n": [1, {"a": 2, "b": 3}]}),
            json!({"n": [1.0, {"b": 3, "a": 2}]}),
            true,
        ),
        (
            "array-order",
            json!({"n": [1, 2]}),
            json!({"n": [2, 1]}),
            false,
        ),
    ];

    for (label, initial, replay, should_replay) in cases {
        let execution_id = Uuid::now_v7();
        wired
            .ops
            .start_execution(
                &StartExecutionRequest {
                    name: "numbers".into(),
                    version: 1,
                    execution_id: Some(execution_id.to_string()),
                    input: initial,
                    job_id: Some(execution_id),
                    correlation_id: None,
                    causation_id: None,
                    initiator_id: Some(machine_id),
                },
                machine_id,
            )
            .await?;
        // Force the fallback path even where canonical hashes would match.
        sqlx::query("UPDATE executions SET input_hash = 'legacy' WHERE execution_id = $1")
            .bind(execution_id.to_string())
            .execute(&stack.pool)
            .await?;
        let result = wired
            .ops
            .start_execution(
                &StartExecutionRequest {
                    name: "numbers".into(),
                    version: 1,
                    execution_id: Some(execution_id.to_string()),
                    input: replay,
                    job_id: Some(execution_id),
                    correlation_id: None,
                    causation_id: None,
                    initiator_id: Some(machine_id),
                },
                machine_id,
            )
            .await;
        if should_replay {
            assert!(
                matches!(result, Ok(ref started) if started.replayed),
                "{label} must replay: {result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(OpError::Conflict(_))),
                "{label} must conflict: {result:?}"
            );
        }
        assert_eq!(execution_count(&stack, execution_id).await?, 1, "{label}");
        assert_eq!(engine_count(&stack, execution_id).await?, 1, "{label}");
    }

    wired.engine.shutdown().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn transient_engine_start_failure_is_not_journaled_and_same_envelope_heals() -> TestResult {
    let stack = boot().await?;
    let (service_token, machine_id) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let healthy_engine = boot_engine(&stack, &service_token, "transient-v1").await?;
    let lease = Duration::from_millis(400);
    let nak_delay = Duration::from_millis(150);

    // Start with an unavailable executor: `Engine::disabled()` fails
    // `engine.start` transiently after the projection row is claimed.
    let unavailable =
        wire_in_process(&stack, &service_token, Engine::disabled(), lease, nak_delay).await?;
    let definition = hold_with_approval("transient-heal", machine_id);
    unavailable
        .ops
        .publish_definition(&definition, machine_id)
        .await?;

    let current_handler = Arc::new(Mutex::new(unavailable.handler.clone()));
    let first_attempt = Arc::new(tokio::sync::Notify::new());
    let attempt_finished = first_attempt.clone();
    let stream = commands::ensure_stream(&stack.bus, commands::DEFAULT_STREAM).await?;
    let consumer = commands::durable_consumer(&stream, commands::DEFAULT_DURABLE).await?;
    let guard = unavailable.guard.clone();
    let dispatch_handler = current_handler.clone();
    let consumer_task = tokio::spawn(async move {
        let _ = guard
            .serve_stream(
                &consumer,
                move |request: aioverload_events::command_guard::CommandRequest<Value>| {
                    let handler = dispatch_handler
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    let attempt_finished = attempt_finished.clone();
                    async move {
                        let result = handler.handle(request).await;
                        attempt_finished.notify_one();
                        result
                    }
                },
            )
            .await;
    });

    let execution_id = Uuid::now_v7();
    let command_id = Uuid::now_v7();
    let subject = aioverload_events::command::command_subject(
        "workflows",
        Version::V0,
        "execution",
        execution_id.to_string(),
        "start",
    )?;
    let mut envelope = EventEnvelope::new(
        "workitems-service",
        json!({
            "name": "transient-heal",
            "version": 1,
            "execution_id": execution_id,
            "input": {"title": "heal me"},
            "job_id": execution_id,
            "initiator_id": machine_id,
        }),
    );
    envelope.id = command_id;
    let payload_bytes = serde_json::to_vec(&envelope)?;
    let hash = aioverload_events::command::payload_hash(&payload_bytes);
    let minter = IamProofMinter::new(&stack.iam_base, &service_token)?;
    let proof = aioverload_events::command::ProofMinter::mint(&minter, &subject, &hash).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert("x-aioverload-publisher-proof", proof.as_str());
    headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
    stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, payload_bytes)
        .await?;

    // The transient failure leaves the reservation `pending` with NO final
    // outcome, no approval row and no DBOS workflow. Wait for the first
    // handler attempt itself: CommandGuard commits the `command_journal`
    // (`pending`) reservation before the handler runs, and the handler
    // claims the `executions` projection row later, so observing `pending`
    // alone races the projection insert.
    tokio::time::timeout(Duration::from_secs(10), first_attempt.notified())
        .await
        .map_err(|_| "the unavailable engine's start attempt did not finish")?;
    let (status, outcome): (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT status, outcome FROM command_journal WHERE command_id = $1")
            .bind(command_id)
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(status, "pending", "a transient failure never completes");
    assert!(outcome.is_none(), "no Final Err was recorded");
    assert_eq!(execution_count(&stack, execution_id).await?, 1);
    assert_eq!(engine_count(&stack, execution_id).await?, 0);
    let (approvals_before,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM approval_tasks WHERE execution_id = $1")
            .bind(execution_id.to_string())
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(approvals_before, 0, "approvals were not registered yet");

    // Engine recovery: swap in a healthy handler sharing the same store and
    // command_journal. The SAME JetStream message is NAK-redelivered and
    // reclaims the expired reservation with the SAME deterministic id.
    let recovered = wire_in_process(
        &stack,
        &service_token,
        healthy_engine.clone(),
        lease,
        nak_delay,
    )
    .await?;
    *current_handler.lock().unwrap_or_else(|p| p.into_inner()) = recovered.handler.clone();

    let mut healed: Option<CommandReply<Value>> = None;
    for _ in 0..120 {
        if let Some((status, Some(outcome))) = sqlx::query_as::<_, (String, Option<Vec<u8>>)>(
            "SELECT status, outcome FROM command_journal WHERE command_id = $1",
        )
        .bind(command_id)
        .fetch_optional(&stack.pool)
        .await?
        {
            assert_eq!(status, "completed");
            healed = Some(serde_json::from_slice(&outcome)?);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let healed = healed.expect("the same deterministic envelope healed after recovery");
    match healed.outcome {
        CommandOutcome::Ok(value) => {
            assert_eq!(value["execution_id"], execution_id.to_string());
            assert_eq!(
                value["replayed"], true,
                "the claimed row replays into the engine"
            );
        }
        CommandOutcome::Err(error) => panic!("the healed start failed: {error}"),
    }
    assert_eq!(execution_count(&stack, execution_id).await?, 1);
    assert_eq!(engine_count(&stack, execution_id).await?, 1);
    let (approvals_after,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM approval_tasks WHERE execution_id = $1")
            .bind(execution_id.to_string())
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(approvals_after, 1, "the approval task was registered once");
    let (journal_rows,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM command_journal WHERE command_id = $1")
            .bind(command_id)
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(journal_rows, 1);

    consumer_task.abort();
    recovered.engine.shutdown().await;
    Ok(())
}
