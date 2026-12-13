//! M3b workflows transactional outbox (ADR-0039 §4): `execution.started`
//! commits in the same transaction as the execution projection, the
//! interpreter's journaled `emit:outcome` step and the cancel path commit
//! `execution.completed` under deterministic ids, and two worker relays
//! deliver one broker-visible event per id on `WORKFLOWS_EVENTS`.

mod support;

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::outbox::{OutboxRelay, ensure_events_stream};
use aioverload_workflows::SERVICE;
use aioverload_workflows::commands::IamProofMinter;
use aioverload_workflows::contracts::StartExecutionRequest;
use aioverload_workflows::definition::WorkflowDefinition;
use aioverload_workflows::engine::{Engine, EngineConfig};
use aioverload_workflows::interpreter::InterpreterDeps;
use aioverload_workflows::ops::Ops;
use aioverload_workflows::outbox::started_event_id;
use aioverload_workflows::store::Store;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

#[tokio::test(flavor = "multi_thread")]
async fn workflows_outbox_commits_with_state_and_relays_once_across_two_workers() -> TestResult {
    let mut stack = boot().await?;
    stack.stop_relays().await;
    aioverload_workflows::store::migrate(&stack.pool).await?;
    let store = Store::new(stack.pool.clone(), Duration::from_secs(30));
    let (service_token, machine_id) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let deps = Arc::new(InterpreterDeps {
        bus: stack.bus.clone(),
        minter: Arc::new(IamProofMinter::new(&stack.iam_base, &service_token)?),
        launcher: aioverload_workflows::effects::LauncherReader::new(
            "http://127.0.0.1:1",
            &service_token,
        ),
        store: store.clone(),
    });
    let engine = Engine::boot(
        &EngineConfig {
            app_name: "workflows-outbox-test".into(),
            app_version: "v1".into(),
            database_url: stack.db_url.clone(),
            replica: Default::default(),
        },
        deps.clone(),
    )
    .await?;
    let ops = Ops::new(store.clone(), engine.clone(), deps);

    // 1. A held execution commits `execution.started` in the same tx as its
    // projection row; cancelling it commits `execution.completed` (cancel id).
    let held: WorkflowDefinition = serde_json::from_value(json!({
        "name": "outbox-held",
        "version": 1,
        "steps": [
            { "id": "gate", "kind": "approval", "timeout_secs": 300,
              "approval": { "approver": machine_id, "prompt": "Approve" } }
        ]
    }))?;
    ops.publish_definition(&held, machine_id).await?;
    let held_id = Uuid::now_v7();
    ops.start_execution(
        &StartExecutionRequest {
            name: "outbox-held".into(),
            version: 1,
            execution_id: Some(held_id.to_string()),
            input: json!({}),
            job_id: Some(held_id),
            correlation_id: None,
            causation_id: None,
            initiator_id: Some(machine_id),
        },
        machine_id,
    )
    .await?;
    let started_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM workflows_outbox WHERE id = $1 AND subject = 'workflows.v0.execution.started'",
    )
    .bind(started_event_id(&held_id.to_string()))
    .fetch_one(&stack.pool)
    .await?;
    assert_eq!(
        started_rows, 1,
        "execution.started committed in workflows_outbox"
    );

    ops.cancel_execution(&held_id.to_string()).await?;
    let cancel_id = aioverload_workflows::ids::cancel_event_id(&held_id.to_string());
    let cancel_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workflows_outbox WHERE id = $1")
            .bind(cancel_id)
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(
        cancel_rows, 1,
        "the cancel committed its deterministic completed event"
    );

    // 2. An empty workflow completes immediately: its journaled `emit:outcome`
    // step writes `completion_event_id` into workflows_outbox (never core NATS).
    let instant: WorkflowDefinition = serde_json::from_value(json!({
        "name": "outbox-instant",
        "version": 1,
        "steps": []
    }))?;
    ops.publish_definition(&instant, machine_id).await?;
    let instant_id = Uuid::now_v7();
    ops.start_execution(
        &StartExecutionRequest {
            name: "outbox-instant".into(),
            version: 1,
            execution_id: Some(instant_id.to_string()),
            input: json!({}),
            job_id: Some(instant_id),
            correlation_id: None,
            causation_id: None,
            initiator_id: Some(machine_id),
        },
        machine_id,
    )
    .await?;
    let completion_id = aioverload_workflows::ids::completion_event_id(&instant_id.to_string());
    let mut completed_rows = 0_i64;
    for _ in 0..60 {
        completed_rows = sqlx::query_scalar("SELECT count(*) FROM workflows_outbox WHERE id = $1")
            .bind(completion_id)
            .fetch_one(&stack.pool)
            .await?;
        if completed_rows == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        completed_rows, 1,
        "the interpreter's emit:outcome step committed the completion outbox row"
    );

    // 3. Two workers race the relay: one broker-visible event per id.
    ensure_events_stream(
        &stack.bus,
        "WORKFLOWS_EVENTS",
        &[
            "workflows.v0.execution.started",
            "workflows.v0.execution.completed",
        ],
    )
    .await?;
    let relay_a = OutboxRelay::new(store.clone(), stack.bus.clone(), "wf-worker-a");
    let relay_b = OutboxRelay::new(store.clone(), stack.bus.clone(), "wf-worker-b");
    let (a, b) = tokio::join!(relay_a.pump_once(), relay_b.pump_once());
    assert_eq!(
        a? + b?,
        4,
        "started + cancelled + started + completed = 4 rows"
    );
    let js = async_nats::jetstream::new(stack.bus.client().clone());
    let mut stream = js.get_stream("WORKFLOWS_EVENTS").await?;
    let count = stream.info().await?.state.messages;
    assert_eq!(count, 4, "one broker-visible event per deterministic id");
    let unpublished: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workflows_outbox WHERE published_at IS NULL")
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(unpublished, 0);
    let payloads: Vec<Value> =
        sqlx::query_scalar("SELECT envelope FROM workflows_outbox ORDER BY created_at")
            .fetch_all(&stack.pool)
            .await?;
    assert_eq!(payloads.len(), 4);
    assert!(payloads.iter().all(|p| p["source"] == SERVICE));

    engine.shutdown().await;
    Ok(())
}

/// A transient failure of the cancel path's outbox insert is surfaced as
/// `OpError::Transient` (never swallowed as `Ok`), writes no partial fact,
/// and a retry of the same cancel heals to exactly one `cancel_event_id`
/// row and one broker-visible `execution.completed` event.
#[tokio::test(flavor = "multi_thread")]
async fn cancel_outbox_failure_is_transient_and_retry_lands_one_fact() -> TestResult {
    use aioverload_workflows::ops::OpError;

    let mut stack = boot().await?;
    stack.stop_relays().await;
    aioverload_workflows::store::migrate(&stack.pool).await?;
    let store = Store::new(stack.pool.clone(), Duration::from_secs(30));
    let (service_token, machine_id) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let deps = Arc::new(InterpreterDeps {
        bus: stack.bus.clone(),
        minter: Arc::new(IamProofMinter::new(&stack.iam_base, &service_token)?),
        launcher: aioverload_workflows::effects::LauncherReader::new(
            "http://127.0.0.1:1",
            &service_token,
        ),
        store: store.clone(),
    });
    let engine = Engine::boot(
        &EngineConfig {
            app_name: "workflows-outbox-cancel-fault-test".into(),
            app_version: "v1".into(),
            database_url: stack.db_url.clone(),
            replica: Default::default(),
        },
        deps.clone(),
    )
    .await?;
    let ops = Ops::new(store.clone(), engine.clone(), deps);

    let held: WorkflowDefinition = serde_json::from_value(json!({
        "name": "outbox-cancel-fault",
        "version": 1,
        "steps": [
            { "id": "gate", "kind": "approval", "timeout_secs": 300,
              "approval": { "approver": machine_id, "prompt": "Approve" } }
        ]
    }))?;
    ops.publish_definition(&held, machine_id).await?;
    let held_id = Uuid::now_v7();
    ops.start_execution(
        &StartExecutionRequest {
            name: "outbox-cancel-fault".into(),
            version: 1,
            execution_id: Some(held_id.to_string()),
            input: json!({}),
            job_id: Some(held_id),
            correlation_id: None,
            causation_id: None,
            initiator_id: Some(machine_id),
        },
        machine_id,
    )
    .await?;

    sqlx::raw_sql(
        "CREATE TABLE test_cancel_faults (name text PRIMARY KEY);
         CREATE OR REPLACE FUNCTION inject_cancel_outbox_fault() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF NEW.subject = 'workflows.v0.execution.completed'
                AND EXISTS (SELECT 1 FROM test_cancel_faults WHERE name = 'fail_cancel_enqueue') THEN
                 RAISE EXCEPTION 'injected cancel outbox enqueue failure';
             END IF;
             RETURN NEW;
         END;
         $$;
         CREATE TRIGGER test_cancel_outbox_fault BEFORE INSERT ON workflows_outbox
             FOR EACH ROW EXECUTE FUNCTION inject_cancel_outbox_fault();
         INSERT INTO test_cancel_faults (name) VALUES ('fail_cancel_enqueue');",
    )
    .execute(&stack.pool)
    .await?;

    let failed = ops.cancel_execution(&held_id.to_string()).await;
    assert!(
        matches!(failed, Err(OpError::Transient(_))),
        "a failed cancel outbox enqueue must surface as Transient, got {failed:?}"
    );
    let cancel_id = aioverload_workflows::ids::cancel_event_id(&held_id.to_string());
    let rows_while_failing: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workflows_outbox WHERE id = $1")
            .bind(cancel_id)
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(
        rows_while_failing, 0,
        "the rejected insert committed no cancel outbox row"
    );

    sqlx::query("DELETE FROM test_cancel_faults WHERE name = 'fail_cancel_enqueue'")
        .execute(&stack.pool)
        .await?;
    ops.cancel_execution(&held_id.to_string()).await?;
    ops.cancel_execution(&held_id.to_string()).await?;
    let healed_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM workflows_outbox WHERE id = $1")
            .bind(cancel_id)
            .fetch_one(&stack.pool)
            .await?;
    assert_eq!(
        healed_rows, 1,
        "the retry and its re-drive land exactly one cancel_event_id row"
    );

    ensure_events_stream(
        &stack.bus,
        "WORKFLOWS_EVENTS",
        &[
            "workflows.v0.execution.started",
            "workflows.v0.execution.completed",
        ],
    )
    .await?;
    let relay = OutboxRelay::new(store.clone(), stack.bus.clone(), "wf-healer");
    assert_eq!(relay.pump_once().await?, 2, "started + cancelled relayed");
    let js = async_nats::jetstream::new(stack.bus.client().clone());
    let mut stream = js.get_stream("WORKFLOWS_EVENTS").await?;
    let info = stream.info().await?;
    let mut cancelled_events = Vec::new();
    for seq in info.state.first_sequence..=info.state.last_sequence {
        let raw = stream.get_raw_message(seq).await?;
        let envelope: aioverload_events::events::EventEnvelope<Value> =
            serde_json::from_slice(&raw.payload)?;
        if envelope.id == cancel_id {
            cancelled_events.push(envelope);
        }
    }
    assert_eq!(
        cancelled_events.len(),
        1,
        "exactly one broker-visible cancelled fact after retry"
    );
    assert_eq!(cancelled_events[0].payload["status"], "cancelled");
    assert_eq!(
        cancelled_events[0].payload["execution_id"],
        held_id.to_string()
    );

    engine.shutdown().await;
    Ok(())
}
