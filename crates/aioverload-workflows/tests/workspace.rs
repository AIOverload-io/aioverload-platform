//! The ADR-0026 round-3 proofs: the agent step's workspace hand-off and
//! the derived run stops — against the real service binary, real
//! Postgres+DBOS, real NATS and real IAM, with the launcher double and the
//! launcher read stub behind the production-real guard and journals.
//!
//! - **the workspace chain**: the agent step's `workspace` templates
//!   resolve with the prompt's rules and ride the run-create command; the
//!   terminal reconciliation reads the change-set artifact off the run
//!   record and surfaces `change_set_key` in the step output — never the
//!   bytes — and a downstream step templates it.
//! - **cancel**: cancelling an execution publishes
//!   `launcher.v0.run.<run_id>.cmd.stop` for every agent step of the
//!   pinned definition, recursively — parallel branches derive their
//!   child-execution ids — with the deterministic stop envelope id.
//! - **terminal failure**: an agent step whose attempts are exhausted
//!   with its run still non-terminal stops that run before the failure is
//!   recorded — exactly once.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

use aioverload_events::events::EventEnvelope;

/// A definition from JSON.
fn def(value: Value) -> aioverload_workflows::definition::WorkflowDefinition {
    serde_json::from_value(value).expect("the definition parses")
}

/// The stop envelopes one subscription collected, as (run id, envelope id)
/// pairs — the payload is always the empty stop command.
async fn collect_stops(
    mut subscription: async_nats::Subscriber,
    window: std::time::Duration,
) -> Vec<(Uuid, Uuid)> {
    let mut stops = Vec::new();
    let deadline = std::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, futures::StreamExt::next(&mut subscription)).await {
            Ok(Some(message)) => {
                let envelope: EventEnvelope<Value> =
                    serde_json::from_slice(&message.payload).expect("the stop envelope parses");
                assert_eq!(
                    envelope.payload,
                    json!({}),
                    "the stop payload is empty — the subject names the run"
                );
                let run_id: Uuid = message
                    .subject
                    .as_str()
                    .split('.')
                    .nth(3)
                    .expect("the run id segment")
                    .parse()
                    .expect("the run id is a uuid");
                stops.push((run_id, envelope.id));
            }
            _ => break,
        }
    }
    stops
}

/// The workspace chain: templated workspace in, `change_set_key` out.
#[tokio::test(flavor = "multi_thread")]
async fn the_agent_step_carries_the_workspace_and_surfaces_the_change_set_key() -> TestResult {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    // the run record the reconciliation reads carries the change-set
    // artifact — the launcher's collect-before-finish ordering makes the
    // pair atomic, so a succeeded record always has it
    let stub = LauncherReadStub::spawn_with_run(
        None,
        json!({
            "status": "succeeded",
            "exit_code": 0,
            "artifacts": [
                { "kind": "output-log", "uri": "launcher/runs/r/output-log-a.jsonl" },
                { "kind": "change-set", "uri": "launcher/runs/r/change-set-b.json" },
            ],
        }),
    )
    .await?;
    let service = ServiceProc::spawn_with_launcher(&stack, &service_token, &stub.base).await?;
    let admin = Api::new(&service.base, &stack.admin_token);

    publish_definition(
        &admin,
        &def(json!({
            "name": "factory", "version": 1,
            "steps": [
                { "id": "implement", "kind": "agent", "timeout_secs": 60,
                  "agent": { "harness": "ours", "prompt": "Implement ${input.title}",
                             "workspace": {
                                 "seed_key": "${input.seed_key}",
                                 "seed_sha256": "${input.seed_sha256}",
                                 "change_set_path": ".aioverload/changes.json"
                             } } },
                { "id": "publish", "kind": "action", "timeout_secs": 60,
                  "action": { "connector": "ledger", "operation": "charge",
                              "params": { "change_set_key": "${steps.implement.output.change_set_key}" } } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &admin,
        "factory",
        1,
        Some(&execution_id),
        json!({
            "title": "the story",
            "seed_key": "connectors/github/snapshots/abc.tar.gz",
            "seed_sha256": "abc123",
        }),
        None,
    )
    .await?;
    let view = wait_status(&admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed", "{view}");

    // the run-create command carried the resolved workspace
    let seid = aioverload_workflows::ids::step_execution_id(&execution_id, "implement");
    let payload = stack
        .launcher
        .run_payload(seid)
        .await?
        .expect("the run was created");
    assert_eq!(
        payload["workspace"],
        json!({
            "seed_key": "connectors/github/snapshots/abc.tar.gz",
            "seed_sha256": "abc123",
            "change_set_path": ".aioverload/changes.json",
        }),
        "the workspace templates resolved with the prompt's rules: {payload}"
    );

    // the step output surfaced the change-set key — the key, never the
    // bytes — and the downstream step's template resolved it
    let publish_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "publish");
    let effect = stack
        .connector
        .effect_payload(publish_seid)
        .await?
        .expect("the publish effect ran");
    assert_eq!(
        effect["action"]["params"]["change_set_key"],
        json!("launcher/runs/r/change-set-b.json"),
        "the change-set key flowed from the run record to the next step: {effect}"
    );
    println!("WORKSPACE CHAIN OK: {execution_id}");
    Ok(())
}

/// Cancelling an execution stops every derived agent run — recursively,
/// with the deterministic stop envelope id.
#[tokio::test(flavor = "multi_thread")]
async fn cancelling_an_execution_stops_its_agent_runs() -> TestResult {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn(&stack, &service_token).await?;
    let admin = Api::new(&service.base, &stack.admin_token);

    publish_definition(
        &admin,
        &def(json!({
            "name": "cancel-factory", "version": 1,
            "steps": [
                { "id": "implement", "kind": "agent", "timeout_secs": 60,
                  "agent": { "harness": "ours", "prompt": "Implement" } },
                { "id": "fan", "kind": "parallel", "parallel": { "branches": [
                    [ { "id": "par-agent", "kind": "agent", "timeout_secs": 60,
                        "agent": { "harness": "ours", "prompt": "Review" } } ]
                ] } },
                { "id": "hold", "kind": "wait", "timeout_secs": 3600,
                  "wait": { "type": "event", "topic": "never" } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &admin,
        "cancel-factory",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    // wait until the parallel child ran its agent step (the double
    // completes every run, so the execution parks on the wait step)
    let par_seid = aioverload_workflows::ids::step_execution_id(
        &format!("{execution_id}.par.fan.0"),
        "par-agent",
    );
    let mut attempt = 0;
    while stack.launcher.run_payload(par_seid).await?.is_none() {
        attempt += 1;
        if attempt > 100 {
            return Err("the parallel agent run never started".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    let subscription = stack
        .bus
        .client()
        .subscribe("launcher.v0.run.*.cmd.stop")
        .await?;
    admin
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    wait_status(&admin, &execution_id, "cancelled").await?;
    let stops = collect_stops(subscription, std::time::Duration::from_secs(3)).await;
    let implement_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "implement");
    let expected: std::collections::HashSet<(Uuid, Uuid)> = [
        (
            implement_seid,
            aioverload_workflows::ids::run_stop_command_id(implement_seid),
        ),
        (
            par_seid,
            aioverload_workflows::ids::run_stop_command_id(par_seid),
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(
        stops
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>(),
        expected,
        "one stop per derived run id — the parallel branch under its child execution id"
    );
    println!("CANCEL STOPS OK: {execution_id}");
    Ok(())
}

/// A terminally failed agent step stops its still-running run — exactly
/// once, before the failure is recorded.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminally_failed_agent_step_stops_its_run() -> TestResult {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn(&stack, &service_token).await?;
    let admin = Api::new(&service.base, &stack.admin_token);

    publish_definition(
        &admin,
        &def(json!({
            "name": "timeout-factory", "version": 1,
            "steps": [
                { "id": "implement", "kind": "agent", "timeout_secs": 2, "attempts": 1,
                  "agent": { "harness": "ours", "prompt": "Implement" } }
            ]
        })),
    )
    .await?;
    // the completion never arrives: the run stays non-terminal from the
    // step's point of view (the read face is a dead URL in this stack)
    stack.launcher.control.arm();
    let subscription = stack
        .bus
        .client()
        .subscribe("launcher.v0.run.*.cmd.stop")
        .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &admin,
        "timeout-factory",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    let view = wait_status(&admin, &execution_id, "failed").await?;
    assert_eq!(
        view["outcome"]["status"], "failed",
        "the step's timeout is a business-terminal failure: {view}"
    );
    let stops = collect_stops(subscription, std::time::Duration::from_secs(3)).await;
    let implement_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "implement");
    assert_eq!(
        stops,
        vec![(
            implement_seid,
            aioverload_workflows::ids::run_stop_command_id(implement_seid)
        )],
        "exactly one stop for the derived run id"
    );
    // cleanup: release the parked completion so the double's handler ends
    stack.launcher.control.release();
    println!("TERMINAL FAILURE STOP OK: {execution_id}");
    Ok(())
}
