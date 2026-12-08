//! The engine scenario matrix (ADR-0018 §3, §7): resumption, idempotence,
//! deadlines, causality, immutable versions and the authoritative store —
//! proven against the real service binary (killed and restarted), real
//! Postgres+DBOS, real NATS and real IAM. The terminal work (the connector
//! effect, the launcher run) is a double behind the real guard and journal,
//! clearly named; everything around it is production-real.

mod support;

use futures::StreamExt;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// A definition from JSON.
fn def(value: Value) -> aioverload_workflows::definition::WorkflowDefinition {
    serde_json::from_value(value).expect("the definition parses")
}

/// A single action step.
fn single_action(name: &str) -> Value {
    json!({
        "name": name, "version": 1,
        "steps": [
            { "id": "effect", "kind": "action", "timeout_secs": 60,
              "action": { "connector": "ledger", "operation": "charge", "params": { "amount": 42 } } }
        ]
    })
}

/// The boot + service + admin/alice wiring every scenario shares.
struct Wired {
    stack: Stack,
    service: ServiceProc,
    admin: Api,
    service_token: String,
}

async fn wire() -> TestResult<Wired> {
    let stack = boot().await?;
    let (service_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let service = ServiceProc::spawn(&stack, &service_token).await?;
    let admin = Api::new(&service.base, &stack.admin_token);
    Ok(Wired {
        stack,
        service,
        admin,
        service_token,
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn smoke_action_roundtrip() -> TestResult {
    let wired = wire().await?;
    publish_definition(&wired.admin, &def(single_action("smoke"))).await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "smoke",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    let view = wait_status(&wired.admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");
    let seid = aioverload_workflows::ids::step_execution_id(&execution_id, "effect");
    assert_eq!(wired.stack.connector.effect_runs(seid).await?, 1);
    println!("SMOKE OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_mid_step_resumes_without_reexecution() -> TestResult {
    let wired = wire().await?;
    publish_definition(&wired.admin, &def(single_action("kill-step"))).await?;
    let execution_id = Uuid::now_v7().to_string();
    let seid = aioverload_workflows::ids::step_execution_id(&execution_id, "effect");

    // park the effect handler mid-flight, then kill the service while the
    // step's outcome is unknown to the engine
    wired.stack.connector.control.arm();
    start_execution(
        &wired.admin,
        "kill-step",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    let mut attempt = 0;
    while wired.stack.connector.effect_runs(seid).await? == 0 {
        attempt += 1;
        if attempt > 100 {
            return Err("the effect never started".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let mut service = wired.service;
    service.kill().await;
    // the handler (in the surviving double) completes while the engine is down
    wired.stack.connector.control.release();
    let mut attempt = 0;
    while wired.stack.connector.effect_payload(seid).await?.is_none() {
        attempt += 1;
        if attempt > 100 {
            return Err("the effect never completed after the kill".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // restart: the engine recovers the PENDING workflow, the step re-runs,
    // re-publishes the SAME envelope id, and the double's journal replays it
    let service = ServiceProc::spawn(&wired.stack, &wired.service_token).await?;
    let admin = Api::new(&service.base, &wired.stack.admin_token);
    let view = wait_status(&admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");
    assert_eq!(
        wired.stack.connector.effect_runs(seid).await?,
        1,
        "the effect executed exactly once across the kill"
    );
    println!("KILL-MID-STEP OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_retry_is_deduplicated_by_the_journal() -> TestResult {
    let wired = wire().await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "flaky", "version": 1,
            "steps": [
                { "id": "flaky", "kind": "action", "timeout_secs": 2, "attempts": 3,
                  "action": { "connector": "ledger", "operation": "charge", "params": {} } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    let seid = aioverload_workflows::ids::step_execution_id(&execution_id, "flaky");

    // the handler parks; attempt 1 times out (2s); the engine retries into
    // the live reservation; the release lets the handler complete
    wired.stack.connector.control.arm();
    start_execution(
        &wired.admin,
        "flaky",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    let mut attempt = 0;
    while wired.stack.connector.effect_runs(seid).await? == 0 {
        attempt += 1;
        if attempt > 100 {
            return Err("the effect never started".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(3500)).await;
    wired.stack.connector.control.release();
    let view = wait_status(&wired.admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");
    assert_eq!(
        wired.stack.connector.effect_runs(seid).await?,
        1,
        "the retried step did not re-execute the effect"
    );
    assert_eq!(
        view["outcome"]["context"]["steps"]["flaky"]["attempt"], 2,
        "the engine retried the step once"
    );
    println!("RETRY-DEDUP OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn approval_denial_kill_then_one_effective_approval() -> TestResult {
    let wired = wire().await?;
    let (alice_token, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    let (mallory_token, mallory_id) = wired
        .stack
        .create_human("mallory", "mallory-password")
        .await?;
    let mallory = Api::new(&wired.service.base, &mallory_token);
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "approval-gate", "version": 1,
            "steps": [
                { "id": "gate", "kind": "approval", "timeout_secs": 300,
                  "approval": { "approver": alice_id, "prompt": "Approve the deploy" } },
                { "id": "deploy", "kind": "action",
                  "action": { "connector": "k8s", "operation": "deploy", "params": {} } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "approval-gate",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    // let the approval step reach its wait
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    // mallory is not the assigned approver: denied and audited
    let (status, _) = mallory
        .post_err(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate", "approved": true }),
        )
        .await?;
    assert_eq!(status, 403, "the unassigned principal is refused");
    let denials = wired
        .stack
        .audit_entries("workflows.approvals.decide", mallory_id)
        .await?;
    assert!(
        denials.iter().any(|entry| entry["kind"] == "deny"),
        "the denial is audited on iam's trail"
    );

    // kill the service mid-approval and restart it
    let mut service = wired.service;
    service.kill().await;
    let service = ServiceProc::spawn(&wired.stack, &wired.service_token).await?;
    let admin = Api::new(&service.base, &wired.stack.admin_token);
    let alice = Api::new(&service.base, &alice_token);
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

    // the assigned approver decides: allowed, audited, delivered — once
    let (_, receipt) = alice
        .post(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate", "approved": true, "comment": "ship it" }),
        )
        .await?;
    assert_eq!(receipt["decided_by"], alice_id.to_string());
    let view = wait_status(&admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");
    assert_eq!(
        view["outcome"]["context"]["steps"]["gate"]["status"],
        "approved"
    );
    let allows = wired
        .stack
        .audit_entries("workflows.approvals.decide", alice_id)
        .await?;
    assert!(allows.iter().any(|entry| entry["kind"] == "allow"));
    let (decided,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM approval_tasks WHERE execution_id = $1 AND status = 'decided'",
    )
    .bind(&execution_id)
    .fetch_one(&wired.stack.pool)
    .await?;
    assert_eq!(decided, 1, "exactly one effective approval");
    println!("APPROVAL OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn kill_mid_timer_resumes_at_the_original_wake_time() -> TestResult {
    let wired = wire().await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "timer-chain", "version": 1,
            "steps": [
                { "id": "mark-start", "kind": "action",
                  "action": { "connector": "ledger", "operation": "mark", "params": { "phase": "start" } } },
                { "id": "wait", "kind": "wait", "wait": { "type": "timer", "duration_secs": 15 } },
                { "id": "mark-end", "kind": "action",
                  "action": { "connector": "ledger", "operation": "mark", "params": { "phase": "end" } } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    let started = std::time::Instant::now();
    start_execution(
        &wired.admin,
        "timer-chain",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    let mark_start = aioverload_workflows::ids::step_execution_id(&execution_id, "mark-start");
    let mut attempt = 0;
    while wired.stack.connector.effect_runs(mark_start).await? == 0 {
        attempt += 1;
        if attempt > 100 {
            return Err("the marker never ran".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let mut service = wired.service;
    service.kill().await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    let service = ServiceProc::spawn(&wired.stack, &wired.service_token).await?;
    let admin = Api::new(&service.base, &wired.stack.admin_token);
    wait_status(&admin, &execution_id, "completed").await?;
    let elapsed = started.elapsed();
    assert_eq!(
        wired.stack.connector.effect_runs(mark_start).await?,
        1,
        "the completed step before the timer was not re-executed"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(19),
        "the timer resumed at its original wake time (took {elapsed:?})"
    );
    println!("KILL-MID-TIMER OK: {execution_id} elapsed={elapsed:?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn deadline_is_terminal_and_reaches_children() -> TestResult {
    let wired = wire().await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "nightly-watch", "version": 1, "deadline_secs": 5,
            "steps": [
                { "id": "watch", "kind": "parallel", "parallel": { "branches": [
                    [ { "id": "wait-alpha", "kind": "wait", "timeout_secs": 3600,
                        "wait": { "type": "event", "topic": "alpha" } } ],
                    [ { "id": "wait-beta", "kind": "wait", "timeout_secs": 3600,
                        "wait": { "type": "event", "topic": "beta" } } ]
                ] } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "nightly-watch",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    wait_status(&wired.admin, &execution_id, "cancelled").await?;
    // the children inherited the deadline and are cancelled too
    let mut attempt = 0;
    loop {
        let (_, detail) = wired
            .admin
            .get(&format!("/v0/executions/{execution_id}/steps"))
            .await?;
        let children = detail["children"].as_array().cloned().unwrap_or_default();
        if children.len() == 2 && children.iter().all(|child| child["status"] == "cancelled") {
            break;
        }
        attempt += 1;
        if attempt > 75 {
            return Err(
                format!("the children were not cancelled with the parent: {detail}").into(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    println!("DEADLINE OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn cancellation_reaches_parallel_children() -> TestResult {
    let wired = wire().await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "long-watch", "version": 1,
            "steps": [
                { "id": "watch", "kind": "parallel", "parallel": { "branches": [
                    [ { "id": "wait-alpha", "kind": "wait", "timeout_secs": 3600,
                        "wait": { "type": "event", "topic": "alpha" } } ],
                    [ { "id": "wait-beta", "kind": "wait", "timeout_secs": 3600,
                        "wait": { "type": "event", "topic": "beta" } } ]
                ] } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "long-watch",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    // wait until both branches run
    let mut attempt = 0;
    loop {
        let (_, detail) = wired
            .admin
            .get(&format!("/v0/executions/{execution_id}/steps"))
            .await?;
        let children = detail["children"].as_array().cloned().unwrap_or_default();
        if children.len() == 2 && children.iter().all(|child| child["status"] == "running") {
            break;
        }
        attempt += 1;
        if attempt > 75 {
            return Err("the parallel children never ran".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    wired
        .admin
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    wait_status(&wired.admin, &execution_id, "cancelled").await?;
    let mut attempt = 0;
    loop {
        let (_, detail) = wired
            .admin
            .get(&format!("/v0/executions/{execution_id}/steps"))
            .await?;
        let children = detail["children"].as_array().cloned().unwrap_or_default();
        if children.iter().all(|child| child["status"] == "cancelled") {
            break;
        }
        attempt += 1;
        if attempt > 75 {
            return Err("the children survived the cancellation".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    println!("CANCEL OK: {execution_id}");
    Ok(())
}

/// F6 — the cancellation terminal fact: an engine-cancelled execution
/// publishes `workflows.v0.execution.completed` with `status=cancelled`
/// under the deterministic `cancel_event_id` (the same subject and payload
/// shape as a natural completion), so a subscriber sees a terminal fact for
/// every cancelled execution.
#[tokio::test(flavor = "multi_thread")]
async fn cancellation_publishes_the_terminal_fact() -> TestResult {
    let wired = wire().await?;
    // the subscription precedes the cancel: the fact is core NATS,
    // fire-and-forget — exactly what a real subscriber sees
    let filter =
        aioverload_events::subject::SubjectFilter::new("workflows.v0.execution.completed")?;
    let mut facts = wired
        .stack
        .bus
        .subscribe::<aioverload_workflows::contracts::ExecutionCompleted>(&filter)
        .await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "fact-watch", "version": 1,
            "steps": [
                { "id": "wait-forever", "kind": "wait", "timeout_secs": 3600,
                  "wait": { "type": "event", "topic": "never" } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "fact-watch",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    wired
        .admin
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    wait_status(&wired.admin, &execution_id, "cancelled").await?;

    // the terminal fact arrives — bounded, so a lost publish fails honestly
    let fact = tokio::time::timeout(std::time::Duration::from_secs(10), facts.next())
        .await
        .map_err(|_| "the cancelled execution published no terminal fact")?
        .ok_or("the lifecycle subscription ended")?
        .map_err(|e| format!("the terminal fact did not parse: {e}"))?;
    assert_eq!(
        fact.envelope.id,
        aioverload_workflows::ids::cancel_event_id(&execution_id),
        "the cancel's terminal fact carries its deterministic id"
    );
    assert_eq!(fact.envelope.payload.execution_id, execution_id);
    assert_eq!(
        fact.envelope.payload.status,
        aioverload_workflows::contracts::OutcomeStatus::Cancelled,
        "the terminal fact's status is cancelled"
    );
    assert_eq!(fact.envelope.payload.error, None);

    // a re-driven cancel of the really-cancelled execution re-publishes the
    // SAME deterministic envelope: the engine's record still reads
    // `cancelled`, so the fact goes out again under the same id, which
    // subscribers deduplicate by
    wired
        .admin
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    let refact = tokio::time::timeout(std::time::Duration::from_secs(10), facts.next())
        .await
        .map_err(|_| "the re-driven cancel republished no terminal fact")?
        .ok_or("the lifecycle subscription ended")?
        .map_err(|e| format!("the republished terminal fact did not parse: {e}"))?;
    assert_eq!(
        refact.envelope.id,
        aioverload_workflows::ids::cancel_event_id(&execution_id),
        "the re-driven cancel republishes the SAME deterministic id"
    );
    assert_eq!(
        refact.envelope.payload.status,
        aioverload_workflows::contracts::OutcomeStatus::Cancelled,
        "the republished terminal fact's status is cancelled"
    );
    println!("CANCEL FACT OK: {execution_id}");
    Ok(())
}

/// B1 — a cancel after a natural completion publishes NO contradictory
/// terminal fact: the engine's `cancel_all` on an already-terminal
/// execution is a successful no-op, so the handler re-reads the engine's
/// record, sees `success` rather than `cancelled`, and publishes nothing;
/// the authoritative GET stays `completed`.
#[tokio::test(flavor = "multi_thread")]
async fn cancel_after_natural_completion_publishes_no_contradictory_fact() -> TestResult {
    let wired = wire().await?;
    // the subscription precedes every effect: the natural completion fact —
    // and any contradictory cancel fact — lands on this stream
    let filter =
        aioverload_events::subject::SubjectFilter::new("workflows.v0.execution.completed")?;
    let mut facts = wired
        .stack
        .bus
        .subscribe::<aioverload_workflows::contracts::ExecutionCompleted>(&filter)
        .await?;
    publish_definition(&wired.admin, &def(single_action("natural"))).await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "natural",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;

    // the natural terminal fact arrives first
    let fact = tokio::time::timeout(std::time::Duration::from_secs(30), facts.next())
        .await
        .map_err(|_| "the naturally completed execution published no terminal fact")?
        .ok_or("the lifecycle subscription ended")?
        .map_err(|e| format!("the terminal fact did not parse: {e}"))?;
    assert_eq!(fact.envelope.payload.execution_id, execution_id);
    assert_eq!(
        fact.envelope.payload.status,
        aioverload_workflows::contracts::OutcomeStatus::Completed,
        "the natural terminal fact's status is completed"
    );
    wait_status(&wired.admin, &execution_id, "completed").await?;

    // a cancel on the finished execution succeeds — the engine's no-op —
    // and the handler has awaited its (skipped) publish before answering,
    // so a bounded read after the response is a fair absence proof
    wired
        .admin
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    match tokio::time::timeout(std::time::Duration::from_secs(2), facts.next()).await {
        Err(_elapsed) => {}
        Ok(Some(Ok(_))) => {
            return Err(
                "a cancel after a natural completion published a contradictory terminal fact"
                    .into(),
            );
        }
        Ok(Some(Err(e))) => return Err(format!("the lifecycle subscription errored: {e}").into()),
        Ok(None) => return Err("the lifecycle subscription ended".into()),
    }
    // the authoritative read stays completed
    let view = wait_status(&wired.admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");
    println!("CANCEL-AFTER-COMPLETION OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn two_definition_versions_coexist() -> TestResult {
    let wired = wire().await?;
    let v1 = json!({
        "name": "incident-response", "version": 1,
        "steps": [
            { "id": "triage", "kind": "agent",
              "agent": { "harness": "ours", "prompt": "Triage the incident" } },
            { "id": "route", "kind": "condition", "condition": {
                "if": { "path": "input.severity", "equals": "high" },
                "then": [ { "id": "page-oncall", "kind": "action",
                            "action": { "connector": "pagerduty", "operation": "page", "params": { "marker": "v1" } } } ],
                "otherwise": [ { "id": "log-ticket", "kind": "action",
                                 "action": { "connector": "jira", "operation": "create-ticket", "params": { "marker": "v1" } } } ]
            } },
            { "id": "notify", "kind": "action",
              "action": { "connector": "slack", "operation": "post-message", "params": { "marker": "v1" } } }
        ]
    });
    let v2 = json!({
        "name": "incident-response", "version": 2,
        "steps": [
            { "id": "triage", "kind": "agent",
              "agent": { "harness": "ours", "prompt": "Triage the incident" } },
            { "id": "route", "kind": "condition", "condition": {
                "if": { "path": "input.severity", "equals": "high" },
                "then": [ { "id": "page-oncall", "kind": "action",
                            "action": { "connector": "pagerduty", "operation": "page", "params": { "marker": "v2" } } } ],
                "otherwise": [ { "id": "log-ticket", "kind": "action",
                                 "action": { "connector": "jira", "operation": "create-ticket", "params": { "marker": "v2" } } } ]
            } },
            { "id": "notify", "kind": "action",
              "action": { "connector": "slack", "operation": "post-message", "params": { "marker": "v2" } } },
            { "id": "postmortem", "kind": "action",
              "action": { "connector": "confluence", "operation": "create-page", "params": { "marker": "v2" } } }
        ]
    });
    publish_definition(&wired.admin, &def(v1)).await?;
    let exec_a = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "incident-response",
        1,
        Some(&exec_a),
        json!({ "severity": "high" }),
        None,
    )
    .await?;
    // let v1 get past its condition branch, then kill the service
    let page = aioverload_workflows::ids::step_execution_id(&exec_a, "page-oncall");
    let mut attempt = 0;
    while wired.stack.connector.effect_runs(page).await? == 0 {
        attempt += 1;
        if attempt > 100 {
            return Err("the v1 branch never ran".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let mut service = wired.service;
    service.kill().await;

    // restart, then publish v2 while v1's execution is still mid-flight
    let service = ServiceProc::spawn(&wired.stack, &wired.service_token).await?;
    let admin = Api::new(&service.base, &wired.stack.admin_token);
    publish_definition(&admin, &def(v2)).await?;
    wait_status(&admin, &exec_a, "completed").await?;
    let notify_a = wired
        .stack
        .connector
        .effect_payload(aioverload_workflows::ids::step_execution_id(
            &exec_a, "notify",
        ))
        .await?
        .expect("v1's notify ran");
    assert_eq!(
        notify_a["action"]["params"]["marker"], "v1",
        "the running execution resumed on v1 after v2 was published"
    );
    assert!(
        wired
            .stack
            .connector
            .effect_payload(aioverload_workflows::ids::step_execution_id(
                &exec_a,
                "postmortem"
            ))
            .await?
            .is_none(),
        "v1 has no postmortem step"
    );

    // a new start uses v2
    let exec_b = Uuid::now_v7().to_string();
    start_execution(
        &admin,
        "incident-response",
        2,
        Some(&exec_b),
        json!({ "severity": "high" }),
        None,
    )
    .await?;
    wait_status(&admin, &exec_b, "completed").await?;
    let notify_b = wired
        .stack
        .connector
        .effect_payload(aioverload_workflows::ids::step_execution_id(
            &exec_b, "notify",
        ))
        .await?
        .expect("v2's notify ran");
    assert_eq!(notify_b["action"]["params"]["marker"], "v2");
    assert!(
        wired
            .stack
            .connector
            .effect_payload(aioverload_workflows::ids::step_execution_id(
                &exec_b,
                "postmortem"
            ))
            .await?
            .is_some(),
        "v2's added step ran"
    );
    println!("VERSIONS OK: {exec_a} (v1), {exec_b} (v2)");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn parallel_subworkflow_and_the_agent_wire_contract() -> TestResult {
    let wired = wire().await?;
    let (_, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "rollout-plan", "version": 1,
            "steps": [
                { "id": "plan", "kind": "action",
                  "action": { "connector": "argocd", "operation": "plan", "params": {} } },
                { "id": "verify", "kind": "action",
                  "action": { "connector": "argocd", "operation": "verify", "params": {} } }
            ]
        })),
    )
    .await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "deploy-pipeline", "version": 1,
            "steps": [
                { "id": "build", "kind": "action",
                  "action": { "connector": "ci", "operation": "build", "params": {} } },
                { "id": "settle", "kind": "wait", "wait": { "type": "timer", "duration_secs": 2 } },
                { "id": "wait-ci", "kind": "wait", "timeout_secs": 30,
                  "wait": { "type": "event", "topic": "ci-finished" } },
                { "id": "review", "kind": "agent",
                  "agent": { "harness": "ours", "prompt": "Review the build" } },
                { "id": "rollout", "kind": "subworkflow",
                  "subworkflow": { "name": "rollout-plan", "version": 1, "input": { "ring": "canary" } } },
                { "id": "fanout", "kind": "parallel", "parallel": { "branches": [
                    [ { "id": "notify-slack", "kind": "action",
                        "action": { "connector": "slack", "operation": "post", "params": {} } } ],
                    [ { "id": "notify-email", "kind": "action",
                        "action": { "connector": "smtp", "operation": "send", "params": {} } } ]
                ] } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    let job_id = Uuid::now_v7();
    start_execution(
        &wired.admin,
        "deploy-pipeline",
        1,
        Some(&execution_id),
        json!({ "repo": "aioverload" }),
        Some(job_id),
    )
    .await?;
    // the external event the pipeline waits for
    wired
        .admin
        .post(
            &format!("/v0/executions/{execution_id}/signals"),
            &json!({ "topic": "ci-finished", "payload": { "ci": "green" } }),
        )
        .await?;
    let view = wait_status(&wired.admin, &execution_id, "completed").await?;
    assert_eq!(
        view["outcome"]["status"], "completed",
        "the execution failed: {}",
        view["outcome"]["error"]
    );

    // the agent step's wire contract: the launcher double recorded the
    // extended payload with the workflow references (the live launcher does
    // not accept these fields yet — a later integration lane adds them)
    let review_seid = aioverload_workflows::ids::step_execution_id(&execution_id, "review");
    let run_payload = wired
        .stack
        .launcher
        .run_payload(review_seid)
        .await?
        .expect("the agent step created a run");
    assert_eq!(run_payload["job_id"], job_id.to_string());
    assert_eq!(run_payload["workflow_execution_id"], execution_id);
    assert_eq!(run_payload["step_execution_id"], review_seid.to_string());
    assert_eq!(run_payload["harness"], "ours");

    // the tree, from the engine's authoritative store only
    let (_, detail) = wired
        .admin
        .get(&format!("/v0/executions/{execution_id}/steps"))
        .await?;
    let children = detail["children"].as_array().cloned().unwrap_or_default();
    assert_eq!(children.len(), 3, "one subworkflow + two parallel branches");
    let steps = detail["steps"].as_array().cloned().unwrap_or_default();
    let names: Vec<&str> = steps
        .iter()
        .filter_map(|step| step["name"].as_str())
        .collect();
    for expected in ["step:build", "DBOS.sleep", "DBOS.recv", "step:review"] {
        assert!(names.contains(&expected), "the journal holds `{expected}`");
    }
    let rollout_id = format!("{execution_id}.sub.rollout");
    assert!(
        children
            .iter()
            .any(|child| child["execution_id"] == rollout_id),
        "the subworkflow child is linked"
    );
    let _ = alice_id;
    println!("PIPELINE OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn external_event_timeout_is_terminal() -> TestResult {
    let wired = wire().await?;
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "event-timeout", "version": 1,
            "steps": [
                { "id": "wait-never", "kind": "wait", "timeout_secs": 2,
                  "wait": { "type": "event", "topic": "never-sent" } },
                { "id": "after", "kind": "action",
                  "action": { "connector": "ledger", "operation": "mark", "params": {} } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "event-timeout",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    let view = wait_status(&wired.admin, &execution_id, "timed_out").await?;
    assert_eq!(
        view["outcome"]["status"], "timed_out",
        "the wait timed out into an explicit terminal state"
    );
    let after = aioverload_workflows::ids::step_execution_id(&execution_id, "after");
    assert_eq!(
        wired.stack.connector.effect_runs(after).await?,
        0,
        "the steps after the timed-out wait never ran"
    );
    println!("EVENT-TIMEOUT OK: {execution_id}");
    Ok(())
}
