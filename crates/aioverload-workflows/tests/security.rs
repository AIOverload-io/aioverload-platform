//! The security and replay cases from the independent review: forged
//! approval signals are rejected on both faces (B1), each assigned approver
//! decides only their own step (B2), the start replay heals the approval
//! registration and concurrent starts arbitrate (S2), and an approval replay
//! re-sends without duplicating (S1).

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// A definition from JSON.
fn def(value: Value) -> aioverload_workflows::definition::WorkflowDefinition {
    serde_json::from_value(value).expect("the definition parses")
}

/// The boot + service + admin wiring every case shares.
struct Wired {
    stack: Stack,
    service: ServiceProc,
    admin: Api,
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
    })
}

/// A one-approval definition assigned to `approver`.
fn approval_gate(name: &str, approver: Uuid) -> Value {
    json!({
        "name": name, "version": 1,
        "steps": [
            { "id": "gate", "kind": "approval", "timeout_secs": 300,
              "approval": { "approver": approver, "prompt": "Approve" } },
            { "id": "deploy", "kind": "action",
              "action": { "connector": "k8s", "operation": "deploy", "params": {} } }
        ]
    })
}

/// A single action step.
fn single_action(name: &str) -> Value {
    json!({
        "name": name, "version": 1,
        "steps": [
            { "id": "effect", "kind": "action", "timeout_secs": 60,
              "action": { "connector": "ledger", "operation": "charge", "params": {} } }
        ]
    })
}

/// How many approval tasks of an execution are still pending.
async fn pending_approvals(stack: &Stack, execution_id: &str) -> TestResult<i64> {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM approval_tasks WHERE execution_id = $1 AND status = 'pending'",
    )
    .bind(execution_id)
    .fetch_one(&stack.pool)
    .await?;
    Ok(count)
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_approval_signal_is_rejected_on_both_faces() -> TestResult {
    let wired = wire().await?;
    let (alice_token, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    let alice = Api::new(&wired.service.base, &alice_token);
    publish_definition(&wired.admin, &def(approval_gate("forge-gate", alice_id))).await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "forge-gate",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

    // HTTP: a forged signal on the reserved approval topic is a 400 — even
    // from the execution OWNER (the topic is reserved, not owner-gated), so
    // the forgery is tested with the owner's own token
    let forged = json!({
        "topic": "approval:gate",
        "payload": { "step_id": "gate", "approved": true, "decided_by": alice_id }
    });
    let (status, _) = wired
        .admin
        .post_err(&format!("/v0/executions/{execution_id}/signals"), &forged)
        .await?;
    assert_eq!(status, 400, "the forged approval signal is rejected");

    // NATS: the same forgery through the command face fails too — again with
    // the owner's token, so the guard's owner check passes and the reserved
    // topic is what rejects it
    let outcome = nats_command(
        &wired.stack,
        &wired.stack.admin_token,
        "execution",
        &execution_id,
        "signal",
        forged,
    )
    .await?;
    assert!(
        outcome.get("Err").is_some(),
        "the forged approval signal is rejected on the command face: {outcome}"
    );

    // the approval is still pending and the execution still waits — the
    // forgery never woke it
    assert_eq!(pending_approvals(&wired.stack, &execution_id).await?, 1);
    let (_, view) = wired
        .admin
        .get(&format!("/v0/executions/{execution_id}"))
        .await?;
    assert_eq!(
        view["status"], "running",
        "the forgery never woke the execution"
    );

    // a legitimate external wait topic still works, and the real decide path
    // completes the execution
    let (_, decision) = alice
        .post(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate", "approved": true }),
        )
        .await?;
    assert_eq!(decision["approved"], true);
    wait_status(&wired.admin, &execution_id, "completed").await?;

    // and a legitimate wait event signal flows on a non-reserved topic
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "legit-wait", "version": 1,
            "steps": [
                { "id": "wait-ci", "kind": "wait", "timeout_secs": 30,
                  "wait": { "type": "event", "topic": "ci-finished" } }
            ]
        })),
    )
    .await?;
    let wait_exec = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "legit-wait",
        1,
        Some(&wait_exec),
        json!({}),
        None,
    )
    .await?;
    wired
        .admin
        .post(
            &format!("/v0/executions/{wait_exec}/signals"),
            &json!({ "topic": "ci-finished", "payload": { "ci": "green" } }),
        )
        .await?;
    wait_status(&wired.admin, &wait_exec, "completed").await?;
    println!("FORGERY-REJECTED OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn two_approvals_each_decides_only_their_own_step() -> TestResult {
    let wired = wire().await?;
    let (alice_token, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    let (bob_token, bob_id) = wired.stack.create_human("bob", "bob-password").await?;
    let alice = Api::new(&wired.service.base, &alice_token);
    let bob = Api::new(&wired.service.base, &bob_token);
    publish_definition(
        &wired.admin,
        &def(json!({
            "name": "two-gates", "version": 1,
            "steps": [
                { "id": "gate-a", "kind": "approval", "timeout_secs": 300,
                  "approval": { "approver": alice_id, "prompt": "A" } },
                { "id": "gate-b", "kind": "approval", "timeout_secs": 300,
                  "approval": { "approver": bob_id, "prompt": "B" } },
                { "id": "deploy", "kind": "action",
                  "action": { "connector": "k8s", "operation": "deploy", "params": {} } }
            ]
        })),
    )
    .await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "two-gates",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

    // both tasks are pending, so both approvers pass the coarse Cedar owner
    // check — but the SQL binds the exact step: alice cannot decide gate-b,
    // bob cannot decide gate-a (a 409 from the atomic SQL, not a Cedar 403)
    let (status, _) = alice
        .post_err(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate-b", "approved": true }),
        )
        .await?;
    assert_eq!(status, 409, "alice cannot decide bob's step");
    let (status, _) = bob
        .post_err(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate-a", "approved": true }),
        )
        .await?;
    assert_eq!(status, 409, "bob cannot decide alice's step");
    assert_eq!(pending_approvals(&wired.stack, &execution_id).await?, 2);

    // each decides their own step
    let (_, decision) = alice
        .post(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate-a", "approved": true }),
        )
        .await?;
    assert_eq!(decision["decided_by"], alice_id.to_string());
    let (_, decision) = bob
        .post(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate-b", "approved": true }),
        )
        .await?;
    assert_eq!(decision["decided_by"], bob_id.to_string());
    wait_status(&wired.admin, &execution_id, "completed").await?;
    let (decided,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM approval_tasks WHERE execution_id = $1 AND status = 'decided'",
    )
    .bind(&execution_id)
    .fetch_one(&wired.stack.pool)
    .await?;
    assert_eq!(decided, 2, "both approvals decided, each by its assignee");
    println!("TWO-APPROVALS OK: {execution_id}");
    Ok(())
}

/// B1: one Job owns exactly one execution — a same-job + same-execution
/// retry replays (not a 409), a same-job + different-execution start
/// conflicts, and concurrent starts arbitrate.
#[tokio::test(flavor = "multi_thread")]
async fn job_start_replay_and_cardinality() -> TestResult {
    let wired = wire().await?;
    publish_definition(&wired.admin, &def(single_action("job-gate"))).await?;
    let job_id = Uuid::now_v7();
    let execution_id = Uuid::now_v7().to_string();

    // the first start creates the execution
    let started = start_execution(
        &wired.admin,
        "job-gate",
        1,
        Some(&execution_id),
        json!({}),
        Some(job_id),
    )
    .await?;
    assert_eq!(started["replayed"], false);

    // a same-job + same-execution retry replays (the B1 fix: not a 409)
    let replayed = start_execution(
        &wired.admin,
        "job-gate",
        1,
        Some(&execution_id),
        json!({}),
        Some(job_id),
    )
    .await?;
    assert_eq!(
        replayed["replayed"], true,
        "a same-job + same-execution retry replays"
    );
    assert_eq!(replayed["execution_id"], execution_id);

    // a same-job + different-execution start conflicts (one Job, one
    // execution)
    let (status, _) = wired
        .admin
        .post_err(
            "/v0/executions",
            &json!({ "name": "job-gate", "version": 1, "execution_id": Uuid::now_v7().to_string(), "input": {}, "job_id": job_id }),
        )
        .await?;
    assert_eq!(
        status, 409,
        "a different execution for the same job conflicts"
    );

    // concurrent same-job + same-execution starts arbitrate to one creation
    let concurrent_job = Uuid::now_v7();
    let concurrent_exec = Uuid::now_v7().to_string();
    let (first, second) = tokio::join!(
        start_execution(
            &wired.admin,
            "job-gate",
            1,
            Some(&concurrent_exec),
            json!({}),
            Some(concurrent_job),
        ),
        start_execution(
            &wired.admin,
            "job-gate",
            1,
            Some(&concurrent_exec),
            json!({}),
            Some(concurrent_job),
        ),
    );
    let first = first?;
    let second = second?;
    assert_eq!(first["execution_id"], concurrent_exec);
    assert_eq!(second["execution_id"], concurrent_exec);
    assert!(
        first["replayed"] != second["replayed"],
        "one start created, the other replayed: {first} {second}"
    );
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1")
        .bind(concurrent_job)
        .fetch_one(&wired.stack.pool)
        .await?;
    assert_eq!(count, 1, "one execution for the concurrent job starts");

    // the original execution completes (the connector double executes it)
    wait_status(&wired.admin, &execution_id, "completed").await?;
    println!("JOB-REPLAY OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn start_replay_heals_registration_and_concurrent_starts() -> TestResult {
    let wired = wire().await?;
    let (_, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    publish_definition(&wired.admin, &def(approval_gate("heal-gate", alice_id))).await?;
    let execution_id = Uuid::now_v7().to_string();
    let started = start_execution(
        &wired.admin,
        "heal-gate",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    assert_eq!(started["replayed"], false);
    assert_eq!(pending_approvals(&wired.stack, &execution_id).await?, 1);

    // a replay with the same content returns the existing execution
    let replayed = start_execution(
        &wired.admin,
        "heal-gate",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    assert_eq!(replayed["replayed"], true);
    assert_eq!(pending_approvals(&wired.stack, &execution_id).await?, 1);

    // simulate the crash window (the projection row exists but the approval
    // registration was lost): the replay re-registers it
    sqlx::query("DELETE FROM approval_tasks WHERE execution_id = $1")
        .bind(&execution_id)
        .execute(&wired.stack.pool)
        .await?;
    assert_eq!(pending_approvals(&wired.stack, &execution_id).await?, 0);
    let replayed = start_execution(
        &wired.admin,
        "heal-gate",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    assert_eq!(replayed["replayed"], true);
    assert_eq!(
        pending_approvals(&wired.stack, &execution_id).await?,
        1,
        "the replay healed the approval registration"
    );

    // concurrent starts with the same content arbitrate to one execution
    let concurrent_id = Uuid::now_v7().to_string();
    let (first, second) = tokio::join!(
        start_execution(
            &wired.admin,
            "heal-gate",
            1,
            Some(&concurrent_id),
            json!({}),
            None
        ),
        start_execution(
            &wired.admin,
            "heal-gate",
            1,
            Some(&concurrent_id),
            json!({}),
            None
        ),
    );
    let first = first?;
    let second = second?;
    assert_eq!(first["execution_id"], concurrent_id);
    assert_eq!(second["execution_id"], concurrent_id);
    assert!(
        first["replayed"] != second["replayed"],
        "one start created, the other replayed: {first} {second}"
    );
    let (count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE execution_id = $1")
            .bind(&concurrent_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(count, 1, "one projection row for the concurrent starts");

    // a conflicting start is rejected before the engine ever sees it
    let (status, _) = wired
        .admin
        .post_err(
            "/v0/executions",
            &json!({ "name": "heal-gate", "version": 1, "execution_id": concurrent_id, "input": { "other": true } }),
        )
        .await?;
    assert_eq!(status, 409, "the conflicting start is rejected");
    println!("START-HEAL OK: {execution_id}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn approval_replay_resends_without_duplicating() -> TestResult {
    let wired = wire().await?;
    let (alice_token, alice_id) = wired.stack.create_human("alice", "alice-password").await?;
    let alice = Api::new(&wired.service.base, &alice_token);
    publish_definition(&wired.admin, &def(approval_gate("replay-gate", alice_id))).await?;
    let execution_id = Uuid::now_v7().to_string();
    start_execution(
        &wired.admin,
        "replay-gate",
        1,
        Some(&execution_id),
        json!({}),
        None,
    )
    .await?;
    tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

    // the first decision lands and wakes the workflow
    let decided = alice
        .post(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate", "approved": true }),
        )
        .await;
    let (_, decision) = match decided {
        Ok(ok) => ok,
        Err(e) => {
            let logs = wired.service.logs();
            let tail: Vec<&str> = logs
                .lines()
                .filter(|l| !l.contains("sqlx::query"))
                .collect();
            eprintln!(
                "SERVICE LOGS (tail):\n{}",
                tail[tail.len().saturating_sub(30)..].join("\n")
            );
            return Err(e);
        }
    };
    assert_eq!(decision["approved"], true);
    // an idempotent replay of the same decision returns 200 and re-sends
    // the signal (healing a crash between the SQL decision and the send) —
    // without duplicating the decision or the wake
    let (status, replay) = alice
        .post(
            &format!("/v0/executions/{execution_id}/approvals/decide"),
            &json!({ "step_id": "gate", "approved": true }),
        )
        .await?;
    assert_eq!(status, 200, "the replay is idempotent");
    assert_eq!(replay["approved"], true);
    let (decided,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM approval_tasks WHERE execution_id = $1 AND status = 'decided'",
    )
    .bind(&execution_id)
    .fetch_one(&wired.stack.pool)
    .await?;
    assert_eq!(decided, 1, "exactly one decision despite the replay");
    wait_status(&wired.admin, &execution_id, "completed").await?;
    let view = wait_status(&wired.admin, &execution_id, "completed").await?;
    assert_eq!(view["outcome"]["status"], "completed");
    println!("APPROVAL-REPLAY OK: {execution_id}");
    Ok(())
}
