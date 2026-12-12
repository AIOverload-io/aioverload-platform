//! The idempotence proofs (ADR-0016): `run.create` and `run.stop` are
//! durable, first-writer-wins commands — safe under double delivery,
//! concurrent instances, crashes and restarts — run against real Postgres
//! and NATS containers, the real iam, and the two HTTP-boundary stubs.
//!
//! What is proven, deterministically:
//!
//! - **double create**: the same caller `run_id` with the same content
//!   replays the run — no second delegation, environment or session;
//!   different content, or another owner, is a `409` conflict;
//! - **concurrent creates** (two instances, one held mid-pipeline): the
//!   loser reports `409` in-flight, its retry replays — one effect;
//! - **double stop**: the same `command_id` replays the stored record —
//!   one graceful session stop, one environment destroy; a plain stop and
//!   a journaled stop of the same run still destroy once;
//! - **crash/restart**: a create whose executor died is reconciled
//!   against the run row — adopted when the run is terminal, failed
//!   honestly (then closed by the boot reconciler) when the pipeline died
//!   mid-launch, retried when nothing persisted; a stop whose executor
//!   died is re-executed, safely, because the stop is idempotent by run
//!   id;
//! - **stop before spawn** under a journaled create: the run closes, the
//!   creator destroys its own environment, and the create's journal
//!   replays the terminal failure.

mod common;

use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

use aioverload_launcher::launch::{LaunchRequest, create_request_hash, stop_request_hash};
use aioverload_launcher::state::RunStatus;

/// One request through the guarded launcher API.
async fn request(
    stack: &Stack,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (reqwest::StatusCode, Value) {
    let mut builder = stack.client().request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{}{}", stack.launcher_base, path),
    );
    if let Some(token) = token {
        builder = builder.bearer_auth(token);
    }
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder
        .send()
        .await
        .expect("the request reaches the daemon");
    let status = response.status();
    let text = response.text().await.expect("the body reads");
    let body: Value = serde_json::from_str(&text).unwrap_or(json!({ "raw": text }));
    (status, body)
}

/// Launches with a caller `run_id` and returns the status and body.
async fn launch_with_id(
    stack: &Stack,
    token: &str,
    run_id: Uuid,
    prompt: &str,
) -> (reqwest::StatusCode, Value) {
    request(
        stack,
        "POST",
        "/v0/agents",
        Some(token),
        Some(json!({ "harness": "ours", "prompt": prompt, "run_id": run_id })),
    )
    .await
}

/// Stops with a `command_id` and returns the status and body.
async fn stop_with_command(
    stack: &Stack,
    token: &str,
    run_id: Uuid,
    command_id: Uuid,
) -> (reqwest::StatusCode, Value) {
    request(
        stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop?command_id={command_id}"),
        Some(token),
        None,
    )
    .await
}

/// Launches a plain ours run and returns its ids.
async fn launch(stack: &Stack, token: &str) -> TestResult<(Uuid, Uuid, Uuid)> {
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(token)
        .json(&json!({ "harness": "ours", "prompt": "the idempotence probe" }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "the launch: {body}");
    Ok((
        body["id"].as_str().expect("the run id").parse()?,
        body["env_id"].as_str().expect("the env id").parse()?,
        body["session_id"]
            .as_str()
            .expect("the session id")
            .parse()?,
    ))
}

/// Launches a plain ours run whose turn is held open (the stub harness's
/// gate), so the run is deterministically `running` when the test stops
/// it — the stub's canned turn would otherwise complete first.
async fn launch_running(stack: &Stack, token: &str) -> TestResult<(Uuid, Uuid, Uuid)> {
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (run_id, env_id, session_id) = launch(stack, token).await?;
    await_parked_turn(stack, session_id).await;
    Ok((run_id, env_id, session_id))
}

/// Releases the held turns (after the scenario's stops).
fn release_turns(stack: &Stack) {
    stack
        .stubs
        .hold_turns
        .store(false, std::sync::atomic::Ordering::SeqCst);
}

/// Stops a run plainly (no command id) and asserts it stopped.
async fn stop_plain(stack: &Stack, token: &str, run_id: Uuid) {
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop"),
        Some(token),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "the stop: {body}");
    assert_eq!(body["status"].as_str(), Some("stopped"), "{body}");
}

/// Seeds an expired in-progress journal row — the crashed executor.
async fn seed_crashed_command(
    stack: &Stack,
    command_id: Uuid,
    run_id: Uuid,
    kind: &str,
    hash: &str,
) -> TestResult<()> {
    sqlx::query(
        "INSERT INTO run_commands (command_id, run_id, kind, request_hash, status, lease_until)
         VALUES ($1, $2, $3, $4, 'in_progress', now() - interval '1 hour')",
    )
    .bind(command_id)
    .bind(run_id)
    .bind(kind)
    .bind(hash)
    .execute(stack.store.pool())
    .await?;
    Ok(())
}

/// The whole idempotence matrix over one booted stack.
#[tokio::test]
async fn the_idempotent_commands_hold_against_real_stacks() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;

    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started, None, true).await;
    let stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    let decided = scenario(&stack).await;
    let names: Vec<String> = stack.containers.iter().map(|c| c.name.clone()).collect();
    let torn_down = stack.teardown().await;
    decided?;
    torn_down?;
    assert_containers_gone(&docker, &names).await;
    Ok(())
}

/// The scenarios, in order over the shared boot.
async fn scenario(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;

    // --- 1. double create, same content: one effect, one result ---------
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let run_id = Uuid::now_v7();
    let (status, first) =
        launch_with_id(stack, &alice.token, run_id, "the idempotent launch").await;
    assert_eq!(status, reqwest::StatusCode::CREATED, "the first: {first}");
    let first_session: Uuid = first["session_id"]
        .as_str()
        .expect("the session id")
        .parse()?;
    await_parked_turn(stack, first_session).await;
    let (status, second) =
        launch_with_id(stack, &alice.token, run_id, "the idempotent launch").await;
    assert_eq!(status, reqwest::StatusCode::OK, "the replay: {second}");
    assert_eq!(second["id"], first["id"], "the same run");
    assert_eq!(
        second["agent_id"], first["agent_id"],
        "no second delegation"
    );
    assert_eq!(second["env_id"], first["env_id"], "no second environment");
    assert_eq!(
        second["session_id"], first["session_id"],
        "no second session"
    );
    assert_eq!(
        stack.workspaces.lock().unwrap().len(),
        1,
        "exactly one environment exists"
    );
    stop_plain(stack, &alice.token, run_id).await;
    release_turns(stack);

    // --- 2. the same run id with different content: a conflict ----------
    let (status, body) = launch_with_id(stack, &alice.token, run_id, "a different prompt").await;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("different"),
        "the conflict names the content mismatch: {body}"
    );

    // --- 3. the same run id under another owner: a conflict -------------
    let (status, body) = launch_with_id(stack, &bob.token, run_id, "the idempotent launch").await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "another owner's replay is a conflict, not a read: {body}"
    );
    println!("1-3. double create: one effect, content conflict, owner conflict");

    // --- 4. concurrent creates: the loser retries, one effect -----------
    stack
        .stubs
        .hold_creates
        .store(true, std::sync::atomic::Ordering::SeqCst);
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let run_id = Uuid::now_v7();
    let first_task = {
        let client = stack.client();
        let url = format!("{}/v0/agents", stack.launcher_base);
        let token = alice.token.clone();
        tokio::spawn(async move {
            let response = client
                .post(url)
                .bearer_auth(token)
                .json(&json!({ "harness": "ours", "prompt": "the raced launch", "run_id": run_id }))
                .send()
                .await
                .expect("the launch request reaches the daemon");
            let status = response.status();
            let body: Value = response.json().await.expect("the launch body reads");
            (status, body)
        })
    };
    // the first create is parked mid-pipeline, its journal row in flight
    stack.stubs.create_seen.notified().await;
    let (status, body) = launch_with_id(stack, &alice.token, run_id, "the raced launch").await;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "the concurrent create reports in-flight: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("in flight"),
        "{body}"
    );
    stack.stubs.create_release.notify_one();
    let (status, first) = first_task.await.expect("the first create ends");
    assert_eq!(status, reqwest::StatusCode::CREATED, "the first: {first}");
    let first_session: Uuid = first["session_id"]
        .as_str()
        .expect("the session id")
        .parse()?;
    await_parked_turn(stack, first_session).await;
    // the loser's retry replays the winner's run
    let (status, second) = launch_with_id(stack, &alice.token, run_id, "the raced launch").await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the retry replays: {second}"
    );
    assert_eq!(second["id"], first["id"]);
    assert_eq!(second["env_id"], first["env_id"]);
    assert_eq!(
        stack.workspaces.lock().unwrap().len(),
        1,
        "the race produced exactly one environment"
    );
    stack
        .stubs
        .hold_creates
        .store(false, std::sync::atomic::Ordering::SeqCst);
    stop_plain(stack, &alice.token, run_id).await;
    release_turns(stack);
    println!("4. concurrent creates: in-flight reported, retry replays, one effect");

    // --- 5. double stop, same command id: one graceful stop, one destroy -
    let (run_id, env_id, session_id) = launch_running(stack, &alice.token).await?;
    let command_id = Uuid::now_v7();
    let (status, first) = stop_with_command(stack, &alice.token, run_id, command_id).await;
    assert_eq!(status, reqwest::StatusCode::OK, "the stop: {first}");
    assert_eq!(first["status"].as_str(), Some("stopped"));
    let (status, second) = stop_with_command(stack, &alice.token, run_id, command_id).await;
    assert_eq!(status, reqwest::StatusCode::OK, "the replay: {second}");
    assert_eq!(second["status"].as_str(), Some("stopped"));
    {
        let calls = stack.stubs.calls.lock().unwrap();
        let session_stops = calls
            .iter()
            .filter(|call| *call == &format!("session-stop:{session_id}"))
            .count();
        assert_eq!(session_stops, 1, "one graceful session stop: {calls:?}");
    }
    assert_eq!(destroy_attempts(stack, env_id), 1, "one destroy");
    release_turns(stack);
    println!("5. double stop: one session stop, one destroy, verbatim replay");

    // --- 6. a plain stop and a journaled stop of the same run ------------
    let (run_id, env_id, _session_id) = launch_running(stack, &alice.token).await?;
    stop_plain(stack, &alice.token, run_id).await;
    let (status, body) = stop_with_command(stack, &alice.token, run_id, Uuid::now_v7()).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"].as_str(), Some("stopped"));
    assert_eq!(
        destroy_attempts(stack, env_id),
        1,
        "plain and journaled stops still destroy once"
    );
    release_turns(stack);
    println!("6. plain + journaled stop of one run: still one destroy");

    // --- 7. crash/restart — the create reconciles against the run row ----
    // (a) the pipeline died mid-launch: a terminal failure, and the boot
    // reconciler closes the dangling run
    let run_id = Uuid::now_v7();
    let request = LaunchRequest {
        harness: "ours".to_string(),
        prompt: "the crashed launch".to_string(),
        profile: None,
        run_id: Some(run_id),
        deployment: None,
        workspace: None,
        job_id: None,
        workflow_execution_id: None,
        step_execution_id: None,
    };
    let hash = create_request_hash(
        run_id,
        alice.principal_id,
        Some(alice.principal_id),
        &request,
    );
    seed_crashed_command(stack, run_id, run_id, "create", &hash).await?;
    stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "the crashed launch",
            false,
            None,
            None,
            "local",
            std::time::Duration::from_secs(30),
        )
        .await?;
    let (status, body) = launch_with_id(stack, &alice.token, run_id, "the crashed launch").await;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("crashed mid-launch"),
        "the reconcile is honest about the crash: {body}"
    );
    sqlx::query("UPDATE runs SET lease_until = now() - interval '1 second' WHERE id = $1")
        .bind(run_id)
        .execute(stack.store.pool())
        .await?;
    let reconciler = build_launcher(stack, Some("launcher-test-service-token".to_string()))?;
    reconciler.reconcile().await?;
    let run = stack.store.run(run_id).await?.expect("the run");
    assert_eq!(
        run.status,
        RunStatus::Failed,
        "the boot reconciler closed the crashed launch"
    );
    // a redelivery replays the terminal failure, never re-runs
    let (status, body) = launch_with_id(stack, &alice.token, run_id, "the crashed launch").await;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("crashed mid-launch"),
        "{body}"
    );

    // (b) the run reached a terminal state before the crash: the
    // redelivery adopts the record
    let run_id = Uuid::now_v7();
    let request = LaunchRequest {
        harness: "ours".to_string(),
        prompt: "the adopted launch".to_string(),
        profile: None,
        run_id: Some(run_id),
        deployment: None,
        workspace: None,
        job_id: None,
        workflow_execution_id: None,
        step_execution_id: None,
    };
    let hash = create_request_hash(
        run_id,
        alice.principal_id,
        Some(alice.principal_id),
        &request,
    );
    seed_crashed_command(stack, run_id, run_id, "create", &hash).await?;
    let lease = stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "the adopted launch",
            false,
            None,
            None,
            "local",
            std::time::Duration::from_secs(30),
        )
        .await?;
    assert!(
        stack
            .store
            .finish(&lease, RunStatus::Failed, None, Some("the pipeline failed"))
            .await?
    );
    let (status, body) = launch_with_id(stack, &alice.token, run_id, "the adopted launch").await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the terminal run is adopted, not re-run: {body}"
    );
    assert_eq!(body["status"].as_str(), Some("failed"));

    // (c) the crash predates anything persisted: the create retries fresh
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let run_id = Uuid::now_v7();
    let request = LaunchRequest {
        harness: "ours".to_string(),
        prompt: "the retried launch".to_string(),
        profile: None,
        run_id: Some(run_id),
        deployment: None,
        workspace: None,
        job_id: None,
        workflow_execution_id: None,
        step_execution_id: None,
    };
    let hash = create_request_hash(
        run_id,
        alice.principal_id,
        Some(alice.principal_id),
        &request,
    );
    seed_crashed_command(stack, run_id, run_id, "create", &hash).await?;
    let (status, body) = launch_with_id(stack, &alice.token, run_id, "the retried launch").await;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "nothing persisted, the create retries: {body}"
    );
    let retried_session: Uuid = body["session_id"]
        .as_str()
        .expect("the session id")
        .parse()?;
    await_parked_turn(stack, retried_session).await;
    stop_plain(stack, &alice.token, run_id).await;
    release_turns(stack);
    println!("7. crashed creates: terminal failure + reconciler, adoption, fresh retry");

    // --- 8. crash/restart — the stop re-executes, safely -----------------
    let (run_id, env_id, _session_id) = launch_running(stack, &alice.token).await?;
    let command_id = Uuid::now_v7();
    let hash = stop_request_hash(run_id);
    seed_crashed_command(stack, command_id, run_id, "stop", &hash).await?;
    let (status, body) = stop_with_command(stack, &alice.token, run_id, command_id).await;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the crashed stop is re-executed: {body}"
    );
    assert_eq!(body["status"].as_str(), Some("stopped"));
    assert_eq!(destroy_attempts(stack, env_id), 1, "one destroy");
    let (status, body) = stop_with_command(stack, &alice.token, run_id, command_id).await;
    assert_eq!(status, reqwest::StatusCode::OK, "the replay: {body}");
    assert_eq!(
        destroy_attempts(stack, env_id),
        1,
        "the replay destroyed nothing again"
    );
    release_turns(stack);
    println!("8. crashed stop: re-executed once, then verbatim replay");

    // --- 9. stop before spawn under a journaled create -------------------
    stack
        .stubs
        .hold_creates
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let run_id = Uuid::now_v7();
    let create_task = {
        let client = stack.client();
        let url = format!("{}/v0/agents", stack.launcher_base);
        let token = alice.token.clone();
        tokio::spawn(async move {
            let response = client
                .post(url)
                .bearer_auth(token)
                .json(
                    &json!({ "harness": "ours", "prompt": "the stopped launch", "run_id": run_id }),
                )
                .send()
                .await
                .expect("the launch request reaches the daemon");
            let status = response.status();
            let body: Value = response.json().await.expect("the launch body reads");
            (status, body)
        })
    };
    stack.stubs.create_seen.notified().await;
    let env_id = {
        let workspaces = stack.workspaces.lock().unwrap();
        *workspaces.keys().next().expect("the created environment")
    };
    // the run is launching: the stop closes it before the spawn
    stop_plain(stack, &alice.token, run_id).await;
    stack.stubs.create_release.notify_one();
    let (status, body) = create_task.await.expect("the create ends");
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the stopped create fails honestly: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("stopped while it was launching"),
        "{body}"
    );
    assert_eq!(
        destroy_attempts(stack, env_id),
        1,
        "the creator destroyed its own environment, once"
    );
    // the journaled create replays its terminal failure
    let (status, body) = launch_with_id(stack, &alice.token, run_id, "the stopped launch").await;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("stopped while it was launching"),
        "{body}"
    );
    stack
        .stubs
        .hold_creates
        .store(false, std::sync::atomic::Ordering::SeqCst);
    println!("9. stop before spawn: creator-destroyed env, terminal journal replay");

    Ok(())
}
