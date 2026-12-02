//! The stop and race proofs: the launcher's state machine under the races
//! the review round named, run against the real stack (real Postgres and
//! NATS containers, the real iam, the two HTTP-boundary stubs with their
//! race knobs — held creates, held turns, failing destroys).
//!
//! What is proven, deterministically:
//!
//! - **stop during launch**: a stop that lands while the pipeline is
//!   parked mid-launch closes the run; the launch's `mark_spawned` is then
//!   refused by the SQL guard, and the launch — the environment's creator
//!   — destroys the environment it made, exactly once. The run never
//!   resurrects to `running`.
//! - **stop own-harness**: the graceful session stop
//!   (`POST /v0/sessions/{id}/stop`) is called before the environment
//!   destroy, the bounded grace follows a cancelled turn, and the
//!   monitor's racing finalize is refused — zero environment left, one
//!   destroy, one terminal status.
//! - **session absent / no service token**: the stop falls back to the
//!   destroy, honestly.
//! - **finalize wins the race**: the stop loses and only reads the record
//!   back — still one destroy.
//! - **post-terminal writes**: events and transitions after the terminal
//!   transition are refused at the SQL guard, while `stopping` stays
//!   writable and the one terminal transition lands.
//! - **the reconciler**: a destroy that failed at finalize is retried by
//!   the sweep (never twice once confirmed), a run left `stopping` by a
//!   crashed launcher closes as `stopped`, a dangling `running` run as
//!   `failed`.

mod common;

use std::time::Duration;

use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

use aioverload_launcher::state::{RunEvent, RunStatus};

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

/// Polls until a run reaches the expected status, or panics naming the
/// wait.
async fn await_status(stack: &Stack, token: &str, run_id: Uuid, want: &str) -> TestResult<Value> {
    for _ in 0..300 {
        let (status, body) = request(
            stack,
            "GET",
            &format!("/v0/agents/{run_id}"),
            Some(token),
            None,
        )
        .await;
        assert_eq!(status, reqwest::StatusCode::OK, "the run reads: {body}");
        if body["status"].as_str() == Some(want) {
            return Ok(body);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the run never reached `{want}`");
}

/// Launches an ours run through the real API and returns its ids.
async fn launch(stack: &Stack, token: &str) -> TestResult<(Uuid, Uuid, Uuid)> {
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(token)
        .json(&json!({ "harness": "ours", "prompt": "the stop-race probe" }))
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

/// Waits until the monitor's turn is parked on the stub harness's held
/// stream — the deterministic "the turn is active" point of the race.
async fn await_parked_turn(stack: &Stack, session_id: Uuid) {
    for _ in 0..100 {
        if stack
            .stubs
            .turn_gates
            .lock()
            .unwrap()
            .contains_key(&session_id)
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the monitor never parked on the held turn of session {session_id}");
}

/// How many destroy attempts one environment saw.
fn destroy_attempts(stack: &Stack, env_id: Uuid) -> usize {
    stack
        .stubs
        .destroys
        .lock()
        .unwrap()
        .iter()
        .filter(|id| **id == env_id)
        .count()
}

/// A launcher over the stack's store and stubs, built directly (no HTTP)
/// for the paths the daemon's own launcher cannot reach with a different
/// configuration — the reconciler and the token-less stop.
fn build_launcher(
    stack: &Stack,
    service_token: Option<String>,
) -> TestResult<aioverload_launcher::launch::Launcher> {
    let mut config = test_config(
        &stack.iam_base,
        &stack.nats_url,
        &stack.sandbox_base,
        &stack.harness_base,
        // unused by the pipeline paths under test: the store is passed
        // directly and no guard decision is made here
        "a2V5",
        "postgres://unused",
        None,
    );
    config.harness_api.service_token = service_token;
    let registry = aioverload_launcher::config::HarnessRegistry::assemble(&config.catalog)?;
    let iam_client = aioverload_launcher::IamClient::new(
        &stack.iam_base,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )?;
    Ok(aioverload_launcher::launch::Launcher::new(
        stack.store.clone(),
        iam_client,
        registry,
        std::sync::Arc::new(config),
        aioverload_launcher::launch::LauncherEvents::disabled(),
        None,
    ))
}

/// The whole stop/race matrix over one booted stack.
#[tokio::test]
async fn the_stop_paths_hold_against_real_stacks() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;

    let mut started: Vec<Container> = Vec::new();
    let boot = boot_stack(&docker, &mut started, None).await;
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

    // --- 1. stop during launch: the refused spawn destroys its own env --
    stack
        .stubs
        .hold_creates
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let launch_task = {
        let client = stack.client();
        let url = format!("{}/v0/agents", stack.launcher_base);
        let token = alice.token.clone();
        tokio::spawn(async move {
            let response = client
                .post(url)
                .bearer_auth(token)
                .json(&json!({ "harness": "ours", "prompt": "parked mid-launch" }))
                .send()
                .await
                .expect("the launch request reaches the daemon");
            let status = response.status();
            let body: Value = response.json().await.expect("the launch body reads");
            (status, body)
        })
    };
    // the pipeline is parked: the environment exists, the response held
    stack.stubs.create_seen.notified().await;
    let env_id = {
        let workspaces = stack.workspaces.lock().unwrap();
        *workspaces.keys().next().expect("the created environment")
    };
    let run_id = {
        let dangling = stack.store.non_terminal().await?;
        dangling
            .iter()
            .find(|run| run.status == RunStatus::Launching)
            .expect("the launching run")
            .id
    };
    // the stop lands while the launch is parked: the run closes, no
    // environment is recorded yet, so the stop destroys nothing
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "the stop: {body}");
    assert_eq!(body["status"].as_str(), Some("stopped"));
    // the launch resumes: the spawn record is refused by the SQL guard,
    // and the launch destroys the environment it created
    stack.stubs.create_release.notify_one();
    let (status, body) = launch_task.await.expect("the launch task ends");
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the stopped launch fails honestly: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("stopped while it was launching"),
        "the error names the stop: {body}"
    );
    let run = await_status(stack, &alice.token, run_id, "stopped").await?;
    assert_eq!(
        run["status"].as_str(),
        Some("stopped"),
        "the run never resurrects to running"
    );
    assert!(
        !stack.workspaces.lock().unwrap().contains_key(&env_id),
        "the launch-side destroy removed the environment"
    );
    assert_eq!(
        destroy_attempts(stack, env_id),
        1,
        "exactly one destroy — the stop saw none, the creator destroyed"
    );
    assert!(
        !stack
            .stubs
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.starts_with("session-stop:")),
        "no session existed at the stop: no session stop was called"
    );
    stack
        .stubs
        .hold_creates
        .store(false, std::sync::atomic::Ordering::SeqCst);
    println!("1. stop during launch: refused spawn, creator-destroyed env, run stays stopped");

    // --- 2. stop own-harness: the session stop precedes the destroy -----
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (run_id, env_id, session_id) = launch(stack, &alice.token).await?;
    await_parked_turn(stack, session_id).await;
    let before = std::time::Instant::now();
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "the stop: {body}");
    assert_eq!(body["status"].as_str(), Some("stopped"));
    assert!(
        before.elapsed() >= Duration::from_millis(50),
        "the bounded grace followed the cancelled turn: {:?}",
        before.elapsed()
    );
    {
        let calls = stack.stubs.calls.lock().unwrap();
        let stop_pos = calls
            .iter()
            .position(|call| call == &format!("session-stop:{session_id}"))
            .expect("the session stop was called");
        let destroy_pos = calls
            .iter()
            .position(|call| call == &format!("env-destroy:{env_id}"))
            .expect("the destroy was called");
        assert!(
            stop_pos < destroy_pos,
            "the session stop precedes the destroy: {calls:?}"
        );
    }
    assert!(
        !stack.workspaces.lock().unwrap().contains_key(&env_id),
        "zero environment after the stop"
    );
    assert_eq!(destroy_attempts(stack, env_id), 1);
    // the monitor's racing finalize was refused: settle, then re-assert
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        destroy_attempts(stack, env_id),
        1,
        "the refused finalize destroyed nothing again"
    );
    let run = await_status(stack, &alice.token, run_id, "stopped").await?;
    assert_eq!(run["status"].as_str(), Some("stopped"));
    stack
        .stubs
        .hold_turns
        .store(false, std::sync::atomic::Ordering::SeqCst);
    println!("2. stop own-harness: session stop before destroy, grace honored, finalize refused");

    // --- 3. the session is absent: the destroy is the honest fallback ---
    let run_id = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    let session_id = Uuid::now_v7();
    stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "the absent session",
        )
        .await?;
    assert!(
        stack
            .store
            .mark_spawned(run_id, Some(env_id), Some(session_id))
            .await?
    );
    let calls_before = stack.stubs.calls.lock().unwrap().len();
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "the stop: {body}");
    assert_eq!(body["status"].as_str(), Some("stopped"));
    {
        let calls = stack.stubs.calls.lock().unwrap();
        let new_calls = &calls[calls_before..];
        assert!(
            new_calls.contains(&format!("session-stop:{session_id}")),
            "the absent session was asked first: {new_calls:?}"
        );
        assert!(
            new_calls.contains(&format!("env-destroy:{env_id}")),
            "the destroy followed the 404: {new_calls:?}"
        );
    }
    println!("3. session absent: the stop falls back to the destroy");

    // --- 4. no service token: no session stop, the destroy alone --------
    let run_id = Uuid::now_v7();
    let env_id = Uuid::now_v7();
    let session_id = Uuid::now_v7();
    stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "the token-less stop",
        )
        .await?;
    assert!(
        stack
            .store
            .mark_spawned(run_id, Some(env_id), Some(session_id))
            .await?
    );
    let token_less = build_launcher(stack, None)?;
    let calls_before = stack.stubs.calls.lock().unwrap().len();
    let run = token_less.stop(run_id).await?;
    assert_eq!(run.status, RunStatus::Stopped);
    {
        let calls = stack.stubs.calls.lock().unwrap();
        let new_calls = &calls[calls_before..];
        assert!(
            !new_calls
                .iter()
                .any(|call| call.starts_with("session-stop:")),
            "no token, no session stop: {new_calls:?}"
        );
        assert!(
            new_calls.contains(&format!("env-destroy:{env_id}")),
            "the destroy is the only stop: {new_calls:?}"
        );
    }
    println!("4. no service token: the session stop is skipped, the destroy proceeds");

    // --- 5. the finalize wins the race: the stop reads the record -------
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (run_id, env_id, session_id) = launch(stack, &alice.token).await?;
    await_parked_turn(stack, session_id).await;
    // release the turn without a stop: the monitor finalizes first
    let gate = stack
        .stubs
        .turn_gates
        .lock()
        .unwrap()
        .remove(&session_id)
        .expect("the held turn");
    gate.notify_one();
    await_status(stack, &alice.token, run_id, "succeeded").await?;
    // the finalize finishes the run first and tears down second: wait for
    // the destroy instead of assuming it landed with the status
    await_destroy_attempts(stack, env_id, 1).await;
    assert_eq!(destroy_attempts(stack, env_id), 1);
    let (status, body) = request(
        stack,
        "POST",
        &format!("/v0/agents/{run_id}/stop"),
        Some(&alice.token),
        None,
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::OK, "the losing stop: {body}");
    assert_eq!(
        body["status"].as_str(),
        Some("succeeded"),
        "the losing stop reads the record as it stands"
    );
    assert_eq!(
        destroy_attempts(stack, env_id),
        1,
        "the losing stop destroyed nothing again"
    );
    stack
        .stubs
        .hold_turns
        .store(false, std::sync::atomic::Ordering::SeqCst);
    println!("5. finalize wins: the stop loses, one destroy, the record read back");

    // --- 6. post-terminal writes are refused at the SQL guard -----------
    let run_id = Uuid::now_v7();
    stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "the guard probe",
        )
        .await?;
    // the spawn guard: only from launching, only once
    assert!(
        stack
            .store
            .mark_spawned(run_id, Some(Uuid::now_v7()), None)
            .await?
    );
    assert!(
        !stack
            .store
            .mark_spawned(run_id, Some(Uuid::now_v7()), None)
            .await?,
        "a second spawn is refused"
    );
    // events record while running
    assert!(
        stack
            .store
            .append_event(run_id, 1, &RunEvent::new(RunEvent::LOG, json!({ "n": 1 })))
            .await?
    );
    // the stop claims the run; stopping stays writable
    assert!(stack.store.begin_stop(run_id).await?);
    assert!(
        stack
            .store
            .append_event(run_id, 2, &RunEvent::new(RunEvent::LOG, json!({ "n": 2 })))
            .await?,
        "the wind-down events still record while stopping"
    );
    // from stopping only the stop's `stopped` may land
    assert!(
        !stack
            .store
            .finish(run_id, RunStatus::Succeeded, Some(0), None)
            .await?,
        "the monitor's terminal transition is refused from stopping"
    );
    assert!(
        stack
            .store
            .finish(run_id, RunStatus::Stopped, None, Some("stopped by request"))
            .await?
    );
    // post-terminal: everything refuses
    assert!(
        !stack
            .store
            .append_event(run_id, 3, &RunEvent::new(RunEvent::LOG, json!({ "n": 3 })))
            .await?,
        "no content after the terminal transition"
    );
    assert!(!stack.store.begin_stop(run_id).await?);
    assert!(
        !stack
            .store
            .finish(run_id, RunStatus::Failed, None, None)
            .await?,
        "no second terminal transition"
    );
    assert!(
        !stack
            .store
            .mark_spawned(run_id, Some(Uuid::now_v7()), None)
            .await?,
        "no non-terminal transition after the close"
    );
    let events = stack.store.replay(run_id, 0).await?;
    assert_eq!(events.len(), 2, "only the pre-close events recorded");
    println!("6. post-terminal writes refused; stopping writable; one terminal transition");

    // --- 7. the reconciler retries a failed destroy, never twice --------
    stack
        .stubs
        .fail_destroy
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (run_id, env_id, _session_id) = launch(stack, &alice.token).await?;
    await_status(stack, &alice.token, run_id, "succeeded").await?;
    // the failed destroy is attempted after the status flips: wait for
    // the attempt, then assert what it left
    await_destroy_attempts(stack, env_id, 1).await;
    assert!(
        stack.workspaces.lock().unwrap().contains_key(&env_id),
        "the failed destroy left the environment"
    );
    assert_eq!(destroy_attempts(stack, env_id), 1);
    stack
        .stubs
        .fail_destroy
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let reconciler = build_launcher(stack, Some("launcher-test-service-token".to_string()))?;
    reconciler.reconcile().await?;
    assert!(
        !stack.workspaces.lock().unwrap().contains_key(&env_id),
        "the sweep retried the failed destroy"
    );
    assert_eq!(destroy_attempts(stack, env_id), 2);
    // a confirmed destroy is never retried
    reconciler.reconcile().await?;
    assert_eq!(
        destroy_attempts(stack, env_id),
        2,
        "the confirmed destroy was not attempted again"
    );
    println!("7. reconciler: the failed destroy is retried once, the confirmed one never");

    // --- 8. the reconciler closes a stopping run as stopped, a dangling
    //        running run as failed --------------------------------------
    let stopping_run = Uuid::now_v7();
    stack
        .store
        .create_run(
            stopping_run,
            alice.principal_id,
            "ours",
            "ours",
            "the crashed stop",
        )
        .await?;
    assert!(
        stack
            .store
            .mark_spawned(stopping_run, Some(Uuid::now_v7()), Some(Uuid::now_v7()))
            .await?
    );
    assert!(stack.store.begin_stop(stopping_run).await?);
    // a dangling running run with a real stub environment
    let response = stack
        .client()
        .post(format!("{}/v0/envs", stack.sandbox_base))
        .json(&serde_json::to_value(
            aioverload_sandbox::manifest::Manifest {
                name: "the-dangling-env".to_string(),
                owner: alice.principal_id.to_string(),
                toolsets: vec!["shell".to_string()],
                services: Vec::new(),
                limits: aioverload_sandbox::manifest::ResourceLimits::default(),
                network: aioverload_sandbox::manifest::NetworkPolicy::default(),
            },
        )?)
        .send()
        .await?;
    assert_eq!(response.status(), reqwest::StatusCode::CREATED);
    let dangling_env: Uuid = response.json::<Value>().await?["env_id"]
        .as_str()
        .expect("the env id")
        .parse()?;
    let dangling_run = Uuid::now_v7();
    stack
        .store
        .create_run(
            dangling_run,
            alice.principal_id,
            "ours",
            "ours",
            "the crashed run",
        )
        .await?;
    assert!(
        stack
            .store
            .mark_spawned(dangling_run, Some(dangling_env), None)
            .await?
    );
    let closed = reconciler.reconcile().await?;
    assert_eq!(closed, 2, "both dangling runs closed");
    let run = stack
        .store
        .run(stopping_run)
        .await?
        .expect("the stopping run");
    assert_eq!(
        run.status,
        RunStatus::Stopped,
        "the crashed stop closes as stopped, not failed"
    );
    assert!(
        run.error
            .as_deref()
            .unwrap_or_default()
            .contains("while the run was stopping"),
        "the reason names the crashed stop: {:?}",
        run.error
    );
    let run = stack
        .store
        .run(dangling_run)
        .await?
        .expect("the dangling run");
    assert_eq!(run.status, RunStatus::Failed);
    assert!(
        !stack.workspaces.lock().unwrap().contains_key(&dangling_env),
        "the dangling run's environment was destroyed"
    );
    println!(
        "8. reconciler: stopping closes as stopped, dangling running as failed, env destroyed"
    );

    Ok(())
}
