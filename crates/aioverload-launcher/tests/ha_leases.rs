//! M3a active-active launcher proofs (ADR-0039 §4):
//! two launcher/api replicas with distinct stable ids over one Postgres
//! store and one bus — concurrent ownership, reconcile isolation while
//! leases are live, single adoption + cleanup after TTL expiry, SQL
//! fencing of stale-epoch writes/finalize/destroy, and cross-replica
//! output streaming with no gaps/duplicates and `after_seq` resume.

mod common;

use std::sync::Arc;
use std::time::Duration;

use aioverload_launcher::config::EventsQuotaConfig;
use aioverload_launcher::http::AppState;
use aioverload_launcher::launch::{LaunchRequest, Launcher, LauncherEvents};
use aioverload_launcher::state::{EventAppend, RunEvent, RunLease, RunStatus, SequencedEvent};
use common::*;
use serde_json::json;
use uuid::Uuid;

async fn boot() -> TestResult<(Stack, Vec<Container>)> {
    let docker = bollard::Docker::connect_with_defaults()?;
    let docker = docker.negotiate_version().await?;
    let mut started: Vec<Container> = Vec::new();
    let stack = match boot_stack(&docker, &mut started, None, false).await {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            return Err(error);
        }
    };
    Ok((stack, started))
}

fn replica_launcher(
    stack: &Stack,
    replica_id: &str,
    ttl_ms: u64,
    heartbeat_ms: u64,
) -> TestResult<Launcher> {
    replica_launcher_with(stack, replica_id, ttl_ms, heartbeat_ms, |_| {})
}

fn replica_launcher_with(
    stack: &Stack,
    replica_id: &str,
    ttl_ms: u64,
    heartbeat_ms: u64,
    configure: impl FnOnce(&mut aioverload_launcher::config::LauncherConfig),
) -> TestResult<Launcher> {
    let mut config = test_config(
        &stack.iam_base,
        &stack.nats_url,
        &stack.sandbox_base,
        &stack.harness_base,
        &stack.signing_public,
        &stack.launcher_db_url,
        None,
    );
    config.replica.id = replica_id.to_string();
    config.replica.lease_ttl_ms = ttl_ms;
    config.replica.heartbeat_interval_ms = heartbeat_ms;
    config.harness_api.service_token = Some(stack.admin.token.clone());
    configure(&mut config);
    let registry = aioverload_launcher::config::HarnessRegistry::assemble(&config.catalog)?;
    let iam = aioverload_launcher::IamClient::new(
        &stack.iam_base,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )?;
    Ok(Launcher::new(
        stack.store.clone(),
        iam,
        registry,
        Arc::new(config),
        LauncherEvents::connected(stack.bus.clone()),
        None,
    ))
}

async fn install_finish_fault(stack: &Stack) -> TestResult<()> {
    sqlx::query("CREATE TABLE IF NOT EXISTS test_faults (name text PRIMARY KEY)")
        .execute(stack.store.pool())
        .await?;
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION inject_finish_fault() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.status IN ('succeeded', 'failed', 'stopped')
               AND OLD.status NOT IN ('succeeded', 'failed', 'stopped')
               AND EXISTS (SELECT 1 FROM test_faults WHERE name = 'fail_finish') THEN
                RAISE EXCEPTION 'injected finish failure';
            END IF;
            RETURN NEW;
        END;
        $$
        "#,
    )
    .execute(stack.store.pool())
    .await?;
    sqlx::query("DROP TRIGGER IF EXISTS test_fail_finish ON runs")
        .execute(stack.store.pool())
        .await?;
    sqlx::query(
        "CREATE TRIGGER test_fail_finish BEFORE UPDATE ON runs FOR EACH ROW EXECUTE FUNCTION inject_finish_fault()",
    )
    .execute(stack.store.pool())
    .await?;
    Ok(())
}

async fn set_finish_fault(stack: &Stack, armed: bool) -> TestResult<()> {
    if armed {
        sqlx::query(
            "INSERT INTO test_faults (name) VALUES ('fail_finish') ON CONFLICT (name) DO NOTHING",
        )
        .execute(stack.store.pool())
        .await?;
    } else {
        sqlx::query("DELETE FROM test_faults WHERE name = 'fail_finish'")
            .execute(stack.store.pool())
            .await?;
    }
    Ok(())
}

async fn serve_launcher(stack: &Stack, launcher: &Launcher) -> TestResult<ServedRouter> {
    let guard = launcher_guard(
        &stack.iam_base,
        &stack.signing_public,
        &stack.store,
        &stack.bus,
    )?;
    let commands: Arc<dyn aioverload_launcher::launch::RunCommandPort> = Arc::new(launcher.clone());
    let state = Arc::new(AppState::new(launcher.clone(), commands));
    serve_router(aioverload_launcher::http::router(state, guard, false)).await
}

fn launch_request(prompt: &str, run_id: Uuid) -> LaunchRequest {
    LaunchRequest {
        harness: "ours".into(),
        prompt: prompt.to_string(),
        profile: Some("ours".into()),
        run_id: Some(run_id),
        workspace: None,
        deployment: None,
        job_id: None,
        workflow_execution_id: None,
        step_execution_id: None,
    }
}

async fn lease_of(stack: &Stack, run_id: Uuid) -> TestResult<(String, i64, bool)> {
    let row: (Option<String>, i64, bool) = sqlx::query_as(
        "SELECT owner_replica_id, fencing_epoch, COALESCE(lease_until > now(), false) FROM runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_one(stack.store.pool())
    .await?;
    Ok((row.0.unwrap_or_default(), row.1, row.2))
}

#[tokio::test(flavor = "multi_thread")]
async fn two_replicas_own_live_runs_and_only_expired_leases_are_adopted_once() -> TestResult {
    let (stack, _started) = boot().await?;
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let launcher_a = replica_launcher(&stack, "replica-a", 600, 150)?;
    let launcher_b = replica_launcher(&stack, "replica-b", 600, 150)?;

    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let run_a = Uuid::now_v7();
    let run_b = Uuid::now_v7();
    let outcome_a = launcher_a
        .launch(
            &alice.token,
            alice.principal_id,
            &launch_request("run on A", run_a),
            Some(alice.principal_id),
        )
        .await
        .map_err(|e| e.to_string())?;
    let outcome_b = launcher_b
        .launch(
            &alice.token,
            alice.principal_id,
            &launch_request("run on B", run_b),
            Some(alice.principal_id),
        )
        .await
        .map_err(|e| e.to_string())?;
    assert!(outcome_a.was_executed() && outcome_b.was_executed());
    let env_a = outcome_a.into_inner().env_id.expect("env A");
    let env_b = outcome_b.into_inner().env_id.expect("env B");
    assert_eq!(
        lease_of(&stack, run_a).await?,
        ("replica-a".into(), 1, true)
    );
    assert_eq!(
        lease_of(&stack, run_b).await?,
        ("replica-b".into(), 1, true)
    );

    // Past one full TTL: heartbeats keep BOTH live runs leased, and each
    // replica's reconcile leaves the other live replica's run untouched.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    assert_eq!(
        launcher_b.reconcile().await?,
        0,
        "B never closes A's live run"
    );
    assert_eq!(
        launcher_a.reconcile().await?,
        0,
        "A never closes B's live run"
    );
    assert_eq!(
        stack.store.run(run_a).await?.expect("run A").status,
        RunStatus::Running
    );
    assert_eq!(
        stack.store.run(run_b).await?.expect("run B").status,
        RunStatus::Running
    );
    assert_eq!(destroy_attempts(&stack, env_a), 0);
    assert_eq!(destroy_attempts(&stack, env_b), 0);

    // A crashes: its heartbeats stop while its run lease remains fresh
    // until TTL expiry. B's immediate reconcile still leaves it alone.
    let stale_lease_a = RunLease {
        run_id: run_a,
        owner_replica_id: "replica-a".into(),
        fencing_epoch: 1,
    };
    launcher_a.shutdown_leases().await;
    assert_eq!(
        launcher_b.reconcile().await?,
        0,
        "a fresh lease is not stolen"
    );
    assert_eq!(destroy_attempts(&stack, env_a), 0);

    // After TTL expiry B adopts A's run exactly once: epoch bumps to 2,
    // the environment is destroyed once, and A's stale epoch can neither
    // append, spawn, finalize nor confirm a destroy afterward.
    tokio::time::sleep(Duration::from_millis(750)).await;
    assert_eq!(
        launcher_b.reconcile().await?,
        1,
        "B reclaims A's expired run once"
    );
    assert_eq!(
        launcher_b.reconcile().await?,
        0,
        "a second sweep is a no-op"
    );
    await_destroy_attempts(&stack, env_a, 1).await;
    assert_eq!(destroy_attempts(&stack, env_a), 1, "destroyed exactly once");
    let closed_a = stack.store.run(run_a).await?.expect("run A").status;
    assert_eq!(closed_a, RunStatus::Failed);
    assert_eq!(
        lease_of(&stack, run_a).await?.1,
        2,
        "adoption bumped the fencing epoch"
    );
    assert_eq!(
        stack.store.run(run_b).await?.expect("run B").status,
        RunStatus::Running
    );
    assert_eq!(
        destroy_attempts(&stack, env_b),
        0,
        "B's own live run was untouched"
    );

    assert_ne!(
        stack
            .store
            .append_event(
                &stale_lease_a,
                99,
                &RunEvent::new(RunEvent::LOG, json!({"late": true})),
                &EventsQuotaConfig::default()
            )
            .await?,
        EventAppend::Appended
    );
    assert!(
        !stack
            .store
            .mark_spawned(&stale_lease_a, Some(Uuid::now_v7()), None)
            .await?
    );
    assert!(
        !stack
            .store
            .finish(&stale_lease_a, RunStatus::Succeeded, Some(0), None)
            .await?
    );
    assert!(!stack.store.mark_env_destroyed(&stale_lease_a).await?);
    assert_eq!(
        stack.store.run(run_a).await?.expect("run A").status,
        RunStatus::Failed
    );

    // A live cross-replica stop from C adopts B's run (epoch 1 -> 2) and
    // fences B's in-flight epoch out of finalize/destroy confirmation.
    let launcher_c = replica_launcher(&stack, "replica-c", 600, 150)?;
    let stale_lease_b = RunLease {
        run_id: run_b,
        owner_replica_id: "replica-b".into(),
        fencing_epoch: 1,
    };
    let stopped = launcher_c
        .stop(run_b, Some(Uuid::now_v7()), Some(&alice.token))
        .await
        .map_err(|e| e.to_string())?;
    assert_eq!(stopped.into_inner().status, RunStatus::Stopped);
    assert_eq!(
        lease_of(&stack, run_b).await?.1,
        2,
        "cross-replica stop bumped the epoch"
    );
    assert!(
        !stack
            .store
            .finish(&stale_lease_b, RunStatus::Succeeded, Some(0), None)
            .await?
    );
    assert!(!stack.store.mark_env_destroyed(&stale_lease_b).await?);
    await_destroy_attempts(&stack, env_b, 1).await;
    assert_eq!(destroy_attempts(&stack, env_b), 1);

    launcher_b.shutdown_leases().await;
    launcher_c.shutdown_leases().await;
    stack.teardown().await?;
    Ok(())
}

fn assert_same_stream(left: &[SequencedEvent], right: &[SequencedEvent]) {
    let strip = |events: &[SequencedEvent]| {
        events
            .iter()
            .map(|event| {
                (
                    event.seq,
                    event.event.kind.clone(),
                    event.event.data.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(strip(left), strip(right));
}

/// Reads up to `want` JSON-per-blank-line frames from an SSE response,
/// returning the parsed `SequencedEvent`s and the still-open response.
async fn read_frames(
    response: &mut reqwest::Response,
    buffer: &mut String,
    want: usize,
) -> TestResult<Vec<SequencedEvent>> {
    let mut out = Vec::with_capacity(want);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while out.len() < want {
        while let Some(newline) = buffer.find("\n\n") {
            let frame: String = buffer.drain(..=newline + 1).collect();
            let trimmed = frame.trim();
            if trimmed.is_empty() {
                continue;
            }
            out.push(serde_json::from_str::<SequencedEvent>(trimmed)?);
            if out.len() == want {
                return Ok(out);
            }
        }
        let chunk = tokio::time::timeout_at(deadline, response.chunk())
            .await
            .map_err(|_| format!("timed out waiting for {want} frames, got {}", out.len()))??;
        match chunk {
            Some(bytes) => buffer.push_str(&String::from_utf8_lossy(&bytes)),
            None => return Err(format!("stream closed early after {} frames", out.len()).into()),
        }
    }
    Ok(out)
}

async fn drain_to_end(
    response: &mut reqwest::Response,
    buffer: &mut String,
) -> TestResult<Vec<SequencedEvent>> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        while let Some(newline) = buffer.find("\n\n") {
            let frame: String = buffer.drain(..=newline + 1).collect();
            let trimmed = frame.trim();
            if !trimmed.is_empty() {
                out.push(serde_json::from_str::<SequencedEvent>(trimmed)?);
            }
        }
        let chunk = tokio::time::timeout_at(deadline, response.chunk())
            .await
            .map_err(|_| "timed out waiting for the stream to close after terminal")??;
        match chunk {
            Some(bytes) => buffer.push_str(&String::from_utf8_lossy(&bytes)),
            None => return Ok(out),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_api_replicas_stream_identical_gap_free_sequences_and_resume() -> TestResult {
    let (stack, _started) = boot().await?;
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let launcher_a = replica_launcher(&stack, "api-a", 2_000, 500)?;
    let launcher_b = replica_launcher(&stack, "api-b", 2_000, 500)?;
    let served_a = serve_launcher(&stack, &launcher_a).await?;
    let served_b = serve_launcher(&stack, &launcher_b).await?;

    let run_id = Uuid::now_v7();
    let manifest = aioverload_launcher::config::profile_manifest(
        &launcher_a.profiles["ours"],
        run_id,
        alice.principal_id,
    )?;
    let env =
        aioverload_sandbox::SandboxClient::with_bearer_token(&stack.sandbox_base, &alice.token)?
            .create_env(&manifest)
            .await?;
    let env_id = env.env_id;
    let lease = stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "stream me",
            false,
            None,
            Some(alice.principal_id),
            "api-a",
            Duration::from_millis(2_000),
        )
        .await?;
    assert!(stack.store.mark_spawned(&lease, Some(env_id), None).await?);
    launcher_a.live.open(run_id);

    // Record 3 initial events on the active run directly (no turn monitor
    // is spawned, so the seeded sequence has exactly one writer) and
    // broadcast on A.
    for seq in [1_i64, 2, 3] {
        let event = RunEvent::new(RunEvent::LOG, json!({ "initial_seq": seq }));
        assert_eq!(
            stack
                .store
                .append_event(&lease, seq, &event, &EventsQuotaConfig::default())
                .await?,
            EventAppend::Appended
        );
        launcher_a
            .live
            .publish(run_id, &SequencedEvent { seq, event });
    }
    assert_eq!(stack.store.last_seq(run_id).await?, 3);

    let client = reqwest::Client::new();
    let mut read_a = client
        .get(format!("{}/v0/agents/{run_id}/output", served_a.base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(read_a.status(), reqwest::StatusCode::OK);
    let mut buf_a = String::new();
    let first_a = read_frames(&mut read_a, &mut buf_a, 3).await?;

    // Replica B has no in-memory channel for this run: it must replay 1..=3
    // from durable run_events and KEEP FOLLOWING rather than closing early.
    let mut read_b = client
        .get(format!("{}/v0/agents/{run_id}/output", served_b.base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    let mut buf_b = String::new();
    let first_b = read_frames(&mut read_b, &mut buf_b, 3).await?;
    assert_eq!(
        first_a.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert_eq!(
        first_b, first_a,
        "both replicas replay the identical durable prefix"
    );

    // Events produced AFTER both reads opened (a durable append plus the
    // local broadcast on A) reach BOTH replicas with no gap or duplicate.
    for seq in [4_i64, 5] {
        let event = RunEvent::new(RunEvent::LOG, json!({ "live_seq": seq }));
        assert_eq!(
            stack
                .store
                .append_event(&lease, seq, &event, &EventsQuotaConfig::default())
                .await?,
            EventAppend::Appended
        );
        launcher_a
            .live
            .publish(run_id, &SequencedEvent { seq, event });
    }
    let next_a = read_frames(&mut read_a, &mut buf_a, 2).await?;
    let next_b = read_frames(&mut read_b, &mut buf_b, 2).await?;
    assert_eq!(next_a.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![4, 5]);
    assert_same_stream(&next_b, &next_a);

    // A reconnect on replica B after seq=3 resumes at 4 without replaying 1..=3.
    let mut resumed = client
        .get(format!(
            "{}/v0/agents/{run_id}/output?after_seq=3",
            served_b.base
        ))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    let mut buf_r = String::new();
    let resumed_frames = read_frames(&mut resumed, &mut buf_r, 2).await?;
    assert_same_stream(&resumed_frames, &next_b);

    // One final event lands, then the run finalizes on A. B has no local
    // close signal: it must observe the terminal state, deliver seq 6 and
    // close cleanly after the last event.
    let final_event = RunEvent::new(RunEvent::EXIT, json!({ "code": 0 }));
    assert_eq!(
        stack
            .store
            .append_event(&lease, 6, &final_event, &EventsQuotaConfig::default())
            .await?,
        EventAppend::Appended
    );
    launcher_a.live.publish(
        run_id,
        &SequencedEvent {
            seq: 6,
            event: final_event,
        },
    );
    assert!(
        stack
            .store
            .finish(&lease, RunStatus::Succeeded, Some(0), None)
            .await?
    );
    launcher_a.live.close(run_id);

    let tail_a = drain_to_end(&mut read_a, &mut buf_a).await?;
    let tail_b = drain_to_end(&mut read_b, &mut buf_b).await?;
    assert_eq!(tail_a.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![6]);
    assert_same_stream(&tail_b, &tail_a);
    let resumed_tail = drain_to_end(&mut resumed, &mut buf_r).await?;
    assert_eq!(
        resumed_tail.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![6]
    );

    // A post-terminal reconnect after seq=6 replays nothing and closes at once.
    let mut done = client
        .get(format!("{}/v0/agents/{run_id}/output", served_b.base))
        .bearer_auth(&alice.token)
        .header("last-event-id", "6")
        .send()
        .await?;
    let mut buf_d = String::new();
    assert!(drain_to_end(&mut done, &mut buf_d).await?.is_empty());

    aioverload_sandbox::SandboxClient::with_bearer_token(&stack.sandbox_base, &alice.token)?
        .destroy_env(env_id)
        .await?;
    launcher_a.shutdown_leases().await;
    launcher_b.shutdown_leases().await;
    served_a.task.abort();
    served_b.task.abort();
    stack.teardown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn driver_early_return_with_failing_finish_stops_heartbeat_for_peer_adoption() -> TestResult {
    let (stack, _started) = boot().await?;
    install_finish_fault(&stack).await?;
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let launcher_a = replica_launcher_with(&stack, "replica-a", 600, 150, |config| {
        if let Some(profile) = config.profiles.get_mut("ours") {
            profile.manifest.toolsets = vec![];
        }
    })?;
    let launcher_b = replica_launcher(&stack, "replica-b", 600, 150)?;

    set_finish_fault(&stack, true).await?;
    let run_id = Uuid::now_v7();
    let error = launcher_a
        .launch(
            &alice.token,
            alice.principal_id,
            &launch_request("invalid manifest", run_id),
            Some(alice.principal_id),
        )
        .await
        .expect_err("an empty toolsets manifest fails after the run persisted");
    assert!(error.to_string().contains("manifest"), "{error}");

    let run = stack.store.run(run_id).await?.expect("the persisted run");
    assert!(
        !run.status.is_terminal(),
        "the injected finish failure left the run open"
    );
    assert_eq!(
        lease_of(&stack, run_id).await?,
        ("replica-a".into(), 1, true)
    );

    // Past one full TTL with no reconcile: a leaked driver heartbeat would
    // still be renewing the lease here.
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(
        lease_of(&stack, run_id).await?,
        ("replica-a".into(), 1, false),
        "dropping the driver guard stopped lease renewal"
    );
    set_finish_fault(&stack, false).await?;
    assert_eq!(
        launcher_b.reconcile().await?,
        1,
        "B adopts the expired run once"
    );
    let adopted = stack.store.run(run_id).await?.expect("run A");
    assert_eq!(adopted.status, RunStatus::Failed);
    assert_eq!(lease_of(&stack, run_id).await?.1, 2);

    launcher_a.shutdown_leases().await;
    launcher_b.shutdown_leases().await;
    stack.teardown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn monitor_finalize_error_keeps_output_open_until_peer_adopts_and_closes() -> TestResult {
    let (stack, _started) = boot().await?;
    install_finish_fault(&stack).await?;
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let launcher_a = replica_launcher(&stack, "replica-a", 600, 150)?;
    let launcher_b = replica_launcher(&stack, "replica-b", 600, 150)?;
    let served_a = serve_launcher(&stack, &launcher_a).await?;

    set_finish_fault(&stack, true).await?;
    let run_id = Uuid::now_v7();
    let launched = launcher_a
        .launch(
            &alice.token,
            alice.principal_id,
            &launch_request("finish will fail", run_id),
            Some(alice.principal_id),
        )
        .await
        .map_err(|e| e.to_string())?;
    let env_id = launched.into_inner().env_id.expect("env id");

    // Let the ungated stub turn finish and hit the injected finalize error.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let run = stack.store.run(run_id).await?.expect("run A");
    assert_eq!(
        run.status,
        RunStatus::Running,
        "the failed finish left the run non-terminal"
    );
    assert_eq!(
        destroy_attempts(&stack, env_id),
        0,
        "a failed finish does not tear down the environment"
    );
    assert!(
        launcher_a.live.subscribe(run_id).is_some(),
        "a failed finish must not close the live channel before a peer adopts"
    );

    let client = reqwest::Client::new();
    let mut read_a = client
        .get(format!("{}/v0/agents/{run_id}/output", served_a.base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(read_a.status(), reqwest::StatusCode::OK);
    let mut buf_a = String::new();
    let initial = read_frames(&mut read_a, &mut buf_a, 3).await?;
    assert_eq!(
        initial.iter().map(|event| event.seq).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), read_a.chunk())
            .await
            .is_err(),
        "A's output stream stays open while the run is non-terminal"
    );

    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(
        !lease_of(&stack, run_id).await?.2,
        "the monitor guard stopped lease renewal"
    );
    set_finish_fault(&stack, false).await?;
    assert_eq!(
        launcher_b.reconcile().await?,
        1,
        "B adopts and closes the run"
    );
    assert!(
        drain_to_end(&mut read_a, &mut buf_a).await?.is_empty(),
        "A's reader saw the peer's terminal close with no duplicate events"
    );
    assert_eq!(
        stack.store.run(run_id).await?.expect("run A").status,
        RunStatus::Failed
    );
    assert_eq!(destroy_attempts(&stack, env_id), 1);

    launcher_a.shutdown_leases().await;
    launcher_b.shutdown_leases().await;
    served_a.task.abort();
    stack.teardown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn reconcile_finish_error_drops_claim_heartbeat_so_peer_can_adopt() -> TestResult {
    let (stack, _started) = boot().await?;
    install_finish_fault(&stack).await?;
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let launcher_a = replica_launcher(&stack, "replica-a", 600, 150)?;
    let launcher_b = replica_launcher(&stack, "replica-b", 600, 150)?;

    let run_id = Uuid::now_v7();
    let manifest = aioverload_launcher::config::profile_manifest(
        &launcher_a.profiles["ours"],
        run_id,
        alice.principal_id,
    )?;
    let env =
        aioverload_sandbox::SandboxClient::with_bearer_token(&stack.sandbox_base, &alice.token)?
            .create_env(&manifest)
            .await?;
    let dead_lease = stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "dead owner",
            false,
            None,
            Some(alice.principal_id),
            "replica-dead",
            Duration::from_millis(50),
        )
        .await?;
    assert!(
        stack
            .store
            .mark_spawned(&dead_lease, Some(env.env_id), None)
            .await?
    );
    tokio::time::sleep(Duration::from_millis(120)).await;

    set_finish_fault(&stack, true).await?;
    let error = launcher_a
        .reconcile()
        .await
        .expect_err("the injected finish failure surfaces from reconcile");
    assert!(
        error.to_string().contains("injected finish failure"),
        "{error}"
    );
    assert_eq!(
        lease_of(&stack, run_id).await?,
        ("replica-a".into(), 2, true),
        "A claimed the run at epoch 2 but could not finish it"
    );

    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(
        !lease_of(&stack, run_id).await?.2,
        "dropping the reconcile guard stopped the claimed run's heartbeat"
    );
    set_finish_fault(&stack, false).await?;
    assert_eq!(
        launcher_b.reconcile().await?,
        1,
        "B adopts and closes the run"
    );
    assert_eq!(
        stack.store.run(run_id).await?.expect("run A").status,
        RunStatus::Failed
    );
    assert_eq!(lease_of(&stack, run_id).await?.1, 3);

    launcher_a.shutdown_leases().await;
    launcher_b.shutdown_leases().await;
    stack.teardown().await?;
    Ok(())
}
