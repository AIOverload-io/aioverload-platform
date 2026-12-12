//! The run event quotas (ADR-0027 §6), proven against the real stack:
//! the exact count/payload/byte boundaries, race-safe concurrency, the
//! silent terminal refusal, the honest legacy backfill, and the run that
//! fails explicitly — naming the limit — instead of dropping events
//! silently (A6's launcher half).

mod common;

use std::time::Duration;

use common::*;
use serde_json::json;
use uuid::Uuid;

use aioverload_launcher::config::EventsQuotaConfig;
use aioverload_launcher::state::{EventAppend, QuotaLimit, RunEvent, RunLease, RunStatus};

/// The artifact suite's boot pattern: the real stack, nothing launches
/// unless the scenario launches it.
async fn boot() -> TestResult<(Stack, Vec<Container>)> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let docker = docker
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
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

/// A quota with the given limits.
fn quota_with(max_events: i64, max_payload: i64, max_bytes: i64) -> EventsQuotaConfig {
    EventsQuotaConfig {
        max_events_per_stream: max_events,
        max_event_payload_bytes: max_payload,
        max_stream_bytes: max_bytes,
    }
}

/// One log event carrying a marker.
fn log_event(marker: &str) -> RunEvent {
    RunEvent::new(RunEvent::LOG, json!({ "marker": marker }))
}

/// The payload length the store measures for one event.
fn payload_len(event: &RunEvent) -> i64 {
    serde_json::to_vec(&event.data)
        .expect("the payload serializes")
        .len() as i64
}

/// One seeded run, directly in the store.
async fn seed_run(stack: &Stack) -> TestResult<RunLease> {
    let run_id = Uuid::now_v7();
    let lease = stack
        .store
        .create_run(
            run_id,
            Uuid::now_v7(),
            "claude-code",
            "claude-cli",
            "seeded for the quota suite",
            false,
            None,
            None,
            "local",
            Duration::from_secs(30),
        )
        .await?;
    Ok(lease)
}

/// The run's exact counters, read behind the store's back.
async fn counters(stack: &Stack, run_id: Uuid) -> TestResult<(i64, i64)> {
    let row = sqlx::query("SELECT events_count, events_bytes FROM runs WHERE id = $1")
        .bind(run_id)
        .fetch_one(stack.store.pool())
        .await?;
    Ok((
        sqlx::Row::get(&row, "events_count"),
        sqlx::Row::get(&row, "events_bytes"),
    ))
}

/// The boundary, concurrency, terminal and backfill sections, over one
/// booted stack.
#[tokio::test]
async fn the_run_event_quotas_hold() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = boundaries(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn boundaries(stack: &Stack) -> TestResult<()> {
    // --- 1. the count quota refuses at the exact boundary ---------------
    let lease = seed_run(stack).await?;
    let run_id = lease.run_id;
    let quota = quota_with(3, i64::MAX, i64::MAX);
    let mut expected_bytes = 0;
    for n in 0..3 {
        let event = log_event(&format!("event {n}"));
        expected_bytes += payload_len(&event);
        let appended = stack
            .store
            .append_event(&lease, n + 1, &event, &quota)
            .await?;
        assert_eq!(appended, EventAppend::Appended, "event {n} lands");
    }
    let refused = stack
        .store
        .append_event(&lease, 4, &log_event("one too many"), &quota)
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::Events));
    assert_eq!(counters(stack, run_id).await?, (3, expected_bytes));
    assert_eq!(stack.store.replay(run_id, 0).await?.len(), 3);
    println!("1. the count quota refuses at the exact boundary");

    // --- 2. the payload cap refuses one oversized event -----------------
    let lease = seed_run(stack).await?;
    let run_id = lease.run_id;
    let event = log_event("a perfectly ordinary event");
    let len = payload_len(&event);
    let appended = stack
        .store
        .append_event(&lease, 1, &event, &quota_with(i64::MAX, len, i64::MAX))
        .await?;
    assert_eq!(appended, EventAppend::Appended, "exactly at the cap lands");
    let oversized = log_event("a perfectly ordinary event");
    let refused = stack
        .store
        .append_event(
            &lease,
            2,
            &oversized,
            &quota_with(i64::MAX, payload_len(&oversized) - 1, i64::MAX),
        )
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::PayloadBytes));
    assert_eq!(
        counters(stack, run_id).await?,
        (1, len),
        "a refused event consumes nothing"
    );
    println!("2. the payload cap refuses one oversized event");

    // --- 3. the byte quota refuses at the exact boundary ----------------
    let lease = seed_run(stack).await?;
    let run_id = lease.run_id;
    let first = log_event("the first");
    let second = log_event("the second");
    let exact = payload_len(&first) + payload_len(&second);
    let quota = quota_with(i64::MAX, i64::MAX, exact);
    for (seq, event) in [&first, &second].into_iter().enumerate() {
        let appended = stack
            .store
            .append_event(&lease, seq as i64 + 1, event, &quota)
            .await?;
        assert_eq!(
            appended,
            EventAppend::Appended,
            "exactly at the boundary lands"
        );
    }
    let refused = stack
        .store
        .append_event(&lease, 3, &log_event("the third"), &quota)
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::Bytes));
    assert_eq!(counters(stack, run_id).await?, (2, exact));
    println!("3. the byte quota refuses at the exact boundary");

    // --- 4. a terminal run refuses silently and keeps its counters ------
    let lease = seed_run(stack).await?;
    let run_id = lease.run_id;
    let event = log_event("before the close");
    let appended = stack
        .store
        .append_event(&lease, 1, &event, &EventsQuotaConfig::default())
        .await?;
    assert_eq!(appended, EventAppend::Appended);
    assert!(
        stack
            .store
            .finish(&lease, RunStatus::Stopped, None, Some("done"))
            .await?
    );
    let refused = stack
        .store
        .append_event(
            &lease,
            2,
            &log_event("after the close"),
            &EventsQuotaConfig::default(),
        )
        .await?;
    assert_eq!(
        refused,
        EventAppend::RefusedTerminal,
        "a late event loses quietly — never a quota failure on a closed run"
    );
    assert_eq!(counters(stack, run_id).await?, (1, payload_len(&event)));
    println!("4. a terminal run refuses silently and keeps its counters");

    // --- 5. N parallel appends straddling the cap land exactly max ------
    let lease = seed_run(stack).await?;
    let run_id = lease.run_id;
    let quota = quota_with(10, i64::MAX, i64::MAX);
    let mut tasks = Vec::new();
    for n in 0..20 {
        let store = stack.store.clone();
        let lease = lease.clone();
        tasks.push(tokio::spawn(async move {
            store
                .append_event(&lease, n + 1, &log_event(&format!("racer {n}")), &quota)
                .await
        }));
    }
    let mut appended = 0;
    let mut refused = 0;
    for task in tasks {
        match task.await? {
            Ok(EventAppend::Appended) => appended += 1,
            Ok(EventAppend::RefusedQuota(QuotaLimit::Events)) => refused += 1,
            other => panic!("a racer lands or refuses on the count quota: {other:?}"),
        }
    }
    assert_eq!((appended, refused), (10, 10), "exactly the cap lands");
    let events = stack.store.replay(run_id, 0).await?;
    assert_eq!(events.len(), 10);
    let expected_bytes: i64 = events.iter().map(|event| payload_len(&event.event)).sum();
    assert_eq!(
        counters(stack, run_id).await?,
        (10, expected_bytes),
        "the counters are exact, not approximate"
    );
    println!("5. concurrent appends never pass the cap");

    // --- 6. the legacy rows get their exact counters from the backfill --
    // a scratch database on the stack's Postgres, migrated file by file to
    // the pre-quota schema — the migrator cannot stop mid-chain
    let base = stack
        .launcher_db_url
        .strip_suffix("/launcher")
        .expect("the launcher database url")
        .to_string();
    sqlx::query("CREATE DATABASE quota_backfill")
        .execute(stack.store.pool())
        .await?;
    let pool = aioverload_launcher::state::connect(&format!("{base}/quota_backfill")).await?;
    // the schema as the 0008 world knew it — the migrator cannot stop
    // mid-chain, so the pre-quota migrations apply file by file
    for migration in [
        include_str!("../migrations/0001_init.sql"),
        include_str!("../migrations/0002_stopping_and_env_destroyed.sql"),
        include_str!("../migrations/0003_run_commands.sql"),
        include_str!("../migrations/0004_command_replies.sql"),
        include_str!("../migrations/0005_service_owned_env.sql"),
        include_str!("../migrations/0006_deployments.sql"),
        include_str!("../migrations/0007_workflow_coordinates.sql"),
        include_str!("../migrations/0008_artifact_lifecycle.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&pool).await?;
    }
    let legacy_run = Uuid::now_v7();
    sqlx::query("INSERT INTO runs (id, owner_id, harness, harness_kind, prompt, status) VALUES ($1, $2, 'claude-code', 'claude-cli', 'legacy', 'running')")
        .bind(legacy_run)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await?;
    let empty_run = Uuid::now_v7();
    sqlx::query("INSERT INTO runs (id, owner_id, harness, harness_kind, prompt, status) VALUES ($1, $2, 'claude-code', 'claude-cli', 'legacy empty', 'running')")
        .bind(empty_run)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await?;
    // three legacy events with known jsonb text renderings: `{"a": 1}`
    // (8 bytes), `[1, 2]` (6), `"x"` (3)
    for (seq, payload) in [(1, "{\"a\":1}"), (2, "[1,2]"), (3, "\"x\"")] {
        sqlx::query(
            "INSERT INTO run_events (run_id, seq, kind, data) VALUES ($1, $2, 'log', $3::jsonb)",
        )
        .bind(legacy_run)
        .bind(seq)
        .bind(payload)
        .execute(&pool)
        .await?;
    }
    for migration in [
        include_str!("../migrations/0009_event_quotas.sql"),
        include_str!("../migrations/0010_initiator.sql"),
        include_str!("../migrations/0011_run_owner_leases.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&pool).await?;
    }
    let scratch = aioverload_launcher::state::Store::new(pool);
    let row = sqlx::query("SELECT events_count, events_bytes FROM runs WHERE id = $1")
        .bind(legacy_run)
        .fetch_one(scratch.pool())
        .await?;
    assert_eq!(
        (
            sqlx::Row::get::<i64, _>(&row, "events_count"),
            sqlx::Row::get::<i64, _>(&row, "events_bytes")
        ),
        (3, 17),
        "the backfill counts the legacy events exactly"
    );
    let row = sqlx::query("SELECT events_count, events_bytes FROM runs WHERE id = $1")
        .bind(empty_run)
        .fetch_one(scratch.pool())
        .await?;
    assert_eq!(
        (
            sqlx::Row::get::<i64, _>(&row, "events_count"),
            sqlx::Row::get::<i64, _>(&row, "events_bytes")
        ),
        (0, 0),
        "a run without events keeps the zero default"
    );
    // and the stream continues past the backfilled counters once the
    // pre-0011 row (NULL owner/lease) is adopted under a fresh lease
    let claimed = scratch
        .claim_expired("local", Duration::from_secs(30), false, Uuid::now_v7(), &[])
        .await?;
    let legacy_lease = claimed
        .into_iter()
        .find(|claimed| claimed.record.id == legacy_run)
        .expect("the pre-0011 run is reclaimable")
        .lease;
    let event = log_event("after the upgrade");
    let appended = scratch
        .append_event(&legacy_lease, 4, &event, &EventsQuotaConfig::default())
        .await?;
    assert_eq!(appended, EventAppend::Appended);
    let row = sqlx::query("SELECT events_count, events_bytes FROM runs WHERE id = $1")
        .bind(legacy_run)
        .fetch_one(scratch.pool())
        .await?;
    assert_eq!(
        (
            sqlx::Row::get::<i64, _>(&row, "events_count"),
            sqlx::Row::get::<i64, _>(&row, "events_bytes")
        ),
        (4, 17 + payload_len(&event))
    );
    scratch.pool().close().await;
    sqlx::query("DROP DATABASE quota_backfill")
        .execute(stack.store.pool())
        .await?;
    println!("6. the legacy rows get their exact counters from the backfill");
    Ok(())
}

/// A quota refusal fails the run explicitly — the terminal transition, the
/// destroy and the completion all land, the error names the limit and
/// nothing else, and the replay stops at exactly what recorded (A6).
#[tokio::test]
async fn a_quota_refusal_fails_the_run_naming_the_limit() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = quota_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn quota_scenario(stack: &Stack) -> TestResult<()> {
    // a launcher whose runs may record two events; the stub harness
    // streams three — the third refuses
    let run = launch_with_quota(stack, 2).await?;
    assert_quota_failed_run(stack, &run, 2).await?;

    // one event of headroom: two of the stream's events refuse — nothing
    // past the quota inserts, even with more stream behind the refusal
    let run = launch_with_quota(stack, 1).await?;
    assert_quota_failed_run(stack, &run, 1).await?;
    println!("the quota refusal failed the runs, named the limit, cleaned up");
    Ok(())
}

/// Launches an ours run through a launcher whose runs may record
/// `max_events` events, and waits for the terminal state.
async fn launch_with_quota(
    stack: &Stack,
    max_events: i64,
) -> TestResult<aioverload_launcher::state::RunRecord> {
    let mut config = test_config(
        &stack.iam_base,
        &stack.nats_url,
        &stack.sandbox_base,
        &stack.harness_base,
        "a2V5",
        "postgres://unused",
        None,
    );
    config.events_quota = quota_with(max_events, i64::MAX, i64::MAX);
    let registry = aioverload_launcher::config::HarnessRegistry::assemble(&config.catalog)?;
    let iam_client = aioverload_launcher::IamClient::new(
        &stack.iam_base,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )?;
    let launcher = aioverload_launcher::launch::Launcher::new(
        stack.store.clone(),
        iam_client,
        registry,
        std::sync::Arc::new(config),
        aioverload_launcher::launch::LauncherEvents::disabled(),
        None,
    );
    let outcome = launcher
        .launch(
            &stack.admin.token,
            stack.admin.principal_id,
            &aioverload_launcher::launch::LaunchRequest {
                harness: "ours".to_string(),
                prompt: "the quota probe".to_string(),
                profile: None,
                run_id: None,
                workspace: None,
                deployment: None,
                job_id: None,
                workflow_execution_id: None,
                step_execution_id: None,
            },
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
    let run_id = outcome.into_inner().id;
    for _ in 0..200 {
        let current = stack.store.run(run_id).await?.expect("the run exists");
        if current.status.is_terminal() {
            return Ok(current);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(format!("the run {run_id} never reached a terminal state").into())
}

/// The shared assertions of one quota-failed run: the terminal transition
/// names the limit and nothing else, exactly `want_events` events recorded
/// with exact counters, and the environment died with the run, once.
async fn assert_quota_failed_run(
    stack: &Stack,
    run: &aioverload_launcher::state::RunRecord,
    want_events: i64,
) -> TestResult<()> {
    assert_eq!(run.status, RunStatus::Failed, "the quota fails the run");
    assert_eq!(
        run.error.as_deref(),
        Some("run event quota exceeded (max_events_per_stream)"),
        "the error names the limit — and nothing else"
    );
    let events = stack.store.replay(run.id, 0).await?;
    assert_eq!(
        events.len(),
        want_events as usize,
        "no event past the quota inserts"
    );
    let seqs: Vec<i64> = events.iter().map(|event| event.seq).collect();
    assert_eq!(seqs, (1..=want_events).collect::<Vec<i64>>());
    let expected_bytes: i64 = events.iter().map(|event| payload_len(&event.event)).sum();
    assert_eq!(
        counters(stack, run.id).await?,
        (want_events, expected_bytes)
    );
    let env_id = run.env_id.expect("the run recorded its environment");
    assert_eq!(
        destroy_attempts(stack, env_id),
        1,
        "the failed run's environment is destroyed exactly once"
    );
    Ok(())
}
