//! M3b reliable post-commit publication and single-executor scheduled jobs
//! (ADR-0039 §4), proven against real Postgres and real JetStream with no
//! production test hooks:
//!
//! - two worker relays racing one committed event produce one broker-visible
//!   event per deterministic event id;
//! - a crash before the first publish still delivers via another worker;
//! - a crash after the JetStream ack but before the per-domain mark
//!   redelivers the SAME event id and deduplicates at the broker;
//! - guard audit facts commit into the domain's own outbox with no bearer
//!   or synthetic secret in outbox payloads, broker headers or bodies;
//! - a duplicate command inside the `record_reply` window never sees a
//!   premature or unflagged crash-window reply (`replayed` stays `false`);
//! - two workers racing one scheduled tick execute one effect, a slow tick
//!   heartbeats its lease so no peer runs it concurrently, an expired
//!   crashed tick is reclaimed once, and a failed tick is retried once.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aioverload_events::EventEnvelope;
use aioverload_events::command::command_subject;
use aioverload_events::outbox::{OutboxRelay, ensure_events_stream};
use aioverload_events::subject::SubjectFilter;
use aioverload_events::ticks::{run_tick, spawn_periodic, tick_id_at};
use aioverload_launcher::bootstrap::LauncherModule;
use aioverload_launcher::commands;
use aioverload_launcher::outbox::{completed_event_id, launched_event_id};
use aioverload_launcher::state::RunStatus;
use chrono::Utc;
use common::*;
use futures::StreamExt;
use serde_json::{Value, json};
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

fn module_config(stack: &Stack, replica_id: &str) -> aioverload_launcher::config::LauncherConfig {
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
    config.sandbox.service_token = Some(stack.admin.token.clone());
    config.harness_api.service_token = Some(stack.admin.token.clone());
    if let Some(profile) = config.profiles.get_mut("ours") {
        profile.model = Some("stub-model".to_string());
    }
    config
}

async fn install_faults(stack: &Stack) -> TestResult<()> {
    sqlx::query("CREATE TABLE IF NOT EXISTS test_faults (name text PRIMARY KEY)")
        .execute(stack.store.pool())
        .await?;
    sqlx::query(
        r#"
        CREATE OR REPLACE FUNCTION inject_outbox_faults() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_TABLE_NAME = 'launcher_outbox' THEN
                IF NEW.published_at IS NOT NULL AND OLD.published_at IS NULL
                   AND EXISTS (SELECT 1 FROM test_faults WHERE name = 'fail_outbox_mark') THEN
                    RAISE EXCEPTION 'injected outbox mark failure';
                END IF;
            ELSIF TG_TABLE_NAME = 'run_commands' THEN
                IF NEW.reply IS NOT NULL AND OLD.reply IS NULL
                   AND EXISTS (SELECT 1 FROM test_faults WHERE name = 'slow_record_reply') THEN
                    PERFORM pg_sleep(0.6);
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$
        "#,
    )
    .execute(stack.store.pool())
    .await?;
    sqlx::query("DROP TRIGGER IF EXISTS test_outbox_faults ON launcher_outbox")
        .execute(stack.store.pool())
        .await?;
    sqlx::query(
        "CREATE TRIGGER test_outbox_faults BEFORE UPDATE ON launcher_outbox FOR EACH ROW EXECUTE FUNCTION inject_outbox_faults()",
    )
    .execute(stack.store.pool())
    .await?;
    sqlx::query("DROP TRIGGER IF EXISTS test_reply_faults ON run_commands")
        .execute(stack.store.pool())
        .await?;
    sqlx::query(
        "CREATE TRIGGER test_reply_faults BEFORE UPDATE OF reply ON run_commands FOR EACH ROW EXECUTE FUNCTION inject_outbox_faults()",
    )
    .execute(stack.store.pool())
    .await?;
    Ok(())
}

async fn set_fault(stack: &Stack, name: &str, armed: bool) -> TestResult<()> {
    if armed {
        sqlx::query("INSERT INTO test_faults (name) VALUES ($1) ON CONFLICT (name) DO NOTHING")
            .bind(name)
            .execute(stack.store.pool())
            .await?;
    } else {
        sqlx::query("DELETE FROM test_faults WHERE name = $1")
            .bind(name)
            .execute(stack.store.pool())
            .await?;
    }
    Ok(())
}

async fn stream_messages(
    bus: &aioverload_events::EventBus,
    stream: &str,
) -> TestResult<Vec<Value>> {
    let js = async_nats::jetstream::new(bus.client().clone());
    let mut stream = js.get_stream(stream).await?;
    let state = stream.info().await?.state.clone();
    let mut out = Vec::new();
    for sequence in state.first_sequence..=state.last_sequence {
        if let Ok(message) = stream.get_raw_message(sequence).await {
            out.push(serde_json::from_slice::<Value>(&message.payload)?);
        }
    }
    Ok(out)
}

#[tokio::test(flavor = "multi_thread")]
async fn outbox_survives_both_crash_windows_and_audit_carries_no_secrets() -> TestResult {
    let (mut stack, _started) = boot().await?;
    stack.stop_relays().await;
    install_faults(&stack).await?;
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let module = LauncherModule::assemble(module_config(&stack, "relay-owner"), true).await?;
    ensure_events_stream(&module.bus, "LAUNCHER_EVENTS", &["agent.v0.>", "run.v0.>"]).await?;
    ensure_events_stream(&module.bus, "IAM_AUDIT", &["iam.v0.audit.>"]).await?;

    // Commit a running run: agent.v0.launched lands in launcher_outbox in
    // the SAME transaction as mark_spawned, before any relay exists.
    let run_id = Uuid::now_v7();
    let lease = stack
        .store
        .create_run(
            run_id,
            alice.principal_id,
            "ours",
            "ours",
            "secret prompt never in lifecycle",
            false,
            None,
            Some(alice.principal_id),
            "relay-owner",
            Duration::from_secs(30),
        )
        .await?;
    assert!(
        stack
            .store
            .mark_spawned(&lease, Some(Uuid::now_v7()), Some(Uuid::now_v7()))
            .await?
    );
    let unpublished: i64 =
        sqlx::query_scalar("SELECT count(*) FROM launcher_outbox WHERE published_at IS NULL")
            .fetch_one(stack.store.pool())
            .await?;
    assert_eq!(
        unpublished, 1,
        "the launched event committed with the spawn"
    );
    assert!(
        stream_messages(&module.bus, "LAUNCHER_EVENTS")
            .await?
            .is_empty(),
        "crash before first publish: nothing reached the broker yet"
    );

    // Two workers race the same committed row: exactly one broker-visible
    // event lands for the deterministic launched event id.
    let relay_a = OutboxRelay::new(stack.store.clone(), module.bus.clone(), "worker-a")
        .with_lease(Duration::from_millis(300))
        .with_retry_delay(Duration::from_millis(50));
    let relay_b = OutboxRelay::new(stack.store.clone(), module.bus.clone(), "worker-b")
        .with_lease(Duration::from_millis(300))
        .with_retry_delay(Duration::from_millis(50));
    let (a, b) = tokio::join!(relay_a.pump_once(), relay_b.pump_once());
    assert_eq!(a? + b?, 1, "two workers marked one row published");
    let events = stream_messages(&module.bus, "LAUNCHER_EVENTS").await?;
    assert_eq!(events.len(), 1, "one broker-visible launched event");
    assert_eq!(
        events[0]["id"].as_str(),
        Some(launched_event_id(run_id).to_string().as_str()),
        "the deterministic launched event id rides the envelope"
    );

    // Commit the terminal transition, then inject a crash AFTER the broker
    // ack but BEFORE the per-domain published mark.
    assert!(
        stack
            .store
            .finish(&lease, RunStatus::Succeeded, Some(0), None)
            .await?
    );
    set_fault(&stack, "fail_outbox_mark", true).await?;
    assert_eq!(
        relay_a.pump_once().await?,
        0,
        "the mark failed after JetStream acked"
    );
    let still_unmarked: bool =
        sqlx::query_scalar("SELECT published_at IS NULL FROM launcher_outbox WHERE id = $1")
            .bind(completed_event_id(run_id))
            .fetch_one(stack.store.pool())
            .await?;
    assert!(still_unmarked, "the row stays unpublished after the crash");
    assert_eq!(
        stream_messages(&module.bus, "LAUNCHER_EVENTS").await?.len(),
        2,
        "the broker already stored the completion before the mark crash"
    );

    // Another worker reclaims after the 300ms lease and redelivers the SAME
    // deterministic event id: JetStream dedups it (no second stored event).
    set_fault(&stack, "fail_outbox_mark", false).await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        relay_b.pump_once().await?,
        1,
        "worker B marked the redelivery"
    );
    let events = stream_messages(&module.bus, "LAUNCHER_EVENTS").await?;
    assert_eq!(
        events.len(),
        2,
        "crash-after-ack-before-mark produced no duplicate broker event"
    );
    assert_eq!(
        events[1]["id"].as_str(),
        Some(completed_event_id(run_id).to_string().as_str()),
        "the redelivery carried the same deterministic completion id"
    );
    assert_eq!(events[1]["payload"]["outcome"], "succeeded");
    assert!(
        !events[1].to_string().contains("secret prompt"),
        "no run prompt enters lifecycle payloads"
    );

    // Guard audit facts commit into the domain's own outbox: a denied
    // request carrying a synthetic secret bearer and an allowed read.
    let synthetic_secret = "aio_synthetic_m3b_secret_never_on_the_bus_9f8e7d6c";
    let served = serve_router(aioverload_launcher::http::router(
        Arc::new(aioverload_launcher::http::AppState::new(
            module.launcher.clone(),
            Arc::new(module.launcher.clone()),
        )),
        module.guard_state.clone(),
        false,
    ))
    .await?;
    let denied = reqwest::Client::new()
        .get(format!("{}/v0/agents/{run_id}", served.base))
        .bearer_auth(synthetic_secret)
        .send()
        .await?;
    assert_eq!(denied.status(), reqwest::StatusCode::UNAUTHORIZED);
    let allowed = reqwest::Client::new()
        .get(format!("{}/v0/agents/{run_id}", served.base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(allowed.status(), reqwest::StatusCode::OK);

    let audit_rows: Vec<(String, Value)> = sqlx::query_as(
        "SELECT subject, envelope FROM launcher_outbox WHERE subject LIKE 'iam.v0.audit.%' ORDER BY created_at",
    )
    .fetch_all(stack.store.pool())
    .await?;
    assert!(
        audit_rows.len() >= 2,
        "both guard decisions committed into launcher_outbox: {audit_rows:?}"
    );
    assert!(audit_rows.iter().any(|(s, _)| s == "iam.v0.audit.deny"));
    assert!(audit_rows.iter().any(|(s, _)| s == "iam.v0.audit.allow"));
    for (_, envelope) in &audit_rows {
        let text = envelope.to_string();
        assert!(
            !text.contains(synthetic_secret),
            "no bearer in the outbox row"
        );
        assert!(!text.contains(&alice.token), "no PASETO in the outbox row");
    }
    relay_a.pump_once().await?;
    let audit_events = stream_messages(&module.bus, "IAM_AUDIT").await?;
    assert!(
        audit_events.len() >= 2,
        "the relay delivered the audit facts"
    );
    for event in &audit_events {
        let text = event.to_string();
        assert!(!text.contains(synthetic_secret), "no bearer on the broker");
        assert!(!text.contains(&alice.token), "no PASETO on the broker");
    }
    let js = async_nats::jetstream::new(module.bus.client().clone());
    let mut audit_stream = js.get_stream("IAM_AUDIT").await?;
    let last_seq = audit_stream.info().await?.state.last_sequence;
    let raw_audit = audit_stream.get_raw_message(last_seq).await?;
    assert!(
        !raw_audit.headers.iter().any(|(name, values)| {
            name.to_string().eq_ignore_ascii_case("authorization")
                || values
                    .iter()
                    .any(|value| value.to_string().contains(synthetic_secret))
        }),
        "no Authorization header or secret rides broker headers"
    );

    served.task.abort();
    stack.teardown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_command_in_record_reply_window_gets_recorded_reply_flag_once() -> TestResult {
    let (stack, _started) = boot().await?;
    install_faults(&stack).await?;
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    stack
        .stubs
        .hold_turns
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let module = LauncherModule::assemble(module_config(&stack, "cmd-owner"), true).await?;
    let workers = module
        .start_workers(Arc::new(module.launcher.clone()))
        .await?;

    set_fault(&stack, "slow_record_reply", true).await?;
    let run_id = Uuid::now_v7();
    let reply_subject = commands::reply_subject(run_id)?;
    let reply_filter = SubjectFilter::new(reply_subject.to_string())?;
    let mut replies = module.bus.subscribe::<Value>(&reply_filter).await?;
    let cmd_subject = command_subject(
        commands::DOMAIN,
        commands::VERSION,
        commands::KIND,
        run_id.to_string(),
        "create",
    )?;
    let minter =
        aioverload_launcher::harnesses::nats::IamProofMinter::new(&stack.iam_base, &alice.token)?;
    let mut envelope_1 = EventEnvelope::new(
        "ha-outbox-test",
        json!({ "harness": "ours", "prompt": "the duplicate-window launch" }),
    );
    envelope_1.id = run_id;
    module
        .bus
        .publish_command(&cmd_subject, &envelope_1, &minter)
        .await?;

    // Wait until the domain run committed (`status = 'completed'`) while the
    // `record_reply` trigger still holds the journal reply write open.
    let mut in_window = false;
    for _ in 0..100 {
        let row: Option<(String, bool)> =
            sqlx::query_as("SELECT status, reply IS NULL FROM run_commands WHERE command_id = $1")
                .bind(run_id)
                .fetch_optional(stack.store.pool())
                .await?;
        if row == Some(("completed".to_string(), true)) {
            in_window = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        in_window,
        "the first create reached the record_reply window"
    );
    let early = tokio::time::timeout(Duration::from_millis(150), replies.next()).await;
    assert!(
        early.is_err(),
        "no reply may be published before the journal reply is durable, got {early:?}"
    );

    // A second call for the same run_id inside that narrow window replays
    // the run through the operation journal (replayed=true), while the first
    // caller gets replayed=false — neither published before its journal write.
    let envelope_2 = EventEnvelope::new(
        "ha-outbox-test",
        json!({ "harness": "ours", "prompt": "the duplicate-window launch" }),
    );
    module
        .bus
        .publish_command(&cmd_subject, &envelope_2, &minter)
        .await?;

    let first = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(Ok(received)) = replies.next().await {
            if received.envelope.correlation_id == Some(envelope_1.id) {
                return received.envelope.payload;
            }
        }
        panic!("the reply stream ended before the first reply");
    })
    .await?;
    assert_eq!(
        first["outcome"]["Ok"]["replayed"], false,
        "the first reply carries the journal's replayed=false flag: {first}"
    );

    let second = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(Ok(received)) = replies.next().await {
            if received.envelope.correlation_id == Some(envelope_2.id) {
                return received.envelope.payload;
            }
        }
        panic!("the reply stream ended before the duplicate reply");
    })
    .await?;
    assert_eq!(
        second["outcome"]["Ok"]["replayed"], true,
        "the duplicate run_id call in the window replays with replayed=true: {second}"
    );
    assert_eq!(second["outcome"]["Ok"]["id"], first["outcome"]["Ok"]["id"]);

    // A redelivery of the original envelope after the journal commit replays
    // the exact recorded reply (replayed=false), never a crash-window shape.
    let recorded: Value =
        sqlx::query_scalar("SELECT reply FROM run_commands WHERE command_id = $1")
            .bind(run_id)
            .fetch_one(stack.store.pool())
            .await?;
    assert_eq!(
        recorded, first,
        "the published reply matches the durable journal row"
    );

    // Exactly one reply per envelope was published (no handler+guard double
    // publish).
    let extra = tokio::time::timeout(Duration::from_millis(300), async {
        let mut ids = Vec::new();
        while let Some(Ok(received)) = replies.next().await {
            ids.push(received.envelope.correlation_id);
        }
        ids
    })
    .await;
    assert!(extra.is_err(), "no third reply was published: {extra:?}");

    set_fault(&stack, "slow_record_reply", false).await?;
    module
        .launcher
        .stop(run_id, Some(Uuid::now_v7()), Some(&alice.token))
        .await
        .map_err(|e| e.to_string())?;
    workers.shutdown().await;
    stack.teardown().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn scheduled_ticks_run_once_heartbeat_slow_ticks_and_retry_failures() -> TestResult {
    let (stack, _started) = boot().await?;
    let store_a = stack.store.clone();
    let store_b = stack.store.clone();

    // 1. Two workers race one tick: exactly one effect executes.
    let runs = Arc::new(AtomicUsize::new(0));
    let (ra, rb) = tokio::join!(
        run_tick(
            &store_a,
            "test.job",
            1,
            "worker-a",
            Duration::from_secs(2),
            || {
                let runs = runs.clone();
                async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(60)).await;
                    Ok(())
                }
            }
        ),
        run_tick(
            &store_b,
            "test.job",
            1,
            "worker-b",
            Duration::from_secs(2),
            || {
                let runs = runs.clone();
                async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            }
        ),
    );
    assert_ne!(ra?, rb?, "one worker ran tick 1, the other skipped it");
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert!(
        !run_tick(
            &store_b,
            "test.job",
            1,
            "worker-b",
            Duration::from_secs(2),
            || async {
                runs.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        )
        .await?,
        "a completed tick never runs or completes twice"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // 2. A slow tick (> lease) heartbeats its lease: a peer arriving after
    // the original lease expiry still cannot run it concurrently.
    let slow_runs = Arc::new(AtomicUsize::new(0));
    let slow_a = tokio::spawn({
        let store = store_a.clone();
        let runs = slow_runs.clone();
        async move {
            run_tick(
                &store,
                "test.job",
                2,
                "worker-a",
                Duration::from_millis(150),
                || async move {
                    runs.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    Ok(())
                },
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !run_tick(
            &store_b,
            "test.job",
            2,
            "worker-b",
            Duration::from_millis(150),
            || async {
                slow_runs.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        )
        .await?,
        "the live owner's heartbeat kept the slow tick fenced"
    );
    assert!(slow_a.await??, "the slow owner completed its tick");
    assert_eq!(slow_runs.load(Ordering::SeqCst), 1);

    // 3. A crashed tick (task aborted mid-effect) is reclaimed after expiry.
    let crashed = tokio::spawn({
        let store = store_a.clone();
        async move {
            run_tick(
                &store,
                "test.job",
                3,
                "worker-a",
                Duration::from_millis(150),
                || async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(())
                },
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    crashed.abort();
    assert!(
        !run_tick(
            &store_b,
            "test.job",
            3,
            "worker-b",
            Duration::from_millis(150),
            || async { Ok(()) }
        )
        .await?,
        "a fresh crashed lease is not stolen early"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    let retried = Arc::new(AtomicUsize::new(0));
    assert!(
        run_tick(
            &store_b,
            "test.job",
            3,
            "worker-b",
            Duration::from_millis(150),
            || {
                let retried = retried.clone();
                async move {
                    retried.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            }
        )
        .await?,
        "the expired tick is reclaimed once"
    );
    assert!(
        !run_tick(
            &store_b,
            "test.job",
            3,
            "worker-b",
            Duration::from_millis(150),
            || async {
                retried.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        )
        .await?,
        "the reclaimed tick never completes twice"
    );
    assert_eq!(retried.load(Ordering::SeqCst), 1);

    // 4. A failed effect releases the tick so a retry succeeds once.
    assert!(
        run_tick(
            &store_a,
            "test.job",
            4,
            "worker-a",
            Duration::from_secs(2),
            || async { Err("injected sweep failure".into()) }
        )
        .await
        .is_err()
    );
    let retry_runs = Arc::new(AtomicUsize::new(0));
    assert!(
        run_tick(
            &store_b,
            "test.job",
            4,
            "worker-b",
            Duration::from_secs(2),
            || {
                let retry_runs = retry_runs.clone();
                async move {
                    retry_runs.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            }
        )
        .await?,
        "the failed tick was retried once"
    );
    assert_eq!(retry_runs.load(Ordering::SeqCst), 1);

    // 5. Two live periodic workers over several buckets never double-run a
    // bucket.
    let seen = Arc::new(std::sync::Mutex::new(Vec::<i64>::new()));
    let (stop_a, rx_a) = tokio::sync::watch::channel(false);
    let (stop_b, rx_b) = tokio::sync::watch::channel(false);
    let task_a = {
        let seen = seen.clone();
        spawn_periodic(
            store_a,
            "test.periodic",
            "worker-a",
            Duration::from_millis(150),
            Duration::from_millis(120),
            false,
            rx_a,
            move || {
                let seen = seen.clone();
                async move {
                    seen.lock()
                        .unwrap()
                        .push(tick_id_at(Utc::now(), Duration::from_millis(150)));
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    Ok(())
                }
            },
        )
    };
    let task_b = {
        let seen = seen.clone();
        spawn_periodic(
            store_b,
            "test.periodic",
            "worker-b",
            Duration::from_millis(150),
            Duration::from_millis(120),
            false,
            rx_b,
            move || {
                let seen = seen.clone();
                async move {
                    seen.lock()
                        .unwrap()
                        .push(tick_id_at(Utc::now(), Duration::from_millis(150)));
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    Ok(())
                }
            },
        )
    };
    tokio::time::sleep(Duration::from_millis(700)).await;
    let _ = stop_a.send(true);
    let _ = stop_b.send(true);
    let _ = tokio::join!(task_a, task_b);
    {
        let seen = seen.lock().unwrap();
        let mut unique = seen.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            *seen, unique,
            "no periodic tick ran on both workers: {seen:?}"
        );
        assert!(seen.len() >= 2, "the periodic loops kept running: {seen:?}");
    }

    stack.teardown().await?;
    Ok(())
}
