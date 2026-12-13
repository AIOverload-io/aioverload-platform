//! The launcher retention suite (ADR-0027 §4 and §6): destructive,
//! disabled by default, honest about its crash windows.
//!
//! - A8: with the default config every loop deletes nothing across a full
//!   interval, nothing spawns at all, and there is no startup sweep;
//! - A9: the tombstone-first artifact sweep — first-writer-wins under
//!   concurrent sweepers, the crashed pass's keys re-deleted by the next
//!   pass (idempotent), the 410 grace before the hard delete, the terminal
//!   -run-only selection, legacy NULL rows never selected, the runs rows
//!   and the command journal never touched;
//! - A10: the orphan pass — the young-object grace, the reference check
//!   (live AND tombstoned rows), the prefix confinement;
//! - A7: the run-event purge — terminal + delay only, bounded batches, the
//!   counters staying historical, the journals intact;
//! - the read route driven by the sweep: 200 → 410 → 404;
//! - A13: the sweep logs carry classes, counts and keys — never payloads,
//!   never credentials;
//! - the upload expiry mapping of ADR-0027 §2 through the real stack.
//!
//! The sweeps take their `now` as a parameter: every scenario drives
//! explicit timestamps — no sleeping, no guessing. The stack is the real
//! one (Postgres, NATS, iam in process, the guarded launcher daemon); rows
//! are seeded directly through the store and objects through the
//! in-memory object store, exactly like the artifact suite.

mod common;

use std::sync::Arc;

use aioverload_launcher::artifacts::{
    Artifacts, CHANGE_SET, CLASS_CHANGE_SET, CLASS_RUN_OUTPUT, EVENT_LOG, OUTPUT_LOG,
};
use aioverload_launcher::config::{EventsQuotaConfig, EventsRetentionConfig, RetentionConfig};
use aioverload_launcher::retention::{self, RetentionLoops};
use aioverload_launcher::state::{ArtifactMeta, BeginCommand, EventAppend, RunEvent, RunStatus};
use aioverload_shared::object_store::path::Path;
use aioverload_shared::object_store::{ObjectStoreExt, PutPayload};
use chrono::{DateTime, Duration, Utc};
use common::{
    ALICE_NAME, ALICE_PASSWORD, Container, Stack, TestResult, boot_stack, remove_container,
};
use serde_json::json;
use sha2::Digest;
use uuid::Uuid;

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

/// A microsecond-precision now: Postgres `timestamptz` stores
/// microseconds, so the swept timestamps round-trip exactly.
fn precise_now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).expect("a valid instant")
}

/// The ns→µs flake, pinned deterministically: a raw `Utc::now()` can sit
/// up to 999 ns past the microsecond a `timestamptz` round trip keeps
/// (sqlx truncates on encode), so a persisted instant can read back
/// strictly BEFORE a raw bound captured in the same microsecond — exactly
/// how the expiry bounds flaked in CI. Bounds captured with
/// `precise_now` compare at the storage precision: truncation is
/// monotone, so the order is preserved exactly, with no tolerance.
#[test]
fn a_raw_capture_can_land_past_the_microsecond_the_store_keeps() {
    // 999 ns into one microsecond — the worst case
    let raw = DateTime::from_timestamp_micros(1_800_000_000_000_000).expect("a valid instant")
        + Duration::nanoseconds(999);
    let round_tripped =
        DateTime::from_timestamp_micros(raw.timestamp_micros()).expect("a valid instant");
    assert!(
        round_tripped < raw,
        "the store keeps microseconds: the round trip drops the 999 ns"
    );
    // the same instant truncated as a bound never crosses the stored value
    let bound = DateTime::from_timestamp_micros(raw.timestamp_micros()).expect("a valid instant");
    assert!(
        round_tripped >= bound,
        "truncated bounds preserve the order — no tolerance needed"
    );
    // and precise_now itself is microsecond-aligned
    assert_eq!(precise_now().timestamp_subsec_nanos() % 1_000, 0);
}

/// One seeded run, directly in the store.
async fn seed_run(stack: &Stack, owner: Uuid) -> TestResult<Uuid> {
    let run_id = Uuid::now_v7();
    stack
        .store
        .create_run(
            run_id,
            owner,
            "claude-code",
            "claude-cli",
            "seeded for the retention suite",
            false,
            None,
            None,
            "local",
            std::time::Duration::from_secs(30),
        )
        .await?;
    Ok(run_id)
}

fn seeded_lease(run_id: Uuid) -> aioverload_launcher::state::RunLease {
    aioverload_launcher::state::RunLease {
        run_id,
        owner_replica_id: "local".into(),
        fencing_epoch: 1,
    }
}

/// Closes a seeded run and backdates its `finished_at` — the purge's
/// terminal + delay selection needs an old terminal instant.
async fn finish_run(stack: &Stack, run_id: Uuid, finished_at: DateTime<Utc>) -> TestResult<()> {
    let closed = stack
        .store
        .finish(&seeded_lease(run_id), RunStatus::Succeeded, Some(0), None)
        .await?;
    assert!(closed, "the seeded run closes");
    sqlx::query("UPDATE runs SET finished_at = $2 WHERE id = $1")
        .bind(run_id)
        .bind(finished_at)
        .execute(stack.store.pool())
        .await?;
    Ok(())
}

/// One seeded artifact with an explicit expiry (or none — the legacy
/// shape), its object in the store.
async fn seed_artifact(
    stack: &Stack,
    run_id: Uuid,
    kind: &str,
    retention_class: &str,
    body: &[u8],
    expires_at: Option<DateTime<Utc>>,
) -> TestResult<(Uuid, String)> {
    let artifact_id = Uuid::now_v7();
    let key = format!("test/runs/{run_id}/{kind}-{artifact_id}.jsonl");
    stack
        .object_store
        .put(&Path::from(key.as_str()), PutPayload::from(body.to_vec()))
        .await?;
    let content_type = if retention_class == CLASS_CHANGE_SET {
        "application/json"
    } else {
        "application/x-ndjson"
    };
    let meta = ArtifactMeta {
        sha256: sha2::Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        content_type: content_type.to_string(),
        schema_version: 1,
        retention_class: retention_class.to_string(),
        expires_at,
    };
    stack
        .store
        .add_artifact(
            artifact_id,
            run_id,
            kind,
            &key,
            Some(body.len() as i64),
            &meta,
        )
        .await?;
    Ok((artifact_id, key))
}

/// Whether an object exists in the store.
async fn object_exists(stack: &Stack, key: &str) -> TestResult<bool> {
    match stack.object_store.head(&Path::from(key)).await {
        Ok(_) => Ok(true),
        Err(aioverload_shared::object_store::Error::NotFound { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// The row's tombstone marker; the row must exist.
async fn deleted_at_of(
    stack: &Stack,
    run_id: Uuid,
    artifact_id: Uuid,
) -> TestResult<Option<DateTime<Utc>>> {
    let lookup = stack
        .store
        .artifact(run_id, artifact_id)
        .await?
        .expect("the artifact row exists");
    Ok(lookup.deleted_at)
}

/// The run's exact event counters, read behind the store's back.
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

/// One log event carrying a marker.
fn log_event(marker: &str) -> RunEvent {
    RunEvent::new(RunEvent::LOG, json!({ "marker": marker }))
}

/// The enabled retention config with the documented defaults.
fn enabled_retention() -> RetentionConfig {
    RetentionConfig {
        enabled: true,
        ..RetentionConfig::default()
    }
}

/// A8 — the disabled default: with the default config every loop runs
/// zero deletes across a full interval (rows and objects intact even 400
/// days out), nothing spawns, an `interval_secs` of 0 disables the loop
/// entirely, and there is no startup sweep.
#[tokio::test]
async fn the_disabled_default_deletes_nothing_and_never_sweeps_at_boot() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = disabled_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn disabled_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let run_id = seed_run(stack, Uuid::now_v7()).await?;
    for seq in 1..=3 {
        let appended = stack
            .store
            .append_event(
                &seeded_lease(run_id),
                seq,
                &log_event(&format!("event {seq}")),
                &EventsQuotaConfig::default(),
            )
            .await?;
        assert_eq!(appended, EventAppend::Appended);
    }
    finish_run(stack, run_id, now - Duration::days(100)).await?;
    let (expired, expired_key) = seed_artifact(
        stack,
        run_id,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"expired long ago",
        Some(now - Duration::hours(1)),
    )
    .await?;
    let orphan_key = format!("test/runs/{run_id}/orphan.jsonl");
    stack
        .object_store
        .put(
            &Path::from(orphan_key.as_str()),
            PutPayload::from_static(b"orphan"),
        )
        .await?;

    // the default config: every switch off — nothing deletes, even with
    // everything expired and 400 days on the clock
    let retention = RetentionConfig::default();
    let events = EventsRetentionConfig::default();
    let artifacts = Artifacts::new(stack.object_store.clone(), "test");
    let far = now + Duration::days(400);
    let report = retention::sweep_artifacts(&stack.store, &artifacts, &retention, far).await?;
    assert!(
        report.is_quiet(),
        "the disabled artifact sweep deletes nothing: {report:?}"
    );
    assert_eq!(
        retention::sweep_orphans(&stack.store, &artifacts, &retention, far).await?,
        0,
        "the disabled orphan pass deletes nothing"
    );
    assert_eq!(
        retention::sweep_run_events(&stack.store, &events, far).await?,
        0,
        "the disabled purge deletes nothing"
    );
    assert_eq!(deleted_at_of(stack, run_id, expired).await?, None);
    assert!(object_exists(stack, &expired_key).await?);
    assert!(object_exists(stack, &orphan_key).await?);
    assert_eq!(stack.store.replay(run_id, 0).await?.len(), 3);

    // nothing spawns with the default config
    let loops = RetentionLoops::start(
        stack.store.clone(),
        Some(artifacts.clone()),
        retention,
        events,
        "retention-test".to_string(),
    );
    assert!(!loops.is_active(), "the disabled default spawns no loop");
    loops.shutdown().await;

    // an interval of 0 disables the loop entirely, even enabled
    let no_loop = RetentionLoops::start(
        stack.store.clone(),
        Some(artifacts.clone()),
        RetentionConfig {
            enabled: true,
            interval_secs: 0,
            ..RetentionConfig::default()
        },
        EventsRetentionConfig {
            enabled: true,
            interval_secs: 0,
            ..EventsRetentionConfig::default()
        },
        "retention-test".to_string(),
    );
    assert!(!no_loop.is_active(), "interval 0 disables the loops");
    no_loop.shutdown().await;

    // the no-startup-sweep proof: enabled loops with a long interval
    // delete nothing before their first full interval
    let loops = RetentionLoops::start(
        stack.store.clone(),
        Some(artifacts),
        RetentionConfig {
            interval_secs: 3_600,
            ..enabled_retention()
        },
        EventsRetentionConfig {
            interval_secs: 3_600,
            ..EventsRetentionConfig::default()
        },
        "retention-test".to_string(),
    );
    assert!(loops.is_active(), "the opted-in loops run");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        deleted_at_of(stack, run_id, expired).await?,
        None,
        "no startup sweep: the expired row survives the boot"
    );
    assert!(object_exists(stack, &expired_key).await?);
    assert!(object_exists(stack, &orphan_key).await?);
    assert_eq!(stack.store.replay(run_id, 0).await?.len(), 3);
    loops.shutdown().await;
    Ok(())
}

/// A1's retention half through the real stack: new uploads compute
/// `expires_at` from the sink's policy — NULL while the class is kept
/// forever, `now + class duration` when enabled, per class.
#[tokio::test]
async fn new_uploads_compute_their_expiry_from_the_policy() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = expiry_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn expiry_scenario(stack: &Stack) -> TestResult<()> {
    let run_id = seed_run(stack, Uuid::now_v7()).await?;
    let record_of = |key: &str| {
        let store = stack.store.clone();
        let key = key.to_string();
        async move {
            store
                .artifacts(run_id)
                .await?
                .into_iter()
                .find(|record| record.uri == key)
                .ok_or_else(|| {
                    let error: Box<dyn std::error::Error + Send + Sync> =
                        format!("the artifact `{key}` is recorded").into();
                    error
                })
        }
    };

    // the default (disabled) policy: every expiry stays NULL
    let plain = Artifacts::new(stack.object_store.clone(), "test");
    let key = plain
        .upload(&stack.store, run_id, OUTPUT_LOG, b"plain")
        .await?;
    assert_eq!(record_of(&key).await?.expires_at, None);

    // the enabled policy: now + the class duration. The bounds are
    // captured at the storage precision: sqlx truncates the
    // sub-microsecond nanoseconds when encoding a timestamptz, so a raw
    // `Utc::now()` bound can sit up to 999 ns past the microsecond the
    // stored expiry keeps — and the stored value then reads back BELOW
    // the bound (the CI flake). Truncating both bounds keeps the
    // comparison exact: truncation is monotone, no tolerance involved.
    let armed =
        Artifacts::new(stack.object_store.clone(), "test").with_retention(enabled_retention());
    let before = precise_now();
    let key = armed
        .upload(&stack.store, run_id, OUTPUT_LOG, b"armed")
        .await?;
    let change_set = aioverload_events::action::ChangeSet {
        files: vec![aioverload_events::action::ChangeSetFile {
            path: "src/lib.rs".to_string(),
            content_base64: {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(b"fn main() {}")
            },
        }],
        deletions: Vec::new(),
    };
    let change_key = armed
        .upload_change_set(&stack.store, run_id, &change_set)
        .await?;
    let after = precise_now();
    let expires = record_of(&key)
        .await?
        .expires_at
        .expect("the enabled policy computes the expiry");
    assert!(
        expires >= before + Duration::days(90) && expires <= after + Duration::days(90),
        "run-output expires at now + 90 days: {expires}"
    );
    let expires = record_of(&change_key)
        .await?
        .expires_at
        .expect("the change-set expires too");
    assert!(
        expires >= before + Duration::days(365) && expires <= after + Duration::days(365),
        "the change-set provenance keeps a year: {expires}"
    );

    // a zeroed class keeps its NULL even when the master switch is on
    let zeroed =
        Artifacts::new(stack.object_store.clone(), "test").with_retention(RetentionConfig {
            run_events_days: 0,
            ..enabled_retention()
        });
    let key = zeroed
        .upload(&stack.store, run_id, EVENT_LOG, b"kept forever")
        .await?;
    assert_eq!(
        record_of(&key).await?.expires_at,
        None,
        "a class duration of 0 keeps the class forever"
    );
    Ok(())
}

/// A9 + the selection rules: tombstone-first, first-writer-wins, the
/// crashed pass healed, the grace before the hard delete — and only
/// expired artifacts of terminal runs are ever selected.
#[tokio::test]
async fn the_artifact_sweep_tombstones_deletes_and_hard_deletes() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = artifact_sweep_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn artifact_sweep_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let terminal = seed_run(stack, Uuid::now_v7()).await?;
    finish_run(stack, terminal, now - Duration::days(100)).await?;
    let active = seed_run(stack, Uuid::now_v7()).await?;

    // the terminal run's command journal: never selected
    let command_id = Uuid::now_v7();
    let begin = stack
        .store
        .begin_command(
            command_id,
            terminal,
            "stop",
            "retention-suite",
            std::time::Duration::from_secs(60),
        )
        .await?;
    assert!(matches!(begin, BeginCommand::Fresh));

    // one expired artifact per class on the terminal run
    let (expired_output, expired_output_key) = seed_artifact(
        stack,
        terminal,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"old output",
        Some(now - Duration::hours(2)),
    )
    .await?;
    let (expired_change, expired_change_key) = seed_artifact(
        stack,
        terminal,
        CHANGE_SET,
        CLASS_CHANGE_SET,
        b"old change-set",
        Some(now - Duration::hours(1)),
    )
    .await?;
    // an unexpired artifact, a legacy NULL row, and an expired artifact on
    // a NON-terminal run: never selected
    let (future, future_key) = seed_artifact(
        stack,
        terminal,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"fresh",
        Some(now + Duration::days(90)),
    )
    .await?;
    let (legacy, legacy_key) = seed_artifact(
        stack,
        terminal,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"legacy",
        None,
    )
    .await?;
    let (active_expired, active_expired_key) = seed_artifact(
        stack,
        active,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"active",
        Some(now - Duration::hours(1)),
    )
    .await?;

    let artifacts = Artifacts::new(stack.object_store.clone(), "test");
    let config = enabled_retention();

    // pass 1: tombstone + object delete; nothing is past the grace yet
    let report = retention::sweep_artifacts(&stack.store, &artifacts, &config, now).await?;
    assert_eq!(report.tombstoned.get(CLASS_RUN_OUTPUT), Some(&1));
    assert_eq!(report.tombstoned.get(CLASS_CHANGE_SET), Some(&1));
    assert_eq!(report.rows_hard_deleted, 0, "nothing past the grace yet");
    assert_eq!(
        deleted_at_of(stack, terminal, expired_output).await?,
        Some(now)
    );
    assert_eq!(
        deleted_at_of(stack, terminal, expired_change).await?,
        Some(now)
    );
    assert!(!object_exists(stack, &expired_output_key).await?);
    assert!(!object_exists(stack, &expired_change_key).await?);
    for (run, id, key) in [
        (terminal, future, future_key.clone()),
        (terminal, legacy, legacy_key.clone()),
        (active, active_expired, active_expired_key.clone()),
    ] {
        assert_eq!(
            deleted_at_of(stack, run, id).await?,
            None,
            "only expired artifacts of terminal runs are selected"
        );
        assert!(object_exists(stack, &key).await?, "{key} survives");
    }
    // the runs rows and the command journal are untouched
    assert!(stack.store.run(terminal).await?.is_some());
    assert!(stack.store.run(active).await?.is_some());
    let journal = sqlx::query("SELECT COUNT(*) AS n FROM run_commands WHERE run_id = $1")
        .bind(terminal)
        .fetch_one(stack.store.pool())
        .await?;
    assert_eq!(
        sqlx::Row::get::<i64, _>(&journal, "n"),
        1,
        "the command journal is never selected"
    );

    // the crash window (A9): a pass tombstoned the row, then "crashed"
    // before the object delete — the next pass re-deletes the same key
    let (crashed, crashed_key) = seed_artifact(
        stack,
        terminal,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"crashed",
        Some(now - Duration::hours(3)),
    )
    .await?;
    sqlx::query("UPDATE run_artifacts SET deleted_at = $2 WHERE id = $1")
        .bind(crashed)
        .bind(now - Duration::hours(1))
        .execute(stack.store.pool())
        .await?;
    assert!(
        object_exists(stack, &crashed_key).await?,
        "the crashed pass left the object behind"
    );
    let report = retention::sweep_artifacts(&stack.store, &artifacts, &config, now).await?;
    assert!(
        !object_exists(stack, &crashed_key).await?,
        "the next pass re-deletes the crashed key"
    );
    assert!(report.objects_deleted >= 1);
    assert_eq!(
        deleted_at_of(stack, terminal, crashed).await?,
        Some(now - Duration::hours(1)),
        "still tombstoned, not hard-deleted: the grace has not elapsed"
    );
    // the object delete is idempotent: the object already gone is success
    let report = retention::sweep_artifacts(&stack.store, &artifacts, &config, now).await?;
    assert_eq!(report.object_errors, 0, "a missing object is not an error");

    // the grace: rows tombstoned past it hard-delete, inside it they stay
    sqlx::query("UPDATE run_artifacts SET deleted_at = $2 WHERE id = ANY($1)")
        .bind(vec![expired_output, expired_change])
        .bind(now - Duration::days(8))
        .execute(stack.store.pool())
        .await?;
    let report = retention::sweep_artifacts(&stack.store, &artifacts, &config, now).await?;
    assert_eq!(report.rows_hard_deleted, 2, "the two rows past the grace");
    assert!(
        stack
            .store
            .artifact(terminal, expired_output)
            .await?
            .is_none(),
        "hard-deleted: the read is a 404 now"
    );
    assert!(
        stack
            .store
            .artifact(terminal, expired_change)
            .await?
            .is_none()
    );
    assert_eq!(
        deleted_at_of(stack, terminal, crashed).await?,
        Some(now - Duration::hours(1)),
        "the 1-hour-old tombstone stays inside the grace"
    );

    // first-writer-wins: two racing sweeps tombstone each artifact once
    let mut ids = Vec::new();
    for n in 0..4 {
        let (id, _key) = seed_artifact(
            stack,
            terminal,
            OUTPUT_LOG,
            CLASS_RUN_OUTPUT,
            format!("concurrent {n}").as_bytes(),
            Some(now - Duration::minutes(30)),
        )
        .await?;
        ids.push(id);
    }
    let (first, second) = tokio::join!(
        retention::sweep_artifacts(&stack.store, &artifacts, &config, now),
        retention::sweep_artifacts(&stack.store, &artifacts, &config, now),
    );
    let tombstoned: u64 =
        first?.tombstoned.values().sum::<u64>() + second?.tombstoned.values().sum::<u64>();
    assert_eq!(
        tombstoned, 4,
        "each artifact is tombstoned exactly once across the racing sweeps"
    );
    for id in ids {
        assert_eq!(deleted_at_of(stack, terminal, id).await?, Some(now));
    }
    Ok(())
}

/// A10 — the orphan pass: the young-object grace, the reference check
/// (live AND tombstoned rows), the prefix confinement.
#[tokio::test]
async fn the_orphan_pass_respects_the_grace_and_the_references() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = orphan_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn orphan_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let run_id = seed_run(stack, Uuid::now_v7()).await?;
    // a live row references its object
    let (_live, live_key) =
        seed_artifact(stack, run_id, OUTPUT_LOG, CLASS_RUN_OUTPUT, b"live", None).await?;
    // a tombstoned row still references its object: the tombstone path
    // owns it, the orphan pass never touches it
    let (tombstoned, tombstoned_key) = seed_artifact(
        stack,
        run_id,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"tombstoned",
        None,
    )
    .await?;
    sqlx::query("UPDATE run_artifacts SET deleted_at = $2 WHERE id = $1")
        .bind(tombstoned)
        .bind(now - Duration::hours(2))
        .execute(stack.store.pool())
        .await?;
    // two row-less objects inside the run prefix, plus objects outside it
    let young_key = format!("test/runs/{run_id}/orphan-young.jsonl");
    let old_key = format!("test/runs/{run_id}/orphan-old.jsonl");
    let outside_key = "elsewhere/runs/outside.jsonl";
    let other_prefix_key = "test/other/outside.jsonl";
    for key in [
        young_key.as_str(),
        old_key.as_str(),
        outside_key,
        other_prefix_key,
    ] {
        stack
            .object_store
            .put(&Path::from(key), PutPayload::from_static(b"orphan"))
            .await?;
    }

    let artifacts = Artifacts::new(stack.object_store.clone(), "test");
    let config = enabled_retention();

    // inside the grace (23h < 24h): nothing is touched
    let deleted =
        retention::sweep_orphans(&stack.store, &artifacts, &config, now + Duration::hours(23))
            .await?;
    assert_eq!(deleted, 0, "the young objects are never touched");
    for key in [
        young_key.as_str(),
        old_key.as_str(),
        live_key.as_str(),
        tombstoned_key.as_str(),
        outside_key,
        other_prefix_key,
    ] {
        assert!(object_exists(stack, key).await?, "{key} survives the grace");
    }

    // past the grace (25h > 24h): only the row-less orphans under the
    // prefix go
    let deleted =
        retention::sweep_orphans(&stack.store, &artifacts, &config, now + Duration::hours(25))
            .await?;
    assert_eq!(deleted, 2, "the two row-less orphans");
    assert!(!object_exists(stack, &young_key).await?);
    assert!(!object_exists(stack, &old_key).await?);
    assert!(
        object_exists(stack, &live_key).await?,
        "an object with a live row is never selected"
    );
    assert!(
        object_exists(stack, &tombstoned_key).await?,
        "a tombstoned row still references its object"
    );
    assert!(
        object_exists(stack, outside_key).await?,
        "objects outside the prefix are never listed"
    );
    assert!(object_exists(stack, other_prefix_key).await?);

    // the tombstone path then reaps the tombstoned row's object
    retention::sweep_artifacts(&stack.store, &artifacts, &config, now + Duration::hours(25))
        .await?;
    assert!(!object_exists(stack, &tombstoned_key).await?);
    Ok(())
}

/// A10's bound: the orphan pass stops at `batch_size` deletes per pass —
/// a backlog bigger than the batch converges over the next passes'
/// re-listings, and referenced objects are never counted.
#[tokio::test]
async fn the_orphan_pass_is_bounded_and_converges() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = bounded_orphan_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn bounded_orphan_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let run_id = seed_run(stack, Uuid::now_v7()).await?;
    // a live row: never an orphan, never counted against the batch
    let (_live, live_key) =
        seed_artifact(stack, run_id, OUTPUT_LOG, CLASS_RUN_OUTPUT, b"live", None).await?;
    // four row-less objects, all past the grace
    let mut orphans = Vec::new();
    for n in 0..4 {
        let key = format!("test/runs/{run_id}/orphan-{n}.jsonl");
        stack
            .object_store
            .put(
                &Path::from(key.as_str()),
                PutPayload::from_static(b"orphan"),
            )
            .await?;
        orphans.push(key);
    }
    let artifacts = Artifacts::new(stack.object_store.clone(), "test");
    let config = RetentionConfig {
        batch_size: 3,
        ..enabled_retention()
    };
    let far = now + Duration::hours(25);

    // pass 1: exactly the batch, no more — the pass stops mid-backlog
    let deleted = retention::sweep_orphans(&stack.store, &artifacts, &config, far).await?;
    assert_eq!(deleted, 3, "the pass stops at batch_size deletes");
    let mut left = 0;
    for key in &orphans {
        if object_exists(stack, key).await? {
            left += 1;
        }
    }
    assert_eq!(left, 1, "one orphan waits for the next pass");
    assert!(
        object_exists(stack, &live_key).await?,
        "the referenced object is never selected"
    );
    // pass 2: the backlog converges; pass 3: nothing left
    assert_eq!(
        retention::sweep_orphans(&stack.store, &artifacts, &config, far).await?,
        1
    );
    for key in &orphans {
        assert!(!object_exists(stack, key).await?, "{key} is reaped");
    }
    assert_eq!(
        retention::sweep_orphans(&stack.store, &artifacts, &config, far).await?,
        0
    );
    Ok(())
}

/// A test object store whose `list` also yields extra, backend-side
/// keys — the S3 string-prefix behavior the eligibility defense guards
/// against: `Path::from` normalizes the listing prefix's trailing slash
/// away, so a sibling like `<prefix>/runs.bak/` lists under
/// `<prefix>/runs` on a real S3 backend (the in-memory store's
/// segment-aware `prefix_match` filter hides it, hence the simulation).
struct ExtraListingStore {
    /// The real bytes.
    inner: Arc<aioverload_shared::object_store::memory::InMemory>,
    /// The extra metas every listing yields (the sibling simulation).
    extra: Vec<aioverload_shared::object_store::ObjectMeta>,
}

impl std::fmt::Debug for ExtraListingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtraListingStore").finish_non_exhaustive()
    }
}

impl std::fmt::Display for ExtraListingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ExtraListingStore")
    }
}

#[async_trait::async_trait]
impl aioverload_shared::object_store::ObjectStore for ExtraListingStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: aioverload_shared::object_store::PutPayload,
        options: aioverload_shared::object_store::PutOptions,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::PutResult> {
        self.inner.put_opts(location, payload, options).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        options: aioverload_shared::object_store::PutMultipartOptions,
    ) -> aioverload_shared::object_store::Result<
        Box<dyn aioverload_shared::object_store::MultipartUpload>,
    > {
        self.inner.put_multipart_opts(location, options).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: aioverload_shared::object_store::GetOptions,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            aioverload_shared::object_store::Result<Path>,
        >,
    ) -> futures::stream::BoxStream<'static, aioverload_shared::object_store::Result<Path>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&Path>,
    ) -> futures::stream::BoxStream<
        'static,
        aioverload_shared::object_store::Result<aioverload_shared::object_store::ObjectMeta>,
    > {
        use futures::StreamExt;
        let extra = self.extra.clone();
        self.inner
            .list(prefix)
            .chain(futures::stream::iter(extra.into_iter().map(Ok)))
            .boxed()
    }

    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> futures::stream::BoxStream<
        'static,
        aioverload_shared::object_store::Result<aioverload_shared::object_store::ObjectMeta>,
    > {
        self.inner.list_with_offset(prefix, offset)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&Path>,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: aioverload_shared::object_store::CopyOptions,
    ) -> aioverload_shared::object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }

    async fn rename_opts(
        &self,
        from: &Path,
        to: &Path,
        options: aioverload_shared::object_store::RenameOptions,
    ) -> aioverload_shared::object_store::Result<()> {
        self.inner.rename_opts(from, to, options).await
    }
}

/// The prefix-string defense: a sibling object a string-prefix backend
/// would list under `<prefix>/runs` (like `<prefix>/runs.bak/`) is never
/// membership-checked nor deleted — only keys under the exact
/// `<prefix>/runs/` prefix are eligible.
#[tokio::test]
async fn the_orphan_pass_never_touches_a_sibling_prefix() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = sibling_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn sibling_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let run_id = seed_run(stack, Uuid::now_v7()).await?;
    // one real orphan under the exact run prefix
    let orphan_key = format!("test/runs/{run_id}/orphan.jsonl");
    stack
        .object_store
        .put(
            &Path::from(orphan_key.as_str()),
            PutPayload::from_static(b"orphan"),
        )
        .await?;
    // the sibling: an old object under `<prefix>/runs.bak/` — a real S3
    // LIST with prefix `test/runs` yields it; the defense must skip it
    let sibling_key = "test/runs.bak/old.jsonl";
    stack
        .object_store
        .put(
            &Path::from(sibling_key),
            PutPayload::from_static(b"sibling"),
        )
        .await?;
    let sibling_meta = aioverload_shared::object_store::ObjectMeta {
        location: Path::from(sibling_key),
        last_modified: now - Duration::hours(48),
        size: 7,
        e_tag: None,
        version: None,
    };
    let artifacts = Artifacts::new(
        Arc::new(ExtraListingStore {
            inner: stack.object_store.clone(),
            extra: vec![sibling_meta],
        }),
        "test",
    );
    let config = enabled_retention();
    let deleted =
        retention::sweep_orphans(&stack.store, &artifacts, &config, now + Duration::hours(25))
            .await?;
    assert_eq!(deleted, 1, "only the real orphan under the exact prefix");
    assert!(!object_exists(stack, &orphan_key).await?);
    assert!(
        object_exists(stack, sibling_key).await?,
        "the sibling is never touched"
    );
    Ok(())
}

/// A7 — the run-event purge: terminal + delay only, bounded batches, the
/// counters staying historical, the runs rows and the command journal
/// intact.
#[tokio::test]
async fn the_run_event_purge_is_terminal_only_bounded_and_keeps_history() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = purge_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn purge_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let quota = EventsQuotaConfig::default();
    // run A: terminal 100 days ago, 5 events
    let run_a = seed_run(stack, Uuid::now_v7()).await?;
    for seq in 1..=5 {
        let appended = stack
            .store
            .append_event(
                &seeded_lease(run_a),
                seq,
                &log_event(&format!("a{seq}")),
                &quota,
            )
            .await?;
        assert_eq!(appended, EventAppend::Appended);
    }
    finish_run(stack, run_a, now - Duration::days(100)).await?;
    // run B: terminal yesterday, 3 events — inside the delay
    let run_b = seed_run(stack, Uuid::now_v7()).await?;
    for seq in 1..=3 {
        stack
            .store
            .append_event(
                &seeded_lease(run_b),
                seq,
                &log_event(&format!("b{seq}")),
                &quota,
            )
            .await?;
    }
    finish_run(stack, run_b, now - Duration::days(1)).await?;
    // run C: still active, 3 events — never selected
    let run_c = seed_run(stack, Uuid::now_v7()).await?;
    for seq in 1..=3 {
        stack
            .store
            .append_event(
                &seeded_lease(run_c),
                seq,
                &log_event(&format!("c{seq}")),
                &quota,
            )
            .await?;
    }
    // run A's command journal: never selected
    let begin = stack
        .store
        .begin_command(
            Uuid::now_v7(),
            run_a,
            "stop",
            "retention-suite",
            std::time::Duration::from_secs(60),
        )
        .await?;
    assert!(matches!(begin, BeginCommand::Fresh));
    let historical = counters(stack, run_a).await?;

    let config = EventsRetentionConfig {
        enabled: true,
        terminal_after_days: 90,
        batch_size: 3,
        interval_secs: 3_600,
    };
    // pass 1: exactly one bounded batch, run A only
    let deleted = retention::sweep_run_events(&stack.store, &config, now).await?;
    assert_eq!(deleted, 3, "the batch is bounded");
    assert_eq!(stack.store.replay(run_a, 0).await?.len(), 2);
    assert_eq!(
        stack.store.replay(run_b, 0).await?.len(),
        3,
        "terminal but inside the delay: untouched"
    );
    assert_eq!(
        stack.store.replay(run_c, 0).await?.len(),
        3,
        "non-terminal: never selected"
    );
    // pass 2: the rest of run A; pass 3: nothing left
    assert_eq!(
        retention::sweep_run_events(&stack.store, &config, now).await?,
        2
    );
    assert_eq!(stack.store.replay(run_a, 0).await?.len(), 0);
    assert_eq!(
        retention::sweep_run_events(&stack.store, &config, now).await?,
        0
    );
    // the counters stay historical, the runs rows and the journal intact
    assert_eq!(
        counters(stack, run_a).await?,
        historical,
        "the per-run counters stay historical"
    );
    for run in [run_a, run_b, run_c] {
        assert!(stack.store.run(run).await?.is_some(), "the runs row stays");
    }
    let journal = sqlx::query("SELECT COUNT(*) AS n FROM run_commands WHERE run_id = $1")
        .bind(run_a)
        .fetch_one(stack.store.pool())
        .await?;
    assert_eq!(
        sqlx::Row::get::<i64, _>(&journal, "n"),
        1,
        "the command journal is never selected"
    );
    // the disabled default purges nothing, even 400 days out
    assert_eq!(
        retention::sweep_run_events(
            &stack.store,
            &EventsRetentionConfig::default(),
            now + Duration::days(400),
        )
        .await?,
        0
    );
    Ok(())
}

/// The sweep drives the guarded read route: 200 while live, 410 once
/// tombstoned, 404 after the hard delete.
#[tokio::test]
async fn the_sweep_drives_the_read_routes_410_then_404() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = read_route_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

/// A raw HTTP GET against a launcher base URL; status, headers and body.
async fn get(base: &str, path: &str, token: &str) -> TestResult<(reqwest::StatusCode, Vec<u8>)> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let response = client
        .get(format!("{base}{path}"))
        .bearer_auth(token)
        .send()
        .await?;
    let status = response.status();
    let body = response.bytes().await?.to_vec();
    Ok((status, body))
}

async fn read_route_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let run_id = seed_run(stack, alice.principal_id).await?;
    finish_run(stack, run_id, now - Duration::days(100)).await?;
    let (artifact_id, _key) = seed_artifact(
        stack,
        run_id,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        b"the bytes",
        Some(now - Duration::hours(1)),
    )
    .await?;
    let url = format!("/v0/agents/{run_id}/artifacts/{artifact_id}");

    // live: the read serves the bytes
    let (status, body) = get(&stack.launcher_base, &url, &alice.token).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(body, b"the bytes");

    // the sweep tombstones: 410, without touching the object store
    let artifacts = Artifacts::new(stack.object_store.clone(), "test");
    let config = enabled_retention();
    let report = retention::sweep_artifacts(&stack.store, &artifacts, &config, now).await?;
    assert_eq!(report.tombstoned.get(CLASS_RUN_OUTPUT), Some(&1));
    let (status, _body) = get(&stack.launcher_base, &url, &alice.token).await?;
    assert_eq!(status, reqwest::StatusCode::GONE, "tombstoned by the sweep");

    // past the grace the hard delete closes the window: 404
    sqlx::query("UPDATE run_artifacts SET deleted_at = $2 WHERE id = $1")
        .bind(artifact_id)
        .bind(now - Duration::days(8))
        .execute(stack.store.pool())
        .await?;
    let report = retention::sweep_artifacts(&stack.store, &artifacts, &config, now).await?;
    assert_eq!(report.rows_hard_deleted, 1);
    let (status, _body) = get(&stack.launcher_base, &url, &alice.token).await?;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "hard-deleted: 404");
    Ok(())
}

/// A test object store whose delete of one key always fails — the
/// injected transient error of the sweep's object step.
struct FailingDeleteStore {
    /// The real bytes.
    inner: Arc<aioverload_shared::object_store::memory::InMemory>,
    /// The key whose delete always fails.
    fail_key: String,
}

impl std::fmt::Debug for FailingDeleteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailingDeleteStore").finish_non_exhaustive()
    }
}

impl std::fmt::Display for FailingDeleteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "FailingDeleteStore")
    }
}

#[async_trait::async_trait]
impl aioverload_shared::object_store::ObjectStore for FailingDeleteStore {
    async fn put_opts(
        &self,
        location: &Path,
        payload: aioverload_shared::object_store::PutPayload,
        options: aioverload_shared::object_store::PutOptions,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::PutResult> {
        self.inner.put_opts(location, payload, options).await
    }

    async fn put_multipart_opts(
        &self,
        location: &Path,
        options: aioverload_shared::object_store::PutMultipartOptions,
    ) -> aioverload_shared::object_store::Result<
        Box<dyn aioverload_shared::object_store::MultipartUpload>,
    > {
        self.inner.put_multipart_opts(location, options).await
    }

    async fn get_opts(
        &self,
        location: &Path,
        options: aioverload_shared::object_store::GetOptions,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures::stream::BoxStream<
            'static,
            aioverload_shared::object_store::Result<Path>,
        >,
    ) -> futures::stream::BoxStream<'static, aioverload_shared::object_store::Result<Path>> {
        use futures::StreamExt;
        use futures::TryStreamExt;
        let inner = self.inner.clone();
        let fail_key = self.fail_key.clone();
        locations
            .then(move |location| {
                let inner = inner.clone();
                let fail_key = fail_key.clone();
                async move {
                    let location = location?;
                    if location.as_ref() == fail_key.as_str() {
                        return Err(aioverload_shared::object_store::Error::Generic {
                            store: "failing-delete",
                            source: "the injected delete failure".into(),
                        });
                    }
                    let deleted = location.clone();
                    let mut stream = inner
                        .delete_stream(futures::stream::once(async move { Ok(deleted) }).boxed());
                    stream.try_next().await?;
                    Ok(location)
                }
            })
            .boxed()
    }

    fn list(
        &self,
        prefix: Option<&Path>,
    ) -> futures::stream::BoxStream<
        'static,
        aioverload_shared::object_store::Result<aioverload_shared::object_store::ObjectMeta>,
    > {
        self.inner.list(prefix)
    }

    fn list_with_offset(
        &self,
        prefix: Option<&Path>,
        offset: &Path,
    ) -> futures::stream::BoxStream<
        'static,
        aioverload_shared::object_store::Result<aioverload_shared::object_store::ObjectMeta>,
    > {
        self.inner.list_with_offset(prefix, offset)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&Path>,
    ) -> aioverload_shared::object_store::Result<aioverload_shared::object_store::ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &Path,
        to: &Path,
        options: aioverload_shared::object_store::CopyOptions,
    ) -> aioverload_shared::object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }

    async fn rename_opts(
        &self,
        from: &Path,
        to: &Path,
        options: aioverload_shared::object_store::RenameOptions,
    ) -> aioverload_shared::object_store::Result<()> {
        self.inner.rename_opts(from, to, options).await
    }
}

/// The log capture of the hygiene test: a `MakeWriter` over a shared
/// buffer.
#[derive(Clone, Default)]
struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

impl LogCapture {
    /// Drops everything captured so far.
    fn clear(&self) {
        self.0.lock().unwrap().clear();
    }

    /// The captured bytes as a string.
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).to_string()
    }
}

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
    type Writer = LogCapture;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

/// A13 — the sweep logs carry classes, counts and keys: never payload
/// bytes, never credentials — even on the injected-failure path.
#[tokio::test]
async fn the_sweeps_logs_carry_no_secrets() -> TestResult<()> {
    let (stack, _started) = boot().await?;
    let scenario = hygiene_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn hygiene_scenario(stack: &Stack) -> TestResult<()> {
    let now = precise_now();
    let run_id = seed_run(stack, Uuid::now_v7()).await?;
    finish_run(stack, run_id, now - Duration::days(100)).await?;
    let payload = b"sentinel-payload-bytes-never-logged";
    let (_artifact, key) = seed_artifact(
        stack,
        run_id,
        OUTPUT_LOG,
        CLASS_RUN_OUTPUT,
        payload,
        Some(now - Duration::hours(1)),
    )
    .await?;
    let orphan_key = format!("test/runs/{run_id}/orphan.jsonl");
    stack
        .object_store
        .put(
            &Path::from(orphan_key.as_str()),
            PutPayload::from_static(b"orphan"),
        )
        .await?;

    let capture = LogCapture::default();
    let _ = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
        .try_init();
    capture.clear();

    // the object step's failure is injected: the row stays tombstoned,
    // the failure is logged and counted, the pass completes
    let failing = Artifacts::new(
        Arc::new(FailingDeleteStore {
            inner: stack.object_store.clone(),
            fail_key: key.clone(),
        }),
        "test",
    );
    let config = enabled_retention();
    let report = retention::sweep_artifacts(&stack.store, &failing, &config, now).await?;
    assert_eq!(report.object_errors, 1, "the injected failure is counted");
    assert_eq!(
        deleted_at_of(stack, run_id, _artifact).await?,
        Some(now),
        "the failed row stays tombstoned for the next pass"
    );
    let deleted =
        retention::sweep_orphans(&stack.store, &failing, &config, now + Duration::hours(25))
            .await?;
    assert_eq!(deleted, 1, "the orphan still deletes");

    // only the retention module's own lines are scanned — other suites
    // share the process
    let logs: String = capture
        .contents()
        .lines()
        .filter(|line| line.contains("retention"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        logs.contains(&key),
        "the failing key is logged, the capture works: {logs}"
    );
    for sentinel in [
        "sentinel-payload-bytes-never-logged",
        "postgres:postgres",
        "launcher-test-service-token",
    ] {
        assert!(
            !logs.contains(sentinel),
            "the sweep logs never carry `{sentinel}`: {logs}"
        );
    }
    assert!(
        !logs.contains(&stack.admin.token),
        "no token ever rides the sweep logs"
    );
    Ok(())
}
