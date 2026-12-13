//! The launcher's data retention (ADR-0027 §4 and §6): destructive,
//! disabled by default, honest about its crash windows.
//!
//! Each loop elects a single executor per tick across all worker replicas
//! through `launcher_scheduled_ticks` (with lease heartbeats while a pass
//! runs), so replicas never sweep concurrently; a failed pass releases its
//! tick for immediate retry, and a crashed owner's tick is reclaimed after
//! lease expiry. Within one pass the artifact sweep and the orphan sweep
//! run **independently** — a failure in the first never skips the second,
//! each failure increments `retention_errors_total{class}` (`artifacts`,
//! `orphans`, `run-event-rows`), and the pass returns an error when either
//! failed so the tick retries. Passes are bounded (`batch_size` per pass),
//! honestly logged, and never crash or block the service. There is no
//! startup sweep — the first pass runs after one full interval, so a boot
//! never destroys data. With the default config nothing spawns at all and
//! no row or object is ever deleted.
//!
//! - the **artifact sweep** (`[retention]`): per class, tombstone the
//!   expired artifacts of terminal runs (first-writer-wins), delete their
//!   objects idempotently — a crash between the steps is healed by the
//!   next pass re-deleting the same keys — then hard-delete the rows past
//!   the tombstone grace. The **orphan pass** lists the service's own run
//!   prefix and deletes only row-less objects older than the orphan
//!   grace: an in-flight upload (object put, row pending) is always
//!   younger, and objects outside the prefix are never listed;
//! - the **run-event purge** (`[events_retention]`): bounded deletes of
//!   `run_events` rows of runs terminal past the configured delay. The
//!   runs rows, the artifacts and the command journals (the idempotence
//!   authority, not history) are never selected, and the per-run counters
//!   stay historical.
//!
//! The sweeps take their `now` as a parameter: the loops pass
//! `Utc::now()`, tests drive explicit timestamps — no sleeping, no
//! guessing. Logs and metrics carry classes, counts and durations —
//! never payload bytes, never credentials (the keys are object keys, not
//! secrets). `retention_deleted_total{class}` counts artifacts at their
//! tombstone (the instant they leave the read surface) and purged
//! run-event rows; `retention_orphans_deleted_total` counts the reaped
//! orphans. JetStream stream retention is broker configuration — a
//! runbook line, not code.

use std::collections::BTreeMap;
use std::collections::HashSet;
use std::sync::OnceLock;

use chrono::DateTime;
use chrono::Utc;
use futures::StreamExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use aioverload_shared::SharedResult;
use aioverload_shared::opentelemetry;
use aioverload_shared::opentelemetry::KeyValue;
use aioverload_shared::tracing;

use crate::artifacts::Artifacts;
use crate::artifacts::CLASS_CHANGE_SET;
use crate::artifacts::CLASS_RUN_EVENTS;
use crate::artifacts::CLASS_RUN_OUTPUT;
use crate::config::EventsRetentionConfig;
use crate::config::RetentionConfig;
use crate::state::Store;

/// The request-scoped instruments, built once against whatever the global
/// meter is at that moment — the shared http module's pattern: real
/// instruments appear only when the daemon's `init` ran first.
struct Instruments {
    deleted: opentelemetry::metrics::Counter<u64>,
    errors: opentelemetry::metrics::Counter<u64>,
    orphans_deleted: opentelemetry::metrics::Counter<u64>,
}

static INSTRUMENTS: OnceLock<Instruments> = OnceLock::new();

fn instruments() -> &'static Instruments {
    INSTRUMENTS.get_or_init(|| {
        let meter = opentelemetry::global::meter("aioverload-launcher");
        Instruments {
            deleted: meter.u64_counter("retention_deleted_total").build(),
            errors: meter.u64_counter("retention_errors_total").build(),
            orphans_deleted: meter.u64_counter("retention_orphans_deleted_total").build(),
        }
    })
}
/// What one artifact sweep pass did — counts only, safe to log.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ArtifactSweep {
    /// Rows tombstoned this pass, per class.
    pub tombstoned: BTreeMap<String, u64>,
    /// Objects deleted this pass (idempotent re-deletes included).
    pub objects_deleted: u64,
    /// Object deletes that failed this pass: the rows stay tombstoned,
    /// the next pass retries.
    pub object_errors: u64,
    /// Tombstone rows hard-deleted this pass (the 410 window closed).
    pub rows_hard_deleted: u64,
}

impl ArtifactSweep {
    /// Whether the pass touched nothing — a quiet pass logs nothing.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.tombstoned.values().all(|count| *count == 0)
            && self.objects_deleted == 0
            && self.object_errors == 0
            && self.rows_hard_deleted == 0
    }
}

/// One artifact sweep pass (ADR-0027 §4), in the ADR's tombstone-first
/// order — the inverse order is rejected there: a crash would leave a
/// live row pointing at missing bytes, and the read path could no longer
/// tell "purged" (410) from "corrupt" (500).
///
/// 1. tombstone one bounded batch per configured class (first-writer-wins,
///    terminal runs only — reads answer 410 from this instant);
/// 2. delete the objects of every tombstoned row, bounded — idempotent, so
///    a crashed pass's keys are re-deleted here; a failing delete is
///    logged and counted, the row stays tombstoned for the next pass;
/// 3. hard-delete the rows whose tombstone grace has elapsed — the id
///    becomes a 404.
///
/// Disabled (`enabled = false`) or class-less (every class duration 0)
/// config deletes nothing. `now` is the pass's timestamp.
///
/// # Errors
///
/// Returns an error when a database step fails; the caller (the loop)
/// logs, counts and retries at the next pass.
pub async fn sweep_artifacts(
    store: &Store,
    artifacts: &Artifacts,
    config: &RetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<ArtifactSweep> {
    let mut report = ArtifactSweep::default();
    if !config.enabled {
        return Ok(report);
    }
    // step 1: the tombstone batch, per class — a class kept forever (0
    // days) is never selected
    for class in [CLASS_RUN_OUTPUT, CLASS_RUN_EVENTS, CLASS_CHANGE_SET] {
        if config.class_duration(class).is_none() {
            continue;
        }
        let tombstoned = store
            .retention_tombstone(class, config.batch_size, now)
            .await?;
        let count = tombstoned.len() as u64;
        if count > 0 {
            instruments()
                .deleted
                .add(count, &[KeyValue::new("class", class)]);
            tracing::info!(
                class,
                tombstoned = count,
                "retention: expired artifacts tombstoned"
            );
            report.tombstoned.insert(class.to_string(), count);
        }
    }
    // step 2: the objects of every tombstoned row — the crashed pass's
    // keys are re-deleted here (the delete is idempotent)
    let tombstoned = store.retention_tombstoned(config.batch_size).await?;
    for row in &tombstoned {
        match artifacts.delete(&row.uri).await {
            Ok(()) => {
                report.objects_deleted += 1;
            }
            Err(error) => {
                report.object_errors += 1;
                instruments()
                    .errors
                    .add(1, &[KeyValue::new("class", "artifacts")]);
                tracing::warn!(
                    key = %row.uri,
                    error = %error,
                    "retention: the artifact object delete failed; the row stays tombstoned and the next pass retries"
                );
            }
        }
    }
    // step 3: the tombstone rows past the 410 grace
    let cutoff = now - chrono::Duration::days(i64::from(config.tombstone_grace_days));
    report.rows_hard_deleted = store
        .retention_hard_delete(cutoff, config.batch_size)
        .await?;
    Ok(report)
}

/// The orphan pass (ADR-0027 §4): objects under the service's own run
/// prefix that no row references — a crash between the object put and the
/// row insert leaves exactly those — are deleted only when older than the
/// orphan grace. An in-flight upload is always younger than the grace, an
/// object with a row (live or tombstoned) is never selected, and objects
/// outside the prefix are never listed. The pass is bounded like every
/// other sweep step: `batch_size` deletes, the backlog converging over
/// the next passes' re-listings. Disabled config deletes nothing; `now`
/// is the pass's timestamp.
///
/// # Errors
///
/// Returns an error when the listing or a membership check fails; per
/// object delete failures are logged and counted, and the next pass
/// retries.
pub async fn sweep_orphans(
    store: &Store,
    artifacts: &Artifacts,
    config: &RetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<u64> {
    if !config.enabled {
        return Ok(0);
    }
    let cutoff = now - chrono::Duration::hours(config.orphan_grace_hours as i64);
    let mut deleted = 0u64;
    // the daemon validates batch_size > 0; the max() keeps a hand-built
    // config from panicking the chunker
    let batch = config.batch_size.max(1) as u64;
    let mut chunks = artifacts.list_run_objects().chunks(batch as usize);
    // the eligibility defense: the backend's prefix listing is a plain
    // string match (`Path::from` normalizes the trailing slash away), so
    // a sibling like `<prefix>/runs.bak/` lists too — only keys under the
    // exact `<prefix>/runs/` prefix may be membership-checked or deleted
    let runs_prefix = artifacts.runs_prefix();
    'pass: while let Some(chunk) = chunks.next().await {
        let mut metas = Vec::with_capacity(chunk.len());
        for meta in chunk {
            let meta = meta?;
            if !meta.location.as_ref().starts_with(&runs_prefix) {
                continue;
            }
            metas.push(meta);
        }
        // the reference check rides immediately before the deletes of the
        // batch — an upload racing the pass is younger than the grace anyway
        let keys: Vec<String> = metas.iter().map(|meta| meta.location.to_string()).collect();
        let present: HashSet<String> = store
            .retention_uris_present(&keys)
            .await?
            .into_iter()
            .collect();
        for meta in metas {
            // the pass is bounded: batch_size deletes, the backlog
            // converges over the next passes' re-listings
            if deleted >= batch {
                break 'pass;
            }
            let key = meta.location.to_string();
            if present.contains(&key) {
                continue;
            }
            // never touch a young object: the put-then-row upload window
            // is always inside the grace
            if meta.last_modified >= cutoff {
                continue;
            }
            match artifacts.delete(&key).await {
                Ok(()) => {
                    deleted += 1;
                    instruments().orphans_deleted.add(1, &[]);
                }
                Err(error) => {
                    instruments()
                        .errors
                        .add(1, &[KeyValue::new("class", "orphans")]);
                    tracing::warn!(
                        key = %key,
                        error = %error,
                        "retention: the orphan object delete failed; the next pass retries"
                    );
                }
            }
        }
    }
    if deleted > 0 {
        tracing::info!(deleted, "retention: orphan artifacts deleted");
    }
    Ok(deleted)
}

/// One run-event purge pass (ADR-0027 §6): one bounded batch of
/// `run_events` rows whose run is terminal and past the configured delay.
/// The command journals are never selected — they are the idempotence
/// authority, not history — and the per-run counters stay historical.
/// Disabled config deletes nothing; `now` is the pass's timestamp.
///
/// # Errors
///
/// Returns an error when the delete fails; the caller (the loop) logs,
/// counts and retries at the next pass.
pub async fn sweep_run_events(
    store: &Store,
    config: &EventsRetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<u64> {
    if !config.enabled {
        return Ok(0);
    }
    let cutoff = now - chrono::Duration::days(i64::from(config.terminal_after_days));
    let deleted = store
        .retention_purge_run_events(cutoff, config.batch_size)
        .await?;
    if deleted > 0 {
        instruments()
            .deleted
            .add(deleted, &[KeyValue::new("class", "run-event-rows")]);
        tracing::info!(deleted, "retention: run event rows purged");
    }
    Ok(deleted)
}

/// Runs one artifact + orphan pass: both sweeps always execute even when
/// the first fails, each pass completion and per-class failure is logged
/// and counted (`retention_errors_total{class="artifacts"|"orphans"}`), and
/// the pass returns an error when either sweep failed so the scheduled tick
/// is released for retry.
///
/// # Errors
///
/// Returns the first sweep's error (after both sweeps ran and recorded
/// their metrics).
pub async fn run_retention_pass(
    store: &Store,
    artifacts: &Artifacts,
    config: &RetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<()> {
    let mut first_error = None;
    match sweep_artifacts(store, artifacts, config, now).await {
        Ok(report) if !report.is_quiet() => {
            tracing::info!(
                tombstoned = ?report.tombstoned,
                objects_deleted = report.objects_deleted,
                object_errors = report.object_errors,
                rows_hard_deleted = report.rows_hard_deleted,
                "retention: the artifact sweep pass finished"
            );
        }
        Ok(_) => {}
        Err(error) => {
            instruments()
                .errors
                .add(1, &[KeyValue::new("class", "artifacts")]);
            tracing::warn!(
                error = %error,
                "retention: the artifact sweep failed; the next pass retries"
            );
            first_error = Some(error);
        }
    }
    if let Err(error) = sweep_orphans(store, artifacts, config, now).await {
        instruments()
            .errors
            .add(1, &[KeyValue::new("class", "orphans")]);
        tracing::warn!(
            error = %error,
            "retention: the orphan sweep failed; the next pass retries"
        );
        if first_error.is_none() {
            first_error = Some(error);
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// Runs one run-event purge pass, counting and logging a failed pass under
/// `retention_errors_total{class="run-event-rows"}` before returning the
/// error so the scheduled tick is released for retry.
async fn run_run_events_pass(
    store: &Store,
    config: &EventsRetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<()> {
    if let Err(error) = sweep_run_events(store, config, now).await {
        instruments()
            .errors
            .add(1, &[KeyValue::new("class", "run-event-rows")]);
        tracing::warn!(
            error = %error,
            "retention: the run-event purge failed; the next pass retries"
        );
        return Err(error);
    }
    Ok(())
}

/// The running retention loops' handle: signal and join on shutdown.
pub struct RetentionLoops {
    shutdown: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl RetentionLoops {
    /// Spawns the configured loops — each strictly sequential, the first
    /// pass after one full interval (a boot never destroys data). With
    /// the default config (every switch off) nothing spawns; a loop whose
    /// interval is `0` is disabled entirely.
    #[must_use]
    pub fn start(
        store: Store,
        artifacts: Option<Artifacts>,
        retention: RetentionConfig,
        events_retention: EventsRetentionConfig,
        owner: String,
    ) -> Self {
        let (shutdown, _) = watch::channel(false);
        let mut handles = Vec::new();
        if retention.enabled && retention.interval_secs > 0 {
            match artifacts {
                Some(artifacts) => {
                    let interval = std::time::Duration::from_secs(retention.interval_secs.max(1));
                    let task_store = store.clone();
                    let sweep_store = store.clone();
                    handles.push(aioverload_events::ticks::spawn_periodic(
                        task_store,
                        "launcher.retention.artifacts",
                        owner.clone(),
                        interval,
                        interval,
                        false,
                        shutdown.subscribe(),
                        move || {
                            let store = sweep_store.clone();
                            let artifacts = artifacts.clone();
                            async move {
                                run_retention_pass(&store, &artifacts, &retention, Utc::now()).await
                            }
                        },
                    ));
                }
                None => {
                    tracing::warn!(
                        "retention.enabled is set but artifacts.s3 is unset: the artifact sweep has no object store and does not run"
                    );
                }
            }
        }
        if events_retention.enabled && events_retention.interval_secs > 0 {
            let interval = std::time::Duration::from_secs(events_retention.interval_secs.max(1));
            handles.push(aioverload_events::ticks::spawn_periodic(
                store.clone(),
                "launcher.retention.run_events",
                owner,
                interval,
                interval,
                false,
                shutdown.subscribe(),
                move || {
                    let store = store.clone();
                    async move { run_run_events_pass(&store, &events_retention, Utc::now()).await }
                },
            ));
        }
        RetentionLoops { shutdown, handles }
    }

    /// Whether any loop is running — the disabled default spawns nothing.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.handles.is_empty()
    }

    /// Signals the loops and waits for them: the signal is only acted on
    /// between sweeps, never mid-delete.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        for handle in self.handles {
            let _ = handle.await;
        }
    }
}
