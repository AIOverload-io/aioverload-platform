//! The github connector's snapshot retention (ADR-0027 §5, the §4 shape):
//! destructive, disabled by default, honest about its crash windows.
//!
//! One single-executor-per-tick loop across worker replicas
//! (`connector_scheduled_ticks`, with lease heartbeats while a pass runs).
//! Within one pass the snapshot sweep and the orphan sweep run
//! **independently** — a failure in the first never skips the second, each
//! failure increments `retention_errors_total{class}` (`snapshot`,
//! `orphans`), and the pass returns an error when either failed so the tick
//! is released for retry. Passes are bounded (`batch_size` per pass),
//! honestly logged, and never crash or block the service. There is no
//! startup sweep — the first pass runs after one full interval, so a boot
//! never destroys data. With the default config nothing spawns at all and
//! no row or object is ever deleted.
//!
//! The sweep is tombstone-first, in three idempotent steps: tombstone the
//! expired rows (first-writer-wins), delete their objects idempotently —
//! re-verifying each row is **still tombstoned** immediately before its
//! delete, the snapshot-specific guard that keeps a resurrection's re-put
//! object alive — then hard-delete the rows past the tombstone grace. The
//! orphan pass lists the connector's own `connectors/github/snapshots/`
//! prefix and deletes only row-less objects older than the orphan grace:
//! an in-flight upload (object put, row pending) is always younger, and
//! objects outside the prefix are never touched — a real S3 prefix
//! listing is a raw string match on the normalized prefix (the trailing
//! slash is dropped), so a `snapshots.bak/` sibling can ride the listing;
//! every key is re-checked against the exact prefix before anything else.
//!
//! The sweeps take their `now` as a parameter: the loop passes
//! `Utc::now()`, tests drive explicit timestamps — no sleeping, no
//! guessing. Logs and metrics carry counts and keys — never payload
//! bytes, never credentials (the keys are content addresses, not
//! secrets). `retention_deleted_total{class="snapshot"}` counts rows at
//! their tombstone; `retention_orphans_deleted_total` counts the reaped
//! orphans.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::OnceLock;

use aioverload_shared::SharedResult;
use aioverload_shared::object_store::ObjectStore;
use aioverload_shared::object_store::ObjectStoreExt;
use aioverload_shared::object_store::path::Path;
use aioverload_shared::opentelemetry;
use aioverload_shared::opentelemetry::KeyValue;
use aioverload_shared::tracing;
use chrono::DateTime;
use chrono::Utc;
use futures::StreamExt;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::github::config::RetentionConfig;
use crate::github::snapshot::SNAPSHOT_PREFIX;
use crate::store::ConnectorStore;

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
        let meter = opentelemetry::global::meter("aioverload-connectors");
        Instruments {
            deleted: meter.u64_counter("retention_deleted_total").build(),
            errors: meter.u64_counter("retention_errors_total").build(),
            orphans_deleted: meter.u64_counter("retention_orphans_deleted_total").build(),
        }
    })
}

/// What one snapshot sweep pass did — counts only, safe to log.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SnapshotSweep {
    /// Rows tombstoned this pass.
    pub tombstoned: u64,
    /// Objects deleted this pass (idempotent re-deletes included).
    pub objects_deleted: u64,
    /// Object deletes that failed this pass: the rows stay tombstoned,
    /// the next pass retries.
    pub object_errors: u64,
    /// Tombstone rows hard-deleted this pass.
    pub rows_hard_deleted: u64,
}

impl SnapshotSweep {
    /// Whether the pass touched nothing — a quiet pass logs nothing.
    #[must_use]
    pub fn is_quiet(&self) -> bool {
        self.tombstoned == 0
            && self.objects_deleted == 0
            && self.object_errors == 0
            && self.rows_hard_deleted == 0
    }
}

/// Deletes one object by its key; a missing key is success — the delete is
/// idempotent, so the crash between the tombstone and the object delete is
/// healed by the next pass re-deleting the same key.
async fn delete_object(objects: &Arc<dyn ObjectStore>, key: &str) -> SharedResult<()> {
    match objects.delete(&Path::from(key)).await {
        Ok(()) => Ok(()),
        Err(aioverload_shared::object_store::Error::NotFound { .. }) => Ok(()),
        Err(e) => Err(format!("deleting the snapshot `{key}` failed: {e}").into()),
    }
}

/// One snapshot sweep pass (ADR-0027 §5), in the ADR's tombstone-first
/// order — the inverse order is rejected there: a crash would leave a
/// live row pointing at missing bytes.
///
/// 1. tombstone one bounded batch of expired, live snapshots
///    (first-writer-wins);
/// 2. delete the objects of every tombstoned row, bounded — idempotent, so
///    a crashed pass's keys are re-deleted here; each row is re-verified
///    **still tombstoned** immediately before its delete, so a resurrection
///    that landed since the batch selection skips the delete and a re-put
///    object is never re-deleted; a failing delete is logged and counted,
///    the row stays tombstoned for the next pass;
/// 3. hard-delete the rows whose tombstone grace has elapsed.
///
/// Disabled (`enabled = false`) config deletes nothing. `now` is the
/// pass's timestamp.
///
/// # Errors
///
/// Returns an error when a database step fails; the caller (the loop)
/// logs, counts and retries at the next pass.
pub async fn sweep_snapshots(
    store: &ConnectorStore,
    objects: &Arc<dyn ObjectStore>,
    config: &RetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<SnapshotSweep> {
    let mut report = SnapshotSweep::default();
    if !config.enabled {
        return Ok(report);
    }
    // step 1: the tombstone batch — a NULL expires_at (retention disabled
    // at upsert, or a legacy row) is never selected
    let tombstoned = store
        .retention_tombstone_snapshots(now, config.batch_size)
        .await?;
    report.tombstoned = tombstoned.len() as u64;
    if report.tombstoned > 0 {
        instruments()
            .deleted
            .add(report.tombstoned, &[KeyValue::new("class", "snapshot")]);
        tracing::info!(
            tombstoned = report.tombstoned,
            "retention: expired snapshots tombstoned"
        );
    }
    // step 2: the objects of every tombstoned row — the crashed pass's
    // keys are re-deleted here (the delete is idempotent)
    let rows = store
        .retention_tombstoned_snapshots(config.batch_size)
        .await?;
    for row in &rows {
        // the resurrection guard: re-verify immediately before the delete —
        // a re-executed snapshot (deleted_at cleared, object re-put) is
        // never re-deleted
        if !store.snapshot_still_tombstoned(&row.sha256).await? {
            tracing::info!(
                key = %row.key,
                "retention: the snapshot was resurrected since the batch selection; its object stays"
            );
            continue;
        }
        match delete_object(objects, &row.key).await {
            Ok(()) => {
                report.objects_deleted += 1;
            }
            Err(error) => {
                report.object_errors += 1;
                instruments()
                    .errors
                    .add(1, &[KeyValue::new("class", "snapshot")]);
                tracing::warn!(
                    key = %row.key,
                    error = %error,
                    "retention: the snapshot object delete failed; the row stays tombstoned and the next pass retries"
                );
            }
        }
    }
    // step 3: the tombstone rows past the grace
    let cutoff = now - chrono::Duration::days(i64::from(config.tombstone_grace_days));
    report.rows_hard_deleted = store
        .retention_hard_delete_snapshots(cutoff, config.batch_size)
        .await?;
    Ok(report)
}

/// The orphan pass (ADR-0027 §5, the §4 shape): objects under the
/// connector's own snapshot prefix that no row references — a crash
/// between the object put and the row upsert leaves exactly those — are
/// deleted only when older than the orphan grace. An in-flight upload is
/// always younger than the grace, an object with a row (live or
/// tombstoned) is never selected, and objects outside the prefix are
/// never touched: a real S3 prefix listing is a raw string match on the
/// normalized prefix (the trailing slash is dropped), so a
/// `snapshots.bak/` sibling can ride the listing — every key is
/// re-checked against the exact prefix before the membership check and
/// the delete. The pass is bounded like every other sweep step:
/// `batch_size` deletes, the backlog converging over the next passes'
/// re-listings. Disabled config deletes nothing; `now` is the pass's
/// timestamp.
///
/// # Errors
///
/// Returns an error when the listing or a membership check fails; per
/// object delete failures are logged and counted, and the next pass
/// retries.
pub async fn sweep_orphans(
    store: &ConnectorStore,
    objects: &Arc<dyn ObjectStore>,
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
    let mut chunks = objects
        .list(Some(&Path::from(SNAPSHOT_PREFIX)))
        .map(|result| {
            result.map_err(|e| {
                let error: Box<dyn std::error::Error + Send + Sync> =
                    format!("listing the snapshots under `{SNAPSHOT_PREFIX}` failed: {e}").into();
                error
            })
        })
        .chunks(batch as usize);
    'pass: while let Some(chunk) = chunks.next().await {
        let mut metas = Vec::with_capacity(chunk.len());
        for meta in chunk {
            metas.push(meta?);
        }
        // S3 prefix listings are raw string matches on the normalized
        // prefix (the trailing slash is dropped): a `snapshots.bak/`
        // sibling can ride the listing — it is never selected, never
        // touched. The re-check rides before the membership query and
        // the deletes.
        metas.retain(|meta| meta.location.as_ref().starts_with(SNAPSHOT_PREFIX));
        // the reference check rides immediately before the deletes of the
        // batch — an upload racing the pass is younger than the grace anyway
        let keys: Vec<String> = metas.iter().map(|meta| meta.location.to_string()).collect();
        let present: HashSet<String> = store
            .snapshot_keys_present(&keys)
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
            match delete_object(objects, &key).await {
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
        tracing::info!(deleted, "retention: orphan snapshots deleted");
    }
    Ok(deleted)
}

/// Runs one snapshot + orphan pass: both sweeps always execute even when
/// the first fails, each pass completion and per-class failure is logged
/// and counted (`retention_errors_total{class="snapshot"|"orphans"}`), and
/// the pass returns an error when either sweep failed so the scheduled tick
/// is released for retry.
///
/// # Errors
///
/// Returns the first sweep's error (after both sweeps ran and recorded
/// their metrics).
pub async fn run_retention_pass(
    store: &ConnectorStore,
    objects: &Arc<dyn ObjectStore>,
    config: &RetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<()> {
    let mut first_error = None;
    match sweep_snapshots(store, objects, config, now).await {
        Ok(report) if !report.is_quiet() => {
            tracing::info!(
                tombstoned = report.tombstoned,
                objects_deleted = report.objects_deleted,
                object_errors = report.object_errors,
                rows_hard_deleted = report.rows_hard_deleted,
                "retention: the snapshot sweep pass finished"
            );
        }
        Ok(_) => {}
        Err(error) => {
            instruments()
                .errors
                .add(1, &[KeyValue::new("class", "snapshot")]);
            tracing::warn!(
                error = %error,
                "retention: the snapshot sweep failed; the next pass retries"
            );
            first_error = Some(error);
        }
    }
    if let Err(error) = sweep_orphans(store, objects, config, now).await {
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

/// The running retention loop's handle: signal and join on shutdown.
pub struct RetentionLoops {
    shutdown: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl RetentionLoops {
    /// Spawns the configured loop — strictly sequential, the first pass
    /// after one full interval (a boot never destroys data). With the
    /// default config (the switch off) nothing spawns; an interval of `0`
    /// disables the loop entirely.
    #[must_use]
    pub fn start(
        store: ConnectorStore,
        objects: Option<Arc<dyn ObjectStore>>,
        config: RetentionConfig,
        owner: String,
    ) -> Self {
        let (shutdown, _) = watch::channel(false);
        let mut handles = Vec::new();
        if config.enabled && config.interval_secs > 0 {
            match objects {
                Some(objects) => {
                    let interval = std::time::Duration::from_secs(config.interval_secs.max(1));
                    let task_store = store.clone();
                    let sweep_store = store.clone();
                    handles.push(aioverload_events::ticks::spawn_periodic(
                        task_store,
                        "connector.snapshot_retention",
                        owner,
                        interval,
                        interval,
                        false,
                        shutdown.subscribe(),
                        move || {
                            let store = sweep_store.clone();
                            let objects = objects.clone();
                            async move {
                                run_retention_pass(&store, &objects, &config, Utc::now()).await
                            }
                        },
                    ));
                }
                None => {
                    tracing::warn!(
                        "retention.enabled is set but objects.s3 is unset: the snapshot sweep has no object store and does not run"
                    );
                }
            }
        }
        RetentionLoops { shutdown, handles }
    }

    /// Whether the loop is running — the disabled default spawns nothing.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.handles.is_empty()
    }

    /// Signals the loop and waits for it: the signal is only acted on
    /// between sweeps, never mid-delete.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        for handle in self.handles {
            let _ = handle.await;
        }
    }
}
