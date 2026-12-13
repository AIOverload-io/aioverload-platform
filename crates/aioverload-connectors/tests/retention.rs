//! The connector snapshot retention suite (ADR-0027 §5, the §4 shape):
//! destructive, disabled by default, honest about its crash windows.
//!
//! - A8: with the default config every pass deletes nothing, nothing
//!   spawns at all, and there is no startup sweep;
//! - A11: the upsert is the re-adoption path (one row, refreshed
//!   `last_used_at`) and the resurrection path (`deleted_at` cleared,
//!   `expires_at` recomputed — after a tombstone AND across a hard
//!   delete, where the insert arm recreates the row); the re-put object
//!   is never re-deleted by the next sweep; the sweep itself tombstones,
//!   deletes and hard-deletes, first-writer-wins under concurrent
//!   sweepers, a crashed pass's keys re-deleted by the next pass;
//! - A10: the orphan pass — the young-object grace, the reference check
//!   (live AND tombstoned rows), the prefix confinement;
//! - A13: the sweep logs carry counts and keys — never payload bytes,
//!   never credentials — even on the injected-failure path.
//!
//! The sweeps take their `now` as a parameter: every scenario drives
//! explicit timestamps — no sleeping, no guessing. The stack is real
//! Postgres (the connector's own migrations) plus the in-memory object
//! store; rows are seeded through the store and objects through the
//! store, exactly like the launcher's retention suite.

mod support;

use std::sync::Arc;

use aioverload_connectors::github::config::RetentionConfig;
use aioverload_connectors::github::retention::{self, RetentionLoops};
use aioverload_connectors::github::snapshot::SNAPSHOT_PREFIX;
use aioverload_connectors::store::ConnectorStore;
use aioverload_shared::object_store::memory::InMemory;
use aioverload_shared::object_store::path::Path;
use aioverload_shared::object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use chrono::{DateTime, Duration, Utc};
use sqlx::Row;
use support::{Container, TestResult, docker, start_container};
use uuid::Uuid;

/// The retention test stack: one Postgres container with the connector's
/// own migrations, one in-memory object store.
struct TestStack {
    docker: bollard::Docker,
    postgres: Container,
    store: ConnectorStore,
    objects: Arc<InMemory>,
}

impl TestStack {
    /// The object store as the sweeps take it.
    fn objects(&self) -> Arc<dyn ObjectStore> {
        self.objects.clone()
    }

    /// Removes the container.
    async fn teardown(self) -> TestResult {
        self.postgres.remove(&self.docker).await;
        Ok(())
    }
}

/// Boots the stack: one Postgres container, the connector's migrations.
async fn boot() -> TestResult<TestStack> {
    let docker = docker().await?;
    // the random tail of a v7 UUID (the prefix is timestamp-derived and
    // would collide across tests in the same window)
    let suffix = Uuid::now_v7().simple().to_string();
    let suffix = &suffix[suffix.len() - 12..];
    let postgres = start_container(
        &docker,
        &format!("connectors-retention-pg-{suffix}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".to_string()],
        vec![],
    )
    .await?;
    let url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        postgres.port
    );
    // Postgres resets connections until it is ready — poll.
    let store = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match ConnectorStore::connect_and_migrate(&url, std::time::Duration::from_secs(45))
                .await
            {
                Ok(store) => break store,
                Err(_) if attempt < 60 => {
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                }
                Err(e) => return Err(e),
            }
        }
    };
    Ok(TestStack {
        docker,
        postgres,
        store,
        objects: Arc::new(InMemory::new()),
    })
}

/// A microsecond-precision now: Postgres `timestamptz` stores
/// microseconds, so the swept timestamps round-trip exactly.
fn precise_now() -> DateTime<Utc> {
    DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).expect("a valid instant")
}

/// A deterministic content address satisfying the table's CHECK.
fn sha(c: char) -> String {
    c.to_string().repeat(64)
}

/// The enabled retention config with the documented defaults.
fn enabled_retention() -> RetentionConfig {
    RetentionConfig {
        enabled: true,
        ..RetentionConfig::default()
    }
}

/// One seeded snapshot: the object put, then the row upsert — the
/// handler's own order (ADR-0027 §5).
async fn seed_snapshot(
    stack: &TestStack,
    sha256: &str,
    body: &[u8],
    expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> TestResult<String> {
    let key = format!("{SNAPSHOT_PREFIX}{sha256}.tar.gz");
    stack
        .objects
        .put(&Path::from(key.as_str()), PutPayload::from(body.to_vec()))
        .await?;
    stack
        .store
        .upsert_snapshot(sha256, &key, body.len() as i64, expires_at, now)
        .await?;
    Ok(key)
}

/// The tracking row, read behind the store's back.
struct SnapshotRow {
    key: String,
    size_bytes: i64,
    expires_at: Option<DateTime<Utc>>,
    deleted_at: Option<DateTime<Utc>>,
    last_used_at: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

async fn row_of(stack: &TestStack, sha256: &str) -> TestResult<Option<SnapshotRow>> {
    let row = sqlx::query(
        "SELECT key, size_bytes, expires_at, deleted_at, last_used_at, created_at FROM github_snapshots WHERE sha256 = $1",
    )
    .bind(sha256)
    .fetch_optional(stack.store.pool())
    .await?;
    Ok(row.map(|row| SnapshotRow {
        key: row.get("key"),
        size_bytes: row.get("size_bytes"),
        expires_at: row.get("expires_at"),
        deleted_at: row.get("deleted_at"),
        last_used_at: row.get("last_used_at"),
        created_at: row.get("created_at"),
    }))
}

/// The number of tracking rows.
async fn row_count(stack: &TestStack) -> TestResult<i64> {
    let row = sqlx::query("SELECT COUNT(*) AS n FROM github_snapshots")
        .fetch_one(stack.store.pool())
        .await?;
    Ok(row.get("n"))
}

/// Whether an object exists in the store.
async fn object_exists(stack: &TestStack, key: &str) -> TestResult<bool> {
    match stack.objects.head(&Path::from(key)).await {
        Ok(_) => Ok(true),
        Err(aioverload_shared::object_store::Error::NotFound { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// A8 — the disabled default: with the default config every pass deletes
/// nothing (rows and objects intact even 400 days out), nothing spawns,
/// an `interval_secs` of 0 disables the loop entirely, and there is no
/// startup sweep.
#[tokio::test]
async fn the_disabled_default_deletes_nothing_and_never_sweeps_at_boot() -> TestResult {
    let stack = boot().await?;
    let scenario = disabled_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn disabled_scenario(stack: &TestStack) -> TestResult {
    let now = precise_now();
    let expired = sha('a');
    let expired_key = seed_snapshot(
        stack,
        &expired,
        b"expired long ago",
        Some(now - Duration::hours(1)),
        now - Duration::days(40),
    )
    .await?;
    let orphan_key = format!("{SNAPSHOT_PREFIX}orphan.tar.gz");
    stack
        .objects
        .put(
            &Path::from(orphan_key.as_str()),
            PutPayload::from_static(b"orphan"),
        )
        .await?;

    // the default config: every switch off — nothing deletes, even with
    // everything expired and 400 days on the clock
    let config = RetentionConfig::default();
    let far = now + Duration::days(400);
    let report = retention::sweep_snapshots(&stack.store, &stack.objects(), &config, far).await?;
    assert!(
        report.is_quiet(),
        "the disabled snapshot sweep deletes nothing: {report:?}"
    );
    assert_eq!(
        retention::sweep_orphans(&stack.store, &stack.objects(), &config, far).await?,
        0,
        "the disabled orphan pass deletes nothing"
    );
    let row = row_of(stack, &expired).await?.expect("the row exists");
    assert_eq!(row.deleted_at, None);
    assert!(object_exists(stack, &expired_key).await?);
    assert!(object_exists(stack, &orphan_key).await?);

    // nothing spawns with the default config
    let loops = RetentionLoops::start(
        stack.store.clone(),
        Some(stack.objects()),
        config,
        "retention-test".to_string(),
    );
    assert!(!loops.is_active(), "the disabled default spawns no loop");
    loops.shutdown().await;

    // an interval of 0 disables the loop entirely, even enabled
    let no_loop = RetentionLoops::start(
        stack.store.clone(),
        Some(stack.objects()),
        RetentionConfig {
            enabled: true,
            interval_secs: 0,
            ..RetentionConfig::default()
        },
        "retention-test".to_string(),
    );
    assert!(!no_loop.is_active(), "interval 0 disables the loop");
    no_loop.shutdown().await;

    // the no-startup-sweep proof: an enabled loop with a long interval
    // deletes nothing before its first full interval
    let loops = RetentionLoops::start(
        stack.store.clone(),
        Some(stack.objects()),
        RetentionConfig {
            interval_secs: 3_600,
            ..enabled_retention()
        },
        "retention-test".to_string(),
    );
    assert!(loops.is_active(), "the opted-in loop runs");
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let row = row_of(stack, &expired).await?.expect("the row exists");
    assert_eq!(
        row.deleted_at, None,
        "no startup sweep: the expired row survives the boot"
    );
    assert!(object_exists(stack, &expired_key).await?);
    assert!(object_exists(stack, &orphan_key).await?);
    loops.shutdown().await;
    Ok(())
}

/// A11 — the upsert is the re-adoption path (one row, refreshed
/// `last_used_at`) and the resurrection path: a snapshot re-executed
/// after tombstoning comes back (`deleted_at` cleared, `expires_at`
/// recomputed) and its re-put object is never re-deleted by the next
/// sweep; across a hard delete the insert arm recreates the row.
#[tokio::test]
async fn the_upsert_readopts_and_resurrects() -> TestResult {
    let stack = boot().await?;
    let scenario = upsert_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn upsert_scenario(stack: &TestStack) -> TestResult {
    let t1 = precise_now();
    let sha = sha('a');
    // the first execution: put then upsert, the expiry from the policy
    let key = seed_snapshot(
        stack,
        &sha,
        b"snapshot-bytes",
        Some(t1 + Duration::days(30)),
        t1,
    )
    .await?;
    let row = row_of(stack, &sha).await?.expect("the row exists");
    assert_eq!(row.key, key);
    assert_eq!(row.size_bytes, 14);
    assert_eq!(row.created_at, t1);
    assert_eq!(row.last_used_at, t1);
    assert_eq!(row.expires_at, Some(t1 + Duration::days(30)));
    assert_eq!(row.deleted_at, None);

    // the re-adoption: a re-execution recomputes the identical bytes —
    // one row, one object, refreshed last_used_at and expiry
    let t2 = t1 + Duration::seconds(5);
    stack
        .objects
        .put(
            &Path::from(key.as_str()),
            PutPayload::from_static(b"snapshot-bytes"),
        )
        .await?;
    stack
        .store
        .upsert_snapshot(&sha, &key, 14, Some(t2 + Duration::days(30)), t2)
        .await?;
    let row = row_of(stack, &sha).await?.expect("the row exists");
    assert_eq!(row.created_at, t1, "the insert arm did not rerun");
    assert_eq!(row.last_used_at, t2, "re-adoption refreshes last_used_at");
    assert_eq!(row.expires_at, Some(t2 + Duration::days(30)));
    assert_eq!(
        row_count(stack).await?,
        1,
        "one row for one content address"
    );

    // the sweep tombstones the expired snapshot and deletes its object
    let expired_at = t2 + Duration::days(31);
    let report = retention::sweep_snapshots(
        &stack.store,
        &stack.objects(),
        &enabled_retention(),
        expired_at,
    )
    .await?;
    assert_eq!(report.tombstoned, 1);
    assert!(!object_exists(stack, &key).await?, "the object is gone");
    let row = row_of(stack, &sha).await?.expect("the row exists");
    assert_eq!(row.deleted_at, Some(expired_at));

    // the resurrection: a re-execution after the tombstone re-puts the
    // object and upserts — deleted_at cleared, expires_at recomputed
    let t3 = expired_at + Duration::seconds(5);
    stack
        .objects
        .put(
            &Path::from(key.as_str()),
            PutPayload::from_static(b"snapshot-bytes"),
        )
        .await?;
    stack
        .store
        .upsert_snapshot(&sha, &key, 14, Some(t3 + Duration::days(30)), t3)
        .await?;
    let row = row_of(stack, &sha).await?.expect("the row exists");
    assert_eq!(
        row.deleted_at, None,
        "the resurrection cleared the tombstone"
    );
    assert_eq!(row.last_used_at, t3);
    assert_eq!(row.expires_at, Some(t3 + Duration::days(30)));
    // the next sweep never re-deletes the fresh object: the row is live
    // and unexpired
    let report = retention::sweep_snapshots(
        &stack.store,
        &stack.objects(),
        &enabled_retention(),
        t3 + Duration::hours(1),
    )
    .await?;
    assert!(
        report.is_quiet(),
        "a resurrected snapshot is never re-selected: {report:?}"
    );
    assert!(
        object_exists(stack, &key).await?,
        "the re-put object is never re-deleted"
    );

    // across a hard delete the insert arm recreates the row
    sqlx::query("DELETE FROM github_snapshots WHERE sha256 = $1")
        .bind(&sha)
        .execute(stack.store.pool())
        .await?;
    let t4 = t3 + Duration::seconds(5);
    stack
        .store
        .upsert_snapshot(&sha, &key, 14, Some(t4 + Duration::days(30)), t4)
        .await?;
    let row = row_of(stack, &sha).await?.expect("the row is recreated");
    assert_eq!(row.created_at, t4, "the insert arm recreated the row");
    assert_eq!(row.last_used_at, t4);
    assert_eq!(row.deleted_at, None);
    Ok(())
}

/// A11's sweep half: tombstone-first, first-writer-wins under concurrent
/// sweepers, the crashed pass's keys re-deleted by the next pass
/// (idempotent), the grace before the hard delete — and only expired,
/// live rows are ever selected.
#[tokio::test]
async fn the_snapshot_sweep_tombstones_deletes_and_hard_deletes() -> TestResult {
    let stack = boot().await?;
    let scenario = sweep_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn sweep_scenario(stack: &TestStack) -> TestResult {
    let now = precise_now();
    // one expired snapshot, one unexpired, one with a NULL expiry (a
    // legacy row, or a class kept forever): only the first is selected
    let expired = sha('a');
    let expired_key = seed_snapshot(
        stack,
        &expired,
        b"expired",
        Some(now - Duration::hours(1)),
        now - Duration::days(40),
    )
    .await?;
    let unexpired = sha('b');
    let unexpired_key = seed_snapshot(
        stack,
        &unexpired,
        b"unexpired",
        Some(now + Duration::days(30)),
        now,
    )
    .await?;
    let legacy = sha('c');
    let legacy_key =
        seed_snapshot(stack, &legacy, b"legacy", None, now - Duration::days(90)).await?;

    let config = enabled_retention();

    // pass 1: tombstone + object delete; nothing is past the grace yet
    let report = retention::sweep_snapshots(&stack.store, &stack.objects(), &config, now).await?;
    assert_eq!(report.tombstoned, 1);
    assert_eq!(report.rows_hard_deleted, 0, "nothing past the grace yet");
    let row = row_of(stack, &expired).await?.expect("the row exists");
    assert_eq!(row.deleted_at, Some(now));
    assert!(!object_exists(stack, &expired_key).await?);
    for (sha, key) in [(&unexpired, &unexpired_key), (&legacy, &legacy_key)] {
        let row = row_of(stack, sha).await?.expect("the row exists");
        assert_eq!(row.deleted_at, None, "only expired live rows are selected");
        assert!(object_exists(stack, key).await?, "{key} survives");
    }

    // the crash window: a pass tombstoned the row, then "crashed" before
    // the object delete — the next pass re-deletes the same key
    let crashed = sha('d');
    let crashed_key = seed_snapshot(
        stack,
        &crashed,
        b"crashed",
        Some(now - Duration::hours(3)),
        now - Duration::days(40),
    )
    .await?;
    sqlx::query("UPDATE github_snapshots SET deleted_at = $2 WHERE sha256 = $1")
        .bind(&crashed)
        .bind(now - Duration::hours(1))
        .execute(stack.store.pool())
        .await?;
    assert!(
        object_exists(stack, &crashed_key).await?,
        "the crashed pass left the object behind"
    );
    let report = retention::sweep_snapshots(&stack.store, &stack.objects(), &config, now).await?;
    assert!(
        !object_exists(stack, &crashed_key).await?,
        "the next pass re-deletes the crashed key"
    );
    assert!(report.objects_deleted >= 1);
    let row = row_of(stack, &crashed).await?.expect("the row exists");
    assert_eq!(
        row.deleted_at,
        Some(now - Duration::hours(1)),
        "still tombstoned, not hard-deleted: the grace has not elapsed"
    );
    // the object delete is idempotent: the object already gone is success
    let report = retention::sweep_snapshots(&stack.store, &stack.objects(), &config, now).await?;
    assert_eq!(report.object_errors, 0, "a missing object is not an error");

    // the grace: rows tombstoned past it hard-delete, inside it they stay
    sqlx::query("UPDATE github_snapshots SET deleted_at = $2 WHERE sha256 = $1")
        .bind(&expired)
        .bind(now - Duration::days(8))
        .execute(stack.store.pool())
        .await?;
    let report = retention::sweep_snapshots(&stack.store, &stack.objects(), &config, now).await?;
    assert_eq!(report.rows_hard_deleted, 1, "the row past the grace");
    assert!(
        row_of(stack, &expired).await?.is_none(),
        "hard-deleted: the row is gone"
    );
    let row = row_of(stack, &crashed).await?.expect("the row exists");
    assert_eq!(
        row.deleted_at,
        Some(now - Duration::hours(1)),
        "the 1-hour-old tombstone stays inside the grace"
    );

    // first-writer-wins: two racing sweeps tombstone each snapshot once
    let mut shas = Vec::new();
    for n in 0..4u64 {
        let sha = format!("{:064x}", 1_000 + n);
        seed_snapshot(
            stack,
            &sha,
            format!("concurrent {n}").as_bytes(),
            Some(now - Duration::minutes(30)),
            now - Duration::days(40),
        )
        .await?;
        shas.push(sha);
    }
    let objects = stack.objects();
    let (first, second) = tokio::join!(
        retention::sweep_snapshots(&stack.store, &objects, &config, now),
        retention::sweep_snapshots(&stack.store, &objects, &config, now),
    );
    let tombstoned = first?.tombstoned + second?.tombstoned;
    assert_eq!(
        tombstoned, 4,
        "each snapshot is tombstoned exactly once across the racing sweeps"
    );
    for sha in &shas {
        let row = row_of(stack, sha).await?.expect("the row exists");
        assert_eq!(row.deleted_at, Some(now));
    }
    Ok(())
}

/// A10 — the orphan pass: the young-object grace, the reference check
/// (live AND tombstoned rows), the prefix confinement.
#[tokio::test]
async fn the_orphan_pass_respects_the_grace_and_the_references() -> TestResult {
    let stack = boot().await?;
    let scenario = orphan_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn orphan_scenario(stack: &TestStack) -> TestResult {
    let now = precise_now();
    // a live row references its object
    let live = sha('a');
    let live_key = seed_snapshot(stack, &live, b"live", None, now).await?;
    // a tombstoned row still references its object: the tombstone path
    // owns it, the orphan pass never touches it
    let tombstoned = sha('b');
    let tombstoned_key = seed_snapshot(stack, &tombstoned, b"tombstoned", None, now).await?;
    sqlx::query("UPDATE github_snapshots SET deleted_at = $2 WHERE sha256 = $1")
        .bind(&tombstoned)
        .bind(now - Duration::hours(2))
        .execute(stack.store.pool())
        .await?;
    // two row-less objects inside the snapshot prefix, plus objects
    // outside it
    let young_key = format!("{SNAPSHOT_PREFIX}orphan-young.tar.gz");
    let old_key = format!("{SNAPSHOT_PREFIX}orphan-old.tar.gz");
    let outside_key = "connectors/github/other/outside.tar.gz";
    let other_prefix_key = "launcher/runs/outside.tar.gz";
    for key in [
        young_key.as_str(),
        old_key.as_str(),
        outside_key,
        other_prefix_key,
    ] {
        stack
            .objects
            .put(&Path::from(key), PutPayload::from_static(b"orphan"))
            .await?;
    }

    let config = enabled_retention();

    // inside the grace (23h < 24h): nothing is touched
    let deleted = retention::sweep_orphans(
        &stack.store,
        &stack.objects(),
        &config,
        now + Duration::hours(23),
    )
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
    let deleted = retention::sweep_orphans(
        &stack.store,
        &stack.objects(),
        &config,
        now + Duration::hours(25),
    )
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
    retention::sweep_snapshots(
        &stack.store,
        &stack.objects(),
        &config,
        now + Duration::hours(25),
    )
    .await?;
    assert!(!object_exists(stack, &tombstoned_key).await?);
    Ok(())
}

/// What a `HookStore` does when its hook key is deleted.
#[derive(Clone)]
enum DeleteHook {
    /// The delete always fails — the injected transient error of the
    /// sweep's object step.
    Fail,
    /// The delete first re-executes one snapshot (the ADR-0027 §5
    /// resurrection: the object re-put, then the row upsert) — the
    /// deterministic seam of the resurrection guard.
    Resurrect {
        /// The connector store the upsert rides.
        store: ConnectorStore,
        /// The resurrected snapshot's content address.
        sha256: String,
        /// The resurrected snapshot's object key.
        key: String,
        /// The resurrected snapshot's body (the re-put).
        body: &'static [u8],
        /// The expiry the re-execution computes from the active policy.
        expires_at: DateTime<Utc>,
        /// The re-execution's timestamp.
        now: DateTime<Utc>,
    },
    /// No hook: the delete delegates.
    None,
}

/// A test object store over the in-memory one with two seams: the
/// listing can apply the raw string-prefix semantics of real S3 (the
/// in-memory store's part-aware matching never returns a `snapshots.bak/`
/// sibling), and one key's delete can fail or resurrect a snapshot row.
struct HookStore {
    /// The real bytes.
    inner: Arc<InMemory>,
    /// List with raw string-prefix semantics, like real S3.
    string_prefix_listing: bool,
    /// The key whose delete fires the hook.
    hook_key: String,
    /// What the hook does.
    hook: DeleteHook,
}

impl HookStore {
    /// The failing-delete seam (the hygiene test).
    fn failing(inner: Arc<InMemory>, fail_key: String) -> Arc<dyn ObjectStore> {
        Arc::new(HookStore {
            inner,
            string_prefix_listing: false,
            hook_key: fail_key,
            hook: DeleteHook::Fail,
        })
    }

    /// The raw string-prefix listing seam (the sibling-prefix test).
    fn string_prefix(inner: Arc<InMemory>) -> Arc<dyn ObjectStore> {
        Arc::new(HookStore {
            inner,
            string_prefix_listing: true,
            hook_key: String::new(),
            hook: DeleteHook::None,
        })
    }

    /// The resurrection seam (the recheck test).
    fn resurrecting(
        inner: Arc<InMemory>,
        trigger_key: String,
        hook: DeleteHook,
    ) -> Arc<dyn ObjectStore> {
        Arc::new(HookStore {
            inner,
            string_prefix_listing: false,
            hook_key: trigger_key,
            hook,
        })
    }
}

impl std::fmt::Debug for HookStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookStore").finish_non_exhaustive()
    }
}

impl std::fmt::Display for HookStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HookStore")
    }
}

#[async_trait::async_trait]
impl ObjectStore for HookStore {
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
        let hook_key = self.hook_key.clone();
        let hook = self.hook.clone();
        locations
            .then(move |location| {
                let inner = inner.clone();
                let hook_key = hook_key.clone();
                let hook = hook.clone();
                async move {
                    let location = location?;
                    if location.as_ref() == hook_key.as_str() {
                        match &hook {
                            DeleteHook::Fail => {
                                return Err(aioverload_shared::object_store::Error::Generic {
                                    store: "hook-store",
                                    source: "the injected delete failure".into(),
                                });
                            }
                            DeleteHook::Resurrect {
                                store,
                                sha256,
                                key,
                                body,
                                expires_at,
                                now,
                            } => {
                                // the re-execution of ADR-0027 §5: the
                                // object re-put, then the row upsert
                                inner
                                    .put(&Path::from(key.as_str()), PutPayload::from_static(body))
                                    .await?;
                                store
                                    .upsert_snapshot(
                                        sha256,
                                        key,
                                        body.len() as i64,
                                        Some(*expires_at),
                                        *now,
                                    )
                                    .await
                                    .map_err(|e| {
                                        aioverload_shared::object_store::Error::Generic {
                                            store: "hook-store",
                                            source: e,
                                        }
                                    })?;
                            }
                            DeleteHook::None => {}
                        }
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
        use futures::StreamExt;
        if !self.string_prefix_listing {
            return self.inner.list(prefix);
        }
        // real S3 semantics: a raw string prefix match on the normalized
        // prefix — a `snapshots.bak/` sibling rides the listing
        let prefix = prefix.map(|p| p.as_ref().to_string()).unwrap_or_default();
        self.inner
            .list(None)
            .filter(move |meta| {
                let keep = match meta {
                    Ok(meta) => meta.location.as_ref().starts_with(&prefix),
                    Err(_) => true,
                };
                async move { keep }
            })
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

/// A13 — the sweep logs carry counts and keys: never payload bytes,
/// never credentials — even on the injected-failure path.
#[tokio::test]
async fn the_sweeps_logs_carry_no_secrets() -> TestResult {
    let stack = boot().await?;
    let scenario = hygiene_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn hygiene_scenario(stack: &TestStack) -> TestResult {
    let now = precise_now();
    let payload = b"sentinel-payload-bytes-never-logged";
    let expired = sha('a');
    let key = seed_snapshot(
        stack,
        &expired,
        payload,
        Some(now - Duration::hours(1)),
        now - Duration::days(40),
    )
    .await?;
    let orphan_key = format!("{SNAPSHOT_PREFIX}orphan.tar.gz");
    stack
        .objects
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
    let failing = HookStore::failing(stack.objects.clone(), key.clone());
    let config = enabled_retention();
    let report = retention::sweep_snapshots(&stack.store, &failing, &config, now).await?;
    assert_eq!(report.object_errors, 1, "the injected failure is counted");
    let row = row_of(stack, &expired).await?.expect("the row exists");
    assert_eq!(
        row.deleted_at,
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
    for sentinel in ["sentinel-payload-bytes-never-logged", "postgres:postgres"] {
        assert!(
            !logs.contains(sentinel),
            "the sweep logs never carry `{sentinel}`: {logs}"
        );
    }
    Ok(())
}

/// The orphan pass's prefix guard: a real S3 prefix listing is a raw
/// string match on the normalized prefix (the trailing slash is dropped),
/// so a `connectors/github/snapshots.bak/` sibling can ride the listing —
/// the in-memory store's part-aware matching never returns it, so the
/// test lists with real S3 semantics. The pass re-checks every key
/// against the exact prefix: the sibling is neither selected nor
/// deleted.
#[tokio::test]
async fn the_orphan_pass_never_touches_a_sibling_prefix() -> TestResult {
    let stack = boot().await?;
    let scenario = sibling_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn sibling_scenario(stack: &TestStack) -> TestResult {
    let now = precise_now();
    // a real orphan under the exact prefix (the control: the pass runs
    // and deletes) and the sibling the raw string prefix can list
    let orphan_key = format!("{SNAPSHOT_PREFIX}orphan.tar.gz");
    let sibling_key = "connectors/github/snapshots.bak/old.tar.gz";
    for key in [orphan_key.as_str(), sibling_key] {
        stack
            .objects
            .put(&Path::from(key), PutPayload::from_static(b"old"))
            .await?;
    }
    let config = enabled_retention();
    let far = now + Duration::hours(25);
    // the listing rides real S3 string-prefix semantics: the sibling is
    // listed, and the pass's guard must skip it
    let listing = HookStore::string_prefix(stack.objects.clone());
    let deleted = retention::sweep_orphans(&stack.store, &listing, &config, far).await?;
    assert_eq!(deleted, 1, "only the real orphan under the exact prefix");
    assert!(
        !object_exists(stack, &orphan_key).await?,
        "the real orphan is reaped"
    );
    assert!(
        object_exists(stack, sibling_key).await?,
        "the sibling is never selected, never deleted"
    );
    Ok(())
}

/// A11's resurrection guard, deterministically: the object-delete step
/// re-verifies each row is still tombstoned immediately before its
/// delete — a resurrection landing between the batch selection and the
/// delete skips it, and the re-put object survives.
#[tokio::test]
async fn the_object_delete_rechecks_the_tombstone_before_deleting() -> TestResult {
    let stack = boot().await?;
    let scenario = recheck_scenario(&stack).await;
    let torn_down = stack.teardown().await;
    scenario?;
    torn_down?;
    Ok(())
}

async fn recheck_scenario(stack: &TestStack) -> TestResult {
    let now = precise_now();
    // two expired snapshots; the sweep tombstones both in one pass, and
    // the object step processes A first (the (deleted_at, sha256) order)
    let sha_a = sha('a');
    let key_a = seed_snapshot(
        stack,
        &sha_a,
        b"snapshot a",
        Some(now - Duration::hours(2)),
        now - Duration::days(40),
    )
    .await?;
    let sha_b = sha('b');
    let key_b = seed_snapshot(
        stack,
        &sha_b,
        b"snapshot b",
        Some(now - Duration::hours(1)),
        now - Duration::days(40),
    )
    .await?;

    // the seam: deleting A's object first re-executes B — the object
    // re-put, then the row upsert (deleted_at cleared, expires_at
    // recomputed from the active policy)
    let resurrect_expires = now + Duration::days(30);
    let store = HookStore::resurrecting(
        stack.objects.clone(),
        key_a.clone(),
        DeleteHook::Resurrect {
            store: stack.store.clone(),
            sha256: sha_b.clone(),
            key: key_b.clone(),
            body: b"snapshot b",
            expires_at: resurrect_expires,
            now,
        },
    );
    let config = enabled_retention();
    let report = retention::sweep_snapshots(&stack.store, &store, &config, now).await?;
    assert_eq!(report.tombstoned, 2, "both expired rows tombstone");
    assert_eq!(report.objects_deleted, 1, "only A's object is deleted");
    assert_eq!(report.object_errors, 0);
    assert!(!object_exists(stack, &key_a).await?, "A's object is gone");
    let row_a = row_of(stack, &sha_a).await?.expect("A's row exists");
    assert_eq!(row_a.deleted_at, Some(now), "A stays tombstoned");
    // the guard skipped B's delete: the row is live, the object survives
    let row_b = row_of(stack, &sha_b).await?.expect("B's row exists");
    assert_eq!(
        row_b.deleted_at, None,
        "the resurrection cleared B's tombstone"
    );
    assert_eq!(
        row_b.expires_at,
        Some(resurrect_expires),
        "the expiry is recomputed from the active policy"
    );
    assert!(
        object_exists(stack, &key_b).await?,
        "B's re-put object survives"
    );

    // the next pass: A's key re-deletes idempotently; B — live and
    // unexpired — is never re-selected, its object never re-deleted
    let report = retention::sweep_snapshots(
        &stack.store,
        &stack.objects(),
        &config,
        now + Duration::hours(1),
    )
    .await?;
    assert_eq!(report.tombstoned, 0, "B is never re-selected");
    assert!(
        object_exists(stack, &key_b).await?,
        "B's object is never re-deleted"
    );
    let row_b = row_of(stack, &sha_b).await?.expect("B's row exists");
    assert_eq!(row_b.deleted_at, None);
    Ok(())
}
