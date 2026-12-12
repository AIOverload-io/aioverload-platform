//! Concurrent DBOS executor fencing and dead-executor recovery (ADR-0039
//! §4, M3).
//!
//! DBOS `=0.6.0`'s `DBOS::launch()` only re-enqueues `PENDING` rows stamped
//! with **its own** `executor_id` (`recovery::reenqueue`), and that id
//! defaults to `"local"` when unconfigured — so two unconfigured workers
//! would tear live workflows off each other, while a crashed worker under a
//! distinct id would never be recovered by its peers.
//!
//! [`ExecutorLease`] closes both gaps without a global leader:
//!
//! 1. **Before** `DBOS::launch()`, the worker claims `(app_name,
//!    executor_id)` in `dbos_executor_leases` (migration `0004`) with a
//!    per-process `boot_id` and a database-clock lease. A live holder's
//!    lease cannot be taken over (a duplicate `replica.id` fails boot once
//!    it sees the live holder keep renewing); a crashed predecessor's lease
//!    is claimed as soon as it expires, and a clean drain releases it at
//!    once so a restarted self keeps its stable id with no wait.
//! 2. Once `DBOS::launch()` succeeds (its built-in own-id re-enqueue now
//!    touches only this dead predecessor's rows), a periodic sweep finds
//!    `PENDING` workflows of `(app_name, app_version)` whose `executor_id`
//!    has **no live lease** in `dbos_executor_leases` and hands exactly
//!    those ids to DBOS's own public
//!    [`SystemDatabase::reenqueue_for_recovery`].
//!
//! Re-enqueueing is one atomic `PENDING → ENQUEUED` write that clears
//! `owner_xid` and preserves `recovery_attempts` (so DBOS's
//! `MAX_RECOVERY_ATTEMPTS` dead-letter cap still parks crash loops). Any
//! live worker's dequeue loop then claims the row with `SKIP LOCKED` and a
//! fresh `owner_xid`; a presumed-dead writer that wakes up afterward is
//! refused by DBOS's `owner_xid` check on every status/step write. Steps
//! remain at-least-once across a crash, and platform steps are idempotent
//! by deterministic ids (launcher `run_commands`, Flow command journal).

use std::sync::Arc;
use std::time::Duration;

use aioverload_shared::SharedResult;
use aioverload_shared::replica::ReplicaConfig;
use aioverload_shared::tracing;
use dbos::sysdb::SystemDatabase;
use sqlx::PgPool;
use uuid::Uuid;

/// One process incarnation's exclusive lease on a DBOS `(app_name,
/// executor_id)` identity, plus its dead-executor recovery sweep.
pub struct ExecutorLease {
    pool: PgPool,
    app_name: String,
    executor_id: String,
    boot_id: Uuid,
    stop_tx: tokio::sync::watch::Sender<bool>,
    heartbeat_task: tokio::task::JoinHandle<()>,
    recovery: tokio::sync::Mutex<Option<RecoveryTask>>,
}

impl Drop for ExecutorLease {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        self.heartbeat_task.abort();
        if let Ok(mut slot) = self.recovery.try_lock()
            && let Some(recovery) = slot.take()
        {
            recovery.task.abort();
        }
    }
}

struct RecoveryTask {
    sysdb: Arc<dyn SystemDatabase>,
    task: tokio::task::JoinHandle<()>,
}

impl ExecutorLease {
    /// Claims `(app_name, replica.id)` before `DBOS::launch()`, waiting out
    /// a crashed predecessor's lease (bounded) and refusing to boot beside
    /// a live duplicate id.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails or a live process keeps
    /// renewing the same executor id past the claim deadline.
    pub async fn acquire(
        pool: &PgPool,
        app_name: &str,
        replica: &ReplicaConfig,
    ) -> SharedResult<Arc<Self>> {
        replica.validate()?;
        let boot_id = Uuid::now_v7();
        let deadline =
            tokio::time::Instant::now() + (replica.lease_ttl() * 3).max(Duration::from_secs(2));
        let retry = replica
            .heartbeat_interval()
            .min(Duration::from_millis(100))
            .max(Duration::from_millis(20));
        let fencing_epoch = loop {
            if let Some(row) = sqlx::query_file!(
                "queries/executor_claim.sql",
                app_name as &str,
                &replica.id as &str,
                boot_id as Uuid,
                replica.lease_ttl_ms as i64
            )
            .fetch_optional(pool)
            .await
            .map_err(|e| {
                format!(
                    "claiming DBOS executor `{app_name}/{}` failed: {e}",
                    replica.id
                )
            })? {
                break row.fencing_epoch;
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "DBOS executor id `{}` for `{app_name}` is held by another live process; configure a distinct replica.id per concurrent worker",
                    replica.id
                )
                .into());
            }
            tokio::time::sleep(retry).await;
        };

        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let heartbeat_pool = pool.clone();
        let heartbeat_app = app_name.to_string();
        let heartbeat_executor = replica.id.clone();
        let ttl_ms = replica.lease_ttl_ms as i64;
        let interval = replica.heartbeat_interval();
        let heartbeat_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
                match sqlx::query_file!(
                    "queries/executor_heartbeat.sql",
                    &heartbeat_app as &str,
                    &heartbeat_executor as &str,
                    boot_id as Uuid,
                    fencing_epoch as i64,
                    ttl_ms as i64
                )
                .fetch_optional(&heartbeat_pool)
                .await
                {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        tracing::error!(
                            app_name = %heartbeat_app,
                            executor_id = %heartbeat_executor,
                            "lost the DBOS executor lease; stopping its heartbeat"
                        );
                        break;
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "DBOS executor heartbeat failed; retrying");
                    }
                }
            }
        });

        Ok(Arc::new(Self {
            pool: pool.clone(),
            app_name: app_name.to_string(),
            executor_id: replica.id.clone(),
            boot_id,
            stop_tx,
            heartbeat_task,
            recovery: tokio::sync::Mutex::new(None),
        }))
    }

    /// The claimed DBOS executor id.
    #[must_use]
    pub fn executor_id(&self) -> &str {
        &self.executor_id
    }

    /// Arms the periodic dead-executor recovery sweep for `app_version`
    /// using DBOS's own non-migrating system-database handle. Idempotent
    /// across concurrent workers: `reenqueue_for_recovery` only moves rows
    /// still `PENDING` under an expired executor id and this version.
    ///
    /// # Errors
    ///
    /// Returns an error when the DBOS system database cannot be opened.
    pub async fn start_recovery(
        &self,
        database_url: &str,
        app_version: &str,
        interval: Duration,
    ) -> SharedResult<()> {
        let mut slot = self.recovery.lock().await;
        if slot.is_some() {
            return Ok(());
        }
        let sysdb = dbos::sysdb::postgres::PostgresSystemDatabase::connect(
            &dbos::sysdb::postgres::Config {
                url: database_url,
                max_connections: 3,
                use_listen_notify: false,
                idle_transaction_timeout: dbos::IdleTransactionTimeout::default(),
                migrate: false,
                settings: dbos::sysdb::postgres::Settings {
                    schema: "dbos",
                    application_name: Some(&self.app_name),
                    ..dbos::sysdb::postgres::Settings::default()
                },
            },
        )
        .await
        .map_err(|e| format!("connecting the DBOS recovery handle failed: {e}"))?;
        let sysdb: Arc<dyn SystemDatabase> = Arc::new(sysdb);
        let sweep_sysdb = sysdb.clone();
        let pool = self.pool.clone();
        let app_name = self.app_name.clone();
        let self_executor = self.executor_id.clone();
        let version = app_version.to_string();
        let mut stop_rx = self.stop_tx.subscribe();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(interval) => {}
                }
                match dead_executors(&pool, &app_name, &version, &self_executor).await {
                    Ok(dead) if dead.is_empty() => {}
                    Ok(dead) => {
                        let refs: Vec<&str> = dead.iter().map(String::as_str).collect();
                        match sweep_sysdb
                            .reenqueue_for_recovery(&refs, &version, dbos::sysdb::INTERNAL_QUEUE)
                            .await
                        {
                            Ok(moved) if !moved.is_empty() => {
                                tracing::info!(
                                    app_name = %app_name,
                                    executors = ?dead,
                                    workflows = moved.len(),
                                    "re-enqueued PENDING workflows of expired DBOS executors"
                                );
                            }
                            Ok(_) => {}
                            Err(error) => {
                                tracing::warn!(error = %error, "DBOS dead-executor re-enqueue failed");
                            }
                        }
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "DBOS dead-executor scan failed");
                    }
                }
            }
        });
        *slot = Some(RecoveryTask { sysdb, task });
        Ok(())
    }

    /// Stops the heartbeat and recovery sweep, closes the DBOS recovery
    /// handle and releases the executor lease so a restarted self (or a
    /// peer) can recover any workflows left `PENDING` immediately.
    pub async fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        self.heartbeat_task.abort();
        if let Some(recovery) = self.recovery.lock().await.take() {
            recovery.task.abort();
            recovery.sysdb.close().await;
        }
        if let Err(error) = sqlx::query_file!(
            "queries/executor_release.sql",
            &self.app_name as &str,
            &self.executor_id as &str,
            self.boot_id as Uuid
        )
        .execute(&self.pool)
        .await
        {
            tracing::warn!(
                error = %error,
                app_name = %self.app_name,
                executor_id = %self.executor_id,
                "releasing the DBOS executor lease failed"
            );
        }
    }
}

/// Lists distinct `executor_id`s holding `PENDING` workflows of
/// `(app_name, app_version)` that have no live lease in
/// `dbos_executor_leases` (excluding this worker's own id). Rows written
/// before M3 (e.g. `"local"` with no registry row) have no live lease and
/// are therefore recoverable immediately. Runtime SQL by design:
/// `dbos.workflow_status` is owned and migrated by DBOS, not by this
/// crate's sqlx schema; the mutation itself rides DBOS's own
/// `SystemDatabase::reenqueue_for_recovery`.
async fn dead_executors(
    pool: &PgPool,
    app_name: &str,
    app_version: &str,
    self_executor: &str,
) -> SharedResult<Vec<String>> {
    let ids = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT w.executor_id \
         FROM dbos.workflow_status w \
         WHERE w.status = 'PENDING' \
           AND w.application_name = $1 \
           AND w.application_version = $2 \
           AND w.executor_id IS NOT NULL \
           AND w.executor_id <> $3 \
           AND NOT EXISTS ( \
               SELECT 1 FROM dbos_executor_leases l \
               WHERE l.app_name = $1 \
                 AND l.executor_id = w.executor_id \
                 AND l.lease_until > now() \
           )",
    )
    .bind(app_name)
    .bind(app_version)
    .bind(self_executor)
    .fetch_all(pool)
    .await
    .map_err(|e| format!("listing dead DBOS executors failed: {e}"))?;
    Ok(ids)
}
