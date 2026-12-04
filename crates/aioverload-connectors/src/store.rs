//! The connector's own Postgres state (ADR-0023 §5): the webhook delivery
//! ledger — audit and redelivery fast path, **never a gate** — and the
//! connector command journal, the connector's own idempotence authority.
//! Queries live in `queries/*.sql`, compile-time checked by sqlx, the
//! offline cache committed under `.sqlx/`.

use std::time::Duration;

use aioverload_events::command::{BoxFuture, CommandBegin, IdempotencyStore};
use aioverload_shared::SharedResult;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

/// The lease of a connector command reservation (ADR-0022 §7): 45 s — over
/// the 30 s handler hold plus margin, so a crashed attempt is reclaimed only
/// once no live handler can still be running.
pub const JOURNAL_LEASE: Duration = Duration::from_secs(45);

/// Connects a pool with the platform's sane defaults.
///
/// # Errors
///
/// Returns an error when the database is unreachable.
pub async fn connect(url: &str) -> SharedResult<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(8)
        .connect(url)
        .await
        .map_err(|e| format!("failed to connect to the connector database: {e}"))?;
    Ok(pool)
}

/// Runs the embedded migrations against the database.
///
/// # Errors
///
/// Returns an error when a migration fails.
pub async fn migrate(pool: &PgPool) -> SharedResult<()> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| format!("failed to run the connector migrations: {e}"))?;
    Ok(())
}

/// The delivery ledger row as the redelivery fast path reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryRow {
    /// `pending`, `started`, `ignored` or `failed`.
    pub status: String,
    /// The execution the delivery started, when it did.
    pub execution_id: Option<String>,
    /// The Job the delivery started, when it did.
    pub job_id: Option<Uuid>,
}

/// The connector's store: one pool over the two tables.
#[derive(Debug, Clone)]
pub struct ConnectorStore {
    pool: PgPool,
    /// How long a command reservation lives before a crashed attempt may be
    /// retried.
    lease: Duration,
}

impl ConnectorStore {
    /// Wraps an already-connected pool.
    #[must_use]
    pub fn new(pool: PgPool, lease: Duration) -> Self {
        ConnectorStore { pool, lease }
    }

    /// Connects and migrates: the daemon's boot path.
    ///
    /// # Errors
    ///
    /// Returns an error when the database is unreachable or a migration
    /// fails.
    pub async fn connect_and_migrate(url: &str, lease: Duration) -> SharedResult<Self> {
        let pool = connect(url).await?;
        migrate(&pool).await?;
        Ok(ConnectorStore { pool, lease })
    }

    /// The underlying pool, for tests that inspect the ledger directly.
    #[must_use]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Records a verified delivery as `pending`; a redelivery keeps the
    /// existing row (the ledger is audit, the deterministic ids are the
    /// dedup).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn record_delivery(
        &self,
        delivery_id: &str,
        event: &str,
        action: Option<&str>,
        installation_id: Option<u64>,
        repository_id: Option<u64>,
        repository: Option<&str>,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/delivery_insert.sql",
            delivery_id,
            event,
            action,
            installation_id.map(|id| id as i64),
            repository_id.map(|id| id as i64),
            repository
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to record the delivery `{delivery_id}`: {e}"))?;
        Ok(())
    }

    /// Reads a delivery's ledger row.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn delivery(&self, delivery_id: &str) -> SharedResult<Option<DeliveryRow>> {
        let row = sqlx::query_file!("queries/delivery_get.sql", delivery_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the delivery `{delivery_id}`: {e}"))?;
        Ok(row.map(|row| DeliveryRow {
            status: row.status,
            execution_id: row.execution_id,
            job_id: row.job_id,
        }))
    }

    /// Marks a delivery's terminal ledger status (`started`, `ignored` or
    /// `failed`).
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn mark_delivery(
        &self,
        delivery_id: &str,
        status: &str,
        execution_id: Option<&str>,
        job_id: Option<Uuid>,
        error: Option<&str>,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/delivery_mark.sql",
            delivery_id,
            status,
            execution_id,
            job_id,
            error
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to mark the delivery `{delivery_id}`: {e}"))?;
        Ok(())
    }

    /// Attaches the outcome event subject to a reserved command — the
    /// handler knows it; a guard-level replay republishes the recorded
    /// outcome there.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn attach_outcome_subject(
        &self,
        command_id: Uuid,
        outcome_subject: &str,
    ) -> SharedResult<()> {
        sqlx::query_file!(
            "queries/connector_journal_attach_subject.sql",
            command_id,
            outcome_subject
        )
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to attach the outcome subject of {command_id}: {e}"))?;
        Ok(())
    }

    /// The recorded outcome event subject of a command, when attached.
    ///
    /// # Errors
    ///
    /// Returns the database error.
    pub async fn outcome_subject_of(&self, command_id: Uuid) -> SharedResult<Option<String>> {
        let row = sqlx::query_file!("queries/connector_journal_outcome_subject.sql", command_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| format!("failed to read the outcome subject of {command_id}: {e}"))?;
        Ok(row.and_then(|row| row.outcome_subject))
    }
}

impl IdempotencyStore for ConnectorStore {
    /// The guard's idempotence verdict, atomic in SQL so it holds across
    /// connector replicas: reserve-or-replay, with the 45 s lease reclaiming
    /// reservations left by a crash.
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            let inserted = sqlx::query_file!("queries/connector_journal_insert.sql", command_id)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("failed to reserve the command {command_id}: {e}"))?
                .rows_affected();
            if inserted == 1 {
                return Ok(CommandBegin::Fresh);
            }
            let row = sqlx::query_file!("queries/connector_journal_get.sql", command_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| format!("failed to read the command {command_id}: {e}"))?;
            match row {
                Some(row) if row.status == "completed" => {
                    Ok(CommandBegin::Replay(row.outcome.unwrap_or_default()))
                }
                Some(row)
                    if row.reserved_at
                        < chrono::Utc::now()
                            - chrono::Duration::from_std(self.lease)
                                .unwrap_or(chrono::Duration::seconds(45)) =>
                {
                    // a reservation left by a crash: reclaim it
                    sqlx::query_file!("queries/connector_journal_reclaim.sql", command_id)
                        .execute(&self.pool)
                        .await
                        .map_err(|e| format!("failed to reclaim the command {command_id}: {e}"))?;
                    Ok(CommandBegin::Fresh)
                }
                _ => Ok(CommandBegin::InProgress),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move {
            sqlx::query_file!(
                "queries/connector_journal_complete.sql",
                command_id,
                outcome
            )
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to complete the command {command_id}: {e}"))?;
            Ok(())
        })
    }
}
