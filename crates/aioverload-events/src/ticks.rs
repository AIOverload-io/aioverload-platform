//! Single-executor-per-tick scheduled jobs over per-domain Postgres leases
//! (ADR-0039 §4).
//!
//! Every worker replica wakes on the same deterministic interval bucket
//! (`tick_id = epoch_millis / interval_millis`) and races one atomic
//! `INSERT .. ON CONFLICT` claim in its own domain store:
//!
//! - exactly one live replica wins an unclaimed tick; peers see `false` and
//!   skip the effect entirely;
//! - a completed tick (`completed_at IS NOT NULL`) is never claimable again,
//!   so a tick can neither run concurrently twice nor complete twice;
//! - a crashed owner's lease expires and a peer reclaims that same `tick_id`;
//! - a failed effect releases its claim immediately so a retry can run it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::watch;

use crate::SharedResult;
use crate::command::BoxFuture;
use aioverload_shared::tracing;

/// The per-domain store port for scheduled tick claims. Each domain
/// implements it over its own `scheduled_ticks` table.
pub trait TickStore: Send + Sync + Clone + 'static {
    /// Claims `(job, tick_id)` for `owner` until `lease` expires. Returns
    /// `true` iff this owner won the tick (previously unclaimed, or its
    /// previous lease expired without completing).
    ///
    /// # Errors
    ///
    /// Returns an error when the claim query fails.
    fn claim_tick<'a>(
        &'a self,
        job: &'a str,
        tick_id: i64,
        owner: &'a str,
        lease: Duration,
    ) -> BoxFuture<'a, SharedResult<bool>>;

    /// Marks `(job, tick_id)` completed by `owner`. Returns `false` when this
    /// owner no longer holds the uncompleted claim.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    fn complete_tick<'a>(
        &'a self,
        job: &'a str,
        tick_id: i64,
        owner: &'a str,
    ) -> BoxFuture<'a, SharedResult<bool>>;

    /// Releases a failed uncompleted claim so a retry can claim it at once.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    fn release_tick<'a>(
        &'a self,
        job: &'a str,
        tick_id: i64,
        owner: &'a str,
    ) -> BoxFuture<'a, SharedResult<()>>;
}

/// The stable tick bucket containing `now` for `interval`.
#[must_use]
pub fn tick_id_at(now: DateTime<Utc>, interval: Duration) -> i64 {
    let millis = i64::try_from(interval.as_millis().max(1)).unwrap_or(i64::MAX);
    now.timestamp_millis().div_euclid(millis)
}

/// Runs `effect` for `tick_id` iff this replica wins the per-domain claim.
/// Returns `Ok(true)` only when this replica executed AND completed the tick.
///
/// # Errors
///
/// Returns the claim, effect or completion error; a failed effect releases
/// the tick so a peer or later pass can retry it.
pub async fn run_tick<S, F, Fut>(
    store: &S,
    job: &str,
    tick_id: i64,
    owner: &str,
    lease: Duration,
    effect: F,
) -> SharedResult<bool>
where
    S: TickStore,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = SharedResult<()>>,
{
    if !store.claim_tick(job, tick_id, owner, lease).await? {
        return Ok(false);
    }
    let renew_every = (lease / 3).max(Duration::from_millis(20));
    let mut effect = std::pin::pin!(effect());
    // Heartbeat the claim while a slow sweep runs so a healthy pass never
    // outlives its lease and races a peer; a crashed task drops this future
    // and stops renewing, letting the expired tick be reclaimed.
    let outcome = loop {
        tokio::select! {
            result = &mut effect => break result,
            _ = tokio::time::sleep(renew_every) => {
                if let Err(error) = store.claim_tick(job, tick_id, owner, lease).await {
                    tracing::warn!(error = %error, job, tick_id, "renewing the scheduled tick lease failed");
                }
            }
        }
    };
    match outcome {
        Ok(()) => store.complete_tick(job, tick_id, owner).await,
        Err(error) => {
            if let Err(release_error) = store.release_tick(job, tick_id, owner).await {
                tracing::warn!(
                    error = %release_error,
                    job,
                    tick_id,
                    "releasing the failed scheduled tick failed; its lease will expire"
                );
            }
            Err(error)
        }
    }
}

/// Spawns a periodic single-executor loop aligned to `interval` buckets.
/// Every replica wakes on the same bucket boundary; exactly one claims and
/// runs the effect. When `run_immediately` is set, one bucketed pass runs at
/// startup before the aligned loop (matching the sandbox GC's boot sweep).
#[allow(clippy::too_many_arguments)]
pub fn spawn_periodic<S, F, Fut>(
    store: S,
    job: impl Into<String>,
    owner: impl Into<String>,
    interval: Duration,
    lease: Duration,
    run_immediately: bool,
    mut shutdown: watch::Receiver<bool>,
    effect: F,
) -> tokio::task::JoinHandle<()>
where
    S: TickStore,
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = SharedResult<()>> + Send + 'static,
{
    let job = job.into();
    let owner = owner.into();
    let interval = interval.max(Duration::from_millis(10));
    let lease = lease.max(Duration::from_millis(20));
    tokio::spawn(async move {
        if run_immediately {
            let tick = tick_id_at(Utc::now(), interval);
            if let Err(error) = run_tick(&store, &job, tick, &owner, lease, &effect).await {
                tracing::warn!(error = %error, job = %job, "the startup scheduled pass failed");
            }
        }
        loop {
            let step_ms = i64::try_from(interval.as_millis().max(1)).unwrap_or(i64::MAX);
            let now_ms = Utc::now().timestamp_millis();
            let next_ms = (now_ms.div_euclid(step_ms) + 1).saturating_mul(step_ms);
            let wait = Duration::from_millis(u64::try_from(next_ms - now_ms).unwrap_or(1).max(1));
            tokio::select! {
                _ = tokio::time::sleep(wait) => {
                    let tick = tick_id_at(Utc::now(), interval);
                    if let Err(error) = run_tick(&store, &job, tick, &owner, lease, &effect).await {
                        tracing::warn!(error = %error, job = %job, tick_id = tick, "the scheduled pass failed");
                    }
                }
                _ = shutdown.changed() => break,
            }
        }
    })
}
