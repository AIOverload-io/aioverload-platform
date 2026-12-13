//! The IAM audit trail retention (ADR-0027 §7): optional, off by default,
//! decision-independent.
//!
//! One loop on the sandbox GC pattern — strictly sequential (never
//! concurrent with itself), bounded (`batch_size` per pass), honestly
//! logged, and never crashing or blocking the service: a pass's error is
//! logged, counted, and retried at the next pass. There is no startup
//! sweep — the first pass runs after one full interval, so a boot never
//! destroys data. With the default config nothing spawns at all and no
//! row is ever deleted.
//!
//! The purge is decision-independent by construction: `audit_events` is
//! written by the audit sink and read by exactly one query (the admin
//! audit route); guard decisions evaluate Cedar over the principals,
//! roles, scopes and delegations tables, and ownership/chain verification
//! reads `delegations` and the owning services' own stores. No decision
//! path reads the trail, so purging old rows never changes a decision —
//! the A12 acceptance proves a delegation introspection and a guarded
//! owner call behave identically before and after a purge.
//!
//! The sweep takes its `now` as a parameter: the loop passes
//! `Utc::now()`, tests drive explicit timestamps — no sleeping, no
//! guessing. Logs and metrics carry counts only — never row contents,
//! never credentials. `retention_deleted_total{class="audit"}` counts the
//! purged rows. The `iam.v0.audit.>` JetStream stream's retention stays
//! broker configuration — a runbook line, not code.

use std::sync::OnceLock;

use aioverload_shared::SharedResult;
use aioverload_shared::opentelemetry;
use aioverload_shared::opentelemetry::KeyValue;
use aioverload_shared::tracing;
use chrono::DateTime;
use chrono::Utc;

use crate::db::Store;
use crate::state::AuditRetentionConfig;

/// The request-scoped instruments, built once against whatever the global
/// meter is at that moment — the shared http module's pattern: real
/// instruments appear only when the daemon's `init` ran first.
struct Instruments {
    deleted: opentelemetry::metrics::Counter<u64>,
    errors: opentelemetry::metrics::Counter<u64>,
}

static INSTRUMENTS: OnceLock<Instruments> = OnceLock::new();

fn instruments() -> &'static Instruments {
    INSTRUMENTS.get_or_init(|| {
        let meter = opentelemetry::global::meter("aioverload-iam-server");
        Instruments {
            deleted: meter.u64_counter("retention_deleted_total").build(),
            errors: meter.u64_counter("retention_errors_total").build(),
        }
    })
}

/// One audit purge pass (ADR-0027 §7): one bounded batch of rows older
/// than `max_age_days`, oldest first, backed by the existing
/// `audit_events_time_idx`. Disabled (`enabled = false`) config deletes
/// nothing. `now` is the pass's timestamp.
///
/// # Errors
///
/// Returns an error when the delete fails; the caller (the loop) logs,
/// counts and retries at the next pass.
pub async fn purge_batch(
    store: &Store,
    config: &AuditRetentionConfig,
    now: DateTime<Utc>,
) -> SharedResult<u64> {
    if !config.enabled {
        return Ok(0);
    }
    let cutoff = now - chrono::Duration::days(i64::from(config.max_age_days));
    let deleted = store.purge_audit(cutoff, config.batch_size).await?;
    if deleted > 0 {
        instruments()
            .deleted
            .add(deleted, &[KeyValue::new("class", "audit")]);
        tracing::info!(deleted, "retention: audit rows purged");
    }
    Ok(deleted)
}

/// Spawns the single-executor-per-tick audit retention loop when it is
/// opted in — one replica executes each interval bucket across the fleet,
/// and the first pass runs after one full interval (a boot never destroys
/// data). With the default config (the switch off) nothing spawns; an
/// interval of `0` disables the loop entirely.
pub fn spawn_loop(
    store: Store,
    owner: String,
    config: AuditRetentionConfig,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !config.enabled || config.interval_secs == 0 {
        return None;
    }
    let interval = std::time::Duration::from_secs(config.interval_secs.max(1));
    let task_store = store.clone();
    let sweep_store = store.clone();
    Some(aioverload_events::ticks::spawn_periodic(
        task_store,
        "iam.audit_retention",
        owner,
        interval,
        interval,
        false,
        shutdown,
        move || {
            let store = sweep_store.clone();
            async move {
                purge_batch(&store, &config, Utc::now())
                    .await
                    .inspect_err(|_| {
                        instruments()
                            .errors
                            .add(1, &[KeyValue::new("class", "audit")]);
                    })?;
                Ok(())
            }
        },
    ))
}
