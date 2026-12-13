//! Reliable post-commit publication over per-domain transactional outboxes
//! (ADR-0039 §4).
//!
//! A domain writes its state change AND its [`OutboxEvent`] in the **same**
//! Postgres transaction on the domain's own pool (via [`OutboxStore::enqueue`]
//! for standalone guard audit facts, or the domain's transactional outbox
//! insert inside the state-change transaction). No app-global outbox database
//! exists, and nothing relies on an in-memory channel.
//!
//! [`OutboxRelay`] runs on `worker` replicas against one domain's
//! [`OutboxStore`]:
//!
//! 1. claim a bounded batch of unpublished rows with `FOR UPDATE SKIP LOCKED`
//!    under a fresh per-batch `claim_id` and a bounded lease — concurrent
//!    relays on other replicas skip locked rows and never claim the same live
//!    lease;
//! 2. publish each row to JetStream with `Nats-Msg-Id = event id` and await
//!    the server's [`PublishAck`](crate::stream::PublishAck);
//! 3. mark the row published in the same per-domain store only after the ack.
//!
//! Delivery is **at-least-once, never exactly-once**: a crash before the first
//! publish leaves the row unpublished for the next claimant; a crash after the
//! broker ack but before the mark lets another worker redeliver the **same
//! deterministic event id**, which the stream deduplicates within its
//! duplicate window and idempotent consumers deduplicate beyond it.

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio::sync::watch;
use uuid::Uuid;

use crate::SharedResult;
use crate::bus::EventBus;
use crate::command::BoxFuture;
use crate::events::EventEnvelope;
use crate::stream::{Retention, Stream, StreamSpec};
use crate::subject::{Subject, SubjectFilter};
use aioverload_shared::tracing;

/// The broker deduplication window on lifecycle/audit streams (15 minutes):
/// covers relay claim leases and worker restarts; consumers stay idempotent
/// beyond it.
pub const OUTBOX_DUPLICATE_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Default batch size one relay claims per pass.
pub const DEFAULT_OUTBOX_BATCH: i64 = 64;
/// Default claim lease: long enough for a batch of JetStream acks, short
/// enough for a crashed relay's rows to be reclaimed promptly.
pub const DEFAULT_OUTBOX_LEASE: Duration = Duration::from_secs(15);
/// Default poll interval between empty passes.
pub const DEFAULT_OUTBOX_POLL: Duration = Duration::from_millis(250);
/// Default backoff before a failed publish may be reclaimed.
pub const DEFAULT_OUTBOX_RETRY: Duration = Duration::from_secs(1);

/// One committed event waiting in a domain's own transactional outbox.
/// Payloads and metadata must be non-secret (ids, kinds, statuses, redacted
/// context only).
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxEvent {
    /// The deterministic event id — both the envelope id and the JetStream
    /// `Nats-Msg-Id` deduplication key.
    pub id: Uuid,
    /// The validated versioned subject.
    pub subject: Subject,
    /// The full event envelope.
    pub envelope: EventEnvelope<serde_json::Value>,
    /// When the event was committed.
    pub created_at: DateTime<Utc>,
}

impl OutboxEvent {
    /// Builds an outbox event from a typed payload. `id` pins a deterministic
    /// event id (e.g. a UUIDv5 over the state transition); `None` mints a
    /// fresh UUID v7.
    ///
    /// # Errors
    ///
    /// Returns an error when the payload cannot serialize to JSON.
    pub fn new<T: Serialize>(
        id: Option<Uuid>,
        subject: Subject,
        source: impl Into<String>,
        payload: &T,
    ) -> SharedResult<Self> {
        let mut envelope = EventEnvelope::new(source, serde_json::to_value(payload)?);
        if let Some(id) = id {
            envelope.id = id;
        }
        Ok(Self {
            id: envelope.id,
            subject,
            envelope,
            created_at: Utc::now(),
        })
    }

    /// Wraps an already-built envelope on `subject`, preserving its `id`.
    #[must_use]
    pub fn from_envelope(subject: Subject, envelope: EventEnvelope<serde_json::Value>) -> Self {
        Self {
            id: envelope.id,
            subject,
            envelope,
            created_at: Utc::now(),
        }
    }

    /// Serializes the envelope for the domain's `jsonb` column.
    ///
    /// # Errors
    ///
    /// Returns an error when the envelope cannot serialize.
    pub fn envelope_json(&self) -> SharedResult<serde_json::Value> {
        Ok(serde_json::to_value(&self.envelope)?)
    }
}

/// One claimed outbox row handed to the relay.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxRow {
    /// The deterministic event id.
    pub id: Uuid,
    /// The versioned subject string.
    pub subject: String,
    /// The stored event envelope JSON.
    pub envelope: serde_json::Value,
    /// The batch claim token this relay must present to mark or release.
    pub claim_id: Uuid,
}

/// The per-domain store port behind [`OutboxRelay`]. Every domain implements
/// this over its OWN Postgres pool, queries and migrations.
pub trait OutboxStore: Send + Sync + Clone + 'static {
    /// Inserts one event in autocommit (`ON CONFLICT (id) DO NOTHING`), for
    /// standalone facts such as guard audit decisions.
    ///
    /// # Errors
    ///
    /// Returns an error when the insert fails.
    fn enqueue<'a>(&'a self, event: OutboxEvent) -> BoxFuture<'a, SharedResult<()>>;

    /// Atomically leases up to `limit` unpublished rows to `owner` under
    /// `claim_id`, skipping rows locked by concurrent relays.
    ///
    /// # Errors
    ///
    /// Returns an error when the claim query fails.
    fn claim_outbox<'a>(
        &'a self,
        owner: &'a str,
        claim_id: Uuid,
        limit: i64,
        lease: Duration,
    ) -> BoxFuture<'a, SharedResult<Vec<OutboxRow>>>;

    /// Marks a claimed row published after JetStream's `PublishAck`. Returns
    /// `false` when the claim was already superseded or published.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    fn mark_outbox_published<'a>(
        &'a self,
        id: Uuid,
        claim_id: Uuid,
    ) -> BoxFuture<'a, SharedResult<bool>>;

    /// Releases a failed claim so a later pass retries it after `retry_after`.
    ///
    /// # Errors
    ///
    /// Returns an error when the update fails.
    fn release_outbox<'a>(
        &'a self,
        id: Uuid,
        claim_id: Uuid,
        retry_after: Duration,
    ) -> BoxFuture<'a, SharedResult<()>>;
}

/// Ensures a Limits-retention lifecycle/audit stream with the platform's
/// outbox duplicate window. Safe to call from every worker replica.
///
/// # Errors
///
/// Returns an error when a filter or the stream configuration is rejected.
pub async fn ensure_events_stream(
    bus: &EventBus,
    name: &str,
    subjects: &[&str],
) -> SharedResult<Stream> {
    let filters = subjects
        .iter()
        .map(|subject| SubjectFilter::new(*subject))
        .collect::<SharedResult<Vec<_>>>()?;
    bus.jetstream()
        .get_or_create_stream(
            &StreamSpec::new(name, filters)
                .with_retention(Retention::Limits)
                .with_duplicate_window(OUTBOX_DUPLICATE_WINDOW),
        )
        .await
}

/// The multi-worker-safe JetStream relay for one domain's [`OutboxStore`].
pub struct OutboxRelay<S> {
    store: S,
    bus: EventBus,
    owner: String,
    batch_size: i64,
    lease: Duration,
    poll_interval: Duration,
    retry_delay: Duration,
}

impl<S: OutboxStore> OutboxRelay<S> {
    /// Builds a relay over `store` publishing to `bus`, identified as `owner`.
    #[must_use]
    pub fn new(store: S, bus: EventBus, owner: impl Into<String>) -> Self {
        Self {
            store,
            bus,
            owner: owner.into(),
            batch_size: DEFAULT_OUTBOX_BATCH,
            lease: DEFAULT_OUTBOX_LEASE,
            poll_interval: DEFAULT_OUTBOX_POLL,
            retry_delay: DEFAULT_OUTBOX_RETRY,
        }
    }

    /// Overrides the claim lease (default 15 s).
    #[must_use]
    pub fn with_lease(mut self, lease: Duration) -> Self {
        self.lease = lease.max(Duration::from_millis(20));
        self
    }

    /// Overrides the poll interval (default 250 ms).
    #[must_use]
    pub fn with_poll_interval(mut self, interval: Duration) -> Self {
        self.poll_interval = interval.max(Duration::from_millis(10));
        self
    }

    /// Overrides the failed-publish retry backoff (default 1 s).
    #[must_use]
    pub fn with_retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Claims and publishes one batch, returning how many rows this pass
    /// marked published.
    ///
    /// # Errors
    ///
    /// Returns an error when the claim query itself fails; individual publish
    /// or mark failures release the row for retry and are logged.
    pub async fn pump_once(&self) -> SharedResult<usize> {
        let claim_id = Uuid::now_v7();
        let rows = self
            .store
            .claim_outbox(&self.owner, claim_id, self.batch_size, self.lease)
            .await?;
        let mut published = 0;
        for row in rows {
            let outcome = self.publish_row(&row).await;
            match outcome {
                Ok(()) => match self.store.mark_outbox_published(row.id, claim_id).await {
                    Ok(true) => published += 1,
                    Ok(false) => {
                        tracing::debug!(
                            event_id = %row.id,
                            "the outbox row's claim was superseded before marking published"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(
                            event_id = %row.id,
                            error = %error,
                            "the outbox row was published but marking it failed; a peer will redeliver the same event id"
                        );
                    }
                },
                Err(error) => {
                    tracing::warn!(
                        event_id = %row.id,
                        subject = %row.subject,
                        error = %error,
                        "the outbox event could not be published; releasing it for retry"
                    );
                    if let Err(release_error) = self
                        .store
                        .release_outbox(row.id, claim_id, self.retry_delay)
                        .await
                    {
                        tracing::warn!(
                            event_id = %row.id,
                            error = %release_error,
                            "releasing the failed outbox claim failed; its lease will expire"
                        );
                    }
                }
            }
        }
        Ok(published)
    }

    /// Runs the relay until `shutdown` fires.
    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let claimed_any = match self.pump_once().await {
                Ok(count) => count > 0,
                Err(error) => {
                    tracing::warn!(error = %error, "the outbox claim pass failed");
                    false
                }
            };
            if claimed_any {
                continue;
            }
            tokio::select! {
                _ = tokio::time::sleep(self.poll_interval) => {}
                _ = shutdown.changed() => break,
            }
        }
    }

    async fn publish_row(&self, row: &OutboxRow) -> SharedResult<()> {
        let subject = Subject::parse(&row.subject)
            .map_err(|e| format!("the outbox row's subject `{}` is invalid: {e}", row.subject))?;
        let envelope: EventEnvelope<serde_json::Value> =
            serde_json::from_value(row.envelope.clone())
                .map_err(|e| format!("the outbox row {} envelope does not parse: {e}", row.id))?;
        self.bus
            .jetstream()
            .publish_with_id(&subject, &envelope, &row.id.to_string())
            .await?;
        Ok(())
    }
}

/// Spawns [`OutboxRelay::run`] on a background task.
pub fn spawn_relay<S: OutboxStore>(
    relay: OutboxRelay<S>,
    shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(relay.run(shutdown))
}
