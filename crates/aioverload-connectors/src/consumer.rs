//! The guarded action consumer's neutral plumbing (ADR-0022 §6, §7): the
//! durable pull consumer over the connector's exact subject subtree, the
//! guard assembly over the connector's own command journal, the timing
//! budget (hold ≤ 30 s, lease 45 s, `ack_wait` 60 s, at most one short
//! Retry-After ≤ 5 s), and the outcome publish/replay. The vendor module
//! owns the handler (the one deterministic action it ships); this module
//! owns everything around it.
//!
//! Concurrent-handler prevention: one durable pull consumer (queue
//! semantics, one delivery of a message at a time) + the journal's atomic
//! reserve-or-replay + `ack_wait` over the hold, so the server never
//! redelivers mid-handler. A completed outcome — success or error — is
//! Final: only an *incomplete* effect (a crash) is re-executed, after the
//! lease. No exactly-once claim: at-least-once with the journal's replay,
//! lease-reclaim + the vendor's dedup, and the deterministic outcome id.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::bus::EventBus;
use aioverload_events::command::{BoxFuture, CommandBegin, IdempotencyStore};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::events::EventEnvelope;
use aioverload_events::stream::{ConsumerSpec, Retention, StreamSpec};
use aioverload_events::subject::SubjectFilter;
use aioverload_iam::audit::AuditPublisher;
use aioverload_iam::authorizer::Authorizer;
use aioverload_iam::token::TokenVerifier;
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use serde_json::Value;
use uuid::Uuid;

use crate::guard::{
    CedarCommandAuthorizer, CommandAuditBridge, IamCommandDelegations, IamDelegationSource,
    IamProofVerifier,
};
use crate::store::ConnectorStore;

/// The action consumer's timing budget (ADR-0022 §7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The handler hold: 30 s end to end.
    pub hold: Duration,
    /// The journal lease: 45 s (over the hold plus margin).
    pub lease: Duration,
    /// The durable's ack wait: 60 s (over the hold).
    pub ack_wait: Duration,
    /// The one short Retry-After the handler may wait inside the hold: 5 s.
    pub max_retry_after: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            hold: Duration::from_secs(30),
            lease: Duration::from_secs(45),
            ack_wait: Duration::from_secs(60),
            max_retry_after: Duration::from_secs(5),
        }
    }
}

/// The connector's idempotence port over its own journal: a guard-level
/// replay republishes the recorded outcome event on the effects stream (the
/// handler does not run on this path, and the waiting step must still get
/// its outcome).
pub struct ConnectorIdempotency {
    /// The connector store.
    store: ConnectorStore,
    /// The bus the outcome republish rides.
    bus: EventBus,
}

impl ConnectorIdempotency {
    /// Wraps the store and the bus.
    #[must_use]
    pub fn new(store: ConnectorStore, bus: EventBus) -> Self {
        ConnectorIdempotency { store, bus }
    }
}

impl IdempotencyStore for ConnectorIdempotency {
    fn begin<'a>(&'a self, command_id: Uuid) -> BoxFuture<'a, SharedResult<CommandBegin>> {
        Box::pin(async move {
            match self.store.begin(command_id).await? {
                CommandBegin::Fresh => Ok(CommandBegin::Fresh),
                CommandBegin::Replay(outcome) => {
                    self.republish(&outcome).await;
                    Ok(CommandBegin::Replay(outcome))
                }
                CommandBegin::InProgress => Ok(CommandBegin::InProgress),
            }
        })
    }

    fn complete<'a>(
        &'a self,
        command_id: Uuid,
        outcome: &'a [u8],
    ) -> BoxFuture<'a, SharedResult<()>> {
        Box::pin(async move { self.store.complete(command_id, outcome).await })
    }
}

impl ConnectorIdempotency {
    /// Republishes the recorded outcome event of a replayed command —
    /// best-effort: the deterministic envelope id deduplicates at the
    /// stream, and the journal stays the authority.
    async fn republish(&self, outcome: &[u8]) {
        let Ok(reply) =
            serde_json::from_slice::<aioverload_events::command::CommandReply<Value>>(outcome)
        else {
            return;
        };
        let Some(subject) = self
            .store
            .outcome_subject_of(reply.command_id)
            .await
            .ok()
            .flatten()
        else {
            return;
        };
        let Ok(subject) = aioverload_events::subject::Subject::parse(&subject) else {
            return;
        };
        // the step-execution id rides the subject:
        // action.<connector>.<seid>.evt.completed
        let Some(seid) = subject
            .event()
            .split('.')
            .nth(2)
            .and_then(|raw| Uuid::parse_str(raw).ok())
        else {
            return;
        };
        let aioverload_events::command::CommandOutcome::Ok(effect) = reply.outcome else {
            return;
        };
        let mut envelope = EventEnvelope::new("connector", effect);
        envelope.id = outcome_event_id(seid);
        envelope.correlation_id = Some(reply.command_id);
        if let Err(error) = self
            .bus
            .jetstream()
            .publish_with_id(&subject, &envelope, &envelope.id.to_string())
            .await
        {
            tracing::warn!(error = %error, %subject, "the outcome replay could not republish; the journal stays the authority");
        }
    }
}

/// The deterministic outcome event id of a step execution — a re-published
/// outcome deduplicates at the stream (the same derivation the orchestrator
/// uses, so both sides agree).
#[must_use]
pub fn outcome_event_id(step_execution_id: Uuid) -> Uuid {
    // v5 over the step-execution id in the outcome namespace — the exact
    // derivation of the orchestrator's `ids::outcome_event_id`, kept here so
    // the connector never imports it
    const NS_OUTCOME: Uuid = Uuid::from_u128(0x3c4d5e6f_7081_7c8d_aebf_ccddeeff0011);
    Uuid::new_v5(&NS_OUTCOME, step_execution_id.as_bytes())
}

/// Publishes the correlated outcome event of one handled command — the
/// deterministic envelope id, so a republish deduplicates at the stream.
///
/// # Errors
///
/// Returns an error when the publish fails.
pub async fn publish_outcome(
    bus: &EventBus,
    subject: &aioverload_events::subject::Subject,
    service: &str,
    command_id: Uuid,
    step_execution_id: Uuid,
    outcome: &aioverload_events::action::EffectOutcome,
) -> SharedResult<()> {
    let mut envelope = EventEnvelope::new(service, outcome.clone());
    envelope.id = outcome_event_id(step_execution_id);
    envelope.correlation_id = Some(command_id);
    envelope.causation_id = Some(command_id);
    bus.jetstream()
        .publish_with_id(subject, &envelope, &envelope.id.to_string())
        .await
        .map_err(|e| format!("the outcome event could not be published: {e}"))?;
    Ok(())
}

/// The shared shell of every action handler of a connector: attach the
/// outcome subject to the reserved command (a guard-level replay republishes
/// there), run the effect inside the hold — an overrun is a deterministic
/// error, never a hang — and publish the correlated outcome. Every return
/// is Final for the journal; only a crash is re-executed, after the lease.
///
/// # Errors
///
/// Returns an error only when the outcome itself cannot be produced
/// (subject, journal attachment or publish); effect failures are
/// `EffectStatus::Error` values.
#[allow(clippy::too_many_arguments)]
pub async fn run_effect<F, Fut>(
    store: &ConnectorStore,
    bus: &EventBus,
    service: &str,
    connector: &str,
    hold: Duration,
    command_id: Uuid,
    step_execution_id: Uuid,
    execute: F,
) -> SharedResult<aioverload_events::action::EffectOutcome>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = aioverload_events::action::EffectOutcome>,
{
    let subject =
        aioverload_events::action::action_completed_subject(connector, step_execution_id)?;
    store
        .attach_outcome_subject(command_id, &subject.to_string())
        .await?;
    let outcome = match tokio::time::timeout(hold, execute()).await {
        Ok(outcome) => outcome,
        Err(_elapsed) => aioverload_events::action::EffectOutcome {
            status: aioverload_events::action::EffectStatus::Error,
            result: serde_json::Value::Null,
            error: Some(format!(
                "the {connector} action exceeded its {}s hold",
                hold.as_secs()
            )),
        },
    };
    publish_outcome(
        bus,
        &subject,
        service,
        command_id,
        step_execution_id,
        &outcome,
    )
    .await?;
    Ok(outcome)
}

/// Assembles the connector's production guard over the real iam ports and
/// the connector journal.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn assemble_guard(
    verifier: TokenVerifier,
    delegations: IamDelegationSource,
    authorizer: Arc<Authorizer>,
    audit: AuditPublisher,
    store: ConnectorStore,
    bus: EventBus,
    service: &str,
    registry: aioverload_events::command::CommandRegistry,
) -> CommandGuard {
    CommandGuard::new(
        registry,
        Arc::new(IamProofVerifier::new(verifier)),
        Arc::new(IamCommandDelegations::new(delegations)),
        Arc::new(CedarCommandAuthorizer::new(authorizer)),
        Arc::new(CommandAuditBridge::new(audit, service)),
        Arc::new(ConnectorIdempotency::new(store, bus)),
        service,
    )
}

/// The connector's command stream, ensured (WorkQueue retention).
///
/// # Errors
///
/// Returns an error when the stream cannot be ensured.
pub async fn ensure_stream(
    bus: &EventBus,
    stream: &str,
    filter: &str,
) -> SharedResult<aioverload_events::stream::Stream> {
    bus.jetstream()
        .get_or_create_stream(
            &StreamSpec::new(stream, vec![SubjectFilter::new(filter)?])
                .with_retention(Retention::WorkQueue)
                .with_duplicate_window(Duration::from_millis(100)),
        )
        .await
}

/// Serves the connector's durable pull consumer — one queue group, one
/// delivery of a message at a time, `ack_wait` over the hold. The vendor's
/// `handler` runs inside the guard after proof, contract, Cedar, audit and
/// journal.
///
/// # Errors
///
/// Returns an error when the stream or the consumer cannot be ensured.
pub async fn serve<T, R, F, Fut>(
    guard: Arc<CommandGuard>,
    bus: EventBus,
    stream: &str,
    durable: &str,
    filter: &str,
    ack_wait: Duration,
    handler: F,
) -> SharedResult<tokio::task::JoinHandle<()>>
where
    T: serde::de::DeserializeOwned + Send + 'static,
    R: serde::Serialize + Send + 'static,
    F: Fn(CommandRequest<T>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = SharedResult<R>> + Send,
{
    let stream = ensure_stream(&bus, stream, filter).await?;
    let consumer = stream
        .durable_consumer(
            &ConsumerSpec::new(durable, Some(SubjectFilter::new(filter)?)).with_ack_wait(ack_wait),
        )
        .await?;
    Ok(tokio::spawn(async move {
        if let Err(error) = guard.serve_stream(&consumer, handler).await {
            tracing::error!(error = %error, "the connector action face stopped");
        }
    }))
}

/// The deterministic error text of an exhausted transient failure, naming
/// the primary-limit reset time when the vendor sent one.
#[must_use]
pub fn deterministic_cause(cause: &str, reset: Option<chrono::DateTime<chrono::Utc>>) -> String {
    match reset {
        Some(reset) => format!("{cause}; the rate limit resets at {reset}"),
        None => cause.to_string(),
    }
}
