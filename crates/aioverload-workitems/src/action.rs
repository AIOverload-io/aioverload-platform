//! The `record-proposal` action consumer (ADR-0025 §6): the terminal step
//! of the story-refinement workflow, served by workitems' own consumer on
//! `workflows.v0.action.workitems.<step_execution_id>.cmd.invoke` — not in
//! aioverload-connectors, because this effect has no vendor credential and
//! its effect *is* workitems' own state transition. Resource kind
//! `StoryProposal`, `who` = any verified publisher (documented deliberately,
//! the ADR-0022 C7 pattern); confinement of who may publish is the exact
//! per-service NATS ACL (`workflows.v0.action.workitems.>` belongs to
//! workitems alone). The handler inserts the deduped proposal, transitions
//! `in_progress → in_review` and writes the activity row in one transaction;
//! a redelivery replays the shared journal — no duplicate proposal.

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::action::{
    ActionCommand, EffectOutcome, EffectStatus, action_completed_subject,
};
use aioverload_events::bus::EventBus;
use aioverload_events::command::{
    BoxFuture, CommandBegin, CommandContract, CommandRegistry, CommandWho, IdempotencyStore,
};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::{Subject, Version};
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;
use serde_json::Value;
use uuid::Uuid;

use crate::contracts::RecordProposalParams;
use crate::ids;
use crate::ops::Ops;
use crate::store::Store;

/// The WorkQueue stream capturing the connector's action commands.
pub const ACTION_STREAM: &str = "WORKITEMS_ACTION_CMD";
/// The stream's subject filter — the workitems connector segment.
pub const ACTION_STREAM_SUBJECT: &str = "workflows.v0.action.workitems.*.cmd.>";
/// The durable consumer every workitems instance shares.
pub const ACTION_DURABLE: &str = "workitems-action";
/// The connector id of the workitems action segment.
pub const CONNECTOR: &str = "workitems";
/// The handler hold: 30 s end to end.
pub const HOLD: Duration = Duration::from_secs(30);
/// The durable's ack wait: 60 s (over the hold).
pub const ACK_WAIT: Duration = Duration::from_secs(60);

/// The connector's command contract: kind `action`, verb `invoke`, the
/// `workitems` connector segment, action `workflows.action.invoke`, resource
/// kind `StoryProposal`, `who` = any verified publisher.
#[must_use]
pub fn action_contracts() -> Vec<CommandContract> {
    vec![CommandContract {
        domain: "workflows".to_string(),
        version: Version::V0,
        kind: "action".to_string(),
        connector: Some(CONNECTOR.to_string()),
        verb: "invoke".to_string(),
        action: "workflows.action.invoke".to_string(),
        resource_kind: "StoryProposal".to_string(),
        who: CommandWho::default(),
    }]
}

/// The connector's registry over [`action_contracts`].
///
/// # Errors
///
/// Returns an error when the contract is malformed — a boot-time bug.
pub fn registry() -> SharedResult<CommandRegistry> {
    CommandRegistry::new(action_contracts())
}

/// The store's idempotence port over the shared journal: a guard-level
/// replay republishes the recorded outcome event.
pub struct ActionIdempotency {
    /// The store.
    store: Store,
    /// The bus the outcome republish rides.
    bus: EventBus,
}

impl IdempotencyStore for ActionIdempotency {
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

impl ActionIdempotency {
    /// Republishes the recorded outcome event of a replayed command.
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
        let Ok(subject) = Subject::parse(&subject) else {
            return;
        };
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
        let mut envelope = EventEnvelope::new("workitems-service", effect);
        envelope.id = ids::outcome_event_id(seid);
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

/// The record-proposal handler: the ops layer and the bus.
pub struct ActionHandler {
    /// The operations.
    ops: Arc<Ops>,
    /// The store (the outcome-subject attachment).
    store: Store,
    /// The bus the outcome event rides.
    bus: EventBus,
}

impl ActionHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(ops: Arc<Ops>, store: Store, bus: EventBus) -> Self {
        ActionHandler { ops, store, bus }
    }

    /// Handles one verified action command inside the hold.
    ///
    /// # Errors
    ///
    /// Returns an error only when the outcome itself cannot be produced;
    /// deterministic effect failures are `EffectStatus::Error` values.
    pub async fn handle(
        &self,
        request: CommandRequest<ActionCommand>,
    ) -> SharedResult<EffectOutcome> {
        let command = &request.envelope.payload;
        let step_execution_id = command.step_execution_id;
        let subject = action_completed_subject(CONNECTOR, step_execution_id)?;
        self.store
            .attach_outcome_subject(request.command_id, &subject.to_string())
            .await?;
        let outcome = match tokio::time::timeout(HOLD, self.execute(&request)).await {
            Ok(outcome) => outcome,
            Err(_elapsed) => EffectOutcome {
                status: EffectStatus::Error,
                result: Value::Null,
                error: Some(format!(
                    "the record-proposal action exceeded its {}s hold",
                    HOLD.as_secs()
                )),
            },
        };
        let mut envelope = EventEnvelope::new("workitems-service", outcome.clone());
        envelope.id = ids::outcome_event_id(step_execution_id);
        envelope.correlation_id = Some(request.command_id);
        envelope.causation_id = Some(request.command_id);
        self.bus
            .jetstream()
            .publish_with_id(&subject, &envelope, &envelope.id.to_string())
            .await
            .map_err(|e| format!("the outcome event could not be published: {e}"))?;
        Ok(outcome)
    }

    /// The effect itself, inside the hold.
    async fn execute(&self, request: &CommandRequest<ActionCommand>) -> EffectOutcome {
        let command = &request.envelope.payload;
        let params: RecordProposalParams =
            match serde_json::from_value(command.action.params.clone()) {
                Ok(params) => params,
                Err(error) => {
                    return EffectOutcome {
                        status: EffectStatus::Error,
                        result: Value::Null,
                        error: Some(format!(
                            "the record-proposal params do not match the contract: {error}"
                        )),
                    };
                }
            };
        match self
            .ops
            .record_proposal(command.step_execution_id, &params)
            .await
        {
            Ok(proposal) => EffectOutcome {
                status: EffectStatus::Success,
                result: serde_json::json!({ "proposal_id": proposal.id, "work_item_id": proposal.work_item_id }),
                error: None,
            },
            Err(error) => EffectOutcome {
                status: EffectStatus::Error,
                result: Value::Null,
                error: Some(error.to_string()),
            },
        }
    }
}

/// Assembles the action consumer's production guard over the real iam ports
/// and the shared command journal.
#[must_use]
pub fn assemble_guard(
    verifier: aioverload_iam::token::TokenVerifier,
    delegations: crate::guard::IamDelegationSource,
    authorizer: Arc<aioverload_iam::authorizer::Authorizer>,
    audit: aioverload_iam::audit::AuditPublisher,
    store: Store,
    bus: EventBus,
    service: &str,
) -> CommandGuard {
    CommandGuard::new(
        registry().expect("the committed action contract is valid"),
        Arc::new(crate::commands::IamProofVerifier::new(verifier)),
        Arc::new(crate::commands::IamCommandDelegations::new(delegations)),
        Arc::new(crate::commands::CedarCommandAuthorizer::new(authorizer)),
        Arc::new(crate::commands::CommandAuditBridge::new(audit, service)),
        Arc::new(ActionIdempotency { store, bus }),
        service,
    )
}

/// Serves the connector's action face: the guarded durable consumer over the
/// workitems segment.
///
/// # Errors
///
/// Returns an error when the stream or the consumer cannot be ensured.
pub async fn serve(
    guard: Arc<CommandGuard>,
    handler: Arc<ActionHandler>,
    bus: EventBus,
) -> SharedResult<tokio::task::JoinHandle<()>> {
    let stream = bus
        .jetstream()
        .get_or_create_stream(
            &aioverload_events::stream::StreamSpec::new(
                ACTION_STREAM,
                vec![aioverload_events::subject::SubjectFilter::new(
                    ACTION_STREAM_SUBJECT,
                )?],
            )
            .with_retention(aioverload_events::stream::Retention::WorkQueue)
            .with_duplicate_window(Duration::from_millis(100)),
        )
        .await?;
    let consumer = stream
        .durable_consumer(
            &aioverload_events::stream::ConsumerSpec::new(
                ACTION_DURABLE,
                Some(aioverload_events::subject::SubjectFilter::new(
                    ACTION_STREAM_SUBJECT,
                )?),
            )
            .with_ack_wait(ACK_WAIT),
        )
        .await?;
    Ok(tokio::spawn(async move {
        let handler = move |request: CommandRequest<ActionCommand>| {
            let handler = handler.clone();
            async move { handler.handle(request).await }
        };
        if let Err(error) = guard.serve_stream(&consumer, handler).await {
            tracing::error!(error = %error, "the workitems action face stopped");
        }
    }))
}
