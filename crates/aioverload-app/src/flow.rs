//! The co-located `workitems::ops → Flow` adapter (ADR-0039 §1/§4, ADR-0016).
//!
//! When `api` and `worker` run in one process with active workitems and
//! workflows, `workitems::ops` hands Flow commands to the **same**
//! [`CommandGuard`] + [`CommandHandler`] pipeline as the durable NATS
//! consumer (`WorkflowsModule::command_pipeline`) — no loopback HTTP and no
//! self-NATS command hop. Each call mints a fresh ≤ 60 s, subject+payload-
//! bound IAM command proof with the in-memory service token through IAM's
//! real `POST /v0/command-proofs` door, so proof verification, fresh owner
//! resolution, Cedar, allow/replay/deny audit, disabled-principal refusal and
//! the single `command_journal` reservation all run identically on both
//! transports. The caller bearer is never used or persisted; the service
//! token never leaves memory.

use std::sync::Arc;

use aioverload_events::command::{
    BoxFuture, CommandOutcome, CommandReply, PROOF_HEADER, ProofMinter, command_subject,
    payload_hash,
};
use aioverload_events::command_guard::{CommandGuard, CommandRequest};
use aioverload_events::events::EventEnvelope;
use aioverload_events::subject::Version;
use aioverload_shared::SharedResult;
use aioverload_workflows::commands::{CommandHandler, EmptyCommand, IamProofMinter};
use aioverload_workflows::contracts::StartExecutionRequest;
use aioverload_workitems::ids;
use aioverload_workitems::start::{CancelError, FlowCommandPort};
use serde_json::Value;
use uuid::Uuid;

/// The guarded in-process Flow adapter for a co-located `api` + `worker`
/// process.
pub struct LocalFlowCommands {
    guard: Arc<CommandGuard>,
    handler: Arc<CommandHandler>,
    minter: Arc<IamProofMinter>,
    service_token: String,
}

impl LocalFlowCommands {
    /// Builds the adapter over the app's shared workflows command pipeline
    /// and IAM proof minter.
    #[must_use]
    pub fn new(
        guard: Arc<CommandGuard>,
        handler: Arc<CommandHandler>,
        minter: Arc<IamProofMinter>,
        service_token: String,
    ) -> Self {
        Self {
            guard,
            handler,
            minter,
            service_token,
        }
    }

    /// Runs one command through the full `CommandGuard` pipeline in process,
    /// returning `(is_final, outcome)` exactly as the correlated reply
    /// channel would carry it.
    async fn call(
        &self,
        execution_id: Uuid,
        command_id: Uuid,
        verb: &str,
        payload: Value,
        correlation_id: Uuid,
    ) -> SharedResult<(bool, Result<Value, String>)> {
        let subject = command_subject(
            "workflows",
            Version::V0,
            "execution",
            execution_id.to_string(),
            verb,
        )?;
        let mut envelope = EventEnvelope::new("workitems-service", payload);
        envelope.id = command_id;
        envelope.correlation_id = Some(correlation_id);
        envelope.causation_id = Some(correlation_id);
        let payload_bytes = serde_json::to_vec(&envelope)?;
        let hash = payload_hash(&payload_bytes);
        let proof = self.minter.mint(&subject, &hash).await?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert(PROOF_HEADER, proof.as_str());
        headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
        let handler = self.handler.clone();
        let flow = self
            .guard
            .process(
                &subject.to_string(),
                Some(&headers),
                &payload_bytes,
                &move |request: CommandRequest<Value>| {
                    let handler = handler.clone();
                    async move { handler.handle(request).await }
                },
            )
            .await;
        let is_final = flow.is_final();
        let reply: CommandReply<Value> = serde_json::from_slice(&flow.into_bytes())?;
        let outcome = match reply.outcome {
            CommandOutcome::Ok(value) => Ok(value),
            CommandOutcome::Err(error) => Err(error),
        };
        Ok((is_final, outcome))
    }
}

impl FlowCommandPort for LocalFlowCommands {
    fn service_token(&self) -> String {
        self.service_token.clone()
    }

    fn start_workflow<'a>(
        &'a self,
        workflow: (String, u32),
        execution_id: Uuid,
        job_id: Uuid,
        correlation_id: Uuid,
        input: Value,
        initiator_id: Uuid,
    ) -> BoxFuture<'a, SharedResult<Uuid>> {
        Box::pin(async move {
            let request = StartExecutionRequest {
                name: workflow.0,
                version: workflow.1,
                execution_id: Some(execution_id.to_string()),
                input,
                job_id: Some(job_id),
                correlation_id: Some(correlation_id),
                causation_id: Some(correlation_id),
                initiator_id: Some(initiator_id),
            };
            let payload = serde_json::to_value(&request)?;
            let (_is_final, outcome) = self
                .call(
                    execution_id,
                    ids::start_envelope_id(execution_id),
                    "start",
                    payload,
                    correlation_id,
                )
                .await?;
            outcome.map_err(|error| format!("the start was refused: {error}"))?;
            Ok(execution_id)
        })
    }

    fn cancel_execution<'a>(
        &'a self,
        execution_id: Uuid,
        envelope_id: Uuid,
        correlation_id: Uuid,
    ) -> BoxFuture<'a, Result<(), CancelError>> {
        Box::pin(async move {
            let payload = serde_json::to_value(EmptyCommand {})
                .map_err(|e| CancelError::Transport(e.to_string()))?;
            match self
                .call(execution_id, envelope_id, "cancel", payload, correlation_id)
                .await
            {
                Ok((true, Ok(_))) => Ok(()),
                Ok((true, Err(error))) => Err(CancelError::Refused(error)),
                Ok((false, Err(error))) => Err(CancelError::Transport(error)),
                Ok((false, Ok(_))) => Err(CancelError::Transport(
                    "a transient cancel flow carried an unexpected Ok reply".to_string(),
                )),
                Err(error) => Err(CancelError::Transport(error.to_string())),
            }
        })
    }
}
