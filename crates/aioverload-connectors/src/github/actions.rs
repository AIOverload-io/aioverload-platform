//! The github connector's action dispatch (ADR-0022 §6, ADR-0026 §2): one
//! guarded durable consumer serves the connector's exact subject subtree;
//! the operation routes to its handler — `issue.comment`,
//! `github.repo.snapshot` or `github.pull_request.publish` — and any other
//! operation is a deterministic error outcome. The shared shell (outcome
//! subject, hold, outcome publish) lives in [`crate::consumer::run_effect`];
//! the journal is the idempotence authority.

use std::sync::Arc;

use aioverload_events::action::{ActionCommand, EffectOutcome, EffectStatus};
use aioverload_events::bus::EventBus;
use aioverload_events::command::CommandContract;
use aioverload_events::command_guard::CommandRequest;
use aioverload_shared::SharedResult;
use serde_json::Value;

use crate::consumer::{self, Timing};
use crate::github::comment::CommentHandler;
use crate::github::publish::PublishHandler;
use crate::github::snapshot::SnapshotHandler;
use crate::github::{ACTION_ISSUE_COMMENT, ACTION_PULL_REQUEST_PUBLISH, ACTION_REPO_SNAPSHOT};
use crate::github::{CONNECTOR, SERVICE};
use crate::store::ConnectorStore;

/// The WorkQueue stream capturing the connector's action commands.
pub const ACTION_STREAM: &str = "CONNECTOR_GITHUB_CMD";
/// The stream's subject filter — the connector's exact subtree.
pub const ACTION_STREAM_SUBJECT: &str = "workflows.v0.action.github.*.cmd.>";
/// The durable consumer every connector instance shares.
pub const ACTION_DURABLE: &str = "github-connector";

/// The connector's command contract: kind `action`, verb `invoke`, the
/// `github` connector segment, action `workflows.action.invoke`, resource
/// kind `ConnectorAction`, `who` = any verified publisher — documented
/// deliberately (ADR-0022 §6): the guard authenticates the proof, authorizes
/// against the committed baseline, audits every decision and journals
/// idempotence; the *confinement* of who may publish the subject is the
/// per-service exact NATS ACL of the operator-mode deployment.
#[must_use]
pub fn action_contracts() -> Vec<CommandContract> {
    vec![CommandContract {
        domain: "workflows".to_string(),
        version: aioverload_events::subject::Version::V0,
        kind: "action".to_string(),
        connector: Some(CONNECTOR.to_string()),
        verb: "invoke".to_string(),
        action: "workflows.action.invoke".to_string(),
        resource_kind: "ConnectorAction".to_string(),
        who: aioverload_events::command::CommandWho::default(),
    }]
}

/// The connector's registry over [`action_contracts`].
///
/// # Errors
///
/// Returns an error when the contract is malformed — a boot-time bug.
pub fn registry() -> SharedResult<aioverload_events::command::CommandRegistry> {
    aioverload_events::command::CommandRegistry::new(action_contracts())
}

/// The connector's actions: the three handlers behind the one consumer.
pub struct GithubActions {
    /// The store (the outcome-subject attachment).
    store: ConnectorStore,
    /// The bus the outcome events ride.
    bus: EventBus,
    /// The timing budget.
    timing: Timing,
    /// The `issue.comment` handler.
    comment: CommentHandler,
    /// The `github.repo.snapshot` handler.
    snapshot: SnapshotHandler,
    /// The `github.pull_request.publish` handler.
    publish: PublishHandler,
}

impl GithubActions {
    /// Assembles the dispatch.
    #[must_use]
    pub fn new(
        store: ConnectorStore,
        bus: EventBus,
        timing: Timing,
        comment: CommentHandler,
        snapshot: SnapshotHandler,
        publish: PublishHandler,
    ) -> Self {
        GithubActions {
            store,
            bus,
            timing,
            comment,
            snapshot,
            publish,
        }
    }

    /// Handles one verified action command inside the hold. Every return —
    /// Ok or Err — is Final for the journal; only a crash is re-executed,
    /// after the lease.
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
        consumer::run_effect(
            &self.store,
            &self.bus,
            SERVICE,
            CONNECTOR,
            self.timing.hold,
            request.command_id,
            command.step_execution_id,
            || self.execute(&request),
        )
        .await
    }

    /// Routes the command to its operation's handler; an unknown operation
    /// is a deterministic error, never a silent success.
    async fn execute(&self, request: &CommandRequest<ActionCommand>) -> EffectOutcome {
        let command = &request.envelope.payload;
        let result = if command.action.connector != CONNECTOR {
            Err(format!(
                "the action names connector `{}`, not `{CONNECTOR}`",
                command.action.connector
            ))
        } else {
            match command.action.operation.as_str() {
                ACTION_ISSUE_COMMENT => self.comment.execute(request).await,
                ACTION_REPO_SNAPSHOT => self.snapshot.execute(request).await,
                ACTION_PULL_REQUEST_PUBLISH => self.publish.execute(request).await,
                other => Err(format!(
                    "the github connector ships `{ACTION_ISSUE_COMMENT}`, `{ACTION_REPO_SNAPSHOT}` and `{ACTION_PULL_REQUEST_PUBLISH}`; `{other}` is not one of them"
                )),
            }
        };
        match result {
            Ok(result) => EffectOutcome {
                status: EffectStatus::Success,
                result,
                error: None,
            },
            Err(error) => EffectOutcome {
                status: EffectStatus::Error,
                result: Value::Null,
                error: Some(error),
            },
        }
    }
}

/// Serves the connector's action face: the guarded durable consumer over
/// the connector's exact subtree.
///
/// # Errors
///
/// Returns an error when the stream or the consumer cannot be ensured.
pub async fn serve(
    guard: Arc<aioverload_events::command_guard::CommandGuard>,
    actions: Arc<GithubActions>,
    bus: EventBus,
    ack_wait: std::time::Duration,
) -> SharedResult<tokio::task::JoinHandle<()>> {
    consumer::serve(
        guard,
        bus,
        ACTION_STREAM,
        ACTION_DURABLE,
        ACTION_STREAM_SUBJECT,
        ack_wait,
        move |request: CommandRequest<ActionCommand>| {
            let actions = actions.clone();
            async move { actions.handle(request).await }
        },
    )
    .await
}
