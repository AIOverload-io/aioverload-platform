//! The `issue.comment` action handler (ADR-0022 §6, §7): the one
//! deterministic action the github connector ships. Behind the connector
//! journal, inside the 30 s hold: validate → bound the body → search the
//! effect marker → post once. The marker heals a crash between the POST and
//! the journal complete; the journal is the idempotence authority. No
//! exactly-once claim.

use std::sync::Arc;

use aioverload_events::action::{
    ActionCommand, EffectOutcome, EffectStatus, action_completed_subject,
};
use aioverload_events::bus::EventBus;
use aioverload_events::command::CommandContract;
use aioverload_events::command_guard::CommandRequest;
use aioverload_shared::SharedResult;
use serde_json::{Value, json};

use crate::consumer;
use crate::github::client::{GithubClient, with_short_retry};
use crate::github::{ACTION_ISSUE_COMMENT, CONNECTOR};
use crate::store::ConnectorStore;

/// The WorkQueue stream capturing the connector's action commands.
pub const ACTION_STREAM: &str = "CONNECTOR_GITHUB_CMD";
/// The stream's subject filter — the connector's exact subtree.
pub const ACTION_STREAM_SUBJECT: &str = "workflows.v0.action.github.*.cmd.>";
/// The durable consumer every connector instance shares.
pub const ACTION_DURABLE: &str = "github-connector";
/// The comment body bound (ADR-0022 §7): 65,536 chars including the marker
/// and the truncation note.
const BODY_BOUND: usize = 65_536;
/// The visible truncation note appended when the body is cut.
const TRUNCATION_NOTE: &str = "\n\n… (truncated by the github connector)";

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

/// The `issue.comment` handler: the store (the outcome-subject attachment),
/// the GitHub client, the bus (the outcome event), and the timing budget.
pub struct CommentHandler {
    /// The connector store.
    store: ConnectorStore,
    /// The GitHub App client.
    client: GithubClient,
    /// The bus the outcome event rides.
    bus: EventBus,
    /// The timing budget.
    timing: consumer::Timing,
}

impl CommentHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(
        store: ConnectorStore,
        client: GithubClient,
        bus: EventBus,
        timing: consumer::Timing,
    ) -> Self {
        CommentHandler {
            store,
            client,
            bus,
            timing,
        }
    }

    /// Handles one verified action command inside the hold. Every return —
    /// Ok or Err — is Final for the journal; only a crash is re-executed,
    /// after the lease, and the marker heals it.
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
        let outcome = match tokio::time::timeout(self.timing.hold, self.execute(&request)).await {
            Ok(outcome) => outcome,
            Err(_elapsed) => EffectOutcome {
                status: EffectStatus::Error,
                result: Value::Null,
                error: Some(format!(
                    "the github action exceeded its {}s hold",
                    self.timing.hold.as_secs()
                )),
            },
        };
        consumer::publish_outcome(
            &self.bus,
            &subject,
            crate::github::SERVICE,
            request.command_id,
            step_execution_id,
            &outcome,
        )
        .await?;
        Ok(outcome)
    }

    /// The effect itself, inside the hold.
    async fn execute(&self, request: &CommandRequest<ActionCommand>) -> EffectOutcome {
        match self.try_execute(request).await {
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

    /// The fallible core of [`CommentHandler::execute`].
    async fn try_execute(&self, request: &CommandRequest<ActionCommand>) -> Result<Value, String> {
        let command = &request.envelope.payload;
        if command.action.connector != CONNECTOR {
            return Err(format!(
                "the action names connector `{}`, not `{CONNECTOR}`",
                command.action.connector
            ));
        }
        if command.action.operation != ACTION_ISSUE_COMMENT {
            return Err(format!(
                "the github connector ships exactly one action, `{ACTION_ISSUE_COMMENT}`; `{}` is not it",
                command.action.operation
            ));
        }
        let params = &command.action.params;
        let repository = params["repository"]
            .as_str()
            .ok_or("the action params carry no `repository` string")?;
        let issue_number = params["issue_number"]
            .as_u64()
            .ok_or("the action params carry no `issue_number`")?;
        let body = params["body"]
            .as_str()
            .ok_or("the action params carry no `body` string")?;
        let installation_id = command.context["input"]["installation_id"]
            .as_u64()
            .ok_or("the execution input carries no `installation_id`")?;

        let marker = format!("<!-- aioverload:effect:{} -->", command.step_execution_id);
        let body = bound_body(body, &marker);
        let deadline = std::time::Instant::now() + self.timing.hold;

        // the marker search heals a crash between a previous POST and the
        // journal complete: found → adopt, never a duplicate
        let found = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client
                .find_comment_with_marker(installation_id, repository, issue_number, &marker)
        })
        .await
        .map_err(|e| e.to_string())?;
        if let Some(comment_id) = found {
            return Ok(json!({
                "comment_id": comment_id,
                "adopted": true,
                "marker": marker,
            }));
        }

        let created = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client
                .create_comment(installation_id, repository, issue_number, &body)
        })
        .await
        .map_err(|e| e.to_string())?;
        Ok(json!({
            "comment_id": created.id,
            "html_url": created.html_url,
            "adopted": false,
            "marker": marker,
        }))
    }
}

/// Bounds the comment body to 65,536 chars including the marker and the
/// truncation note (ADR-0022 §7) — agent text is already capped at 8,000,
/// so truncation is defensive.
fn bound_body(body: &str, marker: &str) -> String {
    let full = format!("{body}\n\n{marker}");
    if full.chars().count() <= BODY_BOUND {
        return full;
    }
    let overhead = TRUNCATION_NOTE.chars().count() + marker.chars().count() + 2;
    let keep = BODY_BOUND.saturating_sub(overhead);
    let truncated: String = body.chars().take(keep).collect();
    format!("{truncated}{TRUNCATION_NOTE}\n\n{marker}")
}

/// A reference to the handler behind an `Arc`, for the consumer's serve
/// loop.
pub type SharedCommentHandler = Arc<CommentHandler>;

/// Serves the connector's action face: the guarded durable consumer over
/// the connector's exact subtree.
///
/// # Errors
///
/// Returns an error when the stream or the consumer cannot be ensured.
pub async fn serve(
    guard: Arc<aioverload_events::command_guard::CommandGuard>,
    handler: SharedCommentHandler,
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
            let handler = handler.clone();
            async move { handler.handle(request).await }
        },
    )
    .await
}

/// The error type the handler's GitHub calls classify into, re-exported for
/// the binary's wiring.
pub use crate::github::client::GithubCallError as HandlerCallError;
