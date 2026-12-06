//! The `issue.comment` action handler (ADR-0022 §6, §7): validate → bound
//! the body → search the effect marker → post once. The marker heals a
//! crash between the POST and the journal complete; the journal is the
//! idempotence authority. No exactly-once claim. The consumer shell
//! (outcome subject, hold, outcome publish) and the dispatch live in
//! [`crate::github::actions`].

use aioverload_events::action::ActionCommand;
use aioverload_events::command_guard::CommandRequest;
use serde_json::{Value, json};

use crate::github::ACTION_ISSUE_COMMENT;
use crate::github::client::{GithubClient, with_short_retry};

/// The comment body bound (ADR-0022 §7): 65,536 chars including the marker
/// and the truncation note.
const BODY_BOUND: usize = 65_536;
/// The visible truncation note appended when the body is cut.
const TRUNCATION_NOTE: &str = "\n\n… (truncated by the github connector)";

/// The `issue.comment` handler: the GitHub client and the timing budget.
pub struct CommentHandler {
    /// The GitHub App client.
    client: GithubClient,
    /// The timing budget.
    timing: crate::consumer::Timing,
}

impl CommentHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(client: GithubClient, timing: crate::consumer::Timing) -> Self {
        CommentHandler { client, timing }
    }

    /// The effect itself, inside the hold.
    ///
    /// # Errors
    ///
    /// Returns the deterministic cause of the failure.
    pub async fn execute(&self, request: &CommandRequest<ActionCommand>) -> Result<Value, String> {
        let command = &request.envelope.payload;
        if command.action.operation != ACTION_ISSUE_COMMENT {
            return Err(format!(
                "the issue.comment handler received `{}`",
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
/// so truncation is defensive. The publish action reuses it for the pull
/// request body (the same vendor bound).
pub(crate) fn bound_body(body: &str, marker: &str) -> String {
    let full = format!("{body}\n\n{marker}");
    if full.chars().count() <= BODY_BOUND {
        return full;
    }
    let overhead = TRUNCATION_NOTE.chars().count() + marker.chars().count() + 2;
    let keep = BODY_BOUND.saturating_sub(overhead);
    let truncated: String = body.chars().take(keep).collect();
    format!("{truncated}{TRUNCATION_NOTE}\n\n{marker}")
}
