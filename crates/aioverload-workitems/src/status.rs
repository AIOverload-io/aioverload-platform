//! The status machines (ADR-0025 §3, amended by ADR-0026 §1), as data.
//! Every transition is an atomic first-writer-wins
//! `UPDATE … WHERE status = <expected>` in the ops layer, with the activity
//! row in the same transaction; everything else is a 409 with no state
//! change.
//!
//! - **Epic**: `backlog → ready → done`, plus `cancelled`.
//! - **Story**: `ready → in_progress → in_review → implementing →
//!   pr_review → done`, plus `cancelled` from any non-terminal state.
//!
//! The service-internal transitions are never reachable manually:
//! `in_progress → in_review` happens only inside the record-proposal action
//! effect, `implementing → pr_review` only inside the record-implementation
//! action effect, `implementing → in_review` only in the reconciler on a
//! terminal Failed/TimedOut/Cancelled implementation execution, and
//! `in_progress → ready` only in the reconciler on a terminal analysis
//! execution. The `decide` operation owns `in_review → implementing`
//! (approve = start the implementation), `pr_review → done` (approve) and
//! `pr_review → implementing` (reject with the required review comment).

/// Whether a manual transition from `from` to `to` is legal for `type_name`
/// (the service-internal and decide-owned transitions are not reachable
/// here).
#[must_use]
pub fn manual_transition_allowed(type_name: &str, from: &str, to: &str) -> bool {
    if to == "cancelled" {
        // cancelled from any non-terminal state
        return !matches!(from, "done" | "cancelled");
    }
    match type_name {
        "epic" => matches!((from, to), ("backlog", "ready") | ("ready", "done")),
        "story" => matches!(
            (from, to),
            // the analysis assignment (also driven by `assign`)
            ("ready", "in_progress")
                // reject the proposal, or abandon the refinement
                | ("in_review", "ready")
                // done without a PR (the human's call, as today)
                | ("in_review", "done")
                // abandon the implementation track; the attempt history is
                // kept and the Story can be re-analyzed
                | ("pr_review", "ready")
        ),
        _ => false,
    }
}

/// The initial status of a newly created item of `type_name`.
#[must_use]
pub fn initial_status(type_name: &str) -> &'static str {
    match type_name {
        "epic" => "backlog",
        _ => "ready",
    }
}

/// Whether a status is terminal (no outgoing manual transition).
#[must_use]
pub fn is_terminal(status: &str) -> bool {
    matches!(status, "done" | "cancelled")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epic_machine() {
        assert!(manual_transition_allowed("epic", "backlog", "ready"));
        assert!(manual_transition_allowed("epic", "ready", "done"));
        assert!(manual_transition_allowed("epic", "backlog", "cancelled"));
        assert!(!manual_transition_allowed("epic", "backlog", "done"));
        assert!(!manual_transition_allowed("epic", "done", "ready"));
        assert!(!manual_transition_allowed("epic", "cancelled", "ready"));
    }

    #[test]
    fn story_machine() {
        assert!(manual_transition_allowed("story", "ready", "in_progress"));
        assert!(manual_transition_allowed("story", "in_review", "done"));
        assert!(manual_transition_allowed("story", "in_review", "ready"));
        assert!(manual_transition_allowed("story", "pr_review", "ready"));
        assert!(manual_transition_allowed(
            "story",
            "in_progress",
            "cancelled"
        ));
        assert!(manual_transition_allowed(
            "story",
            "implementing",
            "cancelled"
        ));
        assert!(manual_transition_allowed("story", "pr_review", "cancelled"));
        // the service-internal transitions are not manual
        assert!(!manual_transition_allowed(
            "story",
            "in_progress",
            "in_review"
        ));
        assert!(!manual_transition_allowed("story", "in_progress", "ready"));
        assert!(!manual_transition_allowed(
            "story",
            "implementing",
            "pr_review"
        ));
        assert!(!manual_transition_allowed(
            "story",
            "implementing",
            "in_review"
        ));
        // the decide-owned transitions are not manual either
        assert!(!manual_transition_allowed(
            "story",
            "in_review",
            "implementing"
        ));
        assert!(!manual_transition_allowed("story", "pr_review", "done"));
        assert!(!manual_transition_allowed(
            "story",
            "pr_review",
            "implementing"
        ));
        assert!(!manual_transition_allowed("story", "done", "in_progress"));
        assert!(!manual_transition_allowed("story", "cancelled", "ready"));
        assert!(!manual_transition_allowed("story", "ready", "implementing"));
    }

    #[test]
    fn initial_and_terminal() {
        assert_eq!(initial_status("epic"), "backlog");
        assert_eq!(initial_status("story"), "ready");
        assert!(is_terminal("done"));
        assert!(is_terminal("cancelled"));
        assert!(!is_terminal("ready"));
        assert!(!is_terminal("implementing"));
        assert!(!is_terminal("pr_review"));
    }
}
