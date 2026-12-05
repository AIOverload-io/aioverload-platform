//! The status machines (ADR-0025 §3), as data. Every transition is an
//! atomic first-writer-wins `UPDATE … WHERE status = <expected>` in the ops
//! layer, with the activity row in the same transaction; everything else is
//! a 409 with no state change.
//!
//! - **Epic**: `backlog → ready → done`, plus `cancelled`.
//! - **Story**: `ready → in_progress → in_review → done | ready`, plus
//!   `cancelled` from any non-terminal state.
//!
//! Two transitions are service-internal only: `in_progress → in_review`
//! happens only inside the terminal record-proposal action effect, and
//! `in_progress → ready` happens only in the reconciler on a terminal
//! Failed/TimedOut/Cancelled execution.

/// Whether a manual transition from `from` to `to` is legal for `type_name`
/// (the service-internal transitions are not reachable here).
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
            ("ready", "in_progress") | ("in_review", "done") | ("in_review", "ready")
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
        assert!(manual_transition_allowed(
            "story",
            "in_progress",
            "cancelled"
        ));
        // the service-internal transitions are not manual
        assert!(!manual_transition_allowed(
            "story",
            "in_progress",
            "in_review"
        ));
        assert!(!manual_transition_allowed("story", "in_progress", "ready"));
        assert!(!manual_transition_allowed("story", "done", "in_progress"));
        assert!(!manual_transition_allowed("story", "cancelled", "ready"));
    }

    #[test]
    fn initial_and_terminal() {
        assert_eq!(initial_status("epic"), "backlog");
        assert_eq!(initial_status("story"), "ready");
        assert!(is_terminal("done"));
        assert!(is_terminal("cancelled"));
        assert!(!is_terminal("ready"));
    }
}
