//! Deterministic id derivation (UUIDv5) — the idempotence backbone
//! (ADR-0016, ADR-0018 §3).
//!
//! A recovered or retried step re-derives the *same* identifiers it used on
//! its first attempt, so the platform boundary — the command guard's
//! journal, the JetStream message id, the effect's primary key — recognizes
//! the re-delivery instead of executing twice. Nothing here reads a clock
//! or a RNG.

use uuid::Uuid;

/// Namespace for step-execution ids: v5 over `<execution_id>/<step_id>`.
const NS_STEP_EXECUTION: Uuid = Uuid::from_u128(0x1a2b3c4d_5e6f_5a6b_8c9d_aabbccddeeff);
/// Namespace for command envelope ids: v5 over the step-execution id.
const NS_ENVELOPE: Uuid = Uuid::from_u128(0x2b3c4d5e_6f70_6b7c_9dae_bbccddeeff00);
/// Namespace for outcome event ids: v5 over the step-execution id.
const NS_OUTCOME: Uuid = Uuid::from_u128(0x3c4d5e6f_7081_7c8d_aebf_ccddeeff0011);
/// Namespace for launcher run-stop command ids: v5 over the run id.
const NS_RUN_STOP: Uuid = Uuid::from_u128(0x4d5e6f70_8192_4d9e_8fa0_b0c1d2e3f405);
/// Namespace for the cancel path's terminal event ids: v5 over the
/// execution id.
const NS_CANCEL_EVENT: Uuid = Uuid::from_u128(0x5e6f7081_92a3_4e8f_90a1_b1c2d3e4f506);

/// The step-execution id of `step_id` inside `execution_id` — stable across
/// engine retries and recovery replays of the same step.
#[must_use]
pub fn step_execution_id(execution_id: &str, step_id: &str) -> Uuid {
    Uuid::new_v5(
        &NS_STEP_EXECUTION,
        format!("{execution_id}/{step_id}").as_bytes(),
    )
}

/// The command envelope id a step uses to publish its effect — the
/// `Nats-Msg-Id` and the command guard's idempotence key.
#[must_use]
pub fn envelope_id(step_execution_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_ENVELOPE, step_execution_id.as_bytes())
}

/// The outcome event id the effect executor publishes — deterministic, so a
/// re-published outcome deduplicates at the stream.
#[must_use]
pub fn outcome_event_id(step_execution_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_OUTCOME, step_execution_id.as_bytes())
}

/// The completion event id of an execution — deterministic, so a re-published
/// completion (a recovery replay of the emit step) deduplicates.
#[must_use]
pub fn completion_event_id(execution_id: &str) -> Uuid {
    Uuid::new_v5(&NS_OUTCOME, format!("{execution_id}/completed").as_bytes())
}

/// The cancel path's terminal event id of an execution (F6) — deterministic,
/// so a re-driven cancel re-publishes the SAME envelope, which subscribers
/// deduplicate by id; distinct from the natural completion's id, so the two
/// terminal facts of one execution can never collide.
#[must_use]
pub fn cancel_event_id(execution_id: &str) -> Uuid {
    Uuid::new_v5(&NS_CANCEL_EVENT, execution_id.as_bytes())
}

/// The launcher run-stop command id of one run (ADR-0026 §7) — the
/// envelope id the workflows service publishes
/// `launcher.v0.run.<run_id>.cmd.stop` with. Deterministic, so a re-driven
/// cancel (the sweep's fresh envelopes) or a replayed interpreter step
/// re-publishes a stop the launcher's journal recognizes instead of
/// stacking duplicate command rows; the stop itself stays idempotent by
/// run id regardless.
#[must_use]
pub fn run_stop_command_id(run_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_RUN_STOP, run_id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_stable_and_distinct() {
        let a = step_execution_id("exec-1", "triage");
        assert_eq!(a, step_execution_id("exec-1", "triage"));
        assert_ne!(a, step_execution_id("exec-1", "notify"));
        assert_ne!(a, step_execution_id("exec-2", "triage"));
        assert_ne!(envelope_id(a), outcome_event_id(a));
        assert_eq!(
            envelope_id(a),
            envelope_id(step_execution_id("exec-1", "triage"))
        );
        // the run-stop command id is its own derivation, stable per run
        assert_eq!(run_stop_command_id(a), run_stop_command_id(a));
        assert_ne!(run_stop_command_id(a), envelope_id(a));
        assert_ne!(run_stop_command_id(a), a);
        // the cancel-path terminal event id is its own derivation, stable
        // per execution and distinct from every other id family
        let cancel = cancel_event_id("exec-1");
        assert_eq!(cancel, cancel_event_id("exec-1"));
        assert_ne!(cancel, cancel_event_id("exec-2"));
        assert_ne!(cancel, completion_event_id("exec-1"));
        assert_ne!(cancel, step_execution_id("exec-1", "cancel"));
        assert_ne!(cancel, envelope_id(a));
    }
}
