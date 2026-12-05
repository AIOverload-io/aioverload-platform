//! Deterministic id derivation (UUIDv5) — the assignment idempotence
//! backbone (ADR-0025 §5). A redelivery or a reconciler re-drive re-derives
//! the *same* ids, so the workflows journal/projection replay instead of
//! duplicating. Nothing here reads a clock or a RNG.

use uuid::Uuid;

/// Namespace for the WorkItem correlation id: v5 over the item id.
const NS_CORRELATION: Uuid = Uuid::from_u128(0x1a2b3c4d_5e6f_5a6b_8c9d_aabbccddeeff);
/// Namespace for the assignment Job/execution id: v5 over
/// `<work_item_id>/<assignment_seq>`.
const NS_JOB: Uuid = Uuid::from_u128(0x2b3c4d5e_6f70_6b7c_9dae_bbccddeeff00);
/// Namespace for the start-envelope id: v5 over the execution id.
const NS_ENVELOPE: Uuid = Uuid::from_u128(0x3c4d5e6f_7081_7c8d_aebf_ccddeeff0011);
/// Namespace for the record-proposal effect outcome id: v5 over the
/// step-execution id (the same derivation the orchestrator uses).
const NS_OUTCOME: Uuid = Uuid::from_u128(0x4d5e6f70_8192_7d9e_bfca_ddeeff001122);

/// The correlation id of a work item (the causal root of every execution it
/// starts).
#[must_use]
pub fn correlation_id(work_item_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_CORRELATION, work_item_id.as_bytes())
}

/// The Job id (and execution id) of one assignment: v5 over
/// `<work_item_id>/<assignment_seq>` — a new assignment derives a new Job;
/// a replay of the same assignment re-derives the same one.
#[must_use]
pub fn job_id(work_item_id: Uuid, assignment_seq: i32) -> Uuid {
    Uuid::new_v5(
        &NS_JOB,
        format!("{work_item_id}/{assignment_seq}").as_bytes(),
    )
}

/// The start-envelope id of an execution: v5 over the execution id — the
/// `Nats-Msg-Id` and the workflows command guard's idempotence key.
#[must_use]
pub fn start_envelope_id(execution_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_ENVELOPE, execution_id.as_bytes())
}

/// The record-proposal effect outcome id of a step execution — deterministic,
/// so a re-published outcome deduplicates at the stream.
#[must_use]
pub fn outcome_event_id(step_execution_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_OUTCOME, step_execution_id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_stable_and_distinct() {
        let item = Uuid::now_v7();
        assert_eq!(correlation_id(item), correlation_id(item));
        assert_ne!(correlation_id(item), correlation_id(Uuid::now_v7()));
        assert_eq!(job_id(item, 1), job_id(item, 1));
        assert_ne!(job_id(item, 1), job_id(item, 2));
        assert_ne!(job_id(item, 1), correlation_id(item));
        assert_eq!(start_envelope_id(item), start_envelope_id(item));
        assert_ne!(start_envelope_id(item), job_id(item, 1));
        assert_ne!(outcome_event_id(item), start_envelope_id(item));
    }
}
