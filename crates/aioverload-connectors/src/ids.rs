//! Deterministic id derivation (UUIDv5) — the idempotence backbone of every
//! trigger (ADR-0022 §5, ADR-0016). A redelivery keeps the vendor's delivery
//! id, so it re-derives the *same* WorkItem, Job, execution and envelope
//! ids, and the orchestrator's journal/projection replay — not the
//! connector's ledger — is what deduplicates the start. Nothing here reads
//! a clock or a RNG.

use uuid::Uuid;

/// Namespace for WorkItem/correlation ids: v5 over the trigger's subject
/// coordinates.
const NS_WORKITEM: Uuid = Uuid::from_u128(0x4d5e6f70_8192_7d9e_bfca_ddeeff001122);
/// Namespace for Job ids: v5 over the delivery id.
const NS_JOB: Uuid = Uuid::from_u128(0x5e6f7081_92a3_7eaf_c0db_eeff00112233);
/// Namespace for execution ids: v5 over the delivery id.
const NS_EXECUTION: Uuid = Uuid::from_u128(0x6f708192_a3b4_7fb0_d1ec_ff0011223344);
/// Namespace for start-envelope ids: v5 over the delivery id.
const NS_START_ENVELOPE: Uuid = Uuid::from_u128(0x708192a3_b4c5_70c1_e2fd_001122334455);

/// The WorkItem/correlation id of a trigger delivery: v5 over the
/// vendor-neutral subject coordinates (`<installation>/<repository>/<issue>`
/// for GitHub), so every delivery about the same subject correlates to the
/// same WorkItem.
#[must_use]
pub fn workitem_id(installation_id: u64, repository_id: u64, issue_number: u64) -> Uuid {
    Uuid::new_v5(
        &NS_WORKITEM,
        format!("{installation_id}/{repository_id}/{issue_number}").as_bytes(),
    )
}

/// The Job id of a trigger delivery: v5 over the delivery id — a redelivery
/// keeps the original delivery id, so it re-derives the same Job.
#[must_use]
pub fn job_id(delivery_id: &str) -> Uuid {
    Uuid::new_v5(&NS_JOB, delivery_id.as_bytes())
}

/// The execution id a trigger delivery starts: v5 over the delivery id, so
/// an incomplete redelivery re-drives a start that replays, never duplicates.
#[must_use]
pub fn execution_id(delivery_id: &str) -> Uuid {
    Uuid::new_v5(&NS_EXECUTION, delivery_id.as_bytes())
}

/// The start-envelope id of a trigger delivery: v5 over the delivery id —
/// the `Nats-Msg-Id` and the command guard's idempotence key of the start
/// command.
#[must_use]
pub fn start_envelope_id(delivery_id: &str) -> Uuid {
    Uuid::new_v5(&NS_START_ENVELOPE, delivery_id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_is_stable_and_distinct() {
        let workitem = workitem_id(7, 42, 3);
        assert_eq!(workitem, workitem_id(7, 42, 3));
        assert_ne!(workitem, workitem_id(7, 42, 4));
        assert_ne!(workitem, workitem_id(8, 42, 3));
        let delivery = "delivery-1";
        assert_eq!(job_id(delivery), job_id(delivery));
        assert_eq!(execution_id(delivery), execution_id(delivery));
        assert_ne!(job_id(delivery), execution_id(delivery));
        assert_ne!(job_id(delivery), start_envelope_id(delivery));
        assert_ne!(execution_id(delivery), start_envelope_id(delivery));
        assert_ne!(job_id(delivery), job_id("delivery-2"));
    }
}
