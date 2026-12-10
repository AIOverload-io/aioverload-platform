//! Deterministic id derivation (UUIDv5) — the assignment idempotence
//! backbone (ADR-0025 §5) and the implementation track's (ADR-0026 §5). A
//! redelivery or a reconciler re-drive re-derives the *same* ids, so the
//! workflows journal/projection replay instead of duplicating. A new human
//! intention (a new assignment, a new implementation attempt) increments
//! its sequence and derives new ids under its own namespace; a technical
//! retry re-derives the same ones. Nothing here reads a clock or a RNG.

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
/// Namespace for the implementation Job/execution id: v5 over
/// `<work_item_id>/<implementation_seq>` — its own namespace (ADR-0026 §5),
/// so analysis and implementation ids can never collide.
const NS_IMPLEMENTATION_JOB: Uuid = Uuid::from_u128(0x5e6f7081_92a3_4e0f_b0cb_e0f1a2b3c433);
/// Namespace for the cancel-envelope id (ADR-0026 §7): v5 over the
/// execution id — the deterministic envelope of the first cancel and every
/// transport-level retry; an executed-but-Err'd cancel is re-driven with a
/// fresh v7 envelope instead.
const NS_CANCEL_ENVELOPE: Uuid = Uuid::from_u128(0x6f708192_a3b4_4f1a_b1dc_f1a2b3c4d544);
/// Namespace for step-execution ids — the SAME derivation the workflows
/// interpreter uses (`aioverload-workflows/src/ids.rs`), mirrored so the
/// record-implementation effect id is derivable at decide time (ADR-0026
/// §1). The acceptance suite proves the pair agrees.
const NS_STEP_EXECUTION: Uuid = Uuid::from_u128(0x1a2b3c4d_5e6f_5a6b_8c9d_aabbccddeeff);
/// Namespace for the imported item id (ADR-0033 §4, ADR-0035 R1): v5 over
/// `<provider>/<repository_key>/<external_id>`. The R2 connector mirrors
/// this EXACT derivation to address its upsert commands — the pinned test
/// vector below is the contract. `provider` and `repository_key` are
/// slash-free slugs (the import validates them), so the encoding is
/// unambiguous; the provider-defined `external_id` is the last segment.
const NS_EXTERNAL_ITEM: Uuid = Uuid::from_u128(0x8a9b0c1d_2e3f_4a5b_6c7d_8e9f0a1b2c3d);
/// Namespace for the shared import Epic's id (ADR-0035 §2): v5 over
/// `<project_id>/<provider>/<repository_key>` — one deterministic
/// container per project/provider/repository-key triple, so a duplicate
/// or replayed upsert converges on the same Epic.
const NS_IMPORT_EPIC: Uuid = Uuid::from_u128(0x9b0c1d2e_3f4a_5b6c_7d8e_9f0a1b2c3d4e);

/// The step id of the implementation workflow's terminal record step — the
/// committed definition's data (`contracts/workflows/story-implementation.json`),
/// named here so the attempt's `effect_id` derives at decide time.
pub const RECORD_IMPLEMENTATION_STEP: &str = "record-implementation";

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

/// The Job id (and execution id) of one implementation attempt: v5 over
/// `<work_item_id>/<implementation_seq>` under the implementation namespace
/// (ADR-0026 §5) — a new human intention derives a new Job; a technical
/// retry re-derives the same one.
#[must_use]
pub fn implementation_job_id(work_item_id: Uuid, implementation_seq: i32) -> Uuid {
    Uuid::new_v5(
        &NS_IMPLEMENTATION_JOB,
        format!("{work_item_id}/{implementation_seq}").as_bytes(),
    )
}

/// The start-envelope id of an execution: v5 over the execution id — the
/// `Nats-Msg-Id` and the workflows command guard's idempotence key.
#[must_use]
pub fn start_envelope_id(execution_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_ENVELOPE, execution_id.as_bytes())
}

/// The cancel-envelope id of an execution (ADR-0026 §7): v5 over the
/// execution id in its own namespace — the deterministic envelope of the
/// first cancel and of every transport-level retry, so those dedup at the
/// workflows journal. A cancel that was executed but answered Err is Final
/// there; the sweep re-drives it with a fresh v7 envelope.
#[must_use]
pub fn cancel_envelope_id(execution_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_CANCEL_ENVELOPE, execution_id.as_bytes())
}

/// The step-execution id of `step_id` inside `execution_id` — the workflows
/// interpreter's derivation, mirrored. The record-implementation effect id
/// is `step_execution_id(implementation_execution_id,
/// RECORD_IMPLEMENTATION_STEP)`, derivable at decide time (ADR-0026 §1).
#[must_use]
pub fn step_execution_id(execution_id: Uuid, step_id: &str) -> Uuid {
    Uuid::new_v5(
        &NS_STEP_EXECUTION,
        format!("{execution_id}/{step_id}").as_bytes(),
    )
}

/// The record-proposal effect outcome id of a step execution — deterministic,
/// so a re-published outcome deduplicates at the stream.
#[must_use]
pub fn outcome_event_id(step_execution_id: Uuid) -> Uuid {
    Uuid::new_v5(&NS_OUTCOME, step_execution_id.as_bytes())
}

/// The internal id of an imported external issue (ADR-0033 §4): v5 over
/// `<provider>/<repository_key>/<external_id>` — GitHub and GitLab can
/// both have a `#42` without collision, and the internal UUID stays
/// authoritative. The import command recomputes it and refuses a subject
/// id that does not match; the R2 connector derives the same id to
/// address its upserts.
#[must_use]
pub fn external_item_id(provider: &str, repository_key: &str, external_id: &str) -> Uuid {
    Uuid::new_v5(
        &NS_EXTERNAL_ITEM,
        format!("{provider}/{repository_key}/{external_id}").as_bytes(),
    )
}

/// The id of the one shared import Epic of a project/provider/
/// repository-key triple (ADR-0035 §2): v5 over
/// `<project_id>/<provider>/<repository_key>` — created lazily by the
/// first upsert of the triple, converged on by every later one.
#[must_use]
pub fn import_epic_id(project_id: Uuid, provider: &str, repository_key: &str) -> Uuid {
    Uuid::new_v5(
        &NS_IMPORT_EPIC,
        format!("{project_id}/{provider}/{repository_key}").as_bytes(),
    )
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

    #[test]
    fn the_implementation_ids_never_collide_with_the_analysis_ones() {
        let item = Uuid::now_v7();
        // the same sequence number under the two namespaces derives
        // different Jobs — analysis and implementation can never collide
        assert_ne!(implementation_job_id(item, 1), job_id(item, 1));
        assert_eq!(
            implementation_job_id(item, 1),
            implementation_job_id(item, 1)
        );
        assert_ne!(
            implementation_job_id(item, 1),
            implementation_job_id(item, 2)
        );
        assert_ne!(implementation_job_id(item, 1), correlation_id(item));
    }

    #[test]
    fn the_cancel_envelope_is_its_own_derivation() {
        let execution = Uuid::now_v7();
        assert_eq!(cancel_envelope_id(execution), cancel_envelope_id(execution));
        assert_ne!(cancel_envelope_id(execution), start_envelope_id(execution));
        assert_ne!(cancel_envelope_id(execution), execution);
        assert_ne!(
            cancel_envelope_id(execution),
            cancel_envelope_id(Uuid::now_v7())
        );
    }

    #[test]
    fn the_external_item_id_is_pinned() {
        // the exact vector the R2 connector mirrors — a drift on either
        // side breaks this test, never silently the import
        assert_eq!(
            external_item_id("github", "factory-smoke", "12345"),
            Uuid::parse_str("e6fab3fc-4542-591e-a653-0b4fd05d9558").expect("a uuid")
        );
        assert_eq!(
            external_item_id("github", "factory-smoke", "12345"),
            external_item_id("github", "factory-smoke", "12345"),
            "the derivation is stable"
        );
        // the same external id under another provider or another
        // repository is another item (ADR-0033 §6: no #42 collision)
        assert_ne!(
            external_item_id("github", "factory-smoke", "12345"),
            external_item_id("gitlab", "factory-smoke", "12345")
        );
        assert_ne!(
            external_item_id("github", "factory-smoke", "12345"),
            external_item_id("github", "factory-smoke", "12346")
        );
        assert_ne!(
            external_item_id("github", "factory-smoke", "12345"),
            external_item_id("github", "factory-mono", "12345")
        );
    }

    #[test]
    fn the_import_epic_id_is_pinned_and_never_collides() {
        let project = Uuid::parse_str("3f6b8f2a-7c1d-4e5b-9a0c-2d4e6f8a0b1c").expect("a uuid");
        assert_eq!(
            import_epic_id(project, "github", "factory-smoke"),
            Uuid::parse_str("18b653f0-e852-5ba2-a251-d72ee7e92f87").expect("a uuid")
        );
        assert_eq!(
            import_epic_id(project, "github", "factory-smoke"),
            import_epic_id(project, "github", "factory-smoke"),
            "the derivation is stable"
        );
        assert_ne!(
            import_epic_id(project, "github", "factory-smoke"),
            import_epic_id(Uuid::now_v7(), "github", "factory-smoke"),
            "another project, another container"
        );
        assert_ne!(
            import_epic_id(project, "github", "factory-smoke"),
            import_epic_id(project, "gitlab", "factory-smoke"),
            "another provider, another container"
        );
        assert_ne!(
            import_epic_id(project, "github", "factory-smoke"),
            external_item_id("github", "factory-smoke", "x"),
            "the container and the items derive in distinct namespaces"
        );
    }

    #[test]
    fn the_effect_id_matches_the_workflows_step_derivation() {
        // the exact derivation `aioverload-workflows/src/ids.rs` performs —
        // pinned here so a drift on either side fails this test's vector
        let execution = Uuid::parse_str("3f6b8f2a-7c1d-4e5b-9a0c-2d4e6f8a0b1c").expect("a uuid");
        let expected = Uuid::new_v5(
            &Uuid::from_u128(0x1a2b3c4d_5e6f_5a6b_8c9d_aabbccddeeff),
            format!("{execution}/record-implementation").as_bytes(),
        );
        assert_eq!(
            step_execution_id(execution, RECORD_IMPLEMENTATION_STEP),
            expected
        );
    }
}
