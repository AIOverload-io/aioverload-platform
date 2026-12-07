//! The operation layer both faces share (ADR-0013, ADR-0025): one
//! implementation of create/get/edit/reparent/assign/decide/transition and
//! the record-proposal effect, called by the HTTP handlers and the NATS
//! command handler alike — the faces can never drift apart. Every state
//! change and its activity row land in one transaction; transitions are
//! atomic first-writer-wins.

use std::sync::Arc;

use serde_json::{Value, json};
use uuid::Uuid;

use crate::contracts::{
    Activity, AssignItemRequest, CreateItemRequest, DecideRequest, EditItemRequest,
    ImplementationAttempt, ItemAssigned, ItemStatusChanged, Proposal, ProposalRecorded,
    RecordImplementationParams, RecordProposalParams, ReparentRequest, TransitionRequest, WorkItem,
};
use crate::events::Events;
use crate::guard::IamDelegationSource;
use crate::ids;
use crate::start::StartClient;
use crate::status;
use crate::store::Store;
use crate::types;

/// Why an operation refused.
#[derive(Debug)]
pub enum OpError {
    /// The named resource does not exist.
    NotFound(String),
    /// The id exists with different content, or the transition/decision conflicts.
    Conflict(String),
    /// The request is malformed or an invariant is violated.
    BadRequest(String),
    /// A dependency refused (the delegation validation, the start).
    Denied(String),
    /// Any other failure.
    Internal(String),
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpError::NotFound(m) => write!(f, "{m}"),
            OpError::Conflict(m) => write!(f, "{m}"),
            OpError::BadRequest(m) => write!(f, "{m}"),
            OpError::Denied(m) => write!(f, "{m}"),
            OpError::Internal(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for OpError {}

fn internal(error: impl std::fmt::Display) -> OpError {
    OpError::Internal(error.to_string())
}

/// The envelope of one cancel drive (ADR-0026 §7): the deterministic v5
/// envelope while the chain never produced an executed-but-Err'd cancel;
/// a fresh v7 envelope once it did — the recorded Err is Final in the
/// workflows journal, so re-publishing the deterministic envelope would
/// only replay it, never re-execute.
#[must_use]
pub fn cancel_drive_envelope(answered_err: bool, execution_id: Uuid) -> Uuid {
    if answered_err {
        Uuid::now_v7()
    } else {
        ids::cancel_envelope_id(execution_id)
    }
}

/// The operations, over the shared state.
pub struct Ops {
    /// The own-state store.
    pub store: Store,
    /// The lifecycle events publisher.
    pub events: Events,
    /// The iam audit sink (the human-only decide denial is audited).
    pub audit: Arc<dyn aioverload_iam::audit::AuditSink>,
    /// The iam delegation introspection (the assignment validation).
    pub delegations: IamDelegationSource,
    /// The workflows start/cancel client (the assignment → refinement
    /// workflow, the decide → implementation workflow, the cancel chain).
    pub start: StartClient,
    /// The story-refinement workflow binding (name, version).
    pub story_workflow: (String, u32),
    /// The story-implementation workflow binding (name, version).
    pub implementation_workflow: (String, u32),
}

/// The human-only decision rule (ADR-0025 §7), shared by the HTTP and NATS
/// faces: the caller must be a human acting for themselves — a machine (org
/// admin or not) and a delegated agent are both refused. One predicate, so
/// the two faces can never drift.
#[must_use]
pub fn human_decision_allowed(is_human: bool, on_behalf_of: bool) -> bool {
    is_human && !on_behalf_of
}

/// The repository key rule of project registration (ADR-0029 §3): a
/// non-empty slug without `/` or whitespace — the connector catalog's
/// own validation (`aioverload-connectors/src/github/config.rs`),
/// mirrored verbatim so the opaque key joins the business axis and the
/// provider axis in ONE key space. Shared by the HTTP and NATS faces
/// through the registration operation (M3); workitems never validates
/// the key against the connector (that would couple the two axes).
///
/// # Errors
///
/// Returns the reason the key is not a valid catalog slug.
pub fn validate_repository_key(key: &str) -> Result<(), String> {
    if key.trim().is_empty() || key.contains('/') || key.contains(char::is_whitespace) {
        return Err(format!(
            "the repository catalog key `{key}` must be a non-empty slug without `/` or whitespace"
        ));
    }
    Ok(())
}

/// How one cancel drive ended (ADR-0026 §7) — the sweep's and the inline
/// transition's shared vocabulary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelProgress {
    /// The cancel answered Ok — the sweep stops re-driving it (the
    /// authoritative execution read is the eventual proof).
    Settled,
    /// The cancel executed but answered Err — Final in the workflows
    /// journal; a `cancel_failed` activity row was appended and the next
    /// sweep re-drives with a fresh envelope.
    Refused,
    /// No correlated reply (transport failure or timeout) — the outcome is
    /// unknown; the next sweep re-publishes the same deterministic
    /// envelope.
    Pending,
}

impl Ops {
    /// Assembles the operations.
    #[must_use]
    pub fn new(
        store: Store,
        events: Events,
        audit: Arc<dyn aioverload_iam::audit::AuditSink>,
        delegations: IamDelegationSource,
        start: StartClient,
        story_workflow: (String, u32),
        implementation_workflow: (String, u32),
    ) -> Arc<Self> {
        Arc::new(Ops {
            store,
            events,
            audit,
            delegations,
            start,
            story_workflow,
            implementation_workflow,
        })
    }

    /// Creates a work item (the hierarchy invariants validated in one
    /// transaction).
    ///
    /// # Errors
    ///
    /// Unknown type, a hierarchy violation, or a store failure.
    pub async fn create_item(
        &self,
        request: &CreateItemRequest,
        reporter: Uuid,
    ) -> Result<WorkItem, OpError> {
        let catalog = self.store.type_catalog().await.map_err(internal)?;
        let parent_type = match request.parent_id {
            Some(parent_id) => {
                let parent = self
                    .store
                    .item(parent_id)
                    .await
                    .map_err(internal)?
                    .ok_or_else(|| {
                        OpError::BadRequest(types::HierarchyError::ParentMissing.to_string())
                    })?;
                Some(parent.type_name)
            }
            None => None,
        };
        types::validate_placement(&catalog, &request.type_name, parent_type.as_deref(), false)
            .map_err(|e| OpError::BadRequest(e.to_string()))?;
        let id = request.id.unwrap_or_else(Uuid::now_v7);
        let initial = status::initial_status(&request.type_name);
        sqlx::query_file!(
            "queries/item_insert.sql",
            id,
            request.type_name,
            request.parent_id,
            request.title,
            request.description,
            request.acceptance_criteria,
            initial,
            reporter,
            request.target_repo,
            // the filing column (ADR-0029 §11) rides NULL from the faces
            // until M4 makes the project part of the create request
            None::<Uuid>
        )
        .execute(self.store.pool())
        .await
        .map_err(internal)?;
        self.record_activity(
            id,
            "created",
            Some(reporter),
            json!({ "type": request.type_name, "title": request.title }),
        )
        .await?;
        self.events
            .item_created(&crate::contracts::ItemCreated {
                work_item_id: id,
                type_name: request.type_name.clone(),
                reporter_id: reporter,
            })
            .await;
        self.store
            .item(id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::Internal("the created item is missing".to_string()))
    }

    /// Reads one item.
    ///
    /// # Errors
    ///
    /// Not found or a store failure.
    pub async fn get_item(&self, id: Uuid) -> Result<WorkItem, OpError> {
        self.store
            .item(id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::NotFound(format!("no work item `{id}`")))
    }

    /// Edits an item's mutable fields.
    ///
    /// # Errors
    ///
    /// Not found or a store failure.
    pub async fn edit_item(
        &self,
        id: Uuid,
        request: &EditItemRequest,
        actor: Uuid,
    ) -> Result<WorkItem, OpError> {
        self.get_item(id).await?;
        sqlx::query_file!(
            "queries/item_update.sql",
            id,
            request.title,
            request.description,
            request.acceptance_criteria,
            request.target_repo
        )
        .execute(self.store.pool())
        .await
        .map_err(internal)?;
        self.record_activity(id, "edited", Some(actor), json!({ "title": request.title }))
            .await?;
        self.get_item(id).await
    }

    /// Re-parents an item (the hierarchy invariants re-validated).
    ///
    /// # Errors
    ///
    /// Not found, a hierarchy violation, or a store failure.
    pub async fn reparent_item(
        &self,
        id: Uuid,
        request: &ReparentRequest,
        actor: Uuid,
    ) -> Result<WorkItem, OpError> {
        let item = self.get_item(id).await?;
        let catalog = self.store.type_catalog().await.map_err(internal)?;
        let parent_type = match request.parent_id {
            Some(parent_id) => {
                if parent_id == id {
                    return Err(OpError::BadRequest(
                        types::HierarchyError::SelfParent.to_string(),
                    ));
                }
                let parent = self
                    .store
                    .item(parent_id)
                    .await
                    .map_err(internal)?
                    .ok_or_else(|| {
                        OpError::BadRequest(types::HierarchyError::ParentMissing.to_string())
                    })?;
                Some(parent.type_name)
            }
            None => None,
        };
        types::validate_placement(&catalog, &item.type_name, parent_type.as_deref(), false)
            .map_err(|e| OpError::BadRequest(e.to_string()))?;
        sqlx::query_file!("queries/item_reparent.sql", id, request.parent_id)
            .execute(self.store.pool())
            .await
            .map_err(internal)?;
        self.record_activity(
            id,
            "reparented",
            Some(actor),
            json!({ "parent_id": request.parent_id }),
        )
        .await?;
        self.get_item(id).await
    }

    /// Assigns an item to an agent: validates the delegation through iam
    /// introspection, commits the item transaction (status, seq, ids) first,
    /// then publishes the refinement start. The same open assignment replays;
    /// a new assignment creates a new Job at seq+1.
    ///
    /// The delegation introspection rides `reader_token` — the caller's own
    /// credential, which iam's owner-gated introspection route admits (the
    /// reporter is the delegation's delegator). The HTTP face passes the
    /// caller's bearer; the NATS face passes the service token, which iam
    /// refuses unless the service is privileged — fail-closed there.
    ///
    /// # Errors
    ///
    /// Not found, a delegation validation failure (denied + audited by the
    /// caller), a conflict, or a start failure.
    pub async fn assign_item(
        &self,
        id: Uuid,
        request: &AssignItemRequest,
        actor: Uuid,
        reader_token: &str,
    ) -> Result<WorkItem, OpError> {
        let item = self.get_item(id).await?;
        // the same open assignment replays the stored ids
        if item.status == "in_progress"
            && item.assignee_id == Some(request.assignee_id)
            && item.delegation_id == Some(request.delegation_id)
        {
            return Ok(item);
        }
        if item.status != "ready" {
            return Err(OpError::Conflict(format!(
                "the item is `{}`; only a `ready` item can be assigned",
                item.status
            )));
        }
        // validate the delegation through iam introspection: active,
        // agent_id == assignee, delegator == reporter — fail closed
        self.validate_delegation(request, item.reporter_id, reader_token)
            .await?;
        let seq = item.assignment_seq + 1;
        let job_id = ids::job_id(id, seq);
        let execution_id = job_id;
        let updated = sqlx::query_file!(
            "queries/item_assign.sql",
            id,
            request.assignee_id,
            request.delegation_id,
            seq,
            job_id,
            execution_id,
            "ready"
        )
        .execute(self.store.pool())
        .await
        .map_err(internal)?
        .rows_affected();
        if updated == 0 {
            return Err(OpError::Conflict(
                "the item was assigned concurrently; retry to replay".to_string(),
            ));
        }
        self.record_activity(
            id,
            "assigned",
            Some(actor),
            json!({ "assignee_id": request.assignee_id, "delegation_id": request.delegation_id, "assignment_seq": seq, "job_id": job_id }),
        )
        .await?;
        // publish the refinement start (the workflows journal dedups the envelope)
        self.start
            .start_workflow(
                self.story_workflow.clone(),
                execution_id,
                job_id,
                ids::correlation_id(id),
                json!({
                    "work_item_id": id,
                    "title": item.title,
                    "description": item.description,
                    "acceptance_criteria": item.acceptance_criteria,
                }),
            )
            .await
            .map_err(|e| OpError::Internal(format!("the refinement start failed: {e}")))?;
        self.events
            .item_assigned(&ItemAssigned {
                work_item_id: id,
                assignee_id: request.assignee_id,
                assignment_seq: seq,
                job_id,
            })
            .await;
        self.get_item(id).await
    }

    /// Validates the assignment's delegation through iam introspection,
    /// reading with the caller's own credential (`reader_token`): iam's
    /// introspection route admits the delegator, the delegated agent or an
    /// org admin — never an arbitrary service.
    async fn validate_delegation(
        &self,
        request: &AssignItemRequest,
        reporter: Uuid,
        reader_token: &str,
    ) -> Result<(), OpError> {
        let detail = self
            .delegations
            .load(request.delegation_id, reader_token)
            .await
            .map_err(|e| OpError::Denied(format!("the delegation could not be read: {e}")))?
            .ok_or_else(|| OpError::Denied("the delegation does not exist".to_string()))?;
        if detail.revoked {
            return Err(OpError::Denied("the delegation is revoked".to_string()));
        }
        if detail.expires_at < chrono::Utc::now() {
            return Err(OpError::Denied("the delegation is expired".to_string()));
        }
        if detail.agent_id != request.assignee_id {
            return Err(OpError::Denied(
                "the delegation's agent is not the assignee".to_string(),
            ));
        }
        if detail.delegator_id != reporter {
            return Err(OpError::Denied(
                "the delegation's delegator is not the reporter".to_string(),
            ));
        }
        Ok(())
    }

    /// Decides a proposal (ADR-0026 §1, amending ADR-0025 §7): at
    /// `in_review`, approve starts the implementation (commits the item
    /// transaction — status, seq, ids, the attempt row carrying the
    /// canonical start input — first, then publishes the implementation
    /// start) and reject returns to `ready`; at `pr_review`, approve marks
    /// the Story `done` and reject — with the required review comment —
    /// starts a new implementation attempt. The guard has already
    /// established the caller is the reporter owner or org-admin; the
    /// human-only rule (ADR-0025 §7) is enforced here, on the verified
    /// principal both faces thread through — a machine (org admin or not)
    /// and a delegated agent are refused, and the refusal is audited.
    ///
    /// # Errors
    ///
    /// Not found, a non-human or delegated caller (denied + audited), a
    /// missing `target_repo` or retry comment (422), a conflicting
    /// decision (409), a start failure, or a store failure.
    pub async fn decide_item(
        &self,
        id: Uuid,
        request: &DecideRequest,
        actor: Uuid,
        kind: aioverload_iam::principal::PrincipalKind,
        on_behalf_of: bool,
    ) -> Result<WorkItem, OpError> {
        if !human_decision_allowed(
            kind == aioverload_iam::principal::PrincipalKind::Human,
            on_behalf_of,
        ) {
            let reason = "the decision requires a human caller acting for themselves; a machine, an agent or a delegated caller cannot decide";
            let event = aioverload_iam::audit::AuditEvent::new(
                aioverload_iam::audit::AuditKind::Deny,
                "workitems-service",
            )
            .for_principal(actor)
            .with_action("workitems.items.decide")
            .with_resource(format!("WorkItem::{id}"))
            .with_reason(reason)
            .with_context("on_behalf_of", on_behalf_of.to_string());
            if let Err(error) = self.audit.audit(&event).await {
                return Err(OpError::Internal(format!(
                    "the human-only denial could not be audited: {error}"
                )));
            }
            return Err(OpError::Denied(reason.to_string()));
        }
        let item = self.get_item(id).await?;
        if item.type_name != "story" {
            return Err(OpError::Conflict(format!(
                "a decision requires a `story`; the item is a `{}`",
                item.type_name
            )));
        }
        match (item.status.as_str(), request.approved) {
            // the human approves the proposal: the implementation starts
            ("in_review", true) => {
                self.start_implementation_attempt(&item, actor, request, "")
                    .await
            }
            // the proposal is rejected: back to ready, as today
            ("in_review", false) => self.record_verdict(&item, actor, request, "ready").await,
            // the human attests the PR was merged or accepted: done
            ("pr_review", true) => self.record_verdict(&item, actor, request, "done").await,
            // the PR is sent back with review feedback: a new attempt
            ("pr_review", false) => {
                let feedback = request.comment.trim();
                if feedback.is_empty() {
                    return Err(OpError::BadRequest(
                        "a rejection at `pr_review` requires the review comment — it is the feedback the new implementation attempt starts from (a rejection without feedback is a rejection: use `ready`)"
                            .to_string(),
                    ));
                }
                self.start_implementation_attempt(&item, actor, request, feedback)
                    .await
            }
            (status, _) => Err(OpError::Conflict(format!(
                "the item is `{status}`; a decision requires `in_review` or `pr_review`"
            ))),
        }
    }

    /// Records a terminal verdict (`in_review → ready`, `pr_review → done`)
    /// atomically, with the activity row and the status event.
    async fn record_verdict(
        &self,
        item: &WorkItem,
        actor: Uuid,
        request: &DecideRequest,
        to: &str,
    ) -> Result<WorkItem, OpError> {
        let updated = sqlx::query_file!(
            "queries/item_transition.sql",
            item.id,
            to,
            item.status.clone()
        )
        .execute(self.store.pool())
        .await
        .map_err(internal)?
        .rows_affected();
        if updated == 0 {
            return Err(OpError::Conflict(
                "the item changed concurrently; retry".to_string(),
            ));
        }
        self.record_activity(
            item.id,
            "decided",
            Some(actor),
            json!({ "approved": request.approved, "comment": request.comment, "from": item.status, "to": to }),
        )
        .await?;
        self.events
            .item_status_changed(&ItemStatusChanged {
                work_item_id: item.id,
                from: item.status.clone(),
                to: to.to_string(),
            })
            .await;
        self.get_item(item.id).await
    }

    /// Starts one implementation attempt (ADR-0026 §1): validates the
    /// `target_repo`, commits the item transaction (status `implementing`,
    /// `implementation_seq + 1`, the derived ids, and the attempt row
    /// carrying the canonical start input) first, then publishes the
    /// implementation start. A crash between the commit and the publish is
    /// healed by the reconciler re-driving the start with the recorded ids,
    /// the same envelope and the attempt row's persisted input — a re-drive
    /// that only ever fires when workflows holds no execution, so an
    /// existing execution's input-hash check is never in play.
    async fn start_implementation_attempt(
        &self,
        item: &WorkItem,
        actor: Uuid,
        request: &DecideRequest,
        review_feedback: &str,
    ) -> Result<WorkItem, OpError> {
        let Some(target_repo) = item.target_repo.clone() else {
            return Err(OpError::BadRequest(
                "the story carries no `target_repo`: set the repository catalog key before approving an implementation"
                    .to_string(),
            ));
        };
        let seq = item.implementation_seq + 1;
        let execution_id = ids::implementation_job_id(item.id, seq);
        let job_id = execution_id;
        let effect_id = ids::step_execution_id(execution_id, ids::RECORD_IMPLEMENTATION_STEP);
        // the canonical start input — the exact value the start command
        // carries, persisted verbatim in the attempt row
        let proposals = self.store.proposals(item.id).await.map_err(internal)?;
        let proposal_body = proposals.last().map(|p| p.body.clone()).unwrap_or_default();
        let input = json!({
            "work_item_id": item.id,
            "title": item.title,
            "description": item.description,
            "acceptance_criteria": item.acceptance_criteria,
            "proposal_body": proposal_body,
            "review_feedback": review_feedback,
            "target_repo": target_repo,
        });
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let updated = sqlx::query_file!(
            "queries/item_start_implementation.sql",
            item.id,
            seq,
            job_id,
            execution_id,
            item.status.clone()
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        if updated == 0 {
            return Err(OpError::Conflict(
                "the item changed concurrently; retry".to_string(),
            ));
        }
        sqlx::query_file!(
            "queries/attempt_insert.sql",
            Uuid::now_v7(),
            item.id,
            effect_id,
            execution_id,
            input
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        sqlx::query_file!(
            "queries/activity_insert.sql",
            item.id,
            "decided",
            Some(actor),
            json!({ "approved": request.approved, "comment": request.comment, "from": item.status, "to": "implementing", "implementation_seq": seq, "implementation_job_id": job_id })
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        // publish the implementation start (the workflows journal dedups
        // the envelope); a failure leaves the committed state to the
        // reconciler's re-drive
        self.start
            .start_workflow(
                self.implementation_workflow.clone(),
                execution_id,
                job_id,
                ids::correlation_id(item.id),
                input,
            )
            .await
            .map_err(|e| OpError::Internal(format!("the implementation start failed: {e}")))?;
        self.events
            .item_status_changed(&ItemStatusChanged {
                work_item_id: item.id,
                from: item.status.clone(),
                to: "implementing".to_string(),
            })
            .await;
        self.get_item(item.id).await
    }

    /// A manual status transition (the service-internal transitions are not
    /// reachable here). A transition to `cancelled` on a Story with a live
    /// execution (the analysis one at `in_progress`, the implementation one
    /// at `implementing`) commits the status, then drives the workflows
    /// cancel inline (ADR-0026 §7): the deterministic envelope, bounded 5 s,
    /// a fresh service proof. A publish failure or an Err reply leaves the
    /// status committed — the reconciler's cancelled sweep carries the same
    /// discipline.
    ///
    /// # Errors
    ///
    /// Not found, an illegal transition, or a store failure.
    pub async fn transition_item(
        &self,
        id: Uuid,
        request: &TransitionRequest,
        actor: Uuid,
    ) -> Result<WorkItem, OpError> {
        let item = self.get_item(id).await?;
        if !status::manual_transition_allowed(&item.type_name, &item.status, &request.to) {
            return Err(OpError::Conflict(format!(
                "the transition `{}` → `{}` is not allowed for a `{}`",
                item.status, request.to, item.type_name
            )));
        }
        let updated = sqlx::query_file!(
            "queries/item_transition.sql",
            id,
            request.to.clone(),
            item.status.clone()
        )
        .execute(self.store.pool())
        .await
        .map_err(internal)?
        .rows_affected();
        if updated == 0 {
            return Err(OpError::Conflict(
                "the item changed concurrently; retry".to_string(),
            ));
        }
        self.record_activity(
            id,
            "status_changed",
            Some(actor),
            json!({ "from": item.status, "to": request.to }),
        )
        .await?;
        self.events
            .item_status_changed(&ItemStatusChanged {
                work_item_id: id,
                from: item.status.clone(),
                to: request.to.clone(),
            })
            .await;
        // the cancel chain (ADR-0026 §7): the status is committed; the
        // cancel drives inline, best-effort — the sweep carries any failure
        if request.to == "cancelled" {
            let live = match item.status.as_str() {
                "in_progress" => item.analysis_execution_id,
                "implementing" => item.implementation_execution_id,
                _ => None,
            };
            if let Some(execution_id) = live
                && let Err(error) = self.drive_cancel(id, execution_id).await
            {
                aioverload_shared::tracing::warn!(error = %error, %id, %execution_id, "the inline cancel drive failed; the cancelled sweep carries it");
            }
        }
        self.get_item(id).await
    }

    /// Drives one workflows cancel (ADR-0026 §7), shared by the inline
    /// transition and the reconciler's cancelled sweep. The envelope
    /// discipline: the deterministic `v5(execution_id, cancel)` envelope
    /// covers the first attempt, every transport-level retry and recorded-Ok
    /// replays; a cancel that was executed but answered Err is Final in the
    /// workflows journal, so once a `cancel_failed` row marks it, the drive
    /// uses a fresh v7 envelope (the cancel is idempotent by execution id).
    ///
    /// # Errors
    ///
    /// A store failure; the cancel outcomes themselves are values.
    pub async fn drive_cancel(
        &self,
        work_item_id: Uuid,
        execution_id: Uuid,
    ) -> Result<CancelProgress, OpError> {
        let answered_err = self
            .store
            .cancel_failed(work_item_id)
            .await
            .map_err(internal)?;
        let envelope_id = cancel_drive_envelope(answered_err, execution_id);
        match self
            .start
            .cancel_execution(execution_id, envelope_id, ids::correlation_id(work_item_id))
            .await
        {
            Ok(()) => Ok(CancelProgress::Settled),
            Err(crate::start::CancelError::Refused(error)) => {
                // the Err is Final in the workflows journal: mark the chain
                // (atomic first-writer-wins) so the next drive uses a fresh
                // envelope. Only the FIRST Err of the chain writes the one
                // `cancel_failed` activity — later Errs of the chain only
                // trace, the retries keep driving
                let mut tx = self.store.pool().begin().await.map_err(internal)?;
                let marked = sqlx::query_file!("queries/item_mark_cancel_failed.sql", work_item_id)
                    .execute(&mut *tx)
                    .await
                    .map_err(internal)?
                    .rows_affected();
                if marked == 1 {
                    sqlx::query_file!(
                        "queries/activity_insert.sql",
                        work_item_id,
                        "cancel_failed",
                        None::<Uuid>,
                        json!({ "execution_id": execution_id, "error": error })
                    )
                    .execute(&mut *tx)
                    .await
                    .map_err(internal)?;
                }
                tx.commit().await.map_err(internal)?;
                if marked == 0 {
                    aioverload_shared::tracing::warn!(%work_item_id, %execution_id, %error, "the cancel was refused again; the chain's cancel_failed row already stands, the next drive uses a fresh envelope");
                }
                Ok(CancelProgress::Refused)
            }
            Err(crate::start::CancelError::Transport(error)) => {
                aioverload_shared::tracing::warn!(error = %error, %work_item_id, %execution_id, "the cancel outcome is unknown; the sweep re-publishes the deterministic envelope");
                Ok(CancelProgress::Pending)
            }
        }
    }

    /// Settles a cancelled Story's cancel chain (ADR-0026 §7 review
    /// follow-up): every recorded execution read authoritatively terminal,
    /// or its cancel answered Ok — terminal per the contract. Atomic
    /// first-writer-wins: only the winner writes the one `cancel_settled`
    /// activity, in the same transaction — concurrent reconciliations never
    /// duplicate it. Never called on a transport-unknown or Err'd drive.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn settle_cancel(&self, id: Uuid, execution_ids: &[Uuid]) -> Result<(), OpError> {
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let settled = sqlx::query_file!("queries/item_settle_cancel.sql", id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?
            .rows_affected();
        if settled == 1 {
            sqlx::query_file!(
                "queries/activity_insert.sql",
                id,
                "cancel_settled",
                None::<Uuid>,
                json!({ "executions": execution_ids })
            )
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok(())
    }

    /// The record-proposal effect (ADR-0025 §6): insert the proposal (dedup
    /// by effect id), transition `in_progress → in_review`, write the
    /// activity row — in one transaction. A redelivery replays the journal.
    ///
    /// # Errors
    ///
    /// Not found, a state conflict, or a store failure.
    pub async fn record_proposal(
        &self,
        effect_id: Uuid,
        params: &RecordProposalParams,
    ) -> Result<Proposal, OpError> {
        let item = self.get_item(params.work_item_id).await?;
        let proposal_id = Uuid::now_v7();
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        // insert the proposal, deduplicated by (work_item_id, effect_id)
        let inserted = sqlx::query_file!(
            "queries/proposal_insert.sql",
            proposal_id,
            params.work_item_id,
            effect_id,
            params.run_id,
            params.summary,
            params.body
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        if inserted == 0 {
            // a redelivery: the proposal already exists; replay it
            tx.commit().await.map_err(internal)?;
            let proposals = self
                .store
                .proposals(params.work_item_id)
                .await
                .map_err(internal)?;
            return proposals
                .into_iter()
                .find(|p| p.effect_id == effect_id)
                .ok_or_else(|| {
                    OpError::Internal("the deduplicated proposal is missing".to_string())
                });
        }
        // transition in_progress → in_review (service-internal, atomic)
        if item.status == "in_progress" {
            sqlx::query_file!(
                "queries/item_transition.sql",
                params.work_item_id,
                "in_review",
                "in_progress"
            )
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }
        sqlx::query_file!(
            "queries/activity_insert.sql",
            params.work_item_id,
            "proposal_recorded",
            None::<Uuid>,
            json!({ "effect_id": effect_id, "run_id": params.run_id })
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        self.events
            .proposal_recorded(&ProposalRecorded {
                work_item_id: params.work_item_id,
                proposal_id,
                effect_id,
            })
            .await;
        let proposals = self
            .store
            .proposals(params.work_item_id)
            .await
            .map_err(internal)?;
        proposals
            .into_iter()
            .find(|p| p.effect_id == effect_id)
            .ok_or_else(|| OpError::Internal("the recorded proposal is missing".to_string()))
    }

    /// Reconciles a terminal execution (the reconciler, ADR-0025 §5): a
    /// Failed/TimedOut/Cancelled execution moves the item back to `ready`
    /// with an error activity row.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn reconcile_terminal(
        &self,
        id: Uuid,
        execution_status: &str,
    ) -> Result<(), OpError> {
        let updated = sqlx::query_file!("queries/item_clear_assignment.sql", id)
            .execute(self.store.pool())
            .await
            .map_err(internal)?
            .rows_affected();
        if updated == 1 {
            self.record_activity(
                id,
                "analysis_failed",
                None,
                json!({ "execution_status": execution_status }),
            )
            .await?;
            self.events
                .item_status_changed(&ItemStatusChanged {
                    work_item_id: id,
                    from: "in_progress".to_string(),
                    to: "ready".to_string(),
                })
                .await;
        }
        Ok(())
    }

    /// The record-implementation effect (ADR-0026 §6): completes the
    /// attempt row the decide inserted — first-writer-wins on
    /// `run_id IS NULL` — transitions `implementing → pr_review` (guarded;
    /// a concurrently cancelled Story keeps its status, the attempt is
    /// still completed) and writes the activity row, in one transaction.
    /// A redelivery reads the completed row and replays it.
    ///
    /// # Errors
    ///
    /// Unknown attempt (a contract violation — the decide inserts the row
    /// before any start), or a store failure.
    pub async fn record_implementation(
        &self,
        effect_id: Uuid,
        params: &RecordImplementationParams,
    ) -> Result<ImplementationAttempt, OpError> {
        // the attempt must exist — the decide inserts it before any start,
        // so an unknown effect is a contract violation; its execution id
        // guards the transition's currency below
        let Some(known) = self
            .store
            .attempt(params.work_item_id, effect_id)
            .await
            .map_err(internal)?
        else {
            return Err(OpError::NotFound(format!(
                "no implementation attempt of `{}` carries the effect `{effect_id}`",
                params.work_item_id
            )));
        };
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let completed = sqlx::query_file!(
            "queries/attempt_complete.sql",
            params.work_item_id,
            effect_id,
            params.run_id,
            params.provider,
            params.url,
            params.pr_ref,
            params.base_sha,
            params.branch
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        if completed == 0 {
            // a redelivery replays the completed row — re-read after the
            // lost update so a concurrent winner's commit is visible
            let existing = self
                .store
                .attempt(params.work_item_id, effect_id)
                .await
                .map_err(internal)?;
            return match existing {
                Some(attempt) if attempt.run_id.is_some() => Ok(attempt),
                Some(_) => Err(OpError::Conflict(
                    "the attempt completion lost a concurrent race; retry".to_string(),
                )),
                None => Err(OpError::NotFound(format!(
                    "no implementation attempt of `{}` carries the effect `{effect_id}`",
                    params.work_item_id
                ))),
            };
        }
        // the service-internal transition, guarded on the state AND the
        // currency: a Story cancelled concurrently keeps its status, and a
        // late effect on an old attempt never moves the Story — the attempt
        // row is still completed honestly
        let transitioned = sqlx::query_file!(
            "queries/item_complete_implementation.sql",
            params.work_item_id,
            known.execution_id
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        sqlx::query_file!(
            "queries/activity_insert.sql",
            params.work_item_id,
            "implementation_recorded",
            None::<Uuid>,
            json!({ "effect_id": effect_id, "run_id": params.run_id, "pr_provider": params.provider, "pr_url": params.url, "pr_ref": params.pr_ref, "base_sha": params.base_sha, "branch": params.branch, "to_pr_review": transitioned == 1 })
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        if transitioned == 1 {
            self.events
                .item_status_changed(&ItemStatusChanged {
                    work_item_id: params.work_item_id,
                    from: "implementing".to_string(),
                    to: "pr_review".to_string(),
                })
                .await;
        }
        let attempt = self
            .store
            .attempt(params.work_item_id, effect_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::Internal("the completed attempt is missing".to_string()))?;
        self.events
            .implementation_recorded(&crate::contracts::ImplementationRecorded {
                work_item_id: attempt.work_item_id,
                attempt_id: attempt.id,
                effect_id,
                run_id: params.run_id,
                pr_provider: params.provider.clone(),
                pr_url: params.url.clone(),
                pr_ref: params.pr_ref.clone(),
            })
            .await;
        Ok(attempt)
    }

    /// Reconciles a terminal implementation execution (the reconciler,
    /// ADR-0026 §1): a Failed/TimedOut/Cancelled execution moves the Story
    /// back to `in_review` — the approved proposal still stands, the human
    /// decides again — with an error activity row.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn reconcile_implementation_terminal(
        &self,
        id: Uuid,
        execution_status: &str,
    ) -> Result<(), OpError> {
        let updated = sqlx::query_file!("queries/item_fail_implementation.sql", id)
            .execute(self.store.pool())
            .await
            .map_err(internal)?
            .rows_affected();
        if updated == 1 {
            self.record_activity(
                id,
                "implementation_failed",
                None,
                json!({ "execution_status": execution_status }),
            )
            .await?;
            self.events
                .item_status_changed(&ItemStatusChanged {
                    work_item_id: id,
                    from: "implementing".to_string(),
                    to: "in_review".to_string(),
                })
                .await;
        }
        Ok(())
    }

    /// Appends one activity row.
    async fn record_activity(
        &self,
        id: Uuid,
        kind: &str,
        actor: Option<Uuid>,
        detail: Value,
    ) -> Result<(), OpError> {
        sqlx::query_file!("queries/activity_insert.sql", id, kind, actor, detail)
            .execute(self.store.pool())
            .await
            .map_err(internal)?;
        Ok(())
    }
}

/// The activity list of an item, for the faces.
impl Ops {
    /// The proposals, activity and implementation attempts of an item.
    ///
    /// # Errors
    ///
    /// Not found or a store failure.
    pub async fn item_detail(
        &self,
        id: Uuid,
    ) -> Result<
        (
            WorkItem,
            Vec<Proposal>,
            Vec<Activity>,
            Vec<ImplementationAttempt>,
        ),
        OpError,
    > {
        let item = self.get_item(id).await?;
        let proposals = self.store.proposals(id).await.map_err(internal)?;
        let activity = self.store.activity(id).await.map_err(internal)?;
        let attempts = self.store.attempts(id).await.map_err(internal)?;
        Ok((item, proposals, activity, attempts))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The envelope discipline of ADR-0026 §7: deterministic while the
    /// chain never executed-but-Err'd, fresh on every drive after — the
    /// retries of an Err'd chain always ride new envelopes.
    #[test]
    fn the_cancel_drive_envelope_is_deterministic_until_an_err_marks_the_chain() {
        let execution = Uuid::now_v7();
        assert_eq!(
            cancel_drive_envelope(false, execution),
            crate::ids::cancel_envelope_id(execution),
            "an unmarked chain drives the deterministic envelope"
        );
        let first = cancel_drive_envelope(true, execution);
        let second = cancel_drive_envelope(true, execution);
        assert_ne!(
            first, second,
            "a marked chain drives a fresh envelope every time"
        );
        assert_ne!(
            first,
            crate::ids::cancel_envelope_id(execution),
            "never the journaled-Final deterministic envelope again"
        );
    }

    #[test]
    fn the_human_only_rule() {
        assert!(human_decision_allowed(true, false));
        assert!(!human_decision_allowed(false, false));
        assert!(!human_decision_allowed(true, true));
        assert!(!human_decision_allowed(false, true));
    }

    #[test]
    fn the_repository_key_rule_mirrors_the_connector() {
        // a slug in the connector catalog's key space
        assert!(validate_repository_key("platform").is_ok());
        assert!(validate_repository_key("a-b_c.1").is_ok());
        // the connector's own rejections (config.rs): empty or
        // whitespace-only, slash-bearing, whitespace-bearing
        for key in ["", " ", "\t", "platform/mono", "the key", "a\nb"] {
            let error = validate_repository_key(key).expect_err(&format!("`{key}` passed"));
            assert!(
                error.contains("must be a non-empty slug without `/` or whitespace"),
                "the rejection of `{key}` names the rule: {error}"
            );
        }
    }
}
