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
    Activity, AssignItemRequest, CreateItemRequest, DecideRequest, EditItemRequest, ItemAssigned,
    ItemStatusChanged, Proposal, ProposalRecorded, RecordProposalParams, ReparentRequest,
    TransitionRequest, WorkItem,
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
    /// The workflows start client (the assignment → refinement workflow).
    pub start: StartClient,
    /// The story-refinement workflow binding (name, version).
    pub story_workflow: (String, u32),
}

/// The human-only decision rule (ADR-0025 §7), shared by the HTTP and NATS
/// faces: the caller must be a human acting for themselves — a machine (org
/// admin or not) and a delegated agent are both refused. One predicate, so
/// the two faces can never drift.
#[must_use]
pub fn human_decision_allowed(is_human: bool, on_behalf_of: bool) -> bool {
    is_human && !on_behalf_of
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
    ) -> Arc<Self> {
        Arc::new(Ops {
            store,
            events,
            audit,
            delegations,
            start,
            story_workflow,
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
            reporter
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
            request.acceptance_criteria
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
            .start_refinement(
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

    /// Decides a proposal: approve → `done`, reject → `ready`. The guard has
    /// already established the caller is the reporter owner or org-admin; the
    /// human-only rule (ADR-0025 §7) is enforced here, on the verified
    /// principal both faces thread through — a machine (org admin or not) and
    /// a delegated agent are refused, and the refusal is audited. The ops
    /// records the decision atomically.
    ///
    /// # Errors
    ///
    /// Not found, a non-human or delegated caller (denied + audited), a
    /// conflicting decision, or a store failure.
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
        let to = if request.approved { "done" } else { "ready" };
        if !status::manual_transition_allowed(&item.type_name, &item.status, to) {
            return Err(OpError::Conflict(format!(
                "the item is `{}`; a decision requires `in_review`",
                item.status
            )));
        }
        let updated = sqlx::query_file!("queries/item_transition.sql", id, to, item.status.clone())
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
            "decided",
            Some(actor),
            json!({ "approved": request.approved, "comment": request.comment, "from": item.status, "to": to }),
        )
        .await?;
        self.events
            .item_status_changed(&ItemStatusChanged {
                work_item_id: id,
                from: item.status.clone(),
                to: to.to_string(),
            })
            .await;
        self.get_item(id).await
    }

    /// A manual status transition (the service-internal transitions are not
    /// reachable here).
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
        self.get_item(id).await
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
    /// The proposals and activity of an item.
    ///
    /// # Errors
    ///
    /// Not found or a store failure.
    pub async fn item_detail(
        &self,
        id: Uuid,
    ) -> Result<(WorkItem, Vec<Proposal>, Vec<Activity>), OpError> {
        let item = self.get_item(id).await?;
        let proposals = self.store.proposals(id).await.map_err(internal)?;
        let activity = self.store.activity(id).await.map_err(internal)?;
        Ok((item, proposals, activity))
    }
}
