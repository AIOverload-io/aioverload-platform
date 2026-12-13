//! The operation layer both faces share (ADR-0013, ADR-0025): one
//! implementation of create/get/edit/reparent/assign/decide/transition and
//! the record-proposal effect, called by the HTTP handlers and the NATS
//! command handler alike — the faces can never drift apart. Every state
//! change and its activity row land in one transaction; transitions are
//! atomic first-writer-wins. Since ADR-0029 §8 the Project operations ride
//! the same layer (create/get/list/items, the first-writer-wins edit with
//! the org-admin-only owner transfer, the archive/restore machine,
//! membership and repository references — every add idempotent, every
//! effect evented).

use std::sync::Arc;

use serde_json::{Value, json};
use uuid::Uuid;

use crate::contracts::{
    Activity, AddProjectMemberRequest, AddProjectRepositoryRequest, AssignItemRequest,
    CreateItemRequest, CreateProjectRequest, DecideRequest, EditItemRequest, EditProjectRequest,
    ExternalWorkItemEvent, ExternalWorkItemUpsert, ImplementationAttempt, ItemAssigned,
    ItemStatusChanged, Project, ProjectCreated, ProjectMember, ProjectMemberAdded,
    ProjectMemberRemoved, ProjectRepository, ProjectRepositoryRegistered, ProjectRepositoryRemoved,
    ProjectStatusChanged, Proposal, ProposalRecorded, RecordImplementationParams,
    RecordProposalParams, RemoveProjectMemberRequest, RemoveProjectRepositoryRequest,
    ReparentRequest, TransitionRequest, WorkItem,
};
use crate::events::Events;
use crate::guard::IamDelegationSource;
use crate::ids;
use crate::start::FlowCommandPort;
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

/// A same-id insert race (the TOCTOU between the existence read and the
/// insert): the row stands under the id, which is retry-safe — the caller
/// replays the command and gets the standing row or the content conflict
/// — so the primary-key violation answers a conflict (409), never an
/// internal failure (500). The M3 project NIT and the M4-noted item twin
/// share this one shape.
fn duplicate_id_conflict(error: sqlx::Error, kind: &str, id: Uuid) -> OpError {
    if error
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation())
    {
        OpError::Conflict(format!(
            "the {kind} `{id}` already stands under a taken id; a concurrent create won it — replay the command for the idempotent answer"
        ))
    } else {
        internal(error)
    }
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
    /// The app-wired Flow start/cancel port (the assignment → refinement
    /// workflow, the decide → implementation workflow, the cancel chain).
    pub start: Arc<dyn FlowCommandPort>,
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

/// The human-only project-create rule (ADR-0029 §4: "agents never
/// self-organize"), the same shape as the decision rule and shared by the
/// HTTP and NATS faces the same way: the caller must be a human acting for
/// themselves — a machine (org admin or not) and a delegated agent are both
/// refused, and every refusal is audited. Like the decision rule this is
/// an ops predicate beside the Cedar signed-in contract, NOT a Cedar arm
/// (the B1 precedent: the to-be-created resource has no resolvable id, so
/// no attribute arm could fire anyway).
#[must_use]
pub fn human_project_create_allowed(is_human: bool, on_behalf_of: bool) -> bool {
    is_human && !on_behalf_of
}

/// The machine-only import rule (ADR-0035 §3), the exact mirror of the
/// human-only rules: the external import is a machine command — the
/// verified principal must be a machine acting for itself (no delegation),
/// so a human, an agent or a delegated caller is refused and audited even
/// if a transport ACL erred. An ops predicate beside the Cedar signed-in
/// contract, never a role arm: proofs carry no roles, so a Cedar arm
/// could not fire on the messaging face (the ADR's honest limitation).
#[must_use]
pub fn machine_import_allowed(is_machine: bool, on_behalf_of: bool) -> bool {
    is_machine && !on_behalf_of
}

/// The import payload's runtime bounds (ADR-0035 §3 — the committed schema
/// documents them, this enforces them): the provider and the repository
/// key are slugs in the connector catalog's key space, the external
/// identity fields are non-empty and bounded, the URL is an http(s)
/// display URL, the title is non-empty, the description and the labels
/// are bounded. A violation is a deterministic BadRequest.
///
/// # Errors
///
/// Returns the first bound the payload violates.
pub fn validate_import_upsert(upsert: &ExternalWorkItemUpsert) -> Result<(), OpError> {
    validate_repository_key(&upsert.provider)
        .map_err(|e| OpError::BadRequest(format!("the provider is not a valid slug: {e}")))?;
    validate_repository_key(&upsert.repository_key).map_err(OpError::BadRequest)?;
    // the committed schema's 255-char maximum on both slugs (the runtime
    // check matches it exactly — the slug rule alone carries no length)
    if upsert.provider.chars().count() > 255 {
        return Err(OpError::BadRequest(
            "the provider must be at most 255 characters".to_string(),
        ));
    }
    if upsert.repository_key.chars().count() > 255 {
        return Err(OpError::BadRequest(
            "the repository_key must be at most 255 characters".to_string(),
        ));
    }
    if upsert.external_id.trim().is_empty() || upsert.external_id.chars().count() > 255 {
        return Err(OpError::BadRequest(
            "the external_id must be 1–255 characters".to_string(),
        ));
    }
    if upsert.external_number.trim().is_empty() || upsert.external_number.chars().count() > 64 {
        return Err(OpError::BadRequest(
            "the external_number must be 1–64 characters".to_string(),
        ));
    }
    if upsert.url.trim().is_empty()
        || upsert.url.chars().count() > 2048
        || !(upsert.url.starts_with("https://") || upsert.url.starts_with("http://"))
    {
        return Err(OpError::BadRequest(
            "the url must be an http(s) display URL of at most 2048 characters".to_string(),
        ));
    }
    if upsert.title.trim().is_empty() || upsert.title.chars().count() > 500 {
        return Err(OpError::BadRequest(
            "the title must be 1–500 characters".to_string(),
        ));
    }
    if upsert.description.chars().count() > 65536 {
        return Err(OpError::BadRequest(
            "the description must be at most 65536 characters".to_string(),
        ));
    }
    if upsert.labels.len() > 50
        || upsert
            .labels
            .iter()
            .any(|label| label.trim().is_empty() || label.chars().count() > 100)
    {
        return Err(OpError::BadRequest(
            "the labels must be at most 50 entries of 1–100 characters each".to_string(),
        ));
    }
    Ok(())
}

/// The activity kind of one external delivery (ADR-0035 §5/§6): the
/// provider event names the machine's external activity — `external_`
/// prefixed so the imported facts never blur with the internal `edited`
/// and friends.
#[must_use]
pub fn import_activity_kind(event: &ExternalWorkItemEvent) -> &'static str {
    match event {
        ExternalWorkItemEvent::Opened => "external_imported",
        ExternalWorkItemEvent::Edited => "external_edited",
        ExternalWorkItemEvent::Closed => "external_closed",
        ExternalWorkItemEvent::Reopened => "external_reopened",
    }
}

/// The project-membership rule of item create and legacy filing (ADR-0029
/// §4 matrix, M4): the caller must be the project's owner, one of its
/// members or an org-admin. One pure predicate beside the Cedar signed-in
/// contract, shared by the HTTP and NATS faces exactly like the human-only
/// rules above — the B1 precedent: a to-be-created item has no resolvable
/// id, so no attribute arm could fire (item create keeps its
/// `who { roles: [], owner: false }` contract — the members arm the other
/// item routes carry since the R0 amendment cannot apply to a collection
/// route). The owner is NOT duplicated among the members (§2).
/// The `admin` flag is narrowed from the guard-verified roles on the HTTP
/// face and honestly false on the NATS face (proofs never carry roles) —
/// the `edit_project` precedent.
#[must_use]
pub fn project_member_allowed(owner_id: Uuid, members: &[Uuid], caller: Uuid, admin: bool) -> bool {
    admin || owner_id == caller || members.contains(&caller)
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
        start: Arc<dyn FlowCommandPort>,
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
    /// transaction). Since ADR-0029 §5 (M4) the create is a project
    /// operation: `project_id` is required (422 when absent, unknown or
    /// archived), the caller must be the project's owner, a member or an
    /// org-admin (the `project_member_allowed` predicate, audited denial),
    /// and the hierarchy stays inside one project — a parent, when any,
    /// must be filed under the very same project (422 otherwise, unfiled
    /// legacy parents included: a new item never creates a mixed edge).
    ///
    /// # Errors
    ///
    /// An absent, unknown or archived project (422), a non-member caller
    /// (denied + audited), unknown type, a hierarchy violation, a
    /// same-id create (conflict — the id is the identity, the standing
    /// item is untouched), or a store failure.
    pub async fn create_item(
        &self,
        request: &CreateItemRequest,
        reporter: Uuid,
        admin: bool,
    ) -> Result<WorkItem, OpError> {
        let Some(project_id) = request.project_id else {
            return Err(OpError::BadRequest(
                "the create requires a `project_id`: an item is filed under exactly one project (ADR-0029 §5)"
                    .to_string(),
            ));
        };
        let project = self.require_live_project(project_id).await?;
        self.require_project_member(
            "workitems.items.create",
            &format!("Project::{project_id}"),
            project_id,
            project.owner_id,
            reporter,
            admin,
        )
        .await?;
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
                if parent.project_id != Some(project_id) {
                    return Err(OpError::BadRequest(format!(
                        "the hierarchy stays inside one project (ADR-0029 §2): the parent `{parent_id}` is not filed under the project `{project_id}`"
                    )));
                }
                Some(parent.type_name)
            }
            None => None,
        };
        types::validate_placement(&catalog, &request.type_name, parent_type.as_deref(), false)
            .map_err(|e| OpError::BadRequest(e.to_string()))?;
        let id = request.id.unwrap_or_else(Uuid::now_v7);
        let initial = status::initial_status(&request.type_name);
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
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
            // the filing column (ADR-0029 §11) — required since M4, the
            // gate above proved it stands and is live
            request.project_id
        )
        .execute(&mut *tx)
        .await
        // a same-id create has no existence read in front of it (the id
        // is the identity): the primary key IS the gate — the M4-noted
        // twin of the project NIT, retry-safe, answered as a conflict
        .map_err(|e| duplicate_id_conflict(e, "work item", id))?;
        Self::record_activity_in(
            &mut tx,
            id,
            "created",
            Some(reporter),
            json!({ "type": request.type_name, "title": request.title }),
        )
        .await?;
        self.events
            .item_created_in(
                &mut tx,
                &crate::contracts::ItemCreated {
                    work_item_id: id,
                    type_name: request.type_name.clone(),
                    reporter_id: reporter,
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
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

    /// Edits an item's mutable fields. Since ADR-0029 §5 (M4) the edit may
    /// also file a legacy unfiled item exactly once (`project_id` NULL →
    /// set): the project must be live, the caller must pass the same
    /// membership predicate as the create (audited denial), and no edge of
    /// the item may end up provably cross-project — a parent or a child
    /// filed under a different project refuses (422), unfiled relatives
    /// stay transition-tolerant (the §11 backfill files the epic first,
    /// then its stories). An already-filed item never moves:
    /// cross-project moves are a v1 non-goal (422); re-filing the same
    /// project is the idempotent no-op.
    ///
    /// # Errors
    ///
    /// Not found, an unknown/archived project or a provably cross-project
    /// edge (422), a non-member filing caller (denied + audited), or a
    /// store failure.
    pub async fn edit_item(
        &self,
        id: Uuid,
        request: &EditItemRequest,
        actor: Uuid,
        admin: bool,
    ) -> Result<WorkItem, OpError> {
        let item = self.get_item(id).await?;
        match (item.project_id, request.project_id) {
            // an already-filed item never moves (v1 non-goal)
            (Some(filed), Some(requested)) if filed != requested => {
                return Err(OpError::BadRequest(format!(
                    "the item is filed under the project `{filed}`; cross-project moves are a v1 non-goal (ADR-0029 §5)"
                )));
            }
            // the one-time filing of a legacy unfiled item
            (None, Some(project_id)) => {
                let project = self.require_live_project(project_id).await?;
                self.require_project_member(
                    "workitems.items.edit",
                    &format!("Project::{project_id}"),
                    project_id,
                    project.owner_id,
                    actor,
                    admin,
                )
                .await?;
                // no edge may end up provably cross-project: the parent
                // above, the children below (the backfill order — epic
                // first — keeps them all unfiled or same-project)
                if let Some(parent_id) = item.parent_id
                    && let Some(parent) = self.store.item(parent_id).await.map_err(internal)?
                    && parent.project_id.is_some_and(|filed| filed != project_id)
                {
                    return Err(OpError::BadRequest(format!(
                        "the hierarchy stays inside one project (ADR-0029 §2): the parent `{parent_id}` is filed under another project"
                    )));
                }
                for child in self.store.child_projects(id).await.map_err(internal)? {
                    if child.is_some_and(|filed| filed != project_id) {
                        return Err(OpError::BadRequest(
                            "the hierarchy stays inside one project (ADR-0029 §2): a child of the item is filed under another project — file the items in the other direction (the parent first)"
                                .to_string(),
                        ));
                    }
                }
            }
            // no filing requested, or the idempotent same-project re-file
            _ => {}
        }
        sqlx::query_file!(
            "queries/item_update.sql",
            id,
            request.title,
            request.description,
            request.acceptance_criteria,
            request.target_repo,
            request.project_id
        )
        .execute(self.store.pool())
        .await
        .map_err(internal)?;
        self.record_activity(id, "edited", Some(actor), json!({ "title": request.title }))
            .await?;
        self.get_item(id).await
    }

    /// Re-parents an item (the hierarchy invariants re-validated). Since
    /// ADR-0029 §2 (M4) the re-validation includes the one-project rule:
    /// a re-parent may never create a provably cross-project edge — when
    /// both the item and the new parent are filed, they must be filed
    /// under the same project (422 otherwise). A mixed edge (one side a
    /// legacy unfiled item) stays transition-tolerant, exactly like the
    /// §11 backfill states.
    ///
    /// # Errors
    ///
    /// Not found, a hierarchy violation, a provably cross-project edge
    /// (422), or a store failure.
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
                if let (Some(item_project), Some(parent_project)) =
                    (item.project_id, parent.project_id)
                    && item_project != parent_project
                {
                    return Err(OpError::BadRequest(format!(
                        "the hierarchy stays inside one project (ADR-0029 §2): the reparent would cross from the project `{item_project}` to `{parent_project}` (cross-project moves are a v1 non-goal)"
                    )));
                }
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
    /// a new assignment creates a new Job at seq+1. Since ADR-0029 §5 (M4)
    /// an archived project refuses the assignment on its items (422, the
    /// reason in an activity row); a legacy unfiled item has no project, so
    /// no gate. Since the Project v1 members amendment (R0) the guard
    /// admits the filing project's members beside the reporter and the
    /// org-admin, and the delegation's delegator may be the reporter OR the
    /// caller — a member assigns with their own delegation (membership
    /// never substitutes for a delegation: the delegation is still
    /// validated, fail closed).
    ///
    /// The delegation introspection rides `reader_token` — the caller's own
    /// credential, which iam's owner-gated introspection route admits (the
    /// delegator reads their own delegation; the org-admin reads any). The
    /// HTTP face passes the caller's bearer; the NATS face passes the
    /// service token, whose `delegation-reader` role iam's introspection
    /// route admits (ADR-0025 amendment).
    ///
    /// # Errors
    ///
    /// Not found, an archived project (422 + activity row), a delegation
    /// validation failure (denied + audited by the caller), a conflict, or
    /// a start failure.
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
        // the archived-project work-entry gate (ADR-0029 §5, M4): the
        // refusal lands its reason in an activity row
        self.refuse_if_archived(&item, "assignment", actor).await?;
        // validate the delegation through iam introspection: active,
        // agent_id == assignee, delegator == reporter or the caller —
        // fail closed
        self.validate_delegation(request, item.reporter_id, actor, reader_token)
            .await?;
        // the analysis initiator (ADR-0035 §5): an imported item's
        // refinement is initiated by the authenticated human assigner —
        // derived server-side from the actor, never from a payload; a
        // human-reported item keeps the reporter (including an admin
        // assignment), exactly as before. Persisted in the assign write,
        // replayed verbatim by every reconciler re-drive.
        let analysis_initiator = if item.external_ref.is_some() {
            actor
        } else {
            item.reporter_id
        };
        let seq = item.assignment_seq + 1;
        let job_id = ids::job_id(id, seq);
        let execution_id = job_id;
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let updated = sqlx::query_file!(
            "queries/item_assign.sql",
            id,
            request.assignee_id,
            request.delegation_id,
            seq,
            job_id,
            execution_id,
            "ready",
            analysis_initiator
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        if updated == 0 {
            return Err(OpError::Conflict(
                "the item was assigned concurrently; retry to replay".to_string(),
            ));
        }
        Self::record_activity_in(
            &mut tx,
            id,
            "assigned",
            Some(actor),
            json!({ "assignee_id": request.assignee_id, "delegation_id": request.delegation_id, "assignment_seq": seq, "job_id": job_id }),
        )
        .await?;
        self.events
            .item_assigned_in(
                &mut tx,
                &ItemAssigned {
                    work_item_id: id,
                    assignee_id: request.assignee_id,
                    assignment_seq: seq,
                    job_id,
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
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
                analysis_initiator,
            )
            .await
            .map_err(|e| OpError::Internal(format!("the refinement start failed: {e}")))?;
        self.get_item(id).await
    }

    /// Validates the assignment's delegation through iam introspection,
    /// reading with the caller's own credential (`reader_token`): iam's
    /// introspection route admits the delegator, the delegated agent or an
    /// org admin — never an arbitrary service. The delegation's delegator
    /// must be the item's reporter OR the authenticated caller themselves
    /// (ADR-0029 §4, R0): a project member assigns with their OWN
    /// delegation, the reporter's delegation stays valid for the reporter
    /// and the org-admin (the legacy path), and a third party's delegation
    /// is refused — on the HTTP face the introspection read itself fails
    /// closed for a non-party caller, on the NATS face the delegator check
    /// refuses it. The active/agent/expiry checks are unchanged.
    async fn validate_delegation(
        &self,
        request: &AssignItemRequest,
        reporter: Uuid,
        actor: Uuid,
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
        if detail.delegator_id != reporter && detail.delegator_id != actor {
            return Err(OpError::Denied(
                "the delegation's delegator is neither the reporter nor the caller".to_string(),
            ));
        }
        Ok(())
    }

    /// The live-project read of the item gates (ADR-0029 §5, M4): the named
    /// project must stand and be `active` — an unknown or archived project
    /// refuses the operation (422) before any membership or hierarchy
    /// check.
    ///
    /// # Errors
    ///
    /// An unknown or archived project, or a store failure.
    async fn require_live_project(&self, project_id: Uuid) -> Result<Project, OpError> {
        let project = self
            .store
            .project(project_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| {
                OpError::BadRequest(format!(
                    "no project `{project_id}`: the item's `project_id` must reference a standing project (ADR-0029 §5)"
                ))
            })?;
        if project.status != "active" {
            return Err(OpError::BadRequest(format!(
                "the project `{project_id}` is archived: it refuses new work on its items (restore it first; ADR-0029 §5)"
            )));
        }
        Ok(project)
    }

    /// The membership gate of item create and legacy filing (ADR-0029 §4
    /// matrix, M4): the caller must be the project's owner, one of its
    /// members or an org-admin — the `project_member_allowed` predicate
    /// beside the Cedar signed-in contract (the B1 precedent: a
    /// to-be-created item has no resolvable id, so no attribute arm could
    /// fire). Every denial is audited, identically on both faces.
    ///
    /// # Errors
    ///
    /// A non-member caller (denied + audited), or a store failure.
    async fn require_project_member(
        &self,
        action: &str,
        resource: &str,
        project_id: Uuid,
        owner_id: Uuid,
        caller: Uuid,
        admin: bool,
    ) -> Result<(), OpError> {
        let members = self.store.members(project_id).await.map_err(internal)?;
        let member_ids = members
            .iter()
            .map(|member| member.principal_id)
            .collect::<Vec<_>>();
        if project_member_allowed(owner_id, &member_ids, caller, admin) {
            return Ok(());
        }
        let reason = "the caller is not the project's owner, a member or an org-admin: item creation and filing are membership-gated (ADR-0029 §4)";
        self.audit_ops_denial(action, resource, caller, reason)
            .await?;
        Err(OpError::Denied(reason.to_string()))
    }

    /// The archived-project work-entry gate (ADR-0029 §5, M4): a filed item
    /// whose project is archived refuses the operation (422) with the
    /// reason recorded in an activity row — the gate the assignment and
    /// the decide's Job-starting paths share. A legacy unfiled item has no
    /// project, so no gate; reads, edits, manual transitions and
    /// cancellation stay open everywhere, and in-flight executions are
    /// never auto-cancelled (the reconciler keeps healing).
    ///
    /// # Errors
    ///
    /// An archived (or unreadable) project, or a store failure.
    async fn refuse_if_archived(
        &self,
        item: &WorkItem,
        operation: &str,
        actor: Uuid,
    ) -> Result<(), OpError> {
        let Some(project_id) = item.project_id else {
            return Ok(());
        };
        let project = self.store.project(project_id).await.map_err(internal)?;
        if project
            .as_ref()
            .is_some_and(|project| project.status == "active")
        {
            return Ok(());
        }
        let reason = if project.is_some() {
            format!(
                "the project `{project_id}` is archived: it refuses {operation} on its items (restore the project first); reads, edits, manual transitions and cancellation stay open (ADR-0029 §5)"
            )
        } else {
            // fail closed: the FK cannot dangle, but an unreadable
            // project still refuses the work entry
            format!(
                "the project `{project_id}` of the item does not stand: {operation} is refused (ADR-0029 §5)"
            )
        };
        self.record_activity(
            item.id,
            "refused",
            Some(actor),
            json!({ "operation": operation, "reason": reason, "project_id": project_id }),
        )
        .await?;
        Err(OpError::BadRequest(reason))
    }

    /// Decides a proposal (ADR-0026 §1, amending ADR-0025 §7): at
    /// `in_review`, approve starts the implementation (commits the item
    /// transaction — status, seq, ids, the attempt row carrying the
    /// canonical start input — first, then publishes the implementation
    /// start) and reject returns to `ready`; at `pr_review`, approve marks
    /// the Story `done` and reject — with the required review comment —
    /// starts a new implementation attempt. The guard has already
    /// established the caller is the reporter owner, a member of the
    /// filing project or an org-admin (ADR-0029 §4, R0); the human-only
    /// rule (ADR-0025 §7) is enforced here, on the verified principal both
    /// faces thread through — a machine (org admin or not) and a delegated
    /// agent are refused, and the refusal is audited, so a member decides
    /// only in person and an agent gains no decision right through its
    /// delegator's membership. Since ADR-0029 §5 (M4) the two Job-starting
    /// paths also run the project gates — an archived project refuses
    /// (422 + activity row), an unregistered `target_repo` refuses (422);
    /// the verdict-only paths stay open on an archived project.
    ///
    /// # Errors
    ///
    /// Not found, a non-human or delegated caller (denied + audited), a
    /// missing `target_repo` or retry comment (422), an archived project
    /// or an unregistered repository key on a Job-starting path (422), a
    /// conflicting decision (409), a start failure, or a store failure.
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
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let updated = sqlx::query_file!(
            "queries/item_transition.sql",
            item.id,
            to,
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
        Self::record_activity_in(
            &mut tx,
            item.id,
            "decided",
            Some(actor),
            json!({ "approved": request.approved, "comment": request.comment, "from": item.status, "to": to }),
        )
        .await?;
        self.events
            .item_status_changed_in(
                &mut tx,
                &ItemStatusChanged {
                    work_item_id: item.id,
                    from: item.status.clone(),
                    to: to.to_string(),
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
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
    ///
    /// Since ADR-0029 §5 (M4) the two decide paths that start a Job run
    /// through the project gates: an archived project refuses the start
    /// (422, the reason in an activity row), and the `target_repo` is
    /// authoritatively re-checked against the item's project's registered
    /// references — an unregistered key refuses (422). A legacy unfiled
    /// item keeps today's exact behavior (the effect-time validation only,
    /// §11 transitional).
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
        // the archived-project work-entry gate (ADR-0029 §5, M4): the
        // refusal lands its reason in an activity row
        self.refuse_if_archived(item, "decide", actor).await?;
        // the authoritative repository re-check (ADR-0029 §5, M4): a
        // filed item's `target_repo` must be registered on its project —
        // an unregistered key refuses before any Job starts (extending
        // today's empty-check above; unfiled legacy items skip it)
        if let Some(project_id) = item.project_id
            && self
                .store
                .project_repository(project_id, &target_repo)
                .await
                .map_err(internal)?
                .is_none()
        {
            return Err(OpError::BadRequest(format!(
                "the repository catalog key `{target_repo}` is not registered on the project `{project_id}`: register the reference before approving an implementation (ADR-0029 §5)"
            )));
        }
        let seq = item.implementation_seq + 1;
        let execution_id = ids::implementation_job_id(item.id, seq);
        let job_id = execution_id;
        let effect_id = ids::step_execution_id(execution_id, ids::RECORD_IMPLEMENTATION_STEP);
        // the implementation initiator (ADR-0035 §5): an imported item's
        // implementation is initiated by the authenticated human decider —
        // derived server-side from the actor (the human-only rule above
        // already proved a human), never from a payload; a human-reported
        // item keeps the reporter, exactly as before. Persisted in the
        // decide write, replayed verbatim by every reconciler re-drive.
        let implementation_initiator = if item.external_ref.is_some() {
            actor
        } else {
            item.reporter_id
        };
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
            item.status.clone(),
            implementation_initiator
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
        self.events
            .item_status_changed_in(
                &mut tx,
                &ItemStatusChanged {
                    work_item_id: item.id,
                    from: item.status.clone(),
                    to: "implementing".to_string(),
                },
            )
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
                implementation_initiator,
            )
            .await
            .map_err(|e| OpError::Internal(format!("the implementation start failed: {e}")))?;
        self.get_item(item.id).await
    }

    /// A manual status transition (the service-internal transitions are not
    /// reachable here). The guard admits the reporter (owner), the filing
    /// project's members and the org-admin (ADR-0029 §4, R0); this layer
    /// narrows the members arm: a caller who is neither the item's reporter
    /// nor a guard-verified org-admin may transition ONLY to `cancelled` —
    /// every other target is denied and audited, on both faces (the `admin`
    /// flag is narrowed from the guard-verified roles on HTTP and honestly
    /// false on NATS, where proofs carry no roles). The reporter and the
    /// org-admin keep the full manual machine. A transition to `cancelled`
    /// on a Story with a live execution (the analysis one at `in_progress`,
    /// the implementation one at `implementing`) commits the status, then
    /// drives the workflows cancel inline (ADR-0026 §7): the deterministic
    /// envelope, bounded 5 s, a fresh service proof. A publish failure or
    /// an Err reply leaves the status committed — the reconciler's
    /// cancelled sweep carries the same discipline.
    ///
    /// # Errors
    ///
    /// Not found, a member's non-cancel target (denied + audited), an
    /// illegal transition, or a store failure.
    pub async fn transition_item(
        &self,
        id: Uuid,
        request: &TransitionRequest,
        actor: Uuid,
        admin: bool,
    ) -> Result<WorkItem, OpError> {
        let item = self.get_item(id).await?;
        // the members-arm narrowing (ADR-0029 §4, R0): a caller who is
        // neither the reporter nor a guard-verified org-admin reached the
        // route through the members arm — cancellation only
        if actor != item.reporter_id && !admin && request.to != "cancelled" {
            let reason = "a project member may only cancel a filed item; every other manual transition is the reporter's or the org-admin's";
            self.audit_ops_denial(
                "workitems.items.transition",
                &format!("WorkItem::{id}"),
                actor,
                reason,
            )
            .await?;
            return Err(OpError::Denied(reason.to_string()));
        }
        if !status::manual_transition_allowed(&item.type_name, &item.status, &request.to) {
            return Err(OpError::Conflict(format!(
                "the transition `{}` → `{}` is not allowed for a `{}`",
                item.status, request.to, item.type_name
            )));
        }
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let updated = sqlx::query_file!(
            "queries/item_transition.sql",
            id,
            request.to.clone(),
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
        Self::record_activity_in(
            &mut tx,
            id,
            "status_changed",
            Some(actor),
            json!({ "from": item.status, "to": request.to }),
        )
        .await?;
        self.events
            .item_status_changed_in(
                &mut tx,
                &ItemStatusChanged {
                    work_item_id: id,
                    from: item.status.clone(),
                    to: request.to.clone(),
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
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
        self.events
            .proposal_recorded_in(
                &mut tx,
                &ProposalRecorded {
                    work_item_id: params.work_item_id,
                    proposal_id,
                    effect_id,
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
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
        // the status move and its error activity are ONE commit (the
        // module's invariant: every state change and its activity row land
        // in one transaction) — a reader never sees the terminal status
        // without the activity, and a crash never strands the item moved
        // but unexplained (a lost first-writer-wins race writes nothing)
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let updated = sqlx::query_file!("queries/item_clear_assignment.sql", id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?
            .rows_affected();
        if updated == 1 {
            sqlx::query_file!(
                "queries/activity_insert.sql",
                id,
                "analysis_failed",
                None::<Uuid>,
                json!({ "execution_status": execution_status })
            )
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }
        if updated == 1 {
            self.events
                .item_status_changed_in(
                    &mut tx,
                    &ItemStatusChanged {
                        work_item_id: id,
                        from: "in_progress".to_string(),
                        to: "ready".to_string(),
                    },
                )
                .await
                .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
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
        if transitioned == 1 {
            self.events
                .item_status_changed_in(
                    &mut tx,
                    &ItemStatusChanged {
                        work_item_id: params.work_item_id,
                        from: "implementing".to_string(),
                        to: "pr_review".to_string(),
                    },
                )
                .await
                .map_err(internal)?;
        }
        self.events
            .implementation_recorded_in(
                &mut tx,
                &crate::contracts::ImplementationRecorded {
                    work_item_id: params.work_item_id,
                    attempt_id: known.id,
                    effect_id,
                    run_id: params.run_id,
                    pr_provider: params.provider.clone(),
                    pr_url: params.url.clone(),
                    pr_ref: params.pr_ref.clone(),
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let attempt = self
            .store
            .attempt(params.work_item_id, effect_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::Internal("the completed attempt is missing".to_string()))?;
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
        // the status move and its error activity are ONE commit (the
        // module's invariant: every state change and its activity row land
        // in one transaction) — a reader never sees `in_review` without
        // the activity, and a crash never strands the item moved but
        // unexplained (a lost first-writer-wins race writes nothing)
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let updated = sqlx::query_file!("queries/item_fail_implementation.sql", id)
            .execute(&mut *tx)
            .await
            .map_err(internal)?
            .rows_affected();
        if updated == 1 {
            sqlx::query_file!(
                "queries/activity_insert.sql",
                id,
                "implementation_failed",
                None::<Uuid>,
                json!({ "execution_status": execution_status })
            )
            .execute(&mut *tx)
            .await
            .map_err(internal)?;
        }
        if updated == 1 {
            self.events
                .item_status_changed_in(
                    &mut tx,
                    &ItemStatusChanged {
                        work_item_id: id,
                        from: "implementing".to_string(),
                        to: "in_review".to_string(),
                    },
                )
                .await
                .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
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

    /// Appends one activity row inside `tx`.
    async fn record_activity_in(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        id: Uuid,
        kind: &str,
        actor: Option<Uuid>,
        detail: Value,
    ) -> Result<(), OpError> {
        sqlx::query_file!("queries/activity_insert.sql", id, kind, actor, detail)
            .execute(&mut **tx)
            .await
            .map_err(internal)?;
        Ok(())
    }
}

/// The external work-item import (ADR-0035 R1, the one-way provider-neutral
/// intake of ADR-0033 §4–§6): ONE NATS-only guarded command upserts one
/// external issue as a Story under the deterministic import Epic of its
/// project/provider/repository-key triple. The reporter is the verified
/// machine proof subject (never a payload field); the project resolves
/// from the registered repository key (never a payload field); the
/// internal UUID derives deterministically from the external coordinates
/// and the subject id must match it. The upsert is atomic and idempotent:
/// the Epic ensure, the Story+reference insert and the activity land in
/// one transaction each, a duplicate converges on the same rows, and the
/// stored `external_updated_at` is the freshness authority of an atomic
/// guard — an equal or older delivery is acknowledged, never applied. An
/// external close NEVER deletes or cancels the internal item and an
/// external edit NEVER resets the internal state (status, assignee,
/// delegation, project, target_repo, attempt counters): only the imported
/// fields move, and only when fresher.
impl Ops {
    /// Upserts one external issue (the `import_external` command). The
    /// caller must be a machine acting for itself — the
    /// `machine_import_allowed` predicate beside the Cedar signed-in
    /// contract, audited on refusal (ADR-0035 §3: humans and delegated
    /// agents are denied even if a transport ACL erred). Replies with the
    /// imported item (the standing one on a stale/equal redelivery).
    ///
    /// # Errors
    ///
    /// A non-machine or delegated caller (denied + audited), a payload
    /// bound violation (422), a subject id that is not the derived id
    /// (422), an unknown/ambiguous/archived repository key (deterministic,
    /// journaled AND audited — ADR-0033 §6), a same-derived-id
    /// platform-native item (409), or a store failure.
    pub async fn import_external_item(
        &self,
        id: Uuid,
        upsert: &ExternalWorkItemUpsert,
        actor: Uuid,
        kind: aioverload_iam::principal::PrincipalKind,
        on_behalf_of: bool,
    ) -> Result<WorkItem, OpError> {
        if !machine_import_allowed(
            kind == aioverload_iam::principal::PrincipalKind::Machine,
            on_behalf_of,
        ) {
            let reason = "the external import requires a machine caller acting for itself; a human, an agent or a delegated caller cannot import";
            self.audit_ops_denial(
                "workitems.items.import_external",
                &format!("WorkItem::{id}"),
                actor,
                reason,
            )
            .await?;
            return Err(OpError::Denied(reason.to_string()));
        }
        validate_import_upsert(upsert)?;
        // the deterministic identity (ADR-0033 §4): the subject id must BE
        // the derived id — a mismatch is a deterministic refusal, never a
        // second item under another id
        let derived = ids::external_item_id(
            &upsert.provider,
            &upsert.repository_key,
            &upsert.external_id,
        );
        if derived != id {
            return Err(OpError::BadRequest(format!(
                "the subject id `{id}` is not the deterministic id of the external issue `{}` (provider `{}`, repository key `{}`): expected `{derived}`",
                upsert.external_id, upsert.provider, upsert.repository_key
            )));
        }
        let project_id = self
            .resolve_import_project(&upsert.repository_key, actor, id)
            .await?;
        let epic_id = self
            .ensure_import_epic(project_id, &upsert.provider, &upsert.repository_key, actor)
            .await?;
        if self
            .try_create_imported_story(id, epic_id, project_id, upsert, actor)
            .await?
        {
            return self.get_item(id).await;
        }
        self.apply_external_update(id, upsert, actor).await
    }

    /// Resolves the project an imported issue files under (ADR-0035 §4):
    /// the registered `(project, key)` reference joined to the project
    /// state. Zero rows is the unknown-key refusal (the import never
    /// auto-registers and never files elsewhere); more than one row —
    /// archived ones included — is the ambiguous-registration refusal (a
    /// configuration smell); exactly one archived row is the archived
    /// refusal; exactly one active row is the association. The three
    /// target refusals are DETERMINISTIC AND AUDITED (ADR-0033 §6: an
    /// unknown repository is a deterministic, audited failure) — the
    /// house ops-denial audit, one row per actual evaluation: a
    /// same-envelope replay is served from the journal without
    /// re-executing (no new row), a distinct delivery of the same refused
    /// upsert is a new decision and audits again. These are target
    /// refusals, not payload malformation — the validation and id-mismatch
    /// errors above stay unaudited BadRequests.
    async fn resolve_import_project(
        &self,
        repository_key: &str,
        actor: Uuid,
        id: Uuid,
    ) -> Result<Uuid, OpError> {
        let rows = sqlx::query_file!("queries/project_for_repository_key.sql", repository_key)
            .fetch_all(self.store.pool())
            .await
            .map_err(internal)?;
        let refusal = match rows.as_slice() {
            [] => OpError::BadRequest(format!(
                "no project registers the repository key `{repository_key}`: the import never auto-registers a key and never files elsewhere (ADR-0035 §4)"
            )),
            [row] if row.status == "active" => return Ok(row.id),
            [row] => OpError::BadRequest(format!(
                "the project `{}` registering the repository key `{repository_key}` is archived: the import is refused (restore the project first; ADR-0035 §4)",
                row.id
            )),
            rows => OpError::Conflict(format!(
                "the repository key `{repository_key}` is registered on {} projects: an ambiguous registration is a configuration smell — the import files nowhere until exactly one active project carries the key (ADR-0035 §4)",
                rows.len()
            )),
        };
        self.audit_ops_denial(
            "workitems.items.import_external",
            &format!("WorkItem::{id}"),
            actor,
            &refusal.to_string(),
        )
        .await?;
        Err(refusal)
    }

    /// Ensures the one deterministic import Epic of the
    /// project/provider/repository-key triple (ADR-0035 §2): machine-owned,
    /// root (parent NULL), display-only title, created lazily by the first
    /// upsert of the triple — the deterministic id is the import marker,
    /// no extra table. Idempotent and race-safe: a concurrent ensure
    /// converges on the winner's row (the primary key is the gate), and
    /// the creation activity and `item.created` event fire on the real
    /// effect only.
    async fn ensure_import_epic(
        &self,
        project_id: Uuid,
        provider: &str,
        repository_key: &str,
        machine: Uuid,
    ) -> Result<Uuid, OpError> {
        let epic_id = ids::import_epic_id(project_id, provider, repository_key);
        if self.store.item(epic_id).await.map_err(internal)?.is_some() {
            return Ok(epic_id);
        }
        let title = format!("External issues ({provider}:{repository_key})");
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let inserted = sqlx::query_file!(
            "queries/item_insert.sql",
            epic_id,
            "epic",
            None::<Uuid>,
            title,
            "",
            "",
            status::initial_status("epic"),
            machine,
            None::<String>,
            Some(project_id)
        )
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            // a concurrent ensure won the deterministic id between the
            // read above and this insert: converge on the winner's row —
            // no second activity, no second event
            Err(error) if is_unique_violation(&error) => {
                tx.rollback().await.map_err(internal)?;
                return Ok(epic_id);
            }
            Err(error) => return Err(internal(error)),
        }
        sqlx::query_file!(
            "queries/activity_insert.sql",
            epic_id,
            "created",
            Some(machine),
            json!({ "type": "epic", "title": title, "import": { "provider": provider, "repository_key": repository_key } })
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        self.events
            .item_created_in(
                &mut tx,
                &crate::contracts::ItemCreated {
                    work_item_id: epic_id,
                    type_name: "epic".to_string(),
                    reporter_id: machine,
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(epic_id)
    }

    /// The create half of the upsert: the imported Story and its external
    /// reference land in ONE transaction with the external activity —
    /// type `story`, parent the import Epic, status `ready`, the machine
    /// reporter, the project and `target_repo` from the resolved
    /// coordinates, empty acceptance criteria. `Ok(false)` when the issue
    /// already stands (a same-id delivery won the race — the primary keys
    /// are the gate): the caller falls to the freshness-guarded update.
    async fn try_create_imported_story(
        &self,
        id: Uuid,
        epic_id: Uuid,
        project_id: Uuid,
        upsert: &ExternalWorkItemUpsert,
        machine: Uuid,
    ) -> Result<bool, OpError> {
        let labels = serde_json::to_value(&upsert.labels).map_err(internal)?;
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let inserted = sqlx::query_file!(
            "queries/item_insert.sql",
            id,
            "story",
            Some(epic_id),
            upsert.title,
            upsert.description,
            "",
            status::initial_status("story"),
            machine,
            Some(upsert.repository_key.clone()),
            Some(project_id)
        )
        .execute(&mut *tx)
        .await;
        match inserted {
            Ok(_) => {}
            Err(error) if is_unique_violation(&error) => {
                tx.rollback().await.map_err(internal)?;
                return Ok(false);
            }
            Err(error) => return Err(internal(error)),
        }
        let referenced = sqlx::query_file!(
            "queries/external_ref_insert.sql",
            id,
            upsert.provider,
            upsert.repository_key,
            upsert.external_id,
            upsert.external_number,
            upsert.url,
            labels,
            upsert.external_updated_at
        )
        .execute(&mut *tx)
        .await;
        match referenced {
            Ok(_) => {}
            // the external identity already stands under its deterministic
            // id (the triple's UNIQUE fired): the same convergence
            Err(error) if is_unique_violation(&error) => {
                tx.rollback().await.map_err(internal)?;
                return Ok(false);
            }
            Err(error) => return Err(internal(error)),
        }
        sqlx::query_file!(
            "queries/activity_insert.sql",
            id,
            import_activity_kind(&upsert.event),
            Some(machine),
            import_activity_detail(upsert)
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        self.events
            .item_created_in(
                &mut tx,
                &crate::contracts::ItemCreated {
                    work_item_id: id,
                    type_name: "story".to_string(),
                    reporter_id: machine,
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok(true)
    }

    /// The update half of the upsert: the atomic freshness guard moves the
    /// stored external data only on a STRICTLY newer `external_updated_at`
    /// — an equal or older delivery is acknowledged, never applied (no
    /// content regression, no TOCTOU read-then-write race) — and the
    /// item's imported fields (title, description) plus the external
    /// activity land in the same transaction. The internal state is never
    /// touched: an external close never deletes or cancels, an external
    /// edit never resets status, assignee, delegation, project,
    /// target_repo or the attempt counters; a reopen records its activity
    /// only. No event fires (the item's status never moves, and
    /// `item.created` belongs to the actual create alone).
    async fn apply_external_update(
        &self,
        id: Uuid,
        upsert: &ExternalWorkItemUpsert,
        machine: Uuid,
    ) -> Result<WorkItem, OpError> {
        // an item standing under the derived id WITHOUT a reference row is
        // a platform-native item occupying it: a deterministic conflict,
        // never a silent no-op (the race with a concurrent import's commit
        // answers the same retry-safe conflict)
        if self
            .store
            .external_ref(id)
            .await
            .map_err(internal)?
            .is_none()
        {
            return Err(OpError::Conflict(format!(
                "the work item `{id}` stands under the derived import id but carries no external reference: a platform-native item occupies the id"
            )));
        }
        let labels = serde_json::to_value(&upsert.labels).map_err(internal)?;
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let fresh = sqlx::query_file!(
            "queries/external_ref_update.sql",
            id,
            upsert.external_number,
            upsert.url,
            labels,
            upsert.external_updated_at
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?
        .rows_affected();
        if fresh == 0 {
            // the guard refused: an equal or older delivery — acknowledged,
            // never applied
            tx.rollback().await.map_err(internal)?;
            return self.get_item(id).await;
        }
        sqlx::query_file!(
            "queries/item_external_update.sql",
            id,
            upsert.title,
            upsert.description
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        sqlx::query_file!(
            "queries/activity_insert.sql",
            id,
            import_activity_kind(&upsert.event),
            Some(machine),
            import_activity_detail(upsert)
        )
        .execute(&mut *tx)
        .await
        .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        self.get_item(id).await
    }
}

/// Whether a database error is a unique violation (the import's
/// convergence gate — the same shape as [`duplicate_id_conflict`]'s).
fn is_unique_violation(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .is_some_and(|db| db.is_unique_violation())
}

/// The structured detail of one external activity row: the external
/// coordinates and the provider event, verbatim.
fn import_activity_detail(upsert: &ExternalWorkItemUpsert) -> Value {
    json!({
        "provider": upsert.provider,
        "repository_key": upsert.repository_key,
        "external_id": upsert.external_id,
        "external_number": upsert.external_number,
        "url": upsert.url,
        "event": upsert.event,
        "external_updated_at": upsert.external_updated_at,
    })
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

/// The Project operations (ADR-0029 §8) — the operation layer both faces
/// share, exactly like the item operations above: create/get/edit plus
/// the archive/restore status machine, membership and repository
/// references, every add idempotent (the replay shape returns the first
/// writer's row), every state change publishing its lifecycle event on
/// the real effect only. The guard has already proved the caller's
/// authority (owner ∨ member ∨ org-admin per the route's Cedar contract);
/// what narrows here is the org-admin-only owner transfer and the
/// human-only create predicate — both audited, both enforced
/// identically on the two faces.
impl Ops {
    /// Audits one ops-layer denial (the human-only create refusal, the
    /// owner-transfer refusal, the membership gate, the members-arm
    /// transition narrowing) — the same trail the guard's own denials
    /// land on.
    async fn audit_ops_denial(
        &self,
        action: &str,
        resource: &str,
        principal: Uuid,
        reason: &str,
    ) -> Result<(), OpError> {
        let event = aioverload_iam::audit::AuditEvent::new(
            aioverload_iam::audit::AuditKind::Deny,
            "workitems-service",
        )
        .for_principal(principal)
        .with_action(action)
        .with_resource(resource)
        .with_reason(reason);
        if let Err(error) = self.audit.audit(&event).await {
            return Err(OpError::Internal(format!(
                "the denial could not be audited: {error}"
            )));
        }
        Ok(())
    }

    /// Reads one project, `NotFound` when unknown.
    async fn project(&self, id: Uuid) -> Result<Project, OpError> {
        self.store
            .project(id)
            .await
            .map_err(internal)?
            .ok_or_else(|| OpError::NotFound(format!("no project `{id}`")))
    }

    /// The project detail: the project, its members and its repository
    /// references — the reply shape of every project mutation and the
    /// read face.
    async fn project_detail(
        &self,
        id: Uuid,
    ) -> Result<(Project, Vec<ProjectMember>, Vec<ProjectRepository>), OpError> {
        let project = self.project(id).await?;
        let members = self.store.members(id).await.map_err(internal)?;
        let repositories = self.store.repositories(id).await.map_err(internal)?;
        Ok((project, members, repositories))
    }

    /// Creates a project (ADR-0029 §2/§4/§8): the caller must be a human
    /// acting for themselves — the human-only ops predicate beside the
    /// Cedar signed-in contract, audited on refusal (agents never
    /// self-organize). The id is caller-supplied or `Uuid::now_v7()` (the
    /// item pattern); a create with an id that already exists replays the
    /// existing row — the idempotence the ADR's "same id → journal replay
    /// 200" names. The created event fires on the real effect only.
    ///
    /// # Errors
    ///
    /// A non-human or delegated caller (denied + audited), a concurrent
    /// same-id create (conflict — retry-safe, the standing row is
    /// untouched), or a store failure.
    pub async fn create_project(
        &self,
        request: &CreateProjectRequest,
        actor: Uuid,
        kind: aioverload_iam::principal::PrincipalKind,
        on_behalf_of: bool,
    ) -> Result<(Project, bool), OpError> {
        if !human_project_create_allowed(
            kind == aioverload_iam::principal::PrincipalKind::Human,
            on_behalf_of,
        ) {
            let reason = "the project create requires a human caller acting for themselves; a machine, an agent or a delegated caller cannot create a project";
            let id = request.id.unwrap_or_else(Uuid::now_v7);
            self.audit_ops_denial(
                "workitems.projects.create",
                &format!("Project::{id}"),
                actor,
                reason,
            )
            .await?;
            return Err(OpError::Denied(reason.to_string()));
        }
        let id = request.id.unwrap_or_else(Uuid::now_v7);
        if let Some(existing) = self.store.project(id).await.map_err(internal)? {
            // the same id replays the first writer's row — no second
            // event; a DIFFERENT content under a taken id conflicts: the
            // id is the identity, a create never rewrites the row
            let same_content = existing.name == request.name
                && existing.description == request.description
                && existing.owner_id == actor;
            if !same_content {
                return Err(OpError::Conflict(format!(
                    "the project `{id}` already stands with different content; a create replays the same row, it never rewrites it"
                )));
            }
            return Ok((existing, false));
        }
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let inserted = sqlx::query_file!(
            "queries/project_insert.sql",
            id,
            request.name,
            request.description,
            actor
        )
        .execute(&mut *tx)
        .await;
        if let Err(error) = inserted {
            if error
                .as_database_error()
                .is_some_and(|db| db.is_unique_violation())
            {
                return Err(OpError::Conflict(format!(
                    "the project `{id}` already stands under a taken id; a concurrent create won it — replay the command for the idempotent answer"
                )));
            }
            return Err(internal(error));
        }
        self.events
            .project_created_in(
                &mut tx,
                &ProjectCreated {
                    project_id: id,
                    owner_id: actor,
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        let project = self.project(id).await?;
        Ok((project, true))
    }

    /// The project detail read: the project, its members and its
    /// repository references.
    ///
    /// # Errors
    ///
    /// Not found or a store failure.
    pub async fn get_project(
        &self,
        id: Uuid,
    ) -> Result<(Project, Vec<ProjectMember>, Vec<ProjectRepository>), OpError> {
        self.project_detail(id).await
    }

    /// The list face (ADR-0029 §4/§8): the caller's own and member
    /// projects, SQL-scoped; the org-admin caller (`admin`, narrowed from
    /// the guard-verified roles — the iam-server admin-vs-caller read
    /// pattern) sees every row. The scoping is a row filter, never a
    /// denial: the face answers 200 with the caller's rows.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn list_projects(&self, caller: Uuid, admin: bool) -> Result<Vec<Project>, OpError> {
        self.store
            .projects_visible_to(caller, admin)
            .await
            .map_err(internal)
    }

    /// The items filed under a project (ADR-0029 §8), oldest first.
    ///
    /// # Errors
    ///
    /// Unknown project or a store failure.
    pub async fn project_items(&self, id: Uuid) -> Result<Vec<WorkItem>, OpError> {
        self.project(id).await?;
        self.store.project_items(id).await.map_err(internal)
    }

    /// Edits a project's mutable metadata (ADR-0029 §8): atomic
    /// first-writer-wins on the `updated_at` version the caller saw — the
    /// M2 review's entry gate; a lost race with the SAME content replays
    /// the standing row, with different content conflicts. The optional
    /// owner transfer is org-admin only: on the HTTP face the
    /// guard-verified roles narrow it, on the NATS face the role arm is
    /// inert by proof design (proofs never carry roles), so an ownership
    /// transfer over NATS is refused, audited. The reply is the project
    /// detail — the reply shape of every project mutation.
    ///
    /// # Errors
    ///
    /// Not found, a non-admin owner transfer (denied + audited), a
    /// first-writer-wins conflict, or a store failure.
    pub async fn edit_project(
        &self,
        id: Uuid,
        request: &EditProjectRequest,
        actor: Uuid,
        admin: bool,
    ) -> Result<(Project, Vec<ProjectMember>, Vec<ProjectRepository>), OpError> {
        let project = self.project(id).await?;
        let transferring = request
            .owner_id
            .is_some_and(|owner| owner != project.owner_id);
        if transferring && !admin {
            let reason = "the ownership transfer is an org-admin-only change; the owner edits the metadata but cannot hand the project over";
            self.audit_ops_denial(
                "workitems.projects.edit",
                &format!("Project::{id}"),
                actor,
                reason,
            )
            .await?;
            return Err(OpError::Denied(reason.to_string()));
        }
        let updated = self
            .store
            .update_project(
                id,
                &request.name,
                &request.description,
                request.expected_updated_at,
                request.owner_id,
            )
            .await
            .map_err(internal)?;
        if !updated {
            // the first-writer-wins race was lost: the same content is a
            // replay (the edit already stands), different content conflicts
            let standing = self.project(id).await?;
            let same_content = standing.name == request.name
                && standing.description == request.description
                && request
                    .owner_id
                    .is_none_or(|owner| owner == standing.owner_id);
            if !same_content {
                return Err(OpError::Conflict(
                    "the project changed concurrently; re-read and retry with the current version"
                        .to_string(),
                ));
            }
        }
        self.project_detail(id).await
    }

    /// The archive/restore status machine (ADR-0029 §8): the atomic
    /// first-writer-wins transition — only the expected current status
    /// moves; a re-run of the settled change replays the standing row;
    /// the status event fires on the real transition only. Archived
    /// projects stay administrable (the ADR refuses item-level creates,
    /// assignment and decide-starts, §5 — the project faces themselves
    /// stay open, by design).
    ///
    /// # Errors
    ///
    /// Not found, an unexpected current status, or a store failure.
    async fn set_project_status(
        &self,
        id: Uuid,
        to: &str,
        expected: &str,
    ) -> Result<Project, OpError> {
        let project = self.project(id).await?;
        if project.status == to {
            return Ok(project);
        }
        if project.status != expected {
            return Err(OpError::Conflict(format!(
                "the project is `{}`; the transition expects `{expected}`",
                project.status
            )));
        }
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let updated = sqlx::query_file!("queries/project_set_status.sql", id, to, expected)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                internal(format!(
                    "failed to set the status of the project `{id}`: {e}"
                ))
            })?
            .rows_affected()
            == 1;
        if !updated {
            // the race was lost: the settled state replays (the winner's
            // transaction already recorded the event), anything else conflicts
            let standing = self.project(id).await?;
            if standing.status != to {
                return Err(OpError::Conflict(
                    "the project changed concurrently; retry".to_string(),
                ));
            }
            return Ok(standing);
        }
        self.events
            .project_status_changed_in(
                &mut tx,
                &ProjectStatusChanged {
                    project_id: id,
                    from: expected.to_string(),
                    to: to.to_string(),
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        self.project(id).await
    }

    /// Archives a project (ADR-0029 §8) — reversible by
    /// [`Ops::restore_project`]. The reply is the project detail.
    ///
    /// # Errors
    ///
    /// Not found, the project changed concurrently, or a store failure.
    pub async fn archive_project(
        &self,
        id: Uuid,
    ) -> Result<(Project, Vec<ProjectMember>, Vec<ProjectRepository>), OpError> {
        self.set_project_status(id, "archived", "active").await?;
        self.project_detail(id).await
    }

    /// Restores an archived project (ADR-0029 §8). The reply is the
    /// project detail.
    ///
    /// # Errors
    ///
    /// Not found, the project changed concurrently, or a store failure.
    pub async fn restore_project(
        &self,
        id: Uuid,
    ) -> Result<(Project, Vec<ProjectMember>, Vec<ProjectRepository>), OpError> {
        self.set_project_status(id, "active", "archived").await?;
        self.project_detail(id).await
    }

    /// Adds a project member (ADR-0029 §2/§8): idempotent by the composite
    /// primary key — the first writer's row wins and a replayed add
    /// returns the standing detail unchanged; the member event fires on
    /// the real effect only. Membership never substitutes for a
    /// delegation (agents act through Core's chain, unchanged).
    ///
    /// # Errors
    ///
    /// Unknown project or a store failure.
    pub async fn add_project_member(
        &self,
        id: Uuid,
        request: &AddProjectMemberRequest,
        actor: Uuid,
    ) -> Result<((Project, Vec<ProjectMember>, Vec<ProjectRepository>), bool), OpError> {
        self.project(id).await?;
        if self
            .store
            .project_member(id, request.principal_id)
            .await
            .map_err(internal)?
            .is_some()
        {
            return Ok((self.project_detail(id).await?, false));
        }
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let inserted = sqlx::query_file!(
            "queries/project_member_insert.sql",
            id,
            request.principal_id,
            actor
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            internal(format!(
                "failed to add the member `{}` to the project `{id}`: {e}",
                request.principal_id
            ))
        })?
        .rows_affected();
        if inserted == 0 {
            return Ok((self.project_detail(id).await?, false));
        }
        self.events
            .project_member_added_in(
                &mut tx,
                &ProjectMemberAdded {
                    project_id: id,
                    principal_id: request.principal_id,
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok((self.project_detail(id).await?, true))
    }

    /// Removes a project member (ADR-0029 §8): absent-tolerant — a re-run
    /// replays the standing detail; the removal event fires on the real
    /// effect only. Removal never revokes delegations (Core owns
    /// revocation; in-flight executions continue, by design).
    ///
    /// # Errors
    ///
    /// Unknown project or a store failure.
    pub async fn remove_project_member(
        &self,
        id: Uuid,
        request: &RemoveProjectMemberRequest,
    ) -> Result<((Project, Vec<ProjectMember>, Vec<ProjectRepository>), bool), OpError> {
        self.project(id).await?;
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let removed = sqlx::query_file!(
            "queries/project_member_remove.sql",
            id,
            request.principal_id
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            internal(format!(
                "failed to remove the member `{}` from the project `{id}`: {e}",
                request.principal_id
            ))
        })?
        .rows_affected()
            == 1;
        if removed {
            self.events
                .project_member_removed_in(
                    &mut tx,
                    &ProjectMemberRemoved {
                        project_id: id,
                        principal_id: request.principal_id,
                    },
                )
                .await
                .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok((self.project_detail(id).await?, removed))
    }

    /// Registers a project's repository reference (ADR-0029 §3/§8): the
    /// key is shape-validated (the connector's own slug rule, mirrored) —
    /// never validated against the connector; drift fails closed at
    /// effect time. Idempotent by `(project, key)`: the first writer's
    /// row wins and a replayed registration returns the standing detail
    /// unchanged; the registered event fires on the real effect only.
    ///
    /// # Errors
    ///
    /// An invalid key or provider, unknown project, or a store failure.
    pub async fn add_project_repository(
        &self,
        id: Uuid,
        request: &AddProjectRepositoryRequest,
        actor: Uuid,
    ) -> Result<((Project, Vec<ProjectMember>, Vec<ProjectRepository>), bool), OpError> {
        self.project(id).await?;
        validate_repository_key(&request.key).map_err(OpError::BadRequest)?;
        if request.provider.trim().is_empty() {
            return Err(OpError::BadRequest(
                "the repository reference needs a non-empty provider tag (the connector segment on the action wire)"
                    .to_string(),
            ));
        }
        if self
            .store
            .project_repository(id, &request.key)
            .await
            .map_err(internal)?
            .is_some()
        {
            return Ok((self.project_detail(id).await?, false));
        }
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let inserted = sqlx::query_file!(
            "queries/project_repository_insert.sql",
            id,
            request.key,
            request.provider,
            request.external_ref,
            request.url,
            actor
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            internal(format!(
                "failed to register the repository `{}` on the project `{id}`: {e}",
                request.key
            ))
        })?
        .rows_affected();
        if inserted == 0 {
            return Ok((self.project_detail(id).await?, false));
        }
        self.events
            .project_repository_registered_in(
                &mut tx,
                &ProjectRepositoryRegistered {
                    project_id: id,
                    key: request.key.clone(),
                    provider: request.provider.clone(),
                },
            )
            .await
            .map_err(internal)?;
        tx.commit().await.map_err(internal)?;
        Ok((self.project_detail(id).await?, true))
    }

    /// Removes a project's repository reference (ADR-0029 §8):
    /// absent-tolerant — a re-run replays the standing detail; the
    /// removal event fires on the real effect only. The reference row is
    /// a business fact: removing it is the only local change there is (no
    /// v1 provider synchronization).
    ///
    /// # Errors
    ///
    /// Unknown project or a store failure.
    pub async fn remove_project_repository(
        &self,
        id: Uuid,
        request: &RemoveProjectRepositoryRequest,
    ) -> Result<((Project, Vec<ProjectMember>, Vec<ProjectRepository>), bool), OpError> {
        self.project(id).await?;
        let mut tx = self.store.pool().begin().await.map_err(internal)?;
        let removed = sqlx::query_file!("queries/project_repository_remove.sql", id, request.key)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                internal(format!(
                    "failed to remove the repository reference `{}` of the project `{id}`: {e}",
                    request.key
                ))
            })?
            .rows_affected()
            == 1;
        if removed {
            self.events
                .project_repository_removed_in(
                    &mut tx,
                    &ProjectRepositoryRemoved {
                        project_id: id,
                        key: request.key.clone(),
                    },
                )
                .await
                .map_err(internal)?;
        }
        tx.commit().await.map_err(internal)?;
        Ok((self.project_detail(id).await?, removed))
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

    /// The project-create predicate mirrors the decision rule exactly:
    /// only a human acting for themselves — a machine, an agent and a
    /// delegated caller are all refused (ADR-0029 §4: agents never
    /// self-organize).
    #[test]
    fn the_human_only_project_create_rule() {
        assert!(human_project_create_allowed(true, false));
        assert!(!human_project_create_allowed(false, false));
        assert!(!human_project_create_allowed(true, true));
        assert!(!human_project_create_allowed(false, true));
    }

    /// The membership rule of item create and filing (ADR-0029 §4): the
    /// owner, a member and an org-admin pass; a foreign principal — even
    /// one holding no role — is refused; the owner never rides the member
    /// rows (§2), so the owner arm must stand alone.
    #[test]
    fn the_project_membership_rule() {
        let owner = Uuid::now_v7();
        let member = Uuid::now_v7();
        let foreigner = Uuid::now_v7();
        let members = vec![member];
        // the owner arm (never duplicated among the member rows)
        assert!(project_member_allowed(owner, &members, owner, false));
        // the member arm
        assert!(project_member_allowed(owner, &members, member, false));
        // the org-admin arm
        assert!(project_member_allowed(owner, &members, foreigner, true));
        // a foreign caller is refused — deny by default
        assert!(!project_member_allowed(owner, &members, foreigner, false));
        // an empty member list leaves the owner and org-admin arms only
        assert!(project_member_allowed(owner, &[], owner, false));
        assert!(!project_member_allowed(owner, &[], member, false));
        assert!(project_member_allowed(owner, &[], foreigner, true));
    }

    /// The runtime bounds of the import payload match the committed
    /// schema exactly (NIT-1): the provider and the repository key accept
    /// 255 characters and refuse 256 deterministically — the slug rule
    /// alone carries no length, the schema's `max = 255` does.
    #[test]
    fn the_import_upsert_bounds_match_the_committed_schema() {
        let base = ExternalWorkItemUpsert {
            provider: "github".to_string(),
            repository_key: "factory-smoke".to_string(),
            external_id: "12345".to_string(),
            external_number: "42".to_string(),
            url: "https://example.test/issue/42".to_string(),
            labels: vec!["factory".to_string()],
            external_updated_at: chrono::Utc::now(),
            title: "a title".to_string(),
            description: String::new(),
            event: ExternalWorkItemEvent::Opened,
        };
        assert!(validate_import_upsert(&base).is_ok());
        // 255 accepted, 256 refused — the provider
        let mut at_max = base.clone();
        at_max.provider = "p".repeat(255);
        assert!(
            validate_import_upsert(&at_max).is_ok(),
            "a 255-char provider passes"
        );
        let mut over = base.clone();
        over.provider = "p".repeat(256);
        let error = validate_import_upsert(&over).expect_err("a 256-char provider refuses");
        assert!(
            error
                .to_string()
                .contains("the provider must be at most 255"),
            "the refusal names the bound: {error}"
        );
        // 255 accepted, 256 refused — the repository key
        let mut at_max = base.clone();
        at_max.repository_key = "k".repeat(255);
        assert!(
            validate_import_upsert(&at_max).is_ok(),
            "a 255-char repository key passes"
        );
        let mut over = base.clone();
        over.repository_key = "k".repeat(256);
        let error = validate_import_upsert(&over).expect_err("a 256-char repository key refuses");
        assert!(
            error
                .to_string()
                .contains("the repository_key must be at most 255"),
            "the refusal names the bound: {error}"
        );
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
