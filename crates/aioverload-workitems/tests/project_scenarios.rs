//! The ADR-0029 §10 scenario close-out (M5): the nine validation scenarios
//! mapped to their real-stack pins, with the two behaviors that had no home
//! pinned here — scenario 5 (a project owner who lost their Core identity)
//! and scenario 8 (a member removed while an agent execution of theirs
//! runs) — plus scenario 9's "deletion does not exist" posture on both
//! faces. The map, every scenario to its owning suite and test:
//!
//! 1. **Human creates a project** — `projects_face::
//!    project_create_is_human_only_and_idempotent_on_both_faces` (the
//!    human-only predicate + the Cedar pass, both faces) and
//!    `projects_face::the_six_project_events_publish_with_correlation`
//!    (the `project.created` event).
//! 2. **Member added** — `projects_face::
//!    membership_and_repositories_replay_on_both_faces` and
//!    `projects_face::the_live_members_matrix_on_project_routes` (the
//!    live members arm), `projects::
//!    member_add_replays_the_existing_row_and_remove_is_absent_tolerant`
//!    (the store), `projects_face::
//!    the_six_project_events_publish_with_correlation` (the
//!    `project_member.added` event).
//! 3. **Agent assigned to a WorkItem** — the unchanged ADR-0025 chain:
//!    `acceptance::delegation_validation`, `acceptance::
//!    assignment_idempotence`, `acceptance::one_proposal_per_analysis`,
//!    `acceptance::nats_assign_happy_path_and_replay`; the reporter's
//!    membership by construction is `project_items::
//!    item_create_requires_a_live_project_and_membership_on_both_faces`.
//! 4. **Agent attempts a repository outside scope** — layered:
//!    `project_items::decide_rechecks_the_target_repo_against_the_project`
//!    (an unregistered key refuses the decide), `factory::
//!    f10_snapshot_integrity` (a registered-but-unconfigured key fails
//!    the effect deterministically — the §3 drift), `factory::
//!    f9_collect_failures_fail_the_run` / `f9_publish_validation_
//!    failures_fail_the_execution` (the deterministic effect errors),
//!    `factory::f11_secret_hygiene` (agents hold no vendor credentials).
//! 5. **Project owner loses Core identity/permissions** — pinned HERE:
//!    [`the_disabled_owner_cannot_act_and_org_admin_administrates`].
//! 6. **Repository deleted / access revoked at the provider** — `factory::
//!    f10_snapshot_integrity` (the unknown-key leg: the registered
//!    reference row stays, the next effect fails, the reconciler maps
//!    the error back) with the error-activity shape of `factory::f9_*`
//!    and `acceptance::implementation_reconcile_heals_and_maps`; no
//!    synchronization exists to pin (the explicit reference remove is
//!    `projects::repository_references_replay_register_and_remove`).
//! 7. **Project archived with active WorkItems** — `project_items::
//!    archived_projects_refuse_work_entry_but_stay_open` and
//!    `projects_face::archived_projects_keep_their_faces_open`.
//! 8. **Member removed while an agent execution runs** — pinned HERE:
//!    [`a_member_removed_mid_execution_gates_only_the_future`].
//! 9. **Project archived/deleted while workflows reference its items** —
//!    the archived half is `project_items::
//!    archived_projects_refuse_work_entry_but_stay_open` (in-flight
//!    executions never auto-cancelled, the reconciler keeps healing)
//!    and `projects_face::archived_projects_keep_their_faces_open`; the
//!    "deletion does not exist" half is pinned HERE:
//!    [`project_deletion_does_not_exist_on_either_face`].

mod support;

use aioverload_events::events::EventEnvelope;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// The story-refinement definition the assignment starts.
const DEFINITION: &str = include_str!("../contracts/workflows/story-refinement.json");

// ---------------------------------------------------------------------------
// The domain wire (the projects_face suite's shape): the workitems service
// over boot_base, no workflow execution.
// ---------------------------------------------------------------------------

/// A domain wire: the workitems service over boot_base (no workflow
/// execution — the workflows URL points at a dead address).
struct Wire {
    stack: Stack,
    service: WorkitemsProc,
    admin: Api,
}

async fn wire() -> TestResult<Wire> {
    let stack = boot_base().await?;
    let (service_token, service_id) = stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    stack
        .iam_state
        .store
        .grant_roles(service_id, &["delegation-reader".to_string()])
        .await?;
    let service = WorkitemsProc::spawn(&stack, &service_token, "http://127.0.0.1:1").await?;
    let admin = Api::new(&service.base, &stack.admin_token);
    Ok(Wire {
        stack,
        service,
        admin,
    })
}

/// Polls iam's audit trail until at least one deny entry of `action`
/// satisfies `keep`, with no principal filter — the guard's source-error
/// denials carry no principal id (the disabled principal's self-read failed
/// before the decision knew anything else), and the NATS-face denials land
/// asynchronously, so the action plus a predicate is the honest key. Takes
/// the iam coordinates directly so both the domain and the vertical stacks
/// can drive it.
async fn await_audit_deny_of_action(
    iam_base: &str,
    admin_token: &str,
    action: &str,
    keep: impl Fn(&Value) -> bool,
) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let response = reqwest::Client::new()
            .get(format!("{iam_base}/v0/audit"))
            .bearer_auth(admin_token)
            .query(&[("action", action.to_string())])
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            let entries = body["entries"].as_array().cloned().unwrap_or_default();
            if let Some(entry) = entries.iter().find(|entry| keep(entry)) {
                return Ok(entry.clone());
            }
        }
        if attempt > 50 {
            return Err(format!("no matching deny of `{action}` on the audit trail").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// S5 (ADR-0029 §10) — a project owner loses their Core identity: the
/// honest testable slice of "the guard denies the disabled/revoked principal
/// everywhere; the project stays administrable by org-admin". The owner here
/// is born disabled through iam's real admin door (`disabled` at creation —
/// one of its identity-state levers beside the mid-life F2 lifecycle routes,
/// `POST /v0/principals/{id}/disable`/`enable`, shipped with the iam
/// lifecycle hardening round): iam's exchange then refuses them outright
/// (403, "the principal is disabled") — they cannot authenticate at all. A
/// still-signed token minted through iam's own `TokenAuthority` — the exact
/// artifact the exchange mints for a live principal, standing in for a
/// token issued before a mid-life disable — is then denied by the workitems
/// guard on every project decision: iam refuses the fresh principal
/// self-read ("the principal is disabled"), the guard fails closed with
/// 503, audited.
/// The org-admin administrates the whole project surface meanwhile — read,
/// edit, the org-admin-only owner transfer (the honest way a disabled
/// principal comes to own a project: Factory never checks the new owner's
/// liveness, it sees a uuid), archive/restore, members and repository
/// references — and can transfer the ownership away again. No cleanup
/// cascade exists in v1: the disabled owner's row stands until an
/// org-admin moves it (ADR-0029 "Honest limitations").
#[tokio::test(flavor = "multi_thread")]
async fn the_disabled_owner_cannot_act_and_org_admin_administrates() -> TestResult {
    let wired = wire().await?;

    // the owner-to-be, born disabled through iam's real admin door
    let response = reqwest::Client::new()
        .post(format!("{}/v0/principals", wired.stack.iam_base))
        .bearer_auth(&wired.stack.admin_token)
        .json(&json!({
            "kind": "human",
            "name": "lost-owner",
            "password": "lost-owner-password",
            "disabled": true
        }))
        .send()
        .await?;
    assert!(
        response.status().is_success(),
        "the disabled principal is created"
    );
    let created: Value = response.json().await?;
    let lost_id: Uuid = created["id"].as_str().expect("an id").parse()?;

    // iam's exchange refuses them outright — the disabled principal cannot
    // authenticate at all
    let response = reqwest::Client::new()
        .post(format!("{}/v0/tokens/exchange", wired.stack.iam_base))
        .json(&json!({ "username": "lost-owner", "password": "lost-owner-password" }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::FORBIDDEN,
        "the exchange refuses the disabled principal"
    );
    let exchanged: Value = response.json().await?;
    assert!(
        exchanged["error"]
            .as_str()
            .unwrap_or_default()
            .contains("the principal is disabled"),
        "the refusal names the identity state: {exchanged}"
    );

    // the org-admin creates the project and transfers the ownership to the
    // disabled principal (org-admin only) — Factory never checks the new
    // owner's liveness: the project is now owned by a uuid whose decisions
    // all fail
    let (status, project) = wired
        .admin
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();
    let version = project["updated_at"]
        .as_str()
        .expect("a version")
        .to_string();
    let (status, transferred) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform", "owner_id": lost_id, "expected_updated_at": version }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{transferred}");
    assert_eq!(transferred["project"]["owner_id"], lost_id.to_string());

    // a still-signed token for the disabled principal — minted through iam's
    // own TokenAuthority, exactly what the exchange mints for a live
    // principal; it stands in for a token issued before a mid-life disable
    // (iam's F2 routes produce that state today; minting directly keeps
    // this slice on the one mechanism under test — the guard's fail-closed
    // refusal of the fresh principal read)
    let issued = wired
        .stack
        .iam_state
        .tokens
        .issue(aioverload_iam::token::TokenRequest {
            subject: lost_id,
            kind: aioverload_iam::principal::PrincipalKind::Human,
            scopes: &[],
            on_behalf_of: None,
            audience: None,
            payload_hash: None,
            ttl: std::time::Duration::from_secs(900),
        })?;
    let lost = Api::new(&wired.service.base, &issued.token);

    // every project decision of the disabled owner fails: iam refuses the
    // fresh principal self-read, the guard fails closed — audited on every
    // attempt
    for path in [
        format!("/v0/projects/{id}"),
        format!("/v0/projects/{id}/edit"),
        format!("/v0/projects/{id}/archive"),
        format!("/v0/projects/{id}/members"),
    ] {
        let (status, body) = if path.ends_with("/edit")
            || path.ends_with("/archive")
            || path.ends_with("/members")
        {
            lost.post(&path, &json!({})).await?
        } else {
            lost.get(&path).await?
        };
        assert_eq!(
            status,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "the disabled owner's decision fails closed: {body}"
        );
        assert!(
            body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("the principal read from the iam API failed"),
            "the failure names the refused principal read: {body}"
        );
    }
    await_audit_deny_of_action(
        &wired.stack.iam_base,
        &wired.stack.admin_token,
        "workitems.projects.get",
        |entry| {
            entry["kind"] == "deny"
                && entry["reason"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("the principal read from the iam API failed")
        },
    )
    .await?;

    // the org-admin administrates the whole surface meanwhile
    let (status, detail) = wired.admin.get(&format!("/v0/projects/{id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(detail["project"]["owner_id"], lost_id.to_string());
    let version = detail["project"]["updated_at"].as_str().expect("a version");
    let (status, edited) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform (administered)", "expected_updated_at": version }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the org-admin edits the metadata: {edited}"
    );
    let (_, helper) = wired
        .stack
        .create_human("helper", "helper-password")
        .await?;
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/members"),
            &json!({ "principal_id": helper }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the org-admin manages the members"
    );
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/members/remove"),
            &json!({ "principal_id": helper }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/repositories"),
            &json!({ "key": "platform", "provider": "github" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the org-admin manages the repository references"
    );
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/repositories/remove"),
            &json!({ "key": "platform" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, archived) = wired
        .admin
        .post(&format!("/v0/projects/{id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the org-admin archives");
    assert_eq!(archived["project"]["status"], "archived");
    let (status, restored) = wired
        .admin
        .post(&format!("/v0/projects/{id}/restore"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the org-admin restores");
    assert_eq!(restored["project"]["status"], "active");
    let version = restored["project"]["updated_at"]
        .as_str()
        .expect("a version");
    let (successor_token, successor_id) = wired
        .stack
        .create_human("successor", "successor-password")
        .await?;
    let (status, moved_on) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform (administered)", "owner_id": successor_id, "expected_updated_at": version }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the org-admin transfers the ownership away from the disabled uuid: {moved_on}"
    );
    assert_eq!(moved_on["project"]["owner_id"], successor_id.to_string());

    // the fresh owner — a live principal — decides again
    let successor = Api::new(&wired.service.base, &successor_token);
    let (status, _) = successor.get(&format!("/v0/projects/{id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the live owner reads");

    wired.stack.teardown().await;
    Ok(())
}

/// S9 (ADR-0029 §10) — the "deletion does not exist" posture: no project
/// delete route is declared on either face, and the guards enforce that
/// absence fail-closed — the HTTP face answers 403 with its undeclared-route
/// denial for both a delete-shaped path and the DELETE method, the NATS
/// command face denies a delete-shaped subject Final (silently — only the
/// audit trail shows it), and the committed contracts carry no delete
/// action, path or verb at all. (The archived twin of scenario 9 —
/// in-flight executions running to terminal, the workitems action effects
/// still landing, new starts refused at the gates — is
/// `project_items::archived_projects_refuse_work_entry_but_stay_open`.)
#[tokio::test(flavor = "multi_thread")]
async fn project_deletion_does_not_exist_on_either_face() -> TestResult {
    let wired = wire().await?;
    let (status, project) = wired
        .admin
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();

    // the HTTP face: a delete-shaped path is undeclared — the guard itself
    // fails closed, before any handler could exist
    let (status, body) = wired
        .admin
        .post(&format!("/v0/projects/{id}/delete"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains(&format!(
                "no action/resource contract is declared for POST /v0/projects/{id}/delete"
            )),
        "the denial names the undeclared route: {body}"
    );
    // the DELETE method on the resource path is undeclared too (only the
    // GET is declared)
    let response = reqwest::Client::new()
        .delete(format!("{}/v0/projects/{id}", wired.service.base))
        .bearer_auth(&wired.stack.admin_token)
        .send()
        .await?;
    assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
    let body: Value = response.json().await.unwrap_or(Value::Null);
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains(&format!(
                "no action/resource contract is declared for DELETE /v0/projects/{id}"
            )),
        "the denial names the undeclared method: {body}"
    );

    // the NATS face: a delete-shaped subject (inside the stream's project
    // arm, so the consumer really delivers it) is denied Final — silently,
    // no correlated reply — and the denial lands on the audit trail
    let subject =
        aioverload_workitems::commands::project_command_subject(Uuid::parse_str(&id)?, "delete")?;
    let envelope = EventEnvelope::new("test-client", json!({}));
    let command_id = envelope.id;
    let payload_bytes = serde_json::to_vec(&envelope)?;
    let hash = aioverload_events::command::payload_hash(&payload_bytes);
    let response = reqwest::Client::new()
        .post(format!("{}/v0/command-proofs", wired.stack.iam_base))
        .bearer_auth(&wired.stack.admin_token)
        .json(&json!({ "subject": subject.to_string(), "payload_hash": hash }))
        .send()
        .await?;
    assert!(response.status().is_success(), "the proof mint failed");
    let proof = response.json::<Value>().await?["proof"]
        .as_str()
        .expect("a proof")
        .to_string();
    let mut headers = async_nats::HeaderMap::new();
    headers.insert("x-aioverload-publisher-proof", proof.as_str());
    headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
    wired
        .stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, payload_bytes)
        .await?;
    let denial = await_audit_deny_of_action(
        &wired.stack.iam_base,
        &wired.stack.admin_token,
        "events.command.undeclared",
        |entry| {
            entry["context"]["face"] == "nats"
                && entry["context"]["subject"].as_str().unwrap_or_default() == subject.to_string()
        },
    )
    .await?;
    assert!(
        denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("no action/resource contract is declared"),
        "the NATS denial names the undeclared subject: {denial}"
    );

    // the committed contracts declare no delete at all — the drift gates
    // keep it that way
    let openapi = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contracts/openapi.json"),
    )?;
    assert!(
        !openapi.contains("workitems.projects.delete"),
        "no delete action is declared"
    );
    assert!(
        !openapi.contains("/v0/projects/{id}/delete"),
        "no delete path is declared"
    );
    let commands = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contracts/commands.json"),
    )?;
    assert!(
        !commands.contains("\"delete\""),
        "no delete verb is declared on the command face"
    );

    wired.stack.teardown().await;
    Ok(())
}

// ---------------------------------------------------------------------------
// The vertical wire (the acceptance suite's shape): the real
// launcher/sandbox/harness + the workflows service + the workitems service,
// with only the model endpoint simulated.
// ---------------------------------------------------------------------------

/// A vertical wire: the real launcher/sandbox/harness + the workflows
/// service + the workitems service.
struct VerticalWire {
    stack: integrated::IntegratedStack,
    model: integrated::FakeModel,
    workflows: WorkflowsService,
    service: WorkitemsProc,
}

async fn wire_vertical() -> TestResult<VerticalWire> {
    let docker = support::docker().await?;
    let model = integrated::FakeModel::start("fake-refinement-model").await?;
    let integrated_model = integrated::IntegratedModel {
        base_url: model.base.clone(),
        profile_id: "fake-refinement".to_string(),
        model: "fake-refinement-model".to_string(),
    };
    let stack = integrated::boot_integrated_stack(&docker, &integrated_model).await?;
    let workflows_token = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let workitems_token = stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    // the service introspects delegations for the NATS-face assignment: the
    // least-privilege delegation-reader role (ADR-0025 amendment)
    stack
        .grant_role("workitems-service", "delegation-reader")
        .await?;
    let workflows = WorkflowsService::boot_with(
        &stack.workflows_db_url,
        &stack.nats_url,
        &stack.iam_base,
        &stack.signing_public,
        stack.bus.clone(),
        &workflows_token,
        &stack.launcher_base,
    )
    .await?;
    // publish the story-refinement definition
    let admin = Api::new(&workflows.base, &stack.admin.token);
    let definition: Value = serde_json::from_str(DEFINITION)?;
    let (status, body) = admin
        .post("/v0/definitions", &json!({ "definition": definition }))
        .await?;
    if !status.is_success() {
        return Err(format!("the definition publish failed: {status} {body}").into());
    }
    let service = WorkitemsProc::spawn_with(
        &stack.workitems_db_url,
        &stack.nats_url,
        &stack.iam_base,
        &stack.signing_public,
        &workflows.base,
        &workitems_token,
    )
    .await?;
    Ok(VerticalWire {
        stack,
        model,
        workflows,
        service,
    })
}

/// Creates a project the caller owns, with the `platform` repository catalog
/// key registered on it (ADR-0029 §5, M4): the item fixtures' filing home.
async fn create_project(api: &Api, name: &str) -> TestResult<Value> {
    let (status, project) = api.post("/v0/projects", &json!({ "name": name })).await?;
    if !status.is_success() {
        return Err(format!("the project create failed: {status} {project}").into());
    }
    let id = project["id"].as_str().expect("an id").to_string();
    let (status, body) = api
        .post(
            &format!("/v0/projects/{id}/repositories"),
            &json!({ "key": "platform", "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the repository registration failed: {status} {body}").into());
    }
    Ok(project)
}

/// Creates an epic through the HTTP face, filed under the project.
async fn create_epic(api: &Api, project_id: &str, title: &str) -> TestResult<Value> {
    let (status, body) = api
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": title, "description": "the epic", "project_id": project_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the epic create failed: {status} {body}").into());
    }
    Ok(body)
}

/// Creates a story under an epic, in the epic's project.
async fn create_story(
    api: &Api,
    project_id: &str,
    epic_id: &str,
    title: &str,
) -> TestResult<Value> {
    let (status, body) = api
        .post(
            "/v0/items",
            &json!({ "type_name": "story", "parent_id": epic_id, "title": title, "description": "the story", "acceptance_criteria": "it works", "project_id": project_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the story create failed: {status} {body}").into());
    }
    Ok(body)
}

/// Polls the item detail until the status matches.
async fn wait_item(reporter: &Api, story_id: &str, want: &str) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (_, body) = reporter.get(&format!("/v0/items/{story_id}")).await?;
        if body["item"]["status"].as_str() == Some(want) {
            return Ok(body);
        }
        if attempt > 450 {
            return Err(format!("the item never reached `{want}`: {body}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// The effective status of an execution view: the engine status, except
/// that a `success` engine status yields the business outcome's terminal
/// status — the same reading the reconciler performs (factory.rs's shape).
fn effective_status(view: &Value) -> Option<String> {
    let engine = view["status"].as_str()?;
    if engine != "success" {
        return Some(engine.to_string());
    }
    match view["outcome"]["status"].as_str() {
        Some("completed") => Some("success".to_string()),
        Some("timed_out") => Some("timed_out".to_string()),
        Some("failed") | Some("rejected") => Some("error".to_string()),
        _ => None,
    }
}

/// Polls the authoritative execution read until the EFFECTIVE status
/// matches.
async fn wait_execution(admin: &Api, execution_id: &str, want: &str) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
        if status.is_success() && effective_status(&body).as_deref() == Some(want) {
            return Ok(body);
        }
        if attempt > 450 {
            return Err(format!("the execution never reached `{want}`: {body}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// S8 (ADR-0029 §10) — a member is removed while an agent execution of
/// theirs runs: the implemented semantics, pinned end to end. The in-flight
/// execution continues honestly (its delegation is Core's, untouched by
/// membership) and runs to terminal — the proposal lands through the
/// terminal action effect on the removed member's item. The removal changes
/// only the FUTURE gates: the removed member can no longer read the project
/// (the Cedar members arm no longer matches, audited) and can no longer
/// create items in it (the `project_member_allowed` predicate, audited) —
/// but their still-valid delegation keeps answering for RE-ASSIGNMENT of
/// the existing item, because `assign` is delegation-gated (delegator ==
/// reporter through iam introspection), not membership-gated (the §4
/// matrix: the membership gates are create and filing). Core's revocation
/// is what ends it: once iam revokes the delegation, the same re-assignment
/// is refused at validation.
///
/// Doc-vs-code note (recorded for the ADR amendment, not changed here):
/// ADR-0029 §10 scenario 8's "re-assignment fails validation" overclaims —
/// on the implemented design the re-assignment SUCCEEDS while the
/// delegation is valid; assignment rides the delegation (ops.rs
/// `assign_item` → `validate_delegation`), and no membership check exists
/// on it. The delegator's own item decisions (decide, read) ride the item
/// owner arm and stay open across the removal too.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_removed_mid_execution_gates_only_the_future() -> TestResult {
    let wired = wire_vertical().await?;

    // the owner owns the project; the MEMBER (not the owner) reports the
    // story and delegates — so the removal below removes someone whose
    // delegation and item live on
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = create_project(&owner, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let member = Api::new(&wired.service.base, &member_token);
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "the member joins");

    // the member (a project member) creates the story and reads the
    // project — both open before the removal
    let epic = create_epic(&member, &project_id, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&member, &project_id, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, _) = member.get(&format!("/v0/projects/{project_id}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the member reads the project before the removal"
    );

    // the member delegates to an agent and assigns: the analysis execution
    // starts and is held mid-flight at its model call (the deterministic
    // gate), its environment open
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("implementer", &member_token, &["events.agent"])
        .await?;
    wired.model.arm();
    let (status, assigned) = member
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{assigned}");
    assert_eq!(assigned["status"], "in_progress");
    let analysis_execution = assigned["analysis_execution_id"]
        .as_str()
        .expect("an execution id")
        .to_string();
    let mut attempt = 0;
    loop {
        attempt += 1;
        let envs = wired.stack.run_env_names().await?;
        if !envs.is_empty() {
            break;
        }
        if attempt > 150 {
            return Err(
                "the run environment never appeared — the execution is not in flight".into(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // the owner removes the member while the execution runs — a real
    // effect, its event on the wire
    let mut removals = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.project_member.removed".to_string())
        .await?;
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{project_id}/members/remove"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the owner removes the member"
    );
    let removed_event = {
        let reply = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            use futures::StreamExt;
            removals.next().await
        })
        .await
        .map_err(|_| "the member_removed event never arrived")?
        .ok_or_else(|| "the member_removed subscription ended".to_string())?;
        let envelope: EventEnvelope<Value> = serde_json::from_slice(&reply.payload)?;
        envelope
    };
    assert_eq!(
        removed_event.payload["principal_id"],
        member_id.to_string(),
        "the removal event names the member"
    );

    // the removal changed the future gates: the project read denies (the
    // Cedar members arm no longer matches), audited; the item create denies
    // (the membership predicate), audited
    let (status, body) = member.get(&format!("/v0/projects/{project_id}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the removed member cannot read the project: {body}"
    );
    await_audit_deny_of_action(
        &wired.stack.iam_base,
        &wired.stack.admin.token,
        "workitems.projects.get",
        |entry| entry["kind"] == "deny" && entry["principal_id"] == member_id.to_string(),
    )
    .await?;
    let (status, body) = member
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Too late", "project_id": project_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the removed member cannot create items in the project: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("membership-gated"),
        "the create denial names the membership gate: {body}"
    );
    await_audit_deny_of_action(
        &wired.stack.iam_base,
        &wired.stack.admin.token,
        "workitems.items.create",
        |entry| entry["kind"] == "deny" && entry["principal_id"] == member_id.to_string(),
    )
    .await?;

    // the in-flight execution continues honestly: released from the gate,
    // it runs to terminal — the authoritative execution read proves it —
    // and the proposal lands on the removed member's item; the read below
    // rides the member's own token (the item owner arm stays open across
    // the removal)
    wired.model.release();
    let workflows_admin = Api::new(&wired.workflows.base, &wired.stack.admin.token);
    wait_execution(&workflows_admin, &analysis_execution, "success").await?;
    let in_review = wait_item(&member, &story_id, "in_review").await?;
    let activity = in_review["activity"].as_array().expect("activity");
    let kinds = activity
        .iter()
        .map(|row| row["kind"].as_str().unwrap_or_default())
        .collect::<Vec<_>>();
    assert_eq!(
        kinds,
        vec!["created", "assigned", "proposal_recorded"],
        "the in-flight execution landed its proposal: {in_review}"
    );
    let proposals = in_review["proposals"].as_array().expect("proposals");
    assert_eq!(proposals.len(), 1, "exactly one proposal");
    assert_eq!(proposals[0]["body"], integrated::ANSWER_TEXT);
    let executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1::uuid")
            .bind(&analysis_execution)
            .fetch_one(&wired.stack.workflows_pool)
            .await?;
    assert_eq!(executions.0, 1, "the in-flight execution ran to terminal");

    // the removed member still decides their own item (the item owner arm)
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": false, "comment": "not with this membership" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");

    // the still-valid delegation keeps answering for re-assignment — the
    // pin: assign is delegation-gated, not membership-gated
    let (status, reassigned) = member
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the removed member's still-valid delegation re-assigns the item: {reassigned}"
    );
    assert_eq!(reassigned["status"], "in_progress");
    assert_eq!(reassigned["assignment_seq"], 2, "a new assignment");
    let second_analysis = reassigned["analysis_execution_id"]
        .as_str()
        .expect("an execution id")
        .to_string();
    assert_ne!(second_analysis, analysis_execution, "a new execution");
    // the second analysis of the removed member's item runs to terminal too
    let in_review = wait_item(&member, &story_id, "in_review").await?;
    assert_eq!(
        in_review["proposals"].as_array().expect("proposals").len(),
        2,
        "the second analysis landed its proposal"
    );
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": false, "comment": "still not with this membership" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");

    // Core's revocation is what ends the re-assignment: iam revokes the
    // delegation (the delegator's own door), and the same assign is refused
    // at validation
    let response = reqwest::Client::new()
        .post(format!(
            "{}/v0/delegations/{delegation_id}/revoke",
            wired.stack.iam_base
        ))
        .bearer_auth(&member_token)
        .send()
        .await?;
    assert!(
        response.status().is_success(),
        "the delegation revocation failed: {}",
        response.text().await?
    );
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the revoked delegation refuses the re-assignment: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("the delegation is revoked"),
        "the refusal names the revocation: {body}"
    );
    let (_, detail) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(
        detail["item"]["status"], "ready",
        "the refused assignment committed nothing: {detail}"
    );

    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}
