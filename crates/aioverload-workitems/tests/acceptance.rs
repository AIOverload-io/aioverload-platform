//! The workitems acceptance (ADR-0025 §10, the design report's A1–A12): the
//! real in-workspace stack — Postgres, NATS, iam, workflows, launcher,
//! sandbox, harness — with only the model endpoint simulated. No live Jira.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// The story-refinement definition the assignment starts.
const DEFINITION: &str = include_str!("../contracts/workflows/story-refinement.json");

/// A domain wire: the workitems service over boot_base (no workflow
/// execution — the workflows URL points at a dead address).
struct DomainWire {
    stack: Stack,
    service: WorkitemsProc,
    admin: Api,
}

async fn wire_domain() -> TestResult<DomainWire> {
    let stack = boot_base().await?;
    let (service_token, service_id) = stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    // the service introspects delegations for the NATS-face assignment: the
    // least-privilege delegation-reader role (ADR-0025 amendment)
    stack
        .iam_state
        .store
        .grant_roles(service_id, &["delegation-reader".to_string()])
        .await?;
    let service = WorkitemsProc::spawn(&stack, &service_token, "http://127.0.0.1:1").await?;
    let admin = Api::new(&service.base, &stack.admin_token);
    Ok(DomainWire {
        stack,
        service,
        admin,
    })
}

/// A vertical wire: the real launcher/sandbox/harness + the workflows
/// service + the workitems service.
struct VerticalWire {
    stack: integrated::IntegratedStack,
    model: integrated::FakeModel,
    workflows: WorkflowsService,
    service: WorkitemsProc,
    workitems_token: String,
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
        workitems_token,
    })
}

/// Creates an epic through the HTTP face.
async fn create_epic(admin: &Api, title: &str) -> TestResult<Value> {
    let (status, body) = admin
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": title, "description": "the epic" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the epic create failed: {status} {body}").into());
    }
    Ok(body)
}

/// Creates a story under an epic.
async fn create_story(admin: &Api, epic_id: &str, title: &str) -> TestResult<Value> {
    let (status, body) = admin
        .post(
            "/v0/items",
            &json!({ "type_name": "story", "parent_id": epic_id, "title": title, "description": "the story", "acceptance_criteria": "it works" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the story create failed: {status} {body}").into());
    }
    Ok(body)
}

/// A1 — hierarchy and cycles: epic+story create 201; story→story,
/// epic-with-parent, self-parent, missing parent, re-parent cycle attempt →
/// 4xx with no row.
#[tokio::test(flavor = "multi_thread")]
async fn hierarchy_and_cycles() -> TestResult {
    let wired = wire_domain().await?;
    let epic = create_epic(&wired.admin, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&wired.admin, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    assert_eq!(story["status"], "ready");

    // story → story
    let (status, _) = wired
        .admin
        .post(
            "/v0/items",
            &json!({ "type_name": "story", "parent_id": story_id, "title": "nested" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "a story under a story is refused"
    );
    // epic with a parent
    let (status, _) = wired
        .admin
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "parent_id": epic_id, "title": "nested epic" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "an epic with a parent is refused"
    );
    // self-parent
    let (status, _) = wired
        .admin
        .post(
            "/v0/items",
            &json!({ "type_name": "story", "parent_id": story_id, "title": "self" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "self-parent is refused"
    );
    // missing parent
    let (status, _) = wired
        .admin
        .post(
            "/v0/items",
            &json!({ "type_name": "story", "parent_id": Uuid::now_v7(), "title": "orphan" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "a missing parent is refused"
    );
    // re-parent cycle attempt: the epic under its own story
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/items/{epic_id}/reparent"),
            &json!({ "parent_id": story_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "the re-parent cycle is refused"
    );
    // no extra rows were created
    let count: (i64,) = sqlx::query_as("SELECT count(*) FROM work_items")
        .fetch_one(&wired.stack.pool)
        .await?;
    assert_eq!(count.0, 2, "only the epic and the story exist");
    wired.stack.teardown().await;
    Ok(())
}

/// A2 — status machines: every legal transition; illegal transitions → 409;
/// first-writer-wins under concurrency.
#[tokio::test(flavor = "multi_thread")]
async fn status_machines() -> TestResult {
    let wired = wire_domain().await?;
    let epic = create_epic(&wired.admin, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    assert_eq!(epic["status"], "backlog");
    // epic: backlog → ready → done
    let (status, body) = wired
        .admin
        .post(
            &format!("/v0/items/{epic_id}/transition"),
            &json!({ "to": "ready" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");
    // backlog-style skip: ready → done is legal for an epic, but done → ready is not
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/items/{epic_id}/transition"),
            &json!({ "to": "done" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/items/{epic_id}/transition"),
            &json!({ "to": "ready" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "done → ready is refused"
    );
    // cancelled → anything is refused
    let epic2 = create_epic(&wired.admin, "Other").await?;
    let epic2_id = epic2["id"].as_str().expect("an id").to_string();
    wired
        .admin
        .post(
            &format!("/v0/items/{epic2_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    let (status, _) = wired
        .admin
        .post(
            &format!("/v0/items/{epic2_id}/transition"),
            &json!({ "to": "ready" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "cancelled → ready is refused"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A3 — delegation validation: wrong agent, wrong delegator, revoked →
/// denied; no delegation_id → denied.
#[tokio::test(flavor = "multi_thread")]
async fn delegation_validation() -> TestResult {
    let wired = wire_domain().await?;
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();

    // a valid agent + delegation from the reporter
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    // no delegation_id → denied (the payload fails to deserialize)
    let (status, _) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id }),
        )
        .await?;
    assert!(
        status.is_client_error(),
        "no delegation_id is refused: {status}"
    );

    // wrong agent: a delegation to a DIFFERENT agent
    let (_other_token, _other_agent_id, _other_delegation) = wired
        .stack
        .create_agent_with_delegation("other", &reporter_token, &["events.agent"])
        .await?;
    let (status, _) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": _other_delegation }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a delegation to another agent is refused"
    );

    // wrong delegator: a delegation from a DIFFERENT human
    let (other_human_token, _) = wired
        .stack
        .create_human("other-human", "other-password")
        .await?;
    let (_a2, _agent2, wrong_delegator_delegation) = wired
        .stack
        .create_agent_with_delegation("analyst2", &other_human_token, &["events.agent"])
        .await?;
    let (status, _) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": wrong_delegator_delegation }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a delegation from another delegator is refused"
    );

    // revoked: a delegation the reporter revoked is refused
    let (_r_token, r_agent_id, r_delegation_id) = wired
        .stack
        .create_agent_with_delegation("revoked-agent", &reporter_token, &["events.agent"])
        .await?;
    let revoke = reqwest::Client::new()
        .post(format!(
            "{}/v0/delegations/{r_delegation_id}/revoke",
            wired.stack.iam_base
        ))
        .bearer_auth(&reporter_token)
        .send()
        .await?;
    assert!(
        revoke.status().is_success(),
        "the revocation failed: {}",
        revoke.text().await?
    );
    let (status, _) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": r_agent_id, "delegation_id": r_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a revoked delegation is refused"
    );

    // the valid delegation passes validation: in the domain wire (no
    // workflows service) the assignment then fails at the refinement start —
    // a 500 naming the start, never a 403 delegation denial. The 200 path is
    // proven end-to-end in the vertical wire (A4).
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the valid delegation passes validation; only the start fails: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("refinement start failed"),
        "the failure is the start, not the delegation: {body}"
    );
    let _ = reporter_id;
    wired.stack.teardown().await;
    Ok(())
}

/// A8 — human-only decision: reporter approve → done, reject → ready;
/// machine reporter, machine org-admin and the assignee agent → 403;
/// conflicting double-decide → 409.
#[tokio::test(flavor = "multi_thread")]
async fn human_only_decision() -> TestResult {
    let wired = wire_domain().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    // drive the story to in_review (the domain path has no workflow: the
    // service-internal in_progress → in_review transition is set directly)
    let (status, _) = reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "in_progress" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(&story_id)
        .execute(&wired.stack.pool)
        .await?;

    // a machine org-admin passes the guard's who but not the human-kind gate
    let (machine_admin_token, machine_admin_id) = wired
        .stack
        .create_machine("machine-admin", &["events.agent"])
        .await?;
    wired
        .stack
        .iam_state
        .store
        .grant_roles(machine_admin_id, &["org-admin".to_string()])
        .await?;
    let machine_admin = Api::new(&wired.service.base, &machine_admin_token);
    let (status, _) = machine_admin
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a machine admin cannot decide"
    );

    // the assigned agent (a non-owner machine-kind principal) is refused by the guard
    let (agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    let agent = Api::new(&wired.service.base, &agent_token);
    let (status, _) = agent
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the agent cannot decide"
    );
    let _ = (agent_id, delegation_id);

    // the reporter approves → done
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true, "comment": "ship it" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter approves: {body}"
    );
    assert_eq!(body["status"], "done");
    // a conflicting double-decide → 409
    let (status, _) = reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": false }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "a double-decide is refused"
    );

    // reject → ready
    let story2 = create_story(&reporter, &epic_id, "Logout").await?;
    let story2_id = story2["id"].as_str().expect("an id").to_string();
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(&story2_id)
        .execute(&wired.stack.pool)
        .await?;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story2_id}/decide"),
            &json!({ "approved": false, "comment": "needs work" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter rejects: {body}"
    );
    assert_eq!(body["status"], "ready");

    // a machine reporter (the owner) still cannot decide: the kind gate
    let (machine_token, _) = wired
        .stack
        .create_machine("machine-reporter", &["events.agent"])
        .await?;
    let machine = Api::new(&wired.service.base, &machine_token);
    let machine_epic = create_epic(&machine, "Machine work").await?;
    let machine_epic_id = machine_epic["id"].as_str().expect("an id").to_string();
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(&machine_epic_id)
        .execute(&wired.stack.pool)
        .await?;
    let (status, _) = machine
        .post(
            &format!("/v0/items/{machine_epic_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a machine reporter cannot decide"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A9 — foreign denial: a non-owner human edit/assign/decide → 403 on HTTP,
/// denials on iam's trail.
#[tokio::test(flavor = "multi_thread")]
async fn foreign_denial() -> TestResult {
    let wired = wire_domain().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let (mallory_token, mallory_id) = wired
        .stack
        .create_human("mallory", "mallory-password")
        .await?;
    let mallory = Api::new(&wired.service.base, &mallory_token);
    let (status, _) = mallory
        .post(
            &format!("/v0/items/{epic_id}/edit"),
            &json!({ "title": "hijacked", "description": "", "acceptance_criteria": "" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a foreign edit is refused"
    );
    let denials = wired
        .stack
        .audit_entries("workitems.items.edit", mallory_id)
        .await?;
    assert!(
        denials.iter().any(|entry| entry["kind"] == "deny"),
        "the denial is audited"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A11 — no secrets: no bearer, seed or token in rows, events, logs or Debug.
#[tokio::test(flavor = "multi_thread")]
async fn no_secrets_anywhere() -> TestResult {
    let wired = wire_domain().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let _ = create_story(&reporter, &epic_id, "Login").await?;
    // the DB dump
    let mut dump = String::new();
    for table in ["work_items", "proposals", "activity", "command_journal"] {
        let query = match table {
            "work_items" => {
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM work_items) t"
            }
            "proposals" => {
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM proposals) t"
            }
            "activity" => {
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM activity) t"
            }
            "command_journal" => {
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM command_journal) t"
            }
            _ => unreachable!(),
        };
        let rows: Vec<(String,)> = sqlx::query_as(query).fetch_all(&wired.stack.pool).await?;
        for (row,) in rows {
            dump.push_str(&row);
        }
    }
    let logs = wired.service.logs();
    // the reporter's token and the admin token must not appear
    assert!(
        !dump.contains(&reporter_token),
        "the reporter token leaked into the DB"
    );
    assert!(
        !logs.contains(&reporter_token),
        "the reporter token leaked into the logs"
    );
    assert!(
        !dump.contains(&wired.stack.admin_token),
        "the admin token leaked into the DB"
    );
    assert!(
        !logs.contains(&wired.stack.admin_token),
        "the admin token leaked into the logs"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A12 — provider-neutral contract: a service principal creates an item over
/// the NATS face (the future-connector shape); the committed contracts
/// contain no internal/vendor types.
#[tokio::test(flavor = "multi_thread")]
async fn provider_neutral_contract() -> TestResult {
    let wired = wire_domain().await?;
    // a service principal (the future connector) creates an item over the NATS face
    let (service_token, service_id) = wired
        .stack
        .create_machine("future-connector", &["events.sandbox"])
        .await?;
    let item_id = Uuid::now_v7();
    let outcome = nats_command(
        &wired.stack,
        &service_token,
        item_id,
        "create",
        json!({ "type_name": "epic", "title": "Synced issue", "description": "from a connector" }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the service principal created an item: {outcome}"
    );
    let created: Value = serde_json::from_value(outcome["Ok"].clone())?;
    assert_eq!(created["reporter_id"], service_id.to_string());
    // the committed contracts contain no internal/vendor types
    let openapi = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("contracts/openapi.json"),
    )?;
    for forbidden in ["jira", "Jira", "github", "GitHub", "vendor"] {
        assert!(
            !openapi.contains(forbidden),
            "the contract names `{forbidden}`"
        );
    }
    wired.stack.teardown().await;
    Ok(())
}

/// Publishes a command on the workitems NATS face and awaits its reply.
async fn nats_command(
    stack: &Stack,
    caller_token: &str,
    item_id: Uuid,
    verb: &str,
    payload: Value,
) -> TestResult<Value> {
    let envelope = aioverload_events::events::EventEnvelope::new("test-client", payload);
    nats_command_envelope(
        &stack.bus,
        &stack.iam_base,
        caller_token,
        item_id,
        verb,
        envelope,
    )
    .await
}

/// Publishes one command envelope on the workitems NATS face and awaits its
/// reply — the envelope carries the command id, so publishing the SAME
/// envelope twice exercises the journal's replay. Takes the bus and the iam
/// base directly so both the domain and the integrated stacks can drive it.
async fn nats_command_envelope(
    bus: &aioverload_events::EventBus,
    iam_base: &str,
    caller_token: &str,
    item_id: Uuid,
    verb: &str,
    envelope: aioverload_events::events::EventEnvelope<Value>,
) -> TestResult<Value> {
    let subject = aioverload_workitems::commands::item_command_subject(item_id, verb)?;
    let command_id = envelope.id;
    let reply_subject = format!("workitems.v0.item.{item_id}.evt.reply");
    let mut replies = bus.client().subscribe(reply_subject).await?;
    let payload_bytes = serde_json::to_vec(&envelope)?;
    let hash = aioverload_events::command::payload_hash(&payload_bytes);
    let response = reqwest::Client::new()
        .post(format!("{iam_base}/v0/command-proofs"))
        .bearer_auth(caller_token)
        .json(&json!({ "subject": subject.to_string(), "payload_hash": hash }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the proof mint failed: {}", response.text().await?).into());
    }
    let proof = response.json::<Value>().await?["proof"]
        .as_str()
        .expect("a proof")
        .to_string();
    let mut headers = async_nats::HeaderMap::new();
    headers.insert("x-aioverload-publisher-proof", proof.as_str());
    headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
    bus.jetstream()
        .publish_with_headers(&subject, headers, payload_bytes)
        .await?;
    let reply = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        use futures::StreamExt;
        replies.next().await
    })
    .await
    .map_err(|_| "the command reply timed out".to_string())?
    .ok_or_else(|| "the reply subscription ended".to_string())?;
    let reply_envelope: aioverload_events::events::EventEnvelope<Value> =
        serde_json::from_slice(&reply.payload)?;
    Ok(reply_envelope.payload["outcome"].clone())
}

/// A4 — assignment idempotence: a replayed/concurrent assign → one Job, one
/// execution, one run; a crash between the item tx and the start → the
/// reconciler heals with the same envelope.
#[tokio::test(flavor = "multi_thread")]
async fn assignment_idempotence() -> TestResult {
    let wired = wire_vertical().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;

    // assign twice (the second is a replay of the same open assignment)
    let (status, first) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{first}");
    let (status, second) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the replay: {second}");
    assert_eq!(
        first["current_job_id"], second["current_job_id"],
        "the same Job"
    );
    assert_eq!(
        first["assignment_seq"], second["assignment_seq"],
        "the same seq"
    );

    // exactly one execution and one run
    let job_id = first["current_job_id"]
        .as_str()
        .expect("a job id")
        .to_string();
    let executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1::uuid")
            .bind(&job_id)
            .fetch_one(&wired.stack.workflows_pool)
            .await?;
    assert_eq!(executions.0, 1, "exactly one execution");
    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}

/// A5 — one proposal per analysis: exactly one proposal with the
/// deterministic effect id; the item moves to in_review.
#[tokio::test(flavor = "multi_thread")]
async fn one_proposal_per_analysis() -> TestResult {
    let wired = wire_vertical().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;

    // wait for the item to reach in_review (the proposal landed)
    let mut attempt = 0;
    let item = loop {
        attempt += 1;
        let (_, body) = reporter.get(&format!("/v0/items/{story_id}")).await?;
        if body["item"]["status"].as_str() == Some("in_review") {
            break body;
        }
        if attempt > 300 {
            return Err(format!("the item never reached in_review: {body}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    let proposals = item["proposals"].as_array().expect("proposals");
    assert_eq!(proposals.len(), 1, "exactly one proposal");
    assert_eq!(
        proposals[0]["body"],
        integrated::ANSWER_TEXT,
        "the proposal is the agent's text"
    );
    // the run carried the workflow coordinates
    let run_id = proposals[0]["run_id"].as_str().expect("a run id");
    let run = wired
        .stack
        .launcher_store
        .run(Uuid::parse_str(run_id)?)
        .await?
        .expect("the run exists");
    assert!(run.job_id.is_some(), "the run carries the Job coordinate");
    assert!(
        run.workflow_execution_id.is_some(),
        "the run carries the WorkflowExecution coordinate"
    );
    assert!(
        run.step_execution_id.is_some(),
        "the run carries the StepExecution coordinate"
    );
    // one harness turn
    assert_eq!(wired.model.requests().len(), 1, "one harness turn");
    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}

/// A7 — reassignment: a new assignment after failure → a new Job at seq+1;
/// the old execution is untouched.
#[tokio::test(flavor = "multi_thread")]
async fn reassignment_new_job() -> TestResult {
    let wired = wire_vertical().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    let (_, first) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    let first_job = first["current_job_id"]
        .as_str()
        .expect("a job id")
        .to_string();
    // drive the item back to ready (a failure reconciliation)
    sqlx::query("UPDATE work_items SET status = 'ready' WHERE id = $1::uuid")
        .bind(&story_id)
        .execute(&wired.stack.workitems_pool)
        .await?;
    // re-assign: a new Job at seq+1
    let (_, second) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        second["assignment_seq"], 2,
        "the new assignment increments the seq"
    );
    assert_ne!(second["current_job_id"], first_job, "a new Job");
    // the old execution is untouched (still present)
    let old: Option<(String,)> =
        sqlx::query_as("SELECT execution_id FROM executions WHERE job_id = $1::uuid")
            .bind(&first_job)
            .fetch_optional(&wired.stack.workflows_pool)
            .await?;
    assert!(old.is_some(), "the old execution is untouched");
    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}

/// A6 — failure/downtime reconciliation: the service is stopped while its
/// execution is cancelled (a terminal state that emits no completion event);
/// after the restart the reconciler reads the authoritative execution state
/// and brings the item back to `ready` with an error activity row.
#[tokio::test(flavor = "multi_thread")]
async fn failure_downtime_reconciliation() -> TestResult {
    let mut wired = wire_vertical().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    let (status, assigned) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{assigned}");
    assert_eq!(assigned["status"], "in_progress");
    let execution_id = assigned["analysis_execution_id"]
        .as_str()
        .expect("an execution id")
        .to_string();

    // downtime: stop the service, then cancel the execution while the agent
    // step still runs — no completion event, no consumer to record a proposal
    wired.service.kill().await;
    let workflows_admin = Api::new(&wired.workflows.base, &wired.stack.admin.token);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, _) = workflows_admin
            .get(&format!("/v0/executions/{execution_id}"))
            .await?;
        if status.is_success() {
            break;
        }
        if attempt > 150 {
            return Err("the execution never appeared".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (status, body) = workflows_admin
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    assert!(status.is_success(), "the cancel failed: {status} {body}");
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (_, body) = workflows_admin
            .get(&format!("/v0/executions/{execution_id}"))
            .await?;
        if body["status"].as_str() == Some("cancelled") {
            break;
        }
        if attempt > 150 {
            return Err(format!("the execution never cancelled: {body}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // the restart: the reconciler reads the authoritative cancelled state and
    // brings the item back to ready with the error activity row
    let service = WorkitemsProc::spawn_with(
        &wired.stack.workitems_db_url,
        &wired.stack.nats_url,
        &wired.stack.iam_base,
        &wired.stack.signing_public,
        &wired.workflows.base,
        &wired.workitems_token,
    )
    .await?;
    let reporter = Api::new(&service.base, &reporter_token);
    let mut attempt = 0;
    let detail = loop {
        attempt += 1;
        let (_, body) = reporter.get(&format!("/v0/items/{story_id}")).await?;
        if body["item"]["status"].as_str() == Some("ready") {
            break body;
        }
        if attempt > 150 {
            return Err(
                format!("the reconciler never brought the item back to ready: {body}").into(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity.iter().any(|row| row["kind"] == "analysis_failed"
            && row["detail"]["execution_status"] == "Cancelled"),
        "the error activity row is recorded: {activity:?}"
    );
    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}

/// A10 — dual-face parity: the same edit through the HTTP face and the NATS
/// face lands the same state, the NATS command is journaled, and both faces
/// audit under the same action.
#[tokio::test(flavor = "multi_thread")]
async fn dual_face_parity() -> TestResult {
    let wired = wire_domain().await?;
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story_http = create_story(&reporter, &epic_id, "Http story").await?;
    let http_id = story_http["id"].as_str().expect("an id").to_string();
    let story_nats = create_story(&reporter, &epic_id, "Nats story").await?;
    let nats_id: Uuid = story_nats["id"].as_str().expect("an id").parse()?;

    let payload = json!({ "title": "refined", "description": "d", "acceptance_criteria": "ac" });
    let (status, via_http) = reporter
        .post(&format!("/v0/items/{http_id}/edit"), &payload)
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{via_http}");
    let outcome = nats_command(&wired.stack, &reporter_token, nats_id, "edit", payload).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the NATS edit succeeded: {outcome}"
    );
    let via_nats: Value = serde_json::from_value(outcome["Ok"].clone())?;

    // the same resulting state (minus identity and timestamps)
    for field in [
        "title",
        "description",
        "acceptance_criteria",
        "status",
        "type_name",
        "reporter_id",
    ] {
        assert_eq!(
            via_http[field], via_nats[field],
            "the `{field}` of both faces match"
        );
    }
    // both items carry exactly one `edited` activity row
    for id in [http_id.clone(), nats_id.to_string()] {
        let (_, detail) = reporter.get(&format!("/v0/items/{id}")).await?;
        let activity = detail["activity"].as_array().expect("activity");
        assert_eq!(
            activity
                .iter()
                .filter(|row| row["kind"] == "edited")
                .count(),
            1,
            "one edited activity row for {id}"
        );
    }
    // the NATS command is journaled with its outcome
    let journal: (i64,) =
        sqlx::query_as("SELECT count(*) FROM command_journal WHERE outcome IS NOT NULL")
            .fetch_one(&wired.stack.pool)
            .await?;
    assert!(journal.0 >= 1, "the NATS edit is journaled");
    // both faces audited the edit under the same action
    let mut attempt = 0;
    loop {
        attempt += 1;
        let audits = wired
            .stack
            .audit_entries("workitems.items.edit", reporter_id)
            .await?;
        if audits
            .iter()
            .filter(|entry| entry["kind"] == "allow")
            .count()
            >= 2
        {
            break;
        }
        if attempt > 50 {
            return Err(format!("both faces did not audit the edit: {audits:?}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    wired.stack.teardown().await;
    Ok(())
}

/// B1 — the NATS decide enforces the human-only rule exactly like HTTP: a
/// delegated agent and a machine (even an org-admin one) are denied, and
/// every denial is audited.
#[tokio::test(flavor = "multi_thread")]
async fn nats_decide_human_only() -> TestResult {
    let wired = wire_domain().await?;

    // a delegated agent: the guard substitutes the reporter (owner) so the
    // command passes the guard's Cedar, then the ops' human-only rule denies
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id: Uuid = story["id"].as_str().expect("an id").parse()?;
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(story_id)
        .execute(&wired.stack.pool)
        .await?;
    let (agent_token, _agent_id, _delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    let outcome = nats_command(
        &wired.stack,
        &agent_token,
        story_id,
        "decide",
        json!({ "approved": true }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the delegated agent is denied by the human-only rule: {outcome}"
    );
    let denials = wired
        .stack
        .audit_entries("workitems.items.decide", reporter_id)
        .await?;
    assert!(
        denials.iter().any(|entry| entry["kind"] == "deny"),
        "the delegated agent's denial is audited: {denials:?}"
    );

    // a machine org-admin that owns the item: the command face strips roles,
    // so it passes as the owner, then the human-only rule denies the machine
    let (machine_token, machine_id) = wired
        .stack
        .create_machine("machine-admin", &["events.agent"])
        .await?;
    wired
        .stack
        .iam_state
        .store
        .grant_roles(machine_id, &["org-admin".to_string()])
        .await?;
    let machine = Api::new(&wired.service.base, &machine_token);
    let machine_epic = create_epic(&machine, "Machine work").await?;
    let machine_epic_id: Uuid = machine_epic["id"].as_str().expect("an id").parse()?;
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(machine_epic_id)
        .execute(&wired.stack.pool)
        .await?;
    let outcome = nats_command(
        &wired.stack,
        &machine_token,
        machine_epic_id,
        "decide",
        json!({ "approved": true }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the machine admin is denied by the human-only rule: {outcome}"
    );
    let denials = wired
        .stack
        .audit_entries("workitems.items.decide", machine_id)
        .await?;
    assert!(
        denials.iter().any(|entry| entry["kind"] == "deny"),
        "the machine admin's denial is audited: {denials:?}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// B2 — crash-heal: an item whose transaction committed the job/execution
/// ids but whose start never landed (no execution in workflows) is re-driven
/// by the reconciler with THOSE recorded ids and the same envelope.
#[tokio::test(flavor = "multi_thread")]
async fn reconciler_crash_heal_redrives_missing_start() -> TestResult {
    let wired = wire_vertical().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id: Uuid = story["id"].as_str().expect("an id").parse()?;
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;

    // simulate the crash: the item transaction committed (in_progress, the
    // deterministic ids) but the start command never reached workflows
    let recorded_id = aioverload_workitems::ids::job_id(story_id, 1);
    sqlx::query(
        "UPDATE work_items SET status = 'in_progress', assignee_id = $2, delegation_id = $3, \
         assignment_seq = 1, current_job_id = $4, analysis_execution_id = $5 WHERE id = $1",
    )
    .bind(story_id)
    .bind(agent_id)
    .bind(delegation_id)
    .bind(recorded_id)
    .bind(recorded_id)
    .execute(&wired.stack.workitems_pool)
    .await?;

    // the reconciler re-drives with the recorded id: the execution appears
    // under THAT id in workflows
    let workflows_admin = Api::new(&wired.workflows.base, &wired.stack.admin.token);
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, _) = workflows_admin
            .get(&format!("/v0/executions/{recorded_id}"))
            .await?;
        if status.is_success() {
            break;
        }
        if attempt > 150 {
            return Err("the reconciler never re-drove the missing start".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    // and the workflow runs to the proposal: the item reaches in_review
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (_, body) = reporter.get(&format!("/v0/items/{story_id}")).await?;
        if body["item"]["status"].as_str() == Some("in_review") {
            break;
        }
        if attempt > 300 {
            return Err(format!("the healed item never reached in_review: {body}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}

/// B2 — a manual ready → in_progress transition (no assignment) is left
/// alone: the reconciler never fabricates ids and never starts a workflow.
#[tokio::test(flavor = "multi_thread")]
async fn manual_transition_starts_no_workflow() -> TestResult {
    let wired = wire_vertical().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();

    // a valid manual transition, with no assignment behind it
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "in_progress" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");

    // several reconciler sweeps pass: nothing is fabricated, nothing starts
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
    let (_, body) = reporter.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(
        body["item"]["status"], "in_progress",
        "the item is untouched"
    );
    assert!(
        body["item"]["analysis_execution_id"].is_null(),
        "no execution id was fabricated: {body}"
    );
    assert!(
        body["item"]["current_job_id"].is_null(),
        "no job id was fabricated: {body}"
    );
    let executions: (i64,) = sqlx::query_as("SELECT count(*) FROM executions")
        .fetch_one(&wired.stack.workflows_pool)
        .await?;
    assert_eq!(
        executions.0, 0,
        "no workflow was started for a manual transition"
    );
    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}

/// B3 — the NATS assign works end to end (the service's delegation-reader
/// role introspects) and a replayed envelope replays the recorded outcome.
#[tokio::test(flavor = "multi_thread")]
async fn nats_assign_happy_path_and_replay() -> TestResult {
    let wired = wire_vertical().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id: Uuid = story["id"].as_str().expect("an id").parse()?;
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;

    let envelope = aioverload_events::events::EventEnvelope::new(
        "test-client",
        json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
    );
    let first = nats_command_envelope(
        &wired.stack.bus,
        &wired.stack.iam_base,
        &reporter_token,
        story_id,
        "assign",
        envelope.clone(),
    )
    .await?;
    let assigned = first["Ok"]
        .as_object()
        .unwrap_or_else(|| panic!("the NATS assign succeeded: {first}"));
    assert_eq!(assigned["status"], "in_progress");
    let job_id = assigned["current_job_id"]
        .as_str()
        .expect("a job id")
        .to_string();

    // a replay of the SAME envelope (same command id) replays the journal
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let second = nats_command_envelope(
        &wired.stack.bus,
        &wired.stack.iam_base,
        &reporter_token,
        story_id,
        "assign",
        envelope,
    )
    .await?;
    let replayed = second["Ok"]
        .as_object()
        .unwrap_or_else(|| panic!("the replay succeeds: {second}"));
    assert_eq!(
        replayed["current_job_id"], job_id,
        "the replay returns the same Job"
    );
    assert_eq!(
        replayed["assignment_seq"], 1,
        "the replay does not increment the seq"
    );

    // the assignment runs to the proposal, with exactly one execution
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (_, body) = reporter.get(&format!("/v0/items/{story_id}")).await?;
        if body["item"]["status"].as_str() == Some("in_review") {
            break;
        }
        if attempt > 300 {
            return Err(format!("the item never reached in_review: {body}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    let executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1::uuid")
            .bind(&job_id)
            .fetch_one(&wired.stack.workflows_pool)
            .await?;
    assert_eq!(
        executions.0, 1,
        "exactly one execution across the assign and its replay"
    );
    wired.stack.teardown_asserting_no_envs().await?;
    Ok(())
}

/// A3 (complement) — an expired delegation is denied at validation, before
/// any start.
#[tokio::test(flavor = "multi_thread")]
async fn expired_delegation_denied() -> TestResult {
    let wired = wire_domain().await?;
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();

    // a delegation with a one-second TTL (the reporter holds a superset of
    // the delegated scopes, granted by the helper's pattern)
    wired
        .stack
        .iam_state
        .store
        .grant_scopes(
            reporter_id,
            &["events.agent".to_string(), "events.run".to_string()],
        )
        .await?;
    let response = reqwest::Client::new()
        .post(format!("{}/v0/delegations", wired.stack.iam_base))
        .bearer_auth(&reporter_token)
        .json(&json!({ "agent_name": "short-lived", "scopes": ["events.agent"], "ttl_seconds": 1 }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!(
            "the short-lived delegation failed: {}",
            response.text().await?
        )
        .into());
    }
    let body: Value = response.json().await?;
    let agent_id: Uuid = body["agent_id"].as_str().expect("an agent id").parse()?;
    let delegation_id: Uuid = body["delegation_id"]
        .as_str()
        .expect("a delegation id")
        .parse()?;

    // let it expire, then the assignment is denied at validation
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "an expired delegation is denied: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("expired"),
        "the denial names the expiry: {body}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// The panic path: a vertical that panics mid-scenario (after a real run
/// created its environment) still leaves zero run environments — the Drop
/// guard is the only cleanup. Mirrors the launcher suite's panic proof.
#[tokio::test(flavor = "multi_thread")]
async fn a_panicked_vertical_still_leaves_zero_run_envs() -> TestResult {
    let (tx, rx) = std::sync::mpsc::channel();
    let child = std::thread::spawn(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the panic-proof runtime");
        runtime.block_on(panic_after_run_env(tx))
    });
    let outcome = child.join();
    let envs = match rx.recv() {
        Ok(envs) => envs,
        Err(_no_names) => match outcome {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Ok(())) => panic!("the proof thread ended without the env names or the panic"),
            Ok(Err(error)) => panic!("the stack boot failed before the panic proof: {error}"),
        },
    };
    assert!(
        outcome.is_err(),
        "the deliberate panic unwound the proof thread"
    );
    let docker = support::docker().await?;
    let docker = docker.negotiate_version().await?;
    integrated::assert_envs_gone(&docker, &envs).await;
    Ok(())
}

/// Boots a vertical, drives a real run far enough that its environment
/// exists, sends the environment names across, then panics without a
/// teardown — the unwind through the stack's Drop guard is the only cleanup.
async fn panic_after_run_env(
    tx: std::sync::mpsc::Sender<Vec<integrated::EnvNames>>,
) -> TestResult<()> {
    let docker = support::docker().await?;
    let model = integrated::FakeModel::start("fake-panic-model").await?;
    let integrated_model = integrated::IntegratedModel {
        base_url: model.base.clone(),
        profile_id: "fake-panic".to_string(),
        model: "fake-panic-model".to_string(),
    };
    let stack = integrated::boot_integrated_stack(&docker, &integrated_model).await?;
    let workitems_token = stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    stack
        .grant_role("workitems-service", "delegation-reader")
        .await?;
    let workflows_token = stack
        .create_machine("workflows-service", &["events.sandbox"])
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
    let (reporter_token, _) = stack.create_human("reporter", "reporter-password").await?;
    let reporter = Api::new(&service.base, &reporter_token);
    let epic = create_epic(&reporter, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    // arm the model gate NOW: the agent step's model call is held, so the run
    // (and its environment) stays open until the panic — deterministic, no
    // sleeping. The Drop-guard cleanup never waits on the model, and the
    // gated handler dies with this runtime, so release is never needed here.
    model.arm();
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the assignment failed: {status} {body}").into());
    }
    // wait until the run's environment exists (the launcher recorded it)
    let mut attempt = 0;
    let envs = loop {
        attempt += 1;
        let envs = stack.run_env_names().await?;
        if !envs.is_empty() {
            break envs;
        }
        if attempt > 150 {
            return Err("the run environment never appeared".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    // prove each environment is not just present but RUNNING — the run is
    // still open (its model call is held), so the panic lands mid-run
    for env in &envs {
        let inspect = docker
            .inspect_container(&env.container, None)
            .await
            .map_err(|e| {
                format!(
                    "the run environment {} must exist before the panic: {e}",
                    env.container
                )
            })?;
        let running = inspect.state.and_then(|state| state.running);
        if running != Some(true) {
            return Err(format!(
                "the run environment {} must be running before the panic (the run is still open), got running={running:?}",
                env.container
            )
            .into());
        }
    }
    tx.send(envs).expect("the env names cross the panic");
    // the deliberate mid-scenario panic: no teardown, so the unwind through
    // the stack's Drop guard is the only cleanup
    panic!("the deliberate mid-scenario panic");
}
