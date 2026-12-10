//! The Project v1 members amendment suite (ADR-0029 §4, R0 — the
//! user-approved policy): on a FILED work item the project members may
//! read the detail, assign with their OWN delegation, human
//! approve/reject and cancel — while edit/reparent and every non-cancel
//! manual transition stay the reporter's and the org-admin's, agents gain
//! no human decision right through a member's delegation, membership
//! never substitutes for a delegation, and unfiled legacy items keep the
//! pre-amendment behavior exactly. Driven on the real stack exactly the
//! project_items suite's wire (Postgres, NATS, iam in process, the
//! workitems service binary with a dead workflows URL: every gate under
//! test refuses or commits BEFORE any start, and the committed-state
//! reads prove which side of the gate an operation reached).

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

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

/// Polls iam's audit trail until at least `count` deny entries of
/// `action` by `principal_id` stand — the two faces' denials land
/// asynchronously on the same trail (the ops-layer audit carries no face
/// context, so a face-blind count is the honest assertion).
async fn await_audit_denials(
    stack: &Stack,
    action: &str,
    principal_id: Uuid,
    count: usize,
) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let response = reqwest::Client::new()
            .get(format!("{}/v0/audit", stack.iam_base))
            .bearer_auth(&stack.admin_token)
            .query(&[
                ("action", action.to_string()),
                ("principal_id", principal_id.to_string()),
            ])
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            let entries = body["entries"].as_array().cloned().unwrap_or_default();
            if entries
                .iter()
                .filter(|entry| entry["kind"] == "deny")
                .count()
                >= count
            {
                return Ok(());
            }
        }
        if attempt > 50 {
            return Err(format!(
                "fewer than {count} audited denials of `{action}` by `{principal_id}`"
            )
            .into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Polls iam's audit trail until one entry of `action` by `principal_id`
/// matches `keep` — the face-filtered assertion for guard-level NATS
/// denials, which answer no reply (the durable face acks them silently).
async fn await_audit_entry(
    stack: &Stack,
    action: &str,
    principal_id: Uuid,
    keep: impl Fn(&Value) -> bool,
) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let response = reqwest::Client::new()
            .get(format!("{}/v0/audit", stack.iam_base))
            .bearer_auth(&stack.admin_token)
            .query(&[
                ("action", action.to_string()),
                ("principal_id", principal_id.to_string()),
            ])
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
            return Err(
                format!("no matching audit entry for `{action}` by `{principal_id}`").into(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Publishes one item command and does NOT await a reply — the shape for
/// guard-level denials on the durable face, which the guard acknowledges
/// silently (only the handler publishes replies); the denial surfaces on
/// the audit trail instead.
async fn item_command_unreplied(
    stack: &Stack,
    caller_token: &str,
    item_id: Uuid,
    verb: &str,
    payload: Value,
) -> TestResult<()> {
    let subject = aioverload_workitems::commands::item_command_subject(item_id, verb)?;
    let envelope = aioverload_events::events::EventEnvelope::new("test-client", payload);
    let command_id = envelope.id;
    let payload_bytes = serde_json::to_vec(&envelope)?;
    let hash = aioverload_events::command::payload_hash(&payload_bytes);
    let response = reqwest::Client::new()
        .post(format!("{}/v0/command-proofs", stack.iam_base))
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
    stack
        .bus
        .jetstream()
        .publish_with_headers(&subject, headers, payload_bytes)
        .await?;
    Ok(())
}

/// Creates a project the caller owns with the `platform` catalog key
/// registered on it — the suite's filing home.
async fn project_fixture(api: &Api, name: &str) -> TestResult<Value> {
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

/// Creates an epic in the project.
async fn create_epic(api: &Api, project_id: &str, title: &str) -> TestResult<Value> {
    let (status, body) = api
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": title, "project_id": project_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the epic create failed: {status} {body}").into());
    }
    Ok(body)
}

/// Creates a story in the project under the epic.
async fn create_story(
    api: &Api,
    project_id: &str,
    epic_id: &str,
    title: &str,
) -> TestResult<Value> {
    let (status, body) = api
        .post(
            "/v0/items",
            &json!({
                "type_name": "story",
                "parent_id": epic_id,
                "title": title,
                "target_repo": "platform",
                "project_id": project_id,
            }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the story create failed: {status} {body}").into());
    }
    Ok(body)
}

/// Adds a member to the project (the owner/api caller must own it).
async fn add_member(api: &Api, project_id: &str, principal_id: Uuid) -> TestResult<()> {
    let (status, body) = api
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": principal_id }),
        )
        .await?;
    if status != reqwest::StatusCode::CREATED {
        return Err(format!("the member add failed: {status} {body}").into());
    }
    Ok(())
}

/// Inserts a legacy unfiled item directly (a standing §11 transition row
/// the create gate must never see) with an explicit status — the raw SQL
/// the storage suite uses.
async fn insert_legacy_item(
    pool: &sqlx::PgPool,
    id: Uuid,
    type_name: &str,
    reporter: Uuid,
    status: &str,
) -> TestResult<()> {
    sqlx::query(
        "INSERT INTO work_items (id, type_name, title, reporter_id, status) \
         VALUES ($1, $2, 'a legacy item', $3, $4)",
    )
    .bind(id)
    .bind(type_name)
    .bind(reporter)
    .bind(status)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forces an item's status directly (the domain wire has no workflows —
/// the service-internal transitions are unreachable through the faces).
async fn force_status(pool: &sqlx::PgPool, id: Uuid, status: &str) -> TestResult<()> {
    sqlx::query("UPDATE work_items SET status = $2 WHERE id = $1")
        .bind(id)
        .bind(status)
        .execute(pool)
        .await?;
    Ok(())
}

/// R0-1 — the read matrix on a filed item, both faces: the reporter, a
/// project member and the org-admin read; an outsider is denied and
/// audited; an agent reads through its delegator's arm (a member's agent
/// passes, an outsider's agent is denied) — and on the NATS face the
/// org-admin arm stays inert (proofs carry no roles), the documented
/// asymmetry: an admin who is neither reporter nor member is denied
/// there like any outsider.
#[tokio::test(flavor = "multi_thread")]
async fn the_members_read_matrix_on_both_faces() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let epic = create_epic(&reporter, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &project_id, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let story_uuid: Uuid = story_id.parse()?;

    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    add_member(&reporter, &project_id, member_id).await?;
    let member = Api::new(&wired.service.base, &member_token);

    // the member reads on both faces (the LIVE members arm on WorkItem)
    let (status, detail) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(detail["item"]["id"], story_id);
    let outcome = nats_command(&wired.stack, &member_token, story_uuid, "get", json!({})).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the member's NATS get passes: {outcome}"
    );

    // the reporter and the org-admin read (HTTP)
    assert_eq!(
        reporter.get(&format!("/v0/items/{story_id}")).await?.0,
        reqwest::StatusCode::OK,
        "the reporter reads"
    );
    assert_eq!(
        wired.admin.get(&format!("/v0/items/{story_id}")).await?.0,
        reqwest::StatusCode::OK,
        "the org-admin reads (the role arm the amendment adds explicitly)"
    );

    // an outsider is denied on both faces, audited — on the durable face
    // the guard's denial answers no reply, so the trail is the assertion
    let (outsider_token, outsider_id) = wired
        .stack
        .create_human("outsider", "outsider-password")
        .await?;
    let outsider = Api::new(&wired.service.base, &outsider_token);
    let (status, _) = outsider.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the outsider is denied"
    );
    await_audit_denials(&wired.stack, "workitems.items.get", outsider_id, 1).await?;
    item_command_unreplied(&wired.stack, &outsider_token, story_uuid, "get", json!({})).await?;
    let denial = await_audit_entry(&wired.stack, "workitems.items.get", outsider_id, |entry| {
        entry["kind"] == "deny" && entry["context"]["face"] == "nats"
    })
    .await?;
    assert!(
        denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("policy"),
        "the NATS denial names the Cedar verdict: {denial}"
    );

    // an agent reads through its delegator's arm: the member's agent
    // passes (evaluate-on-behalf-of, the members arm), the outsider's
    // agent is denied and audited under the agent's own id
    let (member_agent_token, _member_agent_id, _member_delegation) = wired
        .stack
        .create_agent_with_delegation("member-agent", &member_token, &["events.agent"])
        .await?;
    let member_agent = Api::new(&wired.service.base, &member_agent_token);
    assert_eq!(
        member_agent.get(&format!("/v0/items/{story_id}")).await?.0,
        reqwest::StatusCode::OK,
        "the member's agent reads on behalf of its delegator"
    );
    let (outsider_agent_token, outsider_agent_id, _outsider_delegation) = wired
        .stack
        .create_agent_with_delegation("outsider-agent", &outsider_token, &["events.agent"])
        .await?;
    let outsider_agent = Api::new(&wired.service.base, &outsider_agent_token);
    let (status, _) = outsider_agent.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the outsider's agent gains nothing"
    );
    await_audit_denials(&wired.stack, "workitems.items.get", outsider_agent_id, 1).await?;

    // the documented NATS asymmetry: the org-admin (neither reporter nor
    // member) is denied on the durable face — proofs never carry roles,
    // so the admin arm declared for vocabulary parity stays inert there
    item_command_unreplied(
        &wired.stack,
        &wired.stack.admin_token,
        story_uuid,
        "get",
        json!({}),
    )
    .await?;
    let admin_id: Uuid = {
        let claims =
            aioverload_iam::token::TokenVerifier::from_public_key(&wired.stack.public_key)?
                .verify(&wired.stack.admin_token)?;
        claims.subject
    };
    await_audit_entry(&wired.stack, "workitems.items.get", admin_id, |entry| {
        entry["kind"] == "deny" && entry["context"]["face"] == "nats"
    })
    .await?;

    wired.stack.teardown().await;
    Ok(())
}

/// R0-2 — the assignment matrix: a member assigns with their OWN
/// delegation on both faces; nobody rides a third party's delegation
/// (the HTTP introspection fails closed for a non-party caller, the
/// NATS delegator check refuses); the reporter's own delegation and the
/// org-admin's paths — the reporter's delegation OR the admin's own —
/// keep working; an outsider never reaches the validation.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_assigns_with_their_own_delegation_on_both_faces() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let epic = create_epic(&reporter, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    add_member(&reporter, &project_id, member_id).await?;
    let member = Api::new(&wired.service.base, &member_token);

    // the member's OWN delegation to their agent
    let (_member_agent_token, member_agent_id, member_delegation_id) = wired
        .stack
        .create_agent_with_delegation("member-analyst", &member_token, &["events.agent"])
        .await?;

    // HTTP: the member assigns with their own delegation — the validation
    // passes, only the start fails against the dead workflows URL, and
    // the assignment committed
    let story = create_story(&reporter, &project_id, &epic_id, "Member assigns").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": member_agent_id, "delegation_id": member_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the member's own delegation passes the validation: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("refinement start failed"),
        "the failure is the start, not the delegation: {body}"
    );
    let (_, detail) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(
        detail["item"]["status"], "in_progress",
        "the assign committed"
    );
    assert_eq!(detail["item"]["assignee_id"], member_agent_id.to_string());

    // NATS: the same shape — the service token introspects through its
    // delegation-reader role, the delegator == the member == the caller
    let story = create_story(&reporter, &project_id, &epic_id, "Member assigns over NATS").await?;
    let story_uuid: Uuid = story["id"].as_str().expect("an id").parse()?;
    let outcome = nats_command(
        &wired.stack,
        &member_token,
        story_uuid,
        "assign",
        json!({ "assignee_id": member_agent_id, "delegation_id": member_delegation_id }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("refinement start failed"),
        "the member's NATS assign passes the validation: {outcome}"
    );

    // a third party's delegation is never rideable: the member presents
    // the OUTSIDER's delegation — on HTTP the introspection read fails
    // closed (the member is no party to it), on NATS the service token
    // reads it and the delegator check refuses
    let (outsider_token, _) = wired
        .stack
        .create_human("outsider", "outsider-password")
        .await?;
    let (_o_token, outsider_agent_id, outsider_delegation_id) = wired
        .stack
        .create_agent_with_delegation("outsider-analyst", &outsider_token, &["events.agent"])
        .await?;
    let story = create_story(&reporter, &project_id, &epic_id, "Third party delegation").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": outsider_agent_id, "delegation_id": outsider_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the member cannot introspect a third party's delegation: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("could not be read"),
        "the HTTP failure is the fail-closed introspection: {body}"
    );
    let story = create_story(&reporter, &project_id, &epic_id, "Third party over NATS").await?;
    let story_uuid: Uuid = story["id"].as_str().expect("an id").parse()?;
    let outcome = nats_command(
        &wired.stack,
        &member_token,
        story_uuid,
        "assign",
        json!({ "assignee_id": outsider_agent_id, "delegation_id": outsider_delegation_id }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("neither the reporter nor the caller"),
        "the NATS delegator check refuses the third party's delegation: {outcome}"
    );

    // the legacy paths stay: the reporter assigns with their OWN
    // delegation, the org-admin with the REPORTER's delegation and with
    // the admin's OWN delegation — all pass the validation
    let (_r_token, reporter_agent_id, reporter_delegation_id) = wired
        .stack
        .create_agent_with_delegation("reporter-analyst", &reporter_token, &["events.agent"])
        .await?;
    let story = create_story(&reporter, &project_id, &epic_id, "Reporter assigns").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": reporter_agent_id, "delegation_id": reporter_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the reporter's own delegation keeps working: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("refinement start failed"),
        "only the start fails: {body}"
    );
    let story = create_story(
        &reporter,
        &project_id,
        &epic_id,
        "Admin reporter delegation",
    )
    .await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = wired
        .admin
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": reporter_agent_id, "delegation_id": reporter_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the org-admin rides the reporter's delegation (the legacy path): {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("refinement start failed"),
        "only the start fails: {body}"
    );
    let (_a_token, admin_agent_id, admin_delegation_id) = wired
        .stack
        .create_agent_with_delegation("admin-analyst", &wired.stack.admin_token, &["events.agent"])
        .await?;
    let story = create_story(&reporter, &project_id, &epic_id, "Admin own delegation").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = wired
        .admin
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": admin_agent_id, "delegation_id": admin_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the org-admin's own delegation passes (delegator == caller): {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("refinement start failed"),
        "only the start fails: {body}"
    );

    // an outsider never reaches the validation — the guard's members arm
    // is the only door and they are not on it
    let (outsider_token, outsider_id) = wired
        .stack
        .create_human("second-outsider", "outsider-password")
        .await?;
    let outsider = Api::new(&wired.service.base, &outsider_token);
    let story = create_story(&reporter, &project_id, &epic_id, "Outsider assigns").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, _) = outsider
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": member_agent_id, "delegation_id": member_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the outsider is denied"
    );
    await_audit_denials(&wired.stack, "workitems.items.assign", outsider_id, 1).await?;

    wired.stack.teardown().await;
    Ok(())
}

/// R0-3 — the decision matrix: a human member approve/rejects in person
/// on both faces; a delegated agent — even the member's own — is denied
/// by the unchanged human-only predicate and audited (membership grants
/// no decision right to an agent); an outsider is denied at the guard.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_decides_in_person_and_their_agent_never_does() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let epic = create_epic(&reporter, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    add_member(&reporter, &project_id, member_id).await?;
    let member = Api::new(&wired.service.base, &member_token);

    // the member approves at in_review: the human gate passes, the decide
    // commits (only the start fails against the dead workflows URL)
    let story = create_story(&reporter, &project_id, &epic_id, "Member approves").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    force_status(&wired.stack.pool, story_id.parse()?, "in_review").await?;
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true, "comment": "ship it" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the member's approve passes the gates: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("implementation start failed"),
        "the failure is the start, not the decision: {body}"
    );
    let (_, detail) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(
        detail["item"]["status"], "implementing",
        "the decide committed"
    );

    // the member attests done at pr_review, on both faces
    let story = create_story(&reporter, &project_id, &epic_id, "Member attests").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    force_status(&wired.stack.pool, story_id.parse()?, "pr_review").await?;
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true, "comment": "merged" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the member attests: {body}"
    );
    assert_eq!(body["status"], "done");
    let story = create_story(&reporter, &project_id, &epic_id, "Member attests over NATS").await?;
    let story_uuid: Uuid = story["id"].as_str().expect("an id").parse()?;
    force_status(&wired.stack.pool, story_uuid, "pr_review").await?;
    let outcome = nats_command(
        &wired.stack,
        &member_token,
        story_uuid,
        "decide",
        json!({ "approved": true, "comment": "merged" }),
    )
    .await?;
    assert_eq!(
        outcome["Ok"]["status"], "done",
        "the member's NATS attestation lands: {outcome}"
    );

    // the member's OWN delegated agent is denied by the human-only
    // predicate — on both faces — and the denial is audited under the
    // substituted delegator (the member)
    let (agent_token, _agent_id, _delegation_id) = wired
        .stack
        .create_agent_with_delegation("member-analyst", &member_token, &["events.agent"])
        .await?;
    let story = create_story(&reporter, &project_id, &epic_id, "Agent decides").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    force_status(&wired.stack.pool, story_id.parse()?, "in_review").await?;
    let agent = Api::new(&wired.service.base, &agent_token);
    let (status, body) = agent
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the member's agent cannot decide: {body}"
    );
    assert!(
        body["error"].as_str().unwrap_or_default().contains("human"),
        "the denial names the human-only rule: {body}"
    );
    await_audit_denials(&wired.stack, "workitems.items.decide", member_id, 1).await?;
    let story = create_story(&reporter, &project_id, &epic_id, "Agent decides over NATS").await?;
    let story_uuid: Uuid = story["id"].as_str().expect("an id").parse()?;
    force_status(&wired.stack.pool, story_uuid, "in_review").await?;
    let outcome = nats_command(
        &wired.stack,
        &agent_token,
        story_uuid,
        "decide",
        json!({ "approved": true }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the member's agent is denied on the NATS face too: {outcome}"
    );
    await_audit_denials(&wired.stack, "workitems.items.decide", member_id, 2).await?;

    // an outsider is denied at the guard, audited
    let (outsider_token, outsider_id) = wired
        .stack
        .create_human("outsider", "outsider-password")
        .await?;
    let outsider = Api::new(&wired.service.base, &outsider_token);
    let story = create_story(&reporter, &project_id, &epic_id, "Outsider decides").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    force_status(&wired.stack.pool, story_id.parse()?, "in_review").await?;
    let (status, _) = outsider
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the outsider is denied"
    );
    await_audit_denials(&wired.stack, "workitems.items.decide", outsider_id, 1).await?;

    wired.stack.teardown().await;
    Ok(())
}

/// R0-4 — the transition matrix: a member may ONLY cancel (both faces);
/// every other manual target is denied and audited (the ops narrowing
/// beside the Cedar arm); the reporter and the org-admin keep the full
/// manual machine; an outsider is denied at the guard.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_cancels_but_never_transitions_otherwise() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let epic = create_epic(&reporter, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    add_member(&reporter, &project_id, member_id).await?;
    let member = Api::new(&wired.service.base, &member_token);

    // the member cancels on both faces
    let story = create_story(&reporter, &project_id, &epic_id, "Member cancels").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the member cancels: {body}"
    );
    assert_eq!(body["status"], "cancelled");
    let story = create_story(&reporter, &project_id, &epic_id, "Member cancels over NATS").await?;
    let story_uuid: Uuid = story["id"].as_str().expect("an id").parse()?;
    let outcome = nats_command(
        &wired.stack,
        &member_token,
        story_uuid,
        "transition",
        json!({ "to": "cancelled" }),
    )
    .await?;
    assert_eq!(
        outcome["Ok"]["status"], "cancelled",
        "the member's NATS cancel lands: {outcome}"
    );

    // every other target is denied and audited — the ops narrowing (the
    // guard's members arm passed the member, so the NATS face answers
    // the denial as an error reply, not a silent ack)
    let story = create_story(&reporter, &project_id, &epic_id, "Member starts").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = member
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "in_progress" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a member cannot start work: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("only cancel"),
        "the denial names the cancel-only rule: {body}"
    );
    let (_, detail) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(detail["item"]["status"], "ready", "nothing committed");
    let story = create_story(&reporter, &project_id, &epic_id, "Member closes").await?;
    let story_uuid: Uuid = story["id"].as_str().expect("an id").parse()?;
    force_status(&wired.stack.pool, story_uuid, "in_review").await?;
    let outcome = nats_command(
        &wired.stack,
        &member_token,
        story_uuid,
        "transition",
        json!({ "to": "done" }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("only cancel"),
        "the NATS face narrows the member identically: {outcome}"
    );
    await_audit_denials(&wired.stack, "workitems.items.transition", member_id, 2).await?;

    // the reporter and the org-admin keep the full manual machine
    let story = create_story(&reporter, &project_id, &epic_id, "Reporter starts").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "in_progress" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter's manual transition is unchanged: {body}"
    );
    assert_eq!(body["status"], "in_progress");
    let story = create_story(&reporter, &project_id, &epic_id, "Admin closes").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    force_status(&wired.stack.pool, story_id.parse()?, "in_review").await?;
    let (status, body) = wired
        .admin
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "done" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the org-admin's manual transition is unchanged: {body}"
    );
    assert_eq!(body["status"], "done");

    // an outsider is denied at the guard, audited
    let (outsider_token, outsider_id) = wired
        .stack
        .create_human("outsider", "outsider-password")
        .await?;
    let outsider = Api::new(&wired.service.base, &outsider_token);
    let story = create_story(&reporter, &project_id, &epic_id, "Outsider cancels").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (status, _) = outsider
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the outsider is denied"
    );
    await_audit_denials(&wired.stack, "workitems.items.transition", outsider_id, 1).await?;

    wired.stack.teardown().await;
    Ok(())
}

/// R0-5 — members never reshape a filed item: edit and reparent carry no
/// members arm, so a member is denied at the guard on both faces (the
/// durable face acks the denial silently — the audited trail, face
/// `nats`, is the assertion); the reporter keeps both.
#[tokio::test(flavor = "multi_thread")]
async fn a_member_never_edits_or_reparents() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let epic = create_epic(&reporter, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let second_epic = create_epic(&reporter, &project_id, "More work").await?;
    let second_epic_id = second_epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&reporter, &project_id, &epic_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let story_uuid: Uuid = story_id.parse()?;
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    add_member(&reporter, &project_id, member_id).await?;
    let member = Api::new(&wired.service.base, &member_token);

    // edit: denied at the guard on both faces, audited
    let (status, _) = member
        .post(
            &format!("/v0/items/{story_id}/edit"),
            &json!({ "title": "hijacked" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a member cannot edit"
    );
    item_command_unreplied(
        &wired.stack,
        &member_token,
        story_uuid,
        "edit",
        json!({ "title": "hijacked" }),
    )
    .await?;
    await_audit_entry(&wired.stack, "workitems.items.edit", member_id, |entry| {
        entry["kind"] == "deny" && entry["context"]["face"] == "nats"
    })
    .await?;

    // reparent: the same armless denial
    let (status, _) = member
        .post(
            &format!("/v0/items/{story_id}/reparent"),
            &json!({ "parent_id": second_epic_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a member cannot reparent"
    );
    await_audit_denials(&wired.stack, "workitems.items.edit", member_id, 2).await?;

    // the reporter keeps both
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/edit"),
            &json!({ "title": "Login v2" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter edits: {body}"
    );
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/reparent"),
            &json!({ "parent_id": second_epic_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter reparents: {body}"
    );
    assert_eq!(body["parent_id"], second_epic_id);

    wired.stack.teardown().await;
    Ok(())
}

/// R0-6 — the unfiled regression (§11, transitional): a legacy unfiled
/// item resolves an EMPTY member set, so the members arm can only deny —
/// membership in an unrelated project grants nothing, the outsider stays
/// out, and the reporter/org-admin behavior is exactly the
/// pre-amendment one on both faces.
#[tokio::test(flavor = "multi_thread")]
async fn unfiled_items_keep_the_pre_amendment_behavior() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    // an unrelated project with a member — membership there must grant
    // nothing on the unfiled item
    let project = project_fixture(&reporter, "Unrelated").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    add_member(&reporter, &project_id, member_id).await?;
    let member = Api::new(&wired.service.base, &member_token);

    let legacy = Uuid::now_v7();
    insert_legacy_item(&wired.stack.pool, legacy, "story", reporter_id, "ready").await?;

    // the member of an unrelated project reads nothing: the empty member
    // set can only deny, on both faces
    let (status, _) = member.get(&format!("/v0/items/{legacy}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "unrelated membership grants nothing on an unfiled item"
    );
    item_command_unreplied(&wired.stack, &member_token, legacy, "get", json!({})).await?;
    await_audit_entry(&wired.stack, "workitems.items.get", member_id, |entry| {
        entry["kind"] == "deny" && entry["context"]["face"] == "nats"
    })
    .await?;

    // the member cannot cancel it either (the guard's members arm never
    // fires on the empty set)
    let (status, _) = member
        .post(
            &format!("/v0/items/{legacy}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "unrelated membership cannot cancel an unfiled item"
    );

    // an outsider is denied, audited
    let (outsider_token, outsider_id) = wired
        .stack
        .create_human("outsider", "outsider-password")
        .await?;
    let outsider = Api::new(&wired.service.base, &outsider_token);
    let (status, _) = outsider.get(&format!("/v0/items/{legacy}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the outsider is denied"
    );
    await_audit_denials(&wired.stack, "workitems.items.get", outsider_id, 1).await?;

    // the reporter and the org-admin keep the pre-amendment behavior:
    // the reporter reads and cancels, the org-admin reads
    assert_eq!(
        reporter.get(&format!("/v0/items/{legacy}")).await?.0,
        reqwest::StatusCode::OK,
        "the reporter reads the unfiled item"
    );
    assert_eq!(
        wired.admin.get(&format!("/v0/items/{legacy}")).await?.0,
        reqwest::StatusCode::OK,
        "the org-admin reads the unfiled item"
    );
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter cancels the unfiled item: {body}"
    );
    assert_eq!(body["status"], "cancelled");

    wired.stack.teardown().await;
    Ok(())
}
