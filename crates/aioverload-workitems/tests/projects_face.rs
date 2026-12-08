//! The Project dual-face suite (ADR-0029 §13, M3): the project HTTP routes
//! and NATS commands driven over the real stack — Postgres, NATS, iam in
//! process and the workitems service binary — exactly the acceptance
//! suite's wire (no workflow execution; the workflows URL points at a dead
//! address). The coverage mirrors acceptance.rs's scenarios: dual-face
//! parity per operation, journal replay on both faces, correlated replies,
//! the LIVE members matrix on the Project kind (the first attribute arm
//! the M1 vocabulary added), the human-only create predicate with audited
//! denials, the first-writer-wins edit, the archived machine's project
//! faces, the SQL-scoped list and the six lifecycle events.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// A domain wire: the workitems service over boot_base.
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

/// Publishes one project command envelope on the NATS face and awaits its
/// correlated reply — the reply's envelope (its correlation_id asserted)
/// plus the outcome. The same envelope re-published exercises the
/// journal's verbatim replay; a fresh envelope with the same subject id
/// exercises the operation's own replay shape.
async fn project_command(
    stack: &Stack,
    caller_token: &str,
    project_id: Uuid,
    verb: &str,
    envelope: aioverload_events::events::EventEnvelope<Value>,
) -> TestResult<(aioverload_events::events::EventEnvelope<Value>, Value)> {
    let subject = aioverload_workitems::commands::project_command_subject(project_id, verb)?;
    let command_id = envelope.id;
    let reply_subject = format!("workitems.v0.project.{project_id}.evt.reply");
    let mut replies = stack.bus.client().subscribe(reply_subject).await?;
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
    let reply = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        use futures::StreamExt;
        replies.next().await
    })
    .await
    .map_err(|_| "the project command reply timed out".to_string())?
    .ok_or_else(|| "the reply subscription ended".to_string())?;
    let reply_envelope: aioverload_events::events::EventEnvelope<Value> =
        serde_json::from_slice(&reply.payload)?;
    assert_eq!(
        reply_envelope.correlation_id,
        Some(command_id),
        "the correlated reply carries the command id"
    );
    let outcome = reply_envelope.payload["outcome"].clone();
    Ok((reply_envelope, outcome))
}

/// One fresh command envelope (a fresh command id), for the happy paths.
async fn project_command_once(
    stack: &Stack,
    caller_token: &str,
    project_id: Uuid,
    verb: &str,
    payload: Value,
) -> TestResult<Value> {
    let envelope = aioverload_events::events::EventEnvelope::new("test-client", payload);
    project_command(stack, caller_token, project_id, verb, envelope)
        .await
        .map(|(_, outcome)| outcome)
}

/// Publishes one project command and does NOT await a reply — the shape
/// for guard-level denials on the durable face, which the guard
/// acknowledges silently (only the handler publishes replies); the
/// denial surfaces on the audit trail instead.
async fn project_command_unreplied(
    stack: &Stack,
    caller_token: &str,
    project_id: Uuid,
    verb: &str,
    payload: Value,
) -> TestResult<()> {
    let subject = aioverload_workitems::commands::project_command_subject(project_id, verb)?;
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

/// Polls iam's audit trail until at least `count` deny entries of
/// `action` by `principal_id` stand — both faces' denials land
/// asynchronously on the same trail.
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

/// Polls iam's audit trail until at least one entry of `action` by
/// `principal_id` satisfies `keep` — the NATS-face denials land
/// asynchronously beside their HTTP twins, so an entry-counting poll
/// (the support's `audit_entries`) would return on the wrong face's
/// entry.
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

/// Collects the next message of a subscription, bounded.
async fn next_message(
    subscription: &mut async_nats::Subscriber,
    what: &str,
) -> TestResult<aioverload_events::events::EventEnvelope<Value>> {
    let reply = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        use futures::StreamExt;
        subscription.next().await
    })
    .await
    .map_err(|_| format!("the `{what}` event never arrived"))?
    .ok_or_else(|| format!("the `{what}` subscription ended").to_string())?;
    Ok(serde_json::from_slice(&reply.payload)?)
}

/// Asserts a subscription stays silent for a beat (no second event).
async fn assert_no_message(
    subscription: &mut async_nats::Subscriber,
    what: &str,
) -> TestResult<()> {
    match tokio::time::timeout(std::time::Duration::from_millis(400), async {
        use futures::StreamExt;
        subscription.next().await
    })
    .await
    {
        Ok(Some(message)) => Err(format!(
            "a second `{what}` event arrived: {}",
            String::from_utf8_lossy(&message.payload)
        )
        .into()),
        Ok(None) => Err(format!("the `{what}` subscription ended").into()),
        Err(_) => Ok(()),
    }
}

/// P3-1 — the human-only create on BOTH faces: a human creates (201; the
/// same id + content replays 200; the same id + different content
/// conflicts 409), a machine and a delegated agent are denied with
/// audited denials on HTTP, and the NATS face enforces the identical
/// rule — a machine's and an agent's create answer the human-only Err,
/// audited. The journal replays the same envelope verbatim; a fresh
/// envelope with the same subject id replays the standing row.
#[tokio::test(flavor = "multi_thread")]
async fn project_create_is_human_only_and_idempotent_on_both_faces() -> TestResult {
    let wired = wire().await?;
    let (human_token, human_id) = wired
        .stack
        .create_human("founder", "founder-password")
        .await?;
    let human = Api::new(&wired.service.base, &human_token);

    // the human creates, with a caller-supplied id
    let id = Uuid::now_v7();
    let (status, body) = human
        .post(
            "/v0/projects",
            &json!({ "id": id, "name": "Platform", "description": "the platform work" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{body}");
    assert_eq!(body["id"], id.to_string());
    assert_eq!(body["owner_id"], human_id.to_string());
    assert_eq!(body["status"], "active");

    // the same id + the same content replays 200, the same row
    let (status, replay) = human
        .post(
            "/v0/projects",
            &json!({ "id": id, "name": "Platform", "description": "the platform work" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{replay}");
    assert_eq!(replay["created_at"], body["created_at"], "the standing row");
    // the same id + different content conflicts — a create never rewrites
    let (status, _) = human
        .post(
            "/v0/projects",
            &json!({ "id": id, "name": "Renamed", "description": "" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CONFLICT);

    // the M4 entry gate (the M3 review's SHOULD-FIX): a DIFFERENT human
    // re-POSTing the taken id is never a replay — `same_content` requires
    // `owner_id == actor`, so the same content AND a different content
    // both conflict, and the standing row is neither re-read nor hijacked
    let (other_token, _other_id) = wired
        .stack
        .create_human("squatter", "squatter-password")
        .await?;
    let other = Api::new(&wired.service.base, &other_token);
    let (status, refusal) = other
        .post(
            "/v0/projects",
            &json!({ "id": id, "name": "Platform", "description": "the platform work" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "a different human's same-content re-POST conflicts: {refusal}"
    );
    let (status, refusal) = other
        .post(
            "/v0/projects",
            &json!({ "id": id, "name": "Hijacked", "description": "" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "a different human's different-content re-POST conflicts: {refusal}"
    );
    // no hijack, no rewrite: the standing row still answers its first
    // owner's replay — the owner and the creation unmoved
    let (status, standing) = human
        .post(
            "/v0/projects",
            &json!({ "id": id, "name": "Platform", "description": "the platform work" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{standing}");
    assert_eq!(
        standing["owner_id"],
        human_id.to_string(),
        "the first owner stands"
    );
    assert_eq!(
        standing["created_at"], replay["created_at"],
        "the creation stands"
    );

    // a machine is denied by the human-only predicate, audited
    let (machine_token, machine_id) = wired
        .stack
        .create_machine("self-organizer", &["events.sandbox"])
        .await?;
    let machine = Api::new(&wired.service.base, &machine_token);
    let (status, body) = machine
        .post("/v0/projects", &json!({ "name": "Machine land" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(body["error"].as_str().unwrap_or_default().contains("human"));
    let denial = await_audit_entry(
        &wired.stack,
        "workitems.projects.create",
        machine_id,
        |entry| entry["kind"] == "deny",
    )
    .await?;
    assert!(
        denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the machine's create denial is audited: {denial}"
    );

    // a delegated agent is denied the same way — agents never self-organize
    let (agent_token, _agent_id, _delegation_id) = wired
        .stack
        .create_agent_with_delegation("organizer", &human_token, &["events.agent"])
        .await?;
    let agent = Api::new(&wired.service.base, &agent_token);
    let (status, body) = agent
        .post("/v0/projects", &json!({ "name": "Agent land" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    let denial = await_audit_entry(
        &wired.stack,
        "workitems.projects.create",
        human_id,
        |entry| entry["kind"] == "deny",
    )
    .await?;
    assert!(
        denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the delegated agent's create denial is audited: {denial}"
    );

    // the NATS face: the human creates over the subject id
    let nats_id = Uuid::now_v7();
    let envelope = aioverload_events::events::EventEnvelope::new(
        "test-client",
        json!({ "name": "Factory", "description": "the nats one" }),
    );
    let (_, outcome) = project_command(
        &wired.stack,
        &human_token,
        nats_id,
        "create",
        envelope.clone(),
    )
    .await?;
    let created = outcome["Ok"]
        .as_object()
        .unwrap_or_else(|| panic!("the human's NATS create succeeded: {outcome}"));
    assert_eq!(created["id"], nats_id.to_string());
    assert_eq!(created["owner_id"], human_id.to_string());

    // the SAME envelope replays the journal verbatim
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let (replied, replayed) =
        project_command(&wired.stack, &human_token, nats_id, "create", envelope).await?;
    assert_eq!(
        replied.payload["outcome"]["Ok"]["created_at"],
        serde_json::to_value(created["created_at"].clone())?,
        "the journal replays the recorded outcome verbatim"
    );
    assert!(replayed["Ok"].is_object());

    // a fresh envelope with the same subject id replays the standing row
    let outcome = project_command_once(
        &wired.stack,
        &human_token,
        nats_id,
        "create",
        json!({ "name": "Factory", "description": "the nats one" }),
    )
    .await?;
    assert_eq!(
        outcome["Ok"]["created_at"],
        created["created_at"].clone(),
        "a fresh envelope with the same subject id replays the standing row"
    );

    // the NATS twin of the entry gate: a DIFFERENT human's create over the
    // taken subject id is never a replay either — the same ops rule refuses
    let outcome = project_command_once(
        &wired.stack,
        &other_token,
        nats_id,
        "create",
        json!({ "name": "Factory", "description": "the nats one" }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("already stands"),
        "a different human's NATS create over the taken id conflicts: {outcome}"
    );

    // the NATS face: a machine's create is denied with the audited
    // human-only Err
    let outcome = project_command_once(
        &wired.stack,
        &machine_token,
        Uuid::now_v7(),
        "create",
        json!({ "name": "Machine land" }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the machine's NATS create is denied by the human-only rule: {outcome}"
    );
    // both faces audited the machine's denials (the HTTP one stands
    // already; the NATS one lands asynchronously)
    await_audit_denials(&wired.stack, "workitems.projects.create", machine_id, 2).await?;

    // the NATS face: a delegated agent's create is denied too
    let outcome = project_command_once(
        &wired.stack,
        &agent_token,
        Uuid::now_v7(),
        "create",
        json!({ "name": "Agent land" }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the delegated agent's NATS create is denied: {outcome}"
    );
    await_audit_denials(&wired.stack, "workitems.projects.create", human_id, 2).await?;

    wired.stack.teardown().await;
    Ok(())
}

/// P3-2 — the edit's first-writer-wins on both faces: only the writer
/// holding the row's current `updated_at` wins; a stale version with the
/// SAME content replays (200/Ok, the row unmoved), with DIFFERENT content
/// conflicts (409/Err). The two faces land the same state.
#[tokio::test(flavor = "multi_thread")]
async fn project_edit_is_first_writer_wins_on_both_faces() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let (status, project) = owner
        .post(
            "/v0/projects",
            &json!({ "name": "Platform", "description": "v1" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();
    let version = project["updated_at"]
        .as_str()
        .expect("a version")
        .to_string();

    // the HTTP edit wins with the current version
    let (status, edited) = owner
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform", "description": "v2", "expected_updated_at": version }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{edited}");
    assert_eq!(edited["project"]["description"], "v2");
    let moved = edited["project"]["updated_at"]
        .as_str()
        .expect("a version")
        .to_string();
    assert_ne!(moved, version, "the winning edit advanced the version");

    // a stale version with different content conflicts
    let (status, body) = owner
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform", "description": "v3", "expected_updated_at": version }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CONFLICT, "{body}");

    // a stale version with the SAME content replays: the row stands,
    // the version unmoved
    let (status, replay) = owner
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform", "description": "v2", "expected_updated_at": version }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{replay}");
    assert_eq!(
        replay["project"]["updated_at"], edited["project"]["updated_at"],
        "the same-content replay did not move the row"
    );

    // the NATS face lands the same state with the same rules
    let nats_id: Uuid = serde_json::from_value(project["id"].clone())?;
    let current = replay["project"]["updated_at"].as_str().expect("a version");
    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "edit",
        json!({ "name": "Platform", "description": "v3 (nats)", "expected_updated_at": current }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the NATS edit with the current version wins: {outcome}"
    );
    assert_eq!(outcome["Ok"]["project"]["description"], "v3 (nats)");
    // the stale version + different content refuses over NATS too
    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "edit",
        json!({ "name": "Platform", "description": "v4", "expected_updated_at": version }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("concurrently"),
        "the stale NATS edit conflicts: {outcome}"
    );
    // the stale version + the same content replays over NATS too
    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "edit",
        json!({ "name": "Platform", "description": "v3 (nats)", "expected_updated_at": version }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the same-content NATS edit replays: {outcome}"
    );

    // the standing state is what both faces last wrote
    let (_, detail) = owner.get(&format!("/v0/projects/{id}")).await?;
    assert_eq!(detail["project"]["description"], "v3 (nats)");
    assert_eq!(detail["members"].as_array().map(Vec::len), Some(0));

    wired.stack.teardown().await;
    Ok(())
}

/// P3-3 — the ownership transfer is org-admin only: the owner edits the
/// metadata but cannot hand the project over (audited denial on both
/// faces); the org-admin transfers; the fresh attributes decide the very
/// next call — the old owner loses edit, the new owner gains it.
#[tokio::test(flavor = "multi_thread")]
async fn project_ownership_transfer_is_org_admin_only() -> TestResult {
    let wired = wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let (status, project) = owner
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();
    let version = project["updated_at"]
        .as_str()
        .expect("a version")
        .to_string();

    let (successor_token, successor_id) = wired
        .stack
        .create_human("successor", "successor-password")
        .await?;

    // the owner's own attempted transfer is refused, audited
    let (status, body) = owner
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({
                "name": "Platform",
                "owner_id": successor_id,
                "expected_updated_at": version
            }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("org-admin")
    );
    let denial = await_audit_entry(&wired.stack, "workitems.projects.edit", owner_id, |entry| {
        entry["kind"] == "deny"
    })
    .await?;
    assert!(
        denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("org-admin"),
        "the owner's transfer denial is audited: {denial}"
    );

    // the NATS face: proofs never carry roles, so the transfer refuses
    // there too — audited, honestly
    let nats_id: Uuid = serde_json::from_value(project["id"].clone())?;
    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "edit",
        json!({
            "name": "Platform",
            "owner_id": successor_id,
            "expected_updated_at": version
        }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("org-admin"),
        "the NATS transfer is refused: {outcome}"
    );

    // the org-admin transfers the ownership
    let (status, transferred) = wired
        .admin
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform", "owner_id": successor_id, "expected_updated_at": version }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{transferred}");
    assert_eq!(transferred["project"]["owner_id"], successor_id.to_string());

    // the fresh attributes decide the very next call: the old owner is
    // denied, the new owner may edit
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform", "expected_updated_at": transferred["project"]["updated_at"] }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the old owner lost the project with the transfer"
    );
    let successor = Api::new(&wired.service.base, &successor_token);
    let (status, _) = successor
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({ "name": "Platform v2", "expected_updated_at": transferred["project"]["updated_at"] }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the new owner edits");

    wired.stack.teardown().await;
    Ok(())
}

/// P3-4 — the LIVE members matrix on the Project routes: the owner, a
/// member and an org-admin read; a foreign signed-in principal is denied
/// (audited); a memberless project denies non-admins while the org-admin's
/// role arm stays alive; the unknown project denies fail-closed — the
/// resolver's own reason, audited; the NATS face decides identically. A
/// member reads but never manages: the edit/members/repositories arms
/// carry no members clause.
#[tokio::test(flavor = "multi_thread")]
async fn the_live_members_matrix_on_project_routes() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let (status, project) = owner
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();
    let nats_id: Uuid = serde_json::from_value(project["id"].clone())?;

    // the owner adds a member
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let member = Api::new(&wired.service.base, &member_token);

    // the member reads (the LIVE members arm): get and items
    let (status, detail) = member.get(&format!("/v0/projects/{id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(detail["project"]["id"], id);
    let (status, items) = member.get(&format!("/v0/projects/{id}/items")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{items}");
    assert_eq!(items.as_array().map(Vec::len), Some(0));

    // the owner reads, the org-admin reads
    assert_eq!(
        owner.get(&format!("/v0/projects/{id}")).await?.0,
        reqwest::StatusCode::OK
    );
    assert_eq!(
        wired.admin.get(&format!("/v0/projects/{id}")).await?.0,
        reqwest::StatusCode::OK
    );

    // a foreign signed-in principal is denied, audited
    let (foreign_token, foreign_id) = wired
        .stack
        .create_human("foreign", "foreign-password")
        .await?;
    let foreign = Api::new(&wired.service.base, &foreign_token);
    let (status, body) = foreign.get(&format!("/v0/projects/{id}")).await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    let denials = wired
        .stack
        .audit_entries("workitems.projects.get", foreign_id)
        .await?;
    assert!(
        denials.iter().any(|entry| entry["kind"] == "deny"),
        "the foreign principal's read denial is audited: {denials:?}"
    );

    // a memberless project: non-admins deny (the empty member set can
    // only deny), the org-admin's role arm stays alive
    let (status, lonely) = owner
        .post("/v0/projects", &json!({ "name": "Lonely" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{lonely}");
    let lonely_id = lonely["id"].as_str().expect("an id").to_string();
    let (status, _) = member.get(&format!("/v0/projects/{lonely_id}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "an empty member list denies non-admins"
    );
    assert_eq!(
        wired
            .admin
            .get(&format!("/v0/projects/{lonely_id}"))
            .await?
            .0,
        reqwest::StatusCode::OK,
        "the role arm stays alive beside the empty members"
    );

    // an unknown project denies fail-closed — the resolver's own reason
    let unknown = Uuid::now_v7();
    let (status, body) = owner.get(&format!("/v0/projects/{unknown}")).await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown to the attribute resolver"),
        "the unknown project denies with the resolver's reason: {body}"
    );

    // a member reads but never manages: the edit, members and
    // repositories arms carry no members clause
    for path in [
        format!("/v0/projects/{id}/edit"),
        format!("/v0/projects/{id}/members"),
        format!("/v0/projects/{id}/members/remove"),
        format!("/v0/projects/{id}/repositories"),
        format!("/v0/projects/{id}/repositories/remove"),
        format!("/v0/projects/{id}/archive"),
        format!("/v0/projects/{id}/restore"),
    ] {
        let (status, _) = member.post(&path, &json!({})).await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "a member cannot manage: {path}"
        );
    }

    // the NATS face decides identically: the member's get passes (the
    // LIVE members arm); a guard-level denial on the durable face
    // answers no reply — the guard acks the command silently, only the
    // handler publishes replies (the pre-M3 semantics, unchanged) — so
    // the foreign get and the member's edit are asserted on the audit
    // trail
    let outcome =
        project_command_once(&wired.stack, &member_token, nats_id, "get", json!({})).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the member's NATS get passes: {outcome}"
    );
    project_command_unreplied(&wired.stack, &foreign_token, nats_id, "get", json!({})).await?;
    let denial = await_audit_entry(
        &wired.stack,
        "workitems.projects.get",
        foreign_id,
        |entry| entry["kind"] == "deny" && entry["context"]["face"] == "nats",
    )
    .await?;
    assert!(
        denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("policy"),
        "the NATS denial names the Cedar verdict: {denial}"
    );
    project_command_unreplied(
        &wired.stack,
        &member_token,
        nats_id,
        "edit",
        json!({ "name": "Platform", "expected_updated_at": detail["project"]["updated_at"] }),
    )
    .await?;
    let denial = await_audit_entry(
        &wired.stack,
        "workitems.projects.edit",
        member_id,
        |entry| entry["kind"] == "deny" && entry["context"]["face"] == "nats",
    )
    .await?;
    assert!(
        denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("policy"),
        "the member's NATS edit denial names the Cedar verdict: {denial}"
    );

    wired.stack.teardown().await;
    Ok(())
}

/// P3-5 — the list face's SQL scoping (ADR-0029 §4/§8): a foreign caller
/// sees none of their projects, an owner sees the rows they own, a member
/// sees the rows they belong to, the org-admin sees every row — the same
/// signed-in contract, the rows the difference.
#[tokio::test(flavor = "multi_thread")]
async fn project_list_is_sql_scoped() -> TestResult {
    let wired = wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let (status, own) = owner
        .post("/v0/projects", &json!({ "name": "Own project" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{own}");
    let own_id = own["id"].as_str().expect("an id").to_string();

    let (member_token, _member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let member = Api::new(&wired.service.base, &member_token);
    let (status, other) = member
        .post("/v0/projects", &json!({ "name": "Member project" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{other}");
    let other_id = other["id"].as_str().expect("an id").to_string();
    // the project's owner (the member) adds the other human as a member
    let (status, _) = member
        .post(
            &format!("/v0/projects/{other_id}/members"),
            &json!({ "principal_id": owner_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED);

    let (foreign_token, _) = wired
        .stack
        .create_human("foreign", "foreign-password")
        .await?;
    let foreign = Api::new(&wired.service.base, &foreign_token);

    let ids_of = |body: &Value| -> Vec<String> {
        body.as_array()
            .expect("a list")
            .iter()
            .map(|project| project["id"].as_str().expect("an id").to_string())
            .collect()
    };

    // a foreign caller sees none of it
    let (status, listed) = foreign.get("/v0/projects").await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(ids_of(&listed), Vec::<String>::new());

    // the owner sees the row they own and the row they belong to
    let (status, listed) = owner.get("/v0/projects").await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let ids = ids_of(&listed);
    assert!(ids.contains(&own_id), "the owner's own row: {ids:?}");
    assert!(ids.contains(&other_id), "the member row: {ids:?}");
    assert_eq!(ids.len(), 2, "nothing else leaks: {ids:?}");

    // the member sees the row they own (and belong to)
    let (status, listed) = member.get("/v0/projects").await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(ids_of(&listed), vec![other_id]);

    // the org-admin sees every row
    let (status, listed) = wired.admin.get("/v0/projects").await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(ids_of(&listed).len(), 2, "the org-admin sees all");

    wired.stack.teardown().await;
    Ok(())
}

/// P3-6 — membership and repository references are idempotent on both
/// faces: the first writer's row wins, replays return the standing
/// detail, the remove is absent-tolerant, and the catalog key rule
/// (the connector's own slug rule) refuses the malformed keys on both
/// faces.
#[tokio::test(flavor = "multi_thread")]
async fn membership_and_repositories_replay_on_both_faces() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let (status, project) = owner
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();
    let nats_id: Uuid = serde_json::from_value(project["id"].clone())?;

    let (_, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;

    // the add creates (201), the replay answers the standing row (200)
    let (status, added) = owner
        .post(
            &format!("/v0/projects/{id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{added}");
    let standing_added_by = added["members"][0]["added_by"].clone();
    let (status, replay) = owner
        .post(
            &format!("/v0/projects/{id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{replay}");
    assert_eq!(replay["members"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        replay["members"][0]["created_at"], added["members"][0]["created_at"],
        "the standing row wins the replay"
    );
    assert_eq!(replay["members"][0]["added_by"], standing_added_by);

    // the remove is absent-tolerant: once real, then the replay
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/members/remove"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, removed) = owner
        .post(
            &format!("/v0/projects/{id}/members/remove"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{removed}");
    assert_eq!(removed["members"].as_array().map(Vec::len), Some(0));

    // the registration creates, the replay answers the standing row
    let (status, registered) = owner
        .post(
            &format!("/v0/projects/{id}/repositories"),
            &json!({
                "key": "platform",
                "provider": "github",
                "external_ref": "AiOverload-io/aioverload-platform"
            }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{registered}");
    let (status, replay) = owner
        .post(
            &format!("/v0/projects/{id}/repositories"),
            &json!({ "key": "platform", "provider": "gitlab" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{replay}");
    assert_eq!(
        replay["repositories"][0]["provider"], "github",
        "the first writer's row wins the replay"
    );

    // the connector's own key rule refuses the malformed keys
    for bad_key in ["", "platform/mono", "the key"] {
        let (status, body) = owner
            .post(
                &format!("/v0/projects/{id}/repositories"),
                &json!({ "key": bad_key, "provider": "github" }),
            )
            .await?;
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "the key `{bad_key}` is refused: {body}"
        );
    }

    // the remove is absent-tolerant
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/repositories/remove"),
            &json!({ "key": "platform" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, removed) = owner
        .post(
            &format!("/v0/projects/{id}/repositories/remove"),
            &json!({ "key": "platform" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{removed}");
    assert_eq!(removed["repositories"].as_array().map(Vec::len), Some(0));

    // the NATS face: the same operations land the same state, and the
    // same envelope replays the journal verbatim
    let envelope = aioverload_events::events::EventEnvelope::new(
        "test-client",
        json!({ "principal_id": member_id }),
    );
    let (_, first) = project_command(
        &wired.stack,
        &owner_token,
        nats_id,
        "add_member",
        envelope.clone(),
    )
    .await?;
    assert!(
        first["Ok"].is_object(),
        "the NATS add_member works: {first}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let (_, replay) =
        project_command(&wired.stack, &owner_token, nats_id, "add_member", envelope).await?;
    assert!(
        replay["Ok"]["members"]
            .as_array()
            .is_some_and(|members| members.len() == 1),
        "the journal replay answers the standing detail: {replay}"
    );
    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "remove_member",
        json!({ "principal_id": member_id }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the NATS remove works: {outcome}"
    );

    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "add_repository",
        json!({ "key": "platform", "provider": "github" }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the NATS registration works: {outcome}"
    );
    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "add_repository",
        json!({ "key": "platform/mono", "provider": "github" }),
    )
    .await?;
    assert!(
        outcome["Err"].is_string(),
        "the malformed key refuses over NATS too: {outcome}"
    );
    let outcome = project_command_once(
        &wired.stack,
        &owner_token,
        nats_id,
        "remove_repository",
        json!({ "key": "platform" }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the NATS removal works: {outcome}"
    );

    // both faces left the same state
    let (_, detail) = owner.get(&format!("/v0/projects/{id}")).await?;
    assert_eq!(detail["members"].as_array().map(Vec::len), Some(0));
    assert_eq!(detail["repositories"].as_array().map(Vec::len), Some(0));

    wired.stack.teardown().await;
    Ok(())
}

/// P3-7 — the archive/restore machine: first-writer-wins on the current
/// status, a re-run replays, and the project faces themselves stay open
/// on an archived project (ADR-0029 §5 refuses item-level creates,
/// assignment and decide-starts — the M4 gate; the ADR does not forbid the
/// project faces, so edit, membership and repository operations stay
/// allowed here, a documented decision).
#[tokio::test(flavor = "multi_thread")]
async fn archived_projects_keep_their_faces_open() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let (status, project) = owner
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();
    let nats_id: Uuid = serde_json::from_value(project["id"].clone())?;

    // archive, then the idempotent replay
    let (status, archived) = owner
        .post(&format!("/v0/projects/{id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{archived}");
    assert_eq!(archived["project"]["status"], "archived");
    let (status, replay) = owner
        .post(&format!("/v0/projects/{id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{replay}");
    assert_eq!(replay["project"]["status"], "archived");

    // the reads stay open, the items list answers
    let (status, items) = owner.get(&format!("/v0/projects/{id}/items")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{items}");

    // the project faces stay open on the archived project: the edit,
    // membership and repository operations all answer
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/edit"),
            &json!({
                "name": "Platform (archived)",
                "expected_updated_at": archived["project"]["updated_at"]
            }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the archived project edits"
    );
    let (_, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "members are managed");
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/repositories"),
            &json!({ "key": "platform", "provider": "github" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "references are registered"
    );

    // the NATS face behaves identically: the archived project's commands
    // answer, restore works over both faces
    let outcome =
        project_command_once(&wired.stack, &owner_token, nats_id, "archive", json!({})).await?;
    assert!(
        outcome["Ok"]["project"]["status"] == "archived",
        "the NATS archive replays: {outcome}"
    );
    let outcome =
        project_command_once(&wired.stack, &owner_token, nats_id, "restore", json!({})).await?;
    assert_eq!(
        outcome["Ok"]["project"]["status"], "active",
        "the NATS restore works: {outcome}"
    );
    let (status, restored) = owner
        .post(&format!("/v0/projects/{id}/restore"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{restored}");
    assert_eq!(
        restored["project"]["status"], "active",
        "the replay restores nothing new"
    );

    wired.stack.teardown().await;
    Ok(())
}

/// P3-8 — the six lifecycle events (ADR-0029 §9): created, both
/// status_changed facts, member added/removed, repository
/// registered/removed — the right payloads, every envelope correlated by
/// the project id, every event firing on the real effect only (the
/// replayed add publishes nothing).
#[tokio::test(flavor = "multi_thread")]
async fn the_six_project_events_publish_with_correlation() -> TestResult {
    let wired = wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);

    // subscribe before the facts happen
    let mut created_sub = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.project.created".to_string())
        .await?;
    let mut status_sub = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.project.status_changed".to_string())
        .await?;
    let mut member_added_sub = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.project_member.added".to_string())
        .await?;
    let mut member_removed_sub = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.project_member.removed".to_string())
        .await?;
    let mut repo_registered_sub = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.project_repository.registered".to_string())
        .await?;
    let mut repo_removed_sub = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.project_repository.removed".to_string())
        .await?;

    // the drive: create, member add (+ replay), member remove,
    // repository register, repository remove, archive, restore
    let (status, project) = owner
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{project}");
    let id = project["id"].as_str().expect("an id").to_string();
    let id: Uuid = id.parse()?;

    let (_, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the replayed add");
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/members/remove"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/repositories"),
            &json!({ "key": "platform", "provider": "github" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let (status, _) = owner
        .post(
            &format!("/v0/projects/{id}/repositories/remove"),
            &json!({ "key": "platform" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _) = owner
        .post(&format!("/v0/projects/{id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _) = owner
        .post(&format!("/v0/projects/{id}/restore"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);

    // created
    let envelope = next_message(&mut created_sub, "project.created").await?;
    assert_eq!(envelope.correlation_id, Some(id));
    assert_eq!(envelope.payload["project_id"], id.to_string());
    assert_eq!(envelope.payload["owner_id"], owner_id.to_string());

    // the member add fired once — the replay published nothing
    let envelope = next_message(&mut member_added_sub, "project_member.added").await?;
    assert_eq!(envelope.correlation_id, Some(id));
    assert_eq!(envelope.payload["principal_id"], member_id.to_string());
    assert_no_message(&mut member_added_sub, "project_member.added (replay)").await?;

    // the member remove
    let envelope = next_message(&mut member_removed_sub, "project_member.removed").await?;
    assert_eq!(envelope.correlation_id, Some(id));
    assert_eq!(envelope.payload["principal_id"], member_id.to_string());

    // the repository registered
    let envelope = next_message(&mut repo_registered_sub, "project_repository.registered").await?;
    assert_eq!(envelope.correlation_id, Some(id));
    assert_eq!(envelope.payload["key"], "platform");
    assert_eq!(envelope.payload["provider"], "github");

    // the repository removed
    let envelope = next_message(&mut repo_removed_sub, "project_repository.removed").await?;
    assert_eq!(envelope.correlation_id, Some(id));
    assert_eq!(envelope.payload["key"], "platform");

    // the two status facts, in order
    let envelope = next_message(&mut status_sub, "project.status_changed (archive)").await?;
    assert_eq!(envelope.correlation_id, Some(id));
    assert_eq!(envelope.payload["from"], "active");
    assert_eq!(envelope.payload["to"], "archived");
    let envelope = next_message(&mut status_sub, "project.status_changed (restore)").await?;
    assert_eq!(envelope.payload["from"], "archived");
    assert_eq!(envelope.payload["to"], "active");

    wired.stack.teardown().await;
    Ok(())
}

/// P3-9 — the deploy path (ADR-0029 §8: "a NATS stream update at
/// deploy"): an M2-shaped deployment — the command stream capturing the
/// item arm only and the shared durable consumer filtering the item arm
/// only — is EXTENDED at boot: the service's ensure step updates the
/// stream's subjects and the consumer's filter, and a project command
/// flows on the very same stream and durable that pre-dated it, with the
/// item arm still flowing.
#[tokio::test(flavor = "multi_thread")]
async fn an_m2_command_stream_is_extended_at_boot() -> TestResult {
    let stack = boot_base().await?;
    let (service_token, service_id) = stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    stack
        .iam_state
        .store
        .grant_roles(service_id, &["delegation-reader".to_string()])
        .await?;

    // the M2 deployment: the stream and the durable with the item arm only
    let raw = async_nats::jetstream::new(stack.bus.client().clone());
    raw.create_stream(async_nats::jetstream::stream::Config {
        name: "WORKITEMS_CMD".to_string(),
        subjects: vec!["workitems.v0.item.*.cmd.>".to_string()],
        storage: async_nats::jetstream::stream::StorageType::File,
        retention: async_nats::jetstream::stream::RetentionPolicy::WorkQueue,
        duplicate_window: std::time::Duration::from_millis(100),
        // an out-of-band tuned setting (the operator's own
        // `nats stream update`) the deploy-time extension must PRESERVE —
        // the M3 NIT pin: the boot's stream update rebuilds over the LIVE
        // config, so only the subjects ever change
        max_messages: 1234,
        ..Default::default()
    })
    .await?;
    let stream = raw.get_stream("WORKITEMS_CMD").await?;
    stream
        .create_consumer(async_nats::jetstream::consumer::pull::Config {
            durable_name: Some("workitems-cmd".to_string()),
            filter_subject: "workitems.v0.item.*.cmd.>".to_string(),
            ..Default::default()
        })
        .await?;

    let mut service = WorkitemsProc::spawn(&stack, &service_token, "http://127.0.0.1:1").await?;
    let admin = Api::new(&service.base, &stack.admin_token);

    // the stream now captures both arms, the consumer filters both arms
    let info = raw.get_stream("WORKITEMS_CMD").await?.get_info().await?;
    assert_eq!(
        info.config.subjects,
        vec![
            "workitems.v0.item.*.cmd.>".to_string(),
            "workitems.v0.project.*.cmd.>".to_string()
        ],
        "the boot extended the stream subjects additively"
    );
    assert_eq!(
        info.config.max_messages, 1234,
        "the out-of-band tuning survived the boot's stream update (the M3 NIT)"
    );
    let consumer = stream.consumer_info("workitems-cmd").await?;
    assert_eq!(
        consumer.config.filter_subject, "workitems.v0.*.*.cmd.>",
        "the boot widened the durable's filter"
    );

    // a project command flows on the pre-existing stream and durable
    let (status, _) = admin
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let (_, project_id) = admin
        .post("/v0/projects", &json!({ "name": "Second" }))
        .await?;
    let project_id: Uuid = project_id["id"].as_str().expect("an id").parse()?;
    let outcome =
        project_command_once(&stack, &stack.admin_token, project_id, "get", json!({})).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the project command flows on the extended stream: {outcome}"
    );

    // the item arm still flows — the epic filed under the standing project
    // (M4: an item create requires a project; the org-admin's arm admits
    // the admin caller)
    let (status, epic) = admin
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Platform work", "project_id": project_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{epic}");
    let epic_id: Uuid = epic["id"].as_str().expect("an id").parse()?;
    let outcome = nats_command(&stack, &stack.admin_token, epic_id, "get", json!({})).await?;
    assert!(
        outcome["Ok"].is_object(),
        "the item arm still flows: {outcome}"
    );

    service.kill().await;
    stack.teardown().await;
    Ok(())
}

/// P3-10 — the create's take-race (the M3 NIT: a concurrent same-id
/// create surfaced the primary-key violation as a 500): two CONCURRENT
/// creates under the same caller-supplied id with different content —
/// exactly the window between the existence read and the insert. One
/// create commits; the other answers 409 on whichever branch it lands
/// (the pre-read's content conflict or the primary-key take-race), so
/// the race is retry-safe and NEVER an internal 500. Both faces share
/// the same ops method; the NATS face's sequential conflict is pinned
/// in P3-1.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_same_id_creates_answer_one_201_one_409_never_a_500() -> TestResult {
    let wired = wire().await?;
    let (human_token, _) = wired.stack.create_human("racer", "racer-password").await?;
    let human = Api::new(&wired.service.base, &human_token);

    // the race: different content, so the loser conflicts on both
    // branches — the pre-read's content conflict when the winner
    // committed first, the take-race's primary key when both inserts
    // were in flight
    let id = Uuid::now_v7();
    let alpha = json!({ "id": id, "name": "Alpha", "description": "the racing create" });
    let beta = json!({ "id": id, "name": "Beta", "description": "the racing create" });
    let (first, second) = tokio::join!(
        human.post("/v0/projects", &alpha),
        human.post("/v0/projects", &beta),
    );
    let (first_status, first_body) = first?;
    let (second_status, second_body) = second?;
    let mut statuses = [first_status, second_status];
    statuses.sort();
    assert_eq!(
        statuses,
        [reqwest::StatusCode::CREATED, reqwest::StatusCode::CONFLICT],
        "exactly one create commits and exactly one conflicts: {first_body} / {second_body}"
    );

    // which one won is the race's own; the standing row is the winner's
    // either way, and the loser's refusal names the rule
    let (winner_body, refusal_body) = if first_status == reqwest::StatusCode::CREATED {
        (first_body, second_body)
    } else {
        (second_body, first_body)
    };
    assert!(
        refusal_body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("already stands"),
        "the losing create names the taken id: {refusal_body}"
    );
    let (status, standing) = human.get(&format!("/v0/projects/{id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        standing["project"]["name"], winner_body["name"],
        "the standing row is the winner's, never rewritten: {standing}"
    );
    assert_eq!(standing["project"]["owner_id"], winner_body["owner_id"]);

    // and the race answered nothing else: replaying the winner's exact
    // create still answers 200 — the idempotence the ADR promises
    let (status, replay) = human
        .post(
            "/v0/projects",
            &json!({
                "id": id,
                "name": winner_body["name"],
                "description": "the racing create"
            }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{replay}");
    assert_eq!(replay["created_at"], standing["project"]["created_at"]);

    wired.stack.teardown().await;
    Ok(())
}
