//! The external work-item import suite (ADR-0035 R1, the one-way
//! provider-neutral intake of ADR-0033 §4–§6): the NATS-only
//! `import_external` command on the real stack — Postgres, NATS, iam in
//! process, the workitems service binary. The import never starts a
//! workflow, so most scenarios ride the domain wire (a dead workflows
//! URL); the initiator scenarios (ADR-0035 §5) boot the REAL workflows
//! service composed in process with a dead launcher URL — the execution
//! rows and their persisted initiators are the assertion surface, the
//! steps themselves fail fast. No connector exists yet (R2): the tests
//! drive the command exactly as the connector will.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// The story-refinement and story-implementation definitions the flow
/// wire publishes (the assign/decide starts need them).
const REFINEMENT_DEFINITION: &str = include_str!("../contracts/workflows/story-refinement.json");
const IMPL_DEFINITION: &str = include_str!("../contracts/workflows/story-implementation.json");

/// A domain wire: the workitems service over boot_base (no workflow
/// execution — the workflows URL points at a dead address).
struct Wire {
    stack: Stack,
    service: WorkitemsProc,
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
    Ok(Wire { stack, service })
}

/// A flow wire: the domain wire plus the REAL workflows service composed
/// in process (a dead launcher URL — the execution rows and their
/// persisted initiators are the assertion surface).
struct FlowWire {
    stack: Stack,
    /// Kept alive for the tasks' Drop guard; the reads ride the pool.
    _workflows: WorkflowsService,
    service: WorkitemsProc,
    admin: Api,
    workflows_pool: sqlx::PgPool,
}

async fn flow_wire() -> TestResult<FlowWire> {
    let stack = boot_base().await?;
    let (workflows_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let (workitems_token, workitems_id) = stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    stack
        .iam_state
        .store
        .grant_roles(workitems_id, &["delegation-reader".to_string()])
        .await?;
    let workflows = WorkflowsService::boot(&stack, &workflows_token, "http://127.0.0.1:1").await?;
    let wf_admin = Api::new(&workflows.base, &stack.admin_token);
    for definition in [REFINEMENT_DEFINITION, IMPL_DEFINITION] {
        let definition: Value = serde_json::from_str(definition)?;
        let (status, body) = wf_admin
            .post("/v0/definitions", &json!({ "definition": definition }))
            .await?;
        if !status.is_success() {
            return Err(format!("the definition publish failed: {status} {body}").into());
        }
    }
    let service = WorkitemsProc::spawn(&stack, &workitems_token, &workflows.base).await?;
    let admin = Api::new(&service.base, &stack.admin_token);
    let workflows_pool = sqlx::PgPool::connect(&stack.workflows_db_url).await?;
    Ok(FlowWire {
        stack,
        _workflows: workflows,
        service,
        admin,
        workflows_pool,
    })
}

/// One import payload builder — the fields every scenario varies.
fn upsert(
    provider: &str,
    key: &str,
    external_id: &str,
    number: &str,
    ts: &str,
    title: &str,
    event: &str,
) -> Value {
    json!({
        "provider": provider,
        "repository_key": key,
        "external_id": external_id,
        "external_number": number,
        "url": format!("https://example.test/{provider}/{key}/issues/{number}"),
        "labels": ["factory", "imported"],
        "external_updated_at": ts,
        "title": title,
        "description": format!("the body of {title}"),
        "event": event,
    })
}

/// Publishes one import command for the payload's derived item id and
/// returns the outcome.
async fn import(stack: &Stack, token: &str, payload: Value) -> TestResult<Value> {
    let id = derived_id(&payload);
    nats_command(stack, token, id, "import_external", payload).await
}

/// The deterministic id of the payload's external coordinates.
fn derived_id(payload: &Value) -> Uuid {
    aioverload_workitems::ids::external_item_id(
        payload["provider"].as_str().expect("a provider"),
        payload["repository_key"].as_str().expect("a key"),
        payload["external_id"].as_str().expect("an external id"),
    )
}

/// Creates a project the caller owns, with one repository catalog key
/// registered — the import's resolution home.
async fn project_fixture(api: &Api, name: &str, key: &str) -> TestResult<Value> {
    let (status, project) = api.post("/v0/projects", &json!({ "name": name })).await?;
    if !status.is_success() {
        return Err(format!("the project create failed: {status} {project}").into());
    }
    let id = project["id"].as_str().expect("an id").to_string();
    let (status, body) = api
        .post(
            &format!("/v0/projects/{id}/repositories"),
            &json!({ "key": key, "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the repository registration failed: {status} {body}").into());
    }
    Ok(project)
}

/// Adds a member to the project (the caller must own it).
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

/// The project owner joins their own project as a member: the item reads
/// and the decide gate on the ITEM's owner (the machine reporter) ∨ the
/// filing project's MEMBERS ∨ org-admin (the R0 matrix) — the project
/// owner is never duplicated into the member rows, so without this the
/// owner is an outsider to a machine-reported item, exactly as accepted.
async fn join_as_member(api: &Api, project_id: &str, principal_id: Uuid) -> TestResult<()> {
    add_member(api, project_id, principal_id).await
}

/// The activity kinds of one item, oldest first.
async fn activity_kinds(pool: &sqlx::PgPool, item_id: Uuid) -> TestResult<Vec<String>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT kind FROM activity WHERE work_item_id = $1 ORDER BY id")
            .bind(item_id)
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

/// The number of items carrying the id.
async fn item_count(pool: &sqlx::PgPool, item_id: Uuid) -> TestResult<i64> {
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM work_items WHERE id = $1")
        .bind(item_id)
        .fetch_one(pool)
        .await?;
    Ok(count)
}

/// Collects `workitems.v0.item.created` events: waits until `at_least`
/// arrived (or the wait expires), then drains a short grace window and
/// returns everything seen — the exact-count assertions tolerate no
/// phantom event.
async fn created_events(
    subscriber: &mut async_nats::Subscriber,
    at_least: usize,
) -> TestResult<Vec<Value>> {
    use futures::StreamExt;
    let mut events = Vec::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while events.len() < at_least && std::time::Instant::now() < deadline {
        if let Ok(Some(message)) =
            tokio::time::timeout(std::time::Duration::from_millis(500), subscriber.next()).await
        {
            let envelope: aioverload_events::events::EventEnvelope<Value> =
                serde_json::from_slice(&message.payload)?;
            events.push(envelope.payload);
        }
    }
    // the grace drain: a phantom duplicate would surface here
    while let Ok(Some(message)) =
        tokio::time::timeout(std::time::Duration::from_millis(700), subscriber.next()).await
    {
        let envelope: aioverload_events::events::EventEnvelope<Value> =
            serde_json::from_slice(&message.payload)?;
        events.push(envelope.payload);
    }
    Ok(events)
}

/// IMP-1 — the create: an opened issue imports as a `ready` Story under
/// the one deterministic machine-owned import Epic — the derived id, the
/// machine reporter, the resolved project, `target_repo` from the key,
/// the external reference stored 1:1 — with exactly one external activity
/// on the Story, one `created` on the Epic, and exactly two
/// `item.created` events (Epic + Story).
#[tokio::test(flavor = "multi_thread")]
async fn an_opened_issue_imports_as_a_ready_story_under_the_deterministic_epic() -> TestResult {
    let wired = wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = project_fixture(&owner, "Factory", "factory-smoke").await?;
    let project_id: Uuid = project["id"].as_str().expect("an id").parse()?;
    join_as_member(&owner, &project_id.to_string(), owner_id).await?;
    let (machine_token, machine_id) = wired.stack.create_machine("github-connector", &[]).await?;
    let mut created = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.item.created")
        .await?;

    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Add the smoke file",
        "opened",
    );
    let item_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    let item = &outcome["Ok"];
    assert!(item.is_object(), "the import answers the item: {outcome}");
    assert_eq!(item["id"], item_id.to_string(), "the derived id");
    assert_eq!(item["type_name"], "story");
    assert_eq!(item["status"], "ready", "an imported Story starts ready");
    assert_eq!(
        item["reporter_id"],
        machine_id.to_string(),
        "the reporter is the verified machine proof subject, never a payload field"
    );
    assert_eq!(item["title"], "Add the smoke file");
    assert_eq!(item["description"], "the body of Add the smoke file");
    assert_eq!(item["acceptance_criteria"], "");
    assert_eq!(item["target_repo"], "factory-smoke");
    assert_eq!(item["project_id"], project_id.to_string());
    let epic_id = aioverload_workitems::ids::import_epic_id(project_id, "github", "factory-smoke");
    assert_eq!(
        item["parent_id"],
        epic_id.to_string(),
        "the Story files under the deterministic import Epic"
    );
    let reference = &item["external_ref"];
    assert_eq!(reference["provider"], "github");
    assert_eq!(reference["repository_key"], "factory-smoke");
    assert_eq!(reference["external_id"], "12345");
    assert_eq!(reference["external_number"], "42");
    assert_eq!(reference["labels"], json!(["factory", "imported"]));
    assert_eq!(reference["external_updated_at"], "2026-12-09T10:00:00Z");

    // the Epic: machine-owned, root, display-only title, same project
    let (status, detail) = owner.get(&format!("/v0/items/{epic_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    let epic = &detail["item"];
    assert_eq!(epic["type_name"], "epic");
    assert!(epic["parent_id"].is_null(), "the import Epic is root");
    assert_eq!(epic["reporter_id"], machine_id.to_string());
    assert_eq!(epic["title"], "External issues (github:factory-smoke)");
    assert_eq!(epic["project_id"], project_id.to_string());
    assert!(
        epic["external_ref"].is_null(),
        "the container is not itself an external item"
    );

    // the activities: one external_imported on the Story, one created on
    // the Epic — both by the machine
    assert_eq!(
        activity_kinds(&wired.stack.pool, item_id).await?,
        vec!["external_imported".to_string()]
    );
    assert_eq!(
        activity_kinds(&wired.stack.pool, epic_id).await?,
        vec!["created".to_string()]
    );
    let story_actor: (Option<Uuid>,) =
        sqlx::query_as("SELECT actor_id FROM activity WHERE work_item_id = $1")
            .bind(item_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(story_actor.0, Some(machine_id));

    // exactly two item.created events — the Epic and the Story
    let events = created_events(&mut created, 2).await?;
    assert_eq!(events.len(), 2, "exactly two item.created: {events:?}");
    let mut ids: Vec<&str> = events
        .iter()
        .filter_map(|event| event["work_item_id"].as_str())
        .collect();
    ids.sort();
    let mut expected = vec![item_id.to_string(), epic_id.to_string()];
    expected.sort();
    assert_eq!(ids, expected);

    wired.stack.teardown().await;
    Ok(())
}

/// IMP-2 — idempotence: the SAME envelope replays through the journal
/// (one item, one activity, no new event); a DISTINCT envelope with an
/// EQUAL timestamp is acknowledged as a no-op (the standing item, still
/// one activity, still no new event).
#[tokio::test(flavor = "multi_thread")]
async fn the_same_envelope_replays_and_an_equal_timestamp_is_a_noop() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;
    let mut created = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.item.created")
        .await?;

    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Add the smoke file",
        "opened",
    );
    let item_id = derived_id(&payload);
    let envelope = aioverload_events::events::EventEnvelope::new("test-client", payload.clone());
    let first = nats_command_envelope(
        &wired.stack.bus,
        &wired.stack.iam_base,
        &machine_token,
        item_id,
        "import_external",
        envelope.clone(),
    )
    .await?;
    assert!(first["Ok"].is_object(), "the create: {first}");

    // the SAME envelope: the journal replays the recorded Ok (past the
    // stream's 100 ms duplicate window — the house replay pattern)
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let replay = nats_command_envelope(
        &wired.stack.bus,
        &wired.stack.iam_base,
        &machine_token,
        item_id,
        "import_external",
        envelope,
    )
    .await?;
    assert_eq!(replay["Ok"]["id"], item_id.to_string(), "{replay}");

    // a DISTINCT envelope with an EQUAL timestamp (and different
    // content): acknowledged, never applied
    let stale = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "A different title entirely",
        "edited",
    );
    let noop = import(&wired.stack, &machine_token, stale).await?;
    assert_eq!(noop["Ok"]["id"], item_id.to_string(), "{noop}");
    assert_eq!(
        noop["Ok"]["title"], "Add the smoke file",
        "an equal timestamp never regresses the content"
    );

    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 1);
    assert_eq!(
        activity_kinds(&wired.stack.pool, item_id).await?,
        vec!["external_imported".to_string()],
        "no phantom activity from the replay or the no-op"
    );
    let events = created_events(&mut created, 2).await?;
    assert_eq!(
        events.len(),
        2,
        "no duplicate item.created from the replay or the no-op: {events:?}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-3 — a newer edit updates ONLY the imported fields: after a real
/// assignment (the item is `in_progress` with an assignee and a
/// delegation), a fresher edited delivery moves title/description/
/// labels/url and appends `external_edited` — the status, the assignee,
/// the delegation, the counters and the acceptance criteria never reset.
#[tokio::test(flavor = "multi_thread")]
async fn a_newer_edit_updates_only_the_imported_fields() -> TestResult {
    let wired = wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = project_fixture(&owner, "Factory", "factory-smoke").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    join_as_member(&owner, &project_id, owner_id).await?;
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let (status, body) = owner
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{body}");
    let member = Api::new(&wired.service.base, &member_token);
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("member-analyst", &member_token, &["events.agent"])
        .await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Add the smoke file",
        "opened",
    );
    let item_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    assert!(outcome["Ok"].is_object(), "{outcome}");

    // a member assigns with their own delegation (the R0 rule on an
    // imported item): the validation passes, only the start fails against
    // the dead workflows URL — the assignment committed
    let (status, body) = member
        .post(
            &format!("/v0/items/{item_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the member's own delegation passes; only the start fails: {body}"
    );
    let (_, detail) = owner.get(&format!("/v0/items/{item_id}")).await?;
    assert_eq!(detail["item"]["status"], "in_progress");
    assert_eq!(detail["item"]["assignee_id"], agent_id.to_string());

    // the fresher edit: only the imported fields move — title,
    // description AND the external data (number, url, labels)
    let mut edit = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T11:00:00Z",
        "Add the smoke file, revised",
        "edited",
    );
    edit["external_number"] = json!("43");
    edit["url"] = json!("https://example.test/github/factory-smoke/issues/43-moved");
    edit["labels"] = json!(["revised", "triaged"]);
    let outcome = import(&wired.stack, &machine_token, edit).await?;
    let item = &outcome["Ok"];
    assert_eq!(item["title"], "Add the smoke file, revised");
    assert_eq!(
        item["description"],
        "the body of Add the smoke file, revised"
    );
    assert_eq!(
        item["external_ref"]["external_updated_at"],
        "2026-12-09T11:00:00Z"
    );
    // the external data moved too — verified on a fresh read of the
    // persisted DTO, not only on the command's reply
    let (status, detail) = owner.get(&format!("/v0/items/{item_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    let reference = &detail["item"]["external_ref"];
    assert_eq!(reference["external_number"], "43");
    assert_eq!(
        reference["url"],
        "https://example.test/github/factory-smoke/issues/43-moved"
    );
    assert_eq!(reference["labels"], json!(["revised", "triaged"]));
    assert_eq!(reference["external_updated_at"], "2026-12-09T11:00:00Z");
    // the internal state never reset
    assert_eq!(
        item["status"], "in_progress",
        "an external edit never resets the internal status"
    );
    assert_eq!(item["assignee_id"], agent_id.to_string());
    assert_eq!(item["delegation_id"], delegation_id.to_string());
    assert_eq!(item["assignment_seq"], 1);
    assert_eq!(item["target_repo"], "factory-smoke");
    assert_eq!(item["acceptance_criteria"], "");
    assert_eq!(item["project_id"], project_id);
    assert_eq!(
        activity_kinds(&wired.stack.pool, item_id).await?,
        vec![
            "external_imported".to_string(),
            "assigned".to_string(),
            "external_edited".to_string()
        ],
        "exactly one activity per effect"
    );
    // the persisted analysis initiator is the human assigner (ADR-0035
    // §5) — the machine reporter never initiates
    let (initiator,): (Option<Uuid>,) =
        sqlx::query_as("SELECT analysis_initiator_id FROM work_items WHERE id = $1")
            .bind(item_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(initiator, Some(member_id));
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-4 — the freshness guard: a STALE (older) delivery after a newer
/// one is acknowledged, not applied; an EQUAL timestamp with different
/// content is a no-op — the stored content never regresses, no activity
/// accrues.
#[tokio::test(flavor = "multi_thread")]
async fn a_stale_or_equal_delivery_is_acknowledged_not_applied() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    // the newer content lands first
    let newer = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T12:00:00Z",
        "The newer title",
        "opened",
    );
    let item_id = derived_id(&newer);
    let outcome = import(&wired.stack, &machine_token, newer).await?;
    assert!(outcome["Ok"].is_object(), "{outcome}");

    // out-of-order: the older delivery arrives after
    let older = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "The older title",
        "edited",
    );
    let outcome = import(&wired.stack, &machine_token, older).await?;
    assert_eq!(outcome["Ok"]["title"], "The newer title", "{outcome}");

    // equal timestamp, different content: still a no-op
    let equal = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T12:00:00Z",
        "A conflicting same-second title",
        "edited",
    );
    let outcome = import(&wired.stack, &machine_token, equal).await?;
    assert_eq!(outcome["Ok"]["title"], "The newer title", "{outcome}");
    assert_eq!(
        activity_kinds(&wired.stack.pool, item_id).await?,
        vec!["external_imported".to_string()],
        "stale and equal deliveries accrue no activity"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-5 — an external close NEVER deletes or cancels the internal item
/// and a reopen records its activity only: the status stays `ready`
/// throughout, the item stays readable, no cancel chain starts.
#[tokio::test(flavor = "multi_thread")]
async fn an_external_close_never_cancels_and_a_reopen_records_activity_only() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    let opened = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Add the smoke file",
        "opened",
    );
    let item_id = derived_id(&opened);
    assert!(import(&wired.stack, &machine_token, opened).await?["Ok"].is_object());

    let closed = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T11:00:00Z",
        "Add the smoke file",
        "closed",
    );
    let outcome = import(&wired.stack, &machine_token, closed).await?;
    assert_eq!(
        outcome["Ok"]["status"], "ready",
        "an external close never cancels: {outcome}"
    );
    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 1);
    let (settled, failed): (
        Option<chrono::DateTime<chrono::Utc>>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as("SELECT cancel_settled_at, cancel_failed_at FROM work_items WHERE id = $1")
        .bind(item_id)
        .fetch_one(&wired.stack.pool)
        .await?;
    assert!(
        settled.is_none() && failed.is_none(),
        "no cancel chain ever started"
    );

    let reopened = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T12:00:00Z",
        "Add the smoke file",
        "reopened",
    );
    let outcome = import(&wired.stack, &machine_token, reopened).await?;
    assert_eq!(outcome["Ok"]["status"], "ready", "{outcome}");
    assert_eq!(
        activity_kinds(&wired.stack.pool, item_id).await?,
        vec![
            "external_imported".to_string(),
            "external_closed".to_string(),
            "external_reopened".to_string()
        ],
        "the close and the reopen are activity only"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-6 — a missed `opened` is self-healing: a first delivery of
/// `edited` (or `closed`) creates the ready Story and records the
/// relevant activity — the import converges without the opening event.
#[tokio::test(flavor = "multi_thread")]
async fn a_missed_open_is_self_healing() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    let edited_first = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "First seen edited",
        "edited",
    );
    let edited_id = derived_id(&edited_first);
    let outcome = import(&wired.stack, &machine_token, edited_first).await?;
    assert_eq!(outcome["Ok"]["status"], "ready", "{outcome}");
    assert_eq!(outcome["Ok"]["type_name"], "story");
    assert_eq!(
        activity_kinds(&wired.stack.pool, edited_id).await?,
        vec!["external_edited".to_string()],
        "the first delivery records its own event's activity"
    );

    let closed_first = upsert(
        "github",
        "factory-smoke",
        "777",
        "77",
        "2026-12-09T10:00:00Z",
        "First seen closed",
        "closed",
    );
    let closed_id = derived_id(&closed_first);
    let outcome = import(&wired.stack, &machine_token, closed_first).await?;
    assert_eq!(outcome["Ok"]["status"], "ready", "{outcome}");
    assert_eq!(
        activity_kinds(&wired.stack.pool, closed_id).await?,
        vec!["external_closed".to_string()]
    );
    wired.stack.teardown().await;
    Ok(())
}

/// The exact count of audited deny entries of `action` by `principal_id`
/// (one read — pair with a grace wait when exactness matters).
async fn audit_deny_count(stack: &Stack, action: &str, principal_id: Uuid) -> TestResult<usize> {
    let response = reqwest::Client::new()
        .get(format!("{}/v0/audit", stack.iam_base))
        .bearer_auth(&stack.admin_token)
        .query(&[
            ("action", action.to_string()),
            ("principal_id", principal_id.to_string()),
        ])
        .send()
        .await?;
    let body: Value = response.json().await?;
    Ok(body["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|entry| entry["kind"] == "deny")
        .count())
}

/// IMP-7 — the repository-key resolution failures are deterministic,
/// journaled AND audited (ADR-0033 §6: an unknown repository is a
/// deterministic, audited failure): an unknown key, an ambiguous
/// registration (even with one archived) and an archived project each
/// refuse with their own Err and land their ops-denial audit row. The
/// audit semantics are the established ops-audit ones: ONE row per actual
/// evaluation — a same-envelope replay is served from the journal without
/// re-executing (no new row), a DISTINCT delivery of the same refused
/// upsert is a new decision and audits again. No item is ever created.
#[tokio::test(flavor = "multi_thread")]
async fn unknown_ambiguous_and_archived_repository_keys_fail_deterministically() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (machine_token, machine_id) = wired.stack.create_machine("github-connector", &[]).await?;

    // unknown key: deterministic Err, journaled, audited — the same
    // envelope replays the same refusal WITHOUT re-executing (no new
    // audit row); a distinct envelope is a new decision and audits again
    let payload = upsert(
        "github",
        "unregistered",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Nowhere to file",
        "opened",
    );
    let item_id = derived_id(&payload);
    let envelope = aioverload_events::events::EventEnvelope::new("test-client", payload.clone());
    let first = nats_command_envelope(
        &wired.stack.bus,
        &wired.stack.iam_base,
        &machine_token,
        item_id,
        "import_external",
        envelope.clone(),
    )
    .await?;
    assert!(
        first["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("no project registers the repository key `unregistered`"),
        "the unknown-key refusal: {first}"
    );
    await_audit_denials(
        &wired.stack,
        "workitems.items.import_external",
        machine_id,
        1,
    )
    .await?;
    // the same envelope replays the journaled refusal (past the stream's
    // duplicate window) — served from the journal, nothing re-executes
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let replay = nats_command_envelope(
        &wired.stack.bus,
        &wired.stack.iam_base,
        &machine_token,
        item_id,
        "import_external",
        envelope,
    )
    .await?;
    assert_eq!(replay["Err"], first["Err"], "the refusal is journaled");
    tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
    assert_eq!(
        audit_deny_count(&wired.stack, "workitems.items.import_external", machine_id).await?,
        1,
        "the journal replay re-executes nothing: still one audited denial"
    );
    // a DISTINCT envelope of the same refused upsert: a new evaluation,
    // audited again — the intended semantics, not a multiplied side effect
    let distinct = import(&wired.stack, &machine_token, payload).await?;
    assert!(
        distinct["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("no project registers the repository key `unregistered`"),
        "the distinct delivery refuses identically: {distinct}"
    );
    await_audit_denials(
        &wired.stack,
        "workitems.items.import_external",
        machine_id,
        2,
    )
    .await?;
    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 0);

    // ambiguous: a second project registers the same key — even after
    // one of them archives, the registration stays ambiguous; each
    // delivery is its own audited decision
    let second = project_fixture(&owner, "Factory Two", "factory-smoke").await?;
    let second_id = second["id"].as_str().expect("an id").to_string();
    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Ambiguous home",
        "opened",
    );
    let item_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload.clone()).await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("registered on 2 projects"),
        "the ambiguous refusal: {outcome}"
    );
    await_audit_denials(
        &wired.stack,
        "workitems.items.import_external",
        machine_id,
        3,
    )
    .await?;
    let (status, body) = owner
        .post(&format!("/v0/projects/{second_id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("registered on 2 projects"),
        "an archived twin does not disambiguate: {outcome}"
    );
    await_audit_denials(
        &wired.stack,
        "workitems.items.import_external",
        machine_id,
        4,
    )
    .await?;
    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 0);

    // archived: the ONLY registration's project is archived
    let third = project_fixture(&owner, "Factory Three", "old-key").await?;
    let third_id = third["id"].as_str().expect("an id").to_string();
    let (status, body) = owner
        .post(&format!("/v0/projects/{third_id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let payload = upsert(
        "github",
        "old-key",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Archived home",
        "opened",
    );
    let item_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("is archived"),
        "the archived refusal: {outcome}"
    );
    await_audit_denials(
        &wired.stack,
        "workitems.items.import_external",
        machine_id,
        5,
    )
    .await?;
    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 0);
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-8 — the machine-only rule: a human and a delegated agent are both
/// denied and audited (even though the signed-in Cedar contract admits
/// them — the audited ops predicate is the gate, so a transport ACL
/// error grants nothing); no item is created.
#[tokio::test(flavor = "multi_thread")]
async fn humans_and_delegated_agents_are_denied_and_audited() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (human_token, human_id) = wired
        .stack
        .create_human("eager-human", "eager-password")
        .await?;

    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "A human tries",
        "opened",
    );
    let item_id = derived_id(&payload);
    let outcome = import(&wired.stack, &human_token, payload.clone()).await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("machine"),
        "the human is denied by the machine-only rule: {outcome}"
    );
    await_audit_denials(&wired.stack, "workitems.items.import_external", human_id, 1).await?;
    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 0);

    // a delegated agent: the chain verifies, the ops predicate still
    // refuses — audited under the effective (delegator) principal
    let (delegator_token, delegator_id) = wired
        .stack
        .create_human("delegator", "delegator-password")
        .await?;
    let (agent_token, _agent_id, _delegation_id) = wired
        .stack
        .create_agent_with_delegation("import-agent", &delegator_token, &["events.agent"])
        .await?;
    let outcome = import(&wired.stack, &agent_token, payload).await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("machine"),
        "the delegated agent is denied by the machine-only rule: {outcome}"
    );
    await_audit_denials(
        &wired.stack,
        "workitems.items.import_external",
        delegator_id,
        1,
    )
    .await?;
    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 0);
    wired.stack.teardown().await;
    Ok(())
}

/// Polls iam's audit trail until at least `count` deny entries of
/// `action` by `principal_id` stand (the item_members suite's helper,
/// face-blind).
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

/// IMP-9 — the subject id must BE the derived id: a mismatched subject is
/// a deterministic refusal, no item is created.
#[tokio::test(flavor = "multi_thread")]
async fn a_subject_id_that_is_not_the_derived_id_is_refused() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Misaddressed",
        "opened",
    );
    let wrong_id = Uuid::now_v7();
    let outcome = nats_command(
        &wired.stack,
        &machine_token,
        wrong_id,
        "import_external",
        payload.clone(),
    )
    .await?;
    let expected = derived_id(&payload);
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains(&expected.to_string()),
        "the refusal names the derived id: {outcome}"
    );
    assert_eq!(item_count(&wired.stack.pool, wrong_id).await?, 0);
    assert_eq!(item_count(&wired.stack.pool, expected).await?, 0);
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-10 — the same issue number from two providers imports two items
/// (ADR-0033 §6: GitHub and GitLab can both have a `#42`): distinct
/// derived ids, distinct Stories, distinct per-provider Epics, both filed
/// under the one project the key resolves to.
#[tokio::test(flavor = "multi_thread")]
async fn the_same_number_from_two_providers_imports_two_items() -> TestResult {
    let wired = wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = project_fixture(&owner, "Factory", "factory-smoke").await?;
    let project_id: Uuid = project["id"].as_str().expect("an id").parse()?;
    join_as_member(&owner, &project_id.to_string(), owner_id).await?;
    let (machine_token, _) = wired.stack.create_machine("connector", &[]).await?;

    let github = upsert(
        "github",
        "factory-smoke",
        "42",
        "42",
        "2026-12-09T10:00:00Z",
        "The GitHub forty-two",
        "opened",
    );
    let gitlab = upsert(
        "gitlab",
        "factory-smoke",
        "42",
        "42",
        "2026-12-09T10:00:00Z",
        "The GitLab forty-two",
        "opened",
    );
    let github_id = derived_id(&github);
    let gitlab_id = derived_id(&gitlab);
    assert_ne!(github_id, gitlab_id, "distinct derived ids");
    let outcome = import(&wired.stack, &machine_token, github).await?;
    assert_eq!(outcome["Ok"]["id"], github_id.to_string(), "{outcome}");
    let outcome = import(&wired.stack, &machine_token, gitlab).await?;
    assert_eq!(outcome["Ok"]["id"], gitlab_id.to_string(), "{outcome}");

    // two Stories under two per-provider Epics, one project
    let github_epic =
        aioverload_workitems::ids::import_epic_id(project_id, "github", "factory-smoke");
    let gitlab_epic =
        aioverload_workitems::ids::import_epic_id(project_id, "gitlab", "factory-smoke");
    assert_ne!(github_epic, gitlab_epic);
    let (status, detail) = owner.get(&format!("/v0/items/{github_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(detail["item"]["parent_id"], github_epic.to_string());
    let (status, detail) = owner.get(&format!("/v0/items/{gitlab_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(detail["item"]["parent_id"], gitlab_epic.to_string());
    let (refs,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM work_item_external_refs WHERE item_id IN ($1, $2)")
            .bind(github_id)
            .bind(gitlab_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(refs, 2);
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-11 — the create race: four concurrent deliveries of the SAME
/// issue (distinct envelopes, equal timestamps) converge on ONE Epic,
/// ONE Story, ONE reference row, ONE external activity — and exactly two
/// `item.created` events.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_deliveries_of_the_same_issue_create_one_epic_and_one_story() -> TestResult {
    let wired = wire().await?;
    let (owner_token, _) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    project_fixture(&owner, "Factory", "factory-smoke").await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;
    let mut created = wired
        .stack
        .bus
        .client()
        .subscribe("workitems.v0.item.created")
        .await?;

    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "The raced issue",
        "opened",
    );
    let item_id = derived_id(&payload);
    let mut deliveries = Vec::new();
    for _ in 0..4 {
        let stack_bus = wired.stack.bus.clone();
        let iam_base = wired.stack.iam_base.clone();
        let token = machine_token.clone();
        let payload = payload.clone();
        deliveries.push(tokio::spawn(async move {
            nats_command_envelope(
                &stack_bus,
                &iam_base,
                &token,
                item_id,
                "import_external",
                aioverload_events::events::EventEnvelope::new("test-client", payload),
            )
            .await
        }));
    }
    for delivery in deliveries {
        let outcome = delivery.await??;
        assert_eq!(
            outcome["Ok"]["id"],
            item_id.to_string(),
            "every concurrent delivery converges on the one item: {outcome}"
        );
    }

    assert_eq!(item_count(&wired.stack.pool, item_id).await?, 1);
    let (refs,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM work_item_external_refs WHERE item_id = $1")
            .bind(item_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(refs, 1);
    let (epics,): (i64,) = sqlx::query_as(
        "SELECT count(*) FROM work_items WHERE parent_id IS NULL AND type_name = 'epic'",
    )
    .fetch_one(&wired.stack.pool)
    .await?;
    assert_eq!(epics, 1, "one import Epic for the triple");
    assert_eq!(
        activity_kinds(&wired.stack.pool, item_id).await?,
        vec!["external_imported".to_string()],
        "exactly one external activity across the race"
    );
    let events = created_events(&mut created, 2).await?;
    assert_eq!(
        events.len(),
        2,
        "exactly two item.created across the race: {events:?}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-12 — the imported item's refinement and implementation initiators
/// are the authenticated human assigner and decider (ADR-0035 §5),
/// persisted and carried into the REAL workflows executions — the machine
/// reporter never initiates; a human-reported item keeps the reporter
/// even when an org-admin assigns it.
#[tokio::test(flavor = "multi_thread")]
async fn imported_initiators_are_the_human_assigner_and_decider() -> TestResult {
    let wired = flow_wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = project_fixture(&owner, "Factory", "factory-smoke").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    join_as_member(&owner, &project_id, owner_id).await?;
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let (status, body) = owner
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{body}");
    let member = Api::new(&wired.service.base, &member_token);
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("member-analyst", &member_token, &["events.agent"])
        .await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    // the machine imports; the member assigns with their own delegation —
    // the REAL refinement starts with the member as its initiator
    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "Add the smoke file",
        "opened",
    );
    let item_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    assert!(outcome["Ok"].is_object(), "{outcome}");
    let (status, assigned) = member
        .post(
            &format!("/v0/items/{item_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{assigned}");
    let analysis_execution: Uuid = assigned["analysis_execution_id"]
        .as_str()
        .expect("an execution id")
        .parse()?;
    let (persisted,): (Option<Uuid>,) =
        sqlx::query_as("SELECT analysis_initiator_id FROM work_items WHERE id = $1")
            .bind(item_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(
        persisted,
        Some(member_id),
        "the analysis initiator is the human assigner"
    );
    let (recorded,): (Option<Uuid>,) =
        sqlx::query_as("SELECT initiator_id FROM executions WHERE execution_id = $1")
            .bind(analysis_execution.to_string())
            .fetch_one(&wired.workflows_pool)
            .await?;
    assert_eq!(
        recorded,
        Some(member_id),
        "the refinement execution names the human assigner as its initiator"
    );

    // the owner decides (approve): the REAL implementation starts with
    // the decider as its initiator
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1")
        .bind(item_id)
        .execute(&wired.stack.pool)
        .await?;
    let (status, decided) = owner
        .post(
            &format!("/v0/items/{item_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{decided}");
    let implementation_execution: Uuid = decided["implementation_execution_id"]
        .as_str()
        .expect("an execution id")
        .parse()?;
    let (persisted,): (Option<Uuid>,) =
        sqlx::query_as("SELECT implementation_initiator_id FROM work_items WHERE id = $1")
            .bind(item_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(
        persisted,
        Some(owner_id),
        "the implementation initiator is the human decider"
    );
    let (recorded,): (Option<Uuid>,) =
        sqlx::query_as("SELECT initiator_id FROM executions WHERE execution_id = $1")
            .bind(implementation_execution.to_string())
            .fetch_one(&wired.workflows_pool)
            .await?;
    assert_eq!(
        recorded,
        Some(owner_id),
        "the implementation execution names the human decider as its initiator"
    );

    // the legacy rule is untouched: a human-reported item keeps the
    // REPORTER as the initiator even when the org-admin assigns it
    let epic = create_epic(&owner, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&owner, &project_id, &epic_id, "A human story").await?;
    let story_id: Uuid = story["id"].as_str().expect("an id").parse()?;
    let (_admin_agent, admin_agent_id, admin_delegation_id) = wired
        .stack
        .create_agent_with_delegation("admin-analyst", &wired.stack.admin_token, &["events.agent"])
        .await?;
    let (status, assigned) = wired
        .admin
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": admin_agent_id, "delegation_id": admin_delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the org-admin assigns with their own delegation: {assigned}"
    );
    let (persisted,): (Option<Uuid>,) =
        sqlx::query_as("SELECT analysis_initiator_id FROM work_items WHERE id = $1")
            .bind(story_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(
        persisted,
        Some(owner_id),
        "a human-reported item keeps the reporter as the initiator — an admin assignment changes nothing"
    );
    let analysis_execution: Uuid = assigned["analysis_execution_id"]
        .as_str()
        .expect("an execution id")
        .parse()?;
    let (recorded,): (Option<Uuid>,) =
        sqlx::query_as("SELECT initiator_id FROM executions WHERE execution_id = $1")
            .bind(analysis_execution.to_string())
            .fetch_one(&wired.workflows_pool)
            .await?;
    assert_eq!(recorded, Some(owner_id));
    wired.stack.teardown().await;
    Ok(())
}

/// Creates an epic through the HTTP face, filed under the project.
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
            &json!({
                "type_name": "story",
                "parent_id": epic_id,
                "title": title,
                "target_repo": "factory-smoke",
                "project_id": project_id,
            }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the story create failed: {status} {body}").into());
    }
    Ok(body)
}

/// IMP-13 — the reconciler's NotFound re-drives read the persisted
/// initiators VERBATIM (ADR-0035 §5): a staged missing analysis start
/// re-drives with the imported item's human assigner, a staged missing
/// implementation start with its human decider — and since ADR-0036 §5 an
/// execution id with a NULL initiator is unrepresentable: the
/// migration-0006 CHECK refuses the write itself, no runtime fallback
/// fabricates one.
#[tokio::test(flavor = "multi_thread")]
async fn the_reconciler_redrives_with_the_persisted_initiators() -> TestResult {
    let wired = flow_wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = project_fixture(&owner, "Factory", "factory-smoke").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let (status, body) = owner
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{body}");
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("member-analyst", &member_token, &["events.agent"])
        .await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    // stage the analysis crash on an imported item: the item transaction
    // committed (in_progress, the deterministic ids, the human assigner
    // persisted) but the start never landed
    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "The staged analysis",
        "opened",
    );
    let story_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    assert!(outcome["Ok"].is_object(), "{outcome}");
    let recorded_id = aioverload_workitems::ids::job_id(story_id, 1);
    sqlx::query(
        "UPDATE work_items SET status = 'in_progress', assignee_id = $2, delegation_id = $3, \
         assignment_seq = 1, current_job_id = $4, analysis_execution_id = $5, \
         analysis_initiator_id = $6 WHERE id = $1",
    )
    .bind(story_id)
    .bind(agent_id)
    .bind(delegation_id)
    .bind(recorded_id)
    .bind(recorded_id)
    .bind(member_id)
    .execute(&wired.stack.pool)
    .await?;
    let initiator = wait_execution_initiator(&wired, recorded_id).await?;
    assert_eq!(
        initiator,
        Some(member_id),
        "the analysis re-drive carried the persisted human assigner, not the machine reporter"
    );

    // stage the implementation crash on a second imported item: the
    // decide committed (implementing, the derived ids, the persisted
    // attempt row and human decider) but the start never landed
    let payload = upsert(
        "github",
        "factory-smoke",
        "777",
        "77",
        "2026-12-09T10:00:00Z",
        "The staged implementation",
        "opened",
    );
    let story_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    assert!(outcome["Ok"].is_object(), "{outcome}");
    let execution_id = aioverload_workitems::ids::implementation_job_id(story_id, 1);
    let effect_id = aioverload_workitems::ids::step_execution_id(execution_id, ids_record_step());
    sqlx::query(
        "UPDATE work_items SET status = 'implementing', implementation_seq = 1, \
         implementation_job_id = $2, implementation_execution_id = $3, \
         implementation_initiator_id = $4 WHERE id = $1",
    )
    .bind(story_id)
    .bind(execution_id)
    .bind(execution_id)
    .bind(owner_id)
    .execute(&wired.stack.pool)
    .await?;
    sqlx::query(
        "INSERT INTO implementation_attempts (id, work_item_id, effect_id, execution_id, input) \
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(story_id)
    .bind(effect_id)
    .bind(execution_id)
    .bind(json!({ "work_item_id": story_id, "title": "The staged implementation", "target_repo": "factory-smoke" }))
    .execute(&wired.stack.pool)
    .await?;
    let initiator = wait_execution_initiator(&wired, execution_id).await?;
    assert_eq!(
        initiator,
        Some(owner_id),
        "the implementation re-drive carried the persisted human decider"
    );

    // the ADR-0036 §5 invariant replaces the retired NULL→reporter
    // fallback: an execution id with a NULL initiator is unrepresentable —
    // the migration-0006 CHECK refuses the staging write itself
    let epic = create_epic(&owner, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&owner, &project_id, &epic_id, "An invariant story").await?;
    let story_id: Uuid = story["id"].as_str().expect("an id").parse()?;
    let recorded_id = aioverload_workitems::ids::job_id(story_id, 1);
    let refused = sqlx::query(
        "UPDATE work_items SET status = 'in_progress', assignee_id = $2, delegation_id = $3, \
         assignment_seq = 1, current_job_id = $4, analysis_execution_id = $5, \
         analysis_initiator_id = NULL WHERE id = $1",
    )
    .bind(story_id)
    .bind(agent_id)
    .bind(delegation_id)
    .bind(recorded_id)
    .bind(recorded_id)
    .execute(&wired.stack.pool)
    .await;
    let violation = refused.expect_err("the CHECK refuses an execution id without its initiator");
    let database_error = violation.as_database_error().expect("a database error");
    assert_eq!(
        database_error.code().as_deref(),
        Some("23514"),
        "a CHECK violation: {database_error}"
    );
    assert!(
        database_error
            .message()
            .contains("work_items_analysis_initiator_check"),
        "the initiator invariant is the refusing constraint: {database_error}"
    );
    // a NULL execution id with a NULL initiator stays a valid shape
    let (execution, initiator): (Option<Uuid>, Option<Uuid>) = sqlx::query_as(
        "SELECT analysis_execution_id, analysis_initiator_id FROM work_items WHERE id = $1",
    )
    .bind(story_id)
    .fetch_one(&wired.stack.pool)
    .await?;
    assert_eq!(
        (execution, initiator),
        (None, None),
        "the refused write changed nothing: the NULL execution + NULL initiator shape stays valid"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// The record-implementation step id (the attempt's effect derivation).
fn ids_record_step() -> &'static str {
    aioverload_workitems::ids::RECORD_IMPLEMENTATION_STEP
}

/// IMP-15 — the migration-0006 backfill on a pre-0005-shaped schema
/// (ADR-0036 §5/§7): a row carrying an execution id with a NULL initiator
/// takes its reporter, a row whose initiator is already persisted keeps
/// it, a NULL execution + NULL initiator row stays untouched — and the new
/// CHECKs then refuse a violating write while the NULL/NULL shape stays
/// writable. The proof replays the real migration files 0001–0005 on a
/// scratch database of a throwaway Postgres, seeds the pre-0005 shapes,
/// then applies the real 0006 file.
#[tokio::test(flavor = "multi_thread")]
async fn migration_0006_backfills_then_enforces_the_initiator_invariant() -> TestResult {
    let docker = docker().await?;
    let suffix = Uuid::now_v7().simple().to_string();
    let postgres = start_container(
        &docker,
        &format!("workitems-migration-pg-{}", &suffix[suffix.len() - 12..]),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".to_string()],
        vec![],
    )
    .await?;
    let result = migration_0006_proof(&postgres).await;
    postgres.remove(&docker).await;
    result
}

/// The IMP-15 body, split so the container is removed on every path.
async fn migration_0006_proof(postgres: &Container) -> TestResult {
    let admin_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        postgres.port
    );
    let admin_pool = {
        let mut attempt = 0;
        loop {
            attempt += 1;
            match sqlx::PgPool::connect(&admin_url).await {
                Ok(pool) => {
                    if sqlx::query("SELECT 1").execute(&pool).await.is_ok() {
                        break pool;
                    }
                }
                Err(_) if attempt < 60 => {}
                Err(e) => {
                    return Err(format!("connecting to the scratch Postgres failed: {e}").into());
                }
            }
            if attempt >= 60 {
                return Err("the scratch Postgres never became ready".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    };
    sqlx::query("CREATE DATABASE workitems_migration_0006")
        .execute(&admin_pool)
        .await?;
    admin_pool.close().await;
    let base = admin_url
        .strip_suffix("/postgres")
        .expect("the admin url ends with the maintenance database");
    let pool = sqlx::PgPool::connect(&format!("{base}/workitems_migration_0006")).await?;

    // the real migration files 0001–0005, in order
    let migrations = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/migrations"));
    let mut files: Vec<String> = std::fs::read_dir(migrations)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".sql"))
        .collect();
    files.sort();
    for file in files.iter().filter(|name| name.as_str() < "0006") {
        let sql = std::fs::read_to_string(migrations.join(file))?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&pool)
            .await?;
    }

    // the pre-0005 shapes: an analysis execution without its initiator, an
    // implementation execution without its initiator, an already-persisted
    // initiator, and the NULL/NULL control
    let (reporter_a, reporter_b, reporter_c, reporter_d, decider) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    let (item_a, item_b, item_c, item_d) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    sqlx::query(
        "INSERT INTO work_items (id, type_name, title, status, reporter_id, analysis_execution_id) \
         VALUES ($1, 'story', 'a', 'in_progress', $2, $3)",
    )
    .bind(item_a)
    .bind(reporter_a)
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO work_items (id, type_name, title, status, reporter_id, implementation_execution_id) \
         VALUES ($1, 'story', 'b', 'implementing', $2, $3)",
    )
    .bind(item_b)
    .bind(reporter_b)
    .bind(Uuid::now_v7())
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO work_items (id, type_name, title, status, reporter_id) \
         VALUES ($1, 'story', 'c', 'ready', $2)",
    )
    .bind(item_c)
    .bind(reporter_c)
    .execute(&pool)
    .await?;
    sqlx::query(
        "INSERT INTO work_items (id, type_name, title, status, reporter_id, analysis_execution_id, analysis_initiator_id) \
         VALUES ($1, 'story', 'd', 'in_progress', $2, $3, $4)",
    )
    .bind(item_d)
    .bind(reporter_d)
    .bind(Uuid::now_v7())
    .bind(decider)
    .execute(&pool)
    .await?;

    // the real 0006 file: backfill first, then the CHECKs
    let sql = std::fs::read_to_string(migrations.join("0006_initiator_invariant.sql"))?;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&pool)
        .await?;

    let initiators = |id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<_, (Option<Uuid>, Option<Uuid>)>(
                "SELECT analysis_initiator_id, implementation_initiator_id FROM work_items WHERE id = $1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
        }
    };
    assert_eq!(
        initiators(item_a).await?,
        (Some(reporter_a), None),
        "the analysis backfill sets the reporter exactly where the execution id had no initiator"
    );
    assert_eq!(
        initiators(item_b).await?,
        (None, Some(reporter_b)),
        "the implementation backfill sets the reporter exactly where the execution id had no initiator"
    );
    assert_eq!(
        initiators(item_c).await?,
        (None, None),
        "the NULL execution + NULL initiator row is untouched"
    );
    assert_eq!(
        initiators(item_d).await?,
        (Some(decider), None),
        "an already-persisted initiator is never rewritten"
    );

    // the CHECKs now refuse a violating write on either track...
    for (column, constraint) in [
        (
            "analysis_execution_id = $2, analysis_initiator_id = NULL",
            "work_items_analysis_initiator_check",
        ),
        (
            "implementation_execution_id = $2, implementation_initiator_id = NULL",
            "work_items_implementation_initiator_check",
        ),
    ] {
        let refused = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE work_items SET {column} WHERE id = $1"
        )))
        .bind(item_c)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await;
        let violation =
            refused.expect_err("the CHECK refuses an execution id without its initiator");
        let database_error = violation.as_database_error().expect("a database error");
        assert_eq!(
            database_error.code().as_deref(),
            Some("23514"),
            "a CHECK violation: {database_error}"
        );
        assert!(
            database_error.message().contains(constraint),
            "the refusing constraint is {constraint}: {database_error}"
        );
    }
    // ...while the NULL/NULL shape stays writable
    sqlx::query(
        "UPDATE work_items SET analysis_execution_id = NULL, analysis_initiator_id = NULL, \
         implementation_execution_id = NULL, implementation_initiator_id = NULL WHERE id = $1",
    )
    .bind(item_c)
    .execute(&pool)
    .await?;
    pool.close().await;
    Ok(())
}

/// IMP-16 — the reconciler never fabricates an initiator (ADR-0036 §5/§7):
/// an inconsistent row — an execution id with a NULL initiator, staged by
/// dropping the migration-0006 CHECK in this test's own database, the only
/// way such a row can exist — is warned about and skipped: no re-drive, no
/// execution, no fabricated initiator, across several sweeps.
#[tokio::test(flavor = "multi_thread")]
async fn the_reconciler_skips_an_item_whose_initiator_is_missing() -> TestResult {
    let wired = flow_wire().await?;
    let (owner_token, _owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = project_fixture(&owner, "Factory", "factory-smoke").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let epic = create_epic(&owner, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&owner, &project_id, &epic_id, "An inconsistent story").await?;
    let story_id: Uuid = story["id"].as_str().expect("an id").parse()?;
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &owner_token, &["events.agent"])
        .await?;

    // stage the inconsistent row: the CHECK is dropped in this test's own
    // database — since migration 0006 no guarded write can produce it
    sqlx::query("ALTER TABLE work_items DROP CONSTRAINT work_items_analysis_initiator_check")
        .execute(&wired.stack.pool)
        .await?;
    let recorded_id = aioverload_workitems::ids::job_id(story_id, 1);
    sqlx::query(
        "UPDATE work_items SET status = 'in_progress', assignee_id = $2, delegation_id = $3, \
         assignment_seq = 1, current_job_id = $4, analysis_execution_id = $5, \
         analysis_initiator_id = NULL WHERE id = $1",
    )
    .bind(story_id)
    .bind(agent_id)
    .bind(delegation_id)
    .bind(recorded_id)
    .bind(recorded_id)
    .execute(&wired.stack.pool)
    .await?;

    // several reconciler sweeps pass: the row is skipped — nothing is
    // re-driven, nothing is fabricated
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
    let executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE execution_id = $1")
            .bind(recorded_id.to_string())
            .fetch_one(&wired.workflows_pool)
            .await?;
    assert_eq!(
        executions.0, 0,
        "the inconsistent row is never re-driven with a fabricated initiator"
    );
    let (status, initiator): (String, Option<Uuid>) =
        sqlx::query_as("SELECT status, analysis_initiator_id FROM work_items WHERE id = $1")
            .bind(story_id)
            .fetch_one(&wired.stack.pool)
            .await?;
    assert_eq!(status, "in_progress", "the item is left where it stands");
    assert_eq!(initiator, None, "no initiator was fabricated");
    wired.stack.teardown().await;
    Ok(())
}

/// Polls the workflows database until the execution stands and returns
/// its recorded initiator.
async fn wait_execution_initiator(
    wired: &FlowWire,
    execution_id: Uuid,
) -> TestResult<Option<Uuid>> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let row: Option<(Option<Uuid>,)> =
            sqlx::query_as("SELECT initiator_id FROM executions WHERE execution_id = $1")
                .bind(execution_id.to_string())
                .fetch_optional(&wired.workflows_pool)
                .await?;
        if let Some((initiator,)) = row {
            return Ok(initiator);
        }
        if attempt > 150 {
            return Err(
                format!("the reconciler never re-drove the start of `{execution_id}`").into(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// IMP-14 — the read DTO: the external reference rides the item detail
/// AND the project items list (both faces' shared reads), `null` on a
/// platform-native item.
#[tokio::test(flavor = "multi_thread")]
async fn the_external_ref_reads_on_the_detail_and_the_project_items_list() -> TestResult {
    let wired = wire().await?;
    let (owner_token, owner_id) = wired.stack.create_human("owner", "owner-password").await?;
    let owner = Api::new(&wired.service.base, &owner_token);
    let project = project_fixture(&owner, "Factory", "factory-smoke").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    join_as_member(&owner, &project_id, owner_id).await?;
    let (machine_token, _) = wired.stack.create_machine("github-connector", &[]).await?;

    let payload = upsert(
        "github",
        "factory-smoke",
        "12345",
        "42",
        "2026-12-09T10:00:00Z",
        "The imported one",
        "opened",
    );
    let item_id = derived_id(&payload);
    let outcome = import(&wired.stack, &machine_token, payload).await?;
    assert!(outcome["Ok"].is_object(), "{outcome}");
    let epic = create_epic(&owner, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(&owner, &project_id, &epic_id, "The native one").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();

    // the HTTP detail: the imported item carries the reference, the
    // native one null
    let (status, detail) = owner.get(&format!("/v0/items/{item_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    let reference = &detail["item"]["external_ref"];
    assert_eq!(reference["provider"], "github");
    assert_eq!(reference["repository_key"], "factory-smoke");
    assert_eq!(reference["external_id"], "12345");
    assert_eq!(reference["external_number"], "42");
    assert_eq!(reference["labels"], json!(["factory", "imported"]));
    let (status, detail) = owner.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert!(detail["item"]["external_ref"].is_null());

    // the project items list: the same row shape
    let (status, items) = owner
        .get(&format!("/v0/projects/{project_id}/items"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{items}");
    let items = items.as_array().expect("an array");
    let imported = items
        .iter()
        .find(|item| item["id"] == item_id.to_string())
        .expect("the imported story is listed");
    assert_eq!(imported["external_ref"]["external_id"], "12345");
    let native = items
        .iter()
        .find(|item| item["id"] == story_id)
        .expect("the native story is listed");
    assert!(native["external_ref"].is_null());

    // the NATS detail read carries it too (one read, both faces)
    let outcome = nats_command(&wired.stack, &owner_token, item_id, "get", json!({})).await?;
    assert_eq!(
        outcome["Ok"]["item"]["external_ref"]["external_id"], "12345",
        "the NATS detail read carries the reference: {outcome}"
    );
    wired.stack.teardown().await;
    Ok(())
}
