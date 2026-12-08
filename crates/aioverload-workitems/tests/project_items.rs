//! The WorkItem-integration suite (ADR-0029 §5, M4): the item create,
//! edit-filing, hierarchy, decide and archived gates over the project
//! concept — driven on the real stack exactly the projects_face suite's
//! wire (Postgres, NATS, iam in process, the workitems service binary
//! with a dead workflows URL: the gates under test all refuse or commit
//! BEFORE any start, and the committed-state reads prove which side of
//! the gate an operation reached). The coverage mirrors the M4 scope: the
//! membership-gated create (the one authorization change of Project v1,
//! the B1 ops-predicate precedent, never a Cedar arm), the one-project
//! hierarchy, the one-time legacy filing, the decide's repository
//! re-check, the archived refusals with their activity rows and reads
//! staying open, and the unfiled legacy items keeping today's exact
//! behavior (§11, transitional).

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

/// Inserts a legacy unfiled item directly (a standing §11 transition row
/// the create gate must never see) with an explicit status and target
/// repo — the raw SQL the storage suite uses.
async fn insert_legacy_item(
    pool: &sqlx::PgPool,
    id: Uuid,
    type_name: &str,
    parent_id: Option<Uuid>,
    reporter: Uuid,
    status: &str,
    target_repo: Option<&str>,
) -> TestResult<()> {
    sqlx::query(
        "INSERT INTO work_items (id, type_name, parent_id, title, reporter_id, status, target_repo) \
         VALUES ($1, $2, $3, 'a legacy item', $4, $5, $6)",
    )
    .bind(id)
    .bind(type_name)
    .bind(parent_id)
    .bind(reporter)
    .bind(status)
    .bind(target_repo)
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

/// M4-1 — the create gate: `project_id` is required (422 when absent,
/// unknown or archived — the house's 422 semantics land as 400), and the
/// caller must be the project's owner, a member or an org-admin — the
/// `project_member_allowed` ops predicate, audited on both faces (the B1
/// precedent; the Cedar item-create contract stays signed-in only).
#[tokio::test(flavor = "multi_thread")]
async fn item_create_requires_a_live_project_and_membership_on_both_faces() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();

    // absent project_id → 422 semantics (400 on the wire, the house shape)
    let (status, body) = reporter
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "No project" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("requires a `project_id`"),
        "the absent project names the rule: {body}"
    );

    // an unknown project → 422 semantics
    let (status, body) = reporter
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Ghost", "project_id": Uuid::now_v7() }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("no project"),
        "the unknown project names the rule: {body}"
    );

    // an archived project refuses new item creation → 422 semantics
    let archived = project_fixture(&reporter, "Retired").await?;
    let archived_id = archived["id"].as_str().expect("an id").to_string();
    let (status, _) = reporter
        .post(&format!("/v0/projects/{archived_id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, body) = reporter
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Too late", "project_id": archived_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("archived"),
        "the archived project names the rule: {body}"
    );

    // a non-member caller is denied by the membership predicate, audited
    // (the guard's own ALLOW lands first — the predicate's deny follows
    // asynchronously, so the poll waits for the deny itself)
    let (foreign_token, foreign_id) = wired
        .stack
        .create_human("foreign", "foreign-password")
        .await?;
    let foreign = Api::new(&wired.service.base, &foreign_token);
    let (status, body) = foreign
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Squat", "project_id": project_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("membership-gated"),
        "the denial names the membership rule: {body}"
    );
    await_audit_denials(&wired.stack, "workitems.items.create", foreign_id, 1).await?;

    // a member, the owner and an org-admin all pass
    let (member_token, member_id) = wired
        .stack
        .create_human("member", "member-password")
        .await?;
    let (status, _) = reporter
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let member = Api::new(&wired.service.base, &member_token);
    let (status, _) = member
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Member epic", "project_id": project_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "the member creates");
    let (status, owner_epic) = reporter
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Owner epic", "project_id": project_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "the owner creates");
    let (status, _) = wired
        .admin
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Admin epic", "project_id": project_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the org-admin creates"
    );
    let owner_epic_id = owner_epic["id"].as_str().expect("an id").to_string();

    // the NATS face enforces the identical gate: a non-member's create is
    // refused with the audited membership denial, a member's passes
    let item_id = Uuid::now_v7();
    let outcome = nats_command(
        &wired.stack,
        &foreign_token,
        item_id,
        "create",
        json!({ "type_name": "epic", "title": "Nats squat", "project_id": project_id }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("membership-gated"),
        "the non-member's NATS create is denied by the predicate: {outcome}"
    );
    let member_item = Uuid::now_v7();
    let outcome = nats_command(
        &wired.stack,
        &member_token,
        member_item,
        "create",
        json!({ "type_name": "epic", "title": "Nats member epic", "project_id": project_id }),
    )
    .await?;
    assert!(
        outcome["Ok"].is_object(),
        "the member's NATS create passes: {outcome}"
    );
    assert_eq!(
        outcome["Ok"]["project_id"], project_id,
        "the created item carries the filing"
    );
    // both faces audited the foreign principal's denials (the HTTP one
    // stands already; the NATS one lands asynchronously)
    await_audit_denials(&wired.stack, "workitems.items.create", foreign_id, 2).await?;
    let _ = owner_epic_id;

    wired.stack.teardown().await;
    Ok(())
}

/// M4-NIT — the item create's same-id twin of the M3 project NIT (the
/// shared shape): the create has NO existence read in front of the
/// insert (the id is the identity, the primary key is the gate), so a
/// re-POST of a taken item id hits the primary key and must answer 409 —
/// retry-safe, the standing item untouched — never an internal 500.
/// The NATS face shares the very same ops method (the error reply
/// carries the conflict text), so the HTTP pin covers the branch.
#[tokio::test(flavor = "multi_thread")]
async fn a_same_id_item_create_conflicts_never_answers_a_500() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();

    // the first create owns the id
    let id = Uuid::now_v7();
    let (status, created) = reporter
        .post(
            "/v0/items",
            &json!({ "id": id, "type_name": "epic", "title": "First", "project_id": project_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{created}");
    assert_eq!(created["id"], id.to_string());

    // the same id re-POSTed — the take-race's sequential shape (the
    // concurrent one lands on the same primary key): 409, never 500
    let (status, refusal) = reporter
        .post(
            "/v0/items",
            &json!({ "id": id, "type_name": "epic", "title": "Second", "project_id": project_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CONFLICT,
        "a taken item id answers a conflict, never a 500: {refusal}"
    );
    assert!(
        refusal["error"]
            .as_str()
            .unwrap_or_default()
            .contains("already stands"),
        "the refusal names the rule: {refusal}"
    );

    // the standing item is untouched
    let (status, detail) = reporter.get(&format!("/v0/items/{id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        detail["item"]["title"], "First",
        "the standing item keeps its first writer's content: {detail}"
    );

    wired.stack.teardown().await;
    Ok(())
}

/// M4-2 — the hierarchy stays inside one project (ADR-0029 §2): a story's
/// parent must be filed under the very same project — a cross-project
/// parent refuses the create (422), an unfiled legacy parent refuses it
/// too (a new item never creates a mixed edge), and a re-parent may never
/// create a provably cross-project edge.
#[tokio::test(flavor = "multi_thread")]
async fn the_hierarchy_stays_inside_one_project() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, _) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project_a = project_fixture(&reporter, "Platform").await?;
    let project_a_id = project_a["id"].as_str().expect("an id").to_string();
    let project_b = project_fixture(&reporter, "Other side").await?;
    let project_b_id = project_b["id"].as_str().expect("an id").to_string();

    let epic_a = create_epic(&reporter, &project_a_id, "Platform work").await?;
    let epic_a_id = epic_a["id"].as_str().expect("an id").to_string();
    let epic_b = create_epic(&reporter, &project_b_id, "Other work").await?;
    let epic_b_id = epic_b["id"].as_str().expect("an id").to_string();

    // a story whose epic lives in the OTHER project refuses (422)
    let (status, body) = reporter
        .post(
            "/v0/items",
            &json!({
                "type_name": "story",
                "parent_id": epic_b_id,
                "title": "Crossing",
                "project_id": project_a_id,
            }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("not filed under the project"),
        "the cross-project parent names the rule: {body}"
    );

    // an unfiled legacy parent refuses too — the create is strict
    let (legacy_token, legacy_reporter) = wired
        .stack
        .create_human("legacy-reporter", "legacy-password")
        .await?;
    let _ = legacy_token;
    let legacy_epic = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        legacy_epic,
        "epic",
        None,
        legacy_reporter,
        "backlog",
        None,
    )
    .await?;
    let (status, body) = reporter
        .post(
            "/v0/items",
            &json!({
                "type_name": "story",
                "parent_id": legacy_epic,
                "title": "Mixed",
                "project_id": project_a_id,
            }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "a new story never attaches to an unfiled epic: {body}"
    );

    // the same-project story passes, and re-parents inside the project
    let story = create_story(&reporter, &project_a_id, &epic_a_id, "Login").await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let second_epic = create_epic(&reporter, &project_a_id, "More platform work").await?;
    let second_epic_id = second_epic["id"].as_str().expect("an id").to_string();
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/reparent"),
            &json!({ "parent_id": second_epic_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the same-project re-parent passes: {body}"
    );

    // a cross-project re-parent refuses (422) — on both faces
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/reparent"),
            &json!({ "parent_id": epic_b_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("would cross"),
        "the cross-project re-parent names the rule: {body}"
    );
    let outcome = nats_command(
        &wired.stack,
        &reporter_token,
        Uuid::parse_str(&story_id)?,
        "reparent",
        json!({ "parent_id": epic_b_id }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("would cross"),
        "the NATS face refuses the cross-project re-parent: {outcome}"
    );
    // the story stands where the same-project re-parent left it
    let (_, detail) = reporter.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(detail["item"]["parent_id"], second_epic_id);

    wired.stack.teardown().await;
    Ok(())
}

/// M4-3 — the one-time filing of legacy items: `edit` files an unfiled
/// item exactly once (the same membership predicate as the create,
/// audited), an already-filed item never moves (cross-project moves are
/// a v1 non-goal), and the filing may never leave an edge provably
/// cross-project — in EITHER direction (parent above, children below).
#[tokio::test(flavor = "multi_thread")]
async fn edit_files_a_legacy_item_exactly_once() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project_a = project_fixture(&reporter, "Platform").await?;
    let project_a_id = project_a["id"].as_str().expect("an id").to_string();
    let project_b = project_fixture(&reporter, "Other side").await?;
    let project_b_id = project_b["id"].as_str().expect("an id").to_string();

    // a legacy unfiled epic with a legacy unfiled story under it
    let legacy_epic = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        legacy_epic,
        "epic",
        None,
        reporter_id,
        "backlog",
        None,
    )
    .await?;
    let legacy_story = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        legacy_story,
        "story",
        Some(legacy_epic),
        reporter_id,
        "ready",
        None,
    )
    .await?;

    // the legacy story reads unfiled
    let (_, detail) = reporter.get(&format!("/v0/items/{legacy_story}")).await?;
    assert!(
        detail["item"]["project_id"].is_null(),
        "the legacy item is unfiled: {detail}"
    );

    // a non-member's filing is denied by the membership predicate, audited:
    // the reporter OWNS the item (the guard's owner arm passes) but not the
    // stranger's project — the predicate is the only thing that can refuse
    let (stranger_token, _) = wired
        .stack
        .create_human("stranger", "stranger-password")
        .await?;
    let stranger = Api::new(&wired.service.base, &stranger_token);
    let stranger_project = project_fixture(&stranger, "Stranger land").await?;
    let stranger_project_id = stranger_project["id"].as_str().expect("an id").to_string();
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_story}/edit"),
            &json!({ "title": "Filed", "project_id": stranger_project_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("membership-gated"),
        "the filing denial names the membership rule: {body}"
    );
    // the predicate's deny lands beside the guard's allow — the poll waits
    // for the deny itself
    await_audit_denials(&wired.stack, "workitems.items.edit", reporter_id, 1).await?;

    // the reporter (a member by ownership) files the story once
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_story}/edit"),
            &json!({ "title": "Filed", "project_id": project_a_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["project_id"], project_a_id, "the story is filed");
    // the same-project re-file is the idempotent no-op
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_story}/edit"),
            &json!({ "title": "Filed", "project_id": project_a_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["project_id"], project_a_id);

    // an already-filed item never moves: the cross-project filing refuses
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_story}/edit"),
            &json!({ "title": "Filed", "project_id": project_b_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("cross-project moves are a v1 non-goal"),
        "the move names the non-goal: {body}"
    );

    // filing the epic under the OTHER project would leave its filed child
    // provably cross-project — the children check refuses
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_epic}/edit"),
            &json!({ "title": "Filed", "project_id": project_b_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("a child of the item is filed under another project"),
        "the children check names the rule: {body}"
    );
    // the same project as the child passes (the epic-first backfill order)
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_epic}/edit"),
            &json!({ "title": "Filed", "project_id": project_a_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["project_id"], project_a_id, "the epic files");

    // the parent-side check: an unfiled story under a FILED epic of the
    // other project refuses to file into the first one
    let epic_b = create_epic(&reporter, &project_b_id, "Other work").await?;
    let epic_b_id = epic_b["id"].as_str().expect("an id").to_string();
    let legacy_under_b = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        legacy_under_b,
        "story",
        Some(Uuid::parse_str(&epic_b_id)?),
        reporter_id,
        "ready",
        None,
    )
    .await?;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_under_b}/edit"),
            &json!({ "title": "Filed", "project_id": project_a_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("the parent"),
        "the parent-side check names the rule: {body}"
    );

    // the filing into an archived project refuses (the create's own rule)
    let archived = project_fixture(&reporter, "Retired").await?;
    let archived_id = archived["id"].as_str().expect("an id").to_string();
    let (status, _) = reporter
        .post(&format!("/v0/projects/{archived_id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let legacy_orphan = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        legacy_orphan,
        "epic",
        None,
        reporter_id,
        "backlog",
        None,
    )
    .await?;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{legacy_orphan}/edit"),
            &json!({ "title": "Filed", "project_id": archived_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("archived"),
        "the archived filing names the rule: {body}"
    );

    wired.stack.teardown().await;
    Ok(())
}

/// M4-4 — the decide's authoritative repository re-check: a filed item's
/// `target_repo` must be registered on its project — an unregistered key
/// refuses the Job-starting decide (422) before anything commits, on both
/// faces; a registered key passes through to the existing flow (the
/// start itself fails against the dead workflows URL, but the decide
/// transaction committed — the proof the gate passed).
#[tokio::test(flavor = "multi_thread")]
async fn decide_rechecks_the_target_repo_against_the_project() -> TestResult {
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

    // a story targeting a key the project does not register
    let (status, rogue) = reporter
        .post(
            "/v0/items",
            &json!({
                "type_name": "story",
                "parent_id": epic_id,
                "title": "Rogue target",
                "target_repo": "rogue-key",
                "project_id": project_id,
            }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::CREATED, "{rogue}");
    let rogue_id = rogue["id"].as_str().expect("an id").to_string();
    force_status(&wired.stack.pool, Uuid::parse_str(&rogue_id)?, "in_review").await?;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{rogue_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "the unregistered key refuses the approve: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("is not registered on the project"),
        "the refusal names the registration rule: {body}"
    );
    let (_, detail) = reporter.get(&format!("/v0/items/{rogue_id}")).await?;
    assert_eq!(
        detail["item"]["status"], "in_review",
        "the refusal committed nothing: {detail}"
    );
    assert_eq!(
        detail["attempts"].as_array().expect("attempts").len(),
        0,
        "no attempt row"
    );
    // the NATS face enforces the identical re-check
    let outcome = nats_command(
        &wired.stack,
        &reporter_token,
        Uuid::parse_str(&rogue_id)?,
        "decide",
        json!({ "approved": true }),
    )
    .await?;
    assert!(
        outcome["Err"]
            .as_str()
            .unwrap_or_default()
            .contains("is not registered on the project"),
        "the NATS face refuses the unregistered key: {outcome}"
    );

    // the story targets the registered `platform` key — same create shape,
    // only the registration differs — and the gate passes: the start fails
    // against the dead workflows URL (a 500 naming the start) but the
    // decide transaction committed, exactly the pre-M4 domain-wire shape
    let good = create_story(&reporter, &project_id, &epic_id, "Registered target").await?;
    let good_id = good["id"].as_str().expect("an id").to_string();
    force_status(&wired.stack.pool, Uuid::parse_str(&good_id)?, "in_review").await?;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{good_id}/decide"),
            &json!({ "approved": true, "comment": "ship it" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the registered key passes the gate; only the start fails: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("implementation start failed"),
        "the failure is the start, not the gate: {body}"
    );
    let (_, detail) = reporter.get(&format!("/v0/items/{good_id}")).await?;
    assert_eq!(
        detail["item"]["status"], "implementing",
        "the decide transaction committed past the gate: {detail}"
    );
    assert_eq!(
        detail["attempts"].as_array().expect("attempts").len(),
        1,
        "the attempt row stands"
    );

    wired.stack.teardown().await;
    Ok(())
}

/// M4-5 — the archived project refuses the work-entry points on its
/// items (create 422, assign 422 + activity row, the decide's two
/// Job-starting paths 422 + activity rows) while reads, edits, the
/// verdict-only decides, manual transitions and cancellation stay open —
/// and an in-flight execution is never auto-cancelled: the archived
/// project's in-progress item keeps its status and its unbroken activity
/// history across reconciler sweeps.
#[tokio::test(flavor = "multi_thread")]
async fn archived_projects_refuse_work_entry_but_stay_open() -> TestResult {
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

    // the in-flight execution: a real assignment whose refinement start
    // fails against the dead workflows URL — committed in_progress with
    // its execution id (the domain wire's honest shape)
    let in_flight = create_story(&reporter, &project_id, &epic_id, "In flight").await?;
    let in_flight_id = in_flight["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{in_flight_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the assignment commits, only the start fails: {body}"
    );
    let (_, detail) = reporter.get(&format!("/v0/items/{in_flight_id}")).await?;
    assert_eq!(detail["item"]["status"], "in_progress");
    let in_flight_execution = detail["item"]["analysis_execution_id"]
        .as_str()
        .expect("an execution id")
        .to_string();
    let before_archive = detail["activity"].as_array().expect("activity").len();

    // the refusal targets: a ready story for the assign, in_review and
    // pr_review stories for the two decide paths, an in_review story for
    // the reject verdict, a pr_review story for the done verdict, and a
    // ready story for the manual cancel
    let assign_me = create_story(&reporter, &project_id, &epic_id, "Assign me").await?;
    let assign_me_id = assign_me["id"].as_str().expect("an id").to_string();
    let approve_me = create_story(&reporter, &project_id, &epic_id, "Approve me").await?;
    let approve_me_id = approve_me["id"].as_str().expect("an id").to_string();
    let retry_me = create_story(&reporter, &project_id, &epic_id, "Retry me").await?;
    let retry_me_id = retry_me["id"].as_str().expect("an id").to_string();
    let reject_me = create_story(&reporter, &project_id, &epic_id, "Reject me").await?;
    let reject_me_id = reject_me["id"].as_str().expect("an id").to_string();
    let done_me = create_story(&reporter, &project_id, &epic_id, "Done me").await?;
    let done_me_id = done_me["id"].as_str().expect("an id").to_string();
    let cancel_me = create_story(&reporter, &project_id, &epic_id, "Cancel me").await?;
    let cancel_me_id = cancel_me["id"].as_str().expect("an id").to_string();
    for (id, status) in [
        (approve_me_id.clone(), "in_review"),
        (retry_me_id.clone(), "pr_review"),
        (reject_me_id.clone(), "in_review"),
        (done_me_id.clone(), "pr_review"),
    ] {
        force_status(&wired.stack.pool, Uuid::parse_str(&id)?, status).await?;
    }

    // archive the project
    let (status, _) = reporter
        .post(&format!("/v0/projects/{project_id}/archive"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);

    // the create refuses (422 semantics)
    let (status, body) = reporter
        .post(
            "/v0/items",
            &json!({ "type_name": "epic", "title": "Too late", "project_id": project_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("archived")
    );

    // the assign refuses with the reason in an activity row
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{assign_me_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("archived"),
        "the refusal names the archive: {body}"
    );
    let (_, detail) = reporter.get(&format!("/v0/items/{assign_me_id}")).await?;
    let refused = detail["activity"]
        .as_array()
        .expect("activity")
        .iter()
        .find(|row| row["kind"] == "refused")
        .expect("the assign refusal's activity row")
        .clone();
    assert_eq!(refused["detail"]["operation"], "assignment");
    assert!(
        refused["detail"]["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("archived"),
        "the activity row carries the reason: {refused}"
    );

    // the decide's two Job-starting paths refuse with activity rows
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{approve_me_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    let (_, detail) = reporter.get(&format!("/v0/items/{approve_me_id}")).await?;
    assert!(
        detail["activity"]
            .as_array()
            .expect("activity")
            .iter()
            .any(|row| row["kind"] == "refused" && row["detail"]["operation"] == "decide"),
        "the approve-start refusal's activity row: {detail}"
    );
    assert_eq!(
        detail["item"]["status"], "in_review",
        "the refusal committed nothing"
    );
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{retry_me_id}/decide"),
            &json!({ "approved": false, "comment": "the error handling is missing" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    let (_, detail) = reporter.get(&format!("/v0/items/{retry_me_id}")).await?;
    assert!(
        detail["activity"]
            .as_array()
            .expect("activity")
            .iter()
            .any(|row| row["kind"] == "refused" && row["detail"]["operation"] == "decide"),
        "the reject-retry refusal's activity row: {detail}"
    );
    assert_eq!(detail["item"]["status"], "pr_review", "nothing committed");

    // the verdict-only decides stay OPEN: the reject returns to ready,
    // the pr_review approve attests done — no Job, no refusal
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{reject_me_id}/decide"),
            &json!({ "approved": false, "comment": "needs work" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reject verdict stays open on the archived project: {body}"
    );
    assert_eq!(body["status"], "ready");
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{done_me_id}/decide"),
            &json!({ "approved": true, "comment": "merged" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the done attestation stays open: {body}"
    );
    assert_eq!(body["status"], "done");

    // reads and edits stay open (the edit touches no filing)
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{assign_me_id}/edit"),
            &json!({ "title": "Still editable" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the archived project's items edit: {body}"
    );
    assert_eq!(body["title"], "Still editable");

    // manual transitions and cancellation stay open
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{cancel_me_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the manual cancel stays open: {body}"
    );
    assert_eq!(body["status"], "cancelled");

    // the in-flight execution is NOT auto-cancelled: several reconciler
    // sweeps later the item keeps its in_progress status, its execution
    // id and its unbroken activity history (no refusal, no cancel, no
    // status change — the reconciler keeps healing, touching nothing)
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let (_, detail) = reporter.get(&format!("/v0/items/{in_flight_id}")).await?;
    assert_eq!(
        detail["item"]["status"], "in_progress",
        "the in-flight execution is never auto-cancelled: {detail}"
    );
    assert_eq!(
        detail["item"]["analysis_execution_id"], in_flight_execution,
        "the execution id stands"
    );
    let activity = detail["activity"].as_array().expect("activity");
    assert_eq!(
        activity.len(),
        before_archive,
        "no activity row was added to the in-flight item: {activity:?}"
    );
    assert!(
        !activity
            .iter()
            .any(|row| row["kind"] == "refused" || row["kind"] == "cancel_failed"),
        "the archived project never touched its in-flight item: {activity:?}"
    );

    wired.stack.teardown().await;
    Ok(())
}

/// M4-6 — the unfiled legacy items keep today's exact behavior (§11,
/// transitional): readable, closeable, decidable and assignable with no
/// project gates — the decide's repository re-check never fires (the
/// effect-time validation only), and no archived gate exists without a
/// project.
#[tokio::test(flavor = "multi_thread")]
async fn unfiled_legacy_items_keep_today_behavior() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);

    // an unfiled story at pr_review targeting a key registered NOWHERE
    let closing = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        closing,
        "story",
        None,
        reporter_id,
        "pr_review",
        Some("legacy-key"),
    )
    .await?;
    // an unfiled story at in_review with the same unregistered key
    let implementing = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        implementing,
        "story",
        None,
        reporter_id,
        "in_review",
        Some("legacy-key"),
    )
    .await?;
    // an unfiled ready story for the assignment
    let assigning = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        assigning,
        "story",
        None,
        reporter_id,
        "ready",
        None,
    )
    .await?;

    // still readable, the filing exposed as null
    let (_, detail) = reporter.get(&format!("/v0/items/{closing}")).await?;
    assert_eq!(detail["item"]["status"], "pr_review");
    assert!(
        detail["item"]["project_id"].is_null(),
        "the legacy item reads unfiled: {detail}"
    );

    // the pr_review approve closes it — no project, no repository check
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{closing}/decide"),
            &json!({ "approved": true, "comment": "merged" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the unfiled item is still closeable: {body}"
    );
    assert_eq!(body["status"], "done");

    // the in_review approve passes today's empty-check and the
    // effect-time-only validation — no registered key needed — so only
    // the start fails against the dead workflows URL, the decide
    // transaction committed (exactly the pre-M4 shape)
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{implementing}/decide"),
            &json!({ "approved": true, "comment": "ship it" }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the unfiled decide keeps today's behavior — only the start fails: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("implementation start failed"),
        "the failure is the start, not any project gate: {body}"
    );
    let (_, detail) = reporter.get(&format!("/v0/items/{implementing}")).await?;
    assert_eq!(
        detail["item"]["status"], "implementing",
        "the commit stands"
    );

    // the assignment works with no archived gate (only the start fails)
    let (_agent_token, agent_id, delegation_id) = wired
        .stack
        .create_agent_with_delegation("analyst", &reporter_token, &["events.agent"])
        .await?;
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{assigning}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "the unfiled assign keeps today's behavior — only the start fails: {body}"
    );
    let (_, detail) = reporter.get(&format!("/v0/items/{assigning}")).await?;
    assert_eq!(detail["item"]["status"], "in_progress");

    // cancellation stays open on the unfiled item
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{assigning}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "cancelled");

    wired.stack.teardown().await;
    Ok(())
}

/// M4-7 — the WorkItem DTO exposes the filing: `item_detail` and the
/// NATS get answer `project_id` on both faces, the project's items list
/// carries the item, and a legacy unfiled item answers null.
#[tokio::test(flavor = "multi_thread")]
async fn item_detail_exposes_the_project_filing() -> TestResult {
    let wired = wire().await?;
    let (reporter_token, reporter_id) = wired
        .stack
        .create_human("reporter", "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    let project = project_fixture(&reporter, "Platform").await?;
    let project_id = project["id"].as_str().expect("an id").to_string();
    let epic = create_epic(&reporter, &project_id, "Platform work").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();

    // the HTTP detail exposes the filing
    let (_, detail) = reporter.get(&format!("/v0/items/{epic_id}")).await?;
    assert_eq!(
        detail["item"]["project_id"], project_id,
        "the detail exposes the filing: {detail}"
    );

    // the NATS get exposes the filing too
    let outcome = nats_command(
        &wired.stack,
        &reporter_token,
        Uuid::parse_str(&epic_id)?,
        "get",
        json!({}),
    )
    .await?;
    assert_eq!(
        outcome["Ok"]["item"]["project_id"], project_id,
        "the NATS get exposes the filing: {outcome}"
    );

    // the project's items list carries the filed item
    let (status, items) = reporter
        .get(&format!("/v0/projects/{project_id}/items"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let ids = items
        .as_array()
        .expect("a list")
        .iter()
        .map(|item| item["id"].as_str().expect("an id").to_string())
        .collect::<Vec<_>>();
    assert_eq!(ids, vec![epic_id.clone()], "the filed item lists");

    // a legacy unfiled item answers null — the transition is visible
    let legacy = Uuid::now_v7();
    insert_legacy_item(
        &wired.stack.pool,
        legacy,
        "epic",
        None,
        reporter_id,
        "backlog",
        None,
    )
    .await?;
    let (_, detail) = reporter.get(&format!("/v0/items/{legacy}")).await?;
    assert!(
        detail["item"]["project_id"].is_null(),
        "the legacy item answers null: {detail}"
    );

    wired.stack.teardown().await;
    Ok(())
}
