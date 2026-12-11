//! The external work-item import ingress end to end (ADR-0035 §6, R2): a
//! signed GitHub delivery crosses the REAL github-connector binary's public
//! webhook boundary, the connector durably accepts it (the JetStream
//! PublishAck before the 202), and the REAL workitems service imports it
//! through the guarded `import_external` command — one ready Story under
//! the deterministic import Epic, the machine reporter, the external
//! reference 1:1. The stack is the established factory support trimmed to
//! the import path: the process-shared Postgres (leased), the per-test
//! NATS, iam in process, the workitems and github-connector binaries, the
//! simulated GitHub — no workflows/launcher/harness/sandbox (the import
//! never starts a workflow) and no per-test object store (the shared
//! SeaweedFS rides the lease unused — the snapshot/publish hand-off is
//! irrelevant here).

mod support;

use serde_json::{Value, json};
use support::integrated::{
    self, ConnectorGithubConfig, FACTORY_CATALOG_KEY, FACTORY_INSTALLATION, FACTORY_REPOSITORY,
    FACTORY_WEBHOOK_SECRET, FactoryConnector, IamParts,
};
use support::*;
use uuid::Uuid;

/// The light import stack: the datastores, iam, the workitems service, the
/// connector and the sim, with a Drop guard removing the per-test NATS on
/// every path (the IntegratedStack pattern, trimmed); the lease field
/// releases the shared Postgres/SeaweedFS pair after the Drop body.
struct ImportStack {
    docker: bollard::Docker,
    containers: Vec<Container>,
    _lease: integrated::SuiteLease,
    iam: IamParts,
    service: WorkitemsProc,
    connector: FactoryConnector,
    _sim: github_sim::GithubSim,
    bus: aioverload_events::EventBus,
    workitems_pool: sqlx::PgPool,
    connectors_pool: sqlx::PgPool,
    admin: Api,
    connector_principal: Uuid,
}

impl Drop for ImportStack {
    fn drop(&mut self) {
        // Drop cannot await: a dedicated thread runs its own runtime and
        // this thread joins it (the IntegratedStack pattern)
        let docker = self.docker.clone();
        let names: Vec<String> = self.containers.iter().map(|c| c.name.clone()).collect();
        let done = std::thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    eprintln!("building the cleanup runtime failed: {e}");
                    return;
                }
            };
            runtime.block_on(async move {
                for name in &names {
                    let _ = docker.stop_container(name, None).await;
                    let _ = docker.remove_container(name, None).await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the cleanup thread panicked");
        }
    }
}

/// Creates a machine principal with an API key and returns its token and id.
async fn create_machine(iam: &IamParts, name: &str) -> TestResult<(String, Uuid)> {
    let http = reqwest::Client::new();
    let response = http
        .post(format!("{}/v0/principals", iam.iam_base))
        .bearer_auth(&iam.admin.token)
        .json(&json!({ "kind": "machine", "name": name, "scopes": [] }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the machine creation failed: {}", response.text().await?).into());
    }
    let id: Uuid = response.json::<Value>().await?["id"]
        .as_str()
        .expect("an id")
        .parse()?;
    let response = http
        .post(format!("{}/v0/api-keys", iam.iam_base))
        .bearer_auth(&iam.admin.token)
        .json(&json!({ "principal_id": id, "name": "test-key" }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the api key creation failed: {}", response.text().await?).into());
    }
    let api_key = response.json::<Value>().await?["plaintext"]
        .as_str()
        .expect("a key")
        .to_string();
    let response = http
        .post(format!("{}/v0/tokens/exchange", iam.iam_base))
        .json(&json!({ "api_key": api_key }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the exchange failed: {}", response.text().await?).into());
    }
    let token = response.json::<Value>().await?["token"]
        .as_str()
        .expect("a token")
        .to_string();
    Ok((token, id))
}

/// Boots the light import stack: datastores, iam, the workitems service
/// (its workflows URL a dead address — the import never starts one), the
/// simulated GitHub and the real connector binary with the import catalog
/// (`platform → octo/platform`, `import_issues = true`). `tag` uniquely
/// names the test's seven databases on the process-shared Postgres.
async fn wire_import(tag: &str) -> TestResult<ImportStack> {
    let docker = support::docker().await?;
    let mut containers = Vec::new();
    let (datastores, lease) = integrated::boot_datastores(&docker, &mut containers, tag).await?;
    let iam = integrated::boot_iam(&datastores, 900).await?;
    let (connector_token, connector_principal) = create_machine(&iam, "github-connector").await?;
    let service = WorkitemsProc::spawn_with(
        &datastores.workitems_db_url,
        &datastores.nats_url,
        &iam.iam_base,
        &iam.signing_public,
        "http://127.0.0.1:9",
        &connector_token,
    )
    .await?;
    let sim = github_sim::GithubSim::spawn().await?;
    sim.state
        .installations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(FACTORY_INSTALLATION);
    let connector = FactoryConnector::spawn(
        &datastores,
        &iam.iam_base,
        &iam.signing_public,
        &ConnectorGithubConfig {
            app_id: github_sim::SIM_APP_ID.to_string(),
            installation: FACTORY_INSTALLATION,
            api_base: sim.base.clone(),
            private_key: github_sim::SIM_APP_KEY_PEM.to_string(),
            webhook_secret: FACTORY_WEBHOOK_SECRET.to_string(),
            catalog_key: FACTORY_CATALOG_KEY.to_string(),
            owner_repo: FACTORY_REPOSITORY.to_string(),
            base_branch: "main".to_string(),
            import_issues: true,
        },
        &connector_token,
        None,
    )
    .await?;
    let bus = aioverload_events::EventBus::connect(datastores.service_bus_options()?).await?;
    let workitems_pool = sqlx::PgPool::connect(&datastores.workitems_db_url).await?;
    let connectors_pool = sqlx::PgPool::connect(&datastores.connectors_db_url).await?;
    let admin = Api::new(&service.base, &iam.admin.token);
    Ok(ImportStack {
        docker,
        containers,
        _lease: lease,
        iam,
        service,
        connector,
        _sim: sim,
        bus,
        workitems_pool,
        connectors_pool,
        admin,
        connector_principal,
    })
}

/// Creates a project with the catalog key registered and the caller joined
/// as a member (the R0 read matrix), returning the project id.
async fn project_fixture(stack: &ImportStack, name: &str, key: &str) -> TestResult<Uuid> {
    let (status, project) = stack
        .admin
        .post("/v0/projects", &json!({ "name": name }))
        .await?;
    if !status.is_success() {
        return Err(format!("the project create failed: {status} {project}").into());
    }
    let project_id: Uuid = project["id"].as_str().expect("an id").parse()?;
    let (status, body) = stack
        .admin
        .post(
            &format!("/v0/projects/{project_id}/repositories"),
            &json!({ "key": key, "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the repository registration failed: {status} {body}").into());
    }
    let (status, body) = stack
        .admin
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": stack.iam.admin.principal_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the member add failed: {status} {body}").into());
    }
    Ok(project_id)
}

/// Polls the workitems database until the item exists (the import command
/// is processed asynchronously after the durable 202).
async fn wait_item_row(stack: &ImportStack, item_id: Uuid) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM work_items WHERE id = $1")
            .bind(item_id)
            .fetch_one(&stack.workitems_pool)
            .await?;
        if count == 1 {
            return Ok(());
        }
        if attempt > 75 {
            return Err(format!("the imported item {item_id} never appeared").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Polls the workitems database until the item's title matches (a fresher
/// edit applied).
async fn wait_item_title(stack: &ImportStack, item_id: Uuid, want: &str) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let row: Option<(String,)> = sqlx::query_as("SELECT title FROM work_items WHERE id = $1")
            .bind(item_id)
            .fetch_optional(&stack.workitems_pool)
            .await?;
        if row.as_ref().map(|(title,)| title.as_str()) == Some(want) {
            return Ok(());
        }
        if attempt > 75 {
            return Err(
                format!("the imported item {item_id} never moved to `{want}`: {row:?}").into(),
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// The activity kinds of one item, oldest first.
async fn activity_kinds(stack: &ImportStack, item_id: Uuid) -> TestResult<Vec<String>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT kind FROM activity WHERE work_item_id = $1 ORDER BY id")
            .bind(item_id)
            .fetch_all(&stack.workitems_pool)
            .await?;
    Ok(rows.into_iter().map(|row| row.0).collect())
}

/// The number of rows in the workitems command journal (the import
/// envelopes the guard executed or replayed).
async fn journal_count(stack: &ImportStack) -> TestResult<i64> {
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM command_journal")
        .fetch_one(&stack.workitems_pool)
        .await?;
    Ok(count)
}

/// The connector ledger's `(status, error)` for one delivery.
async fn ledger(
    stack: &ImportStack,
    delivery_id: &str,
) -> TestResult<Option<(String, Option<String>)>> {
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT status, error FROM webhook_deliveries WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_optional(&stack.connectors_pool)
            .await?;
    Ok(row)
}

/// Polls iam's audit trail until at least one deny entry of `action` by
/// `principal_id` stands, returning the entries (the R1 helper's shape).
async fn await_audit_denials(
    stack: &ImportStack,
    action: &str,
    principal_id: Uuid,
) -> TestResult<Vec<Value>> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let response = reqwest::Client::new()
            .get(format!("{}/v0/audit", stack.iam.iam_base))
            .bearer_auth(&stack.iam.admin.token)
            .query(&[
                ("action", action.to_string()),
                ("principal_id", principal_id.to_string()),
            ])
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
            let entries: Vec<Value> = body["entries"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|entry| entry["kind"] == "deny")
                .collect();
            if !entries.is_empty() {
                return Ok(entries);
            }
        }
        if attempt > 50 {
            return Err(format!("no audited denial of `{action}` by `{principal_id}`").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// Collects `workitems.v0.item.created` events: waits until `at_least`
/// arrived, then drains a short grace window — the exact-count assertions
/// tolerate no phantom event.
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
    while let Ok(Some(message)) =
        tokio::time::timeout(std::time::Duration::from_millis(700), subscriber.next()).await
    {
        let envelope: aioverload_events::events::EventEnvelope<Value> =
            serde_json::from_slice(&message.payload)?;
        events.push(envelope.payload);
    }
    Ok(events)
}

/// R2-E2E-1 — the true delivery→item path: an opened delivery imports one
/// ready Story under the deterministic Epic (the machine reporter, the
/// external reference 1:1, the ledger `accepted`); a fresher edit moves
/// only the imported fields; a duplicate fast-paths; a distinct delivery
/// with an equal timestamp is a freshness no-op; a pending redelivery
/// republishes the SAME envelope and the journal replays it — one item
/// throughout, exactly two `item.created` events, no secret anywhere.
#[tokio::test(flavor = "multi_thread")]
async fn an_opened_delivery_imports_one_ready_story_end_to_end() -> TestResult {
    let stack = wire_import("ingress1").await?;
    let project_id = project_fixture(&stack, "Factory", FACTORY_CATALOG_KEY).await?;
    let item_id =
        aioverload_workitems::ids::external_item_id("github", FACTORY_CATALOG_KEY, "12345");
    let epic_id =
        aioverload_workitems::ids::import_epic_id(project_id, "github", FACTORY_CATALOG_KEY);
    let mut created = stack
        .bus
        .client()
        .subscribe("workitems.v0.item.created")
        .await?;

    // the opened delivery: 202, the ledger accepted, one ready Story
    let opened = github_sim::issue_delivery(
        "opened",
        FACTORY_INSTALLATION,
        7,
        FACTORY_REPOSITORY,
        12345,
        42,
        "Add the smoke file",
        Some("It fails one run in five."),
        &["factory", "imported"],
        "2026-12-10T09:30:00Z",
    );
    let (status, _) = github_sim::deliver(
        &stack.connector.base,
        FACTORY_WEBHOOK_SECRET,
        "e2e-opened",
        "issues",
        &opened,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        ledger(&stack, "e2e-opened")
            .await?
            .expect("the ledger row")
            .0,
        "accepted"
    );
    wait_item_row(&stack, item_id).await?;

    // the Story, read through the guarded HTTP detail: the derived id, the
    // machine reporter, the resolved project, the deterministic Epic, the
    // external reference 1:1
    let (status, detail) = stack.admin.get(&format!("/v0/items/{item_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    let item = &detail["item"];
    assert_eq!(item["type_name"], "story");
    assert_eq!(item["status"], "ready", "an imported Story starts ready");
    assert_eq!(item["reporter_id"], stack.connector_principal.to_string());
    assert_eq!(item["title"], "Add the smoke file");
    assert_eq!(item["description"], "It fails one run in five.");
    assert_eq!(item["target_repo"], FACTORY_CATALOG_KEY);
    assert_eq!(item["project_id"], project_id.to_string());
    assert_eq!(item["parent_id"], epic_id.to_string());
    let reference = &item["external_ref"];
    assert_eq!(reference["provider"], "github");
    assert_eq!(reference["repository_key"], FACTORY_CATALOG_KEY);
    assert_eq!(reference["external_id"], "12345");
    assert_eq!(reference["external_number"], "42");
    assert_eq!(
        reference["url"],
        format!("https://sim.invalid/{FACTORY_REPOSITORY}/issues/42")
    );
    assert_eq!(reference["labels"], json!(["factory", "imported"]));
    assert_eq!(reference["external_updated_at"], "2026-12-10T09:30:00Z");

    // the Epic: machine-owned, root, the display title, no external ref
    let (status, detail) = stack.admin.get(&format!("/v0/items/{epic_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    let epic = &detail["item"];
    assert_eq!(epic["type_name"], "epic");
    assert!(epic["parent_id"].is_null(), "the import Epic is root");
    assert_eq!(epic["reporter_id"], stack.connector_principal.to_string());
    assert_eq!(
        epic["title"],
        format!("External issues (github:{FACTORY_CATALOG_KEY})")
    );
    assert!(epic["external_ref"].is_null());
    assert_eq!(
        activity_kinds(&stack, item_id).await?,
        vec!["external_imported".to_string()]
    );

    // a fresher edit (a NEW delivery id): only the imported fields move —
    // the status stays ready, the activity appends
    let edited = github_sim::issue_delivery(
        "edited",
        FACTORY_INSTALLATION,
        7,
        FACTORY_REPOSITORY,
        12345,
        42,
        "Add the smoke file, revised",
        Some("It fails one run in five."),
        &["factory"],
        "2026-12-10T10:00:00Z",
    );
    let (status, _) = github_sim::deliver(
        &stack.connector.base,
        FACTORY_WEBHOOK_SECRET,
        "e2e-edited",
        "issues",
        &edited,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    wait_item_title(&stack, item_id, "Add the smoke file, revised").await?;
    let (status, detail) = stack.admin.get(&format!("/v0/items/{item_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(
        detail["item"]["status"], "ready",
        "an external edit never resets"
    );
    assert_eq!(detail["item"]["external_ref"]["labels"], json!(["factory"]));
    assert_eq!(
        activity_kinds(&stack, item_id).await?,
        vec![
            "external_imported".to_string(),
            "external_edited".to_string()
        ]
    );

    // a duplicate of the edited delivery: the terminal accepted row
    // fast-paths to 200, nothing republishes, nothing re-executes
    let journal_before = journal_count(&stack).await?;
    let (status, _) = github_sim::deliver(
        &stack.connector.base,
        FACTORY_WEBHOOK_SECRET,
        "e2e-edited",
        "issues",
        &edited,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the duplicate fast-paths");
    assert_eq!(journal_count(&stack).await?, journal_before);

    // a DISTINCT delivery of the same coordinates with an EQUAL timestamp:
    // durably accepted (a new envelope, a new journal row) and a freshness
    // no-op — still one item, still two activities
    let (status, _) = github_sim::deliver(
        &stack.connector.base,
        FACTORY_WEBHOOK_SECRET,
        "e2e-edited-again",
        "issues",
        &edited,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        ledger(&stack, "e2e-edited-again")
            .await?
            .expect("the ledger row")
            .0,
        "accepted"
    );
    let mut attempt = 0;
    while journal_count(&stack).await? < journal_before + 1 && attempt < 75 {
        attempt += 1;
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(
        journal_count(&stack).await?,
        journal_before + 1,
        "the distinct envelope executed"
    );
    assert_eq!(
        activity_kinds(&stack, item_id).await?,
        vec![
            "external_imported".to_string(),
            "external_edited".to_string()
        ],
        "the equal timestamp is acknowledged, never applied"
    );

    // the response-loss case: the accepted mark is lost (the row forced
    // back to pending), the redelivery republishes the SAME envelope and
    // the workitems journal replays it — no new journal row, one item
    sqlx::query(
        "UPDATE webhook_deliveries SET status = 'pending' WHERE delivery_id = 'e2e-edited'",
    )
    .execute(&stack.connectors_pool)
    .await?;
    let journal_before = journal_count(&stack).await?;
    let (status, _) = github_sim::deliver(
        &stack.connector.base,
        FACTORY_WEBHOOK_SECRET,
        "e2e-edited",
        "issues",
        &edited,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "the pending redelivery re-drives"
    );
    assert_eq!(
        ledger(&stack, "e2e-edited")
            .await?
            .expect("the ledger row")
            .0,
        "accepted"
    );
    // the replay is asynchronous: give a phantom a window to appear, then
    // assert the journal never grew
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    assert_eq!(
        journal_count(&stack).await?,
        journal_before,
        "the SAME envelope replays through the journal — no re-execution"
    );
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM work_items WHERE id = $1")
        .bind(item_id)
        .fetch_one(&stack.workitems_pool)
        .await?;
    assert_eq!(count, 1, "one item throughout");

    // exactly two item.created events across the whole scenario (Epic + Story)
    let events = created_events(&mut created, 2).await?;
    assert_eq!(events.len(), 2, "exactly two item.created: {events:?}");

    // the secret scan: neither service's logs carry a secret
    let connector_logs = stack.connector.logs();
    let service_logs = stack.service.logs();
    for (name, secret) in [
        ("the webhook secret", FACTORY_WEBHOOK_SECRET.to_string()),
        (
            "the App private key",
            github_sim::SIM_APP_KEY_PEM.to_string(),
        ),
    ] {
        assert!(
            !connector_logs.contains(&secret),
            "{name} leaked into the connector logs"
        );
        assert!(
            !service_logs.contains(&secret),
            "{name} leaked into the workitems logs"
        );
    }
    drop(stack);
    Ok(())
}

/// R2-E2E-2 — the honest failure split: a post-202 workitems refusal (no
/// project registers the key) leaves the connector ledger at `accepted` —
/// durably accepted, NEVER claimed imported — with the Err in the workitems
/// journal and the ops denial audited; an uncatalogued repository is the
/// connector's own durable `failed` + 202 with no command at all.
#[tokio::test(flavor = "multi_thread")]
async fn import_failures_are_honest_end_to_end() -> TestResult {
    let stack = wire_import("ingress2").await?;
    // NO project registers the catalog key: the upsert refuses post-202
    let item_id =
        aioverload_workitems::ids::external_item_id("github", FACTORY_CATALOG_KEY, "12345");
    let opened = github_sim::issue_delivery(
        "opened",
        FACTORY_INSTALLATION,
        7,
        FACTORY_REPOSITORY,
        12345,
        42,
        "Add the smoke file",
        Some("It fails one run in five."),
        &["factory"],
        "2026-12-10T09:30:00Z",
    );
    let (status, _) = github_sim::deliver(
        &stack.connector.base,
        FACTORY_WEBHOOK_SECRET,
        "e2e-refused",
        "issues",
        &opened,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "durably accepted — the refusal is the service's record, not the webhook's"
    );
    let row = ledger(&stack, "e2e-refused")
        .await?
        .expect("the ledger row");
    assert_eq!(
        row.0, "accepted",
        "the connector ledger says durably accepted — never imported"
    );
    assert!(row.1.is_none(), "no connector error: the publish succeeded");

    // the workitems journal holds the deterministic Err, no item exists,
    // and the refusal is audited (ADR-0033 §6: deterministic AND audited)
    let envelope_id = aioverload_connectors::ids::import_envelope_id("e2e-refused");
    let mut attempt = 0;
    let outcome = loop {
        attempt += 1;
        let row: Option<Option<Vec<u8>>> =
            sqlx::query_scalar("SELECT outcome FROM command_journal WHERE command_id = $1")
                .bind(envelope_id)
                .fetch_optional(&stack.workitems_pool)
                .await?;
        if let Some(Some(outcome)) = row {
            break outcome;
        }
        if attempt > 75 {
            return Err("the refused import never journaled its outcome".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    let outcome = String::from_utf8_lossy(&outcome);
    assert!(
        outcome.contains("Err") && outcome.contains("no project registers"),
        "the journal carries the deterministic refusal: {outcome}"
    );
    let (count,): (i64,) = sqlx::query_as("SELECT count(*) FROM work_items WHERE id = $1")
        .bind(item_id)
        .fetch_one(&stack.workitems_pool)
        .await?;
    assert_eq!(count, 0, "no item is ever created");
    let entries = await_audit_denials(
        &stack,
        "workitems.items.import_external",
        stack.connector_principal,
    )
    .await?;
    assert!(
        entries.iter().any(
            |entry| entry["resource"].as_str() == Some(format!("WorkItem::{item_id}").as_str())
        ),
        "the ops denial names the derived item: {entries:?}"
    );

    // an uncatalogued repository: the connector's own durable failure —
    // 202, the ledger failed, and NO command reaches the journal
    let unknown = github_sim::issue_delivery(
        "opened",
        FACTORY_INSTALLATION,
        9,
        "octo/unknown",
        888,
        8,
        "Nowhere",
        None,
        &[],
        "2026-12-10T09:32:00Z",
    );
    let (status, _) = github_sim::deliver(
        &stack.connector.base,
        FACTORY_WEBHOOK_SECRET,
        "e2e-uncatalogued",
        "issues",
        &unknown,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let row = ledger(&stack, "e2e-uncatalogued")
        .await?
        .expect("the failure is durably recorded");
    assert_eq!(row.0, "failed");
    let unknown_envelope = aioverload_connectors::ids::import_envelope_id("e2e-uncatalogued");
    let (count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM command_journal WHERE command_id = $1")
            .bind(unknown_envelope)
            .fetch_one(&stack.workitems_pool)
            .await?;
    assert_eq!(
        count, 0,
        "no command was published for the uncatalogued repository"
    );
    drop(stack);
    Ok(())
}

/// The shared-SeaweedFS volume-exhaustion probe (the factory CI failure):
/// ten distinct buckets on the one leased server — every bucket is its own
/// collection and the master grows volumes per collection, so a
/// host-dependent slot budget (the image entrypoint's `-volume.max=0`
/// auto-size) or the 7-volume copy-1 growth batch exhausts a small budget
/// after two buckets — each bucket taking a tiny write read back
/// byte-for-byte. No service boots: a real SuiteLease's shared pair is the
/// whole stack, and the buckets die with the shared container like every
/// test's (exact-name cleanup, nothing deleted per test). A put failure
/// carries the server's own log tail, since object_store surfaces only the
/// HTTP status.
#[tokio::test(flavor = "multi_thread")]
async fn the_shared_seaweedfs_serves_more_buckets_than_its_default_volume_slots() -> TestResult {
    use aioverload_shared::object_store::path::Path;
    use aioverload_shared::object_store::{ObjectStoreExt, PutPayload};

    let docker = support::docker().await?;
    let lease = integrated::SuiteLease::acquire(&docker).await?;
    for index in 0..10 {
        let objects =
            integrated::boot_factory_objects(&lease, &format!("vprobe{index:02}")).await?;
        let body = format!("volume probe bucket {index}").into_bytes();
        let put = objects
            .client
            .put(&Path::from("probe.txt"), PutPayload::from(body.clone()))
            .await;
        if let Err(error) = put {
            let tail = lease.s3_log_tail(40).await.unwrap_or_default();
            return Err(format!(
                "the put into bucket {} failed: {error}\n--- shared SeaweedFS log tail ---\n{tail}",
                objects.bucket
            )
            .into());
        }
        let read = objects
            .client
            .get(&Path::from("probe.txt"))
            .await?
            .bytes()
            .await?;
        if read.as_ref() != body.as_slice() {
            return Err(format!("bucket {} read back {read:?}", objects.bucket).into());
        }
    }
    Ok(())
}
