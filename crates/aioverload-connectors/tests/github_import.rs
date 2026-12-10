//! The github import trigger family acceptance (ADR-0035 §6, R2): the REAL
//! github-connector binary behind the public webhook boundary, real
//! IAM/NATS/Postgres, the simulated GitHub — proving the per-repository
//! opt-in, the exact `ExternalWorkItemUpsert` mapping, the durable
//! PublishAck-before-202 discipline and the ledger honesty (`accepted`,
//! `failed`, never a false success). The true delivery→item convergence is
//! proven against the real workitems service in the workitems suite
//! (`tests/import_ingress.rs`); here the WORKITEMS_CMD stream stands in for
//! the service's capture, exactly as deployed.

mod support;

use serde_json::Value;
use support::*;

/// The webhook secret of the test stack.
const WEBHOOK_SECRET: &str = "It's a Secret to Everybody";
/// The configured installation id of the test stack.
const INSTALLATION: u64 = 42;
/// The triage definition the trigger starts.
const DEFINITION: &str = include_str!("../contracts/github/definitions/issue-triage.json");

/// The import wire: the stack, the sim and the connector with the import
/// catalog (`platform → octo/platform` opted in, `docs → octo/docs` known
/// but opted out), optionally the WORKITEMS_CMD capture stream and the real
/// workflows service (the triage coexistence proof).
struct ImportWire {
    stack: Stack,
    _sim: github_sim::GithubSim,
    connector: ConnectorProc,
    workflows: Option<WorkflowsService>,
    _launcher: Option<std::sync::Arc<LauncherDouble>>,
    _read_stub: Option<LauncherReadStub>,
    connector_token: String,
}

/// Boots the import wire. `with_stream` ensures the WORKITEMS_CMD capture
/// (the PublishAck needs it); `with_workflows` boots the real workflows
/// service and publishes the triage definition.
async fn wire_import(with_stream: bool, with_workflows: bool) -> TestResult<ImportWire> {
    let stack = boot_base().await?;
    let (connector_token, _) = stack
        .create_machine("github-connector", &["events.sandbox"])
        .await?;
    let sim = github_sim::GithubSim::spawn().await?;
    sim.state
        .installations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(INSTALLATION);
    let connector = ConnectorProc::spawn_with(
        &stack.connectors_db_url,
        &stack.nats_url,
        &stack.iam_base,
        &stack.public_key,
        &sim.base,
        &connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        45_000,
        None,
        true,
    )
    .await?;
    if with_stream {
        ensure_workitems_stream(&stack).await?;
    }
    let mut workflows = None;
    let mut launcher = None;
    let mut read_stub = None;
    if with_workflows {
        let (workflows_token, _) = stack
            .create_machine("workflows-service", &["events.sandbox"])
            .await?;
        let stub = LauncherReadStub::spawn(Some("triage text".to_string())).await?;
        let service = WorkflowsService::boot(&stack, &workflows_token, &stub.base).await?;
        let double =
            std::sync::Arc::new(LauncherDouble::new(stack.pool.clone(), stack.bus.clone()));
        double.spawn(&stack.public_key, &stack.iam_base).await?;
        let admin_token = stack.admin_token.clone();
        let admin = MinimalApi::new(&service.base, &admin_token);
        let definition: Value = serde_json::from_str(DEFINITION)?;
        let (status, body) = admin
            .post(
                "/v0/definitions",
                &serde_json::json!({ "definition": definition }),
            )
            .await?;
        if !status.is_success() {
            return Err(format!("the triage definition publish failed: {status} {body}").into());
        }
        workflows = Some(service);
        launcher = Some(double);
        read_stub = Some(stub);
    }
    Ok(ImportWire {
        stack,
        _sim: sim,
        connector,
        workflows,
        _launcher: launcher,
        _read_stub: read_stub,
        connector_token,
    })
}

/// The minimal authenticated client of the workflows assertions.
struct MinimalApi {
    base: String,
    token: String,
}

impl MinimalApi {
    fn new(base: &str, token: &str) -> Self {
        MinimalApi {
            base: base.to_string(),
            token: token.to_string(),
        }
    }

    async fn get(&self, path: &str) -> TestResult<(reqwest::StatusCode, Value)> {
        let response = reqwest::Client::new()
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }

    async fn post(&self, path: &str, body: &Value) -> TestResult<(reqwest::StatusCode, Value)> {
        let response = reqwest::Client::new()
            .post(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }
}

/// Ensures the WORKITEMS_CMD capture exactly as the workitems service
/// creates it at boot (WorkQueue, both command filters, the 100 ms
/// duplicate window) — the stream whose PublishAck the import awaits.
async fn ensure_workitems_stream(stack: &Stack) -> TestResult<()> {
    // the raw API for one test-only addition: `allow_direct`, so the
    // assertions can read the captured commands back without consuming
    // them (the production stream config is the service's own; the
    // publish/ack path is identical either way)
    let jetstream = async_nats::jetstream::new(stack.bus.client().clone());
    jetstream
        .get_or_create_stream(async_nats::jetstream::stream::Config {
            name: "WORKITEMS_CMD".to_string(),
            subjects: vec![
                "workitems.v0.item.*.cmd.>".to_string(),
                "workitems.v0.project.*.cmd.>".to_string(),
            ],
            retention: async_nats::jetstream::stream::RetentionPolicy::WorkQueue,
            duplicate_window: std::time::Duration::from_millis(100),
            allow_direct: true,
            ..async_nats::jetstream::stream::Config::default()
        })
        .await?;
    Ok(())
}

/// One captured command: the subject, the `Nats-Msg-Id` and the envelope.
struct CapturedCommand {
    subject: String,
    message_id: String,
    envelope: Value,
    proof: String,
}

/// Reads every message the WORKITEMS_CMD stream holds, in sequence order.
async fn stream_commands(stack: &Stack) -> TestResult<Vec<CapturedCommand>> {
    let jetstream = async_nats::jetstream::new(stack.bus.client().clone());
    let mut stream = jetstream.get_stream("WORKITEMS_CMD").await?;
    let state = stream.info().await?.state.clone();
    let mut commands = Vec::new();
    if state.messages == 0 {
        return Ok(commands);
    }
    for sequence in state.first_sequence..=state.last_sequence {
        let message = stream
            .direct_get(sequence)
            .await
            .map_err(|e| format!("reading the command at sequence {sequence} failed: {e}"))?;
        let message_id = message
            .headers
            .get(async_nats::header::NATS_MESSAGE_ID)
            .map(|value| value.to_string())
            .unwrap_or_default();
        let proof = message
            .headers
            .get("x-aioverload-publisher-proof")
            .map(|value| value.to_string())
            .unwrap_or_default();
        let envelope: Value = serde_json::from_slice(&message.payload)?;
        commands.push(CapturedCommand {
            subject: message.subject.to_string(),
            message_id,
            envelope,
            proof,
        });
    }
    Ok(commands)
}

/// The ledger row of one delivery, as `(status, error)`.
async fn ledger(stack: &Stack, delivery_id: &str) -> TestResult<Option<(String, Option<String>)>> {
    let row: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT status, error FROM webhook_deliveries WHERE delivery_id = $1")
            .bind(delivery_id)
            .fetch_optional(&stack.connectors_pool)
            .await?;
    Ok(row)
}

/// POSTs one delivery with full control over the headers (the boundary
/// cases the sim's `deliver` always signs and names).
async fn deliver_raw(
    ingress_base: &str,
    delivery_id: Option<&str>,
    event: &str,
    body: &[u8],
    signature: Option<String>,
) -> TestResult<(reqwest::StatusCode, String)> {
    let mut request = reqwest::Client::new()
        .post(format!("{ingress_base}/webhooks/github"))
        .header("x-github-event", event)
        .header("content-type", "application/json")
        .body(body.to_vec());
    if let Some(delivery_id) = delivery_id {
        request = request.header("x-github-delivery", delivery_id);
    }
    if let Some(signature) = signature {
        request = request.header("x-hub-signature-256", signature);
    }
    let response = request.send().await?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    Ok((status, text))
}

/// The derived import subject of one external issue.
fn import_subject(external_id: &str) -> String {
    let item_id = aioverload_connectors::ids::external_item_id("github", "platform", external_id);
    format!("workitems.v0.item.{item_id}.cmd.import_external")
}

/// IMP-R2-1 — the boundary, the mapping and the filtering: the HMAC/body
/// boundary is unchanged for import deliveries; an opted-in repository's
/// four family events publish exactly the contract payload at the derived
/// subject with the deterministic envelope and a minted proof; a duplicate
/// fast-paths without republishing; an opted-out repository is ignored; an
/// uncatalogued repository is a durable `failed` + 202 with no command;
/// `labeled`/`unlabeled`/foreign events stay ignored; no secret reaches the
/// logs or the bus.
#[tokio::test(flavor = "multi_thread")]
async fn the_import_boundary_mapping_and_filtering() -> TestResult {
    let wired = wire_import(true, false).await?;
    let base = &wired.connector.base;

    // the boundary, unchanged for import deliveries: an invalid signature
    // is a 401 with no ledger row and no command
    let payload = github_sim::issue_delivery(
        "opened",
        INSTALLATION,
        7,
        "octo/platform",
        12345,
        42,
        "The flaky test",
        Some("It fails one run in five."),
        &["bug", "triage"],
        "2026-12-10T09:30:00Z",
    );
    let (status, _) = deliver_raw(
        base,
        Some("imp-bad-sig"),
        "issues",
        &serde_json::to_vec(&payload)?,
        Some(format!("sha256={}", "0".repeat(64))),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    assert!(ledger(&wired.stack, "imp-bad-sig").await?.is_none());

    // malformed JSON after a valid signature → 400, no command
    let (status, _) = deliver_raw(
        base,
        Some("imp-malformed"),
        "issues",
        b"{not json",
        Some(aioverload_connectors::ingress::sign_hmac_sha256(
            WEBHOOK_SECRET,
            b"{not json",
        )),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    // a missing delivery id → 400, no command
    let body = serde_json::to_vec(&payload)?;
    let (status, _) = deliver_raw(
        base,
        None,
        "issues",
        &body,
        Some(aioverload_connectors::ingress::sign_hmac_sha256(
            WEBHOOK_SECRET,
            &body,
        )),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);

    // an oversize body → 413
    let mut oversize = body.clone();
    oversize.resize(1024 * 1024 + 1, b' ');
    let (status, _) = deliver_raw(
        base,
        Some("imp-oversize"),
        "issues",
        &oversize,
        Some(aioverload_connectors::ingress::sign_hmac_sha256(
            WEBHOOK_SECRET,
            &oversize,
        )),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    // ping → 200
    let (status, _) = github_sim::deliver(
        base,
        WEBHOOK_SECRET,
        "imp-ping",
        "ping",
        &serde_json::json!({ "zen": "import" }),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);

    // the four family events on the opted-in repository: 202 each, the
    // ledger `accepted`, one command per delivery at the derived subject
    let events = ["opened", "edited", "closed", "reopened"];
    for (index, event) in events.iter().enumerate() {
        let delivery_id = format!("imp-{event}");
        let payload = github_sim::issue_delivery(
            event,
            INSTALLATION,
            7,
            "octo/platform",
            12345,
            42,
            "The flaky test",
            Some("It fails one run in five."),
            &["bug", "triage"],
            "2026-12-10T09:30:00Z",
        );
        let (status, _) =
            github_sim::deliver(base, WEBHOOK_SECRET, &delivery_id, "issues", &payload).await?;
        assert_eq!(status, reqwest::StatusCode::ACCEPTED, "{event}");
        let row = ledger(&wired.stack, &delivery_id)
            .await?
            .expect("the ledger row");
        assert_eq!(row.0, "accepted", "{event}: {row:?}");
        let commands = stream_commands(&wired.stack).await?;
        assert_eq!(
            commands.len(),
            index + 1,
            "{event}: one command per delivery"
        );
        let command = &commands[index];
        assert_eq!(command.subject, import_subject("12345"), "{event}");
        assert_eq!(
            command.message_id,
            aioverload_connectors::ids::import_envelope_id(&delivery_id).to_string(),
            "{event}: the deterministic envelope id"
        );
        assert_eq!(
            command.envelope["id"], command.message_id,
            "{event}: the envelope id is the message id"
        );
        assert!(!command.proof.is_empty(), "{event}: a minted proof rides");
        let upsert = &command.envelope["payload"];
        assert_eq!(upsert["provider"], "github", "{event}");
        assert_eq!(upsert["repository_key"], "platform", "{event}");
        assert_eq!(upsert["external_id"], "12345", "{event}");
        assert!(upsert["external_id"].is_string(), "{event}");
        assert_eq!(upsert["external_number"], "42", "{event}");
        assert_eq!(
            upsert["url"], "https://sim.invalid/octo/platform/issues/42",
            "{event}"
        );
        assert_eq!(
            upsert["labels"],
            serde_json::json!(["bug", "triage"]),
            "{event}"
        );
        assert_eq!(
            upsert["external_updated_at"], "2026-12-10T09:30:00Z",
            "{event}"
        );
        assert_eq!(upsert["title"], "The flaky test", "{event}");
        assert_eq!(
            upsert["description"], "It fails one run in five.",
            "{event}"
        );
        assert_eq!(upsert["event"], *event, "{event}");
    }

    // a duplicate of the opened delivery fast-paths to 200 and republishes
    // nothing
    let payload = github_sim::issue_delivery(
        "opened",
        INSTALLATION,
        7,
        "octo/platform",
        12345,
        42,
        "The flaky test",
        Some("It fails one run in five."),
        &["bug", "triage"],
        "2026-12-10T09:30:00Z",
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-opened", "issues", &payload).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the terminal accepted row fast-paths"
    );
    assert_eq!(
        stream_commands(&wired.stack).await?.len(),
        4,
        "no republication"
    );

    // a known but opted-out repository: ignored 202, no command
    let payload = github_sim::issue_delivery(
        "opened",
        INSTALLATION,
        8,
        "octo/docs",
        777,
        7,
        "Docs drift",
        None,
        &[],
        "2026-12-10T09:31:00Z",
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-opted-out", "issues", &payload).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let row = ledger(&wired.stack, "imp-opted-out")
        .await?
        .expect("the ledger row");
    assert_eq!(row.0, "ignored");
    assert_eq!(stream_commands(&wired.stack).await?.len(), 4, "no command");

    // an uncatalogued repository: the deterministic durable failed + 202,
    // no command
    let payload = github_sim::issue_delivery(
        "opened",
        INSTALLATION,
        9,
        "octo/unknown",
        888,
        8,
        "Nowhere",
        None,
        &[],
        "2026-12-10T09:32:00Z",
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-uncatalogued", "issues", &payload).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let row = ledger(&wired.stack, "imp-uncatalogued")
        .await?
        .expect("the failure is durably recorded");
    assert_eq!(row.0, "failed");
    assert!(
        row.1
            .unwrap_or_default()
            .contains("not in the connector catalog"),
        "the failure names the cause"
    );
    assert_eq!(stream_commands(&wired.stack).await?.len(), 4, "no command");

    // labeled / unlabeled are never import triggers — even on the opted-in
    // repository (a wrong-label labeled delivery and an unlabeled one are
    // ignored; the triage path itself is proven in the acceptance suite)
    let labeled = github_sim::labeled_delivery(INSTALLATION, 7, "octo/platform", 42, "not-triage");
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-labeled", "issues", &labeled).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        ledger(&wired.stack, "imp-labeled").await?.expect("row").0,
        "ignored"
    );
    let unlabeled = serde_json::json!({
        "action": "unlabeled",
        "installation": { "id": INSTALLATION },
        "repository": { "id": 7, "full_name": "octo/platform" },
        "label": { "name": "triage" },
        "issue": { "id": 12345, "number": 42 },
    });
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-unlabeled", "issues", &unlabeled).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        ledger(&wired.stack, "imp-unlabeled").await?.expect("row").0,
        "ignored"
    );

    // an unknown installation and a non-issues event stay ignored
    let payload = github_sim::issue_delivery(
        "opened",
        999,
        7,
        "octo/platform",
        12345,
        42,
        "The flaky test",
        None,
        &[],
        "2026-12-10T09:33:00Z",
    );
    let (status, _) = github_sim::deliver(
        base,
        WEBHOOK_SECRET,
        "imp-foreign-installation",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        ledger(&wired.stack, "imp-foreign-installation")
            .await?
            .expect("row")
            .0,
        "ignored"
    );
    let (status, _) = github_sim::deliver(
        base,
        WEBHOOK_SECRET,
        "imp-push",
        "push",
        &serde_json::json!({ "ref": "refs/heads/main" }),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    assert_eq!(
        stream_commands(&wired.stack).await?.len(),
        4,
        "still no command"
    );

    // the secret scan: neither the logs nor the bus carry a secret
    let logs = wired.connector.logs();
    let mut bus_payloads = String::new();
    for command in stream_commands(&wired.stack).await? {
        bus_payloads.push_str(&serde_json::to_string(&command.envelope)?);
    }
    for (name, secret) in [
        ("the webhook secret", WEBHOOK_SECRET.to_string()),
        (
            "the App private key",
            github_sim::SIM_APP_KEY_PEM.to_string(),
        ),
        ("the service token", wired.connector_token.clone()),
    ] {
        assert!(
            !logs.contains(&secret),
            "{name} leaked into the connector logs"
        );
        assert!(
            !bus_payloads.contains(&secret),
            "{name} leaked onto the bus"
        );
    }
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-R2-2 — the durable-accept discipline: a publish failure (no capture
/// stream) is a 502 with the ledger `failed`, and the manual redelivery
/// re-drives to the accepted 202 with exactly one command; a ledger-write
/// failure on the uncatalogued path is a retryable 502, never a false 202;
/// an accepted mark lost after the ack keeps the 202 and the redelivery
/// republishes the SAME envelope.
#[tokio::test(flavor = "multi_thread")]
async fn the_publish_ack_gates_the_202() -> TestResult {
    // no WORKITEMS_CMD stream yet: the publish cannot be acknowledged
    let wired = wire_import(false, false).await?;
    let base = &wired.connector.base;
    let payload = github_sim::issue_delivery(
        "opened",
        INSTALLATION,
        7,
        "octo/platform",
        12345,
        42,
        "The flaky test",
        Some("It fails one run in five."),
        &["bug"],
        "2026-12-10T09:30:00Z",
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-pub-fail", "issues", &payload).await?;
    assert_eq!(status, reqwest::StatusCode::BAD_GATEWAY, "no ack, no 202");
    let row = ledger(&wired.stack, "imp-pub-fail")
        .await?
        .expect("the failure is ledgered");
    assert_eq!(row.0, "failed");

    // the stream appears (the service booted): the manual redelivery
    // re-drives the same delivery to the accepted 202 — exactly one command
    ensure_workitems_stream(&wired.stack).await?;
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-pub-fail", "issues", &payload).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "the redelivery re-drives"
    );
    let row = ledger(&wired.stack, "imp-pub-fail")
        .await?
        .expect("the ledger row");
    assert_eq!(row.0, "accepted");
    let commands = stream_commands(&wired.stack).await?;
    assert_eq!(commands.len(), 1, "exactly one command landed");
    assert_eq!(commands[0].subject, import_subject("12345"));

    // the uncatalogued path with the ledger write failing: a retryable 502,
    // never a false 202 — proven by renaming the table away (a fast,
    // deterministic write failure), then restoring it
    sqlx::query("ALTER TABLE webhook_deliveries RENAME TO webhook_deliveries_away")
        .execute(&wired.stack.connectors_pool)
        .await?;
    let unknown = github_sim::issue_delivery(
        "opened",
        INSTALLATION,
        9,
        "octo/unknown",
        888,
        8,
        "Nowhere",
        None,
        &[],
        "2026-12-10T09:32:00Z",
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-ledger-fail", "issues", &unknown).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_GATEWAY,
        "an unrecordable failure is retryable, never a false 202"
    );
    sqlx::query("ALTER TABLE webhook_deliveries_away RENAME TO webhook_deliveries")
        .execute(&wired.stack.connectors_pool)
        .await?;
    assert!(
        ledger(&wired.stack, "imp-ledger-fail").await?.is_none(),
        "no unaudited row was written during the fault"
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-ledger-fail", "issues", &unknown).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let row = ledger(&wired.stack, "imp-ledger-fail")
        .await?
        .expect("the failure is durably recorded after recovery");
    assert_eq!(row.0, "failed");
    assert_eq!(
        stream_commands(&wired.stack).await?.len(),
        1,
        "still no command"
    );

    // the accepted mark lost after the ack: the 202 stands (the command is
    // durable), and the redelivery republishes the SAME envelope — the
    // workitems journal's replay is what dedups the item (proven in the
    // workitems suite)
    sqlx::query("ALTER TABLE webhook_deliveries RENAME TO webhook_deliveries_away")
        .execute(&wired.stack.connectors_pool)
        .await?;
    let payload = github_sim::issue_delivery(
        "edited",
        INSTALLATION,
        7,
        "octo/platform",
        12345,
        42,
        "The flaky test, edited",
        Some("It fails one run in five."),
        &["bug"],
        "2026-12-10T10:00:00Z",
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-mark-lost", "issues", &payload).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "a lost mark after the ack never changes the 202"
    );
    sqlx::query("ALTER TABLE webhook_deliveries_away RENAME TO webhook_deliveries")
        .execute(&wired.stack.connectors_pool)
        .await?;
    // outside the stream's 100 ms duplicate window, so the republication
    // is visible as a second message (a same-id republication INSIDE the
    // window is deduped at the stream — also correct; the workitems
    // journal is the real dedup, proven in the workitems e2e)
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "imp-mark-lost", "issues", &payload).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "the pending redelivery re-drives"
    );
    let commands = stream_commands(&wired.stack).await?;
    assert_eq!(commands.len(), 3, "the redelivery republished");
    let expected_envelope =
        aioverload_connectors::ids::import_envelope_id("imp-mark-lost").to_string();
    assert_eq!(commands[1].message_id, expected_envelope);
    assert_eq!(
        commands[2].message_id, expected_envelope,
        "the redelivery carries the SAME envelope id — the journal dedups it"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// IMP-R2-3 — the families coexist on one opted-in repository: a labeled
/// delivery starts its workflow exactly as before (no import command), an
/// opened delivery imports (no execution) — the legacy triage path is
/// byte-equivalent on a repository that imports.
#[tokio::test(flavor = "multi_thread")]
async fn the_triage_path_is_unchanged_on_an_importing_repository() -> TestResult {
    let wired = wire_import(true, true).await?;
    let base = &wired.connector.base;

    // the triage trigger on the opted-in repository: the workflow starts
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/platform", 42, "triage");
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "co-triage", "issues", &payload).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let row = ledger(&wired.stack, "co-triage")
        .await?
        .expect("the ledger row");
    assert_eq!(row.0, "started", "the triage path is unchanged");
    let execution_id = aioverload_connectors::ids::execution_id("co-triage");
    let workflows = wired.workflows.as_ref().expect("the workflows service");
    let admin = MinimalApi::new(&workflows.base, &wired.stack.admin_token);
    let (status, _) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the execution exists");
    assert!(
        stream_commands(&wired.stack).await?.is_empty(),
        "a labeled delivery never imports"
    );

    // the import family on the same repository: the command publishes and
    // no execution starts
    let executions_before: (i64,) = sqlx::query_as("SELECT count(*) FROM executions")
        .fetch_one(&wired.stack.pool)
        .await?;
    let payload = github_sim::issue_delivery(
        "opened",
        INSTALLATION,
        7,
        "octo/platform",
        12345,
        42,
        "The flaky test",
        Some("It fails one run in five."),
        &["bug"],
        "2026-12-10T09:30:00Z",
    );
    let (status, _) =
        github_sim::deliver(base, WEBHOOK_SECRET, "co-import", "issues", &payload).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let row = ledger(&wired.stack, "co-import")
        .await?
        .expect("the ledger row");
    assert_eq!(row.0, "accepted");
    let commands = stream_commands(&wired.stack).await?;
    assert_eq!(commands.len(), 1, "exactly the import command");
    assert_eq!(commands[0].subject, import_subject("12345"));
    let executions_after: (i64,) = sqlx::query_as("SELECT count(*) FROM executions")
        .fetch_one(&wired.stack.pool)
        .await?;
    assert_eq!(
        executions_before, executions_after,
        "an import delivery never starts a workflow"
    );
    wired.stack.teardown().await;
    Ok(())
}
