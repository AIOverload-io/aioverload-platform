//! The github connector acceptance (ADR-0022, ADR-0023, ADR-0036): the
//! REAL workflows service (composed in process from its published library),
//! the github-connector binary, real IAM/NATS/Postgres, the launcher behind
//! a double with an HTTP read stub, and the simulated GitHub — the only
//! doubled external service. A live GitHub App smoke test remains later
//! human validation and is NOT claimed here.
//!
//! The legacy triage vertical (the `issues.labeled[triage_label]` trigger
//! and its A2/A3/A9/A12/A13/A14 trigger tests) is removed (ADR-0036); what
//! remains is the vendor boundary (HMAC, the gateway verify endpoint) and
//! the generic `issue.comment` action proofs — engine retry, crash
//! adoption, rate-limit mapping, guard denial, secret hygiene, token
//! re-mint and the body bound — driven through direct executions of inline
//! definitions, exactly the pattern the factory suite already uses. The
//! import trigger family has its own suite (`tests/github_import.rs`).

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// The webhook secret of the test stack.
const WEBHOOK_SECRET: &str = "It's a Secret to Everybody";
/// The configured installation id of the test stack.
const INSTALLATION: u64 = 42;

/// The fully wired stack of one acceptance test.
struct Wired {
    stack: Stack,
    sim: github_sim::GithubSim,
    connector: ConnectorProc,
    workflows: WorkflowsService,
    _launcher: std::sync::Arc<LauncherDouble>,
    _read_stub: LauncherReadStub,
    connector_token: String,
}

/// Boots the whole stack: containers, iam, the workflows service, the
/// launcher double + read stub, the sim and the connector.
async fn wire(journal_lease_ms: u64) -> TestResult<Wired> {
    let stack = boot_base().await?;
    let (workflows_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let (connector_token, _) = stack
        .create_machine("github-connector", &["events.sandbox"])
        .await?;

    let read_stub = LauncherReadStub::spawn(None).await?;
    let workflows = WorkflowsService::boot(&stack, &workflows_token, &read_stub.base).await?;

    let launcher = std::sync::Arc::new(LauncherDouble::new(stack.pool.clone(), stack.bus.clone()));
    launcher.spawn(&stack.public_key, &stack.iam_base).await?;

    let sim = github_sim::GithubSim::spawn().await?;
    sim.state
        .installations
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(INSTALLATION);
    let connector = ConnectorProc::spawn(
        &stack,
        &sim.base,
        &connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        journal_lease_ms,
    )
    .await?;

    Ok(Wired {
        stack,
        sim,
        connector,
        workflows,
        _launcher: launcher,
        _read_stub: read_stub,
        connector_token,
    })
}

/// An authenticated HTTP client for one token.
struct Api {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Api {
    fn new(base: &str, token: &str) -> Self {
        Api {
            base: base.to_string(),
            token: token.to_string(),
            http: reqwest::Client::new(),
        }
    }

    async fn get(&self, path: &str) -> TestResult<(reqwest::StatusCode, Value)> {
        let response = self
            .http
            .get(format!("{}{path}", self.base))
            .bearer_auth(&self.token)
            .send()
            .await?;
        let status = response.status();
        let body = response.json::<Value>().await.unwrap_or(Value::Null);
        Ok((status, body))
    }

    async fn post(&self, path: &str, body: &Value) -> TestResult<(reqwest::StatusCode, Value)> {
        let response = self
            .http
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

/// Publishes a one-step `issue.comment` definition — the direct-execution
/// pattern of the preserved action proofs (the trigger no longer starts
/// workflows, ADR-0036).
async fn publish_comment_definition(
    admin: &Api,
    name: &str,
    timeout_secs: u64,
    attempts: u64,
) -> TestResult<()> {
    let (status, body) = admin
        .post(
            "/v0/definitions",
            &json!({ "definition": {
                "name": name, "version": 1,
                "steps": [
                    { "id": "comment", "kind": "action", "timeout_secs": timeout_secs, "attempts": attempts,
                      "action": { "connector": "github", "operation": "issue.comment",
                                  "params": { "repository": "${input.repository}", "issue_number": "${input.issue_number}", "body": "${input.body}" } } }
                ]
            }}),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the {name} definition publish failed: {status} {body}").into());
    }
    Ok(())
}

/// Starts one execution of a published comment definition.
async fn start_comment_execution(
    admin: &Api,
    name: &str,
    execution_id: Uuid,
    repository: &str,
    issue_number: u64,
    body: &str,
) -> TestResult<()> {
    let (status, response) = admin
        .post(
            "/v0/executions",
            &json!({
                "name": name, "version": 1, "execution_id": execution_id,
                "input": { "installation_id": INSTALLATION, "repository": repository, "issue_number": issue_number, "body": body },
            }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the {name} execution start failed: {status} {response}").into());
    }
    Ok(())
}

/// Polls the execution view until the engine status matches.
async fn wait_status(api: &Api, execution_id: &str, expected: &str) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = api.get(&format!("/v0/executions/{execution_id}")).await?;
        if status.is_success() && body["status"].as_str() == Some(expected) {
            return Ok(body);
        }
        if attempt > 150 {
            return Err(format!(
                "the execution `{execution_id}` never reached `{expected}`: {body}"
            )
            .into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

fn status_of(response: &reqwest::Response) -> reqwest::StatusCode {
    response.status()
}

/// A1 — HMAC correctness: GitHub's official vector verifies (a committed
/// unit test of the neutral ingress); wrong secret / tampered body / missing
/// header → 401, zero ledger rows, and the warning never carries the body.
#[tokio::test(flavor = "multi_thread")]
async fn official_vector_and_bad_signatures() -> TestResult {
    let wired = wire(45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    let body = serde_json::to_vec(&payload)?;

    // wrong secret
    let (status, _) =
        github_sim::deliver(&wired.connector.base, "wrong", "d-1", "issues", &payload).await?;
    assert_eq!(status, reqwest::StatusCode::UNAUTHORIZED);
    // tampered body: sign one body, send another
    let response = reqwest::Client::new()
        .post(format!("{}/webhooks/github", wired.connector.base))
        .header("x-github-delivery", "d-2")
        .header("x-github-event", "issues")
        .header(
            "x-hub-signature-256",
            aioverload_connectors::ingress::sign_hmac_sha256(WEBHOOK_SECRET, b"{}"),
        )
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::UNAUTHORIZED);
    // missing header
    let response = reqwest::Client::new()
        .post(format!("{}/webhooks/github", wired.connector.base))
        .header("x-github-delivery", "d-3")
        .header("x-github-event", "issues")
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::UNAUTHORIZED);

    // a bad signature never reaches the ledger
    let count: (i64,) = sqlx::query_as("SELECT count(*) FROM webhook_deliveries")
        .fetch_one(&wired.stack.connectors_pool)
        .await?;
    assert_eq!(count.0, 0, "a bad signature never reaches the ledger");
    // the warning never carries the body
    let logs = wired.connector.logs();
    assert!(logs.contains("HMAC"), "the warning is logged: {logs}");
    assert!(
        !logs.contains("The flaky test"),
        "the body never reaches the logs: {logs}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// POSTs one delivery to the gateway-verification route (ADR-0032 §4),
/// signed or not.
async fn post_verify(
    base: &str,
    signature: Option<&str>,
    body: Vec<u8>,
) -> TestResult<reqwest::Response> {
    let mut request = reqwest::Client::new()
        .post(format!("{base}/webhooks/github/verify"))
        .header("x-github-delivery", "verify-probe")
        .header("x-github-event", "issues")
        .header("content-type", "application/json")
        .body(body);
    if let Some(signature) = signature {
        request = request.header("x-hub-signature-256", signature);
    }
    Ok(request.send().await?)
}

/// The gateway's forwardAuth target (ADR-0032 §4, M1b-R2):
/// `POST /webhooks/github/verify` runs the same HMAC verification over the
/// same raw body — 200 on a valid signature, 401 on a missing, malformed or
/// invalid one, 413 over the body cap, a non-UTF-8 body accepted — and
/// touches nothing: no ledger row, no execution, no delivery id in the
/// logs. The real webhook route re-verifies behind it.
#[tokio::test(flavor = "multi_thread")]
async fn verify_endpoint_checks_hmac_without_side_effects() -> TestResult {
    let wired = wire(45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    let body = serde_json::to_vec(&payload)?;
    let signature = aioverload_connectors::ingress::sign_hmac_sha256(WEBHOOK_SECRET, &body);

    let rows_before: (i64,) = sqlx::query_as("SELECT count(*) FROM webhook_deliveries")
        .fetch_one(&wired.stack.connectors_pool)
        .await?;

    // a valid signature over the raw body -> 200
    let response = post_verify(&wired.connector.base, Some(&signature), body.clone()).await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::OK);

    // a missing, malformed or invalid signature -> 401
    let response = post_verify(&wired.connector.base, None, body.clone()).await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::UNAUTHORIZED);
    let response = post_verify(&wired.connector.base, Some("sha256=zz"), body.clone()).await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::UNAUTHORIZED);
    let response = post_verify(&wired.connector.base, Some("not-even-hex"), body.clone()).await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::UNAUTHORIZED);
    // a tampered body: the valid signature of another body -> 401
    let tampered = aioverload_connectors::ingress::sign_hmac_sha256(WEBHOOK_SECRET, b"{}");
    let response = post_verify(&wired.connector.base, Some(&tampered), body.clone()).await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::UNAUTHORIZED);

    // a non-UTF-8 body with a valid signature -> 200: the raw bytes are
    // verified, never parsed
    let raw = vec![0xff, 0xfe, 0x00, 0x9c, 0x80];
    let raw_signature = aioverload_connectors::ingress::sign_hmac_sha256(WEBHOOK_SECRET, &raw);
    let response = post_verify(&wired.connector.base, Some(&raw_signature), raw).await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::OK);

    // over the 1 MiB body cap -> 413, before any verification
    let big = vec![b'x'; aioverload_connectors::ingress::BODY_LIMIT + 1];
    let response = post_verify(&wired.connector.base, Some(&signature), big).await?;
    assert_eq!(status_of(&response), reqwest::StatusCode::PAYLOAD_TOO_LARGE);

    // no side effect: the ledger did not move and the probe's delivery id
    // never reached the logs
    let rows_after: (i64,) = sqlx::query_as("SELECT count(*) FROM webhook_deliveries")
        .fetch_one(&wired.stack.connectors_pool)
        .await?;
    assert_eq!(
        rows_after.0, rows_before.0,
        "the verify route never writes the ledger"
    );
    let logs = wired.connector.logs();
    assert!(
        !logs.contains("verify-probe"),
        "the verify route never logs the delivery id: {logs}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A4 — engine retry after the comment: a short-timeout comment step's
/// first attempt times out with the POST gated; the engine retries into the
/// live reservation; the release lets the handler complete; the nak'd
/// redelivery replays the journal — the sim saw exactly one POST.
#[tokio::test(flavor = "multi_thread")]
async fn engine_retry_after_comment_no_duplicate() -> TestResult {
    let wired = wire(45_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    // a short-timeout comment step so the first attempt times out fast
    publish_comment_definition(&admin, "github-comment-retry", 2, 3).await?;
    wired.sim.state.gate_next_post();
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-retry",
        execution_id,
        "octo/hello",
        3,
        "the issue comment",
    )
    .await?;

    // wait for the POST to arrive at the sim (the handler is parked on the
    // gate), let attempt 1's 2s timeout lapse, then release
    let mut attempt = 0;
    loop {
        attempt += 1;
        if !wired
            .sim
            .state
            .comment_posts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
        {
            break;
        }
        if attempt > 100 {
            return Err("the comment POST never reached the sim".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    wired.sim.release();
    wait_status(&admin, &execution_id.to_string(), "completed").await?;
    let posts = wired
        .sim
        .state
        .comment_posts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert_eq!(posts, 1, "exactly one POST despite the engine retry");
    let comments = wired.sim.state.comments_of("octo/hello", 3);
    assert_eq!(comments.len(), 1, "exactly one comment");
    wired.stack.teardown().await;
    Ok(())
}

/// A5 — crash after POST before complete: kill the connector between the
/// POST and the journal complete; on restart the lease reclaim re-executes,
/// the marker search adopts the existing comment (`adopted: true`), one
/// comment, outcome Success.
#[tokio::test(flavor = "multi_thread")]
async fn crash_after_post_adopts_marker() -> TestResult {
    let mut wired = wire(2_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    // a short-timeout comment step so the first attempt times out fast
    publish_comment_definition(&admin, "github-comment-crash", 5, 2).await?;
    wired.sim.state.gate_next_post();
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-crash",
        execution_id,
        "octo/hello",
        3,
        "the issue comment",
    )
    .await?;

    // wait for the POST to land at the sim (the comment is recorded), then
    // kill the connector while the response is parked — the crash between
    // the POST and the journal complete
    let mut attempt = 0;
    loop {
        attempt += 1;
        if !wired
            .sim
            .state
            .comment_posts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
        {
            break;
        }
        if attempt > 100 {
            return Err("the comment POST never reached the sim".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    wired.connector.kill().await;
    wired.sim.release();

    // restart the connector; attempt 1's 5s outcome wait times out, the
    // engine retries, the journal lease (2s) reclaims, the marker adopts
    let connector = ConnectorProc::spawn(
        &wired.stack,
        &wired.sim.base,
        &wired.connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        2_000,
    )
    .await?;
    wired.connector = connector;
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;
    let comments = wired.sim.state.comments_of("octo/hello", 3);
    assert_eq!(
        comments.len(),
        1,
        "the marker adoption prevented a duplicate"
    );
    let comment_step = &view["outcome"]["context"]["steps"]["comment"];
    assert_eq!(comment_step["status"], "success");
    assert_eq!(
        comment_step["output"]["adopted"], true,
        "the existing comment was adopted: {comment_step}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A6 — rate-limit/error mapping: 429 + short retry-after → one wait →
/// success; a persistent 403 → deterministic Error; a far x-ratelimit-reset
/// → Error naming the reset.
#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_and_error_mapping() -> TestResult {
    let wired = wire(45_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_comment_definition(&admin, "github-comment-ratelimit", 30, 2).await?;

    // 429 + retry-after: 1 → one wait → success
    wired
        .sim
        .state
        .script_next_post(github_sim::Scripted::Status(
            429,
            vec![("retry-after".to_string(), "1".to_string())],
        ));
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-ratelimit",
        execution_id,
        "octo/ratelimited",
        1,
        "the issue comment",
    )
    .await?;
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;
    assert_eq!(
        view["outcome"]["status"], "completed",
        "the short retry succeeded"
    );
    let posts = wired
        .sim
        .state
        .comment_posts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert_eq!(posts, 2, "the 429 then the retried POST");

    // a persistent 403 → deterministic Error, the step fails
    wired
        .sim
        .state
        .script_next_post(github_sim::Scripted::Status(403, vec![]));
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-ratelimit",
        execution_id,
        "octo/forbidden",
        1,
        "the issue comment",
    )
    .await?;
    let view = wait_status(&admin, &execution_id.to_string(), "failed").await?;
    assert_eq!(view["outcome"]["status"], "failed");
    let error = view["outcome"]["context"]["steps"]["comment"]["output"]["error"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(error.contains("403"), "the deterministic 403: {error}");

    // a 429 with a far x-ratelimit-reset → Error naming the reset
    let far_reset = (chrono::Utc::now() + chrono::Duration::hours(2))
        .timestamp()
        .to_string();
    wired
        .sim
        .state
        .script_next_post(github_sim::Scripted::Status(
            429,
            vec![
                ("x-ratelimit-remaining".to_string(), "0".to_string()),
                ("x-ratelimit-reset".to_string(), far_reset),
            ],
        ));
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-ratelimit",
        execution_id,
        "octo/exhausted",
        1,
        "the issue comment",
    )
    .await?;
    let view = wait_status(&admin, &execution_id.to_string(), "failed").await?;
    assert_eq!(view["outcome"]["status"], "failed");
    let error = view["outcome"]["context"]["steps"]["comment"]["output"]["error"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(error.contains("resets at"), "the reset is named: {error}");
    wired.stack.teardown().await;
    Ok(())
}

/// A7 — foreign denial: a publish on the action subject without a valid
/// proof is denied and audited, with no GitHub call; a foreign token on
/// another principal's execution's signal is 403, audited.
#[tokio::test(flavor = "multi_thread")]
async fn foreign_publisher_denied_and_audited() -> TestResult {
    let wired = wire(45_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_comment_definition(&admin, "github-comment-foreign", 30, 2).await?;
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-foreign",
        execution_id,
        "octo/hello",
        3,
        "the issue comment",
    )
    .await?;
    wait_status(&admin, &execution_id.to_string(), "completed").await?;

    // a foreign human token on the execution: 403 on signal (the execution
    // is owned by the admin who started it)
    let (mallory_token, mallory_id) = wired
        .stack
        .create_human("mallory", "mallory-password")
        .await?;
    let mallory = Api::new(&wired.workflows.base, &mallory_token);
    let (status, _) = mallory
        .post(
            &format!("/v0/executions/{execution_id}/signals"),
            &json!({ "topic": "x", "payload": {} }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "a foreign signal is refused"
    );
    let denials = wired
        .stack
        .audit_entries("workflows.executions.signal", mallory_id)
        .await?;
    assert!(
        denials.iter().any(|entry| entry["kind"] == "deny"),
        "the denial is audited"
    );

    // a no-proof publish on the action subject never reaches GitHub
    let before = wired
        .sim
        .state
        .comment_posts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    let subject = aioverload_events::command::connector_command_subject(
        "workflows",
        aioverload_events::subject::Version::V0,
        "action",
        "github",
        Uuid::now_v7().to_string(),
        "invoke",
    )?;
    let envelope = aioverload_events::events::EventEnvelope::new("mallory", json!({}));
    wired
        .stack
        .bus
        .jetstream()
        .publish(&subject, &envelope)
        .await?;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let after = wired
        .sim
        .state
        .comment_posts
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert_eq!(before, after, "a no-proof publish never reaches GitHub");
    wired.stack.teardown().await;
    Ok(())
}

/// A8 — secret scan: the PEM, the webhook secret, the JWT, the installation
/// token and the service token are absent from the DB, the retained
/// streams, the connector logs and the execution context; the sim confirms
/// it DID receive `Authorization: Bearer`.
#[tokio::test(flavor = "multi_thread")]
async fn no_secrets_anywhere() -> TestResult {
    let wired = wire(45_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_comment_definition(&admin, "github-comment-secrets", 30, 2).await?;
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-secrets",
        execution_id,
        "octo/hello",
        3,
        "the issue comment",
    )
    .await?;
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;

    // the sim DID receive the installation token as a bearer
    let auth = wired
        .sim
        .state
        .received_auth
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert!(
        auth.iter().any(|h| h.starts_with("Bearer ghs_sim_")),
        "the sim received the installation token"
    );
    let jwt = auth
        .iter()
        .find(|h| h.starts_with("Bearer eyJ"))
        .cloned()
        .unwrap_or_default();
    let installation_token = auth
        .iter()
        .find(|h| h.starts_with("Bearer ghs_sim_"))
        .cloned()
        .unwrap_or_default();

    // the secrets to hunt: the PEM body, the webhook secret, the JWT, the
    // installation token, the service token
    let pem_marker = "BEGIN PRIVATE KEY";
    let service_token = &wired.connector_token;
    let secrets: Vec<(&str, String)> = vec![
        ("pem", pem_marker.to_string()),
        ("webhook-secret", WEBHOOK_SECRET.to_string()),
        ("jwt", jwt.trim_start_matches("Bearer ").to_string()),
        (
            "installation-token",
            installation_token.trim_start_matches("Bearer ").to_string(),
        ),
        ("service-token", service_token.clone()),
    ];

    // the DB: every table's text cast, across both databases (the table
    // names are a fixed, known set — no dynamic SQL)
    let mut db_dump = String::new();
    for (query, connectors_db) in [
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM webhook_deliveries) t",
            true,
        ),
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM connector_command_journal) t",
            true,
        ),
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM executions) t",
            false,
        ),
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM definitions) t",
            false,
        ),
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM approval_tasks) t",
            false,
        ),
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM command_journal) t",
            false,
        ),
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM double_runs) t",
            false,
        ),
        (
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM double_journal) t",
            false,
        ),
    ] {
        let pool = if connectors_db {
            &wired.stack.connectors_pool
        } else {
            &wired.stack.pool
        };
        let rows: Vec<(String,)> = sqlx::query_as(query).fetch_all(pool).await?;
        for (row,) in rows {
            db_dump.push_str(&row);
        }
    }
    // the connector logs and the execution context
    let logs = wired.connector.logs();
    let context = serde_json::to_string(&view["outcome"]["context"])?;

    for (name, secret) in &secrets {
        if secret.is_empty() {
            continue;
        }
        assert!(
            !db_dump.contains(secret.as_str()),
            "the {name} leaked into the DB"
        );
        assert!(
            !logs.contains(secret.as_str()),
            "the {name} leaked into the logs"
        );
        assert!(
            !context.contains(secret.as_str()),
            "the {name} leaked into the execution context"
        );
    }
    wired.stack.teardown().await;
    Ok(())
}

/// A10 — token lifecycle: a short sim TTL forces a re-mint per call; the
/// sim verified the JWT signature and the iss/exp/iat claims.
#[tokio::test(flavor = "multi_thread")]
async fn installation_token_renews() -> TestResult {
    let wired = wire(45_000).await?;
    // a TTL inside the 5-minute re-mint margin: every call re-mints
    *wired
        .sim
        .state
        .token_ttl
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = std::time::Duration::from_secs(60);
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_comment_definition(&admin, "github-comment-token", 30, 2).await?;
    for (repository, issue) in [("octo/a", 1), ("octo/b", 2)] {
        let execution_id = Uuid::now_v7();
        start_comment_execution(
            &admin,
            "github-comment-token",
            execution_id,
            repository,
            issue,
            "the issue comment",
        )
        .await?;
        wait_status(&admin, &execution_id.to_string(), "completed").await?;
    }
    let mints = wired
        .sim
        .state
        .token_mints
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    assert!(mints >= 2, "the token was re-minted across calls: {mints}");
    let failures = wired
        .sim
        .state
        .jwt_failures
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert!(
        failures.is_empty(),
        "the JWT verified with the right claims: {failures:?}"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A11 — body bound: an oversized body → the comment is ≤ 65,536 chars
/// including the truncation note and the marker. The 70,000-char input
/// drives the handler's defensive bound directly, so the truncation
/// genuinely fires.
#[tokio::test(flavor = "multi_thread")]
async fn body_truncation_keeps_marker() -> TestResult {
    let wired = wire(45_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_comment_definition(&admin, "github-comment-bound", 30, 2).await?;
    let long_body = "x".repeat(70_000);
    let execution_id = Uuid::now_v7();
    start_comment_execution(
        &admin,
        "github-comment-bound",
        execution_id,
        "octo/hello",
        3,
        &long_body,
    )
    .await?;
    wait_status(&admin, &execution_id.to_string(), "completed").await?;
    let comments = wired.sim.state.comments_of("octo/hello", 3);
    assert_eq!(comments.len(), 1);
    let body = &comments[0].body;
    assert!(
        body.chars().count() <= 65_536,
        "the comment is within the bound: {} chars",
        body.chars().count()
    );
    let seid = aioverload_workflows::ids::step_execution_id(&execution_id.to_string(), "comment");
    assert!(
        body.contains(&format!("<!-- aioverload:effect:{seid} -->")),
        "the marker survives"
    );
    assert!(
        body.contains("(truncated by the github connector)"),
        "the truncation note is visible"
    );
    wired.stack.teardown().await;
    Ok(())
}
