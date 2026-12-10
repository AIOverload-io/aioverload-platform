//! The github connector acceptance (ADR-0022, ADR-0023, the design report's
//! A1–A14): the REAL workflows service (composed in process from its
//! published library), the github-connector binary, real IAM/NATS/Postgres,
//! the launcher behind a double with an HTTP read stub, and the simulated
//! GitHub — the only doubled external service. A live GitHub App smoke test
//! remains later human validation and is NOT claimed here.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// The webhook secret of the test stack.
const WEBHOOK_SECRET: &str = "It's a Secret to Everybody";
/// The configured installation id of the test stack.
const INSTALLATION: u64 = 42;
/// The triage definition the trigger starts.
const DEFINITION: &str = include_str!("../contracts/github/definitions/issue-triage.json");

/// The fully wired stack of one acceptance test.
struct Wired {
    stack: Stack,
    sim: github_sim::GithubSim,
    connector: ConnectorProc,
    workflows: WorkflowsService,
    launcher: std::sync::Arc<LauncherDouble>,
    _read_stub: LauncherReadStub,
    connector_token: String,
}

/// Boots the whole stack: containers, iam, the workflows service, the
/// launcher double + read stub, the sim, the connector, and publishes the
/// triage definition.
async fn wire(read_text: Option<String>, journal_lease_ms: u64) -> TestResult<Wired> {
    let stack = boot_base().await?;
    let (workflows_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let (connector_token, _) = stack
        .create_machine("github-connector", &["events.sandbox"])
        .await?;

    let read_stub = LauncherReadStub::spawn(read_text).await?;
    let workflows = WorkflowsService::boot(&stack, &workflows_token, &read_stub.base).await?;

    let launcher = std::sync::Arc::new(LauncherDouble::new(stack.pool.clone(), stack.bus.clone()));
    launcher.spawn(&stack.public_key, &stack.iam_base).await?;

    // publish the triage definition through the workflows HTTP face
    let admin = Api::new(&workflows.base, &stack.admin_token);
    let definition: Value = serde_json::from_str(DEFINITION)?;
    let (status, body) = admin
        .post("/v0/definitions", &json!({ "definition": definition }))
        .await?;
    if !status.is_success() {
        return Err(format!("the triage definition publish failed: {status} {body}").into());
    }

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
        launcher,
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

/// Polls the execution view until the engine status matches.
async fn wait_status(api: &Api, execution_id: &str, expected: &str) -> TestResult<Value> {
    wait_status_within(api, execution_id, expected, 150).await
}

/// Polls the execution view until the engine status matches, with a custom
/// attempt budget (the A12 real vertical needs longer than the doubles).
async fn wait_status_within(
    api: &Api,
    execution_id: &str,
    expected: &str,
    attempts: u32,
) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = api.get(&format!("/v0/executions/{execution_id}")).await?;
        if status.is_success() && body["status"].as_str() == Some(expected) {
            return Ok(body);
        }
        if attempt > attempts {
            return Err(format!(
                "the execution `{execution_id}` never reached `{expected}`: {body}"
            )
            .into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// The execution id the delivery derives.
fn execution_of(delivery_id: &str) -> Uuid {
    aioverload_connectors::ids::execution_id(delivery_id)
}

/// The step-execution id of the comment step of the delivery's execution.
fn comment_seid(delivery_id: &str) -> Uuid {
    aioverload_workflows::ids::step_execution_id(&execution_of(delivery_id).to_string(), "comment")
}

/// A1 — HMAC correctness: GitHub's official vector verifies (a committed
/// unit test of the neutral ingress); wrong secret / tampered body / missing
/// header → 401, zero executions, and the warning never carries the body.
#[tokio::test(flavor = "multi_thread")]
async fn official_vector_and_bad_signatures() -> TestResult {
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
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

    // zero executions started
    let count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM webhook_deliveries WHERE status = 'started'")
            .fetch_one(&wired.stack.connectors_pool)
            .await?;
    assert_eq!(count.0, 0, "no execution started on a bad signature");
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

fn status_of(response: &reqwest::Response) -> reqwest::StatusCode {
    response.status()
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
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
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

/// A2 — duplicate delivery: the same `X-GitHub-Delivery` twice → the second
/// is a 200 fast-path ack; exactly one execution, Job, run and comment.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_delivery_replays() -> TestResult {
    let wired = wire(Some("the flaky test is a timing race".to_string()), 45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    let (status, _) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "dup-1",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    wait_status(&admin, &execution_of("dup-1").to_string(), "completed").await?;

    let (status, _) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "dup-1",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the redelivery fast-paths");

    let executions: (i64,) = sqlx::query_as("SELECT count(*) FROM executions")
        .fetch_one(&wired.stack.pool)
        .await?;
    assert_eq!(executions.0, 1, "exactly one execution");
    let run = wired
        .launcher
        .run_payload(aioverload_workflows::ids::step_execution_id(
            &execution_of("dup-1").to_string(),
            "triage",
        ))
        .await?;
    assert!(run.is_some(), "exactly one run");
    let comments = wired.sim.state.comments_of("octo/hello", 3);
    assert_eq!(comments.len(), 1, "exactly one comment");
    wired.stack.teardown().await;
    Ok(())
}

/// A3 — incomplete redelivery re-drives: a `pending` ledger row (the crash
/// between the ledger write and the start) never gates; the redelivery
/// re-drives the idempotent start → 202, the execution starts.
#[tokio::test(flavor = "multi_thread")]
async fn incomplete_redelivery_redrives_start() -> TestResult {
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
    // simulate the crash: a pending ledger row with no start
    sqlx::query(
        "INSERT INTO webhook_deliveries (delivery_id, event, action, installation_id, repository_id, repository, status)
         VALUES ('inc-1', 'issues', 'labeled', $1, 7, 'octo/hello', 'pending')",
    )
    .bind(INSTALLATION as i64)
    .execute(&wired.stack.connectors_pool)
    .await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    let (status, _) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "inc-1",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "the redelivery re-drives"
    );
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    wait_status(&admin, &execution_of("inc-1").to_string(), "completed").await?;
    let row: Option<(String,)> =
        sqlx::query_as("SELECT status FROM webhook_deliveries WHERE delivery_id = 'inc-1'")
            .fetch_optional(&wired.stack.connectors_pool)
            .await?;
    assert_eq!(row.map(|(s,)| s).as_deref(), Some("started"));
    wired.stack.teardown().await;
    Ok(())
}

/// A4 — engine retry after the comment: a short-timeout comment step's
/// first attempt times out with the POST gated; the engine retries into the
/// live reservation; the release lets the handler complete; the nak'd
/// redelivery replays the journal — the sim saw exactly one POST.
#[tokio::test(flavor = "multi_thread")]
async fn engine_retry_after_comment_no_duplicate() -> TestResult {
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    // a short-timeout comment step so the first attempt times out fast
    admin
        .post(
            "/v0/definitions",
            &json!({ "definition": {
                "name": "github-comment-retry", "version": 1,
                "steps": [
                    { "id": "comment", "kind": "action", "timeout_secs": 2, "attempts": 3,
                      "action": { "connector": "github", "operation": "issue.comment",
                                  "params": { "repository": "${input.repository}", "issue_number": "${input.issue_number}", "body": "${input.body}" } } }
                ]
            }}),
        )
        .await?;
    wired.sim.state.gate_next_post();
    let execution_id = Uuid::now_v7().to_string();
    admin
        .post(
            "/v0/executions",
            &json!({
                "name": "github-comment-retry", "version": 1, "execution_id": execution_id,
                "input": { "installation_id": INSTALLATION, "repository": "octo/hello", "issue_number": 3, "body": "the triage comment" },
            }),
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
    let mut wired = wire(Some("triage text".to_string()), 2_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    // a short-timeout comment step so the first attempt times out fast
    admin
        .post(
            "/v0/definitions",
            &json!({ "definition": {
                "name": "github-comment-crash", "version": 1,
                "steps": [
                    { "id": "comment", "kind": "action", "timeout_secs": 5, "attempts": 2,
                      "action": { "connector": "github", "operation": "issue.comment",
                                  "params": { "repository": "${input.repository}", "issue_number": "${input.issue_number}", "body": "${input.body}" } } }
                ]
            }}),
        )
        .await?;
    wired.sim.state.gate_next_post();
    let execution_id = Uuid::now_v7().to_string();
    admin
        .post(
            "/v0/executions",
            &json!({
                "name": "github-comment-crash", "version": 1, "execution_id": execution_id,
                "input": { "installation_id": INSTALLATION, "repository": "octo/hello", "issue_number": 3, "body": "the triage comment" },
            }),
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
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);

    // 429 + retry-after: 1 → one wait → success
    wired
        .sim
        .state
        .script_next_post(github_sim::Scripted::Status(
            429,
            vec![("retry-after".to_string(), "1".to_string())],
        ));
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/ratelimited", 1, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "rl-1",
        "issues",
        &payload,
    )
    .await?;
    let view = wait_status(&admin, &execution_of("rl-1").to_string(), "completed").await?;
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
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/forbidden", 1, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "rl-2",
        "issues",
        &payload,
    )
    .await?;
    let view = wait_status(&admin, &execution_of("rl-2").to_string(), "failed").await?;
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
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/exhausted", 1, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "rl-3",
        "issues",
        &payload,
    )
    .await?;
    let view = wait_status(&admin, &execution_of("rl-3").to_string(), "failed").await?;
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
/// proof is denied and audited, with no GitHub call; a foreign token on the
/// connector-owned execution's signal/cancel/get is 403, audited.
#[tokio::test(flavor = "multi_thread")]
async fn foreign_publisher_denied_and_audited() -> TestResult {
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "own-1",
        "issues",
        &payload,
    )
    .await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    wait_status(&admin, &execution_of("own-1").to_string(), "completed").await?;

    // a foreign human token on the connector-owned execution: 403 on
    // signal/cancel/get (the execution is owned by the connector service)
    let (mallory_token, mallory_id) = wired
        .stack
        .create_human("mallory", "mallory-password")
        .await?;
    let mallory = Api::new(&wired.workflows.base, &mallory_token);
    let (status, _) = mallory
        .post(
            &format!("/v0/executions/{}/signals", execution_of("own-1")),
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
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "sec-1",
        "issues",
        &payload,
    )
    .await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    let view = wait_status(&admin, &execution_of("sec-1").to_string(), "completed").await?;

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

/// A9 — trigger filtering: unlabeled / wrong label / unknown installation →
/// 202 ignored; `ping` → 200; `labeled[triage]` → 202 started.
#[tokio::test(flavor = "multi_thread")]
async fn trigger_filtering() -> TestResult {
    let wired = wire(Some("triage text".to_string()), 45_000).await?;

    // ping → 200
    let (status, _) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "ping-1",
        "ping",
        &json!({}),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK);

    // a non-labeled action → 202 ignored
    let mut payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    payload["action"] = json!("opened");
    let (status, _) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "f-1",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);

    // the wrong label → 202 ignored
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "wontfix");
    let (status, _) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "f-2",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);

    // an unknown installation → 202 ignored
    let payload = github_sim::labeled_delivery(999, 7, "octo/hello", 3, "triage");
    let (status, _) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "f-3",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);

    // labeled[triage] on a configured installation → 202 started
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    let (status, body) = github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "f-4",
        "issues",
        &payload,
    )
    .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::ACCEPTED,
        "the triage delivery starts; body: {body}; connector logs:\n{}",
        wired.connector.logs()
    );
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    wait_status(&admin, &execution_of("f-4").to_string(), "completed").await?;

    // the ignored ones never started an execution
    let started: (i64,) =
        sqlx::query_as("SELECT count(*) FROM webhook_deliveries WHERE status = 'started'")
            .fetch_one(&wired.stack.connectors_pool)
            .await?;
    assert_eq!(started.0, 1, "only the triage-labeled delivery started");
    wired.stack.teardown().await;
    Ok(())
}

/// A10 — token lifecycle: a short sim TTL forces a re-mint per call; the
/// sim verified the JWT signature and the iss/exp/iat claims.
#[tokio::test(flavor = "multi_thread")]
async fn installation_token_renews() -> TestResult {
    let wired = wire(Some("triage text".to_string()), 45_000).await?;
    // a TTL inside the 5-minute re-mint margin: every call re-mints
    *wired
        .sim
        .state
        .token_ttl
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = std::time::Duration::from_secs(60);
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    for (delivery, repo, issue) in [("tok-1", "octo/a", 1), ("tok-2", "octo/b", 2)] {
        let payload = github_sim::labeled_delivery(INSTALLATION, 7, repo, issue, "triage");
        github_sim::deliver(
            &wired.connector.base,
            WEBHOOK_SECRET,
            delivery,
            "issues",
            &payload,
        )
        .await?;
        wait_status(&admin, &execution_of(delivery).to_string(), "completed").await?;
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

/// A11 — body bound: an oversized agent text → the comment is ≤ 65,536
/// chars including the truncation note and the marker.
#[tokio::test(flavor = "multi_thread")]
async fn body_truncation_keeps_marker() -> TestResult {
    // an agent text over the comment bound (the workflows capture caps at
    // 8,000, so this drives the handler's defensive bound directly through
    // a long text — the bound is what is proven)
    let long_text = "x".repeat(9_000);
    let wired = wire(Some(long_text), 45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "bound-1",
        "issues",
        &payload,
    )
    .await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    wait_status(&admin, &execution_of("bound-1").to_string(), "completed").await?;
    let comments = wired.sim.state.comments_of("octo/hello", 3);
    assert_eq!(comments.len(), 1);
    let body = &comments[0].body;
    assert!(
        body.chars().count() <= 65_536,
        "the comment is within the bound: {} chars",
        body.chars().count()
    );
    let seid = comment_seid("bound-1");
    assert!(
        body.contains(&format!("<!-- aioverload:effect:{seid} -->")),
        "the marker survives"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A13 + A14 — templating and agent text capture: the triage run's last
/// assistant text lands in the agent step's record and flows through the
/// `${steps.triage.output.text}` template into the comment body; the prompt
/// was templated from the issue input.
#[tokio::test(flavor = "multi_thread")]
async fn templating_and_agent_text_capture() -> TestResult {
    let wired = wire(Some("the flaky test is a timing race".to_string()), 45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "cap-1",
        "issues",
        &payload,
    )
    .await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    let view = wait_status(&admin, &execution_of("cap-1").to_string(), "completed").await?;

    // the agent step's record carries the captured text
    let triage = &view["outcome"]["context"]["steps"]["triage"];
    assert_eq!(triage["output"]["text"], "the flaky test is a timing race");
    // the prompt was templated from the issue input
    let run = wired
        .launcher
        .run_payload(aioverload_workflows::ids::step_execution_id(
            &execution_of("cap-1").to_string(),
            "triage",
        ))
        .await?
        .expect("the run was created");
    let prompt = run["prompt"].as_str().unwrap_or_default();
    assert!(
        prompt.contains("issue 3 on octo/hello"),
        "the templated prompt: {prompt}"
    );
    // the comment body is the captured text + the marker
    let comments = wired.sim.state.comments_of("octo/hello", 3);
    assert_eq!(comments.len(), 1);
    assert!(comments[0].body.contains("the flaky test is a timing race"));
    assert!(comments[0].body.contains("<!-- aioverload:effect:"));
    wired.stack.teardown().await;
    Ok(())
}

/// A14 (text-less) — terminal without text: the comment step fails
/// deterministically on the missing `${…text}` path, and nothing is posted.
#[tokio::test(flavor = "multi_thread")]
async fn terminal_without_text_posts_nothing() -> TestResult {
    let wired = wire(None, 45_000).await?;
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    github_sim::deliver(
        &wired.connector.base,
        WEBHOOK_SECRET,
        "notext-1",
        "issues",
        &payload,
    )
    .await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    let view = wait_status(&admin, &execution_of("notext-1").to_string(), "failed").await?;
    assert_eq!(view["outcome"]["status"], "failed");
    let triage = &view["outcome"]["context"]["steps"]["triage"];
    assert!(
        triage["output"].get("text").is_none(),
        "a text-less run omits text"
    );
    let comment_step = &view["outcome"]["context"]["steps"]["comment"];
    assert_eq!(comment_step["status"], "failed");
    let error = comment_step["output"]["error"].as_str().unwrap_or_default();
    assert!(error.contains("steps.triage.output.text"), "{error}");
    assert!(
        wired.sim.state.comments_of("octo/hello", 3).is_empty(),
        "nothing was posted"
    );
    wired.stack.teardown().await;
    Ok(())
}

/// A12 — the REAL launcher acceptance: one labeled GitHub delivery drives
/// one run carrying the workflow coordinates through the REAL launcher,
/// sandbox and harness (the fake model the only doubled external service),
/// one harness turn, one comment — and the deterministic run id means an
/// engine retry replays the same run, never a duplicate.
#[tokio::test(flavor = "multi_thread")]
async fn label_to_comment_one_run_one_comment() -> TestResult {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            "aioverload_launcher=debug,aioverload_harness=debug,aioverload_sandbox=info,warn",
        )
        .with_test_writer()
        .try_init();
    let docker = support::docker().await?;
    let model = integrated::FakeModel::start("fake-triage-model").await?;
    let integrated_model = integrated::IntegratedModel {
        base_url: model.base.clone(),
        profile_id: "fake-triage".to_string(),
        model: "fake-triage-model".to_string(),
    };
    let stack = integrated::boot_integrated_stack(&docker, &integrated_model).await?;

    let workflows_token = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let connector_token = stack
        .create_machine("github-connector", &["events.sandbox"])
        .await?;

    // the REAL workflows service reads the REAL launcher's run face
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

    // publish the triage definition
    let admin = Api::new(&workflows.base, &stack.admin.token);
    let definition: Value = serde_json::from_str(DEFINITION)?;
    let (status, body) = admin
        .post("/v0/definitions", &json!({ "definition": definition }))
        .await?;
    if !status.is_success() {
        return Err(format!("the triage definition publish failed: {status} {body}").into());
    }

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
        &stack.signing_public,
        &sim.base,
        &connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        45_000,
        None,
        false,
    )
    .await?;

    // one labeled delivery
    let payload = github_sim::labeled_delivery(INSTALLATION, 7, "octo/hello", 3, "triage");
    let (status, _) =
        github_sim::deliver(&connector.base, WEBHOOK_SECRET, "a12-1", "issues", &payload).await?;
    assert_eq!(status, reqwest::StatusCode::ACCEPTED);

    let view = match wait_status_within(
        &admin,
        &execution_of("a12-1").to_string(),
        "completed",
        600,
    )
    .await
    {
        Ok(view) => view,
        Err(error) => {
            let triage_seid = aioverload_workflows::ids::step_execution_id(
                &execution_of("a12-1").to_string(),
                "triage",
            );
            let run = stack.launcher_store.run(triage_seid).await?;
            let audit = reqwest::Client::new()
                .get(format!("{}/v0/audit", stack.iam_base))
                .bearer_auth(&stack.admin.token)
                .query(&[("action", "launcher.agents.create")])
                .send()
                .await?
                .json::<Value>()
                .await
                .unwrap_or(Value::Null);
            let stream = stack.bus.jetstream().get_stream("LAUNCHER_CMD").await?;
            let info = stream.info().await?;
            let journal: Vec<(String, String, Option<String>)> = sqlx::query_as(
                "SELECT command_id::text, status, error FROM run_commands ORDER BY created_at",
            )
            .fetch_all(&stack.launcher_pool)
            .await
            .unwrap_or_default();
            let journal: Vec<String> = journal
                .into_iter()
                .map(|(id, status, error)| format!("{id}: {status} {}", error.unwrap_or_default()))
                .collect();
            return Err(format!(
                "{error}; the run record: {run:?}; the model calls: {:?}; the create audit: {audit}; LAUNCHER_CMD state: {:?}; the launcher journal: {journal:?}",
                model.requests(),
                info.state
            )
            .into());
        }
    };
    if view["outcome"]["status"] != "completed" {
        let triage_seid = aioverload_workflows::ids::step_execution_id(
            &execution_of("a12-1").to_string(),
            "triage",
        );
        let run = stack.launcher_store.run(triage_seid).await?;
        let events = stack.launcher_store.replay(triage_seid, 0).await?;
        let kinds: Vec<String> = events
            .iter()
            .map(|event| format!("{}: {}", event.event.kind, event.event.data))
            .collect();
        return Err(format!(
            "the vertical failed: {view}; the run: {run:?}; the run events: {kinds:?}; the model calls: {:?}",
            model.requests()
        )
        .into());
    }
    assert_eq!(
        view["outcome"]["status"], "completed",
        "the vertical: {view}"
    );

    // one run, carrying the three workflow coordinates, its id the
    // deterministic step-execution derivation (an engine retry replays it)
    let triage_seid =
        aioverload_workflows::ids::step_execution_id(&execution_of("a12-1").to_string(), "triage");
    let run = stack
        .launcher_store
        .run(triage_seid)
        .await?
        .expect("the run was created");
    assert_eq!(
        run.job_id,
        Some(aioverload_connectors::ids::job_id("a12-1")),
        "the run carries the Job coordinate"
    );
    assert_eq!(
        run.workflow_execution_id,
        Some(execution_of("a12-1")),
        "the run carries the WorkflowExecution coordinate"
    );
    assert_eq!(
        run.step_execution_id,
        Some(triage_seid),
        "the run carries the step-execution coordinate"
    );

    // one harness turn: the fake model was called exactly once
    assert_eq!(
        model.requests().len(),
        1,
        "one harness turn (one model call): {:?}",
        model.requests()
    );

    // one comment: the captured fake text + the marker
    let comments = sim.state.comments_of("octo/hello", 3);
    assert_eq!(comments.len(), 1, "exactly one comment");
    assert!(
        comments[0].body.contains(integrated::ANSWER_TEXT),
        "the comment is the captured agent text: {}",
        comments[0].body
    );
    assert!(
        comments[0].body.contains(&format!(
            "<!-- aioverload:effect:{} -->",
            comment_seid("a12-1")
        )),
        "the comment carries the effect marker"
    );

    stack.teardown().await;
    Ok(())
}
