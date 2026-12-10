//! The ADR-0026 round-4 acceptance: the connector's two factory actions —
//! `github.repo.snapshot` and `github.pull_request.publish` — against the
//! REAL workflows service, real Postgres/NATS/SeaweedFS containers and the
//! simulated GitHub (extended with the Git Data and tarball/codeload
//! endpoints). The only doubled external service is the vendor API; the
//! object store is the platform's real default backend. A live GitHub App
//! smoke test remains later human validation and is NOT claimed here.
//!
//! What is proven, deterministically (the sim's gates, never sleeps):
//!
//! - **snapshot**: the happy path (catalog resolution, base-SHA pinning,
//!   redirect without token leak, sanitized repackaging, content-addressed
//!   idempotent store), the unknown-key and over-cap refusals, and the
//!   crash mid-download healed by the lease reclaim.
//! - **publish**: the happy path (the six calls, the deterministic branch,
//!   the marker), the validation rules at the boundary, the crash between
//!   every GitHub effect and the journal (ref create, PR create before and
//!   after the effect) healed by adoption — never a second PR, never a
//!   force-push over a human change — the engine retry, the divergent base,
//!   the empty change-set, and the secret hygiene of the whole hand-off.

mod support;

use aioverload_shared::object_store::ObjectStoreExt;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// The webhook secret of the test stack.
const WEBHOOK_SECRET: &str = "It's a Secret to Everybody";
/// The configured installation id of the test stack.
const INSTALLATION: u64 = 42;
/// The catalog key of the test repository.
const CATALOG_KEY: &str = "platform";
/// The test repository the catalog entry resolves to.
const REPOSITORY: &str = "octo/platform";
/// The S3 secret of the test stack (hunted by the hygiene proof).
const S3_SECRET: &str = "test-s3-secret";

/// The fully wired stack of one factory test.
struct FactoryWired {
    stack: Stack,
    sim: github_sim::GithubSim,
    connector: ConnectorProc,
    workflows: WorkflowsService,
    objects: TestObjects,
    connector_token: String,
    _read_stub: LauncherReadStub,
}

impl FactoryWired {
    /// Tears the stack down (containers).
    async fn teardown(self) {
        self.objects.container.remove(&self.stack.docker).await;
        self.stack.teardown().await;
    }
}

/// Boots the whole stack: containers (Postgres, NATS, SeaweedFS), iam, the
/// workflows service, the sim with the seeded repository, and the connector
/// wired to the object store and the catalog.
async fn wire_factory(journal_lease_ms: u64) -> TestResult<FactoryWired> {
    let stack = boot_base().await?;
    // the random tail of a v7 UUID (the prefix is timestamp-derived and
    // would collide across tests in the same window)
    let suffix = Uuid::now_v7().simple().to_string();
    let suffix = &suffix[suffix.len() - 12..];
    let objects = boot_test_objects(&stack.docker, suffix).await?;
    let (workflows_token, _) = stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let (connector_token, _) = stack
        .create_machine("github-connector", &["events.sandbox"])
        .await?;
    let read_stub = LauncherReadStub::spawn(None).await?;
    let workflows = WorkflowsService::boot(&stack, &workflows_token, &read_stub.base).await?;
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
        journal_lease_ms,
        Some((&objects.endpoint, &objects.bucket)),
        false,
    )
    .await?;
    Ok(FactoryWired {
        stack,
        sim,
        connector,
        workflows,
        objects,
        connector_token,
        _read_stub: read_stub,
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

/// Publishes a one-step action definition.
async fn publish_action(
    admin: &Api,
    name: &str,
    operation: &str,
    timeout_secs: u64,
    attempts: u32,
    params: Value,
) -> TestResult<()> {
    let (status, body) = admin
        .post(
            "/v0/definitions",
            &json!({ "definition": {
                "name": name, "version": 1,
                "steps": [
                    { "id": "step", "kind": "action", "timeout_secs": timeout_secs, "attempts": attempts,
                      "action": { "connector": "github", "operation": operation,
                                  "params": params } }
                ]
            }}),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the definition publish failed: {status} {body}").into());
    }
    Ok(())
}

/// The snapshot step's params.
fn snapshot_params() -> Value {
    json!({ "repository": "${input.repository}" })
}

/// The publish step's params.
fn publish_params() -> Value {
    json!({
        "repository": "${input.repository}",
        "base_sha": "${input.base_sha}",
        "change_set_key": "${input.change_set_key}",
        "title": "${input.title}",
        "body": "${input.body}",
    })
}

/// Starts an execution and waits for its terminal status.
async fn run_execution(
    admin: &Api,
    name: &str,
    execution_id: Uuid,
    input: Value,
    want: &str,
) -> TestResult<Value> {
    let (status, body) = admin
        .post(
            "/v0/executions",
            &json!({ "name": name, "version": 1, "execution_id": execution_id, "input": input }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the execution start failed: {status} {body}").into());
    }
    wait_status(admin, &execution_id.to_string(), want).await
}

/// Polls the execution view until the engine status matches.
async fn wait_status(admin: &Api, execution_id: &str, expected: &str) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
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

/// The step-execution id of the one step of an execution.
fn step_seid(execution_id: Uuid) -> Uuid {
    aioverload_workflows::ids::step_execution_id(&execution_id.to_string(), "step")
}

/// The step's record in the execution view.
fn step_record(view: &Value) -> &Value {
    &view["outcome"]["context"]["steps"]["step"]
}

/// The snapshot input of an execution.
fn snapshot_input() -> Value {
    json!({ "repository": CATALOG_KEY })
}

/// The publish input of an execution.
fn publish_input(base_sha: &str, change_set_key: &str) -> Value {
    json!({
        "repository": CATALOG_KEY,
        "base_sha": base_sha,
        "change_set_key": change_set_key,
        "title": "Implement the story",
        "body": "The agent's implementation.",
    })
}

/// Uploads a change-set artifact under the launcher's artifacts prefix.
async fn upload_change_set(
    objects: &TestObjects,
    files: &[(&str, &str)],
    deletions: &[&str],
) -> TestResult<String> {
    use base64::Engine;
    let engine = base64::engine::general_purpose::STANDARD;
    let change_set = aioverload_events::action::ChangeSet {
        files: files
            .iter()
            .map(|(path, content)| aioverload_events::action::ChangeSetFile {
                path: path.to_string(),
                content_base64: engine.encode(content.as_bytes()),
            })
            .collect(),
        deletions: deletions.iter().map(|path| path.to_string()).collect(),
    };
    let key = format!(
        "launcher/runs/{}/change-set-{}.json",
        Uuid::now_v7(),
        Uuid::now_v7()
    );
    let body = serde_json::to_vec(&change_set)?;
    objects
        .client
        .put(
            &aioverload_shared::object_store::path::Path::from(key.as_str()),
            aioverload_shared::object_store::PutPayload::from(body),
        )
        .await?;
    Ok(key)
}

/// Lists the object-store keys under one prefix.
async fn keys_under(objects: &TestObjects, prefix: &str) -> TestResult<Vec<String>> {
    use futures::StreamExt;
    let mut keys = Vec::new();
    let mut list = objects
        .client
        .list(Some(&aioverload_shared::object_store::path::Path::from(
            prefix,
        )));
    while let Some(entry) = list.next().await {
        keys.push(entry?.location.to_string());
    }
    Ok(keys)
}

/// Downloads one object.
async fn download(objects: &TestObjects, key: &str) -> TestResult<Vec<u8>> {
    let bytes = objects
        .client
        .get(&aioverload_shared::object_store::path::Path::from(key))
        .await?
        .bytes()
        .await?;
    Ok(bytes.to_vec())
}

/// The files of a repackaged snapshot archive, as (path, content) pairs.
fn archive_files(bytes: &[u8]) -> TestResult<Vec<(String, String)>> {
    let decoder = flate2::read::GzDecoder::new(bytes);
    let mut tar = tar::Archive::new(decoder);
    let mut files = Vec::new();
    for entry in tar.entries()? {
        let mut entry = entry?;
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let path = entry.path()?.to_string_lossy().to_string();
        let mut content = String::new();
        std::io::Read::read_to_string(&mut entry, &mut content)?;
        files.push((path, content));
    }
    Ok(files)
}

/// Waits until the sim recorded one pull-request create attempt.
async fn wait_pr_create_attempt(sim: &github_sim::GithubSim) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        if !sim
            .state
            .pr_create_attempts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
        {
            return Ok(());
        }
        if attempt > 150 {
            return Err("the pull-request create never reached the sim".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Waits until the sim recorded one tarball request.
async fn wait_tarball_request(sim: &github_sim::GithubSim) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        if !sim
            .state
            .tarball_requests
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
        {
            return Ok(());
        }
        if attempt > 150 {
            return Err("the tarball request never reached the sim".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// The snapshot happy path: catalog resolution, base-SHA pinning, the
/// redirect without a token leak, the sanitized canonical repackaging, and
/// the content-addressed idempotent store.
#[tokio::test(flavor = "multi_thread")]
async fn snapshot_happy_path() -> TestResult {
    let wired = wire_factory(45_000).await?;
    let base_sha = wired.sim.state.seed_repo(
        REPOSITORY,
        "main",
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/lib.rs", "pub fn lib() {}\n"),
            ("README.md", "# platform\n"),
        ],
    );
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-snapshot",
        "github.repo.snapshot",
        60,
        2,
        snapshot_params(),
    )
    .await?;
    let execution_id = Uuid::now_v7();
    let view = run_execution(
        &admin,
        "factory-snapshot",
        execution_id,
        snapshot_input(),
        "completed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "success", "the snapshot step: {step}");
    let output = &step["output"];
    assert_eq!(output["base_sha"], base_sha, "the pinned base SHA");
    let sha256 = output["snapshot_sha256"].as_str().expect("the sha256");
    let key = output["snapshot_key"].as_str().expect("the key");
    assert_eq!(
        key,
        format!("connectors/github/snapshots/{sha256}.tar.gz"),
        "the content-addressed key"
    );
    // the stored object hashes to the output sha256 and extracts to the
    // seeded files, prefix-stripped
    let bytes = download(&wired.objects, key).await?;
    let digest = {
        use sha2::Digest;
        let digest = sha2::Sha256::digest(&bytes);
        let mut hex = String::new();
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    };
    assert_eq!(digest, sha256, "the stored bytes hash to the output sha256");
    assert_eq!(
        output["size_bytes"].as_u64().expect("the size"),
        bytes.len() as u64
    );
    let files = archive_files(&bytes)?;
    assert_eq!(
        files,
        vec![
            ("README.md".to_string(), "# platform\n".to_string()),
            ("src/lib.rs".to_string(), "pub fn lib() {}\n".to_string()),
            ("src/main.rs".to_string(), "fn main() {}\n".to_string()),
        ],
        "the repackaged archive carries the seeded files, prefix-stripped"
    );
    // the token never crossed to the codeload leg
    assert!(
        wired
            .sim
            .state
            .codeload_auth
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty(),
        "the installation token never reached the redirect target"
    );
    // exactly one stored snapshot
    assert_eq!(
        keys_under(&wired.objects, "connectors/github/snapshots")
            .await?
            .len(),
        1
    );
    // the tracking row of ADR-0027 §5: one row keyed by the content
    // address, the uploaded size, live — and no expiry while retention is
    // disabled (the default config the connector boots with)
    let row = sqlx::query(
        "SELECT key, size_bytes, retention_class, expires_at, deleted_at FROM github_snapshots WHERE sha256 = $1",
    )
    .bind(sha256)
    .fetch_one(&wired.stack.connectors_pool)
    .await?;
    assert_eq!(sqlx::Row::get::<String, _>(&row, "key"), key);
    assert_eq!(
        sqlx::Row::get::<i64, _>(&row, "size_bytes"),
        bytes.len() as i64
    );
    assert_eq!(
        sqlx::Row::get::<String, _>(&row, "retention_class"),
        "snapshot"
    );
    assert_eq!(
        sqlx::Row::get::<Option<chrono::DateTime<chrono::Utc>>, _>(&row, "expires_at"),
        None,
        "retention disabled by default: the row carries no expiry"
    );
    assert_eq!(
        sqlx::Row::get::<Option<chrono::DateTime<chrono::Utc>>, _>(&row, "deleted_at"),
        None,
        "the row is live"
    );
    wired.teardown().await;
    Ok(())
}

/// The snapshot refusals: an unknown catalog key and the two size caps are
/// deterministic errors — and the unknown key never reaches GitHub.
#[tokio::test(flavor = "multi_thread")]
async fn snapshot_refusals() -> TestResult {
    let wired = wire_factory(45_000).await?;
    wired
        .sim
        .state
        .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-snapshot-refuse",
        "github.repo.snapshot",
        60,
        1,
        snapshot_params(),
    )
    .await?;

    // an unknown catalog key: deterministic, zero GitHub calls
    let view = run_execution(
        &admin,
        "factory-snapshot-refuse",
        Uuid::now_v7(),
        json!({ "repository": "unknown" }),
        "failed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "failed");
    let error = step["output"]["error"].as_str().unwrap_or_default();
    assert!(error.contains("catalog"), "the unknown key: {error}");
    assert!(
        wired
            .sim
            .state
            .git_calls
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty(),
        "an unknown key never reaches GitHub"
    );

    // the decompressed cap: a 100+ MiB archive of zeros
    let big = "x".repeat(101 * 1024 * 1024);
    let encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let mut header = tar::Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o644);
    header.set_size(big.len() as u64);
    header.set_cksum();
    builder.append_data(&mut header, "octo-platform-abc/big.txt", big.as_bytes())?;
    let encoder = builder.into_inner()?;
    wired.sim.state.override_tarball(encoder.finish()?);
    let view = run_execution(
        &admin,
        "factory-snapshot-refuse",
        Uuid::now_v7(),
        snapshot_input(),
        "failed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "failed");
    let error = step["output"]["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("decompresses past"),
        "the decompressed cap: {error}"
    );

    // the compressed cap: 26 MiB of incompressible bytes on the wire
    let mut random = vec![0u8; 26 * 1024 * 1024];
    let mut state = 0x9e3779b97f4a7c15u64;
    for byte in random.iter_mut() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *byte = state as u8;
    }
    wired.sim.state.override_tarball(random);
    let view = run_execution(
        &admin,
        "factory-snapshot-refuse",
        Uuid::now_v7(),
        snapshot_input(),
        "failed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "failed");
    let error = step["output"]["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("compressed bound"),
        "the compressed cap: {error}"
    );
    // no snapshot was ever stored
    assert!(
        keys_under(&wired.objects, "connectors/github/snapshots")
            .await?
            .is_empty(),
        "a refused snapshot stores nothing"
    );
    wired.teardown().await;
    Ok(())
}

/// The snapshot crash proof: the connector dies mid-download; the lease
/// reclaim re-executes after the restart; exactly one snapshot is stored.
#[tokio::test(flavor = "multi_thread")]
async fn snapshot_crash_mid_download() -> TestResult {
    let mut wired = wire_factory(2_000).await?;
    wired
        .sim
        .state
        .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-snapshot-crash",
        "github.repo.snapshot",
        5,
        3,
        snapshot_params(),
    )
    .await?;
    wired.sim.state.gate_next_tarball();
    let execution_id = Uuid::now_v7();
    let (status, body) = admin
        .post(
            "/v0/executions",
            &json!({ "name": "factory-snapshot-crash", "version": 1, "execution_id": execution_id, "input": snapshot_input() }),
        )
        .await?;
    assert!(status.is_success(), "the start: {body}");
    // the download parks mid-flight; kill the connector there
    wait_tarball_request(&wired.sim).await?;
    wired.connector.kill().await;
    wired.sim.release_tarball();
    // restart: the engine's retry reclaims the journal lease and re-executes
    let connector = ConnectorProc::spawn_with(
        &wired.stack.connectors_db_url,
        &wired.stack.nats_url,
        &wired.stack.iam_base,
        &wired.stack.public_key,
        &wired.sim.base,
        &wired.connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        2_000,
        Some((&wired.objects.endpoint, &wired.objects.bucket)),
        false,
    )
    .await?;
    wired.connector = connector;
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;
    assert_eq!(
        step_record(&view)["status"],
        "success",
        "the healed snapshot: {view}"
    );
    assert_eq!(
        keys_under(&wired.objects, "connectors/github/snapshots")
            .await?
            .len(),
        1,
        "exactly one stored snapshot after the crash"
    );
    wired.teardown().await;
    Ok(())
}

/// The publish happy path: the six calls in order, the deterministic
/// branch, the marker, the change-set content in the commit's tree.
#[tokio::test(flavor = "multi_thread")]
async fn publish_happy_path() -> TestResult {
    let wired = wire_factory(45_000).await?;
    let base_sha = wired.sim.state.seed_repo(
        REPOSITORY,
        "main",
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/old.rs", "fn old() {}\n"),
        ],
    );
    let change_set_key = upload_change_set(
        &wired.objects,
        &[
            ("src/main.rs", "fn main() { println!(\"hi\"); }\n"),
            ("src/new.rs", "fn new() {}\n"),
        ],
        &["src/old.rs"],
    )
    .await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish",
        "github.pull_request.publish",
        60,
        2,
        publish_params(),
    )
    .await?;
    let execution_id = Uuid::now_v7();
    let view = run_execution(
        &admin,
        "factory-publish",
        execution_id,
        publish_input(&base_sha, &change_set_key),
        "completed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "success", "the publish step: {step}");
    let output = &step["output"];
    let seid = step_seid(execution_id);
    let branch = format!("aioverload/change-{seid}");
    assert_eq!(output["provider"], "github");
    assert_eq!(output["branch"], branch);
    assert_eq!(output["base_sha"], base_sha);
    assert_eq!(output["adopted"], false);
    assert!(
        output["url"]
            .as_str()
            .is_some_and(|url| url.contains("/pull/"))
    );
    assert!(output["number"].as_u64().is_some());

    // the deterministic branch points at one commit whose parent is the base
    let refs = wired.sim.state.refs_of(REPOSITORY);
    let head_sha = refs
        .iter()
        .find(|(path, _)| path == &format!("heads/{branch}"))
        .map(|(_, sha)| sha.clone())
        .expect("the change branch exists");
    let head = wired
        .sim
        .state
        .commit_of(REPOSITORY, &head_sha)
        .expect("the head commit");
    assert_eq!(
        head.parents,
        vec![base_sha.clone()],
        "the commit parents the base"
    );
    assert_eq!(
        head.files.get("src/main.rs").map(Vec::as_slice),
        Some(b"fn main() { println!(\"hi\"); }\n".as_slice()),
        "the changed file landed"
    );
    assert_eq!(
        head.files.get("src/new.rs").map(Vec::as_slice),
        Some(b"fn new() {}\n".as_slice()),
        "the added file landed"
    );
    assert!(
        !head.files.contains_key("src/old.rs"),
        "the deletion landed"
    );

    // exactly one pull request, base main, the marker in the body
    let prs = wired.sim.state.prs_of(REPOSITORY);
    assert_eq!(prs.len(), 1, "exactly one pull request");
    assert_eq!(prs[0].head, branch);
    assert_eq!(prs[0].base, "main");
    assert_eq!(prs[0].title, "Implement the story");
    assert!(
        prs[0]
            .body
            .contains(&format!("<!-- aioverload:effect:{seid} -->")),
        "the marker rides the body: {}",
        prs[0].body
    );

    // the six calls, in order
    let calls = wired
        .sim
        .state
        .git_calls
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let expected = vec![
        format!("GET /repos/{REPOSITORY}/git/commits/{base_sha}"),
        format!("POST /repos/{REPOSITORY}/git/trees"),
        format!("POST /repos/{REPOSITORY}/git/commits"),
        format!("POST /repos/{REPOSITORY}/git/refs"),
        format!("GET /repos/{REPOSITORY}/pulls"),
        format!("POST /repos/{REPOSITORY}/pulls"),
    ];
    assert_eq!(calls, expected, "exactly the six calls of ADR-0026 §3");
    wired.teardown().await;
    Ok(())
}

/// The title/body bound proof: an over-bound title and body are truncated
/// before any GitHub effect — every recorded call carries the bounded
/// values (the commit message is the bounded title, the PR body keeps the
/// marker), so the create and any retry/adoption share one deterministic
/// input.
#[tokio::test(flavor = "multi_thread")]
async fn publish_bounds_title_and_body() -> TestResult {
    let wired = wire_factory(45_000).await?;
    let base_sha =
        wired
            .sim
            .state
            .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish-bound",
        "github.pull_request.publish",
        60,
        1,
        publish_params(),
    )
    .await?;
    let execution_id = Uuid::now_v7();
    let long_title = format!("Implement {}", "é".repeat(300));
    let long_body = "b".repeat(70_000);
    let view = run_execution(
        &admin,
        "factory-publish-bound",
        execution_id,
        json!({
            "repository": CATALOG_KEY,
            "base_sha": base_sha,
            "change_set_key": change_set_key,
            "title": long_title,
            "body": long_body,
        }),
        "completed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "success", "the bounded publish: {step}");

    let prs = wired.sim.state.prs_of(REPOSITORY);
    assert_eq!(prs.len(), 1, "exactly one PR");
    // the title: bounded to 256 chars, UTF-8 safe, with the visible note
    assert!(
        prs[0].title.chars().count() <= 256,
        "the title is bounded: {} chars",
        prs[0].title.chars().count()
    );
    assert!(
        prs[0].title.contains("truncated"),
        "the note: {}",
        prs[0].title
    );
    assert!(
        !prs[0].title.contains('\u{FFFD}'),
        "no replacement char — the truncation is char-safe"
    );
    // the body: bounded to 65,536 chars including the note and the marker
    assert!(
        prs[0].body.chars().count() <= 65_536,
        "the body is bounded: {} chars",
        prs[0].body.chars().count()
    );
    assert!(
        prs[0].body.contains("truncated"),
        "the note survives the bound"
    );
    let seid = step_seid(execution_id);
    assert!(
        prs[0]
            .body
            .contains(&format!("<!-- aioverload:effect:{seid} -->")),
        "the marker survives the bound"
    );
    // the commit message is the same bounded title — the bounded input rode
    // every call, so no GitHub effect ever saw the raw over-bound values
    let branch = format!("aioverload/change-{seid}");
    let refs = wired.sim.state.refs_of(REPOSITORY);
    let head_sha = refs
        .iter()
        .find(|(path, _)| path == &format!("heads/{branch}"))
        .map(|(_, sha)| sha.clone())
        .expect("the change branch");
    let head = wired
        .sim
        .state
        .commit_of(REPOSITORY, &head_sha)
        .expect("the head commit");
    assert_eq!(
        head.message, prs[0].title,
        "the commit message is the bounded title"
    );
    wired.teardown().await;
    Ok(())
}

/// The publish validation proofs: every boundary rule is a deterministic
/// error before any effect — no PR, no ref, and the out-of-prefix key never
/// reaches GitHub at all.
#[tokio::test(flavor = "multi_thread")]
async fn publish_validation_failures() -> TestResult {
    let wired = wire_factory(45_000).await?;
    let base_sha =
        wired
            .sim
            .state
            .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish-refuse",
        "github.pull_request.publish",
        60,
        1,
        publish_params(),
    )
    .await?;
    let good_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() {}\n")], &[]).await?;

    let cases: Vec<(&str, Value, &str)> = vec![
        (
            "an out-of-prefix change-set key",
            json!({ "repository": CATALOG_KEY, "base_sha": base_sha, "change_set_key": "other/runs/x/change-set-y.json", "title": "t", "body": "b" }),
            "outside the",
        ),
        (
            "a dotted change-set key",
            json!({ "repository": CATALOG_KEY, "base_sha": base_sha, "change_set_key": "launcher/runs/../secrets.json", "title": "t", "body": "b" }),
            "outside the",
        ),
        (
            "a malformed base sha",
            json!({ "repository": CATALOG_KEY, "base_sha": "../../etc", "change_set_key": good_key, "title": "t", "body": "b" }),
            "base_sha",
        ),
        (
            "an unknown catalog key",
            json!({ "repository": "unknown", "base_sha": base_sha, "change_set_key": good_key, "title": "t", "body": "b" }),
            "catalog",
        ),
        (
            "a missing change-set object",
            json!({ "repository": CATALOG_KEY, "base_sha": base_sha, "change_set_key": "launcher/runs/none/change-set-none.json", "title": "t", "body": "b" }),
            "download",
        ),
    ];
    for (name, input, needle) in cases {
        let view = run_execution(
            &admin,
            "factory-publish-refuse",
            Uuid::now_v7(),
            input,
            "failed",
        )
        .await?;
        let step = step_record(&view);
        assert_eq!(step["status"], "failed", "{name}: {step}");
        let error = step["output"]["error"].as_str().unwrap_or_default();
        assert!(error.contains(needle), "{name}: {error}");
    }
    // the GitHub-rules cases carry their own change-set uploads
    let workflows_key = upload_change_set(
        &wired.objects,
        &[(".github/workflows/ci.yml", "on: push\n")],
        &[],
    )
    .await?;
    let git_key = upload_change_set(&wired.objects, &[(".git/config", "[core]\n")], &[]).await?;
    let binary_key = upload_change_set(&wired.objects, &[("src/bin.dat", "a\0b")], &[]).await?;
    for (name, key, needle) in [
        ("a workflow file", workflows_key, ".github/workflows"),
        ("a .git path", git_key, ".git"),
        ("binary content", binary_key, "text content only"),
    ] {
        let view = run_execution(
            &admin,
            "factory-publish-refuse",
            Uuid::now_v7(),
            json!({ "repository": CATALOG_KEY, "base_sha": base_sha, "change_set_key": key, "title": "t", "body": "b" }),
            "failed",
        )
        .await?;
        let step = step_record(&view);
        assert_eq!(step["status"], "failed", "{name}: {step}");
        let error = step["output"]["error"].as_str().unwrap_or_default();
        assert!(error.contains(needle), "{name}: {error}");
    }
    // no pull request and no change branch was ever created
    assert!(wired.sim.state.prs_of(REPOSITORY).is_empty(), "no PR");
    assert!(
        wired
            .sim
            .state
            .refs_of(REPOSITORY)
            .iter()
            .all(|(path, _)| !path.starts_with("heads/aioverload/")),
        "no change branch"
    );
    wired.teardown().await;
    Ok(())
}

/// F5 — crash between the ref creation and the PR creation: the sim parks
/// the PR create before recording; the connector dies; the lease reclaim
/// re-executes; the ref is adopted (never re-created, never forced) and
/// exactly one PR exists.
#[tokio::test(flavor = "multi_thread")]
async fn publish_crash_before_pr_create() -> TestResult {
    let mut wired = wire_factory(2_000).await?;
    let base_sha =
        wired
            .sim
            .state
            .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish-f5",
        "github.pull_request.publish",
        5,
        3,
        publish_params(),
    )
    .await?;
    wired.sim.state.gate_next_pr_create(false);
    let execution_id = Uuid::now_v7();
    let (status, body) = admin
        .post(
            "/v0/executions",
            &json!({ "name": "factory-publish-f5", "version": 1, "execution_id": execution_id, "input": publish_input(&base_sha, &change_set_key) }),
        )
        .await?;
    assert!(status.is_success(), "the start: {body}");
    // the PR create arrives (the ref exists by then) and parks; kill there
    wait_pr_create_attempt(&wired.sim).await?;
    wired.connector.kill().await;
    wired.sim.release_pr_create();
    let connector = ConnectorProc::spawn_with(
        &wired.stack.connectors_db_url,
        &wired.stack.nats_url,
        &wired.stack.iam_base,
        &wired.stack.public_key,
        &wired.sim.base,
        &wired.connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        2_000,
        Some((&wired.objects.endpoint, &wired.objects.bucket)),
        false,
    )
    .await?;
    wired.connector = connector;
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "success", "the healed publish: {view}");
    assert_eq!(
        step["output"]["adopted"], true,
        "the existing ref was adopted: {step}"
    );
    let prs = wired.sim.state.prs_of(REPOSITORY);
    assert_eq!(prs.len(), 1, "exactly one PR after the crash");
    let branch = format!("aioverload/change-{}", step_seid(execution_id));
    let refs = wired.sim.state.refs_of(REPOSITORY);
    assert_eq!(
        refs.iter()
            .filter(|(path, _)| path == &format!("heads/{branch}"))
            .count(),
        1,
        "exactly one change branch"
    );
    wired.teardown().await;
    Ok(())
}

/// F6 — crash after the PR creation, before the journal complete, with the
/// adoption search missing the just-created PR once (the read-after-write
/// inconsistency of ADR-0026 §5): the create 422s, the re-search adopts —
/// never a second PR.
#[tokio::test(flavor = "multi_thread")]
async fn publish_crash_after_pr_create_with_search_miss() -> TestResult {
    let mut wired = wire_factory(2_000).await?;
    let base_sha =
        wired
            .sim
            .state
            .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish-f6",
        "github.pull_request.publish",
        5,
        3,
        publish_params(),
    )
    .await?;
    wired.sim.state.gate_next_pr_create(true);
    let execution_id = Uuid::now_v7();
    let (status, body) = admin
        .post(
            "/v0/executions",
            &json!({ "name": "factory-publish-f6", "version": 1, "execution_id": execution_id, "input": publish_input(&base_sha, &change_set_key) }),
        )
        .await?;
    assert!(status.is_success(), "the start: {body}");
    // the PR lands at the sim but the response parks; kill the connector
    // between the effect and the journal complete
    wait_pr_create_attempt(&wired.sim).await?;
    wired.connector.kill().await;
    wired.sim.release_pr_create();
    let connector = ConnectorProc::spawn_with(
        &wired.stack.connectors_db_url,
        &wired.stack.nats_url,
        &wired.stack.iam_base,
        &wired.stack.public_key,
        &wired.sim.base,
        &wired.connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        2_000,
        Some((&wired.objects.endpoint, &wired.objects.bucket)),
        false,
    )
    .await?;
    wired.connector = connector;
    // the re-execution's first search misses the just-created PR once
    wired.sim.state.miss_next_search();
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "success", "the healed publish: {view}");
    assert_eq!(
        step["output"]["adopted"], true,
        "the PR was adopted: {step}"
    );
    assert_eq!(
        wired.sim.state.prs_of(REPOSITORY).len(),
        1,
        "exactly one PR despite the search miss and the 422"
    );
    wired.teardown().await;
    Ok(())
}

/// Crash between the ref creation and its response: the ref exists but the
/// connector never saw the 201; the re-execution's ref create 422s and the
/// existing ref is adopted.
#[tokio::test(flavor = "multi_thread")]
async fn publish_crash_after_ref_create() -> TestResult {
    let mut wired = wire_factory(2_000).await?;
    let base_sha =
        wired
            .sim
            .state
            .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish-ref",
        "github.pull_request.publish",
        5,
        3,
        publish_params(),
    )
    .await?;
    wired.sim.state.gate_next_ref_create();
    let execution_id = Uuid::now_v7();
    let (status, body) = admin
        .post(
            "/v0/executions",
            &json!({ "name": "factory-publish-ref", "version": 1, "execution_id": execution_id, "input": publish_input(&base_sha, &change_set_key) }),
        )
        .await?;
    assert!(status.is_success(), "the start: {body}");
    // the ref lands at the sim but the response parks; kill the connector
    let branch = format!("aioverload/change-{}", step_seid(execution_id));
    let mut attempt = 0;
    loop {
        attempt += 1;
        if wired
            .sim
            .state
            .refs_of(REPOSITORY)
            .iter()
            .any(|(path, _)| path == &format!("heads/{branch}"))
        {
            break;
        }
        if attempt > 150 {
            return Err("the ref create never reached the sim".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    wired.connector.kill().await;
    wired.sim.release_ref();
    let connector = ConnectorProc::spawn_with(
        &wired.stack.connectors_db_url,
        &wired.stack.nats_url,
        &wired.stack.iam_base,
        &wired.stack.public_key,
        &wired.sim.base,
        &wired.connector_token,
        WEBHOOK_SECRET,
        &INSTALLATION.to_string(),
        2_000,
        Some((&wired.objects.endpoint, &wired.objects.bucket)),
        false,
    )
    .await?;
    wired.connector = connector;
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "success", "the healed publish: {view}");
    assert_eq!(
        step["output"]["adopted"], true,
        "the ref was adopted: {step}"
    );
    assert_eq!(
        wired.sim.state.prs_of(REPOSITORY).len(),
        1,
        "exactly one PR"
    );
    wired.teardown().await;
    Ok(())
}

/// The engine-retry proof: the first attempt's outcome wait times out with
/// the PR create parked; the engine retries into the live reservation; the
/// release lets the handler complete — exactly one PR.
#[tokio::test(flavor = "multi_thread")]
async fn publish_engine_retry_one_pr() -> TestResult {
    let wired = wire_factory(45_000).await?;
    let base_sha =
        wired
            .sim
            .state
            .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish-retry",
        "github.pull_request.publish",
        2,
        3,
        publish_params(),
    )
    .await?;
    wired.sim.state.gate_next_pr_create(true);
    let execution_id = Uuid::now_v7();
    let (status, body) = admin
        .post(
            "/v0/executions",
            &json!({ "name": "factory-publish-retry", "version": 1, "execution_id": execution_id, "input": publish_input(&base_sha, &change_set_key) }),
        )
        .await?;
    assert!(status.is_success(), "the start: {body}");
    wait_pr_create_attempt(&wired.sim).await?;
    // let attempt 1's 2s outcome wait lapse, then release
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    wired.sim.release_pr_create();
    let view = wait_status(&admin, &execution_id.to_string(), "completed").await?;
    assert_eq!(
        step_record(&view)["status"],
        "success",
        "the retried publish: {view}"
    );
    assert_eq!(
        wired.sim.state.prs_of(REPOSITORY).len(),
        1,
        "exactly one PR despite the engine retry"
    );
    wired.teardown().await;
    Ok(())
}

/// The edge proofs on one stack: a human change on the deterministic branch
/// is never overwritten; a divergent base is never rebased; an empty
/// change-set is honest.
#[tokio::test(flavor = "multi_thread")]
async fn publish_edge_cases() -> TestResult {
    let wired = wire_factory(45_000).await?;
    let base_sha = wired.sim.state.seed_repo(
        REPOSITORY,
        "main",
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/old.rs", "fn old() {}\n"),
        ],
    );
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-publish-edge",
        "github.pull_request.publish",
        60,
        1,
        publish_params(),
    )
    .await?;

    // a human change on the deterministic branch: the ref points at another
    // commit — the publish refuses, never overwrites, never opens a PR
    let foreign = wired.sim.state.advance_branch(
        REPOSITORY,
        "scratch",
        &[("src/main.rs", "fn human() {}\n")],
    );
    let execution_id = Uuid::now_v7();
    let branch = format!("aioverload/change-{}", step_seid(execution_id));
    wired
        .sim
        .state
        .set_ref(REPOSITORY, &format!("heads/{branch}"), &foreign);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let view = run_execution(
        &admin,
        "factory-publish-edge",
        execution_id,
        publish_input(&base_sha, &change_set_key),
        "failed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "failed", "the human change refuses: {step}");
    let error = step["output"]["error"].as_str().unwrap_or_default();
    assert!(error.contains("refusing to overwrite"), "{error}");
    let refs = wired.sim.state.refs_of(REPOSITORY);
    assert_eq!(
        refs.iter()
            .find(|(path, _)| path == &format!("heads/{branch}"))
            .map(|(_, sha)| sha.clone()),
        Some(foreign),
        "the human's commit still owns the branch"
    );
    assert!(
        wired.sim.state.prs_of(REPOSITORY).is_empty(),
        "no PR on a refused publish"
    );

    // the divergent base: main moved on after the snapshot pinned base_sha;
    // the PR is created at the pinned base, never rebased
    let moved = wired.sim.state.advance_branch(
        REPOSITORY,
        "main",
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/old.rs", "fn old() {}\n"),
            ("src/newer.rs", "fn newer() {}\n"),
        ],
    );
    assert_ne!(moved, base_sha);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let view = run_execution(
        &admin,
        "factory-publish-edge",
        Uuid::now_v7(),
        publish_input(&base_sha, &change_set_key),
        "completed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(
        step["status"], "success",
        "the divergent base publishes: {step}"
    );
    let prs = wired.sim.state.prs_of(REPOSITORY);
    assert_eq!(prs.len(), 1, "the divergent base still opens one PR");
    assert_eq!(prs[0].base, "main");
    let head_sha = step["output"]["branch"].as_str().expect("the branch");
    let refs = wired.sim.state.refs_of(REPOSITORY);
    let head = refs
        .iter()
        .find(|(path, _)| path == &format!("heads/{head_sha}"))
        .map(|(_, sha)| sha.clone())
        .expect("the change branch");
    let head_commit = wired
        .sim
        .state
        .commit_of(REPOSITORY, &head)
        .expect("the head commit");
    assert_eq!(
        head_commit.parents,
        vec![base_sha.clone()],
        "the commit parents the pinned base, never the moved branch"
    );

    // the empty change-set is honest: zero file changes, one PR — and NOT
    // ONE git/trees call (the real API rejects an empty tree; the publish
    // reuses the base tree without a vendor call)
    let calls_before = wired
        .sim
        .state
        .git_calls
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .len();
    let empty_key = upload_change_set(&wired.objects, &[], &[]).await?;
    let view = run_execution(
        &admin,
        "factory-publish-edge",
        Uuid::now_v7(),
        publish_input(&base_sha, &empty_key),
        "completed",
    )
    .await?;
    let step = step_record(&view);
    assert_eq!(step["status"], "success", "the empty change-set: {step}");
    let prs = wired.sim.state.prs_of(REPOSITORY);
    assert_eq!(prs.len(), 2, "the empty change-set opened its PR");
    let branch = step["output"]["branch"].as_str().expect("the branch");
    let refs = wired.sim.state.refs_of(REPOSITORY);
    let head = refs
        .iter()
        .find(|(path, _)| path == &format!("heads/{branch}"))
        .map(|(_, sha)| sha.clone())
        .expect("the empty change branch");
    let head_commit = wired
        .sim
        .state
        .commit_of(REPOSITORY, &head)
        .expect("the head commit");
    let base_commit = wired
        .sim
        .state
        .commit_of(REPOSITORY, &base_sha)
        .expect("the base commit");
    assert_eq!(
        head_commit.tree_sha, base_commit.tree_sha,
        "an empty change-set commits the base tree unchanged"
    );
    let calls_after: Vec<String> = wired
        .sim
        .state
        .git_calls
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    assert_eq!(
        calls_after[calls_before..]
            .iter()
            .filter(|call| call.contains("/git/trees"))
            .count(),
        0,
        "the empty publish never calls git/trees: {:?}",
        &calls_after[calls_before..]
    );
    wired.teardown().await;
    Ok(())
}

/// The secret hygiene of the whole hand-off (F11's connector half): the App
/// private key, the webhook secret, the JWT, the installation token, the
/// service token and the S3 secret appear only where they must — never in
/// the databases, the logs, the execution context, the object store, or the
/// codeload leg.
#[tokio::test(flavor = "multi_thread")]
async fn factory_secret_hygiene() -> TestResult {
    let wired = wire_factory(45_000).await?;
    let base_sha =
        wired
            .sim
            .state
            .seed_repo(REPOSITORY, "main", &[("src/main.rs", "fn main() {}\n")]);
    let change_set_key =
        upload_change_set(&wired.objects, &[("src/main.rs", "fn main() { }\n")], &[]).await?;
    let admin = Api::new(&wired.workflows.base, &wired.stack.admin_token);
    publish_action(
        &admin,
        "factory-snapshot-h",
        "github.repo.snapshot",
        60,
        1,
        snapshot_params(),
    )
    .await?;
    publish_action(
        &admin,
        "factory-publish-h",
        "github.pull_request.publish",
        60,
        1,
        publish_params(),
    )
    .await?;
    let snapshot_view = run_execution(
        &admin,
        "factory-snapshot-h",
        Uuid::now_v7(),
        snapshot_input(),
        "completed",
    )
    .await?;
    let publish_view = run_execution(
        &admin,
        "factory-publish-h",
        Uuid::now_v7(),
        publish_input(&base_sha, &change_set_key),
        "completed",
    )
    .await?;
    assert_eq!(step_record(&snapshot_view)["status"], "success");
    assert_eq!(step_record(&publish_view)["status"], "success");

    // the secrets to hunt
    let auth = wired
        .sim
        .state
        .received_auth
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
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
    let secrets: Vec<(&str, String)> = vec![
        ("pem", "BEGIN PRIVATE KEY".to_string()),
        ("webhook-secret", WEBHOOK_SECRET.to_string()),
        ("jwt", jwt.trim_start_matches("Bearer ").to_string()),
        (
            "installation-token",
            installation_token.trim_start_matches("Bearer ").to_string(),
        ),
        ("service-token", wired.connector_token.clone()),
        ("s3-secret", S3_SECRET.to_string()),
    ];

    // the databases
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
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM command_journal) t",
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
    // the logs, the execution contexts, the object-store bytes
    let logs = wired.connector.logs();
    let context = serde_json::to_string(&json!([
        snapshot_view["outcome"]["context"],
        publish_view["outcome"]["context"],
    ]))?;
    let mut stored = String::new();
    for prefix in ["connectors/github/snapshots", "launcher/runs"] {
        for key in keys_under(&wired.objects, prefix).await? {
            stored.push_str(&key);
            let bytes = download(&wired.objects, &key).await?;
            stored.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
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
        assert!(
            !stored.contains(secret.as_str()),
            "the {name} leaked into the object store"
        );
    }
    // the token never crossed to the codeload leg
    assert!(
        wired
            .sim
            .state
            .codeload_auth
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty(),
        "the installation token reached the redirect target"
    );
    wired.teardown().await;
    Ok(())
}
