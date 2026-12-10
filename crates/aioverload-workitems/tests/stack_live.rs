//! The M3 live stack acceptance (ADR-0032 §8): the scoped recipe of the
//! standalone Compose stack, driven through its API gateway — never an
//! in-process stack. Five `#[ignore]`d live scenarios, serialized on one
//! in-process lock (they share the one allowlisted repository, and a
//! concurrent merge would move `main` under another scenario's pinned-base
//! assertions):
//!
//! 1. `live_stack_story_to_pull_request` — the happy path plus the
//!    unauthorized denial: an outsider human (created by the admin through
//!    the gateway) is refused on the Story's item, execution, run, artifact
//!    and output, with no effect and audited denials, while the
//!    admin/initiator keeps access;
//! 2. `live_stack_review_feedback_second_attempt` — a verified first PR
//!    left OPEN and untouched, an empty reject refused without starting
//!    anything, a concrete reject starting a SECOND attempt on a new
//!    deterministic branch, exactly one NEW PR, only the second merged;
//! 3. `live_stack_cancel_mid_implementation` — the in-flight cancel: the
//!    exact environment recorded, the story cancelled, the execution
//!    cancelled, the run stopped, the environment destroyed, no branch and
//!    no PR, the chain settled exactly once, never resurrected;
//! 4. `live_stack_empty_change_set` — the intentional no-op: a REAL PR
//!    whose head tree equals the base tree (a visible zero-file diff),
//!    `main` untouched, only that PR merged;
//! 5. `live_stack_external_issue_import` — the ADR-0035/ADR-0036 R3 proof:
//!    a REAL GitHub issue on the allowlisted repository travels the real
//!    App webhook delivery through the operator's tunnel to the gateway,
//!    the connector's import family upserts it (one deterministic import
//!    Epic + ready Story, the machine reporter, the external reference),
//!    and a disposable NON-ADMIN project member drives it through the
//!    existing guarded APIs — read via the members arm, assign with their
//!    OWN delegation, approve, follow the runs/artifacts/output as the
//!    persisted initiator — to exactly one real Kimi PR, manually merged,
//!    the story done; a real external edit then moves only the imported
//!    fields (no internal reset, the issue stays OPEN), the outsider is
//!    denied and audited, and the disposable principals are disabled.
//!
//! Hard rules (the same discipline as the in-process live smoke):
//!
//! - the live tests are `#[ignore]`d: they run only when invoked
//!   explicitly, against a stack booted by `stack/up.sh` whose secrets
//!   carry the real KIMI_API_KEY and GitHub App PEM (see
//!   `stack/README.md`, "The live stack smoke");
//! - they touch ONLY the allowlisted repository `AIOverload-io/factory-smoke`:
//!   the guard refuses anything else before any effect, and the preflight
//!   re-proves the target through the GitHub API;
//! - every platform call rides the gateway (`http://127.0.0.1:8080`): the
//!   IAM exchange, the principals/delegations doors, workitems, workflows,
//!   the launcher run record, the artifact reads and the audit trail. `gh`
//!   is the verification/merge leg only — its token is never read, and no
//!   pull request but the scenario's own is ever touched;
//! - no secret is ever printed: the admin password, the Kimi key, the App
//!   PEM, the database/NATS/S3 credentials and the service tokens are read
//!   from `stack/secrets` (git-ignored), used, and hunted BY VALUE in the
//!   agent environment and the service logs — failure messages name the
//!   corpus and the secret KIND, never the value;
//! - the backup cleanup is bounded to the exact resources the test created
//!   (the run stop, the story cancel, the exact environment names) — never
//!   a global prune; nothing on GitHub is ever deleted.
//!
//! Run them — the stack up and the secrets restored:
//!
//! ```sh
//! cargo test -p aioverload-workitems --test stack_live -- --ignored --nocapture
//! ```

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::integrated::{self, EnvNames};
use support::{Api, TestResult};
use uuid::Uuid;

/// The gateway's loopback entrypoint (the stack's only published port).
const GATEWAY_DEFAULT: &str = "http://127.0.0.1:8080";
/// The acceptance criteria of the smoke stories.
const SMOKE_ACCEPTANCE: &str = "SMOKE.md exists at the workspace root and holds exactly the requested line; no other file was created, modified or deleted.";

/// Serializes the live scenarios: they share the one allowlisted
/// repository, and a concurrent merge would move `main` under the other
/// scenario's pinned-base assertions.
static LIVE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The hard guard is exact: only `AIOverload-io/factory-smoke` passes; every
/// look-alike is refused before anything happens. This test needs no
/// environment, no secrets and no Docker — it runs in the ordinary suite.
#[test]
fn the_live_guard_accepts_only_the_smoke_repository() {
    assert!(integrated::require_live_repository(integrated::LIVE_REPOSITORY).is_ok());
    for rejected in [
        "",
        "factory-smoke",
        "AIOverload-io",
        "AIOverload-io/",
        "AIOverload-io/factory-smoke2",
        "AIOverload-io/factory-smoke-extra",
        "AIOverload-io/factory-smoke/evil",
        "AIOverload-io/Factory-Smoke",
        "aioverload-io/factory-smoke",
        "AIOverload-io/factory-smoke ",
        " AIOverload-io/factory-smoke",
        "AIOverload-io/aioverload-platform",
        "octo/platform",
    ] {
        assert!(
            integrated::require_live_repository(rejected).is_err(),
            "the guard must refuse `{rejected}`"
        );
    }
}

// ---------------------------------------------------------------------------
// The stack coordinates and the secrets (read from stack/secrets, never
// printed — this type deliberately has no Debug).
// ---------------------------------------------------------------------------

/// The workspace root (the monorepo checkout).
fn workspace_root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The gateway base URL: the loopback default, overridable for a stack
/// published elsewhere (never required to leave the loopback locally).
fn gateway_base() -> String {
    std::env::var("AIOVERLOAD_STACK_GATEWAY").unwrap_or_else(|_| GATEWAY_DEFAULT.to_string())
}

/// The compose project of the stack under test: `COMPOSE_PROJECT_NAME`
/// overrides the committed top-level `name:` (an isolated acceptance stack
/// — the default stays exactly `aioverload-stack`). The service-log scan
/// derives its container-name prefix from it.
fn stack_project() -> String {
    std::env::var("COMPOSE_PROJECT_NAME").unwrap_or_else(|_| "aioverload-stack".to_string())
}

/// Reads one secret file, trimmed; the error names the path, never content.
fn read_secret_file(path: &std::path::Path) -> TestResult<String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(format!("`{}` is empty", path.display()).into());
    }
    Ok(trimmed)
}

/// The local credentials and the scan set of the run.
struct StackSecrets {
    /// The local admin login name (`secrets/bootstrap/admin-username`).
    admin_username: String,
    /// The local admin password (`secrets/bootstrap/admin-password`). A
    /// secret.
    admin_password: String,
    /// The (kind, value) pairs hunted by value in the agent environment and
    /// the service logs. The values are secrets and are never printed.
    known: Vec<(String, String)>,
}

impl StackSecrets {
    /// The scan set entries with a value long enough to hunt safely.
    fn scannable(&self) -> impl Iterator<Item = &(String, String)> {
        self.known.iter().filter(|(_, value)| value.len() >= 8)
    }
}

/// Collects the credential-shaped values of one env file into the scan set.
fn scan_env_file(path: &std::path::Path, known: &mut Vec<(String, String)>) -> TestResult<()> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read `{}`: {e}", path.display()))?;
    for line in raw.lines() {
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        let credential_shaped = ["PASSWORD", "TOKEN", "SECRET", "KEY"]
            .iter()
            .any(|marker| name.contains(marker));
        if !credential_shaped || name.contains("PUBLIC_KEY") || name.contains("ACCESS_KEY_ID") {
            continue;
        }
        known.push((format!("the {name} value"), value.trim().to_string()));
    }
    Ok(())
}

/// Loads the admin credential and the scan set from `stack/secrets`. Proves
/// the Kimi key and the App PEM are present (the run needs them) without
/// ever printing them.
fn load_secrets() -> TestResult<StackSecrets> {
    let dir = workspace_root().join("stack/secrets");
    let admin_username = read_secret_file(&dir.join("bootstrap/admin-username"))?;
    let admin_password = read_secret_file(&dir.join("bootstrap/admin-password"))?;
    let mut known: Vec<(String, String)> =
        vec![("the admin password".to_string(), admin_password.clone())];
    // the generated per-service env files and the postgres env: every
    // credential-shaped value joins the scan set (the Kimi key included)
    let env_dir = dir.join("env");
    for entry in std::fs::read_dir(&env_dir)
        .map_err(|e| format!("cannot read `{}`: {e}", env_dir.display()))?
    {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "env") {
            scan_env_file(&path, &mut known)?;
        }
    }
    scan_env_file(&dir.join("postgres.env"), &mut known)?;
    // the machine API keys of the bootstrap state
    let state_raw = std::fs::read_to_string(dir.join("bootstrap/state.json"))
        .map_err(|e| format!("cannot read the bootstrap state: {e}"))?;
    let state: Value = serde_json::from_str(&state_raw)?;
    if let Some(machines) = state["machines"].as_object() {
        for (name, machine) in machines {
            if let Some(key) = machine["api_key"].as_str() {
                known.push((format!("the `{name}` machine API key"), key.to_string()));
            }
        }
    }
    // the GitHub App PEM: present, a PEM, and its first body line joins the
    // scan set
    let pem = read_secret_file(&dir.join("github-app.pem"))?;
    if !pem.contains("PRIVATE KEY") {
        return Err("stack/secrets/github-app.pem is not a PEM — restore the App private key (see stack/README.md)".into());
    }
    if let Some(line) = pem.lines().find(|line| !line.starts_with("-----")) {
        known.push(("the GitHub App private key".to_string(), line.to_string()));
    }
    // the Kimi key must be present for the run — proven, never printed
    let kimi_present = known
        .iter()
        .any(|(kind, value)| kind == "the KIMI_API_KEY value" && !value.trim().is_empty());
    if !kimi_present {
        return Err("stack/secrets/env/harness.env carries no KIMI_API_KEY — restore it before the live run (see stack/README.md, \"The live stack smoke\")".into());
    }
    Ok(StackSecrets {
        admin_username,
        admin_password,
        known,
    })
}

// ---------------------------------------------------------------------------
// The admin client: every call rides the gateway; an expired token is
// re-exchanged once per call (the local TTL is 12h — a belt, not a brace).
// ---------------------------------------------------------------------------

/// Exchanges credentials for a fresh token through the gateway. The failure
/// names the status only — never the credentials.
async fn exchange(base: &str, username: &str, password: &str) -> TestResult<(String, Uuid)> {
    let response = reqwest::Client::new()
        .post(format!("{base}/v0/tokens/exchange"))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the exchange failed: {}", response.status()).into());
    }
    let body: Value = response.json().await?;
    Ok((
        body["token"].as_str().expect("a token").to_string(),
        body["principal_id"].as_str().expect("an id").parse()?,
    ))
}

/// The authenticated human face over the gateway (the admin, or a
/// disposable scenario principal — the import scenario's member logs in
/// through the same shape); an expired token is re-exchanged once per
/// call (the local TTL is 12h — a belt, not a brace).
struct Admin {
    /// The gateway base URL.
    base: String,
    /// The login name.
    username: String,
    /// The password. A secret — never printed (no Debug).
    password: String,
    /// The current token and its principal id.
    current: tokio::sync::Mutex<(String, Uuid)>,
}

impl Admin {
    /// Signs in through the gateway.
    async fn login(base: &str, username: &str, password: &str) -> TestResult<Admin> {
        let (token, id) = exchange(base, username, password).await?;
        Ok(Admin {
            base: base.to_string(),
            username: username.to_string(),
            password: password.to_string(),
            current: tokio::sync::Mutex::new((token, id)),
        })
    }

    /// The current token.
    async fn token(&self) -> String {
        self.current.lock().await.0.clone()
    }

    /// The admin principal id.
    async fn principal_id(&self) -> Uuid {
        self.current.lock().await.1
    }

    /// Re-exchanges the credentials for a fresh token.
    async fn refresh(&self) -> TestResult<String> {
        let (token, id) = exchange(&self.base, &self.username, &self.password).await?;
        *self.current.lock().await = (token.clone(), id);
        Ok(token)
    }

    /// GET via the gateway; one re-exchange on a 401.
    async fn get(&self, path: &str) -> TestResult<(reqwest::StatusCode, Value)> {
        let token = self.token().await;
        let (status, body) = Api::new(&self.base, &token).get(path).await?;
        if status == reqwest::StatusCode::UNAUTHORIZED {
            let token = self.refresh().await?;
            return Api::new(&self.base, &token).get(path).await;
        }
        Ok((status, body))
    }

    /// POST via the gateway; one re-exchange on a 401.
    async fn post(&self, path: &str, body: &Value) -> TestResult<(reqwest::StatusCode, Value)> {
        let token = self.token().await;
        let (status, response) = Api::new(&self.base, &token).post(path, body).await?;
        if status == reqwest::StatusCode::UNAUTHORIZED {
            let token = self.refresh().await?;
            return Api::new(&self.base, &token).post(path, body).await;
        }
        Ok((status, response))
    }
}

// ---------------------------------------------------------------------------
// The gh CLI driver (the verification/merge leg — gh holds the credential,
// the test never sees it and never prints it).
// ---------------------------------------------------------------------------

/// One `gh` invocation, returning the raw stdout. gh's own error output
/// carries no auth material.
async fn gh(args: &[&str]) -> TestResult<String> {
    let output = tokio::process::Command::new("gh")
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| {
            format!("the gh CLI is not runnable ({e}) — install it and `gh auth login`")
        })?;
    if !output.status.success() {
        return Err(format!(
            "`gh {}` failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    String::from_utf8(output.stdout).map_err(|e| format!("the gh output is not utf-8: {e}").into())
}

/// One `gh api` call, returning the parsed JSON body.
async fn gh_api(path: &str) -> TestResult<Value> {
    Ok(serde_json::from_str(&gh(&["api", path]).await?)?)
}

/// One `gh api` read that expects absence: `None` on a 404, the parsed
/// body otherwise (any other failure is an error).
async fn gh_api_absent(path: &str) -> TestResult<Option<Value>> {
    let output = tokio::process::Command::new("gh")
        .args(["api", path])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| {
            format!("the gh CLI is not runnable ({e}) — install it and `gh auth login`")
        })?;
    if output.status.success() {
        return Ok(Some(serde_json::from_slice(&output.stdout)?));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("HTTP 404") {
        return Ok(None);
    }
    Err(format!("`gh api {path}` failed: {stderr}").into())
}

// ---------------------------------------------------------------------------
// The preflight and the bounded waits.
// ---------------------------------------------------------------------------

/// The preflight, before ANY effect: the gh CLI is authenticated, the
/// repository the run will touch is EXACTLY the allowlisted one — private,
/// default branch `main` — and the gateway answers (the stack is up).
/// Returns the pinned base SHA (main's head).
async fn preflight(gateway: &str) -> TestResult<String> {
    let status = tokio::process::Command::new("gh")
        .args(["auth", "status"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map_err(|e| {
            format!("the gh CLI is not runnable ({e}) — install it and `gh auth login`")
        })?;
    if !status.success() {
        return Err("the gh CLI is not authenticated — `gh auth login` first".into());
    }
    let repo = gh_api(&format!("repos/{}", integrated::LIVE_REPOSITORY)).await?;
    integrated::require_live_repository(repo["full_name"].as_str().unwrap_or_default())?;
    if repo["private"].as_bool() != Some(true) {
        return Err(format!(
            "{} must stay private — the smoke pushes branches to it",
            integrated::LIVE_REPOSITORY
        )
        .into());
    }
    if repo["default_branch"].as_str() != Some("main") {
        return Err(format!(
            "{}'s default branch must be `main` (the catalog's base branch)",
            integrated::LIVE_REPOSITORY
        )
        .into());
    }
    // the stack is up and the gateway routes: an anonymous guarded read is
    // the guard's 401, never a connection error or a gateway 404
    let probe = reqwest::Client::new()
        .get(format!(
            "{gateway}/v0/items/0192c0de-0000-7000-8000-000000000000"
        ))
        .send()
        .await
        .map_err(|e| format!("the gateway does not answer at {gateway} ({e}) — boot the stack with `bash stack/up.sh` first"))?;
    if probe.status() != reqwest::StatusCode::UNAUTHORIZED {
        return Err(format!(
            "the gateway's anonymous probe answered {} (want 401) — is the stack up and the gateway routing?",
            probe.status()
        )
        .into());
    }
    let reference = gh_api(&format!(
        "repos/{}/git/ref/heads/main",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    Ok(reference["object"]["sha"]
        .as_str()
        .expect("the main head sha")
        .to_string())
}

/// Polls the item detail until the status matches, bailing early on a
/// fallback status. The admin client re-exchanges on a 401 by itself.
async fn wait_item(
    admin: &Admin,
    story_id: &str,
    want: &str,
    bail_on: &[&str],
    budget: Duration,
) -> TestResult<Value> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        let (status, body) = admin.get(&format!("/v0/items/{story_id}")).await?;
        if !status.is_success() {
            return Err(format!("the item read failed: {status} {body}").into());
        }
        let current = body["item"]["status"].as_str().unwrap_or_default();
        if current == want {
            return Ok(body);
        }
        if bail_on.contains(&current) {
            return Err(
                format!("the item fell back to `{current}` waiting for `{want}`: {body}").into(),
            );
        }
        if std::time::Instant::now() > deadline {
            return Err(format!("the item never reached `{want}`: {body}").into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Polls the launcher run record through the gateway until the run records
/// its environment — the run is then provably live (the environment exists
/// before the model turn completes). Returns the environment id and the
/// record.
async fn wait_run_env(admin: &Admin, run_id: Uuid, budget: Duration) -> TestResult<(Uuid, Value)> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        let (status, body) = admin.get(&format!("/v0/agents/{run_id}")).await?;
        if status.is_success()
            && let Some(env_id) = body["env_id"].as_str().and_then(|id| id.parse().ok())
        {
            return Ok((env_id, body));
        }
        if std::time::Instant::now() > deadline {
            return Err(format!("the run {run_id} never recorded its environment: {body}").into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Polls the authoritative workflows execution read through the gateway
/// until the status matches. A DIFFERENT terminal status fails immediately —
/// for the cancel scenario that is the proof the in-flight window was
/// missed.
async fn wait_execution_status(admin: &Admin, execution_id: Uuid, want: &str) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
        let current = body["status"].as_str().unwrap_or_default();
        if status.is_success() && current == want {
            return Ok(());
        }
        if status.is_success()
            && matches!(
                current,
                "completed" | "failed" | "rejected" | "timed_out" | "cancelled"
            )
        {
            return Err(format!(
                "the execution reached `{current}` instead of `{want}` — the cancel missed the in-flight window"
            )
            .into());
        }
        if attempt > 150 {
            return Err(format!("the execution never reached `{want}`: {body}").into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Polls the launcher run record through the gateway until the run reaches
/// `stopped` (the cancelled run's terminal word). A `succeeded`/`failed`
/// run fails immediately — the cancel missed the in-flight window.
async fn wait_run_stopped(admin: &Admin, run_id: Uuid) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = admin.get(&format!("/v0/agents/{run_id}")).await?;
        let current = body["status"].as_str().unwrap_or_default();
        if status.is_success() && current == "stopped" {
            return Ok(());
        }
        if status.is_success() && matches!(current, "succeeded" | "failed") {
            return Err(format!(
                "the run ended `{current}` — the cancel missed the in-flight window"
            )
            .into());
        }
        if attempt > 450 {
            return Err(format!("the run never stopped: {body}").into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until every named environment resource is gone from the engine,
/// then proves it strictly (all four exact names answer 404).
async fn wait_envs_gone(docker: &bollard::Docker, envs: &[EnvNames]) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut gone = true;
        for env in envs {
            if docker.inspect_container(&env.container, None).await.is_ok()
                || docker.inspect_network(&env.network, None).await.is_ok()
                || docker.inspect_volume(&env.volume).await.is_ok()
            {
                gone = false;
            }
        }
        if gone {
            break;
        }
        if attempt > 300 {
            return Err("the run environment was never destroyed".into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    integrated::assert_envs_gone(docker, envs).await;
    Ok(())
}

/// Polls the item detail through the gateway until the cancel chain marks
/// the story settled (a `cancel_settled` activity row).
async fn wait_cancel_settled(admin: &Admin, story_id: &str) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = admin.get(&format!("/v0/items/{story_id}")).await?;
        if status.is_success()
            && body["activity"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["kind"] == "cancel_settled"))
        {
            return Ok(());
        }
        if attempt > 150 {
            return Err(format!("the cancel chain never settled: {body}").into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Reads one artifact's bytes through the gateway, optionally with a single
/// byte range. Returns (status, bytes).
async fn read_artifact(
    admin: &Admin,
    run_id: Uuid,
    artifact_id: &str,
    range: Option<&str>,
) -> TestResult<(reqwest::StatusCode, Vec<u8>)> {
    let http = reqwest::Client::new();
    let mut request = http
        .get(format!(
            "{}/v0/agents/{run_id}/artifacts/{artifact_id}",
            admin.base
        ))
        .bearer_auth(admin.token().await);
    if let Some(range) = range {
        request = request.header(reqwest::header::RANGE, range);
    }
    let response = request.send().await?;
    let status = response.status();
    let bytes = response.bytes().await?.to_vec();
    Ok((status, bytes))
}

/// Reads the head of the run's output stream through the gateway (bounded:
/// at most `max_bytes`, and the run being terminal the replay ends by
/// itself). The launcher's output route frames one JSON run event per
/// blank-line-separated chunk (`text/event-stream`).
async fn read_output_head(admin: &Admin, run_id: Uuid, max_bytes: usize) -> TestResult<Vec<u8>> {
    use futures::StreamExt;
    let response = reqwest::Client::new()
        .get(format!("{}/v0/agents/{run_id}/output", admin.base))
        .bearer_auth(admin.token().await)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the output stream failed: {}", response.status()).into());
    }
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while body.len() < max_bytes && std::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(10), stream.next()).await {
            Ok(Some(Ok(chunk))) => body.extend_from_slice(&chunk),
            Ok(Some(Err(e))) => return Err(format!("the output stream broke: {e}").into()),
            Ok(None) => break,
            Err(_) => break,
        }
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// The agent-environment inspection (ADR-0032 §5): while the run is live, its
// exact toolset container carries no Docker socket, no privilege and none of
// the platform's credentials.
// ---------------------------------------------------------------------------

/// Asserts the agent environment's isolation on the exact engine names:
/// the toolset container exists, is not privileged, mounts no Docker
/// socket, and its environment carries none of the known secret values
/// (scanned by value, kinds only in failures). The env network is internal.
/// The scan never prints an env value.
async fn inspect_agent_env(
    docker: &bollard::Docker,
    env: &EnvNames,
    secrets: &StackSecrets,
) -> TestResult<()> {
    // the container may lag the env record by a beat: retry the inspect
    let mut attempt = 0;
    let inspect = loop {
        attempt += 1;
        match docker.inspect_container(&env.container, None).await {
            Ok(inspect) => break inspect,
            Err(e) if attempt <= 30 => {
                let _ = e;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(e) => {
                return Err(format!(
                    "the agent environment container {} never appeared: {e}",
                    env.container
                )
                .into());
            }
        }
    };
    let host = inspect.host_config.clone().unwrap_or_default();
    assert_ne!(
        host.privileged,
        Some(true),
        "the agent environment must never be privileged"
    );
    let mut sources: Vec<String> = Vec::new();
    for mount in inspect.mounts.clone().unwrap_or_default() {
        if let Some(source) = mount.source {
            sources.push(source);
        }
    }
    for bind in host.binds.clone().unwrap_or_default() {
        sources.push(bind);
    }
    assert!(
        sources.iter().all(|source| !source.contains("docker.sock")),
        "the agent environment must never mount the Docker socket: {sources:?}"
    );
    let env_text = inspect
        .config
        .clone()
        .and_then(|config| config.env)
        .unwrap_or_default()
        .join("\n");
    for (kind, value) in secrets.scannable() {
        assert!(
            !env_text.contains(value.as_str()),
            "{kind} leaked into the agent environment's env"
        );
    }
    for (kind, marker) in [
        ("a GitHub installation token", "ghs_"),
        ("a PEM private key", "BEGIN PRIVATE KEY"),
        ("a GitHub App JWT", "eyJhbGciOiJSUzI1NiI"),
    ] {
        assert!(
            !env_text.contains(marker),
            "{kind} leaked into the agent environment's env"
        );
    }
    // the environment network is internal: the agent reaches neither the
    // stack's services nor the internet
    let network = docker
        .inspect_network(&env.network, None)
        .await
        .map_err(|e| {
            format!(
                "the agent environment network {} is missing: {e}",
                env.network
            )
        })?;
    assert_eq!(
        network.internal,
        Some(true),
        "the agent environment network must be internal"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// The REAL-GitHub verification and the merge of exactly this PR.
// ---------------------------------------------------------------------------

/// One published PR verified on the REAL GitHub.
struct VerifiedPr {
    /// The PR number.
    number: u64,
    /// The verified head commit SHA (the merge precondition and the
    /// untouched-comparison anchor).
    head_sha: String,
    /// The PR body (the untouched-comparison anchor of the review-feedback
    /// scenario).
    body: String,
}

/// The shared envelope of every published-PR verification: exactly one open
/// PR on the deterministic branch, base `main`, the head matching the
/// item's reference, the effect marker in the body, and the head commit
/// parenting the pinned base SHA. Returns the PR number, the verified head
/// SHA and the PR body.
async fn verify_pr_envelope(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
) -> TestResult<VerifiedPr> {
    // exactly one open PR on the deterministic branch, base main, the
    // effect marker in the body
    let owner = integrated::LIVE_REPOSITORY
        .split('/')
        .next()
        .expect("the owner");
    let prs = gh_api(&format!(
        "repos/{}/pulls?state=open&head={owner}:{branch}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    let prs = prs.as_array().expect("the PR list");
    assert_eq!(prs.len(), 1, "exactly one open PR for {branch}");
    let number = prs[0]["number"].as_u64().expect("the PR number");
    assert_eq!(
        number.to_string(),
        pr_ref,
        "the item's PR is the branch's PR"
    );
    assert_eq!(prs[0]["base"]["ref"], "main");
    assert_eq!(prs[0]["head"]["ref"], branch);
    assert_eq!(prs[0]["html_url"].as_str().unwrap_or_default(), pr_url);
    let body = prs[0]["body"].as_str().unwrap_or_default().to_string();
    assert!(
        body.contains(&format!("<!-- aioverload:effect:{publish_seid} -->")),
        "the effect marker rides the PR body"
    );

    // the head commit parents the pinned base SHA
    let reference = gh_api(&format!(
        "repos/{}/git/ref/heads/{branch}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    let head_sha = reference["object"]["sha"]
        .as_str()
        .expect("the head sha")
        .to_string();
    let commit = gh_api(&format!(
        "repos/{}/git/commits/{head_sha}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    let parents = commit["parents"].as_array().expect("the parents");
    assert_eq!(parents.len(), 1, "one parent commit");
    assert_eq!(
        parents[0]["sha"], base_sha,
        "the commit parents the pinned base SHA"
    );
    Ok(VerifiedPr {
        number,
        head_sha,
        body,
    })
}

/// The REAL-GitHub verification of one published PR: the shared envelope,
/// and the diff EXACTLY the requested one-line SMOKE.md change — anything
/// else the model touched fails the run here, before any merge.
async fn verify_pr_on_github(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
    smoke_line: &str,
) -> TestResult<VerifiedPr> {
    let verified = verify_pr_envelope(branch, pr_ref, pr_url, publish_seid, base_sha).await?;

    // the diff is EXACTLY the requested tiny change
    let files = gh_api(&format!(
        "repos/{}/pulls/{number}/files",
        integrated::LIVE_REPOSITORY,
        number = verified.number
    ))
    .await?;
    let files = files.as_array().expect("the PR files");
    assert_eq!(
        files.len(),
        1,
        "the model touched exactly one file: {files:?}"
    );
    assert_eq!(files[0]["filename"], "SMOKE.md");
    let content = gh(&[
        "api",
        &format!(
            "repos/{}/contents/SMOKE.md?ref={head_sha}",
            integrated::LIVE_REPOSITORY,
            head_sha = verified.head_sha
        ),
        "-H",
        "Accept: application/vnd.github.raw+json",
    ])
    .await?;
    assert_eq!(
        content.lines().count(),
        1,
        "SMOKE.md holds exactly one line: {content:?}"
    );
    assert_eq!(
        content.trim_end(),
        smoke_line,
        "SMOKE.md holds exactly the requested line"
    );
    Ok(verified)
}

/// The REAL-GitHub verification of one published EMPTY PR: the shared
/// envelope, the head commit's tree EXACTLY the base commit's tree, and a
/// zero-file diff — the empty change-set is visible on GitHub, never a
/// silent no-op. Returns the verified PR and the base tree SHA (`main` must
/// keep it after the merge).
async fn verify_empty_pr_on_github(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
) -> TestResult<(VerifiedPr, String)> {
    let verified = verify_pr_envelope(branch, pr_ref, pr_url, publish_seid, base_sha).await?;

    // the head tree IS the base tree: the commit changed nothing
    let head_commit = gh_api(&format!(
        "repos/{}/git/commits/{head_sha}",
        integrated::LIVE_REPOSITORY,
        head_sha = verified.head_sha
    ))
    .await?;
    let head_tree = head_commit["tree"]["sha"]
        .as_str()
        .expect("the head tree")
        .to_string();
    let base_commit = gh_api(&format!(
        "repos/{}/git/commits/{base_sha}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    let base_tree = base_commit["tree"]["sha"]
        .as_str()
        .expect("the base tree")
        .to_string();
    assert_eq!(head_tree, base_tree, "the head tree equals the base tree");

    // the diff is EMPTY: zero files — no SMOKE.md, nothing
    let files = gh_api(&format!(
        "repos/{}/pulls/{number}/files",
        integrated::LIVE_REPOSITORY,
        number = verified.number
    ))
    .await?;
    assert_eq!(
        files.as_array().expect("the PR files").len(),
        0,
        "an empty change-set publishes a zero-file diff: {files:?}"
    );
    Ok((verified, base_tree))
}

/// Merges exactly this PR — `sha` is GitHub's optimistic-concurrency
/// precondition: the merge refuses if the head moved since the
/// verification — and returns the merge commit SHA.
async fn merge_pr(number: u64, head_sha: &str) -> TestResult<String> {
    let merged = gh(&[
        "api",
        "-X",
        "PUT",
        &format!("repos/{}/pulls/{number}/merge", integrated::LIVE_REPOSITORY),
        "-f",
        &format!("sha={head_sha}"),
    ])
    .await?;
    let merged: Value = serde_json::from_str(&merged)?;
    assert_eq!(merged["merged"], true, "the PR merged: {merged}");
    Ok(merged["sha"].as_str().unwrap_or_default().to_string())
}

// ---------------------------------------------------------------------------
// The audit reads and the service-log hygiene, through the gateway and the
// engine respectively.
// ---------------------------------------------------------------------------

/// Polls iam's audit trail THROUGH THE GATEWAY until at least one ALLOW
/// entry for the action (and principal, when given) is persisted.
async fn audit_allows(
    admin: &Admin,
    action: &str,
    principal_id: Option<Uuid>,
) -> TestResult<Vec<Value>> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut query = format!("kind=allow&action={action}");
        if let Some(id) = principal_id {
            query.push_str(&format!("&principal_id={id}"));
        }
        let (status, body) = admin.get(&format!("/v0/audit?{query}")).await?;
        if status.is_success() {
            let entries = body["entries"].as_array().cloned().unwrap_or_default();
            if !entries.is_empty() {
                return Ok(entries);
            }
        }
        if attempt > 75 {
            return Err(format!("no allow audit entries for `{action}`").into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Polls iam's audit trail THROUGH THE GATEWAY until the DENY entries of
/// one principal cover every expected action.
async fn audit_denies_cover(
    admin: &Admin,
    principal_id: Uuid,
    expected: &[&str],
) -> TestResult<Vec<Value>> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = admin
            .get(&format!("/v0/audit?kind=deny&principal_id={principal_id}"))
            .await?;
        if status.is_success() {
            let entries = body["entries"].as_array().cloned().unwrap_or_default();
            let covered = expected.iter().all(|action| {
                entries
                    .iter()
                    .any(|entry| entry["action"].as_str() == Some(*action))
            });
            if covered {
                return Ok(entries);
            }
        }
        if attempt > 75 {
            return Err(format!("the denials of {principal_id} never covered {expected:?}").into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The audit and secret hygiene shared by every publishing scenario: the
/// loop's allows are readable in iam's trail, and no secret leaked into any
/// reachable corpus.
async fn assert_loop_audit(admin: &Admin) -> TestResult<()> {
    let decides = audit_allows(
        admin,
        "workitems.items.decide",
        Some(admin.principal_id().await),
    )
    .await?;
    assert!(!decides.is_empty(), "the admin's decide allow is audited");
    let invokes = audit_allows(admin, "workflows.action.invoke", None).await?;
    assert!(
        !invokes.is_empty(),
        "the workflow action invokes are audited"
    );
    Ok(())
}

/// Collects one container's logs (stdout + stderr) as text.
async fn container_logs(docker: &bollard::Docker, name: &str) -> TestResult<String> {
    use futures::StreamExt;
    let mut stream = docker.logs(
        name,
        Some(
            bollard::query_parameters::LogsOptionsBuilder::default()
                .stdout(true)
                .stderr(true)
                .build(),
        ),
    );
    let mut text = String::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("reading the logs of {name} failed: {e}"))?;
        match chunk {
            bollard::container::LogOutput::StdOut { message }
            | bollard::container::LogOutput::StdErr { message }
            | bollard::container::LogOutput::StdIn { message }
            | bollard::container::LogOutput::Console { message } => {
                text.push_str(&String::from_utf8_lossy(&message));
            }
        }
    }
    Ok(text)
}

/// The run's secret hygiene on the service logs: every stack container's
/// logs are scanned BY VALUE for the known credentials (the scan set of the
/// secrets files) and by shape for the GitHub tokens — the failure names
/// the container and the secret KIND, never the value. The downloaded
/// artifact bytes join the corpus.
async fn assert_service_logs_clean(
    docker: &bollard::Docker,
    secrets: &StackSecrets,
    artifacts: &[u8],
) -> TestResult<()> {
    let containers = docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::default()
                .all(true)
                .filters(&std::collections::HashMap::from([(
                    "name".to_string(),
                    vec![format!("{}-", stack_project())],
                )]))
                .build(),
        ))
        .await?;
    assert!(
        !containers.is_empty(),
        "no stack container found — the log scan would be vacuous"
    );
    let mut logs = String::new();
    for container in &containers {
        let name = container
            .names
            .as_ref()
            .and_then(|names| names.first())
            .cloned()
            .unwrap_or_default();
        logs.push_str(&container_logs(docker, name.trim_start_matches('/')).await?);
    }
    let artifacts_text = String::from_utf8_lossy(artifacts);
    for (kind, value) in secrets.scannable() {
        assert!(
            !logs.contains(value.as_str()),
            "{kind} leaked into the service logs"
        );
        assert!(
            !artifacts_text.contains(value.as_str()),
            "{kind} leaked into the run artifacts"
        );
    }
    for (kind, marker) in [
        ("a GitHub installation token", "ghs_"),
        ("a PEM private key", "BEGIN PRIVATE KEY"),
        ("a GitHub App JWT", "eyJhbGciOiJSUzI1NiI"),
    ] {
        assert!(
            !logs.contains(marker),
            "{kind} leaked into the service logs"
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The backup cleanup: bounded to the exact resources the test created —
// the run stop, the story cancel, the exact environment names. Never a
// global prune; nothing on GitHub is touched.
// ---------------------------------------------------------------------------

/// The cleanup guard: on a failure or a panic (any exit that is not a
/// disarmed success), a dedicated thread re-exchanges the admin token,
/// stops the runs, cancels the story and — after a bounded grace for the
/// launcher's own finalize — force-removes the exact environment names.
/// Nothing else is touched.
struct CleanupGuard {
    /// The gateway base URL.
    gateway: String,
    /// The secrets directory (the admin credential is re-read from it —
    /// never held in memory longer than needed, never printed).
    secrets_dir: std::path::PathBuf,
    /// The Docker client.
    docker: bollard::Docker,
    /// The story id, once created.
    story_id: std::sync::Mutex<Option<String>>,
    /// The run ids, once known.
    run_ids: std::sync::Mutex<Vec<Uuid>>,
    /// The exact environment names, once recorded.
    envs: std::sync::Mutex<Vec<EnvNames>>,
    /// Set on success: the guard stands down.
    done: std::sync::atomic::AtomicBool,
}

impl CleanupGuard {
    /// A guard over the stack's coordinates.
    fn new(gateway: &str, docker: &bollard::Docker) -> Self {
        CleanupGuard {
            gateway: gateway.to_string(),
            secrets_dir: workspace_root().join("stack/secrets"),
            docker: docker.clone(),
            story_id: std::sync::Mutex::new(None),
            run_ids: std::sync::Mutex::new(Vec::new()),
            envs: std::sync::Mutex::new(Vec::new()),
            done: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Records the story id.
    fn story(&self, story_id: &str) {
        *self.story_id.lock().expect("the story id") = Some(story_id.to_string());
    }

    /// Records a run id.
    fn run(&self, run_id: Uuid) {
        self.run_ids.lock().expect("the run ids").push(run_id);
    }

    /// Records an environment's exact names.
    fn env(&self, env: EnvNames) {
        self.envs.lock().expect("the envs").push(env);
    }

    /// Stands the guard down (the success path cleaned and proved already).
    fn disarm(&self) {
        self.done.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.done.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let gateway = self.gateway.clone();
        let secrets_dir = self.secrets_dir.clone();
        let docker = self.docker.clone();
        let story_id = self.story_id.lock().expect("the story id").clone();
        let run_ids = self.run_ids.lock().expect("the run ids").clone();
        let envs = self.envs.lock().expect("the envs").clone();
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
                // the admin credential, re-read from the secrets files —
                // never printed
                let username = read_secret_file(&secrets_dir.join("bootstrap/admin-username"));
                let password = read_secret_file(&secrets_dir.join("bootstrap/admin-password"));
                let token = match (username, password) {
                    (Ok(username), Ok(password)) => exchange(&gateway, &username, &password)
                        .await
                        .ok()
                        .map(|(token, _)| token),
                    _ => None,
                };
                if let Some(token) = token {
                    let api = Api::new(&gateway, &token);
                    // stop the runs (best effort — a terminal run answers an
                    // error the cleanup ignores)
                    for run_id in &run_ids {
                        let _ = api
                            .post(&format!("/v0/agents/{run_id}/stop"), &json!({}))
                            .await;
                    }
                    // cancel the story (best effort — a story past the
                    // cancellable statuses refuses, which is fine)
                    if let Some(story_id) = &story_id {
                        let _ = api
                            .post(
                                &format!("/v0/items/{story_id}/transition"),
                                &json!({ "to": "cancelled" }),
                            )
                            .await;
                    }
                    // a bounded grace for the launcher's own finalize
                    let deadline = std::time::Instant::now() + Duration::from_secs(30);
                    loop {
                        let mut gone = true;
                        for env in &envs {
                            if docker.inspect_container(&env.container, None).await.is_ok()
                                || docker.inspect_network(&env.network, None).await.is_ok()
                                || docker.inspect_volume(&env.volume).await.is_ok()
                            {
                                gone = false;
                            }
                        }
                        if gone || std::time::Instant::now() > deadline {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
                // the exact environment names, force-removed — never a
                // global prune
                let docker = match docker.negotiate_version().await {
                    Ok(docker) => docker,
                    Err(e) => {
                        eprintln!("negotiating the engine version for the cleanup failed: {e}");
                        return;
                    }
                };
                for env in &envs {
                    integrated::remove_container_by_name(&docker, &env.container).await;
                    integrated::remove_container_by_name(&docker, &env.boot).await;
                    integrated::remove_network_by_name(&docker, &env.network).await;
                    integrated::remove_volume_by_name(&docker, &env.volume).await;
                }
            });
        })
        .join();
        if done.is_err() {
            eprintln!("the cleanup thread panicked");
        }
    }
}

// ---------------------------------------------------------------------------
// The shared scenario steps — the wiring, the story fixture and the
// verification every live scenario drives. Factored from the happy path;
// not a scenario framework.
// ---------------------------------------------------------------------------

/// A live story fixture: the story and the delegated agent.
struct LiveStory {
    /// The story id.
    story_id: String,
    /// The delegated agent's id.
    agent_id: Uuid,
    /// The delegation id.
    delegation_id: Uuid,
}

/// The story description asking for exactly one marker line in SMOKE.md.
fn description_with_line(smoke_line: &str) -> String {
    format!(
        "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{smoke_line}\n\nDo not create, modify or delete any other file."
    )
}

/// The wiring every scenario shares: the delegation (the human's
/// assign-to-agent journey rides the gateway), the project, the allowlisted
/// repository registration, the epic and the story.
async fn live_story(
    admin: &Admin,
    marker: &str,
    title: &str,
    description: &str,
    acceptance: &str,
) -> TestResult<LiveStory> {
    let (status, delegation) = admin
        .post(
            "/v0/delegations",
            &json!({
                "agent_name": format!("factory-live-{marker}"),
                "scopes": ["events.agent"],
                "ttl_seconds": 3600,
            }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the delegation failed: {status} {delegation}").into());
    }
    let agent_id: Uuid = delegation["agent_id"]
        .as_str()
        .expect("an agent id")
        .parse()?;
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("a delegation id")
        .parse()?;

    let api = Api::new(&admin.base, &admin.token().await);
    let (status, project) = api
        .post("/v0/projects", &json!({ "name": "Factory smoke" }))
        .await?;
    if !status.is_success() {
        return Err(format!("the project create failed: {status} {project}").into());
    }
    let project_id = project["id"].as_str().expect("an id").to_string();
    let (status, body) = api
        .post(
            &format!("/v0/projects/{project_id}/repositories"),
            &json!({ "key": integrated::LIVE_CATALOG_KEY, "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the repository registration failed: {status} {body}").into());
    }
    let epic = integrated::create_epic(&api, &project_id, "Factory smoke").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = integrated::create_story(
        &api,
        &project_id,
        &epic_id,
        title,
        description,
        acceptance,
        integrated::LIVE_CATALOG_KEY,
    )
    .await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    Ok(LiveStory {
        story_id,
        agent_id,
        delegation_id,
    })
}

/// Assigns the story to the agent and waits for the real model's analysis:
/// exactly one proposal with a non-empty body (its text is free-form —
/// only its presence is asserted, never scripted content). Returns the
/// refinement run id.
async fn assign_and_propose(admin: &Admin, story: &LiveStory) -> TestResult<Uuid> {
    let (status, body) = admin
        .post(
            &format!("/v0/items/{}/assign", story.story_id),
            &json!({ "assignee_id": story.agent_id, "delegation_id": story.delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the assignment failed: {status} {body}").into());
    }
    let in_review = wait_item(
        admin,
        &story.story_id,
        "in_review",
        &["ready", "cancelled"],
        Duration::from_secs(15 * 60),
    )
    .await?;
    let proposals = in_review["proposals"].as_array().expect("proposals");
    assert_eq!(proposals.len(), 1, "one proposal: {in_review}");
    assert!(
        proposals[0]["body"]
            .as_str()
            .is_some_and(|body| !body.trim().is_empty()),
        "a non-empty proposal body"
    );
    Ok(proposals[0]["run_id"]
        .as_str()
        .expect("the refinement run id")
        .parse()?)
}

/// Approves the story over the gateway and returns the implementation
/// execution id the decide started.
async fn approve_implementation(admin: &Admin, story_id: &str) -> TestResult<Uuid> {
    let (status, body) = admin
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "implementing");
    Ok(body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?)
}

/// Waits for `pr_review` and asserts the attempt shape: the provider
/// reference, exactly `expected_attempts` attempt rows, and the LAST
/// attempt carrying the pinned base, this execution's deterministic branch
/// and its run id. Returns the detail.
async fn wait_pr_review(
    admin: &Admin,
    story_id: &str,
    execution_id: Uuid,
    base_sha: &str,
    expected_attempts: usize,
) -> TestResult<Value> {
    let run_id = integrated::implement_run_id(execution_id);
    let branch = format!(
        "aioverload/change-{}",
        integrated::publish_seid(execution_id)
    );
    let pr_review = wait_item(
        admin,
        story_id,
        "pr_review",
        &["in_review", "cancelled"],
        Duration::from_secs(60 * 60),
    )
    .await?;
    assert_eq!(pr_review["item"]["current_pr"]["provider"], "github");
    let attempts = pr_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), expected_attempts, "the attempt rows");
    let attempt = &attempts[expected_attempts - 1];
    assert_eq!(
        attempt["base_sha"], base_sha,
        "the snapshot pinned the base"
    );
    assert_eq!(attempt["branch"], branch, "the deterministic branch");
    assert_eq!(attempt["run_id"], run_id.to_string());
    Ok(pr_review)
}

/// The item's PR coordinates (the ref and the url).
fn pr_coordinates(detail: &Value) -> TestResult<(String, String)> {
    Ok((
        detail["item"]["current_pr"]["ref"]
            .as_str()
            .expect("the PR ref")
            .to_string(),
        detail["item"]["current_pr"]["url"]
            .as_str()
            .expect("the PR url")
            .to_string(),
    ))
}

/// The human attestation: approve at `pr_review` → `done`.
async fn attest_done(admin: &Admin, story_id: &str, comment: String) -> TestResult<()> {
    let (status, body) = admin
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true, "comment": comment }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(
        body["status"], "done",
        "the human attestation closes the story"
    );
    Ok(())
}

/// The run record and its change-set artifact through the gateway: the run
/// succeeded, the change-set reads (a small Range read, then the full
/// bytes) and carries EXACTLY the expected changed paths and no deletion.
/// Returns the change-set artifact id and the full bytes (the hygiene scan
/// reads them).
async fn assert_run_change_set(
    admin: &Admin,
    run_id: Uuid,
    expected_paths: &[&str],
) -> TestResult<(String, Vec<u8>)> {
    let (status, record) = admin.get(&format!("/v0/agents/{run_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{record}");
    assert_eq!(record["status"], "succeeded", "the implement run: {record}");
    let artifacts = record["artifacts"].as_array().expect("the artifacts");
    assert!(!artifacts.is_empty(), "the run recorded artifacts");
    let change_set_artifact = artifacts
        .iter()
        .find(|artifact| artifact["kind"] == "change-set")
        .expect("the change-set artifact");
    let change_set_id = change_set_artifact["id"]
        .as_str()
        .expect("an artifact id")
        .to_string();
    let (status, head) = read_artifact(admin, run_id, &change_set_id, Some("bytes=0-15")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::PARTIAL_CONTENT,
        "the Range read answers 206"
    );
    assert!(
        !head.is_empty() && head.len() <= 16,
        "the Range read is bounded: {} bytes",
        head.len()
    );
    let (status, change_set_bytes) = read_artifact(admin, run_id, &change_set_id, None).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the full artifact read");
    let change_set: aioverload_events::action::ChangeSet =
        serde_json::from_slice(&change_set_bytes)?;
    let mut paths: Vec<&str> = change_set
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    paths.sort_unstable();
    let mut expected = expected_paths.to_vec();
    expected.sort_unstable();
    assert_eq!(
        paths, expected,
        "the change-set carries exactly the expected files"
    );
    assert!(
        change_set.deletions.is_empty(),
        "no deletion: {change_set:?}"
    );
    Ok((change_set_id, change_set_bytes))
}

/// A few events of the run's output stream through the gateway (the run is
/// terminal: the durable replay ends by itself — no indefinite wait).
async fn assert_output_stream(admin: &Admin, run_id: Uuid) -> TestResult<()> {
    let output = read_output_head(admin, run_id, 64 * 1024).await?;
    let output_text = String::from_utf8_lossy(&output);
    let frames: Vec<&str> = output_text
        .split("\n\n")
        .map(str::trim)
        .filter(|frame| !frame.is_empty())
        .collect();
    assert!(
        !frames.is_empty(),
        "the output stream replays the run's events"
    );
    let first: Value = serde_json::from_str(frames[0])?;
    assert!(
        first["seq"].as_i64().is_some(),
        "a sequenced run event: {first}"
    );
    Ok(())
}

/// Zero residual environment: every named run's exact engine names are
/// gone (the launcher's finalize destroyed them), and no container carries
/// any of the run ids.
async fn assert_envs_gone_for_runs(
    admin: &Admin,
    docker: &bollard::Docker,
    run_ids: &[Uuid],
) -> TestResult<()> {
    let mut envs = Vec::new();
    for run_id in run_ids {
        let (status, record) = admin.get(&format!("/v0/agents/{run_id}")).await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{record}");
        if let Some(env_id) = record["env_id"].as_str().and_then(|id| id.parse().ok()) {
            envs.push(EnvNames::of(*run_id, env_id));
        }
    }
    integrated::assert_envs_gone(docker, &envs).await;
    for run_id in run_ids {
        let leftover = docker
            .list_containers(Some(
                bollard::query_parameters::ListContainersOptionsBuilder::default()
                    .all(true)
                    .filters(&std::collections::HashMap::from([(
                        "name".to_string(),
                        vec![run_id.to_string()],
                    )]))
                    .build(),
            ))
            .await?;
        assert!(
            leftover.is_empty(),
            "no container carries the run id {run_id} after the finalize: {leftover:?}"
        );
    }
    Ok(())
}

/// The shared opening of every scenario: the lock, the guard, the secrets,
/// the preflight, the engine client, the cleanup guard and the admin.
struct LiveCtx {
    /// The gateway base URL.
    gateway: String,
    /// The pinned base SHA (main's head at the preflight).
    base_sha: String,
    /// The secrets and the scan set.
    secrets: StackSecrets,
    /// The Docker client.
    docker: bollard::Docker,
    /// The admin client.
    admin: Admin,
    /// The backup cleanup guard.
    guard: CleanupGuard,
}

impl LiveCtx {
    /// Boots the shared context — before ANY effect.
    async fn open() -> TestResult<LiveCtx> {
        let gateway = gateway_base();
        integrated::require_live_repository(integrated::LIVE_REPOSITORY)?;
        let secrets = load_secrets()?;
        let base_sha = preflight(&gateway).await?;
        let docker = support::docker().await?;
        let guard = CleanupGuard::new(&gateway, &docker);
        let admin =
            Admin::login(&gateway, &secrets.admin_username, &secrets.admin_password).await?;
        Ok(LiveCtx {
            gateway,
            base_sha,
            secrets,
            docker,
            admin,
            guard,
        })
    }
}

// ---------------------------------------------------------------------------
// Scenario 1 — the happy path plus the unauthorized denial.
// ---------------------------------------------------------------------------

/// The happy path, end to end: admin exchange via the gateway → delegation
/// → project + allowlisted repository registration → Epic/Story → assign →
/// the real Kimi proposal → approve → the isolated implementation run
/// (inspected live) → exactly one PR on the allowlisted repository → the
/// full verification → the manual merge of ONLY that PR → Story done. Then
/// the unauthorized denial, with NO new model run: an outsider human
/// (created by the admin through the gateway) is refused on the Story's
/// item, execution, run, artifact and output — no effect, audited denials —
/// while the admin/initiator keeps access. Zero residual environment.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real Compose stack, the real GitHub App and the real Kimi model — boot the stack (stack/up.sh), restore the secrets, then run explicitly (see stack/README.md, \"The live stack smoke\")"]
async fn live_stack_story_to_pull_request() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let ctx = LiveCtx::open().await?;
    let admin = &ctx.admin;

    // the story: a deterministic, tiny, non-empty change (the run-unique
    // line keeps the diff non-empty even after a previous merged smoke)
    let marker = Uuid::now_v7().simple().to_string();
    let smoke_line = format!("AiOverload factory smoke: {marker}");
    let story = live_story(
        admin,
        &marker,
        "Factory smoke: write SMOKE.md",
        &description_with_line(&smoke_line),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    ctx.guard.story(&story.story_id);

    // assign → the real model's analysis lands a proposal
    let refinement_run_id = assign_and_propose(admin, &story).await?;
    ctx.guard.run(refinement_run_id);

    // approve → the implementation starts (snapshot → the real model edits
    // the seeded workspace → the connector publishes)
    let execution_id = approve_implementation(admin, &story.story_id).await?;
    let run_id = integrated::implement_run_id(execution_id);
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    ctx.guard.run(run_id);

    // the run is live: its environment exists — inspect it while the model
    // turn is still open (no socket, no privilege, no credential, an
    // internal network)
    let (env_id, _) = wait_run_env(admin, run_id, Duration::from_secs(10 * 60)).await?;
    let env = EnvNames::of(run_id, env_id);
    ctx.guard.env(env.clone());
    inspect_agent_env(&ctx.docker, &env, &ctx.secrets).await?;

    // the publish lands the story at pr_review
    let pr_review = wait_pr_review(admin, &story.story_id, execution_id, &ctx.base_sha, 1).await?;
    assert_eq!(
        integrated::activity_kinds(&pr_review),
        vec![
            "created",
            "assigned",
            "proposal_recorded",
            "decided",
            "implementation_recorded"
        ],
        "the activity at pr_review"
    );
    let (pr_ref, pr_url) = pr_coordinates(&pr_review)?;

    // the REAL-GitHub verification: exactly one PR, the branch, the base,
    // the parent, the effect marker, the exact one-line diff
    let verified = verify_pr_on_github(
        &branch,
        &pr_ref,
        &pr_url,
        publish_seid,
        &ctx.base_sha,
        &smoke_line,
    )
    .await?;

    // the run record, the change-set artifact and the output stream,
    // through the gateway
    let (change_set_id, change_set_bytes) =
        assert_run_change_set(admin, run_id, &["SMOKE.md"]).await?;
    assert_output_stream(admin, run_id).await?;
    assert_loop_audit(admin).await?;

    // merge ONLY this PR — the verified head SHA is the merge precondition
    // — then the human attestation closes the story
    let merge_sha = merge_pr(verified.number, &verified.head_sha).await?;
    attest_done(
        admin,
        &story.story_id,
        format!("merged on GitHub: {pr_url}"),
    )
    .await?;

    // the unauthorized denial, with NO new model run: an outsider human,
    // created by the admin through the gateway, is refused on every face of
    // this Story — no effect, audited denials
    let outsider_name = format!("outsider-{marker}");
    let outsider_password = format!("outsider-{}-password", Uuid::now_v7().simple());
    let (status, created) = admin
        .post(
            "/v0/principals",
            &json!({ "kind": "human", "name": outsider_name, "password": outsider_password }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the outsider creation failed: {status} {created}").into());
    }
    let outsider_id: Uuid = created["id"].as_str().expect("an id").parse()?;
    let (outsider_token, _) = exchange(&ctx.gateway, &outsider_name, &outsider_password).await?;
    let outsider = Api::new(&ctx.gateway, &outsider_token);
    for (face, path) in [
        ("item", format!("/v0/items/{}", story.story_id)),
        ("execution", format!("/v0/executions/{execution_id}")),
        ("run", format!("/v0/agents/{run_id}")),
        (
            "artifact",
            format!("/v0/agents/{run_id}/artifacts/{change_set_id}"),
        ),
        ("output", format!("/v0/agents/{run_id}/output")),
    ] {
        let (status, _) = outsider.get(&path).await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "the outsider's {face} read is denied"
        );
    }
    // no effect: the story stands done, its activity unchanged
    let (status, detail) = admin.get(&format!("/v0/items/{}", story.story_id)).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(
        detail["item"]["status"], "done",
        "the outsider changed nothing"
    );
    assert_eq!(
        integrated::activity_kinds(&detail),
        vec![
            "created",
            "assigned",
            "proposal_recorded",
            "decided",
            "implementation_recorded",
            "decided"
        ],
        "the activity after the outsider's denials"
    );
    // the denials are audited, one per face
    let denies = audit_denies_cover(
        admin,
        outsider_id,
        &[
            "workitems.items.get",
            "workflows.executions.get",
            "launcher.agents.read",
            "launcher.agents.output",
        ],
    )
    .await?;
    assert!(!denies.is_empty(), "the outsider's denials are audited");
    // the admin/initiator keeps access (the members arm of the initiator
    // visibility, and the org-admin role)
    let (status, _) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the initiator reads the execution"
    );
    let (status, _) = admin.get(&format!("/v0/agents/{run_id}")).await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the initiator reads the run"
    );

    // zero residual environment, then the run's secret hygiene
    assert_envs_gone_for_runs(admin, &ctx.docker, &[refinement_run_id, run_id]).await?;
    assert_service_logs_clean(&ctx.docker, &ctx.secrets, &change_set_bytes).await?;

    // the evidence — non-secret only (the merged PR stays on the
    // repository as the run's artifact; nothing on GitHub is deleted)
    eprintln!("=== live stack smoke evidence (happy path + denial) ===");
    eprintln!("story: {}", story.story_id);
    eprintln!("execution: {execution_id}");
    eprintln!("refinement run: {refinement_run_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {}", ctx.base_sha);
    eprintln!("pull request: #{} {pr_url}", verified.number);
    eprintln!("merge commit: {merge_sha}");
    eprintln!("outsider (denied, audited): {outsider_id}");

    ctx.guard.disarm();
    Ok(())
}

// ---------------------------------------------------------------------------
// Scenario 2 — the review-feedback second attempt.
// ---------------------------------------------------------------------------

/// A story driven to `pr_review`, an empty/whitespace reject refused (the
/// house 422) without starting anything, then a reject WITH a concrete
/// comment requesting new content — a SECOND implementation starts (seq 2,
/// a new execution, a new deterministic branch), exactly one NEW PR
/// appears, the first PR stays open and byte-untouched, the second PR
/// passes the full verification, ONLY the second is merged, and the human
/// attestation closes the story. The first PR stays open on the repository
/// as the run's evidence.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real Compose stack, the real GitHub App and the real Kimi model — boot the stack (stack/up.sh), restore the secrets, then run explicitly (see stack/README.md, \"The live stack smoke\")"]
async fn live_stack_review_feedback_second_attempt() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let ctx = LiveCtx::open().await?;
    let admin = &ctx.admin;

    // the first attempt's story; the feedback will request the second,
    // run-unique line
    let first_line = format!(
        "AiOverload factory smoke: {} (first attempt)",
        Uuid::now_v7().simple()
    );
    let second_line = format!(
        "AiOverload factory smoke: {} (second attempt)",
        Uuid::now_v7().simple()
    );
    let marker = Uuid::now_v7().simple().to_string();
    let story = live_story(
        admin,
        &marker,
        "Factory smoke: revise SMOKE.md",
        &description_with_line(&first_line),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    ctx.guard.story(&story.story_id);
    let refinement_run_id = assign_and_propose(admin, &story).await?;
    ctx.guard.run(refinement_run_id);

    // the first implementation lands its PR, fully verified — and LEFT OPEN
    let first_execution = approve_implementation(admin, &story.story_id).await?;
    let first_run_id = integrated::implement_run_id(first_execution);
    let first_seid = integrated::publish_seid(first_execution);
    let first_branch = format!("aioverload/change-{first_seid}");
    ctx.guard.run(first_run_id);
    let (env_id, _) = wait_run_env(admin, first_run_id, Duration::from_secs(10 * 60)).await?;
    let env = EnvNames::of(first_run_id, env_id);
    ctx.guard.env(env.clone());
    inspect_agent_env(&ctx.docker, &env, &ctx.secrets).await?;
    let first_review =
        wait_pr_review(admin, &story.story_id, first_execution, &ctx.base_sha, 1).await?;
    let (first_ref, first_url) = pr_coordinates(&first_review)?;
    let first = verify_pr_on_github(
        &first_branch,
        &first_ref,
        &first_url,
        first_seid,
        &ctx.base_sha,
        &first_line,
    )
    .await?;

    // an empty or whitespace-only reject is the house 422 (HTTP 400) and
    // starts nothing
    for comment in ["", "   "] {
        let (status, body) = admin
            .post(
                &format!("/v0/items/{}/decide", story.story_id),
                &json!({ "approved": false, "comment": comment }),
            )
            .await?;
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "an empty/whitespace reject is a 422: {body}"
        );
    }
    let (_, detail) = admin.get(&format!("/v0/items/{}", story.story_id)).await?;
    assert_eq!(detail["item"]["status"], "pr_review", "nothing committed");
    assert_eq!(detail["item"]["implementation_seq"], 1, "no new execution");
    assert_eq!(
        detail["attempts"].as_array().expect("attempts").len(),
        1,
        "no new attempt"
    );

    // reject with the concrete feedback → a SECOND attempt starts
    let feedback = format!(
        "The SMOKE.md content is wrong. Update SMOKE.md to contain exactly this one line instead:\n\n{second_line}\n\nDo not create, modify or delete any other file."
    );
    let (status, body) = admin
        .post(
            &format!("/v0/items/{}/decide", story.story_id),
            &json!({ "approved": false, "comment": feedback }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "implementing");
    assert_eq!(body["implementation_seq"], 2, "a new seq");
    let second_execution: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    assert_ne!(first_execution, second_execution, "a new execution id");
    let second_run_id = integrated::implement_run_id(second_execution);
    let second_seid = integrated::publish_seid(second_execution);
    let second_branch = format!("aioverload/change-{second_seid}");
    ctx.guard.run(second_run_id);
    let (env_id, _) = wait_run_env(admin, second_run_id, Duration::from_secs(10 * 60)).await?;
    ctx.guard.env(EnvNames::of(second_run_id, env_id));

    // the second implementation lands a SECOND PR on the NEW branch
    let second_review =
        wait_pr_review(admin, &story.story_id, second_execution, &ctx.base_sha, 2).await?;
    assert_eq!(
        second_review["item"]["implementation_seq"], 2,
        "the detail carries the new seq"
    );
    let attempts = second_review["attempts"].as_array().expect("attempts");
    assert_eq!(
        attempts[1]["input"]["review_feedback"], feedback,
        "the comment is the new attempt's feedback"
    );
    assert_eq!(
        attempts[0]["branch"], first_branch,
        "the first attempt's row is untouched"
    );
    assert_ne!(first_branch, second_branch, "a new deterministic branch");
    let (second_ref, second_url) = pr_coordinates(&second_review)?;

    // the FIRST PR is untouched: still open, same head, same body
    let first_now = gh_api(&format!(
        "repos/{}/pulls/{}",
        integrated::LIVE_REPOSITORY,
        first.number
    ))
    .await?;
    assert_eq!(first_now["state"], "open", "the first PR stays open");
    assert_eq!(
        first_now["head"]["sha"], first.head_sha,
        "the first PR's head is unchanged"
    );
    assert_eq!(
        first_now["body"].as_str().unwrap_or_default(),
        first.body,
        "the first PR's body is unchanged"
    );

    // the SECOND PR passes the full verification (exactly one open PR on
    // the new branch, base, parent, marker, exact diff)
    assert_ne!(first.number.to_string(), second_ref, "a NEW PR");
    let second = verify_pr_on_github(
        &second_branch,
        &second_ref,
        &second_url,
        second_seid,
        &ctx.base_sha,
        &second_line,
    )
    .await?;

    // merge ONLY the second PR; the first stays open as the evidence
    let merge_sha = merge_pr(second.number, &second.head_sha).await?;
    attest_done(
        admin,
        &story.story_id,
        format!("merged on GitHub: {second_url}"),
    )
    .await?;

    // the loop hygiene and zero residual environment (three runs)
    assert_loop_audit(admin).await?;
    let (_, change_set_bytes) = assert_run_change_set(admin, second_run_id, &["SMOKE.md"]).await?;
    assert_envs_gone_for_runs(
        admin,
        &ctx.docker,
        &[refinement_run_id, first_run_id, second_run_id],
    )
    .await?;
    assert_service_logs_clean(&ctx.docker, &ctx.secrets, &change_set_bytes).await?;

    // the evidence — non-secret only (both PRs stay on the repository:
    // the second merged, the first open and untouched)
    eprintln!("=== live stack smoke evidence (review feedback) ===");
    eprintln!("story: {}", story.story_id);
    eprintln!("first execution: {first_execution}");
    eprintln!(
        "first pull request (left open): #{} {first_url}",
        first.number
    );
    eprintln!("second execution: {second_execution}");
    eprintln!("second implement run: {second_run_id}");
    eprintln!("second branch: {second_branch}");
    eprintln!("base sha: {}", ctx.base_sha);
    eprintln!("merged pull request: #{} {second_url}", second.number);
    eprintln!("merge commit: {merge_sha}");

    ctx.guard.disarm();
    Ok(())
}

// ---------------------------------------------------------------------------
// Scenario 3 — the in-flight cancel.
// ---------------------------------------------------------------------------

/// A story approved into implementation is cancelled the moment its EXACT
/// implement run records its environment — the run is provably live, its
/// model turn still open — so the cancel chain is exercised for real: the
/// story commits `cancelled`, the authoritative execution ends `cancelled`,
/// the launcher run stops, the exact environment disappears, NO branch and
/// NO PR ever appear for the deterministic publish branch, and the chain
/// settles exactly once without ever resurrecting the story. A run that
/// reached the publish first fails the stopped/no-branch/no-PR assertions —
/// the scenario never silently accepts the orphan race.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real Compose stack, the real GitHub App and the real Kimi model — boot the stack (stack/up.sh), restore the secrets, then run explicitly (see stack/README.md, \"The live stack smoke\")"]
async fn live_stack_cancel_mid_implementation() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let ctx = LiveCtx::open().await?;
    let admin = &ctx.admin;

    let marker = Uuid::now_v7().simple().to_string();
    let smoke_line = format!("AiOverload factory smoke: {marker}");
    let story = live_story(
        admin,
        &marker,
        "Factory smoke: cancel me mid-run",
        &description_with_line(&smoke_line),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    ctx.guard.story(&story.story_id);
    let refinement_run_id = assign_and_propose(admin, &story).await?;
    ctx.guard.run(refinement_run_id);

    // approve → the implementation starts
    let execution_id = approve_implementation(admin, &story.story_id).await?;
    let run_id = integrated::implement_run_id(execution_id);
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    ctx.guard.run(run_id);

    // the EXACT implement run's environment is recorded — the run is live,
    // its model turn still open
    let (env_id, _) = wait_run_env(admin, run_id, Duration::from_secs(10 * 60)).await?;
    let env = EnvNames::of(run_id, env_id);
    ctx.guard.env(env.clone());

    // cancel immediately: the story commits `cancelled`
    let (status, body) = admin
        .post(
            &format!("/v0/items/{}/transition", story.story_id),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(
        body["status"], "cancelled",
        "the story committed the cancel"
    );

    // the authoritative execution ends `cancelled`, the run stops, the
    // exact environment disappears (each wait fails fast if the run
    // finished first — the missed window is a failure, never the orphan
    // race)
    wait_execution_status(admin, execution_id, "cancelled").await?;
    wait_run_stopped(admin, run_id).await?;
    wait_envs_gone(&ctx.docker, std::slice::from_ref(&env)).await?;

    // no publish ever ran: no change branch, no PR
    let owner = integrated::LIVE_REPOSITORY
        .split('/')
        .next()
        .expect("the owner");
    let reference = gh_api_absent(&format!(
        "repos/{}/git/ref/heads/{branch}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    assert!(
        reference.is_none(),
        "no change branch for a cancelled implementation: {reference:?}"
    );
    let prs = gh_api(&format!(
        "repos/{}/pulls?state=all&head={owner}:{branch}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    assert_eq!(
        prs.as_array().expect("the PR list").len(),
        0,
        "no PR for a cancelled implementation"
    );

    // the chain settles (`cancel_settled` in the activity); after two
    // reconciler sweeps (the stack's interval is 15 s) the story must still
    // be cancelled, with exactly one settle row and no failure row
    wait_cancel_settled(admin, &story.story_id).await?;
    tokio::time::sleep(Duration::from_secs(35)).await;
    let (_, detail) = admin.get(&format!("/v0/items/{}", story.story_id)).await?;
    assert_eq!(detail["item"]["status"], "cancelled", "never resurrected");
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        !activity.iter().any(|row| row["kind"] == "cancel_failed"),
        "the cancel chain answered Ok: {activity:?}"
    );
    assert_eq!(
        activity
            .iter()
            .filter(|row| row["kind"] == "cancel_settled")
            .count(),
        1,
        "the chain settled exactly once: {activity:?}"
    );

    // the cancel is audited; a cancelled run owes no change-set artifact,
    // so the publishing scenarios' artifact assertion does not apply here
    let transitions = audit_allows(
        admin,
        "workitems.items.transition",
        Some(admin.principal_id().await),
    )
    .await?;
    assert!(!transitions.is_empty(), "the cancel transition is audited");
    assert_service_logs_clean(&ctx.docker, &ctx.secrets, b"").await?;

    // the evidence — non-secret only (nothing was published; the cancelled
    // story is the whole trace)
    eprintln!("=== live stack smoke evidence (cancel) ===");
    eprintln!("story: {}", story.story_id);
    eprintln!("execution: {execution_id} (cancelled)");
    eprintln!("implement run: {run_id} (stopped)");
    eprintln!("branch never published: {branch}");

    ctx.guard.disarm();
    Ok(())
}

// ---------------------------------------------------------------------------
// Scenario 4 — the empty change-set.
// ---------------------------------------------------------------------------

/// The story asks the model to change NOTHING and still write the manifest
/// with empty lists — the run succeeds with an honest empty change-set, the
/// publish opens a REAL PR whose commit tree equals the base tree (a
/// visible zero-file diff, never a silent no-op), ONLY that PR is merged,
/// `main`'s tree is unchanged by the merge, and the human attestation
/// closes the story.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real Compose stack, the real GitHub App and the real Kimi model — boot the stack (stack/up.sh), restore the secrets, then run explicitly (see stack/README.md, \"The live stack smoke\")"]
async fn live_stack_empty_change_set() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let ctx = LiveCtx::open().await?;
    let admin = &ctx.admin;

    let marker = Uuid::now_v7().simple().to_string();
    let story = live_story(
        admin,
        &marker,
        "Factory smoke: an intentional no-op",
        "This is an intentional no-op change: do NOT create, modify or delete any file in the workspace. Only write the change-set manifest at .aioverload/changes.json containing exactly {\"changed\": [], \"deleted\": []} (both lists empty), then finish.",
        "No file was created, modified or deleted; the change-set manifest lists empty changed and deleted lists.",
    )
    .await?;
    ctx.guard.story(&story.story_id);
    let refinement_run_id = assign_and_propose(admin, &story).await?;
    ctx.guard.run(refinement_run_id);

    // approve → the implementation runs and publishes the empty change-set
    let execution_id = approve_implementation(admin, &story.story_id).await?;
    let run_id = integrated::implement_run_id(execution_id);
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    ctx.guard.run(run_id);
    let (env_id, _) = wait_run_env(admin, run_id, Duration::from_secs(10 * 60)).await?;
    let env = EnvNames::of(run_id, env_id);
    ctx.guard.env(env.clone());
    inspect_agent_env(&ctx.docker, &env, &ctx.secrets).await?;
    let pr_review = wait_pr_review(admin, &story.story_id, execution_id, &ctx.base_sha, 1).await?;
    let (pr_ref, pr_url) = pr_coordinates(&pr_review)?;

    // the change-set artifact exists and is EXACTLY the empty set
    let (_, change_set_bytes) = assert_run_change_set(admin, run_id, &[]).await?;

    // the REAL-GitHub verification: the envelope, the tree equality, the
    // zero-file diff
    let (verified, base_tree) =
        verify_empty_pr_on_github(&branch, &pr_ref, &pr_url, publish_seid, &ctx.base_sha).await?;

    // merge ONLY this PR; the empty merge leaves main's tree unchanged
    let merge_sha = merge_pr(verified.number, &verified.head_sha).await?;
    let main = gh_api(&format!(
        "repos/{}/git/ref/heads/main",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    let main_head = main["object"]["sha"]
        .as_str()
        .expect("the main head")
        .to_string();
    let main_commit = gh_api(&format!(
        "repos/{}/git/commits/{main_head}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    assert_eq!(
        main_commit["tree"]["sha"].as_str().expect("the main tree"),
        base_tree,
        "the empty merge left main's tree unchanged"
    );

    // the human attestation — the empty PR is visible and accepted, never
    // a silent no-op
    attest_done(
        admin,
        &story.story_id,
        format!("merged on GitHub (empty change-set, zero-file diff): {pr_url}"),
    )
    .await?;

    // the loop hygiene and zero residual environment
    assert_loop_audit(admin).await?;
    assert_envs_gone_for_runs(admin, &ctx.docker, &[refinement_run_id, run_id]).await?;
    assert_service_logs_clean(&ctx.docker, &ctx.secrets, &change_set_bytes).await?;

    // the evidence — non-secret only
    eprintln!("=== live stack smoke evidence (empty change-set) ===");
    eprintln!("story: {}", story.story_id);
    eprintln!("execution: {execution_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {}", ctx.base_sha);
    eprintln!("base tree (unchanged): {base_tree}");
    eprintln!("pull request: #{} {pr_url}", verified.number);
    eprintln!("merge commit: {merge_sha}");

    ctx.guard.disarm();
    Ok(())
}

// ---------------------------------------------------------------------------
// Scenario 5 — the ADR-0035/ADR-0036 external issue import (R3).
// ---------------------------------------------------------------------------

/// Creates one delegation through the given human face and returns the
/// agent and delegation ids (the human's OWN delegation — the import
/// scenario's member assigns with it, never with a third party's).
async fn create_delegation(client: &Admin, agent_name: &str) -> TestResult<(Uuid, Uuid)> {
    let (status, delegation) = client
        .post(
            "/v0/delegations",
            &json!({
                "agent_name": agent_name,
                "scopes": ["events.agent"],
                "ttl_seconds": 3600,
            }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the delegation failed: {status} {delegation}").into());
    }
    Ok((
        delegation["agent_id"]
            .as_str()
            .expect("an agent id")
            .parse()?,
        delegation["delegation_id"]
            .as_str()
            .expect("a delegation id")
            .parse()?,
    ))
}

/// The one active project registering the live catalog key (ADR-0035 §4 —
/// the import's own resolution rule): reuses the single existing
/// registration (a re-run on the same stack converges instead of
/// duplicating), creates the project and registers the key when none
/// exists, and refuses loudly on any other shape — the scenario never
/// creates the ambiguity the import refuses, and it never deletes,
/// archives or restores anything.
async fn import_project(admin: &Admin) -> TestResult<String> {
    let (status, projects) = admin.get("/v0/projects").await?;
    if !status.is_success() {
        return Err(format!("the project list failed: {status} {projects}").into());
    }
    let mut registering = Vec::new();
    for project in projects.as_array().cloned().unwrap_or_default() {
        let id = project["id"].as_str().expect("an id").to_string();
        let (status, detail) = admin.get(&format!("/v0/projects/{id}")).await?;
        if !status.is_success() {
            return Err(format!("the project read failed: {status} {detail}").into());
        }
        let registered = detail["repositories"].as_array().is_some_and(|repos| {
            repos
                .iter()
                .any(|repo| repo["key"] == integrated::LIVE_CATALOG_KEY)
        });
        if registered {
            let status = project["status"].as_str().unwrap_or_default().to_string();
            registering.push((id, status));
        }
    }
    match registering.as_slice() {
        [] => {
            let (status, project) = admin
                .post("/v0/projects", &json!({ "name": "Factory import smoke" }))
                .await?;
            if !status.is_success() {
                return Err(format!("the project create failed: {status} {project}").into());
            }
            let project_id = project["id"].as_str().expect("an id").to_string();
            let (status, body) = admin
                .post(
                    &format!("/v0/projects/{project_id}/repositories"),
                    &json!({ "key": integrated::LIVE_CATALOG_KEY, "provider": "github" }),
                )
                .await?;
            if !status.is_success() {
                return Err(format!("the repository registration failed: {status} {body}").into());
            }
            Ok(project_id)
        }
        [(id, status)] if status == "active" => Ok(id.clone()),
        rows => Err(format!(
            "the live import needs exactly one active project registering the `{}` key (ADR-0035 §4) — found {} {rows:?}; clean the registrations up explicitly, the scenario never deletes anything",
            integrated::LIVE_CATALOG_KEY,
            rows.len()
        )
        .into()),
    }
}

/// Polls the item detail through the given face until the import lands
/// (the read answers 200) — before it exists the read is a denial or a
/// 404, both tolerated. The timeout names the operational suspicion (the
/// App webhook, the tunnel), never a secret.
async fn wait_imported_item(member: &Admin, story_id: &str, budget: Duration) -> TestResult<Value> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        let (status, body) = member.get(&format!("/v0/items/{story_id}")).await?;
        if status.is_success() {
            return Ok(body);
        }
        if std::time::Instant::now() > deadline {
            return Err(format!(
                "the imported item never appeared through the gateway (last read {status}): is the GitHub App webhook active and pointing at the live tunnel URL? A manual redelivery of the issue's `opened` delivery re-drives the import safely (the upsert is idempotent by the deterministic id)"
            )
            .into());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// Polls the item detail until its title matches (a fresher external edit
/// applied). No fallback status is watched: an external edit never moves
/// the internal status, so there is nothing to bail on.
async fn wait_item_title(
    member: &Admin,
    story_id: &str,
    want: &str,
    budget: Duration,
) -> TestResult<Value> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        let (status, body) = member.get(&format!("/v0/items/{story_id}")).await?;
        if status.is_success() && body["item"]["title"].as_str() == Some(want) {
            return Ok(body);
        }
        if std::time::Instant::now() > deadline {
            return Err(format!("the item title never became `{want}`: {body}").into());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// The ADR-0035 §8 live proof, end to end on the real stack: a REAL GitHub
/// issue on the allowlisted repository travels the real App webhook
/// delivery — through the operator's tunnel to the gateway's forwardAuth,
/// the connector's import family, the durable JetStream accept and the
/// guarded workitems upsert — and lands as ONE deterministic import Epic +
/// ready Story with the machine reporter and the external reference
/// matching the issue's id/number/url. A disposable NON-ADMIN project
/// member then drives the existing guarded APIs (never the in-process
/// stack, never a hand-signed delivery): the project list and item detail
/// through the members arm, the assignment with their OWN delegation, the
/// refinement execution/run followed as the persisted initiator
/// (ADR-0035 §5), the human approval, the implementation run with its
/// artifacts and output, exactly ONE real Kimi PR verified on the real
/// GitHub (head/base/parent/diff/marker), the manual merge of ONLY that PR
/// and the human attestation to `done`. A real external edit after a safe
/// timestamp margin then moves ONLY the imported fields — the internal
/// state never resets — and the issue stays OPEN (no auto-close), with no
/// second PR and no platform merge. The outsider is denied on every face
/// and the denials are audited; the disposable principals are disabled
/// afterwards (the established portal-tester practice — never deleted),
/// and nothing on GitHub is ever deleted: the issue, the merged PR and its
/// branch stay as the run's evidence.
///
/// Prerequisites beyond the other scenarios': the GitHub App's webhook is
/// ACTIVE and points at a live tunnel to this stack's gateway (the
/// orchestrator's activation step — without it the import wait times out
/// naming exactly that), and the stack's connector catalog carries the
/// allowlisted repository with `import_issues = true` (the committed
/// config).
///
/// Remains for the operator UI (never faked here): the Portal's RENDERING
/// of the external reference in the browser — the data assertions below
/// cover the guarded API the Portal reads, and the client-side view logic
/// is unit-tested in `aioverload-portal/tests-js`; the visual check stays
/// a manual recipe.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real Compose stack, the real GitHub App webhook and the real Kimi model — boot the stack (stack/up.sh), restore the secrets, activate the App webhook at the live tunnel URL, then run explicitly (see stack/README.md, \"The live stack smoke\")"]
async fn live_stack_external_issue_import() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let ctx = LiveCtx::open().await?;
    let admin = &ctx.admin;

    // ---- the setup, BEFORE any GitHub effect: the project + repository
    // key (exactly one active — the import resolves through it), the
    // disposable non-admin member (a project member) and the outsider
    let marker = Uuid::now_v7().simple().to_string();
    let project_id = import_project(admin).await?;
    let project_uuid: Uuid = project_id.parse()?;

    let member_name = format!("import-member-{marker}");
    let member_password = format!("import-member-{}-password", Uuid::now_v7().simple());
    let (status, created) = admin
        .post(
            "/v0/principals",
            &json!({
                "kind": "human",
                "name": member_name,
                "password": member_password,
                "scopes": ["events.agent", "events.run"],
            }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the member creation failed: {status} {created}").into());
    }
    let member_id: Uuid = created["id"].as_str().expect("an id").parse()?;
    let (status, body) = admin
        .post(
            &format!("/v0/projects/{project_id}/members"),
            &json!({ "principal_id": member_id }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the member joins the project: {body}"
    );

    let outsider_name = format!("import-outsider-{marker}");
    let outsider_password = format!("import-outsider-{}-password", Uuid::now_v7().simple());
    let (status, created) = admin
        .post(
            "/v0/principals",
            &json!({ "kind": "human", "name": outsider_name, "password": outsider_password }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the outsider creation failed: {status} {created}").into());
    }
    let outsider_id: Uuid = created["id"].as_str().expect("an id").parse()?;

    // the connector's machine principal — the imported items' reporter
    let (status, principals) = admin.get("/v0/principals").await?;
    if !status.is_success() {
        return Err(format!("the principals list failed: {status} {principals}").into());
    }
    let connector_id: Uuid = principals
        .as_array()
        .expect("the principals")
        .iter()
        .find(|principal| principal["name"] == "github-connector" && principal["kind"] == "machine")
        .and_then(|principal| principal["id"].as_str())
        .expect("the github-connector machine principal")
        .parse()?;

    // ---- the REAL issue on the allowlisted repository (the first GitHub
    // effect): the body is the tiny SMOKE.md instruction the imported
    // Story's description carries; the existing `bug` label proves the
    // labels import as data
    let smoke_line = format!("AiOverload factory import smoke: {marker}");
    let title = "Factory import smoke: write SMOKE.md";
    let issue_body = description_with_line(&smoke_line);
    let issue_url = gh(&[
        "issue",
        "create",
        "--repo",
        integrated::LIVE_REPOSITORY,
        "--title",
        title,
        "--body",
        &issue_body,
        "--label",
        "bug",
    ])
    .await?;
    let issue_number: u64 = issue_url
        .trim()
        .rsplit('/')
        .next()
        .and_then(|tail| tail.parse().ok())
        .ok_or_else(|| format!("the issue URL did not parse: {issue_url}"))?;
    let issue = gh_api(&format!(
        "repos/{}/issues/{issue_number}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    assert_eq!(issue["state"], "open", "the fresh issue is open");
    let issue_id = issue["id"].as_u64().expect("the numeric issue id");
    let issue_html_url = issue["html_url"]
        .as_str()
        .expect("the issue url")
        .to_string();
    let issue_updated = issue["updated_at"]
        .as_str()
        .expect("the issue updated_at")
        .to_string();
    // the deterministic coordinates the import must land on (the EXACT
    // derivations the service recomputes)
    let story_uuid = aioverload_workitems::ids::external_item_id(
        "github",
        integrated::LIVE_CATALOG_KEY,
        &issue_id.to_string(),
    );
    let story_id = story_uuid.to_string();
    let epic_uuid = aioverload_workitems::ids::import_epic_id(
        project_uuid,
        "github",
        integrated::LIVE_CATALOG_KEY,
    );

    // ---- the import lands through the REAL delivery (the App webhook →
    // the tunnel → the gateway → the connector → JetStream → workitems);
    // the member's own read is the proof the members arm sees it
    let member = Admin::login(&ctx.gateway, &member_name, &member_password).await?;
    let imported = wait_imported_item(&member, &story_id, Duration::from_secs(10 * 60)).await?;
    let item = &imported["item"];
    assert_eq!(item["type_name"], "story");
    assert_eq!(
        item["status"], "ready",
        "the imported Story is ready: {imported}"
    );
    assert_eq!(item["parent_id"], epic_uuid.to_string());
    assert_eq!(item["project_id"], project_id);
    assert_eq!(item["target_repo"], integrated::LIVE_CATALOG_KEY);
    assert_eq!(
        item["reporter_id"],
        connector_id.to_string(),
        "the machine reporter — never a payload field"
    );
    assert_eq!(item["title"], title);
    assert!(
        item["description"]
            .as_str()
            .is_some_and(|description| description.contains(&smoke_line)),
        "the issue body is the Story description: {item}"
    );
    assert_eq!(item["acceptance_criteria"], "");
    let reference = &item["external_ref"];
    assert_eq!(reference["provider"], "github");
    assert_eq!(reference["repository_key"], integrated::LIVE_CATALOG_KEY);
    assert_eq!(reference["external_id"], issue_id.to_string());
    assert_eq!(reference["external_number"], issue_number.to_string());
    assert_eq!(reference["url"], issue_html_url);
    assert_eq!(reference["labels"], json!(["bug"]));
    assert_eq!(reference["external_updated_at"], issue_updated);
    assert_eq!(
        integrated::activity_kinds(&imported),
        vec!["external_imported"],
        "one external activity on the fresh Story"
    );

    // exactly ONE deterministic import Epic, machine-owned, root — and the
    // member's project list carries it and the Story exactly once each
    let (status, epic_detail) = member.get(&format!("/v0/items/{epic_uuid}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{epic_detail}");
    let epic = &epic_detail["item"];
    assert_eq!(epic["type_name"], "epic");
    assert_eq!(epic["parent_id"], Value::Null, "the import Epic is root");
    assert_eq!(
        epic["title"],
        format!("External issues (github:{})", integrated::LIVE_CATALOG_KEY)
    );
    assert_eq!(epic["reporter_id"], connector_id.to_string());
    assert_eq!(epic["project_id"], project_id);
    let (status, items) = member
        .get(&format!("/v0/projects/{project_id}/items"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{items}");
    let items = items.as_array().expect("the project items");
    assert_eq!(
        items
            .iter()
            .filter(|row| row["id"] == epic_uuid.to_string())
            .count(),
        1,
        "exactly one import Epic in the project: {items:?}"
    );
    let listed_story = items
        .iter()
        .find(|row| row["id"] == story_id)
        .expect("the imported Story in the member's project list");
    assert_eq!(listed_story["parent_id"], epic_uuid.to_string());
    assert_eq!(
        listed_story["external_ref"]["external_id"],
        issue_id.to_string(),
        "the list read carries the external reference too"
    );

    // ---- the member journey: the OWN delegation, the assignment, the
    // refinement followed as the persisted initiator
    let (agent_id, delegation_id) =
        create_delegation(&member, &format!("factory-import-{marker}")).await?;
    let story = LiveStory {
        story_id: story_id.clone(),
        agent_id,
        delegation_id,
    };
    let refinement_run_id = assign_and_propose(&member, &story).await?;
    ctx.guard.story(&story_id);
    ctx.guard.run(refinement_run_id);
    let (status, detail) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    let analysis_execution_id: Uuid = detail["item"]["analysis_execution_id"]
        .as_str()
        .expect("the analysis execution id")
        .parse()?;
    // the member IS the persisted initiator (ADR-0035 §5): the execution
    // and the run reads pass the initiator arm, never the admin's
    let (status, execution) = member
        .get(&format!("/v0/executions/{analysis_execution_id}"))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the member reads the refinement execution as its initiator: {execution}"
    );
    let (status, run) = member
        .get(&format!("/v0/agents/{refinement_run_id}"))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the member reads the refinement run as its initiator: {run}"
    );

    // the human approval (the member decides in person — the human-only
    // predicate), then the implementation run followed live
    let execution_id = approve_implementation(&member, &story_id).await?;
    let run_id = integrated::implement_run_id(execution_id);
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    ctx.guard.run(run_id);
    let (env_id, _) = wait_run_env(&member, run_id, Duration::from_secs(10 * 60)).await?;
    let env = EnvNames::of(run_id, env_id);
    ctx.guard.env(env.clone());
    inspect_agent_env(&ctx.docker, &env, &ctx.secrets).await?;

    // exactly ONE real Kimi PR, verified on the real GitHub
    let pr_review = wait_pr_review(&member, &story_id, execution_id, &ctx.base_sha, 1).await?;
    assert_eq!(
        integrated::activity_kinds(&pr_review),
        vec![
            "external_imported",
            "assigned",
            "proposal_recorded",
            "decided",
            "implementation_recorded"
        ],
        "the activity at pr_review"
    );
    let (pr_ref, pr_url) = pr_coordinates(&pr_review)?;
    let verified = verify_pr_on_github(
        &branch,
        &pr_ref,
        &pr_url,
        publish_seid,
        &ctx.base_sha,
        &smoke_line,
    )
    .await?;

    // the run record, the change-set artifact and the output stream, read
    // by the member (the initiator arm) through the gateway
    let (change_set_id, change_set_bytes) =
        assert_run_change_set(&member, run_id, &["SMOKE.md"]).await?;
    assert_output_stream(&member, run_id).await?;

    // the manual merge of ONLY that PR (the verified head SHA is the
    // precondition), then the member's attestation closes the story
    let merge_sha = merge_pr(verified.number, &verified.head_sha).await?;
    attest_done(&member, &story_id, format!("merged on GitHub: {pr_url}")).await?;

    // ---- the real external edit, after a safe timestamp margin: the
    // provider's clock orders the freshness guard (second precision), so
    // any same-second window is waited out — the whole journey above is
    // the margin in practice, asserted never assumed
    let imported_at = chrono::DateTime::parse_from_rfc3339(&issue_updated)?;
    let elapsed = chrono::Utc::now().signed_duration_since(imported_at);
    if elapsed < chrono::Duration::seconds(2) {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let edited_title = format!("{title} (edited)");
    gh(&[
        "issue",
        "edit",
        &issue_number.to_string(),
        "--repo",
        integrated::LIVE_REPOSITORY,
        "--title",
        &edited_title,
    ])
    .await?;
    let edited = gh_api(&format!(
        "repos/{}/issues/{issue_number}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    let edited_updated = edited["updated_at"]
        .as_str()
        .expect("the edited updated_at")
        .to_string();
    assert!(
        chrono::DateTime::parse_from_rfc3339(&edited_updated)?
            > chrono::DateTime::parse_from_rfc3339(&issue_updated)?,
        "the edit moved the provider timestamp strictly forward (the safe margin)"
    );
    let after_edit = wait_item_title(
        &member,
        &story_id,
        &edited_title,
        Duration::from_secs(5 * 60),
    )
    .await?;
    let edited_item = &after_edit["item"];
    assert_eq!(
        edited_item["status"], "done",
        "an external edit never resets the internal state"
    );
    assert_eq!(
        edited_item["assignee_id"],
        agent_id.to_string(),
        "the assignee stands through the external edit"
    );
    assert_eq!(edited_item["implementation_seq"], 1, "no new attempt");
    assert_eq!(
        after_edit["attempts"].as_array().expect("attempts").len(),
        1,
        "the attempt rows stand"
    );
    assert_eq!(
        edited_item["external_ref"]["external_updated_at"], edited_updated,
        "the fresher external data moved"
    );
    assert_eq!(
        edited_item["external_ref"]["external_number"],
        issue_number.to_string()
    );
    assert_eq!(
        integrated::activity_kinds(&after_edit),
        vec![
            "external_imported",
            "assigned",
            "proposal_recorded",
            "decided",
            "implementation_recorded",
            "decided",
            "external_edited"
        ],
        "the external edit appended its activity, nothing else moved"
    );

    // no auto-merge by the platform, no second PR, no issue auto-close —
    // after two reconciler sweeps (the stack's interval is 15 s)
    tokio::time::sleep(Duration::from_secs(35)).await;
    let owner = integrated::LIVE_REPOSITORY
        .split('/')
        .next()
        .expect("the owner");
    let prs = gh_api(&format!(
        "repos/{}/pulls?state=all&head={owner}:{branch}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    let prs = prs.as_array().expect("the PR list");
    assert_eq!(prs.len(), 1, "no second PR ever appears: {prs:?}");
    assert_eq!(
        prs[0]["number"].as_u64().expect("the number"),
        verified.number
    );
    assert!(
        prs[0]["merged_at"].as_str().is_some(),
        "the one PR is the merged one — no platform auto-merge, no auto-close of the PR"
    );
    let main = gh_api(&format!(
        "repos/{}/git/ref/heads/main",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    assert_eq!(
        main["object"]["sha"], merge_sha,
        "nothing but this test's merge moved main"
    );
    let issue_now = gh_api(&format!(
        "repos/{}/issues/{issue_number}",
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    assert_eq!(
        issue_now["state"], "open",
        "the issue stays OPEN after the Story is done — the platform never auto-closes"
    );
    let (status, detail) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(detail["item"]["status"], "done", "the story stands done");

    // ---- the outsider: denied on every face, no effect, audited — and the
    // project doors refuse them too (never a member)
    let (outsider_token, _) = exchange(&ctx.gateway, &outsider_name, &outsider_password).await?;
    let outsider = Api::new(&ctx.gateway, &outsider_token);
    for (face, path) in [
        ("project", format!("/v0/projects/{project_id}")),
        ("project items", format!("/v0/projects/{project_id}/items")),
        ("item", format!("/v0/items/{story_id}")),
        ("execution", format!("/v0/executions/{execution_id}")),
        ("run", format!("/v0/agents/{run_id}")),
        (
            "artifact",
            format!("/v0/agents/{run_id}/artifacts/{change_set_id}"),
        ),
        ("output", format!("/v0/agents/{run_id}/output")),
    ] {
        let (status, _) = outsider.get(&path).await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "the outsider's {face} read is denied"
        );
    }
    let (status, detail) = admin.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{detail}");
    assert_eq!(
        detail["item"]["status"], "done",
        "the outsider changed nothing"
    );
    let denies = audit_denies_cover(
        admin,
        outsider_id,
        &[
            "workitems.projects.get",
            "workitems.projects.items",
            "workitems.items.get",
            "workflows.executions.get",
            "launcher.agents.read",
            "launcher.agents.output",
        ],
    )
    .await?;
    assert!(!denies.is_empty(), "the outsider's denials are audited");

    // the loop's audit: the machine's import, the member's decides, the
    // workflow action invokes
    let imports =
        audit_allows(admin, "workitems.items.import_external", Some(connector_id)).await?;
    assert!(
        !imports.is_empty(),
        "the machine's import command is audited"
    );
    let decides = audit_allows(admin, "workitems.items.decide", Some(member_id)).await?;
    assert!(
        !decides.is_empty(),
        "the member's decide allows are audited"
    );
    let invokes = audit_allows(admin, "workflows.action.invoke", None).await?;
    assert!(
        !invokes.is_empty(),
        "the workflow action invokes are audited"
    );

    // zero residual environment, then the run's secret hygiene
    assert_envs_gone_for_runs(admin, &ctx.docker, &[refinement_run_id, run_id]).await?;
    assert_service_logs_clean(&ctx.docker, &ctx.secrets, &change_set_bytes).await?;

    // the disposable principals are disabled (the established
    // portal-tester practice — never deleted); the member's exchange then
    // fails closed
    for principal in [member_id, outsider_id] {
        let (status, body) = admin
            .post(&format!("/v0/principals/{principal}/disable"), &json!({}))
            .await?;
        assert_eq!(status, reqwest::StatusCode::OK, "the disable: {body}");
    }
    assert!(
        exchange(&ctx.gateway, &member_name, &member_password)
            .await
            .is_err(),
        "a disabled member no longer exchanges"
    );

    // the evidence — non-secret only (the issue, the merged PR and its
    // branch stay on the repository as the run's artifacts; nothing on
    // GitHub is ever deleted)
    eprintln!("=== live stack smoke evidence (external issue import) ===");
    eprintln!("issue: #{issue_number} {issue_html_url} (left OPEN)");
    eprintln!("project: {project_id}");
    eprintln!("import epic: {epic_uuid}");
    eprintln!("story: {story_id}");
    eprintln!("refinement execution: {analysis_execution_id}");
    eprintln!("implementation execution: {execution_id}");
    eprintln!("refinement run: {refinement_run_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {}", ctx.base_sha);
    eprintln!("pull request: #{} {pr_url} (merged)", verified.number);
    eprintln!("merge commit: {merge_sha}");
    eprintln!("member (disabled): {member_id}");
    eprintln!("outsider (denied, audited, disabled): {outsider_id}");

    ctx.guard.disarm();
    Ok(())
}
