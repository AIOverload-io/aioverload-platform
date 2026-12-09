//! The M1 live stack smoke (ADR-0032 §8, R3): ONE happy path driven against
//! the REAL standalone Compose stack (`stack/up.sh`) through its API gateway
//! — never an in-process stack. The admin human authenticates through the
//! gateway, creates the project, registers the allowlisted private
//! repository, files an Epic/Story, delegates to an agent, approves the real
//! Kimi proposal, and the factory implements the change in an isolated
//! environment and publishes EXACTLY ONE pull request on
//! `AIOverload-io/factory-smoke`. The test then verifies the PR on the real
//! GitHub (branch, diff, base, parent), the run record, the artifacts (one
//! Range read, a few SSE lines), the activity and the audit trail through
//! the gateway, merges ONLY that PR (the verified head SHA is the merge
//! precondition), attests the Story `done`, and proves zero residual
//! environment.
//!
//! Hard rules (the same discipline as the in-process live smoke):
//!
//! - the live test is `#[ignore]`d: it runs only when invoked explicitly,
//!   against a stack booted by `stack/up.sh` whose secrets carry the real
//!   KIMI_API_KEY and GitHub App PEM (see `stack/README.md`, "The live
//!   stack smoke");
//! - it touches ONLY the allowlisted repository `AIOverload-io/factory-smoke`:
//!   the guard refuses anything else before any effect, and the preflight
//!   re-proves the target through the GitHub API;
//! - every platform call rides the gateway (`http://127.0.0.1:8080`): the
//!   IAM exchange, the delegation, workitems, workflows, the launcher run
//!   record, the artifact reads and the audit trail. `gh` is the
//!   verification/merge leg only — its token is never read;
//! - no secret is ever printed: the admin password, the Kimi key, the App
//!   PEM, the database/NATS/S3 credentials and the service tokens are read
//!   from `stack/secrets` (git-ignored), used, and hunted BY VALUE in the
//!   agent environment and the service logs — failure messages name the
//!   corpus and the secret KIND, never the value;
//! - the backup cleanup is bounded to the exact resources the test created
//!   (the run stop, the story cancel, the exact environment names) — never
//!   a global prune; nothing on GitHub is ever deleted.
//!
//! Run it — the stack up and the secrets restored:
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
/// The acceptance criteria of the smoke story.
const SMOKE_ACCEPTANCE: &str = "SMOKE.md exists at the workspace root and holds exactly the requested line; no other file was created, modified or deleted.";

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

/// Exchanges the admin credentials for a fresh token through the gateway.
/// The failure names the status only — never the credentials.
async fn exchange(base: &str, username: &str, password: &str) -> TestResult<(String, Uuid)> {
    let response = reqwest::Client::new()
        .post(format!("{base}/v0/tokens/exchange"))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the admin exchange failed: {}", response.status()).into());
    }
    let body: Value = response.json().await?;
    Ok((
        body["token"].as_str().expect("a token").to_string(),
        body["principal_id"].as_str().expect("an id").parse()?,
    ))
}

/// The authenticated admin face over the gateway.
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

// ---------------------------------------------------------------------------
// The preflight, the waits and the bounded reads.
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
    /// The verified head commit SHA (the merge precondition).
    head_sha: String,
}

/// The REAL-GitHub verification (the runbook §9 shape): exactly one open PR
/// on the deterministic branch, base `main`, the head matching the item's
/// reference, the effect marker in the body, the head commit parenting the
/// pinned base SHA, and the diff EXACTLY the requested one-line SMOKE.md
/// change — anything else the model touched fails the run here, before any
/// merge.
async fn verify_pr_on_github(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
    smoke_line: &str,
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

    // the diff is EXACTLY the requested tiny change
    let files = gh_api(&format!(
        "repos/{}/pulls/{number}/files",
        integrated::LIVE_REPOSITORY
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
            integrated::LIVE_REPOSITORY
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
    Ok(VerifiedPr { number, head_sha })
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
// The audit read and the service-log hygiene, through the gateway and the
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
                    vec!["aioverload-stack-".to_string()],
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
// The live happy path (ADR-0032 §8, R3): ONE Story → PR run against the
// real Compose stack through its gateway, verified on the real GitHub,
// merged by hand, attested done, with zero residual environment.
// ---------------------------------------------------------------------------

/// The happy path, end to end: admin exchange via the gateway → delegation
/// → project + allowlisted repository registration → Epic/Story → assign →
/// the real Kimi proposal → approve → the isolated implementation run
/// (inspected live: no socket, no privilege, no credential) → exactly one
/// PR on the allowlisted repository → the full verification (PR, diff,
/// base, parent, artifacts, activity, audit — the reads via the gateway) →
/// the manual merge of ONLY that PR (the verified SHA is the precondition)
/// → Story done → zero residual environment.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real Compose stack, the real GitHub App and the real Kimi model — boot the stack (stack/up.sh), restore the secrets, then run explicitly (see stack/README.md, \"The live stack smoke\")"]
async fn live_stack_story_to_pull_request() -> TestResult {
    // the environment, the hard guard and the preflight — before ANY effect
    let gateway = gateway_base();
    integrated::require_live_repository(integrated::LIVE_REPOSITORY)?;
    let secrets = load_secrets()?;
    let base_sha = preflight(&gateway).await?;
    let docker = support::docker().await?;
    let guard = CleanupGuard::new(&gateway, &docker);

    // the admin human, authenticated through the gateway
    let admin = Admin::login(&gateway, &secrets.admin_username, &secrets.admin_password).await?;

    // the delegation: the human's assign-to-agent journey rides the gateway
    // (iam's strict-subset rule and Cedar contract decide, the gateway only
    // forwards)
    let marker = Uuid::now_v7().simple().to_string();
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

    // the project, the allowlisted repository registration, the epic, the
    // story (the run-unique marker keeps the diff non-empty even after a
    // previous merged smoke)
    let api = Api::new(&gateway, &admin.token().await);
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
    let smoke_line = format!("AiOverload factory smoke: {marker}");
    let story = integrated::create_story(
        &api,
        &project_id,
        &epic_id,
        "Factory smoke: write SMOKE.md",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{smoke_line}\n\nDo not create, modify or delete any other file."
        ),
        SMOKE_ACCEPTANCE,
        integrated::LIVE_CATALOG_KEY,
    )
    .await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    guard.story(&story_id);

    // assign → the real model's analysis lands a proposal
    let (status, body) = admin
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the assignment failed: {status} {body}").into());
    }
    let in_review = wait_item(
        &admin,
        &story_id,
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
    let refinement_run_id: Uuid = proposals[0]["run_id"]
        .as_str()
        .expect("the refinement run id")
        .parse()?;
    guard.run(refinement_run_id);

    // approve → the implementation starts (snapshot → the real model edits
    // the seeded workspace → the connector publishes)
    let (status, body) = admin
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "implementing");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = integrated::implement_run_id(execution_id);
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    guard.run(run_id);

    // the run is live: its environment exists — inspect it while the model
    // turn is still open (no socket, no privilege, no credential, an
    // internal network)
    let (env_id, _) = wait_run_env(&admin, run_id, Duration::from_secs(10 * 60)).await?;
    let env = EnvNames::of(run_id, env_id);
    guard.env(env.clone());
    inspect_agent_env(&docker, &env, &secrets).await?;

    // the publish lands the story at pr_review
    let pr_review = wait_item(
        &admin,
        &story_id,
        "pr_review",
        &["in_review", "cancelled"],
        Duration::from_secs(60 * 60),
    )
    .await?;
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
    assert_eq!(pr_review["item"]["current_pr"]["provider"], "github");
    let attempts = pr_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 1, "the attempt rows");
    assert_eq!(
        attempts[0]["base_sha"], base_sha,
        "the snapshot pinned the preflight main"
    );
    assert_eq!(attempts[0]["branch"], branch, "the deterministic branch");
    assert_eq!(attempts[0]["run_id"], run_id.to_string());
    let pr_ref = pr_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("the PR ref")
        .to_string();
    let pr_url = pr_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("the PR url")
        .to_string();

    // the REAL-GitHub verification: exactly one PR, the branch, the base,
    // the parent, the effect marker, the exact one-line diff
    let verified = verify_pr_on_github(
        &branch,
        &pr_ref,
        &pr_url,
        publish_seid,
        &base_sha,
        &smoke_line,
    )
    .await?;

    // the run record and its artifacts through the gateway: the run
    // succeeded, the change-set artifact reads (a small Range read, then
    // the full bytes — exactly the requested file)
    let (status, record) = admin.get(&format!("/v0/agents/{run_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{record}");
    assert_eq!(record["status"], "succeeded", "the implement run: {record}");
    let artifacts = record["artifacts"].as_array().expect("the artifacts");
    assert!(!artifacts.is_empty(), "the run recorded artifacts");
    let change_set_artifact = artifacts
        .iter()
        .find(|artifact| artifact["kind"] == "change-set")
        .expect("the change-set artifact");
    let change_set_id = change_set_artifact["id"].as_str().expect("an artifact id");
    let (status, head) = read_artifact(&admin, run_id, change_set_id, Some("bytes=0-15")).await?;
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
    let (status, change_set_bytes) = read_artifact(&admin, run_id, change_set_id, None).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "the full artifact read");
    let change_set: aioverload_events::action::ChangeSet =
        serde_json::from_slice(&change_set_bytes)?;
    assert_eq!(
        change_set.files.len(),
        1,
        "the change-set carries exactly one file: {change_set:?}"
    );
    assert_eq!(change_set.files[0].path, "SMOKE.md");
    assert!(
        change_set.deletions.is_empty(),
        "no deletion: {change_set:?}"
    );

    // a few events of the run's output stream through the gateway (the run
    // is terminal: the durable replay ends by itself — no indefinite wait).
    // The route frames one JSON run event per blank-line-separated chunk.
    let output = read_output_head(&admin, run_id, 64 * 1024).await?;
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

    // the audit trail through the gateway: the human's decides and the
    // workflow's action invokes are persisted as allows
    let decides = audit_allows(
        &admin,
        "workitems.items.decide",
        Some(admin.principal_id().await),
    )
    .await?;
    assert!(!decides.is_empty(), "the admin's decide allow is audited");
    let invokes = audit_allows(&admin, "workflows.action.invoke", None).await?;
    assert!(
        !invokes.is_empty(),
        "the workflow action invokes are audited"
    );

    // merge ONLY this PR — the verified head SHA is the merge precondition
    // — then the human attestation closes the story
    let merge_sha = merge_pr(verified.number, &verified.head_sha).await?;
    let (status, body) = admin
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true, "comment": format!("merged on GitHub: {pr_url}") }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(
        body["status"], "done",
        "the human attestation closes the story"
    );

    // zero residual environment: both runs' exact engine names are gone
    // (the launcher's finalize destroyed them), and no container carries
    // this run's id
    let mut envs = vec![env.clone()];
    let (status, refinement_record) = admin
        .get(&format!("/v0/agents/{refinement_run_id}"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{refinement_record}");
    if let Some(refinement_env_id) = refinement_record["env_id"]
        .as_str()
        .and_then(|id| id.parse().ok())
    {
        envs.push(EnvNames::of(refinement_run_id, refinement_env_id));
    }
    integrated::assert_envs_gone(&docker, &envs).await;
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
        "no container carries the run id after the finalize: {leftover:?}"
    );

    // the run's secret hygiene: no known credential in the service logs or
    // the downloaded artifact bytes (kinds only, never values)
    assert_service_logs_clean(&docker, &secrets, &change_set_bytes).await?;

    // the evidence — non-secret only (the merged PR stays on the
    // repository as the run's artifact; nothing on GitHub is deleted)
    eprintln!("=== live stack smoke evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("execution: {execution_id}");
    eprintln!("refinement run: {refinement_run_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {base_sha}");
    eprintln!("pull request: #{} {pr_url}", verified.number);
    eprintln!("merge commit: {merge_sha}");

    guard.disarm();
    Ok(())
}
