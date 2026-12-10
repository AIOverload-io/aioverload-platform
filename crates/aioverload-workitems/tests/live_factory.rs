//! The live factory smoke (ADR-0026 §9 — the runbook in
//! `crates/aioverload-connectors/README.md`): opt-in live scenarios against
//! the REAL GitHub and a REAL Kimi (OpenAI-compatible) model endpoint, over
//! the real factory stack of `support/integrated.rs` — the happy-path
//! Story → PR run (runbook §3), the review-feedback second attempt
//! (runbook §5), the in-flight cancel (runbook §7) and the empty
//! change-set (runbook §8). Everything else — Postgres, NATS, iam,
//! workflows, launcher, sandbox, harness, workitems, the REAL
//! github-connector binary and the SeaweedFS hand-off — is the identical
//! stack the simulated factory suite drives.
//!
//! Hard rules:
//!
//! - the live tests are `#[ignore]`d: they run only when invoked
//!   explicitly, with the `AIOVERLOAD_LIVE_*` environment and
//!   `KIMI_API_KEY` present;
//! - they touch ONLY the allowlisted repository `AIOverload-io/factory-smoke`:
//!   the guard refuses anything else before any boot, and the preflight
//!   re-proves the target through the GitHub API;
//! - the scenarios serialize on an in-process lock — they share the one
//!   repository, and a concurrent merge would move `main` under the other
//!   scenario's pinned-base assertions;
//! - no secret is ever printed: the Kimi key, the App PEM, the webhook
//!   secret and the GitHub tokens are read from the environment, used, and
//!   hunted in every reachable corpus — failure messages name the corpus
//!   and the secret KIND, never the value.
//!
//! Run them — the required environment (the `AIOVERLOAD_LIVE_*` variables
//! and `KIMI_API_KEY`) is defined by `LiveFactoryEnv::from_env` in
//! `support/integrated.rs` and validated before any boot:
//!
//! ```sh
//! cargo test -p aioverload-workitems --test live_factory -- --ignored --nocapture
//! ```

mod support;

use std::time::Duration;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

/// The story-refinement definition the assignment starts.
const REFINEMENT_DEFINITION: &str = include_str!("../contracts/workflows/story-refinement.json");
/// The story-implementation definition the decide starts.
const IMPL_DEFINITION: &str = include_str!("../contracts/workflows/story-implementation.json");

/// The reporter's credentials (a throwaway principal of the test iam — each
/// scenario boots its own stack, so the name never collides).
const REPORTER_NAME: &str = "reporter-live";
/// The reporter's password.
const REPORTER_PASSWORD: &str = "reporter-live-password";
/// The acceptance criteria of every smoke story.
const SMOKE_ACCEPTANCE: &str = "SMOKE.md exists at the workspace root and holds exactly the requested line; no other file was created, modified or deleted.";

/// Serializes the live scenarios: they share the one allowlisted
/// repository, and a concurrent merge would move `main` under the other
/// scenario's pinned-base assertions.
static LIVE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The hard guard is exact: only `AIOverload-io/factory-smoke` passes; every
/// look-alike is refused before anything boots. This test needs no
/// environment and no Docker — it runs in the ordinary suite.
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
// The gh CLI driver (the verification leg — gh holds the credential, the
// test never sees it and never prints it).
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
// The live-only helpers (auth-refreshing waits — the run outlives iam's
// token TTL — and the audit read).
// ---------------------------------------------------------------------------

/// Exchanges the reporter's password for a fresh token through iam's own
/// door. The failure names the status only — never the credentials.
async fn exchange(iam_base: &str) -> TestResult<String> {
    let response = reqwest::Client::new()
        .post(format!("{iam_base}/v0/tokens/exchange"))
        .json(&json!({ "username": REPORTER_NAME, "password": REPORTER_PASSWORD }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the reporter exchange failed: {}", response.status()).into());
    }
    Ok(response.json::<Value>().await?["token"]
        .as_str()
        .expect("a token")
        .to_string())
}

/// Polls the item detail until the status matches, re-exchanging the
/// reporter token when it expires (the live run outlives iam's token TTL)
/// and bailing early when the loop lands on a failure status (a failed
/// analysis clears back to `ready`; a failed implementation returns to
/// `in_review`; a cancel is terminal). Returns the detail and a fresh
/// token for the next mutation.
async fn wait_item_live(
    iam_base: &str,
    service_base: &str,
    story_id: &str,
    want: &str,
    bail_on: &[&str],
    budget: Duration,
) -> TestResult<(Value, String)> {
    let deadline = std::time::Instant::now() + budget;
    let mut token = exchange(iam_base).await?;
    let mut minted = std::time::Instant::now();
    loop {
        if minted.elapsed() > Duration::from_secs(600) {
            token = exchange(iam_base).await?;
            minted = std::time::Instant::now();
        }
        let (status, body) = Api::new(service_base, &token)
            .get(&format!("/v0/items/{story_id}"))
            .await?;
        if status == reqwest::StatusCode::UNAUTHORIZED {
            token = exchange(iam_base).await?;
            minted = std::time::Instant::now();
            continue;
        }
        let current = body["item"]["status"].as_str().unwrap_or_default();
        if current == want {
            return Ok((body, token));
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

/// Polls iam's audit trail until at least one ALLOW entry for the action
/// (and principal, when given) is persisted.
async fn audit_allows(
    factory: &integrated::FactoryStack,
    action: &str,
    principal_id: Option<Uuid>,
) -> TestResult<Vec<Value>> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut query = vec![
            ("kind", "allow".to_string()),
            ("action", action.to_string()),
        ];
        if let Some(id) = principal_id {
            query.push(("principal_id", id.to_string()));
        }
        let response = reqwest::Client::new()
            .get(format!("{}/v0/audit", factory.stack.iam_base))
            .bearer_auth(&factory.stack.admin.token)
            .query(&query)
            .send()
            .await?;
        if response.status().is_success() {
            let body: Value = response.json().await?;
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

/// Polls the launcher store until the EXACT run records its environment —
/// the run is then provably live (the environment exists before the model
/// turn completes). Returns the environment's exact engine names.
async fn wait_run_env_live(
    factory: &integrated::FactoryStack,
    run_id: Uuid,
) -> TestResult<integrated::EnvNames> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = factory.stack.launcher_store.run(run_id).await?;
        if let Some(run) = run
            && let Some(env_id) = run.env_id
        {
            return Ok(integrated::EnvNames::of(run_id, env_id));
        }
        if attempt > 1500 {
            return Err(format!("the run {run_id} never recorded its environment").into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Polls the authoritative workflows execution read until the status
/// matches. A DIFFERENT terminal status fails immediately — for the cancel
/// scenario that is the proof the in-flight window was missed.
async fn wait_execution_status(wire: &LiveWire, execution_id: Uuid, want: &str) -> TestResult<()> {
    let admin = wire.workflows_admin();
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

/// Polls the launcher store until the run reaches `stopped` (the cancelled
/// run's terminal word). A `succeeded`/`failed` run fails immediately —
/// the cancel missed the in-flight window.
async fn wait_run_stopped(factory: &integrated::FactoryStack, run_id: Uuid) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = factory.stack.launcher_store.run(run_id).await?;
        match run.as_ref().map(|run| &run.status) {
            Some(aioverload_launcher::state::RunStatus::Stopped) => return Ok(()),
            Some(aioverload_launcher::state::RunStatus::Succeeded)
            | Some(aioverload_launcher::state::RunStatus::Failed) => {
                return Err(format!(
                    "the run ended {:?} — the cancel missed the in-flight window",
                    run.map(|r| r.status)
                )
                .into());
            }
            _ => {}
        }
        if attempt > 450 {
            return Err(format!("the run never stopped: {:?}", run.map(|r| r.status)).into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until every named environment resource is gone from the engine,
/// then proves it strictly (all four exact names answer 404).
async fn wait_envs_gone_live(
    factory: &integrated::FactoryStack,
    envs: &[integrated::EnvNames],
) -> TestResult<()> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let mut gone = true;
        for env in envs {
            if factory
                .stack
                .docker
                .inspect_container(&env.container, None)
                .await
                .is_ok()
                || factory
                    .stack
                    .docker
                    .inspect_network(&env.network, None)
                    .await
                    .is_ok()
                || factory
                    .stack
                    .docker
                    .inspect_volume(&env.volume)
                    .await
                    .is_ok()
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
    integrated::assert_envs_gone(&factory.stack.docker, envs).await;
    Ok(())
}

/// Polls the workitems database until the cancel chain marks the story
/// settled (`cancel_settled_at`).
async fn wait_cancel_settled(factory: &integrated::FactoryStack, story_id: &str) -> TestResult<()> {
    let story_uuid: Uuid = story_id.parse()?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let settled: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM work_items WHERE id = $1 AND cancel_settled_at IS NOT NULL",
        )
        .bind(story_uuid)
        .fetch_one(&factory.stack.workitems_pool)
        .await?;
        if settled.0 == 1 {
            return Ok(());
        }
        if attempt > 150 {
            return Err("the cancel chain never settled".into());
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The preflight, before ANY boot: the gh CLI is authenticated, and the
/// repository the run will touch is EXACTLY the allowlisted one — private,
/// default branch `main`. Returns the pinned base SHA (main's head).
async fn preflight() -> TestResult<String> {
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

/// Prints the diagnostic state of a stalled live run — never the raw
/// service logs: a failed run is exactly where a secret could sit, so the
/// logs are only scanned (and named), not printed.
async fn dump_live_state(
    factory: &integrated::FactoryStack,
    workflows_admin: &Api,
    execution_id: Uuid,
) {
    let (_, view) = workflows_admin
        .get(&format!("/v0/executions/{execution_id}"))
        .await
        .unwrap_or((reqwest::StatusCode::INTERNAL_SERVER_ERROR, Value::Null));
    eprintln!(
        "=== the execution view ===\n{}",
        serde_json::to_string_pretty(&view).unwrap_or_default()
    );
    let runs: Vec<(Uuid, String, Option<String>)> =
        sqlx::query_as("SELECT id, status, error FROM runs ORDER BY created_at")
            .fetch_all(&factory.stack.launcher_pool)
            .await
            .unwrap_or_default();
    eprintln!("=== the launcher runs ===\n{runs:?}");
    eprintln!(
        "(the connector and workitems logs are withheld here — inspect them locally; the hygiene scan names any leak)"
    );
}

/// The runbook §9 secret hygiene, scoped to what a live run can prove.
/// Scanned BY VALUE across every reachable corpus (the connector and
/// workitems logs, every service database, the JetStream payloads, the
/// object store): the Kimi key, the App PEM's first body line, the webhook
/// secret, the S3 secret. Scanned as SHAPES on the logs only (`ghs_`, a
/// PEM header, the RS256 JWT prefix): the GitHub tokens — their live
/// values are minted on the connector→GitHub leg and are unknown to the
/// test, unlike F11's sim-captured ones. The model request bodies are NOT
/// a corpus here: nothing captures them against a real endpoint. (The
/// in-process services write no capturable log; their persistent state is
/// what is scanned.) Failure messages name the corpus and the secret KIND,
/// never the value.
async fn assert_no_secret_leaks(
    factory: &integrated::FactoryStack,
    service: &WorkitemsProc,
    live: &integrated::LiveFactoryEnv,
) -> TestResult<()> {
    use futures::StreamExt;
    let kimi_key = std::env::var("KIMI_API_KEY").expect("KIMI_API_KEY was validated at boot");
    let pem_line = live
        .private_key_pem
        .lines()
        .find(|line| !line.starts_with("-----"))
        .unwrap_or_default()
        .to_string();
    let exact: Vec<(&str, &str)> = vec![
        ("the Kimi API key", kimi_key.as_str()),
        ("the App private key", pem_line.as_str()),
        ("the webhook secret", live.webhook_secret.as_str()),
        ("the S3 secret", integrated::FACTORY_S3_SECRET),
    ];
    for (kind, secret) in &exact {
        assert!(
            !secret.is_empty(),
            "{kind} read back empty — the scan would be vacuous"
        );
    }
    // the logs of the two out-of-process services
    let logs = format!("{}\n{}", service.logs(), factory.connector.logs());
    // the service databases
    let mut db_dump = String::new();
    for (pool, tables) in [
        (
            &factory.stack.workitems_pool,
            vec![
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM work_items) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM proposals) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM activity) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM command_journal) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM implementation_attempts) t",
            ],
        ),
        (
            &factory.stack.workflows_pool,
            vec![
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM executions) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM command_journal) t",
            ],
        ),
        (
            &factory.stack.launcher_pool,
            vec![
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM runs) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM run_artifacts) t",
            ],
        ),
    ] {
        for query in tables {
            let rows: Vec<(String,)> = sqlx::query_as(query).fetch_all(pool).await?;
            for (row,) in rows {
                db_dump.push_str(&row);
            }
        }
    }
    {
        let connectors_pool = sqlx::PgPool::connect(&factory.stack.connectors_db_url).await?;
        let rows: Vec<(String,)> = sqlx::query_as(
            "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM connector_command_journal) t",
        )
        .fetch_all(&connectors_pool)
        .await?;
        for (row,) in rows {
            db_dump.push_str(&row);
        }
        connectors_pool.close().await;
    }
    // the object store (keys and contents) and the JetStream payloads
    let mut stored = String::new();
    for prefix in ["connectors/github/snapshots", "launcher/runs"] {
        for key in integrated::keys_under(factory, prefix).await? {
            stored.push_str(&key);
            let bytes = integrated::download(factory, &key).await?;
            stored.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    let mut jetstream_payloads = String::new();
    let jetstream = async_nats::jetstream::new(factory.stack.bus.client().clone());
    let mut streams = jetstream.streams();
    while let Some(info) = streams.next().await {
        let info = info?;
        let mut stream = jetstream.get_stream(&info.config.name).await?;
        let state = stream.info().await?.state.clone();
        for sequence in state.first_sequence..=state.last_sequence {
            if let Ok(message) = stream.direct_get(sequence).await {
                jetstream_payloads.push_str(&String::from_utf8_lossy(&message.payload));
            }
        }
    }
    let corpora: [(&str, &str); 4] = [
        ("the connector/workitems logs", logs.as_str()),
        ("the service databases", db_dump.as_str()),
        ("the object store", stored.as_str()),
        ("the JetStream payloads", jetstream_payloads.as_str()),
    ];
    for (kind, secret) in &exact {
        for (corpus_name, corpus) in &corpora {
            assert!(!corpus.contains(secret), "{kind} leaked into {corpus_name}");
        }
    }
    // the marker hunt on the logs: a GitHub installation token, a PEM body,
    // an RS256 App JWT — none may appear (the needles are shape markers,
    // never values)
    for (kind, marker) in [
        ("a GitHub installation token", "ghs_"),
        ("a PEM private key", "BEGIN PRIVATE KEY"),
        ("a GitHub App JWT", "eyJhbGciOiJSUzI1NiI"),
    ] {
        assert!(!logs.contains(marker), "{kind} leaked into the logs");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The shared scenario steps — the wiring, the story fixture and the
// verification every live scenario drives.
// ---------------------------------------------------------------------------

/// The wired live stack: the real factory stack (the live GitHub API, the
/// real model endpoint), the workflows and workitems services with both
/// definitions published, and the preflight's pinned base SHA.
struct LiveWire {
    /// The live coordinates (the secret scan reads them).
    live: integrated::LiveFactoryEnv,
    /// The pinned base SHA (main's head at the preflight).
    base_sha: String,
    /// The real factory stack.
    factory: integrated::FactoryStack,
    /// The workflows service.
    workflows: WorkflowsService,
    /// The workitems service.
    service: WorkitemsProc,
}

impl LiveWire {
    /// The workflows admin face (the stalled-run diagnostics).
    fn workflows_admin(&self) -> Api {
        Api::new(&self.workflows.base, &self.factory.stack.admin.token)
    }
}

/// The environment guard, the preflight, the real stack and the service
/// wiring — everything a live scenario needs before driving a story.
async fn wire_live(tag: &str) -> TestResult<LiveWire> {
    // the environment and the hard guard — before ANY boot
    let live = integrated::LiveFactoryEnv::from_env()?;
    let base_sha = preflight().await?;

    // the real factory stack: the live GitHub API, the real model endpoint
    let docker = support::docker().await?;
    let factory = integrated::boot_live_factory_stack(&docker, &live, tag).await?;

    // wire workflows and workitems exactly like the simulated factory
    let workflows_token = factory
        .stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let workitems_token = factory
        .stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    factory
        .stack
        .grant_role("workitems-service", "delegation-reader")
        .await?;
    let workflows = WorkflowsService::boot_with(
        &factory.stack.workflows_db_url,
        &factory.stack.nats_url,
        &factory.stack.iam_base,
        &factory.stack.signing_public,
        factory.stack.bus.clone(),
        &workflows_token,
        &factory.stack.launcher_base,
    )
    .await?;
    let workflows_admin = Api::new(&workflows.base, &factory.stack.admin.token);
    for definition in [REFINEMENT_DEFINITION, IMPL_DEFINITION] {
        let definition: Value = serde_json::from_str(definition)?;
        let (status, body) = workflows_admin
            .post("/v0/definitions", &json!({ "definition": definition }))
            .await?;
        if !status.is_success() {
            return Err(format!("the definition publish failed: {status} {body}").into());
        }
    }
    let service = WorkitemsProc::spawn_with(
        &factory.stack.workitems_db_url,
        &factory.stack.nats_url,
        &factory.stack.iam_base,
        &factory.stack.signing_public,
        &workflows.base,
        &workitems_token,
    )
    .await?;
    Ok(LiveWire {
        live,
        base_sha,
        factory,
        workflows,
        service,
    })
}

/// A live story fixture: the reporter and their project (the smoke catalog
/// key registered), one epic, the story and the delegated agent.
struct LiveStory {
    /// The reporter's client (the reads).
    reporter: Api,
    /// The reporter's principal id (the audit read).
    reporter_id: Uuid,
    /// The story id.
    story_id: String,
    /// The delegated agent's id.
    agent_id: Uuid,
    /// The delegation id.
    delegation_id: Uuid,
}

/// Creates the reporter, their project with the smoke repository
/// registered, one epic, the story and the delegated agent.
async fn live_story(
    wire: &LiveWire,
    title: &str,
    description: &str,
    acceptance: &str,
) -> TestResult<LiveStory> {
    let (reporter_token, reporter_id) = wire
        .factory
        .stack
        .create_human(REPORTER_NAME, REPORTER_PASSWORD)
        .await?;
    let reporter = Api::new(&wire.service.base, &reporter_token);
    let (status, project) = reporter
        .post("/v0/projects", &json!({ "name": "Factory smoke" }))
        .await?;
    if !status.is_success() {
        return Err(format!("the project create failed: {status} {project}").into());
    }
    let project_id = project["id"].as_str().expect("an id").to_string();
    let (status, body) = reporter
        .post(
            &format!("/v0/projects/{project_id}/repositories"),
            &json!({ "key": integrated::LIVE_CATALOG_KEY, "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the repository registration failed: {status} {body}").into());
    }
    let epic = integrated::create_epic(&reporter, &project_id, "Factory smoke").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = integrated::create_story(
        &reporter,
        &project_id,
        &epic_id,
        title,
        description,
        acceptance,
        integrated::LIVE_CATALOG_KEY,
    )
    .await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = wire
        .factory
        .stack
        .create_agent_with_delegation("implementer-live", &reporter_token, &["events.agent"])
        .await?;
    Ok(LiveStory {
        reporter,
        reporter_id,
        story_id,
        agent_id,
        delegation_id,
    })
}

/// Assigns the story to the agent and waits for the real model's analysis:
/// exactly one proposal with a non-empty body (its text is free-form —
/// only its presence is asserted, never scripted content).
async fn assign_and_propose(wire: &LiveWire, story: &LiveStory) -> TestResult<()> {
    let (status, body) = story
        .reporter
        .post(
            &format!("/v0/items/{}/assign", story.story_id),
            &json!({ "assignee_id": story.agent_id, "delegation_id": story.delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the assignment failed: {status} {body}").into());
    }
    let (in_review, _) = wait_item_live(
        &wire.factory.stack.iam_base,
        &wire.service.base,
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
    Ok(())
}

/// Approves the story over HTTP and returns the implementation execution
/// id the decide started.
async fn approve_implementation(wire: &LiveWire, story_id: &str) -> TestResult<Uuid> {
    let fresh = exchange(&wire.factory.stack.iam_base).await?;
    let (status, body) = Api::new(&wire.service.base, &fresh)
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

/// Waits for `pr_review` (dumping the diagnostic state on a stall) and
/// asserts the attempt shape: the provider reference, exactly
/// `expected_attempts` attempt rows, and the LAST attempt carrying the
/// pinned base, this execution's deterministic branch and its run id.
/// Returns the detail and a fresh reporter token.
async fn wait_pr_review(
    wire: &LiveWire,
    story_id: &str,
    execution_id: Uuid,
    expected_attempts: usize,
) -> TestResult<(Value, String)> {
    let run_id = integrated::implement_run_id(execution_id);
    let branch = format!(
        "aioverload/change-{}",
        integrated::publish_seid(execution_id)
    );
    let (pr_review, fresh) = match wait_item_live(
        &wire.factory.stack.iam_base,
        &wire.service.base,
        story_id,
        "pr_review",
        &["in_review", "cancelled"],
        Duration::from_secs(60 * 60),
    )
    .await
    {
        Ok(done) => done,
        Err(error) => {
            dump_live_state(&wire.factory, &wire.workflows_admin(), execution_id).await;
            return Err(error);
        }
    };
    assert_eq!(pr_review["item"]["current_pr"]["provider"], "github");
    let attempts = pr_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), expected_attempts, "the attempt rows");
    let attempt = &attempts[expected_attempts - 1];
    assert_eq!(
        attempt["base_sha"], wire.base_sha,
        "the snapshot pinned the preflight main"
    );
    assert_eq!(attempt["branch"], branch, "the deterministic branch");
    assert_eq!(attempt["run_id"], run_id.to_string());
    Ok((pr_review, fresh))
}

/// One published PR verified on the REAL GitHub.
struct VerifiedPr {
    /// The PR number.
    number: u64,
    /// The verified head commit SHA (the merge precondition and the
    /// untouched-comparison anchor).
    head_sha: String,
    /// The PR body (the untouched-comparison anchor).
    body: String,
}

/// The shared envelope of every published-PR verification (runbook §9):
/// exactly one open PR on the deterministic branch, base `main`, the head
/// matching the item's reference, the effect marker in the body, and the
/// head commit parenting the pinned base SHA. Returns the PR number, the
/// verified head SHA and the PR body.
async fn verify_pr_envelope(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
) -> TestResult<(u64, String, String)> {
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
    Ok((number, head_sha, body))
}

/// The REAL-GitHub verification of one published PR (runbook §9): the
/// shared envelope, and the diff EXACTLY the requested one-line SMOKE.md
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
    let (number, head_sha, body) =
        verify_pr_envelope(branch, pr_ref, pr_url, publish_seid, base_sha).await?;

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
    Ok(VerifiedPr {
        number,
        head_sha,
        body,
    })
}

/// The REAL-GitHub verification of one published EMPTY PR (runbook §8):
/// the shared envelope, the head commit's tree EXACTLY the base commit's
/// tree, and a zero-file diff — the empty change-set is visible on GitHub,
/// never a silent no-op. Returns the verified PR and the base tree SHA
/// (main must keep it after the merge).
async fn verify_empty_pr_on_github(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
) -> TestResult<(VerifiedPr, String)> {
    let (number, head_sha, body) =
        verify_pr_envelope(branch, pr_ref, pr_url, publish_seid, base_sha).await?;

    // the head tree IS the base tree: the commit changed nothing
    let head_commit = gh_api(&format!(
        "repos/{}/git/commits/{head_sha}",
        integrated::LIVE_REPOSITORY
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
        integrated::LIVE_REPOSITORY
    ))
    .await?;
    assert_eq!(
        files.as_array().expect("the PR files").len(),
        0,
        "an empty change-set publishes a zero-file diff: {files:?}"
    );
    Ok((
        VerifiedPr {
            number,
            head_sha,
            body,
        },
        base_tree,
    ))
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

/// The human attestation (runbook §3 step 6): approve at `pr_review` →
/// `done`.
async fn attest_done(
    wire: &LiveWire,
    story_id: &str,
    token: &str,
    comment: String,
) -> TestResult<()> {
    let (status, body) = Api::new(&wire.service.base, token)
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

/// The audit and secret hygiene of runbook §9 shared by every live
/// scenario: the loop's allows are readable in iam's trail, and no secret
/// leaked into any reachable corpus.
async fn assert_loop_audit_and_secrets(wire: &LiveWire, reporter_id: Uuid) -> TestResult<()> {
    let decides = audit_allows(&wire.factory, "workitems.items.decide", Some(reporter_id)).await?;
    assert!(
        !decides.is_empty(),
        "the reporter's decide allow is audited"
    );
    let invokes = audit_allows(&wire.factory, "workflows.action.invoke", None).await?;
    assert!(
        !invokes.is_empty(),
        "the workflow action invokes are audited"
    );
    assert_no_secret_leaks(&wire.factory, &wire.service, &wire.live).await?;
    Ok(())
}

/// The loop hygiene of runbook §9 for the scenarios that publish: the
/// audit and secret hygiene, plus the launcher's change-set artifact (the
/// connector read it from the hand-off). A cancelled run owes no
/// change-set, so the cancel scenario calls the audit/secret half only.
async fn assert_loop_hygiene(wire: &LiveWire, reporter_id: Uuid) -> TestResult<()> {
    assert_loop_audit_and_secrets(wire, reporter_id).await?;
    let change_sets = integrated::keys_under(&wire.factory, "launcher/runs").await?;
    assert!(
        change_sets.iter().any(|key| key.contains("change-set")),
        "the change-set artifact is stored: {change_sets:?}"
    );
    Ok(())
}

/// The live happy path (runbook §3, HTTP face): create project / repo
/// registration / epic / story → assign → the real model's proposal →
/// approve → the real snapshot + seeded run → the real model edits the
/// workspace and writes the change-set → the real connector publishes the
/// PR → `pr_review`. Then the REAL-GitHub verification (exactly one PR on
/// the deterministic branch, base `main`, the effect marker, the commit
/// parenting the pinned base SHA, the diff exactly the requested tiny
/// change), the merge of ONLY that PR, and the human attestation to `done`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real GitHub App and the real Kimi model — run explicitly with the AIOVERLOAD_LIVE_* env and KIMI_API_KEY set (see crates/aioverload-connectors/README.md, the live smoke runbook)"]
async fn live_story_to_pull_request() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let wire = wire_live("livehappy").await?;

    // the story: a deterministic, tiny, non-empty change (the run-unique
    // line keeps the diff non-empty even after a previous merged smoke)
    let smoke_line = format!("AiOverload factory smoke: {}", Uuid::now_v7().simple());
    let story = live_story(
        &wire,
        "Factory smoke: write SMOKE.md",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{smoke_line}\n\nDo not create, modify or delete any other file."
        ),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    let story_id = story.story_id.clone();

    // assign → the real model's analysis lands a proposal
    assign_and_propose(&wire, &story).await?;

    // approve → the implementation starts (snapshot → real model edits →
    // the connector publishes)
    let execution_id = approve_implementation(&wire, &story_id).await?;
    let run_id = integrated::implement_run_id(execution_id);
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");

    let (pr_review, fresh) = wait_pr_review(&wire, &story_id, execution_id, 1).await?;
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
    let pr_ref = pr_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("the PR ref")
        .to_string();
    let pr_url = pr_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("the PR url")
        .to_string();

    // the REAL-GitHub verification (runbook §9)
    let verified = verify_pr_on_github(
        &branch,
        &pr_ref,
        &pr_url,
        publish_seid,
        &wire.base_sha,
        &smoke_line,
    )
    .await?;

    // merge ONLY this PR, then the human attestation closes the story
    // (runbook §3 step 6)
    let merge_sha = merge_pr(verified.number, &verified.head_sha).await?;
    attest_done(
        &wire,
        &story_id,
        &fresh,
        format!("merged on GitHub: {pr_url}"),
    )
    .await?;

    // the loop hygiene of runbook §9
    assert_loop_hygiene(&wire, story.reporter_id).await?;

    // the evidence — non-secret only (the merged PR stays on the
    // repository as the run's artifact; nothing on GitHub is deleted)
    eprintln!("=== live factory smoke evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("execution: {execution_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {}", wire.base_sha);
    eprintln!("pull request: #{} {pr_url}", verified.number);
    eprintln!("merge commit: {merge_sha}");

    // no run environment survives (the launcher's finalize destroyed it;
    // the Drop guard proves nothing remains)
    wire.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// The live review-feedback loop (runbook §5): a story driven to
/// `pr_review`, an empty/whitespace reject refused (the house 422) without
/// starting anything, then a reject WITH a concrete comment requesting new
/// content — a SECOND implementation starts (seq 2, a new execution, a new
/// deterministic branch), exactly one NEW PR appears, the first PR stays
/// open and byte-untouched, the second PR passes the full verification,
/// ONLY the second is merged, and the human attestation closes the story.
/// The first PR stays open on the repository as the run's evidence.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real GitHub App and the real Kimi model — run explicitly with the AIOVERLOAD_LIVE_* env and KIMI_API_KEY set (see crates/aioverload-connectors/README.md, the live smoke runbook)"]
async fn live_review_feedback_second_attempt() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let wire = wire_live("liveretry").await?;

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
    let story = live_story(
        &wire,
        "Factory smoke: revise SMOKE.md",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{first_line}\n\nDo not create, modify or delete any other file."
        ),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    let story_id = story.story_id.clone();
    assign_and_propose(&wire, &story).await?;

    // the first implementation lands its PR, fully verified
    let first_execution = approve_implementation(&wire, &story_id).await?;
    let first_publish_seid = integrated::publish_seid(first_execution);
    let first_branch = format!("aioverload/change-{first_publish_seid}");
    let (first_review, _) = wait_pr_review(&wire, &story_id, first_execution, 1).await?;
    let first_ref = first_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("the PR ref")
        .to_string();
    let first_url = first_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("the PR url")
        .to_string();
    let first = verify_pr_on_github(
        &first_branch,
        &first_ref,
        &first_url,
        first_publish_seid,
        &wire.base_sha,
        &first_line,
    )
    .await?;

    // an empty or whitespace-only reject is the house 422 (HTTP 400) and
    // starts nothing
    for comment in ["", "   "] {
        let fresh = exchange(&wire.factory.stack.iam_base).await?;
        let (status, body) = Api::new(&wire.service.base, &fresh)
            .post(
                &format!("/v0/items/{story_id}/decide"),
                &json!({ "approved": false, "comment": comment }),
            )
            .await?;
        assert_eq!(
            status,
            reqwest::StatusCode::BAD_REQUEST,
            "an empty/whitespace reject is a 422: {body}"
        );
    }
    let (_, detail) = story.reporter.get(&format!("/v0/items/{story_id}")).await?;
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
    let fresh = exchange(&wire.factory.stack.iam_base).await?;
    let (status, body) = Api::new(&wire.service.base, &fresh)
        .post(
            &format!("/v0/items/{story_id}/decide"),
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
    let second_publish_seid = integrated::publish_seid(second_execution);
    let second_branch = format!("aioverload/change-{second_publish_seid}");

    // the second implementation lands a SECOND PR on the NEW branch
    let (second_review, fresh) = wait_pr_review(&wire, &story_id, second_execution, 2).await?;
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
    let second_ref = second_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("the PR ref")
        .to_string();
    let second_url = second_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("the PR url")
        .to_string();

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
        second_publish_seid,
        &wire.base_sha,
        &second_line,
    )
    .await?;

    // merge ONLY the second PR; the first stays open as the evidence
    let merge_sha = merge_pr(second.number, &second.head_sha).await?;
    attest_done(
        &wire,
        &story_id,
        &fresh,
        format!("merged on GitHub: {second_url}"),
    )
    .await?;

    // the loop hygiene of runbook §9
    assert_loop_hygiene(&wire, story.reporter_id).await?;

    // the evidence — non-secret only (both PRs stay on the repository:
    // the second merged, the first open and untouched)
    eprintln!("=== live review-feedback smoke evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("first execution: {first_execution}");
    eprintln!(
        "first pull request (left open): #{} {first_url}",
        first.number
    );
    eprintln!("second execution: {second_execution}");
    eprintln!("second implement run: {second_run_id}");
    eprintln!("second branch: {second_branch}");
    eprintln!("base sha: {}", wire.base_sha);
    eprintln!("merged pull request: #{} {second_url}", second.number);
    eprintln!("merge commit: {merge_sha}");

    // no run environment survives
    wire.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// The live in-flight cancel (runbook §7): a story approved into
/// implementation is cancelled the moment its EXACT implement run records
/// its environment — the run is provably live, its model turn still open
/// (the environment exists before the model answers) — so the cancel chain
/// is exercised for real: the story commits `cancelled`, the authoritative
/// execution ends `cancelled`, the launcher run stops, the exact
/// environment disappears, NO branch and NO PR ever appear for the
/// deterministic publish branch, and the chain settles
/// (`cancel_settled_at`) without ever resurrecting the story. A run that
/// reached the publish first fails the stopped/no-branch/no-PR assertions
/// — the scenario never silently accepts the orphan race.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real GitHub App and the real Kimi model — run explicitly with the AIOVERLOAD_LIVE_* env and KIMI_API_KEY set (see crates/aioverload-connectors/README.md, the live smoke runbook)"]
async fn live_cancel_mid_implementation() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let wire = wire_live("livecancel").await?;

    let smoke_line = format!("AiOverload factory smoke: {}", Uuid::now_v7().simple());
    let story = live_story(
        &wire,
        "Factory smoke: cancel me mid-run",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{smoke_line}\n\nDo not create, modify or delete any other file."
        ),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    let story_id = story.story_id.clone();
    assign_and_propose(&wire, &story).await?;

    // approve → the implementation starts; the cancel token is minted
    // BEFORE the wait so the cancel fires the moment the run is live
    let execution_id = approve_implementation(&wire, &story_id).await?;
    let run_id = integrated::implement_run_id(execution_id);
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    let cancel_token = exchange(&wire.factory.stack.iam_base).await?;

    // the EXACT implement run's environment is recorded — the run is live,
    // its model turn still open
    let env = wait_run_env_live(&wire.factory, run_id).await?;

    // cancel immediately: the story commits `cancelled`
    let (status, body) = Api::new(&wire.service.base, &cancel_token)
        .post(
            &format!("/v0/items/{story_id}/transition"),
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
    wait_execution_status(&wire, execution_id, "cancelled").await?;
    wait_run_stopped(&wire.factory, run_id).await?;
    wait_envs_gone_live(&wire.factory, std::slice::from_ref(&env)).await?;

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

    // the chain settles (`cancel_settled_at`); after a few reconciler
    // sweeps (the interval is 2 s) the story must still be cancelled, with
    // exactly one settle row and no failure row
    wait_cancel_settled(&wire.factory, &story_id).await?;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (_, detail) = story.reporter.get(&format!("/v0/items/{story_id}")).await?;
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
    assert_loop_audit_and_secrets(&wire, story.reporter_id).await?;
    let transitions = audit_allows(
        &wire.factory,
        "workitems.items.transition",
        Some(story.reporter_id),
    )
    .await?;
    assert!(!transitions.is_empty(), "the cancel transition is audited");

    // the evidence — non-secret only (nothing was published; the cancelled
    // story is the whole trace)
    eprintln!("=== live cancel smoke evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("execution: {execution_id} (cancelled)");
    eprintln!("implement run: {run_id} (stopped)");
    eprintln!("branch never published: {branch}");

    // no run environment survives
    wire.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// The live empty change-set (runbook §8): the story asks the model to
/// change NOTHING and still write the manifest with empty lists — the run
/// succeeds with an honest empty change-set, the publish opens a REAL PR
/// whose commit tree equals the base tree (a visible zero-file diff, never
/// a silent no-op), ONLY that PR is merged, `main`'s tree is unchanged by
/// the merge, and the human attestation closes the story.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "live smoke against the real GitHub App and the real Kimi model — run explicitly with the AIOVERLOAD_LIVE_* env and KIMI_API_KEY set (see crates/aioverload-connectors/README.md, the live smoke runbook)"]
async fn live_empty_change_set() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let wire = wire_live("liveempty").await?;

    let story = live_story(
        &wire,
        "Factory smoke: an intentional no-op",
        "This is an intentional no-op change: do NOT create, modify or delete any file in the workspace. Only write the change-set manifest at .aioverload/changes.json containing exactly {\"changed\": [], \"deleted\": []} (both lists empty), then finish.",
        "No file was created, modified or deleted; the change-set manifest lists empty changed and deleted lists.",
    )
    .await?;
    let story_id = story.story_id.clone();
    assign_and_propose(&wire, &story).await?;

    // approve → the implementation runs and publishes the empty change-set
    let execution_id = approve_implementation(&wire, &story_id).await?;
    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    let (pr_review, fresh) = wait_pr_review(&wire, &story_id, execution_id, 1).await?;
    let pr_ref = pr_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("the PR ref")
        .to_string();
    let pr_url = pr_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("the PR url")
        .to_string();

    // the change-set artifact exists and is EXACTLY the empty set — the
    // typed hand-off the launcher uploaded (the agent's changed/deleted
    // manifest is transformed into this shape before the upload)
    let change_sets = integrated::keys_under(&wire.factory, "launcher/runs").await?;
    let change_set_key = change_sets
        .iter()
        .find(|key| key.contains("change-set"))
        .expect("the change-set artifact")
        .clone();
    let change_set: aioverload_events::action::ChangeSet =
        serde_json::from_slice(&integrated::download(&wire.factory, &change_set_key).await?)?;
    assert!(
        change_set.files.is_empty(),
        "an empty files list: {change_set:?}"
    );
    assert!(
        change_set.deletions.is_empty(),
        "an empty deletions list: {change_set:?}"
    );

    // the REAL-GitHub verification: the envelope, the tree equality, the
    // zero-file diff
    let (verified, base_tree) =
        verify_empty_pr_on_github(&branch, &pr_ref, &pr_url, publish_seid, &wire.base_sha).await?;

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
        &wire,
        &story_id,
        &fresh,
        format!("merged on GitHub (empty change-set, zero-file diff): {pr_url}"),
    )
    .await?;

    // the loop hygiene of runbook §9 (the change-set artifact it asserts is
    // the one this scenario already read back as empty)
    assert_loop_hygiene(&wire, story.reporter_id).await?;

    // the evidence — non-secret only
    eprintln!("=== live empty-change-set smoke evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("execution: {execution_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {}", wire.base_sha);
    eprintln!("base tree (unchanged): {base_tree}");
    eprintln!("pull request: #{} {pr_url}", verified.number);
    eprintln!("merge commit: {merge_sha}");

    // no run environment survives
    wire.factory.teardown_asserting_no_envs().await?;
    Ok(())
}
