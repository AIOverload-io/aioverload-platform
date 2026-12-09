//! The live factory smoke (ADR-0026 §9 — the runbook in
//! `crates/aioverload-connectors/README.md`): ONE opt-in happy-path
//! Story → PR run against the REAL GitHub and a REAL Kimi
//! (OpenAI-compatible) model endpoint, over the real factory stack of
//! `support/integrated.rs`. Everything else — Postgres, NATS, iam,
//! workflows, launcher, sandbox, harness, workitems, the REAL
//! github-connector binary and the SeaweedFS hand-off — is the identical
//! stack the simulated factory suite drives.
//!
//! Hard rules:
//!
//! - the live test is `#[ignore]`d: it runs only when invoked explicitly,
//!   with the `AIOVERLOAD_LIVE_*` environment and `KIMI_API_KEY` present;
//! - it touches ONLY the allowlisted repository `AIOverload-io/factory-smoke`:
//!   the guard refuses anything else before any boot, and the preflight
//!   re-proves the target through the GitHub API;
//! - no secret is ever printed: the Kimi key, the App PEM, the webhook
//!   secret and the GitHub tokens are read from the environment, used, and
//!   hunted in every reachable corpus — failure messages name the corpus
//!   and the secret KIND, never the value.
//!
//! Run it — the required environment (the `AIOVERLOAD_LIVE_*` variables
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

/// The reporter's credentials (a throwaway principal of the test iam).
const REPORTER_NAME: &str = "reporter-live";
/// The reporter's password.
const REPORTER_PASSWORD: &str = "reporter-live-password";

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
    // the environment and the hard guard — before ANY boot
    let live = integrated::LiveFactoryEnv::from_env()?;
    let base_sha = preflight().await?;

    // the real factory stack: the live GitHub API, the real model endpoint
    let docker = support::docker().await?;
    let factory = integrated::boot_live_factory_stack(&docker, &live).await?;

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

    // the story: a deterministic, tiny, non-empty change (the run-unique
    // line keeps the diff non-empty even after a previous merged smoke)
    let smoke_line = format!("AiOverload factory smoke: {}", Uuid::now_v7().simple());
    let (reporter_token, reporter_id) = factory
        .stack
        .create_human(REPORTER_NAME, REPORTER_PASSWORD)
        .await?;
    let reporter = Api::new(&service.base, &reporter_token);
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
        "Factory smoke: write SMOKE.md",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{smoke_line}\n\nDo not create, modify or delete any other file."
        ),
        "SMOKE.md exists at the workspace root and holds exactly the requested line; no other file was created, modified or deleted.",
        integrated::LIVE_CATALOG_KEY,
    )
    .await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = factory
        .stack
        .create_agent_with_delegation("implementer-live", &reporter_token, &["events.agent"])
        .await?;

    // assign → the real model's analysis lands a proposal (its text is
    // free-form — only its presence is asserted, never scripted content)
    let (status, body) = reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the assignment failed: {status} {body}").into());
    }
    let (in_review, _) = wait_item_live(
        &factory.stack.iam_base,
        &service.base,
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

    // approve → the implementation starts (snapshot → real model edits →
    // the connector publishes)
    let fresh = exchange(&factory.stack.iam_base).await?;
    let (status, body) = Api::new(&service.base, &fresh)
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

    let (pr_review, fresh) = match wait_item_live(
        &factory.stack.iam_base,
        &service.base,
        &story_id,
        "pr_review",
        &["in_review", "cancelled"],
        Duration::from_secs(60 * 60),
    )
    .await
    {
        Ok(done) => done,
        Err(error) => {
            dump_live_state(&factory, &workflows_admin, execution_id).await;
            return Err(error);
        }
    };
    assert_eq!(pr_review["item"]["current_pr"]["provider"], "github");
    let pr_ref = pr_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("the PR ref")
        .to_string();
    let pr_url = pr_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("the PR url")
        .to_string();
    let attempts = pr_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 1, "exactly one attempt");
    assert_eq!(
        attempts[0]["base_sha"], base_sha,
        "the snapshot pinned the preflight main"
    );
    assert_eq!(attempts[0]["branch"], branch, "the deterministic branch");
    assert_eq!(attempts[0]["run_id"], run_id.to_string());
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

    // the REAL-GitHub verification (runbook §9): exactly one open PR on the
    // deterministic branch, base main, the effect marker in the body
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
    assert_eq!(prs[0]["head"]["ref"], branch.as_str());
    assert_eq!(prs[0]["html_url"].as_str().unwrap_or_default(), pr_url);
    let pr_body = prs[0]["body"].as_str().unwrap_or_default();
    assert!(
        pr_body.contains(&format!("<!-- aioverload:effect:{publish_seid} -->")),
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

    // the diff is EXACTLY the requested tiny change — verified before any
    // merge; anything else the model touched fails the run here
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

    // merge ONLY this PR, then the human attestation closes the story
    // (runbook §3 step 6). `sha` is GitHub's optimistic-concurrency
    // precondition: the merge refuses if the head moved since the
    // verification above.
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
    let merge_sha = merged["sha"].as_str().unwrap_or_default().to_string();
    let (status, body) = Api::new(&service.base, &fresh)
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

    // the loop's allows are readable in iam's trail (runbook §9)
    let decides = audit_allows(&factory, "workitems.items.decide", Some(reporter_id)).await?;
    assert!(
        !decides.is_empty(),
        "the reporter's decide allow is audited"
    );
    let invokes = audit_allows(&factory, "workflows.action.invoke", None).await?;
    assert!(
        !invokes.is_empty(),
        "the workflow action invokes are audited"
    );

    // the launcher's change-set artifact exists (the connector read it from
    // the hand-off)
    let change_sets = integrated::keys_under(&factory, "launcher/runs").await?;
    assert!(
        change_sets.iter().any(|key| key.contains("change-set")),
        "the change-set artifact is stored: {change_sets:?}"
    );

    // the secret hygiene of the whole run
    assert_no_secret_leaks(&factory, &service, &live).await?;

    // the evidence — non-secret only (the merged PR stays on the
    // repository as the run's artifact; nothing on GitHub is deleted)
    eprintln!("=== live factory smoke evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("execution: {execution_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {base_sha}");
    eprintln!("pull request: #{number} {pr_url}");
    eprintln!("merge commit: {merge_sha}");

    // no run environment survives (the launcher's finalize destroyed it;
    // the Drop guard proves nothing remains)
    factory.teardown_asserting_no_envs().await?;
    Ok(())
}
