//! M2b opt-in LIVE acceptance: the complete Story→PR vertical driven through
//! the real `aioverload_app::App` (co-located `api` + `worker` over
//! disposable snapshot databases, isolated NATS and Docker scope) with the
//! separately deployed own harness calling the REAL Kimi endpoint and the
//! official in-process GitHub connector calling the REAL GitHub App on
//! `AIOverload-io/factory-smoke` only.
//!
//! Hard rules:
//!
//! - every scenario is `#[ignore]`d and serialized on `LIVE_LOCK`; run with
//!   `--ignored --test-threads=1 --nocapture` and the documented
//!   `AIOVERLOAD_LIVE_*` + `KIMI_API_KEY` environment;
//! - `require_live_repository("AIOverload-io/factory-smoke")` and the `gh`
//!   preflight (private repo, default branch `main`, pinned base SHA) run
//!   before any Docker or vendor effect;
//! - `KIMI_API_KEY` stays in the harness daemon's own environment
//!   (`ModelRegistry` reads it at session start for rig); the `ours` profile
//!   spawns no CLI in the sandbox, so no provider credential ever enters
//!   `run.sh`, JetStream, the launcher or the workspace;
//! - only scenario-owned deterministic branches/PRs are verified and merged
//!   (by verified head SHA); nothing on GitHub is deleted or closed, and no
//!   unrelated repository state is touched;
//! - secret scans cover all seven databases (including `dbos` and `bytea`),
//!   JetStream payloads and headers, S3 keys and objects, runner/rollout
//!   files, captured app+harness logs, and the live sandbox container env;
//!   failure messages name the corpus and secret KIND, never a value.

mod support;

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use support::factory::integrated::{
    self, activity_kinds, create_epic, create_story, implement_run_id, publish_seid,
};
use support::factory::{
    Api, FactoryInfra, RunningFactoryApp, assert_command_allow_audit, dump_all_databases,
    dump_jetstream, dump_objects, dump_runner_files, wait_run_env,
};
use support::{EnvNames, TestResult, assert_env_gone, wait_env_gone, wait_execution_status};
use uuid::Uuid;

const REPO: &str = integrated::LIVE_REPOSITORY;
const CATALOG_KEY: &str = integrated::LIVE_CATALOG_KEY;
const SMOKE_ACCEPTANCE: &str = "SMOKE.md exists at the workspace root and holds exactly the requested line; no other file was created, modified or deleted.";

static LIVE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------
// The authorized gh CLI driver (never reads or prints gh's token).
// ---------------------------------------------------------------------------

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

async fn gh_api(path: &str) -> TestResult<Value> {
    Ok(serde_json::from_str(&gh(&["api", path]).await?)?)
}

async fn gh_api_absent(path: &str) -> TestResult<Option<Value>> {
    let output = tokio::process::Command::new("gh")
        .args(["api", path])
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .map_err(|e| format!("the gh CLI is not runnable ({e})"))?;
    if output.status.success() {
        return Ok(Some(serde_json::from_slice(&output.stdout)?));
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("HTTP 404") {
        return Ok(None);
    }
    Err(format!("`gh api {path}` failed: {stderr}").into())
}

/// Verifies `gh` auth and the exact private `AIOverload-io/factory-smoke`
/// target on `main` before any Docker boot or vendor effect; returns the
/// pinned `main` head SHA.
async fn preflight() -> TestResult<String> {
    integrated::require_live_repository(REPO)?;
    let status = tokio::process::Command::new("gh")
        .args(["auth", "status"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .await
        .map_err(|e| format!("the gh CLI is not runnable ({e})"))?;
    if !status.success() {
        return Err("the gh CLI is not authenticated — `gh auth login` first".into());
    }
    let repo = gh_api(&format!("repos/{REPO}")).await?;
    integrated::require_live_repository(repo["full_name"].as_str().unwrap_or_default())?;
    if repo["private"].as_bool() != Some(true) {
        return Err(format!("{REPO} must stay private").into());
    }
    if repo["default_branch"].as_str() != Some("main") {
        return Err(format!("{REPO}'s default branch must be `main`").into());
    }
    let reference = gh_api(&format!("repos/{REPO}/git/ref/heads/main")).await?;
    Ok(reference["object"]["sha"]
        .as_str()
        .expect("the main head sha")
        .to_string())
}

struct VerifiedPr {
    number: u64,
    head_sha: String,
    body: String,
}

async fn verify_pr_envelope(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
) -> TestResult<VerifiedPr> {
    let owner = REPO.split('/').next().expect("the owner");
    let prs = gh_api(&format!(
        "repos/{REPO}/pulls?state=open&head={owner}:{branch}"
    ))
    .await?;
    let prs = prs.as_array().expect("the PR list");
    assert_eq!(prs.len(), 1, "exactly one open scenario PR for {branch}");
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
        "the deterministic effect marker rides the PR body"
    );
    let reference = gh_api(&format!("repos/{REPO}/git/ref/heads/{branch}")).await?;
    let head_sha = reference["object"]["sha"]
        .as_str()
        .expect("the head sha")
        .to_string();
    let commit = gh_api(&format!("repos/{REPO}/git/commits/{head_sha}")).await?;
    let parents = commit["parents"].as_array().expect("the parents");
    assert_eq!(parents.len(), 1, "one parent commit");
    assert_eq!(
        parents[0]["sha"], base_sha,
        "the commit parents the pinned base"
    );
    Ok(VerifiedPr {
        number,
        head_sha,
        body,
    })
}

async fn verify_pr_on_github(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
    smoke_line: &str,
) -> TestResult<VerifiedPr> {
    let verified = verify_pr_envelope(branch, pr_ref, pr_url, publish_seid, base_sha).await?;
    let files = gh_api(&format!("repos/{REPO}/pulls/{}/files", verified.number)).await?;
    let files = files.as_array().expect("the PR files");
    assert_eq!(
        files.len(),
        1,
        "the model touched exactly one file: {files:?}"
    );
    assert_eq!(files[0]["filename"], "SMOKE.md");
    let content = gh(&[
        "api",
        &format!("repos/{REPO}/contents/SMOKE.md?ref={}", verified.head_sha),
        "-H",
        "Accept: application/vnd.github.raw+json",
    ])
    .await?;
    assert_eq!(
        content.lines().count(),
        1,
        "SMOKE.md holds one line: {content:?}"
    );
    assert_eq!(
        content.trim_end(),
        smoke_line,
        "SMOKE.md holds the exact requested line"
    );
    Ok(verified)
}

async fn verify_empty_pr_on_github(
    branch: &str,
    pr_ref: &str,
    pr_url: &str,
    publish_seid: Uuid,
    base_sha: &str,
) -> TestResult<(VerifiedPr, String)> {
    let verified = verify_pr_envelope(branch, pr_ref, pr_url, publish_seid, base_sha).await?;
    let head_commit = gh_api(&format!("repos/{REPO}/git/commits/{}", verified.head_sha)).await?;
    let head_tree = head_commit["tree"]["sha"].as_str().expect("the head tree");
    let base_commit = gh_api(&format!("repos/{REPO}/git/commits/{base_sha}")).await?;
    let base_tree = base_commit["tree"]["sha"].as_str().expect("the base tree");
    assert_eq!(
        head_tree, base_tree,
        "the empty PR's head tree equals the base tree"
    );
    let files = gh_api(&format!("repos/{REPO}/pulls/{}/files", verified.number)).await?;
    assert_eq!(
        files.as_array().expect("the PR files").len(),
        0,
        "an empty change-set publishes a zero-file diff: {files:?}"
    );
    Ok((verified, base_tree.to_string()))
}

/// Merges ONLY the verified scenario PR, guarded by GitHub's `sha`
/// optimistic-concurrency precondition.
async fn merge_pr(number: u64, head_sha: &str) -> TestResult<String> {
    let merged = gh(&[
        "api",
        "-X",
        "PUT",
        &format!("repos/{REPO}/pulls/{number}/merge"),
        "-f",
        &format!("sha={head_sha}"),
    ])
    .await?;
    let merged: Value = serde_json::from_str(&merged)?;
    assert_eq!(merged["merged"], true, "the scenario PR merged: {merged}");
    Ok(merged["sha"].as_str().unwrap_or_default().to_string())
}

// ---------------------------------------------------------------------------
// The app-driven live wiring and waits (auth-refreshing, bounded).
// ---------------------------------------------------------------------------

struct LiveWire {
    live: integrated::LiveFactoryEnv,
    base_sha: String,
    infra: FactoryInfra,
    app: RunningFactoryApp,
}

async fn wire_live(tag: &str) -> TestResult<LiveWire> {
    let live = integrated::LiveFactoryEnv::from_env()?;
    let base_sha = preflight().await?;
    let mut infra = FactoryInfra::boot_live(tag, &live).await?;
    let app = RunningFactoryApp::boot(&mut infra).await?;
    Ok(LiveWire {
        live,
        base_sha,
        infra,
        app,
    })
}

impl LiveWire {
    async fn exchange_reporter(&self) -> TestResult<String> {
        let response = reqwest::Client::new()
            .post(format!("{}/v0/tokens/exchange", self.app.base))
            .json(&json!({
                "username": self.infra.seed.reporter_name,
                "password": self.infra.seed.reporter_password,
            }))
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

    async fn wait_item_live(
        &self,
        story_id: &str,
        want: &str,
        bail_on: &[&str],
        budget: Duration,
    ) -> TestResult<(Value, String)> {
        let deadline = Instant::now() + budget;
        let mut token = self.exchange_reporter().await?;
        let mut minted = Instant::now();
        loop {
            if minted.elapsed() > Duration::from_secs(600) {
                token = self.exchange_reporter().await?;
                minted = Instant::now();
            }
            let (status, body) = Api::new(&self.app.base, &token)
                .get(&format!("/v0/items/{story_id}"))
                .await?;
            if status == reqwest::StatusCode::UNAUTHORIZED {
                token = self.exchange_reporter().await?;
                minted = Instant::now();
                continue;
            }
            let current = body["item"]["status"].as_str().unwrap_or_default();
            if current == want {
                return Ok((body, token));
            }
            if bail_on.contains(&current) {
                let (_, execution_view) = self
                    .latest_execution_diagnostic(&body)
                    .await
                    .unwrap_or_default();
                return Err(format!(
                    "the story fell back to `{current}` waiting for `{want}`: {body}\nlast execution: {execution_view}"
                )
                .into());
            }
            if Instant::now() > deadline {
                return Err(
                    format!("the story never reached `{want}` within {budget:?}: {body}").into(),
                );
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }

    async fn latest_execution_diagnostic(
        &self,
        detail: &Value,
    ) -> Option<(reqwest::StatusCode, Value)> {
        let execution = detail["item"]["implementation_execution_id"]
            .as_str()
            .or_else(|| detail["item"]["analysis_execution_id"].as_str())?;
        Api::new(&self.app.base, &self.app.admin_token)
            .get(&format!("/v0/executions/{execution}"))
            .await
            .ok()
    }

    async fn audit_entries(
        &self,
        action: &str,
        principal_id: Option<Uuid>,
        kind: &str,
    ) -> TestResult<Vec<Value>> {
        for _ in 0..75 {
            let mut query = vec![("kind", kind.to_string()), ("action", action.to_string())];
            if let Some(id) = principal_id {
                query.push(("principal_id", id.to_string()));
            }
            let response = reqwest::Client::new()
                .get(format!("{}/v0/audit", self.app.base))
                .bearer_auth(&self.app.admin_token)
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
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Err(format!("no `{kind}` audit entries for `{action}`").into())
    }
}

struct LiveStory {
    reporter: Api,
    reporter_id: Uuid,
    story_id: String,
    agent_id: Uuid,
    delegation_id: Uuid,
}

impl LiveStory {
    fn reporter_token(&self) -> &str {
        self.reporter.token()
    }
}

async fn live_story(
    wire: &LiveWire,
    title: &str,
    description: &str,
    acceptance: &str,
) -> TestResult<LiveStory> {
    let (reporter, reporter_token) = wire.infra.reporter(&wire.app.base).await?;
    let reporter_id = wire.infra.seed.reporter_id;
    let project_id = wire.infra.seed.project_id;
    let (status, body) = reporter
        .post(
            &format!("/v0/projects/{project_id}/repositories"),
            &json!({ "key": CATALOG_KEY, "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the repository registration failed: {status} {body}").into());
    }
    let epic = create_epic(&reporter, &project_id.to_string(), "Factory M2b live smoke").await?;
    let epic_id = epic["id"].as_str().expect("an epic id").to_string();
    let story = create_story(
        &reporter,
        &project_id.to_string(),
        &epic_id,
        title,
        description,
        acceptance,
        CATALOG_KEY,
    )
    .await?;
    let story_id = story["id"].as_str().expect("a story id").to_string();
    let response = reqwest::Client::new()
        .post(format!("{}/v0/delegations", wire.app.base))
        .bearer_auth(&reporter_token)
        .json(&json!({
            "agent_name": format!("live-implementer-{}", Uuid::now_v7().simple()),
            "scopes": ["events.agent"],
            "ttl_seconds": 3600,
        }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the delegation failed: {}", response.text().await?).into());
    }
    let body: Value = response.json().await?;
    Ok(LiveStory {
        reporter,
        reporter_id,
        story_id,
        agent_id: body["agent_id"].as_str().expect("an agent id").parse()?,
        delegation_id: body["delegation_id"]
            .as_str()
            .expect("a delegation id")
            .parse()?,
    })
}

async fn assign_and_propose(wire: &LiveWire, story: &LiveStory) -> TestResult<Uuid> {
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
    let (in_review, _) = wire
        .wait_item_live(
            &story.story_id,
            "in_review",
            &["ready", "cancelled"],
            Duration::from_secs(15 * 60),
        )
        .await?;
    let proposals = in_review["proposals"].as_array().expect("proposals");
    assert_eq!(proposals.len(), 1, "exactly one proposal: {in_review}");
    assert!(
        proposals[0]["body"]
            .as_str()
            .is_some_and(|b| !b.trim().is_empty()),
        "a non-empty proposal body"
    );
    Ok(in_review["item"]["analysis_execution_id"]
        .as_str()
        .expect("the analysis execution id")
        .parse()?)
}

async fn approve_implementation(wire: &LiveWire, story_id: &str) -> TestResult<Uuid> {
    let fresh = wire.exchange_reporter().await?;
    let (status, body) = Api::new(&wire.app.base, &fresh)
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "implementing");
    Ok(body["implementation_execution_id"]
        .as_str()
        .expect("the implementation execution id")
        .parse()?)
}

async fn wait_pr_review(
    wire: &LiveWire,
    story_id: &str,
    execution_id: Uuid,
    expected_attempts: usize,
) -> TestResult<(Value, String)> {
    let run_id = implement_run_id(execution_id);
    let branch = format!("aioverload/change-{}", publish_seid(execution_id));
    let (pr_review, fresh) = wire
        .wait_item_live(
            story_id,
            "pr_review",
            &["in_review", "cancelled"],
            Duration::from_secs(45 * 60),
        )
        .await?;
    assert_eq!(pr_review["item"]["current_pr"]["provider"], "github");
    let attempts = pr_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), expected_attempts, "the attempt rows");
    let attempt = &attempts[expected_attempts - 1];
    assert_eq!(
        attempt["base_sha"], wire.base_sha,
        "the snapshot pinned preflight main"
    );
    assert_eq!(attempt["branch"], branch, "the deterministic branch");
    assert_eq!(attempt["run_id"], run_id.to_string());
    Ok((pr_review, fresh))
}

async fn attest_done(wire: &LiveWire, story_id: &str, comment: String) -> TestResult<()> {
    let fresh = wire.exchange_reporter().await?;
    let (status, body) = Api::new(&wire.app.base, &fresh)
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true, "comment": comment }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "done");
    Ok(())
}

/// Asserts the live sandbox container's own environment carries none of the
/// platform/vendor credentials (the `ours` profile passes only non-secret
/// sandbox bookkeeping into the container).
async fn assert_sandbox_env_clean(wire: &LiveWire, env: &EnvNames) -> TestResult<()> {
    let inspect = wire
        .infra
        .infra
        .docker
        .inspect_container(&env.container, None)
        .await?;
    let env_vars = inspect.config.and_then(|c| c.env).unwrap_or_default();
    let joined = env_vars.join("\n");
    let kimi = std::env::var("KIMI_API_KEY").expect("validated at boot");
    for secret in [
        kimi.as_str(),
        wire.live.private_key_pem.as_str(),
        wire.live.webhook_secret.as_str(),
        integrated::FACTORY_S3_SECRET,
    ] {
        assert!(
            !secret.is_empty() && !joined.contains(secret),
            "a credential leaked into the sandbox env"
        );
    }
    for marker in [
        "GITHUB",
        "AWS_",
        "S3_",
        "PRIVATE_KEY",
        "KIMI_API_KEY",
        "ghs_",
    ] {
        assert!(
            !joined.contains(marker),
            "the sandbox env carries `{marker}`: {env_vars:?}"
        );
    }
    Ok(())
}

/// The strict live secret + audit hygiene across all seven databases
/// (including `dbos` and `bytea`), JetStream payloads and headers, S3 keys
/// and objects, runner/rollout files and captured app+harness logs.
async fn assert_live_hygiene(
    wire: &LiveWire,
    reporter_id: Uuid,
    reporter_token: &str,
    publishing: bool,
) -> TestResult<()> {
    let reporter_action = if publishing {
        "workitems.items.decide"
    } else {
        "workitems.items.transition"
    };
    wire.audit_entries(reporter_action, Some(reporter_id), "allow")
        .await?;
    wire.audit_entries("workflows.action.invoke", None, "allow")
        .await?;
    wire.audit_entries(
        "workflows.executions.start",
        Some(wire.app.service_id),
        "allow",
    )
    .await?;

    let kimi = std::env::var("KIMI_API_KEY").expect("validated at boot");
    let pem_line = wire
        .live
        .private_key_pem
        .lines()
        .find(|line| !line.starts_with("-----") && !line.trim().is_empty())
        .unwrap_or_default()
        .to_string();
    let service_token = wire
        .app
        .app
        .as_ref()
        .expect("running app")
        .config()
        .launcher
        .sandbox
        .service_token
        .clone()
        .expect("the service token");
    let secrets: Vec<(&str, &str)> = vec![
        ("the Kimi API key", kimi.as_str()),
        ("the App private key body", pem_line.as_str()),
        ("the webhook secret", wire.live.webhook_secret.as_str()),
        ("the S3 secret", integrated::FACTORY_S3_SECRET),
        ("the reporter bearer", reporter_token),
        ("the admin bearer", wire.app.admin_token.as_str()),
        ("the service bearer", service_token.as_str()),
    ];
    for (kind, secret) in &secrets {
        assert!(
            !secret.is_empty(),
            "{kind} read back empty — the scan would be vacuous"
        );
    }
    let logs = wire
        .infra
        .logs
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let corpora: Vec<(&str, String)> = vec![
        (
            "the seven databases (incl. dbos/bytea)",
            dump_all_databases(&wire.infra).await?,
        ),
        (
            "JetStream payloads and headers",
            dump_jetstream(&wire.infra).await?,
        ),
        (
            "the S3 bucket keys and objects",
            dump_objects(&wire.infra).await?,
        ),
        ("the runner/rollout files", dump_runner_files(&wire.infra)?),
        ("the captured app and harness logs", logs.clone()),
    ];
    for (corpus_name, corpus) in &corpora {
        for (kind, secret) in &secrets {
            assert!(!corpus.contains(secret), "{kind} leaked into {corpus_name}");
        }
        for marker in [
            "BEGIN PRIVATE KEY",
            "ghs_",
            "eyJhbGciOiJSUzI1NiI",
            "v4.public.",
        ] {
            assert!(
                !corpus.contains(marker),
                "credential shape `{marker}` leaked into {corpus_name}"
            );
        }
    }
    Ok(())
}

async fn teardown_live(wire: LiveWire) -> TestResult<()> {
    wire.app.teardown(&wire.infra).await?;
    let mut infra = wire.infra;
    infra.infra.cleanup().await;
    Ok(())
}

// ---------------------------------------------------------------------------
// The four opt-in live scenarios (serialized on LIVE_LOCK).
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[ignore = "M2b live acceptance on AIOverload-io/factory-smoke with real Kimi + GitHub App — run explicitly with --ignored --test-threads=1"]
async fn live_app_happy_story_to_pull_request() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let started = Instant::now();
    let mut wire = wire_live("m2bhappy").await?;
    let smoke_line = format!("AiOverload M2b app live smoke: {}", Uuid::now_v7().simple());
    let story = live_story(
        &wire,
        "M2b live smoke: write SMOKE.md",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{smoke_line}\n\nDo not create, modify or delete any other file."
        ),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    let story_id = story.story_id.clone();

    let analysis_execution = assign_and_propose(&wire, &story).await?;
    let execution_id = approve_implementation(&wire, &story_id).await?;
    let run_id = implement_run_id(execution_id);
    let publish_seid = publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");

    let env = wait_run_env(&wire.infra, run_id).await?;
    wire.infra.infra.track_names(&env);
    assert_sandbox_env_clean(&wire, &env).await?;

    let (pr_review, _) = wait_pr_review(&wire, &story_id, execution_id, 1).await?;
    assert_eq!(
        activity_kinds(&pr_review),
        vec![
            "created",
            "assigned",
            "proposal_recorded",
            "decided",
            "implementation_recorded"
        ]
    );
    let (status, steps) = story
        .reporter
        .get(&format!("/v0/executions/{execution_id}/steps"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{steps}");
    let (status, run_view) = story.reporter.get(&format!("/v0/agents/{run_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{run_view}");
    let (status, _) = story
        .reporter
        .get(&format!("/v0/agents/{run_id}/output"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let artifact_id = run_view["artifacts"]
        .as_array()
        .expect("artifacts")
        .iter()
        .find(|a| a["kind"] == "change-set")
        .and_then(|a| a["id"].as_str())
        .expect("the change-set artifact");
    let range = reqwest::Client::new()
        .get(format!(
            "{}/v0/agents/{run_id}/artifacts/{artifact_id}",
            wire.app.base
        ))
        .bearer_auth(wire.exchange_reporter().await?)
        .header(reqwest::header::RANGE, "bytes=0-9")
        .send()
        .await?;
    assert_eq!(range.status(), reqwest::StatusCode::PARTIAL_CONTENT);

    // Outsider denials on item / execution / run / artifact / output, audited.
    let outsider_name = format!("live-outsider-{}", Uuid::now_v7().simple());
    let outsider_password = "live-outsider-synthetic-password";
    let iam_pool = aioverload_iam_server::db::connect(&wire.infra.infra.iam_db_url).await?;
    let hash = aioverload_iam::apikey::KeyHasher::new().hash(outsider_password)?;
    let outsider_id = Uuid::now_v7();
    aioverload_iam_server::db::Store::new(iam_pool)
        .create_principal(
            outsider_id,
            "human",
            &outsider_name,
            false,
            Some(&hash),
            None,
        )
        .await?;
    let outsider_login = reqwest::Client::new()
        .post(format!("{}/v0/tokens/exchange", wire.app.base))
        .json(&json!({ "username": outsider_name, "password": outsider_password }))
        .send()
        .await?;
    let outsider_token = outsider_login.json::<Value>().await?["token"]
        .as_str()
        .expect("outsider token")
        .to_string();
    let outsider = Api::new(&wire.app.base, &outsider_token);
    for (method, path) in [
        ("GET", format!("/v0/items/{story_id}")),
        ("GET", format!("/v0/executions/{execution_id}")),
        ("GET", format!("/v0/agents/{run_id}")),
        (
            "GET",
            format!("/v0/agents/{run_id}/artifacts/{artifact_id}"),
        ),
        ("GET", format!("/v0/agents/{run_id}/output")),
    ] {
        let (status, _) = outsider.get(&path).await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "the outsider is refused on {method} {path}"
        );
    }
    wire.audit_entries("workitems.items.get", Some(outsider_id), "deny")
        .await?;
    wire.audit_entries("workflows.executions.get", Some(outsider_id), "deny")
        .await?;
    wire.audit_entries("launcher.agents.read", Some(outsider_id), "deny")
        .await?;

    let pr_ref = pr_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("pr ref");
    let pr_url = pr_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("pr url");
    let verified = verify_pr_on_github(
        &branch,
        pr_ref,
        pr_url,
        publish_seid,
        &wire.base_sha,
        &smoke_line,
    )
    .await?;
    let merge_sha = merge_pr(verified.number, &verified.head_sha).await?;
    attest_done(&wire, &story_id, format!("merged on GitHub: {pr_url}")).await?;
    assert_live_hygiene(&wire, story.reporter_id, story.reporter_token(), true).await?;

    eprintln!("=== M2b LIVE happy-path evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("analysis execution: {analysis_execution}");
    eprintln!("implementation execution: {execution_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {}", wire.base_sha);
    eprintln!("pull request: #{} {pr_url}", verified.number);
    eprintln!("merge commit: {merge_sha}");
    eprintln!("outsider: {outsider_id} (denials audited)");
    eprintln!("elapsed: {:.2?}", started.elapsed());

    teardown_live(wire).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "M2b live acceptance on AIOverload-io/factory-smoke with real Kimi + GitHub App — run explicitly with --ignored --test-threads=1"]
async fn live_app_review_feedback_second_attempt() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let started = Instant::now();
    let wire = wire_live("m2bretry").await?;
    let first_line = format!(
        "AiOverload M2b app live smoke: {} (first attempt)",
        Uuid::now_v7().simple()
    );
    let second_line = format!(
        "AiOverload M2b app live smoke: {} (second attempt)",
        Uuid::now_v7().simple()
    );
    let story = live_story(
        &wire,
        "M2b live smoke: revise SMOKE.md",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{first_line}\n\nDo not create, modify or delete any other file."
        ),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    let story_id = story.story_id.clone();
    assign_and_propose(&wire, &story).await?;

    let first_execution = approve_implementation(&wire, &story_id).await?;
    let first_publish_seid = publish_seid(first_execution);
    let first_branch = format!("aioverload/change-{first_publish_seid}");
    let (first_review, _) = wait_pr_review(&wire, &story_id, first_execution, 1).await?;
    let first_ref = first_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("first ref");
    let first_url = first_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("first url");
    let first = verify_pr_on_github(
        &first_branch,
        first_ref,
        first_url,
        first_publish_seid,
        &wire.base_sha,
        &first_line,
    )
    .await?;

    for comment in ["", "   "] {
        let (status, body) = story
            .reporter
            .post(
                &format!("/v0/items/{story_id}/decide"),
                &json!({ "approved": false, "comment": comment }),
            )
            .await?;
        assert_eq!(status, reqwest::StatusCode::BAD_REQUEST, "{body}");
    }

    let feedback = format!(
        "The SMOKE.md content is wrong. Update SMOKE.md to contain exactly this one line instead:\n\n{second_line}\n\nDo not create, modify or delete any other file."
    );
    let (status, second) = story
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": false, "comment": feedback }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{second}");
    assert_eq!(second["implementation_seq"], 2);
    let second_execution: Uuid = second["implementation_execution_id"]
        .as_str()
        .expect("second execution")
        .parse()?;
    assert_ne!(first_execution, second_execution);
    let second_run_id = implement_run_id(second_execution);
    let second_publish_seid = publish_seid(second_execution);
    let second_branch = format!("aioverload/change-{second_publish_seid}");

    let (second_review, _) = wait_pr_review(&wire, &story_id, second_execution, 2).await?;
    let attempts = second_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts[1]["input"]["review_feedback"], feedback);
    assert_eq!(attempts[0]["branch"], first_branch);
    let second_ref = second_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("second ref");
    let second_url = second_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("second url");

    let first_now = gh_api(&format!("repos/{REPO}/pulls/{}", first.number)).await?;
    assert_eq!(first_now["state"], "open", "the first PR stays open");
    assert_eq!(
        first_now["head"]["sha"], first.head_sha,
        "the first PR head is untouched"
    );
    assert_eq!(first_now["body"].as_str().unwrap_or_default(), first.body);

    assert_ne!(first.number.to_string(), second_ref);
    let second = verify_pr_on_github(
        &second_branch,
        second_ref,
        second_url,
        second_publish_seid,
        &wire.base_sha,
        &second_line,
    )
    .await?;
    let merge_sha = merge_pr(second.number, &second.head_sha).await?;
    attest_done(&wire, &story_id, format!("merged on GitHub: {second_url}")).await?;
    assert_live_hygiene(&wire, story.reporter_id, story.reporter_token(), true).await?;

    eprintln!("=== M2b LIVE review-retry evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("first execution: {first_execution}");
    eprintln!(
        "first pull request (left open, untouched): #{} {first_url}",
        first.number
    );
    eprintln!("second execution: {second_execution}");
    eprintln!("second implement run: {second_run_id}");
    eprintln!("second branch: {second_branch}");
    eprintln!("base sha: {}", wire.base_sha);
    eprintln!("merged pull request: #{} {second_url}", second.number);
    eprintln!("merge commit: {merge_sha}");
    eprintln!("elapsed: {:.2?}", started.elapsed());

    teardown_live(wire).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "M2b live acceptance on AIOverload-io/factory-smoke with real Kimi + GitHub App — run explicitly with --ignored --test-threads=1"]
async fn live_app_empty_change_set() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let started = Instant::now();
    let wire = wire_live("m2bempty").await?;
    let story = live_story(
        &wire,
        "M2b live smoke: an intentional no-op",
        "This is an intentional no-op change: do NOT create, modify or delete any file in the workspace. Only write the change-set manifest at .aioverload/changes.json containing exactly {\"changed\": [], \"deleted\": []} (both lists empty), then finish.",
        "No file was created, modified or deleted; the change-set manifest lists empty changed and deleted lists.",
    )
    .await?;
    let story_id = story.story_id.clone();
    assign_and_propose(&wire, &story).await?;
    let execution_id = approve_implementation(&wire, &story_id).await?;
    let run_id = implement_run_id(execution_id);
    let publish_seid = publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    let (pr_review, _) = wait_pr_review(&wire, &story_id, execution_id, 1).await?;
    let pr_ref = pr_review["item"]["current_pr"]["ref"]
        .as_str()
        .expect("pr ref");
    let pr_url = pr_review["item"]["current_pr"]["url"]
        .as_str()
        .expect("pr url");

    let (status, run_view) = story.reporter.get(&format!("/v0/agents/{run_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let artifact_id = run_view["artifacts"]
        .as_array()
        .expect("artifacts")
        .iter()
        .find(|a| a["kind"] == "change-set")
        .and_then(|a| a["id"].as_str())
        .expect("the change-set artifact");
    let artifact_bytes = reqwest::Client::new()
        .get(format!(
            "{}/v0/agents/{run_id}/artifacts/{artifact_id}",
            wire.app.base
        ))
        .bearer_auth(wire.exchange_reporter().await?)
        .send()
        .await?
        .bytes()
        .await?;
    let change_set: aioverload_events::action::ChangeSet = serde_json::from_slice(&artifact_bytes)?;
    assert!(
        change_set.files.is_empty(),
        "empty files list: {change_set:?}"
    );
    assert!(
        change_set.deletions.is_empty(),
        "empty deletions list: {change_set:?}"
    );

    let (verified, base_tree) =
        verify_empty_pr_on_github(&branch, pr_ref, pr_url, publish_seid, &wire.base_sha).await?;
    let merge_sha = merge_pr(verified.number, &verified.head_sha).await?;
    let main = gh_api(&format!("repos/{REPO}/git/ref/heads/main")).await?;
    let main_head = main["object"]["sha"].as_str().expect("main head");
    let main_commit = gh_api(&format!("repos/{REPO}/git/commits/{main_head}")).await?;
    assert_eq!(
        main_commit["tree"]["sha"].as_str().expect("main tree"),
        base_tree,
        "the empty merge left main's tree unchanged"
    );
    attest_done(
        &wire,
        &story_id,
        format!("merged on GitHub (empty change-set, zero-file diff): {pr_url}"),
    )
    .await?;
    assert_live_hygiene(&wire, story.reporter_id, story.reporter_token(), true).await?;

    eprintln!("=== M2b LIVE empty-change-set evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("execution: {execution_id}");
    eprintln!("implement run: {run_id}");
    eprintln!("branch: {branch}");
    eprintln!("base sha: {}", wire.base_sha);
    eprintln!("base tree (unchanged on main): {base_tree}");
    eprintln!("pull request: #{} {pr_url}", verified.number);
    eprintln!("merge commit: {merge_sha}");
    eprintln!("elapsed: {:.2?}", started.elapsed());

    teardown_live(wire).await
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "M2b live acceptance on AIOverload-io/factory-smoke with real Kimi + GitHub App — run explicitly with --ignored --test-threads=1"]
async fn live_app_cancel_mid_implementation() -> TestResult {
    let _serial = LIVE_LOCK.lock().await;
    let started = Instant::now();
    let mut wire = wire_live("m2bcancel").await?;
    let smoke_line = format!("AiOverload M2b app live smoke: {}", Uuid::now_v7().simple());
    let story = live_story(
        &wire,
        "M2b live smoke: cancel me mid-run",
        &format!(
            "Create the file SMOKE.md at the workspace root (or update it, if it already exists) so that it contains exactly this one line:\n\n{smoke_line}\n\nDo not create, modify or delete any other file."
        ),
        SMOKE_ACCEPTANCE,
    )
    .await?;
    let story_id = story.story_id.clone();
    assign_and_propose(&wire, &story).await?;

    let execution_id = approve_implementation(&wire, &story_id).await?;
    let run_id = implement_run_id(execution_id);
    let publish_seid = publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");

    let env = wait_run_env(&wire.infra, run_id).await?;
    wire.infra.infra.track_names(&env);
    assert_sandbox_env_clean(&wire, &env).await?;

    let (status, cancelled) = story
        .reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["status"], "cancelled");

    wait_execution_status(
        &wire.app.base,
        &wire.app.admin_token,
        execution_id,
        "cancelled",
        Duration::from_secs(90),
    )
    .await?;
    let terminal = support::wait_run_terminal(
        &wire.app.base,
        &wire.app.admin_token,
        run_id,
        Duration::from_secs(90),
    )
    .await?;
    assert_eq!(
        terminal["status"], "stopped",
        "the live run stopped: {terminal}"
    );
    wait_env_gone(&wire.infra.infra.docker, &env, Duration::from_secs(30)).await;
    assert_env_gone(&wire.infra.infra.docker, &env).await;

    let owner = REPO.split('/').next().expect("the owner");
    let reference = gh_api_absent(&format!("repos/{REPO}/git/ref/heads/{branch}")).await?;
    assert!(
        reference.is_none(),
        "no scenario branch was published: {reference:?}"
    );
    let prs = gh_api(&format!(
        "repos/{REPO}/pulls?state=all&head={owner}:{branch}"
    ))
    .await?;
    assert_eq!(
        prs.as_array().expect("the PR list").len(),
        0,
        "no scenario PR was published"
    );

    let wi_pool = sqlx::PgPool::connect(&wire.infra.infra.workitems_db_url).await?;
    let mut settled = false;
    for _ in 0..60 {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM work_items WHERE id = $1 AND cancel_settled_at IS NOT NULL",
        )
        .bind(Uuid::parse_str(&story_id)?)
        .fetch_one(&wi_pool)
        .await?;
        if count == 1 {
            settled = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(settled, "the cancel chain settled");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (_, detail) = story.reporter.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(detail["item"]["status"], "cancelled", "never resurrected");
    let kinds = activity_kinds(&detail);
    assert_eq!(
        kinds
            .iter()
            .filter(|k| k.as_str() == "cancel_settled")
            .count(),
        1,
        "{kinds:?}"
    );
    assert!(!kinds.iter().any(|k| k == "cancel_failed"), "{kinds:?}");
    wi_pool.close().await;

    assert_live_hygiene(&wire, story.reporter_id, story.reporter_token(), false).await?;
    let cancel_command_id = aioverload_workitems::ids::cancel_envelope_id(execution_id);
    assert_command_allow_audit(
        &wire.app,
        "workflows.executions.cancel",
        wire.app.service_id,
        &format!("WorkflowExecution::{execution_id}"),
        cancel_command_id,
    )
    .await?;

    eprintln!("=== M2b LIVE mid-run cancel evidence ===");
    eprintln!("story: {story_id}");
    eprintln!("execution: {execution_id} (cancelled)");
    eprintln!("implement run: {run_id} (stopped)");
    eprintln!("branch never published: {branch}");
    eprintln!("cancel command: {cancel_command_id} (one cancel_settled, zero cancel_failed)");
    eprintln!("elapsed: {:.2?}", started.elapsed());

    teardown_live(wire).await
}
