//! M2a acceptance: the complete Story→PR vertical driven through
//! `aioverload-app` (co-located `api` + `worker` and split JetStream
//! handoff) over disposable snapshot databases (current migrations plus
//! representative fixtures; no live snapshot exists on this host), the
//! separately deployed real harness, real Docker sandboxes, the scripted
//! model and the simulated GitHub. Simulators prove the platform's exact
//! orchestration, diff, idempotency, authz/audit and teardown contracts —
//! never real vendor behavior (M2b owns the live Kimi/GitHub run).

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::{ModuleMode, ModulesConfig, RolesConfig};
use aioverload_shared::object_store::ObjectStoreExt;
use serde_json::{Value, json};
use support::factory::integrated::{
    self, ImplementScript, activity_kinds, create_epic, create_story, wait_item,
};
use support::factory::{
    Api, FactoryInfra, RunningFactoryApp, assert_audit_denial, assert_command_allow_audit,
    dump_all_databases, dump_jetstream, dump_objects, github_sim, jetstream_subject_count,
    nats_command, set_service_disabled, wait_run_env,
};
use support::{TestResult, create_human, wait_env_gone, wait_execution_status, wait_run_terminal};
use uuid::Uuid;

const REPO: &str = integrated::FACTORY_REPOSITORY;
const CATALOG_KEY: &str = integrated::FACTORY_CATALOG_KEY;

struct StoryActor {
    api: Api,
    token: String,
    id: Uuid,
    agent_token: String,
    agent_id: Uuid,
    delegation_id: Uuid,
}

async fn actor_for(
    app: &RunningFactoryApp,
    token: String,
    id: Uuid,
    agent_name: &str,
) -> TestResult<StoryActor> {
    let response = reqwest::Client::new()
        .post(format!("{}/v0/delegations", app.base))
        .bearer_auth(&token)
        .json(&json!({
            "agent_name": agent_name,
            "scopes": ["events.agent"],
            "ttl_seconds": 3600,
        }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("delegation failed: {}", response.text().await?).into());
    }
    let body: Value = response.json().await?;
    Ok(StoryActor {
        api: Api::new(&app.base, &token),
        token,
        id,
        agent_token: body["token"].as_str().expect("agent token").to_string(),
        agent_id: body["agent_id"].as_str().expect("agent id").parse()?,
        delegation_id: body["delegation_id"]
            .as_str()
            .expect("delegation id")
            .parse()?,
    })
}

async fn reporter_actor(infra: &FactoryInfra, app: &RunningFactoryApp) -> TestResult<StoryActor> {
    let (_api, token) = infra.reporter(&app.base).await?;
    let id = infra.seed.reporter_id;
    actor_for(app, token, id, "m2a-implementer").await
}

async fn new_story(
    actor: &StoryActor,
    project_id: Uuid,
    epic_id: Uuid,
    title: &str,
) -> TestResult<String> {
    let story = create_story(
        &actor.api,
        &project_id.to_string(),
        &epic_id.to_string(),
        title,
        "the story",
        "it works",
        CATALOG_KEY,
    )
    .await?;
    Ok(story["id"].as_str().expect("story id").to_string())
}

async fn assign(
    actor: &StoryActor,
    story_id: &str,
    agent_id: Uuid,
    delegation_id: Uuid,
) -> TestResult<Value> {
    let (status, body) = actor
        .api
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": agent_id, "delegation_id": delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("assign failed: {status} {body}").into());
    }
    Ok(body)
}

async fn assign_and_wait_in_review(
    actor: &StoryActor,
    story_id: &str,
    agent_id: Uuid,
    delegation_id: Uuid,
) -> TestResult<Value> {
    assign(actor, story_id, agent_id, delegation_id).await?;
    wait_item(&actor.api, story_id, "in_review").await
}

async fn decide(
    actor: &StoryActor,
    story_id: &str,
    body: Value,
) -> TestResult<(reqwest::StatusCode, Value)> {
    actor
        .api
        .post(&format!("/v0/items/{story_id}/decide"), &body)
        .await
}

async fn head_of(infra: &FactoryInfra, branch: &str) -> TestResult<github_sim::SimCommit> {
    let sha = infra
        .sim
        .state
        .refs_of(REPO)
        .into_iter()
        .find(|(path, _)| path == &format!("heads/{branch}"))
        .map(|(_, sha)| sha)
        .ok_or_else(|| format!("branch {branch} missing on the sim"))?;
    infra
        .sim
        .state
        .commit_of(REPO, &sha)
        .ok_or_else(|| format!("commit {sha} missing on the sim").into())
}

#[tokio::test(flavor = "multi_thread")]
async fn m2a_happy_story_to_pr_on_snapshot_with_colocated_port_and_single_owner() -> TestResult {
    let mut infra = FactoryInfra::boot("m2happy").await?;
    let base_sha = infra.sim.state.seed_repo(
        REPO,
        "main",
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/old.rs", "fn old() {}\n"),
            ("README.md", "# platform\n"),
        ],
    );
    let mut script = ImplementScript::change_set(
        &[
            ("src/main.rs", "fn main() { println!(\"m2a\"); }\n"),
            ("src/new.rs", "fn new() {}\n"),
        ],
        &["src/old.rs"],
    );
    script.calls[0].arguments = json!({
        "cmd": ["sh", "-c", format!(
            "echo '=== env probe ==='; env; echo '=== seeded workspace ==='; cat src/main.rs; echo '=== pristine base ==='; cat .aioverload/base/src/main.rs; mkdir -p .aioverload; \
             printf 'fn main() {{ println!(\"m2a\"); }}\\n' > src/main.rs; \
             printf 'fn new() {{}}\\n' > src/new.rs; rm src/old.rs; \
             printf '%s' '{{\"changed\":[\"src/main.rs\",\"src/new.rs\"],\"deleted\":[\"src/old.rs\"]}}' > .aioverload/changes.json"
        )],
    });
    infra.model.push_script(script);

    let app = RunningFactoryApp::boot(&mut infra).await?;

    // Snapshot preservation: the pre-existing rows survived the app's boot
    // and migration pass byte-for-byte.
    let reporter = reporter_actor(&infra, &app).await?;
    let done_story_id = infra.seed.done_story_id;
    let (status, historical) = reporter
        .api
        .get(&format!("/v0/items/{done_story_id}"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(historical["item"]["status"], "done");
    assert_eq!(
        historical["attempts"].as_array().expect("attempts").len(),
        1,
        "the historical attempt is intact: {historical}"
    );
    let wf_pool = sqlx::PgPool::connect(&infra.infra.workflows_db_url).await?;
    let historical_exec: (String,) =
        sqlx::query_as("SELECT definition_name FROM executions WHERE execution_id = $1")
            .bind(infra.seed.historical_execution_id.to_string())
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(historical_exec.0, "story-implementation");

    // Single-owner proof on the same stores: a split api-only app and a
    // fully passive app boot zero DBOS executors, consumers or reconcilers.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let api_only = App::assemble(
        infra
            .app_config(
                RolesConfig {
                    api: true,
                    worker: false,
                },
                listener.local_addr()?,
                &format!("http://{}", listener.local_addr()?),
            )
            .await?,
    )
    .await?;
    assert!(api_only.launch_defined_agent().is_none());
    assert!(!api_only.workflows_engine().is_executor());
    assert_eq!(api_only.start_workers().await?.active_groups(), 0);

    let mut passive_config = infra
        .app_config(
            RolesConfig {
                api: true,
                worker: true,
            },
            listener.local_addr()?,
            &format!("http://{}", listener.local_addr()?),
        )
        .await?;
    passive_config.modules = ModulesConfig::all(ModuleMode::Passive);
    let passive = App::assemble(passive_config).await?;
    assert!(passive.launch_defined_agent().is_none());
    assert!(!passive.workflows_engine().is_executor());
    assert_eq!(passive.start_workers().await?.active_groups(), 0);

    // Assign → refinement runs through the co-located Flow port: the
    // deterministic start envelope id lands in Flow's command_journal and
    // ZERO workflows command subjects touch JetStream.
    let epic = create_epic(
        &reporter.api,
        &infra.seed.project_id.to_string(),
        "M2a Epic",
    )
    .await?;
    let epic_id = epic["id"].as_str().expect("epic id").to_string();
    let story_id = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id.parse()?,
        "Implement the M2a retry",
    )
    .await?;
    let in_review = assign_and_wait_in_review(
        &reporter,
        &story_id,
        reporter.agent_id,
        reporter.delegation_id,
    )
    .await?;
    assert_eq!(
        activity_kinds(&in_review),
        vec!["created", "assigned", "proposal_recorded"]
    );
    let analysis_execution: Uuid = in_review["item"]["analysis_execution_id"]
        .as_str()
        .expect("analysis execution")
        .parse()?;
    let start_command_id = aioverload_workitems::ids::start_envelope_id(analysis_execution);
    let journaled: (String,) =
        sqlx::query_as("SELECT status FROM command_journal WHERE command_id = $1")
            .bind(start_command_id)
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(journaled.0, "completed");
    assert_command_allow_audit(
        &app,
        "workflows.executions.start",
        app.service_id,
        &format!("WorkflowExecution::{analysis_execution}"),
        start_command_id,
    )
    .await?;
    let bus = aioverload_events::EventBus::connect(infra.infra.nats_url.as_str()).await?;
    assert_eq!(
        jetstream_subject_count(&bus, "workflows.v0.execution.*.cmd.").await?,
        0,
        "co-located workitems→Flow must not ride self-NATS"
    );

    // Approve → snapshot → seeded implement run → change-set → publish →
    // record-implementation.
    let (status, decided) = decide(&reporter, &story_id, json!({ "approved": true })).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{decided}");
    assert_eq!(decided["status"], "implementing");
    let execution_id: Uuid = decided["implementation_execution_id"]
        .as_str()
        .expect("implementation execution")
        .parse()?;
    let run_id = integrated::implement_run_id(execution_id);
    let env = wait_run_env(&infra, run_id).await?;
    infra.infra.track_names(&env);
    let pr_review = wait_item(&reporter.api, &story_id, "pr_review").await?;

    let publish_seid = integrated::publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    let effect_id = aioverload_workitems::ids::step_execution_id(
        execution_id,
        aioverload_workitems::ids::RECORD_IMPLEMENTATION_STEP,
    );
    assert_eq!(pr_review["item"]["current_pr"]["provider"], "github");
    assert_eq!(pr_review["item"]["current_pr"]["ref"], "1");
    let attempts = pr_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 1);
    assert_eq!(attempts[0]["effect_id"], effect_id.to_string());
    assert_eq!(attempts[0]["run_id"], run_id.to_string());
    assert_eq!(attempts[0]["base_sha"], base_sha);
    assert_eq!(attempts[0]["branch"], branch);

    // Exact repository base, branch, marker, parent and diff on the sim.
    let prs = infra.sim.state.prs_of(REPO);
    assert_eq!(prs.len(), 1);
    assert_eq!(prs[0].head, branch);
    assert_eq!(prs[0].base, "main");
    assert!(
        prs[0]
            .body
            .contains(&format!("<!-- aioverload:effect:{publish_seid} -->")),
        "the deterministic effect marker rides the PR body: {}",
        prs[0].body
    );
    let base_commit = infra
        .sim
        .state
        .commit_of(REPO, &base_sha)
        .expect("the base commit");
    let head = head_of(&infra, &branch).await?;
    assert_eq!(head.parents, vec![base_sha.clone()]);
    assert_eq!(
        head.files.get("src/main.rs").map(Vec::as_slice),
        Some(b"fn main() { println!(\"m2a\"); }\n".as_slice())
    );
    assert_eq!(
        head.files.get("src/new.rs").map(Vec::as_slice),
        Some(b"fn new() {}\n".as_slice())
    );
    assert!(!head.files.contains_key("src/old.rs"));
    assert_eq!(
        head.files.get("README.md"),
        base_commit.files.get("README.md"),
        "the untouched file matches the base"
    );

    // Initiator visibility + owner-only controls through the app's guarded faces.
    let (status, _) = reporter
        .api
        .get(&format!("/v0/executions/{execution_id}/steps"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, run_view) = reporter.api.get(&format!("/v0/agents/{run_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert!(
        run_view.get("initiator_id").is_none(),
        "the public run record never exposes initiator_id"
    );
    let artifact_id = run_view["artifacts"]
        .as_array()
        .expect("artifacts")
        .iter()
        .find(|a| a["kind"] == "change-set")
        .and_then(|a| a["id"].as_str())
        .expect("change-set artifact");
    let range = reqwest::Client::new()
        .get(format!(
            "{}/v0/agents/{run_id}/artifacts/{artifact_id}",
            app.base
        ))
        .bearer_auth(&reporter.token)
        .header(reqwest::header::RANGE, "bytes=0-9")
        .send()
        .await?;
    assert_eq!(range.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert_eq!(range.bytes().await?.len(), 10);
    let (status, _) = reporter
        .api
        .post(&format!("/v0/agents/{run_id}/stop"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "launcher.agents.stop", reporter.id).await?;

    // Human-only approval: the delegated agent is refused and audited.
    let agent_api = Api::new(&app.base, &reporter.agent_token);
    let (status, _) = agent_api
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    let agent_denial = assert_audit_denial(&app, "workitems.items.decide", reporter.id).await?;
    assert!(
        agent_denial["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("human"),
        "the human-only refusal is audited under the delegator: {agent_denial}"
    );

    let (status, done) = decide(
        &reporter,
        &story_id,
        json!({ "approved": true, "comment": "merged on GitHub" }),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{done}");
    assert_eq!(done["status"], "done");

    // Seed and pristine base were really read inside the sandbox; no
    // credential-shaped variable entered the workspace environment.
    let requests = infra.model.requests();
    let probe = requests
        .iter()
        .map(|r| serde_json::to_string(r).unwrap_or_default())
        .find(|raw| raw.contains("=== env probe ==="))
        .expect("the env probe ran");
    assert!(probe.contains("=== pristine base ===") && probe.contains("fn main() {}"));
    let env_section = probe
        .split("=== env probe ===")
        .nth(1)
        .unwrap_or_default()
        .split("=== seeded workspace ===")
        .next()
        .unwrap_or_default();
    for marker in [
        "GITHUB",
        "AWS",
        "S3",
        "SECRET",
        "TOKEN",
        "PRIVATE_KEY",
        "ghs_",
    ] {
        assert!(
            !env_section.contains(marker),
            "the sandbox env carries no `{marker}`: {env_section}"
        );
    }

    // Secret scan across every DB (incl. DBOS), JetStream, S3, model requests.
    let auth = infra
        .sim
        .state
        .received_auth
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let jwt = auth
        .iter()
        .find(|h| h.starts_with("Bearer eyJ"))
        .map(|h| h.trim_start_matches("Bearer ").to_string())
        .expect("the App JWT reached the sim");
    let installation_token = auth
        .iter()
        .find(|h| h.starts_with("Bearer ghs_sim_"))
        .map(|h| h.trim_start_matches("Bearer ").to_string())
        .expect("the installation token reached the sim");
    let service_token = app
        .app
        .as_ref()
        .expect("running app")
        .config()
        .launcher
        .sandbox
        .service_token
        .clone()
        .expect("service token");
    let secrets = [
        ("pem", "BEGIN PRIVATE KEY".to_string()),
        ("webhook-secret", integrated::FACTORY_WEBHOOK_SECRET.into()),
        ("app-jwt", jwt),
        ("installation-token", installation_token),
        ("s3-secret", integrated::FACTORY_S3_SECRET.into()),
        ("reporter-token", reporter.token.clone()),
        ("agent-token", reporter.agent_token.clone()),
        ("service-token", service_token),
    ];
    let db_dump = dump_all_databases(&infra).await?;
    let js_dump = dump_jetstream(&infra).await?;
    let s3_dump = dump_objects(&infra).await?;
    let model_dump = serde_json::to_string(&requests)?;
    let log_dump = infra.logs.lock().unwrap_or_else(|p| p.into_inner()).clone();
    for (kind, secret) in &secrets {
        assert!(!db_dump.contains(secret), "{kind} leaked into a database");
        assert!(!js_dump.contains(secret), "{kind} leaked into JetStream");
        assert!(!s3_dump.contains(secret), "{kind} leaked into S3");
        assert!(
            !model_dump.contains(secret),
            "{kind} leaked into model requests"
        );
        assert!(!log_dump.contains(secret), "{kind} leaked into logs");
    }
    for shape in ["v4.public.", "ghs_sim_", "Bearer eyJ"] {
        assert!(
            !log_dump.contains(shape),
            "credential shape `{shape}` leaked into logs"
        );
    }
    assert!(
        infra
            .sim
            .state
            .codeload_auth
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty(),
        "no Authorization header reached the codeload redirect target"
    );

    wf_pool.close().await;
    app.teardown(&infra).await?;
    infra.infra.cleanup().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn m2a_review_retry_empty_change_set_and_nats_decide_parity() -> TestResult {
    let mut infra = FactoryInfra::boot("m2retry").await?;
    let base_sha = infra
        .sim
        .state
        .seed_repo(REPO, "main", &[("src/main.rs", "fn main() {}\n")]);
    infra.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* attempt-1 */ }\n")],
        &[],
    ));
    let app = RunningFactoryApp::boot(&mut infra).await?;
    let reporter = reporter_actor(&infra, &app).await?;
    let epic = create_epic(
        &reporter.api,
        &infra.seed.project_id.to_string(),
        "Retry Epic",
    )
    .await?;
    let epic_id: Uuid = epic["id"].as_str().expect("epic id").parse()?;

    // Attempt 1 lands one PR.
    let story_id = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Iterate through the app",
    )
    .await?;
    assign_and_wait_in_review(
        &reporter,
        &story_id,
        reporter.agent_id,
        reporter.delegation_id,
    )
    .await?;
    let (status, decided) = decide(&reporter, &story_id, json!({ "approved": true })).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{decided}");
    let first_execution: Uuid = decided["implementation_execution_id"]
        .as_str()
        .expect("first execution")
        .parse()?;
    let first_review = wait_item(&reporter.api, &story_id, "pr_review").await?;
    let first_branch = first_review["attempts"][0]["branch"]
        .as_str()
        .expect("first branch")
        .to_string();
    let first_head = head_of(&infra, &first_branch).await?;

    // A blank rejection starts nothing; a concrete rejection starts attempt 2.
    let (status, _) = decide(
        &reporter,
        &story_id,
        json!({ "approved": false, "comment": "   " }),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    infra.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* attempt-2 reviewed */ }\n")],
        &[],
    ));
    let (status, second) = decide(
        &reporter,
        &story_id,
        json!({ "approved": false, "comment": "add the reviewed error handling" }),
    )
    .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{second}");
    assert_eq!(second["implementation_seq"], 2);
    let second_execution: Uuid = second["implementation_execution_id"]
        .as_str()
        .expect("second execution")
        .parse()?;
    assert_ne!(first_execution, second_execution);
    let second_review = wait_item(&reporter.api, &story_id, "pr_review").await?;
    let attempts = second_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 2);
    assert_eq!(
        attempts[1]["input"]["review_feedback"],
        "add the reviewed error handling"
    );
    let second_branch = attempts[1]["branch"].as_str().expect("second branch");
    assert_ne!(first_branch, second_branch);
    let prs = infra.sim.state.prs_of(REPO);
    assert_eq!(prs.len(), 2, "exactly one PR per attempt");
    assert_eq!(prs[0].head, first_branch);
    assert_eq!(prs[1].head, second_branch);
    assert_eq!(
        head_of(&infra, &first_branch).await?.sha,
        first_head.sha,
        "the first PR's branch is untouched by the second attempt"
    );
    assert!(
        infra
            .model
            .requests()
            .iter()
            .any(|r| serde_json::to_string(r)
                .unwrap_or_default()
                .contains("add the reviewed error handling")),
        "the review feedback reached the second implement prompt"
    );

    // Empty change-set on a second Story, approved over the real NATS face.
    infra
        .model
        .push_script(ImplementScript::change_set(&[], &[]));
    let empty_story = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Intentional no-op through NATS",
    )
    .await?;
    let empty_uuid = Uuid::parse_str(&empty_story)?;
    let empty_in_review = assign_and_wait_in_review(
        &reporter,
        &empty_story,
        reporter.agent_id,
        reporter.delegation_id,
    )
    .await?;
    let analysis_execution: Uuid = empty_in_review["item"]["analysis_execution_id"]
        .as_str()
        .expect("analysis execution")
        .parse()?;
    // Duplicate the analysis start envelope past the 100ms stream window:
    // the workflows journal replays it without a second execution.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let bus = aioverload_events::EventBus::connect(infra.infra.nats_url.as_str()).await?;
    let mut start_envelope = aioverload_events::events::EventEnvelope::new(
        "workitems-service",
        json!({
            "name": "story-refinement",
            "version": 1,
            "execution_id": analysis_execution.to_string(),
            "input": {
                "work_item_id": empty_uuid,
                "title": "Intentional no-op through NATS",
                "description": "the story",
                "acceptance_criteria": "it works",
            },
            "job_id": analysis_execution,
            "correlation_id": aioverload_workitems::ids::correlation_id(empty_uuid),
            "causation_id": aioverload_workitems::ids::correlation_id(empty_uuid),
            "initiator_id": reporter.id,
        }),
    );
    start_envelope.id = aioverload_workitems::ids::start_envelope_id(analysis_execution);
    let start_subject = aioverload_events::command::command_subject(
        "workflows",
        aioverload_events::subject::Version::V0,
        "execution",
        analysis_execution.to_string(),
        "start",
    )?;
    let service_token = app
        .app
        .as_ref()
        .expect("running app")
        .config()
        .launcher
        .sandbox
        .service_token
        .clone()
        .expect("service token");
    let replay = nats_command(
        &bus,
        &app.base,
        &service_token,
        &start_subject,
        &format!("workflows.v0.execution.{analysis_execution}.evt.reply"),
        start_envelope,
    )
    .await?;
    assert!(replay["outcome"]["Ok"].is_object(), "{replay}");

    let outcome = nats_command(
        &bus,
        &app.base,
        &reporter.token,
        &aioverload_workitems::commands::item_command_subject(empty_uuid, "decide")?,
        &format!("workitems.v0.item.{empty_uuid}.evt.reply"),
        aioverload_events::events::EventEnvelope::new("m2a-test", json!({ "approved": true })),
    )
    .await?;
    assert_eq!(
        outcome["outcome"]["Ok"]["status"], "implementing",
        "{outcome}"
    );
    let empty_review = wait_item(&reporter.api, &empty_story, "pr_review").await?;
    let empty_attempt = &empty_review["attempts"][0];
    let empty_branch = empty_attempt["branch"].as_str().expect("empty branch");
    let empty_head = head_of(&infra, empty_branch).await?;
    let base_commit = infra
        .sim
        .state
        .commit_of(REPO, &base_sha)
        .expect("base commit");
    assert_eq!(
        empty_head.tree_sha, base_commit.tree_sha,
        "the empty change-set's head tree equals the base tree"
    );
    assert_eq!(empty_head.files, base_commit.files);
    let empty_run_id: Uuid = empty_attempt["run_id"].as_str().expect("run id").parse()?;
    let launcher_pool = sqlx::PgPool::connect(&infra.infra.launcher_db_url).await?;
    let (uri,): (String,) =
        sqlx::query_as("SELECT uri FROM run_artifacts WHERE run_id = $1 AND kind = 'change-set'")
            .bind(empty_run_id)
            .fetch_one(&launcher_pool)
            .await?;
    launcher_pool.close().await;
    let change_set_key = uri
        .strip_prefix(&format!("s3://{}/", infra.objects.bucket))
        .unwrap_or(&uri);
    let stored_manifest = infra
        .objects
        .client
        .get(&aioverload_shared::object_store::path::Path::from(
            change_set_key,
        ))
        .await?
        .bytes()
        .await?;
    let manifest: Value = serde_json::from_slice(&stored_manifest)?;
    assert_eq!(manifest["files"].as_array().map(Vec::len), Some(0));
    assert_eq!(manifest["deletions"].as_array().map(Vec::len), Some(0));

    app.teardown(&infra).await?;
    infra.infra.cleanup().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn m2a_unauthorized_matrix_owner_only_stop_and_mid_run_cancel() -> TestResult {
    let mut infra = FactoryInfra::boot("m2cancel").await?;
    infra
        .sim
        .state
        .seed_repo(REPO, "main", &[("src/main.rs", "fn main() {}\n")]);
    let app = RunningFactoryApp::boot(&mut infra).await?;
    let reporter = reporter_actor(&infra, &app).await?;
    let epic = create_epic(
        &reporter.api,
        &infra.seed.project_id.to_string(),
        "Cancel Epic",
    )
    .await?;
    let epic_id: Uuid = epic["id"].as_str().expect("epic id").parse()?;
    let story_id = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Cancel me mid-run",
    )
    .await?;
    let story_uuid = Uuid::parse_str(&story_id)?;
    assign_and_wait_in_review(
        &reporter,
        &story_id,
        reporter.agent_id,
        reporter.delegation_id,
    )
    .await?;
    // Gate only the implementation model call (the analysis is tool-less
    // and has already completed).
    infra.model.arm();

    // Outsider matrix on the Story before approval.
    let (outsider_token, outsider_id) =
        create_human(&infra.infra, &app.base, "m2a-outsider").await?;
    let outsider = Api::new(&app.base, &outsider_token);
    let (status, _) = outsider.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "workitems.items.get", outsider_id).await?;
    let (status, _) = outsider
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": reporter.agent_id, "delegation_id": reporter.delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "workitems.items.assign", outsider_id).await?;

    // Project member (non-reporter) reads, but a non-cancel manual
    // transition is denied by ops and audited.
    let member_password = "snapshot-member-synthetic-password";
    let member_login = reqwest::Client::new()
        .post(format!("{}/v0/tokens/exchange", app.base))
        .json(&json!({ "username": "snapshot-member", "password": member_password }))
        .send()
        .await?;
    assert!(member_login.status().is_success());
    let member_token = member_login.json::<Value>().await?["token"]
        .as_str()
        .expect("member token")
        .to_string();
    let member = Api::new(&app.base, &member_token);
    let (status, _) = member.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    let (status, _) = member
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "ready" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "workitems.items.transition", infra.seed.member_id).await?;

    // Approve with the model gated so the implement run stays live.
    let (status, decided) = decide(&reporter, &story_id, json!({ "approved": true })).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{decided}");
    let execution_id: Uuid = decided["implementation_execution_id"]
        .as_str()
        .expect("execution id")
        .parse()?;
    let run_id = integrated::implement_run_id(execution_id);
    let env = wait_run_env(&infra, run_id).await?;
    infra.infra.track_names(&env);
    let inspect = infra
        .infra
        .docker
        .inspect_container(&env.container, None)
        .await?;
    let labels = inspect.config.and_then(|c| c.labels).unwrap_or_default();
    let launcher_pool = sqlx::PgPool::connect(&infra.infra.launcher_db_url).await?;
    let (env_id,): (Uuid,) = sqlx::query_as("SELECT env_id FROM runs WHERE id = $1")
        .bind(run_id)
        .fetch_one(&launcher_pool)
        .await?;
    launcher_pool.close().await;
    assert_eq!(
        labels
            .get(aioverload_sandbox::isolation::LABEL_MANAGED)
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        labels
            .get(aioverload_sandbox::isolation::LABEL_ENV)
            .map(String::as_str),
        Some(env_id.to_string().as_str())
    );

    // Outsider + non-owner initiator reads/stops/cancels are denied & audited.
    let (status, _) = outsider
        .get(&format!("/v0/executions/{execution_id}"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "workflows.executions.get", outsider_id).await?;
    let (status, _) = outsider.get(&format!("/v0/agents/{run_id}")).await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "launcher.agents.read", outsider_id).await?;
    let (status, _) = outsider
        .post(&format!("/v0/agents/{run_id}/stop"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "launcher.agents.stop", outsider_id).await?;
    let (status, _) = reporter
        .api
        .post(&format!("/v0/agents/{run_id}/stop"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "launcher.agents.stop", reporter.id).await?;
    let (status, _) = reporter
        .api
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);
    assert_audit_denial(&app, "workflows.executions.cancel", reporter.id).await?;

    // Owner-initiated Story cancel stops the run and destroys the env.
    let (status, cancelled) = reporter
        .api
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["status"], "cancelled");
    wait_execution_status(
        &app.base,
        &app.admin_token,
        execution_id,
        "cancelled",
        Duration::from_secs(45),
    )
    .await?;
    let terminal =
        wait_run_terminal(&app.base, &app.admin_token, run_id, Duration::from_secs(45)).await?;
    assert_eq!(terminal["status"], "stopped");
    wait_env_gone(&infra.infra.docker, &env, Duration::from_secs(30)).await;
    assert!(infra.sim.state.prs_of(REPO).is_empty());
    assert!(
        infra
            .sim
            .state
            .refs_of(REPO)
            .iter()
            .all(|(path, _)| !path.starts_with("heads/aioverload/"))
    );

    // Transport retry of the deterministic cancel envelope replays Ok and
    // leaves exactly one journal row; the chain settles once, never resurrects.
    let cancel_id = aioverload_workitems::ids::cancel_envelope_id(execution_id);
    assert_command_allow_audit(
        &app,
        "workflows.executions.cancel",
        app.service_id,
        &format!("WorkflowExecution::{execution_id}"),
        cancel_id,
    )
    .await?;
    let mut cancel_envelope =
        aioverload_events::events::EventEnvelope::new("workitems-service", json!({}));
    cancel_envelope.id = cancel_id;
    cancel_envelope.correlation_id = Some(aioverload_workitems::ids::correlation_id(story_uuid));
    let service_token = app
        .app
        .as_ref()
        .expect("running app")
        .config()
        .launcher
        .sandbox
        .service_token
        .clone()
        .expect("service token");
    let bus = aioverload_events::EventBus::connect(infra.infra.nats_url.as_str()).await?;
    let replay = nats_command(
        &bus,
        &app.base,
        &service_token,
        &aioverload_events::command::command_subject(
            "workflows",
            aioverload_events::subject::Version::V0,
            "execution",
            execution_id.to_string(),
            "cancel",
        )?,
        &format!("workflows.v0.execution.{execution_id}.evt.reply"),
        cancel_envelope,
    )
    .await?;
    assert!(replay["outcome"]["Ok"].is_object(), "{replay}");
    let wf_pool = sqlx::PgPool::connect(&infra.infra.workflows_db_url).await?;
    let rows: (i64,) = sqlx::query_as("SELECT count(*) FROM command_journal WHERE command_id = $1")
        .bind(cancel_id)
        .fetch_one(&wf_pool)
        .await?;
    assert_eq!(rows.0, 1);
    wf_pool.close().await;

    infra.model.push_script(ImplementScript {
        calls: vec![],
        text: "the run was stopped".into(),
    });
    infra.model.release();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (_, detail) = reporter.api.get(&format!("/v0/items/{story_id}")).await?;
    assert_eq!(detail["item"]["status"], "cancelled");
    let kinds = activity_kinds(&detail);
    assert_eq!(
        kinds
            .iter()
            .filter(|k| k.as_str() == "cancel_settled")
            .count(),
        1,
        "the cancel chain settled exactly once: {kinds:?}"
    );
    assert!(!kinds.iter().any(|k| k == "cancel_failed"));

    app.teardown(&infra).await?;
    infra.infra.cleanup().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn m2a_split_jetstream_redelivery_and_crash_restart_recovery() -> TestResult {
    let mut infra = FactoryInfra::boot("m2crash").await?;
    infra
        .sim
        .state
        .seed_repo(REPO, "main", &[("src/main.rs", "fn main() {}\n")]);
    infra.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* recovered */ }\n")],
        &[],
    ));
    let mut app = RunningFactoryApp::boot(&mut infra).await?;
    let reporter = reporter_actor(&infra, &app).await?;
    let epic = create_epic(
        &reporter.api,
        &infra.seed.project_id.to_string(),
        "Crash Epic",
    )
    .await?;
    let epic_id: Uuid = epic["id"].as_str().expect("epic id").parse()?;
    let story_id = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Survive a worker crash",
    )
    .await?;
    let story_uuid = Uuid::parse_str(&story_id)?;

    // Split handoff: an api-only process uses the guarded JetStream command
    // face for workitems→Flow while the co-located worker executes it.
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let split_api = App::assemble(
        infra
            .app_config(
                RolesConfig {
                    api: true,
                    worker: false,
                },
                api_listener.local_addr()?,
                &app.harness_base,
            )
            .await?,
    )
    .await?;
    assert!(split_api.launch_defined_agent().is_none());
    let split_router = split_api.router()?;
    let split_server = tokio::spawn(async move {
        let _ = axum::serve(
            api_listener,
            split_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    assert_eq!(split_api.start_workers().await?.active_groups(), 0);
    let split_base = format!("http://{}", split_serveraddr(&split_api));
    let split_reporter = Api::new(&split_base, &reporter.token);
    let bus = aioverload_events::EventBus::connect(infra.infra.nats_url.as_str()).await?;
    let sequence_before = stream_last_sequence(&bus, "WORKFLOWS_CMD").await?;
    let (status, assigned) = split_reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": reporter.agent_id, "delegation_id": reporter.delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{assigned}");
    let analysis_execution: Uuid = assigned["analysis_execution_id"]
        .as_str()
        .expect("analysis execution")
        .parse()?;
    assert!(
        stream_last_sequence(&bus, "WORKFLOWS_CMD").await? > sequence_before,
        "split app-api hands workitems→Flow off over JetStream"
    );
    let in_review = wait_item(&reporter.api, &story_id, "in_review").await?;
    assert_eq!(
        in_review["item"]["analysis_execution_id"],
        analysis_execution.to_string()
    );

    // Duplicate the implementation start envelope past the 100ms stream
    // window: the workflows journal dedups it to one execution/snapshot/PR.
    let (status, decided) = split_reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{decided}");
    let execution_id: Uuid = decided["implementation_execution_id"]
        .as_str()
        .expect("execution id")
        .parse()?;
    let wi_pool = sqlx::PgPool::connect(&infra.infra.workitems_db_url).await?;
    let (attempt_input,): (Value,) = sqlx::query_as(
        "SELECT input FROM implementation_attempts WHERE work_item_id = $1 AND execution_id = $2",
    )
    .bind(story_uuid)
    .bind(execution_id)
    .fetch_one(&wi_pool)
    .await?;
    wi_pool.close().await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let service_token = app
        .app
        .as_ref()
        .expect("running app")
        .config()
        .launcher
        .sandbox
        .service_token
        .clone()
        .expect("service token");
    let mut start_envelope = aioverload_events::events::EventEnvelope::new(
        "workitems-service",
        json!({
            "name": "story-implementation",
            "version": 1,
            "execution_id": execution_id.to_string(),
            "input": attempt_input,
            "job_id": execution_id,
            "correlation_id": aioverload_workitems::ids::correlation_id(story_uuid),
            "causation_id": aioverload_workitems::ids::correlation_id(story_uuid),
            "initiator_id": reporter.id,
        }),
    );
    start_envelope.id = aioverload_workitems::ids::start_envelope_id(execution_id);
    let replay = nats_command(
        &bus,
        &app.base,
        &service_token,
        &aioverload_events::command::command_subject(
            "workflows",
            aioverload_events::subject::Version::V0,
            "execution",
            execution_id.to_string(),
            "start",
        )?,
        &format!("workflows.v0.execution.{execution_id}.evt.reply"),
        start_envelope,
    )
    .await?;
    assert!(replay["outcome"]["Ok"].is_object(), "{replay}");
    wait_item(&reporter.api, &story_id, "pr_review").await?;
    assert_eq!(infra.sim.state.prs_of(REPO).len(), 1);

    // Commit-before-start crash: crash the app worker, approve a second
    // Story through split app-api while no Flow worker consumes the command,
    // then restart the app — the durable handoff + reconciler heal the exact
    // persisted execution id and input to a single PR.
    let crashed_story = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Heal the commit-before-start crash",
    )
    .await?;
    assign_and_wait_in_review(
        &reporter,
        &crashed_story,
        reporter.agent_id,
        reporter.delegation_id,
    )
    .await?;
    app.crash().await;
    infra.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* healed after restart */ }\n")],
        &[],
    ));
    // With no worker consuming WORKFLOWS_CMD, the JetStream start times
    // out after the 5 s bound (HTTP 500), while the decide transaction is
    // already committed in workitems — the exact commit-before-start crash.
    let (status, crashed_decide) = split_reporter
        .post(
            &format!("/v0/items/{crashed_story}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::INTERNAL_SERVER_ERROR,
        "{crashed_decide}"
    );
    let (_, committed) = split_reporter
        .get(&format!("/v0/items/{crashed_story}"))
        .await?;
    assert_eq!(committed["item"]["status"], "implementing");
    let crashed_execution: Uuid = committed["item"]["implementation_execution_id"]
        .as_str()
        .expect("committed crashed execution")
        .parse()?;
    let wf_pool = sqlx::PgPool::connect(&infra.infra.workflows_db_url).await?;
    let before: (i64,) = sqlx::query_as("SELECT count(*) FROM executions WHERE execution_id = $1")
        .bind(crashed_execution.to_string())
        .fetch_one(&wf_pool)
        .await?;
    assert_eq!(
        before.0, 0,
        "no execution started while the worker was down"
    );
    app.restart(&infra).await?;
    wait_item(&reporter.api, &crashed_story, "pr_review").await?;
    let (healed_job, healed_owner, healed_initiator): (Option<Uuid>, Uuid, Option<Uuid>) =
        sqlx::query_as(
            "SELECT job_id, owner_id, initiator_id FROM executions WHERE execution_id = $1",
        )
        .bind(crashed_execution.to_string())
        .fetch_one(&wf_pool)
        .await?;
    assert_eq!(healed_job, Some(crashed_execution));
    assert_eq!(healed_owner, app.service_id);
    assert_eq!(healed_initiator, Some(reporter.id));
    let healed_executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1")
            .bind(crashed_execution)
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(healed_executions.0, 1, "one execution for the healed job");
    wf_pool.close().await;
    assert_eq!(infra.sim.state.prs_of(REPO).len(), 2);

    // Mid-run crash: the Flow workflow is left PENDING in DBOS while the
    // implement run is live. On restart DBOS resumes from its checkpointed
    // snapshot step (still one stored snapshot), the launcher's boot
    // reconciler closes the dangling run and destroys its env, and the
    // Story returns to in_review for a clean second attempt.
    let midrun_story = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Recover from a mid-run crash",
    )
    .await?;
    let mid_in_review = assign_and_wait_in_review(
        &reporter,
        &midrun_story,
        reporter.agent_id,
        reporter.delegation_id,
    )
    .await?;
    assert_eq!(mid_in_review["item"]["status"], "in_review");
    infra.model.arm();
    let (status, mid_decided) =
        decide(&reporter, &midrun_story, json!({ "approved": true })).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{mid_decided}");
    let mid_execution: Uuid = mid_decided["implementation_execution_id"]
        .as_str()
        .expect("mid-run execution")
        .parse()?;
    let mid_run_id = integrated::implement_run_id(mid_execution);
    let mid_env = wait_run_env(&infra, mid_run_id).await?;
    infra.infra.track_names(&mid_env);
    app.crash().await;
    infra.model.push_script(ImplementScript {
        calls: vec![],
        text: "the app crashed mid-run".into(),
    });
    infra.model.release();
    app.restart(&infra).await?;
    let healed_back = wait_item(&reporter.api, &midrun_story, "in_review").await?;
    assert!(
        activity_kinds(&healed_back)
            .iter()
            .any(|kind| kind == "implementation_failed"),
        "the crashed attempt mapped its terminal failure: {healed_back}"
    );
    support::assert_env_gone(&infra.infra.docker, &mid_env).await;
    assert_eq!(
        infra.sim.state.prs_of(REPO).len(),
        2,
        "the crashed attempt published no PR"
    );
    let mut snapshot_count = 0;
    {
        use futures::StreamExt;
        let mut list =
            infra
                .objects
                .client
                .list(Some(&aioverload_shared::object_store::path::Path::from(
                    "connectors/github/snapshots",
                )));
        while let Some(entry) = list.next().await {
            entry?;
            snapshot_count += 1;
        }
    }
    assert_eq!(
        snapshot_count, 1,
        "all three attempts pin the same base tree, stored once under its content-addressed key"
    );

    infra.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* after mid-run crash */ }\n")],
        &[],
    ));
    let (status, retry) = decide(&reporter, &midrun_story, json!({ "approved": true })).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{retry}");
    wait_item(&reporter.api, &midrun_story, "pr_review").await?;
    assert_eq!(infra.sim.state.prs_of(REPO).len(), 3);

    split_server.abort();
    app.teardown(&infra).await?;
    infra.infra.cleanup().await;
    Ok(())
}

fn split_serveraddr(app: &App) -> std::net::SocketAddr {
    app.config()
        .http
        .bind
        .parse()
        .expect("the split api bind address")
}

async fn stream_last_sequence(
    bus: &aioverload_events::EventBus,
    stream_name: &str,
) -> TestResult<u64> {
    let jetstream = async_nats::jetstream::new(bus.client().clone());
    let mut stream = jetstream.get_stream(stream_name).await?;
    Ok(stream.info().await?.state.last_sequence)
}

#[tokio::test(flavor = "multi_thread")]
async fn m2a_disabled_service_identity_cannot_start_or_cancel_flow_commands() -> TestResult {
    let mut infra = FactoryInfra::boot("m2disabled").await?;
    infra
        .sim
        .state
        .seed_repo(REPO, "main", &[("src/main.rs", "fn main() {}\n")]);
    infra.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* re-enabled */ }\n")],
        &[],
    ));
    let app = RunningFactoryApp::boot(&mut infra).await?;
    let reporter = reporter_actor(&infra, &app).await?;
    let epic = create_epic(
        &reporter.api,
        &infra.seed.project_id.to_string(),
        "Disabled Epic",
    )
    .await?;
    let epic_id: Uuid = epic["id"].as_str().expect("epic id").parse()?;
    let wf_pool = sqlx::PgPool::connect(&infra.infra.workflows_db_url).await?;

    // 1. Disabled app-service: assign commits in_progress but the Flow start
    //    is refused at IAM's proof door — no execution, no journal row.
    let assign_story = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Disabled service cannot start",
    )
    .await?;
    set_service_disabled(&app, app.service_id, true).await?;
    let (status, _) = reporter
        .api
        .post(
            &format!("/v0/items/{assign_story}/assign"),
            &json!({ "assignee_id": reporter.agent_id, "delegation_id": reporter.delegation_id }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let (_, detail) = reporter
        .api
        .get(&format!("/v0/items/{assign_story}"))
        .await?;
    let analysis_execution: Uuid = detail["item"]["analysis_execution_id"]
        .as_str()
        .expect("committed analysis id")
        .parse()?;
    let exec_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE execution_id = $1")
            .bind(analysis_execution.to_string())
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(exec_count.0, 0, "a disabled service started no execution");
    let journal_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM command_journal WHERE command_id = $1")
            .bind(aioverload_workitems::ids::start_envelope_id(
                analysis_execution,
            ))
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(journal_count.0, 0, "no proof, no guard reservation");

    // Re-enabling lets the reconciler heal the exact committed start.
    set_service_disabled(&app, app.service_id, false).await?;
    wait_item(&reporter.api, &assign_story, "in_review").await?;

    // 2. Disabled app-service on decide: no implementation execution starts.
    set_service_disabled(&app, app.service_id, true).await?;
    let (status, _) = decide(&reporter, &assign_story, json!({ "approved": true })).await?;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    let (_, detail) = reporter
        .api
        .get(&format!("/v0/items/{assign_story}"))
        .await?;
    let implementation_execution: Uuid = detail["item"]["implementation_execution_id"]
        .as_str()
        .expect("committed implementation id")
        .parse()?;
    let exec_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE execution_id = $1")
            .bind(implementation_execution.to_string())
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(
        exec_count.0, 0,
        "a disabled service started no implementation"
    );
    let journal_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM command_journal WHERE command_id = $1")
            .bind(aioverload_workitems::ids::start_envelope_id(
                implementation_execution,
            ))
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(journal_count.0, 0);
    set_service_disabled(&app, app.service_id, false).await?;
    wait_item(&reporter.api, &assign_story, "pr_review").await?;
    assert_eq!(infra.sim.state.prs_of(REPO).len(), 1);

    // 3. Disabled app-service on cancel: the Story commits cancelled, but
    //    the Flow cancel never executes until the service is re-enabled.
    let cancel_story = new_story(
        &reporter,
        infra.seed.project_id,
        epic_id,
        "Disabled service cannot cancel",
    )
    .await?;
    assign_and_wait_in_review(
        &reporter,
        &cancel_story,
        reporter.agent_id,
        reporter.delegation_id,
    )
    .await?;
    infra.model.arm();
    let (status, decided) = decide(&reporter, &cancel_story, json!({ "approved": true })).await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{decided}");
    let cancel_execution: Uuid = decided["implementation_execution_id"]
        .as_str()
        .expect("cancel execution")
        .parse()?;
    let run_id = integrated::implement_run_id(cancel_execution);
    let env = wait_run_env(&infra, run_id).await?;
    infra.infra.track_names(&env);

    set_service_disabled(&app, app.service_id, true).await?;
    let (status, cancelled) = reporter
        .api
        .post(
            &format!("/v0/items/{cancel_story}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["status"], "cancelled");
    let cancel_command_id = aioverload_workitems::ids::cancel_envelope_id(cancel_execution);
    let journal_count: (i64,) =
        sqlx::query_as("SELECT count(*) FROM command_journal WHERE command_id = $1")
            .bind(cancel_command_id)
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(journal_count.0, 0, "a disabled service recorded no cancel");
    let (status, view) = reporter
        .api
        .get(&format!("/v0/executions/{cancel_execution}"))
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK);
    assert_eq!(
        view["status"], "running",
        "the execution was NOT cancelled while app-service was disabled"
    );

    // Re-enable and let the cancelled sweep settle the chain cleanly while
    // the model gate is still holding the run open.
    set_service_disabled(&app, app.service_id, false).await?;
    wait_execution_status(
        &app.base,
        &app.admin_token,
        cancel_execution,
        "cancelled",
        Duration::from_secs(60),
    )
    .await?;
    let terminal =
        wait_run_terminal(&app.base, &app.admin_token, run_id, Duration::from_secs(45)).await?;
    assert_eq!(terminal["status"], "stopped");
    wait_env_gone(&infra.infra.docker, &env, Duration::from_secs(30)).await;
    infra.model.push_script(ImplementScript {
        calls: vec![],
        text: "stopped after re-enable".into(),
    });
    infra.model.release();
    assert_command_allow_audit(
        &app,
        "workflows.executions.cancel",
        app.service_id,
        &format!("WorkflowExecution::{cancel_execution}"),
        cancel_command_id,
    )
    .await?;

    wf_pool.close().await;
    app.teardown(&infra).await?;
    infra.infra.cleanup().await;
    Ok(())
}
