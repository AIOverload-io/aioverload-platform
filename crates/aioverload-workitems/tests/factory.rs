//! The factory acceptance (ADR-0026 §9, F1–F13): the Story → PR loop on the
//! real in-workspace stack — Postgres, NATS, iam, workflows, launcher,
//! sandbox, harness, workitems and the REAL github-connector binary — with
//! exactly two simulated externals: the model endpoint (the scripted fake
//! model) and GitHub (the connectors suite's simulator, shared by path).
//!
//! The F-mapping of this file and its sibling suites:
//!
//! - **F1** `f1_happy_path_story_to_pull_request` — the whole loop, with the
//!   `succeeded` ⇒ change-set ordering polled throughout.
//! - **F2** `f2_reject_at_in_review_returns_to_ready` — the existing
//!   semantics, regression-proven on the vertical.
//! - **F3** `f3_reject_with_comment_starts_a_new_attempt` — new seq, new
//!   execution, new branch, exactly one new PR, the feedback in the prompt;
//!   the empty-comment 422 (both faces in `acceptance.rs`'s R5-1).
//! - **F4** `f4_duplicated_start_envelopes_dedup` — the assign and decide
//!   start envelopes replay to one execution each; the engine-retry half
//!   (one stored snapshot, one PR across step retries) is the connectors
//!   suite's `publish_engine_retry_one_pr` / `snapshot_crash_mid_download`.
//! - **F5/F6** — the connectors suite's `publish_crash_before_pr_create`,
//!   `publish_crash_after_ref_create` and
//!   `publish_crash_after_pr_create_with_search_miss`: the crash windows
//!   are connector-internal (the sim gates, the lease reclaim, the
//!   adoption); the vertical adds nothing to them.
//! - **F7** `f7_raced_approves_start_one_job` and
//!   `f7_cancel_racing_completion_holds_the_invariants`.
//! - **F8** `f8_cancel_mid_implementation_stops_everything`,
//!   `f8_an_executed_but_errd_cancel_is_redriven_with_a_fresh_envelope` and
//!   `f8_a_committed_publish_before_the_cancel_is_the_orphan_race`.
//! - **F9** `f9_collect_failures_fail_the_run` and
//!   `f9_publish_validation_failures_fail_the_execution`.
//! - **F10** `f10_snapshot_integrity` — the tampered seed (zero model
//!   requests), the unknown catalog key, the root `.aioverload` entry and
//!   the over-cap archive.
//! - **F11** `f11_secret_hygiene`.
//! - **F12** `f12_the_nats_decide_drives_the_same_implementation` — the
//!   denial parity (machine admin, delegated agent, foreign item) is the
//!   domain suite's R5-1/`nats_decide_human_only`/`foreign_denial`.
//! - **F13** `f13_a_panicked_factory_still_leaves_zero_residue` plus the
//!   regression suites run with this round.
//! - **F14** `f14_the_reporter_reads_the_run_initiated_for_them` — the
//!   initiator visibility: the non-admin reporter reads their own
//!   execution/run/artifact/output through the real guarded faces (the
//!   members arm), another human is refused, and the reporter acquires no
//!   stop/cancel/signal.

mod support;

use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

use integrated::{
    FactoryModel, FactoryStack, ImplementScript, activity_kinds, create_epic, create_story,
    download, implement_run_id, keys_under, publish_seid, wait_item,
};

/// The story-refinement definition the assignment starts.
const REFINEMENT_DEFINITION: &str = include_str!("../contracts/workflows/story-refinement.json");
/// The story-implementation definition the decide starts.
const IMPL_DEFINITION: &str = include_str!("../contracts/workflows/story-implementation.json");

/// The wired factory vertical.
struct FactoryWire {
    factory: FactoryStack,
    model: FactoryModel,
    workflows: WorkflowsService,
    service: WorkitemsProc,
    workitems_token: String,
}

impl FactoryWire {
    /// The workflows admin face.
    fn workflows_admin(&self) -> Api {
        Api::new(&self.workflows.base, &self.factory.stack.admin.token)
    }

    /// The workitems service's own credential (the start/cancel publisher).
    fn workitems_token(&self) -> &str {
        &self.workitems_token
    }
}

/// Boots the whole factory stack and wires the workflows service (both
/// definitions published) and the workitems service. `tag` is the test's
/// deterministic unique suite tag: it names the test's seven databases and
/// its bucket on the process-shared Postgres/SeaweedFS pair.
async fn wire_factory(tag: &str) -> TestResult<FactoryWire> {
    let docker = support::docker().await?;
    let model = FactoryModel::start("fake-factory-model", integrated::FACTORY_PROPOSAL).await?;
    let factory = integrated::boot_factory_stack(&docker, &model, tag).await?;
    let workflows_token = factory
        .stack
        .create_machine("workflows-service", &["events.sandbox"])
        .await?;
    let workitems_token = factory
        .stack
        .create_machine("workitems-service", &["events.sandbox"])
        .await?;
    // the service introspects delegations for the NATS-face assignment: the
    // least-privilege delegation-reader role (ADR-0025 amendment)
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
    let admin = Api::new(&workflows.base, &factory.stack.admin.token);
    for definition in [REFINEMENT_DEFINITION, IMPL_DEFINITION] {
        let definition: Value = serde_json::from_str(definition)?;
        let (status, body) = admin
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
    Ok(FactoryWire {
        factory,
        model,
        workflows,
        service,
        workitems_token,
    })
}

/// A reporter with one story under one epic, and an agent delegated by the
/// reporter — the common starting point of the vertical tests. `tag` keeps
/// the principal names unique across the fixtures of one stack.
struct StoryFixture {
    reporter: Api,
    reporter_token: String,
    /// The reporter's principal id — the initiator the whole chain must
    /// carry (the F14 visibility proofs).
    reporter_id: Uuid,
    /// The fixture's project (M4, ADR-0029 §5): the reporter-owned filing
    /// home with the factory catalog key registered on it.
    project_id: String,
    story_id: String,
    agent_id: Uuid,
    delegation_id: Uuid,
}

impl StoryFixture {
    /// The reporter's own credential (the NATS-face drives).
    fn reporter_token(&self) -> &str {
        &self.reporter_token
    }
}

async fn story_fixture(wired: &FactoryWire, tag: &str, title: &str) -> TestResult<StoryFixture> {
    let (reporter_token, reporter_id) = wired
        .factory
        .stack
        .create_human(&format!("reporter-{tag}"), "reporter-password")
        .await?;
    let reporter = Api::new(&wired.service.base, &reporter_token);
    // M4 (ADR-0029 §5): the reporter owns the fixture's project, with the
    // factory catalog key registered on it — the items file under it and
    // the decide paths find the registered key
    let (status, project) = reporter
        .post("/v0/projects", &json!({ "name": "Platform" }))
        .await?;
    if !status.is_success() {
        return Err(format!("the project create failed: {status} {project}").into());
    }
    let project_id = project["id"].as_str().expect("an id").to_string();
    let (status, body) = reporter
        .post(
            &format!("/v0/projects/{project_id}/repositories"),
            &json!({ "key": integrated::FACTORY_CATALOG_KEY, "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the repository registration failed: {status} {body}").into());
    }
    let epic = create_epic(&reporter, &project_id, "Platform").await?;
    let epic_id = epic["id"].as_str().expect("an id").to_string();
    let story = create_story(
        &reporter,
        &project_id,
        &epic_id,
        title,
        "the story",
        "it works",
        integrated::FACTORY_CATALOG_KEY,
    )
    .await?;
    let story_id = story["id"].as_str().expect("an id").to_string();
    let (_agent_token, agent_id, delegation_id) = wired
        .factory
        .stack
        .create_agent_with_delegation(
            &format!("implementer-{tag}"),
            &reporter_token,
            &["events.agent"],
        )
        .await?;
    Ok(StoryFixture {
        reporter,
        reporter_token,
        reporter_id,
        project_id,
        story_id,
        agent_id,
        delegation_id,
    })
}

/// Assigns the story and waits for the analysis to land (`in_review`).
async fn assign_and_wait_in_review(fixture: &StoryFixture, story_id: &str) -> TestResult<Value> {
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": fixture.agent_id, "delegation_id": fixture.delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the assignment failed: {status} {body}").into());
    }
    wait_item(&fixture.reporter, story_id, "in_review").await
}

/// The effective status of an execution view: the PUBLIC status word (F5) —
/// terminal `completed`/`failed`/`rejected`/`timed_out`/`cancelled`,
/// non-terminal `running`. The outcome-aware reading this helper used to
/// perform moved into the workflows service's own mapping, so the view's
/// `status` is the one word the reconciler parses.
fn effective_status(view: &Value) -> Option<String> {
    view["status"].as_str().map(str::to_string)
}

/// Polls the authoritative execution read until the EFFECTIVE status
/// matches.
async fn wait_execution(admin: &Api, execution_id: &str, want: &str) -> TestResult<Value> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let (status, body) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
        if status.is_success() && effective_status(&body).as_deref() == Some(want) {
            return Ok(body);
        }
        if attempt > 450 {
            return Err(format!("the execution never reached `{want}`: {body}").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// The `succeeded` ⇒ change-set ordering watch (ADR-0026 §3): polls the
/// run row throughout the implementation; every read that shows `succeeded`
/// must already carry the change-set artifact. The watch proves itself
/// non-vacuous by having observed the terminal state.
struct OrderingWatch {
    violations: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    observed_terminal: std::sync::Arc<std::sync::Mutex<bool>>,
    task: tokio::task::JoinHandle<()>,
}

impl OrderingWatch {
    fn start(factory: &FactoryStack, run_id: Uuid) -> Self {
        let violations = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let observed = std::sync::Arc::new(std::sync::Mutex::new(false));
        let pool = factory.stack.launcher_pool.clone();
        let (v, o) = (violations.clone(), observed.clone());
        let task = tokio::spawn(async move {
            for _ in 0..2400 {
                let row: Option<(String, i64)> = sqlx::query_as(
                    "SELECT status, (SELECT count(*) FROM run_artifacts \
                     WHERE run_id = $1 AND kind = 'change-set') FROM runs WHERE id = $1",
                )
                .bind(run_id)
                .fetch_optional(&pool)
                .await
                .unwrap_or(None);
                if let Some((status, artifacts)) = row {
                    if status == "succeeded" && artifacts == 0 {
                        v.lock().expect("the violations").push(format!(
                            "run {run_id} read `succeeded` with no change-set artifact"
                        ));
                    }
                    if matches!(status.as_str(), "succeeded" | "failed" | "stopped") {
                        *o.lock().expect("the observation") = true;
                        return;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        });
        OrderingWatch {
            violations,
            observed_terminal: observed,
            task,
        }
    }

    /// Stops the watch and asserts the ordering held and the watch saw the
    /// terminal state.
    fn assert_held(self) {
        self.task.abort();
        assert!(
            self.violations.lock().expect("the violations").is_empty(),
            "the succeeded-without-artifact ordering was violated: {:?}",
            self.violations.lock().expect("the violations")
        );
        assert!(
            *self.observed_terminal.lock().expect("the observation"),
            "the ordering watch never observed the terminal run — the proof is vacuous"
        );
    }
}

/// Dumps the diagnostic state of a stalled loop (the execution view, the
/// run rows, the connector logs, the shared SeaweedFS log tail) — called on
/// the failure path of the vertical waits.
async fn dump_state(wired: &FactoryWire, execution_id: Uuid) {
    let admin = wired.workflows_admin();
    let (_, view) = admin
        .get(&format!("/v0/executions/{execution_id}"))
        .await
        .unwrap_or((reqwest::StatusCode::INTERNAL_SERVER_ERROR, Value::Null));
    eprintln!(
        "=== the execution view ===\n{}",
        serde_json::to_string_pretty(&view).unwrap_or_default()
    );
    let runs: Vec<(Uuid, String, Option<String>)> =
        sqlx::query_as("SELECT id, status, error FROM runs ORDER BY created_at")
            .fetch_all(&wired.factory.stack.launcher_pool)
            .await
            .unwrap_or_default();
    eprintln!("=== the launcher runs ===\n{runs:?}");
    let logs = wired.factory.connector.logs();
    let tail = logs
        .chars()
        .skip(logs.chars().count().saturating_sub(6000))
        .collect::<String>();
    eprintln!("=== the connector logs (tail) ===\n{tail}");
    // object_store surfaces only the PUT's HTTP status; the server's own
    // reason lives in the shared SeaweedFS container's logs.
    match wired.factory.stack.lease.s3_log_tail(200).await {
        Ok(tail) => eprintln!("=== the shared SeaweedFS logs (tail) ===\n{tail}"),
        Err(error) => eprintln!("=== the shared SeaweedFS logs unavailable: {error} ==="),
    }
}

/// Runs one vertical wait and, on its failure, dumps the diagnostic state
/// (the execution view naming the failed step's error, the launcher runs,
/// the connector-log tail) before returning the error — so a CI failure
/// exposes the real snapshot/connector error, not only the assertion. This
/// is the `f1` failure-path pattern, shared so the vertical waits do not
/// each duplicate it; the happy path is unchanged.
async fn dump_on_err<T>(
    wired: &FactoryWire,
    execution_id: Uuid,
    wait: TestResult<T>,
) -> TestResult<T> {
    match wait {
        Ok(value) => Ok(value),
        Err(error) => {
            dump_state(wired, execution_id).await;
            Err(error)
        }
    }
}

/// Waits until the given run exists with its environment recorded, and
/// returns the environment's exact names. Waiting on "any env" would pass
/// on a previous run's stale `env_id` row — the implement run must be the
/// one observed.
async fn wait_run_env(factory: &FactoryStack, run_id: Uuid) -> TestResult<integrated::EnvNames> {
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = factory.stack.launcher_store.run(run_id).await?;
        if let Some(run) = run
            && let Some(env_id) = run.env_id
        {
            return Ok(integrated::EnvNames::of(run_id, env_id));
        }
        if attempt > 450 {
            return Err(format!("the run {run_id} never recorded its environment").into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Waits until every named environment resource is gone from the engine —
/// the launcher's terminal commit lands BEFORE the destroy, so a single
/// read right after the terminal state races the teardown; this polls the
/// exact names, then defers to the strict assert.
async fn wait_envs_gone(factory: &FactoryStack, envs: &[integrated::EnvNames]) {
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
            {
                gone = false;
            }
        }
        if gone {
            return;
        }
        if attempt > 300 {
            integrated::assert_envs_gone(&factory.stack.docker, envs).await;
            panic!("the environments were never destroyed");
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// F1 — the happy path (ADR-0026 §9): story with `target_repo` → assign →
/// proposal → approve → snapshot → seeded implementation run → change-set
/// collected before `succeeded` is observable → exactly one PR on the sim
/// (head, base, marker, content) → `pr_review` with the provider-neutral
/// reference → approve → `done`. The seed and the pristine base are proven
/// by the implement turn's recorded tool result; the activity and the
/// attempt are exact at every step.
#[tokio::test(flavor = "multi_thread")]
async fn f1_happy_path_story_to_pull_request() -> TestResult {
    let wired = wire_factory("f1").await?;
    let base_sha = wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[
            ("src/main.rs", "fn main() {}\n"),
            ("src/old.rs", "fn old() {}\n"),
            ("README.md", "# platform\n"),
        ],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[
            ("src/main.rs", "fn main() { println!(\"implemented\"); }\n"),
            ("src/new.rs", "fn new() {}\n"),
        ],
        &["src/old.rs"],
    ));
    let fixture = story_fixture(&wired, "f1", "Implement the retry").await?;
    let story_id = fixture.story_id.clone();

    // assign → the analysis lands the proposal
    let in_review = assign_and_wait_in_review(&fixture, &story_id).await?;
    assert_eq!(
        activity_kinds(&in_review),
        vec!["created", "assigned", "proposal_recorded"],
        "the activity at in_review"
    );
    assert_eq!(
        in_review["proposals"].as_array().expect("proposals").len(),
        1
    );

    // approve → the implementation starts; the ordering watch runs from the
    // decide on (the run id is the deterministic step derivation)
    let (status, body) = fixture
        .reporter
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
    let run_id = implement_run_id(execution_id);
    let watch = OrderingWatch::start(&wired.factory, run_id);

    // the loop lands pr_review with the provider-neutral reference
    let pr_review = match wait_item(&fixture.reporter, &story_id, "pr_review").await {
        Ok(detail) => detail,
        Err(error) => {
            dump_state(&wired, execution_id).await;
            return Err(error);
        }
    };
    watch.assert_held();
    let publish_seid = publish_seid(execution_id);
    let branch = format!("aioverload/change-{publish_seid}");
    let effect_id =
        aioverload_workitems::ids::step_execution_id(execution_id, "record-implementation");
    assert_eq!(
        pr_review["item"]["current_pr"]["provider"], "github",
        "the provider-neutral reference: {pr_review}"
    );
    assert_eq!(pr_review["item"]["current_pr"]["ref"], "1");
    assert!(
        pr_review["item"]["current_pr"]["url"]
            .as_str()
            .is_some_and(|url| url.contains("/pull/")),
        "the PR url: {pr_review}"
    );
    let attempts = pr_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 1, "exactly one attempt");
    assert_eq!(
        attempts[0]["effect_id"],
        effect_id.to_string(),
        "the attempt carries the deterministic record-implementation effect id"
    );
    assert_eq!(attempts[0]["run_id"], run_id.to_string());
    assert_eq!(attempts[0]["pr_provider"], "github");
    assert_eq!(attempts[0]["pr_ref"], "1");
    assert_eq!(attempts[0]["base_sha"], base_sha);
    assert_eq!(attempts[0]["branch"], branch);
    assert_eq!(
        activity_kinds(&pr_review),
        vec![
            "created",
            "assigned",
            "proposal_recorded",
            "decided",
            "implementation_recorded"
        ],
        "the activity at pr_review"
    );

    // exactly one PR on the sim: head, base, marker, content
    let prs = wired
        .factory
        .sim
        .state
        .prs_of(integrated::FACTORY_REPOSITORY);
    assert_eq!(prs.len(), 1, "exactly one PR");
    assert_eq!(prs[0].head, branch);
    assert_eq!(prs[0].base, "main");
    assert!(
        prs[0]
            .body
            .contains(&format!("<!-- aioverload:effect:{publish_seid} -->")),
        "the marker rides the body: {}",
        prs[0].body
    );
    let refs = wired
        .factory
        .sim
        .state
        .refs_of(integrated::FACTORY_REPOSITORY);
    let head_sha = refs
        .iter()
        .find(|(path, _)| path == &format!("heads/{branch}"))
        .map(|(_, sha)| sha.clone())
        .expect("the change branch");
    let head = wired
        .factory
        .sim
        .state
        .commit_of(integrated::FACTORY_REPOSITORY, &head_sha)
        .expect("the head commit");
    assert_eq!(
        head.parents,
        vec![base_sha.clone()],
        "the commit parents the base"
    );
    assert_eq!(
        head.files.get("src/main.rs").map(Vec::as_slice),
        Some(b"fn main() { println!(\"implemented\"); }\n".as_slice()),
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
    assert_eq!(
        head.files.get("README.md").map(Vec::as_slice),
        Some(b"# platform\n".as_slice()),
        "the untouched file is the base's"
    );

    // the seed proof: the implement turn's tool result reports the seeded
    // workspace root and the pristine `.aioverload/base` copy
    let requests = wired.model.requests();
    let seed_proof = requests.iter().any(|request| {
        let raw = serde_json::to_string(request).unwrap_or_default();
        raw.contains("=== seeded workspace ===")
            && raw.contains("=== pristine base ===")
            && raw.contains("fn main() {}")
    });
    assert!(
        seed_proof,
        "the seeded workspace and the pristine base were read back through the tools"
    );

    // the change-set artifact rides the launcher's prefix (the connector
    // read it from there)
    let change_sets = keys_under(&wired.factory, "launcher/runs").await?;
    assert!(
        change_sets.iter().any(|key| key.contains("change-set")),
        "the change-set artifact is stored: {change_sets:?}"
    );

    // approve at pr_review → done (the human's attestation); nothing new runs
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true, "comment": "merged on GitHub" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "done");
    let (_, detail) = fixture
        .reporter
        .get(&format!("/v0/items/{story_id}"))
        .await?;
    assert_eq!(detail["attempts"].as_array().expect("attempts").len(), 1);
    assert_eq!(
        detail["item"]["implementation_execution_id"],
        execution_id.to_string(),
        "no new execution for the verdict"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F2 — reject at `in_review` → `ready` (the existing semantics, regression
/// on the vertical): no attempt, no implementation execution, the story can
/// be assigned again.
#[tokio::test(flavor = "multi_thread")]
async fn f2_reject_at_in_review_returns_to_ready() -> TestResult {
    let wired = wire_factory("f2").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    let fixture = story_fixture(&wired, "f2", "Refine only").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": false, "comment": "not now" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "ready");
    let (_, detail) = fixture
        .reporter
        .get(&format!("/v0/items/{story_id}"))
        .await?;
    assert_eq!(
        detail["item"]["implementation_seq"], 0,
        "no attempt started"
    );
    assert!(
        detail["item"]["implementation_execution_id"].is_null(),
        "no implementation execution"
    );
    assert_eq!(
        detail["attempts"].as_array().expect("attempts").len(),
        0,
        "no attempt row"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F3 — reject-with-comment at `pr_review` (ADR-0026 §1): a new
/// `implementation_seq`, a new execution id, a new branch, exactly one NEW
/// PR (the first untouched); the comment reaches the implement prompt
/// (asserted on the fake model's recorded requests); an empty comment is a
/// 422 that starts nothing.
#[tokio::test(flavor = "multi_thread")]
async fn f3_reject_with_comment_starts_a_new_attempt() -> TestResult {
    let wired = wire_factory("f3").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* v1 */ }\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f3", "Iterate on me").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let first_execution: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let first_review = wait_item(&fixture.reporter, &story_id, "pr_review").await?;
    let first_branch = first_review["attempts"].as_array().expect("attempts")[0]["branch"]
        .as_str()
        .expect("the first branch")
        .to_string();
    let first_head = wired
        .factory
        .sim
        .state
        .refs_of(integrated::FACTORY_REPOSITORY)
        .into_iter()
        .find(|(path, _)| path == &format!("heads/{first_branch}"))
        .map(|(_, sha)| sha)
        .expect("the first branch exists");

    // an empty comment is a 422 and starts nothing
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": false, "comment": "   " }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::BAD_REQUEST,
        "an empty comment is a 422: {body}"
    );
    let (_, detail) = fixture
        .reporter
        .get(&format!("/v0/items/{story_id}"))
        .await?;
    assert_eq!(detail["item"]["status"], "pr_review", "nothing committed");
    assert_eq!(detail["item"]["implementation_seq"], 1);

    // reject with the review comment → a new attempt
    wired.model.push_script(ImplementScript::change_set(
        &[(
            "src/main.rs",
            "fn main() { /* v2 with error handling */ }\n",
        )],
        &[],
    ));
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": false, "comment": "the error handling is missing" }),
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
    let second_review = wait_item(&fixture.reporter, &story_id, "pr_review").await?;
    let attempts = second_review["attempts"].as_array().expect("attempts");
    assert_eq!(attempts.len(), 2, "two attempts");
    assert_eq!(
        attempts[1]["input"]["review_feedback"], "the error handling is missing",
        "the comment is the new attempt's feedback"
    );
    let second_branch = attempts[1]["branch"].as_str().expect("the second branch");
    assert_ne!(first_branch, second_branch, "a new branch");

    // exactly one NEW PR; the first is untouched
    let prs = wired
        .factory
        .sim
        .state
        .prs_of(integrated::FACTORY_REPOSITORY);
    assert_eq!(prs.len(), 2, "exactly one new PR");
    assert_eq!(prs[0].head, first_branch, "the first PR is untouched");
    assert_eq!(prs[1].head, second_branch);
    let refs = wired
        .factory
        .sim
        .state
        .refs_of(integrated::FACTORY_REPOSITORY);
    assert_eq!(
        refs.iter()
            .find(|(path, _)| path == &format!("heads/{first_branch}"))
            .map(|(_, sha)| sha.clone()),
        Some(first_head),
        "the first branch still points at its commit"
    );

    // the comment reached the implement prompt (the fake model's recorded
    // requests carry it in the second turn's prompt)
    let requests = wired.model.requests();
    let feedback_seen = requests.iter().any(|request| {
        serde_json::to_string(request)
            .unwrap_or_default()
            .contains("the error handling is missing")
    });
    assert!(
        feedback_seen,
        "the review feedback rode the implement prompt"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F4 — replay (ADR-0026 §5): the assign and decide start envelopes,
/// re-published byte-for-byte, dedup at the workflows journal — one
/// execution each; the full loop still lands exactly one stored snapshot
/// and one PR. (The engine-retry half — one stored snapshot and one PR
/// across step retries — is the connectors suite's
/// `snapshot_crash_mid_download` and `publish_engine_retry_one_pr`.)
#[tokio::test(flavor = "multi_thread")]
async fn f4_duplicated_start_envelopes_dedup() -> TestResult {
    let wired = wire_factory("f4").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* v1 */ }\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f4", "Replay me").await?;
    let story_id = fixture.story_id.clone();
    let story_uuid = Uuid::parse_str(&story_id)?;

    // assign, then re-publish the SAME start envelope
    let assigned = assign_and_wait_in_review(&fixture, &story_id).await?;
    let analysis_execution: Uuid = assigned["item"]["analysis_execution_id"]
        .as_str()
        .expect("the analysis execution")
        .parse()?;
    let start_subject = |execution_id: Uuid| {
        aioverload_events::command::command_subject(
            "workflows",
            aioverload_events::subject::Version::V0,
            "execution",
            execution_id.to_string(),
            "start",
        )
        .expect("the start subject")
    };
    let reply_subject =
        |execution_id: Uuid| format!("workflows.v0.execution.{execution_id}.evt.reply");
    let analysis_input = json!({
        "work_item_id": story_uuid,
        "title": "Replay me",
        "description": "the story",
        "acceptance_criteria": "it works",
    });
    let mut envelope = aioverload_events::events::EventEnvelope::new(
        "workitems-service",
        json!({
            "name": "story-refinement",
            "version": 1,
            "execution_id": analysis_execution.to_string(),
            "input": analysis_input,
            "job_id": analysis_execution,
            "correlation_id": aioverload_workitems::ids::correlation_id(story_uuid),
            "causation_id": aioverload_workitems::ids::correlation_id(story_uuid),
        }),
    );
    envelope.id = aioverload_workitems::ids::start_envelope_id(analysis_execution);
    envelope.correlation_id = Some(aioverload_workitems::ids::correlation_id(story_uuid));
    let replay = guarded_command_envelope(
        &wired.factory.stack.bus,
        &wired.factory.stack.iam_base,
        wired.workitems_token(),
        &start_subject(analysis_execution),
        &reply_subject(analysis_execution),
        envelope,
    )
    .await?;
    assert!(
        replay["outcome"]["Ok"].is_object(),
        "the duplicated assign start replays Ok: {replay}"
    );
    let executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1::uuid")
            .bind(analysis_execution.to_string())
            .fetch_one(&wired.factory.stack.workflows_pool)
            .await?;
    assert_eq!(executions.0, 1, "exactly one analysis execution");

    // approve, then re-publish the SAME implementation start envelope (the
    // attempt row's persisted input, read verbatim)
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let implementation_execution: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let attempt_input: (Value,) = sqlx::query_as(
        "SELECT input FROM implementation_attempts WHERE work_item_id = $1 AND execution_id = $2",
    )
    .bind(story_uuid)
    .bind(implementation_execution)
    .fetch_one(&wired.factory.stack.workitems_pool)
    .await?;
    let mut envelope = aioverload_events::events::EventEnvelope::new(
        "workitems-service",
        json!({
            "name": "story-implementation",
            "version": 1,
            "execution_id": implementation_execution.to_string(),
            "input": attempt_input.0,
            "job_id": implementation_execution,
            "correlation_id": aioverload_workitems::ids::correlation_id(story_uuid),
            "causation_id": aioverload_workitems::ids::correlation_id(story_uuid),
        }),
    );
    envelope.id = aioverload_workitems::ids::start_envelope_id(implementation_execution);
    envelope.correlation_id = Some(aioverload_workitems::ids::correlation_id(story_uuid));
    // the decide's start was published moments ago: the command stream's
    // committed 100ms duplicate window would absorb a duplicate carrying the
    // same Nats-Msg-Id before the consumer ever saw it — wait past the
    // window so the duplicate exercises the JOURNAL replay (the dedup
    // authority beyond the window), not the stream's dedup
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    let replay = guarded_command_envelope(
        &wired.factory.stack.bus,
        &wired.factory.stack.iam_base,
        wired.workitems_token(),
        &start_subject(implementation_execution),
        &reply_subject(implementation_execution),
        envelope,
    )
    .await?;
    assert!(
        replay["outcome"]["Ok"].is_object(),
        "the duplicated decide start replays Ok: {replay}"
    );

    // the loop lands with one execution, one stored snapshot, one PR
    wait_item(&fixture.reporter, &story_id, "pr_review").await?;
    let executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1::uuid")
            .bind(implementation_execution.to_string())
            .fetch_one(&wired.factory.stack.workflows_pool)
            .await?;
    assert_eq!(executions.0, 1, "exactly one implementation execution");
    assert_eq!(
        keys_under(&wired.factory, "connectors/github/snapshots")
            .await?
            .len(),
        1,
        "exactly one stored snapshot"
    );
    assert_eq!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .len(),
        1,
        "exactly one PR"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F7 — concurrency (ADR-0026 §9): two raced approves start exactly one
/// implementation Job — the loser receives a 409 from the atomic transition
/// guard (no replay: a fresh human intention is a new decide).
#[tokio::test(flavor = "multi_thread")]
async fn f7_raced_approves_start_one_job() -> TestResult {
    let wired = wire_factory("f7a").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* v1 */ }\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f7a", "Race me").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;

    // two approves race: exactly one wins, the loser gets the 409
    let decide_path = format!("/v0/items/{story_id}/decide");
    let approve = json!({ "approved": true });
    let (a, b) = tokio::join!(
        fixture.reporter.post(&decide_path, &approve),
        fixture.reporter.post(&decide_path, &approve),
    );
    let (status_a, body_a) = a?;
    let (status_b, body_b) = b?;
    let mut statuses = [status_a, status_b];
    statuses.sort();
    assert_eq!(
        statuses,
        [reqwest::StatusCode::OK, reqwest::StatusCode::CONFLICT],
        "one winner, one 409: {body_a} / {body_b}"
    );
    let winner = if status_a.is_success() {
        body_a
    } else {
        body_b
    };
    let execution_id: Uuid = winner["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    assert_eq!(winner["implementation_seq"], 1, "one attempt started");
    let story_uuid = Uuid::parse_str(&story_id)?;
    let attempts: (i64,) =
        sqlx::query_as("SELECT count(*) FROM implementation_attempts WHERE work_item_id = $1")
            .bind(story_uuid)
            .fetch_one(&wired.factory.stack.workitems_pool)
            .await?;
    assert_eq!(attempts.0, 1, "exactly one attempt row");
    let executions: (i64,) =
        sqlx::query_as("SELECT count(*) FROM executions WHERE job_id = $1::uuid")
            .bind(execution_id.to_string())
            .fetch_one(&wired.factory.stack.workflows_pool)
            .await?;
    assert_eq!(executions.0, 1, "exactly one execution");

    // the winner's implementation completes normally
    dump_on_err(
        &wired,
        execution_id,
        wait_item(&fixture.reporter, &story_id, "pr_review").await,
    )
    .await?;
    assert_eq!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .len(),
        1,
        "exactly one PR"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F7 — a cancel racing a natural completion (ADR-0026 §7/§9): the invariants
/// hold whichever side wins — one terminal story state (cancelled), one
/// terminal run state, the environment destroyed, the story never
/// resurrected; a publish that committed first is the recorded orphan race
/// (the PR stays, the story is still cancelled — never `done`).
#[tokio::test(flavor = "multi_thread")]
async fn f7_cancel_racing_completion_holds_the_invariants() -> TestResult {
    let wired = wire_factory("f7b").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* v1 */ }\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f7b", "Race the cancel").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = implement_run_id(execution_id);
    // the run is really live (its environment exists), then the cancel races
    // the natural completion
    let envs = vec![wait_run_env(&wired.factory, run_id).await?];
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "cancelled");

    // the run reaches exactly one terminal state; the environment is
    // destroyed; the story never resurrects
    let mut attempt = 0;
    let terminal = loop {
        attempt += 1;
        let run = wired.factory.stack.launcher_store.run(run_id).await?;
        if let Some(run) = run
            && matches!(
                run.status,
                aioverload_launcher::state::RunStatus::Succeeded
                    | aioverload_launcher::state::RunStatus::Failed
                    | aioverload_launcher::state::RunStatus::Stopped
            )
        {
            break run.status;
        }
        if attempt > 450 {
            return Err("the run never reached a terminal state".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    // the finalize's destroy lands around the terminal commit: poll the
    // exact names gone rather than racing the destroy
    wait_envs_gone(&wired.factory, &envs).await;
    // several sweeps pass: the story stays cancelled — never done, never
    // back to implementing; a committed publish is the orphan race (the PR
    // stays on the sim, the story is still cancelled)
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let (_, detail) = fixture
        .reporter
        .get(&format!("/v0/items/{story_id}"))
        .await?;
    assert_eq!(detail["item"]["status"], "cancelled");
    let prs = wired
        .factory
        .sim
        .state
        .prs_of(integrated::FACTORY_REPOSITORY);
    assert!(
        prs.len() <= 1,
        "at most the one raced PR exists (the orphan): {prs:?}"
    );
    assert!(
        matches!(
            terminal,
            aioverload_launcher::state::RunStatus::Succeeded
                | aioverload_launcher::state::RunStatus::Failed
                | aioverload_launcher::state::RunStatus::Stopped
        ),
        "one terminal run state: {terminal:?}"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F8 — cancellation mid-implementation (ADR-0026 §7/§9): story `cancelled`
/// → execution `cancelled` (the authoritative GET), run `stopped`, the
/// environment zero-residue, no publish, the story never resurrected; the
/// transport retry of the cancel dedups on the deterministic envelope (one
/// journal row, the recorded Ok replayed).
#[tokio::test(flavor = "multi_thread")]
async fn f8_cancel_mid_implementation_stops_everything() -> TestResult {
    let wired = wire_factory("f8a").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    let fixture = story_fixture(&wired, "f8a", "Cancel me mid-run").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    // arm the model gate: the implement run's model call is held, so the
    // cancel lands mid-implementation, deterministically
    wired.model.arm();
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = implement_run_id(execution_id);
    // the run's environment exists — the implementation is really live
    let envs = vec![
        dump_on_err(
            &wired,
            execution_id,
            wait_run_env(&wired.factory, run_id).await,
        )
        .await?,
    ];

    // cancel the story: the status commits, the cancel drives inline
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "cancelled");

    // the execution ends cancelled (the authoritative read), the run stops,
    // the environment is destroyed
    let admin = wired.workflows_admin();
    wait_execution(&admin, &execution_id.to_string(), "cancelled").await?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = wired.factory.stack.launcher_store.run(run_id).await?;
        if matches!(
            run.as_ref().map(|run| &run.status),
            Some(aioverload_launcher::state::RunStatus::Stopped)
        ) {
            break;
        }
        if attempt > 450 {
            return Err(format!("the run never stopped: {:?}", run.map(|r| r.status)).into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    wait_envs_gone(&wired.factory, &envs).await;

    // no publish ran: no PR, no change branch
    assert!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .is_empty(),
        "no PR on a cancelled implementation"
    );
    assert!(
        wired
            .factory
            .sim
            .state
            .refs_of(integrated::FACTORY_REPOSITORY)
            .iter()
            .all(|(path, _)| !path.starts_with("heads/aioverload/")),
        "no change branch"
    );

    // the transport retry dedups on the deterministic envelope: re-publish
    // it — the journal replays the recorded Ok, one journal row
    let cancel_envelope = aioverload_workitems::ids::cancel_envelope_id(execution_id);
    let mut envelope =
        aioverload_events::events::EventEnvelope::new("workitems-service", json!({}));
    envelope.id = cancel_envelope;
    envelope.correlation_id = Some(aioverload_workitems::ids::correlation_id(Uuid::parse_str(
        &story_id,
    )?));
    let subject = aioverload_events::command::command_subject(
        "workflows",
        aioverload_events::subject::Version::V0,
        "execution",
        execution_id.to_string(),
        "cancel",
    )?;
    let replay = guarded_command_envelope(
        &wired.factory.stack.bus,
        &wired.factory.stack.iam_base,
        wired.workitems_token(),
        &subject,
        &format!("workflows.v0.execution.{execution_id}.evt.reply"),
        envelope,
    )
    .await?;
    assert!(
        replay["outcome"]["Ok"].is_object(),
        "the transport retry replays the recorded Ok: {replay}"
    );
    let journal_rows: (i64,) =
        sqlx::query_as("SELECT count(*) FROM command_journal WHERE command_id = $1")
            .bind(cancel_envelope)
            .fetch_one(&wired.factory.stack.workflows_pool)
            .await?;
    assert_eq!(
        journal_rows.0, 1,
        "one journal row for the deterministic envelope"
    );

    // the chain settles; the story is never resurrected; the Ok path left
    // no cancel_failed row
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let (_, detail) = fixture
        .reporter
        .get(&format!("/v0/items/{story_id}"))
        .await?;
    assert_eq!(detail["item"]["status"], "cancelled");
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        !activity.iter().any(|row| row["kind"] == "cancel_failed"),
        "the deterministic envelope answered Ok: {activity:?}"
    );
    assert_eq!(
        activity
            .iter()
            .filter(|row| row["kind"] == "cancel_settled")
            .count(),
        1,
        "the chain settled exactly once: {activity:?}"
    );
    // a terminal script for the held model call, so its release answers
    // cleanly instead of panicking on the empty queue
    wired.model.push_script(integrated::ImplementScript {
        calls: vec![],
        text: "the run was stopped".to_string(),
    });
    wired.model.release();
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F8 — the executed-but-Err'd cancel (ADR-0026 §7/§9), staged honestly: a
/// cancel command with a payload that does not match the contract is
/// published under the deterministic envelope id — the REAL workflows
/// handler executes, answers Err on the correlated channel, and the guard
/// journals the Err as Final. The story's cancel then replays that recorded
/// Err (Refused — never a re-execution), the chain marks its one
/// `cancel_failed` row, and the next sweep re-drives with a FRESH v7
/// envelope that really executes: the execution ends cancelled, the run
/// stops, no PR is published. No timeout is counted as an Err anywhere.
#[tokio::test(flavor = "multi_thread")]
async fn f8_an_executed_but_errd_cancel_is_redriven_with_a_fresh_envelope() -> TestResult {
    let wired = wire_factory("f8b").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    let fixture = story_fixture(&wired, "f8b", "Cancel me the hard way").await?;
    let story_id = fixture.story_id.clone();
    let story_uuid = Uuid::parse_str(&story_id)?;
    assign_and_wait_in_review(&fixture, &story_id).await?;
    wired.model.arm();
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = implement_run_id(execution_id);
    let envs = vec![
        dump_on_err(
            &wired,
            execution_id,
            wait_run_env(&wired.factory, run_id).await,
        )
        .await?,
    ];

    // stage the executed-but-Err'd cancel: a malformed cancel payload under
    // the deterministic envelope id — the real handler executes and answers
    // Err (the correlated reply proves it), the guard journals it Final
    let cancel_envelope = aioverload_workitems::ids::cancel_envelope_id(execution_id);
    let mut malformed =
        aioverload_events::events::EventEnvelope::new("workitems-service", json!("not-an-object"));
    malformed.id = cancel_envelope;
    malformed.correlation_id = Some(aioverload_workitems::ids::correlation_id(story_uuid));
    let subject = aioverload_events::command::command_subject(
        "workflows",
        aioverload_events::subject::Version::V0,
        "execution",
        execution_id.to_string(),
        "cancel",
    )?;
    let reply = guarded_command_envelope(
        &wired.factory.stack.bus,
        &wired.factory.stack.iam_base,
        wired.workitems_token(),
        &subject,
        &format!("workflows.v0.execution.{execution_id}.evt.reply"),
        malformed,
    )
    .await?;
    assert!(
        reply["outcome"]["Err"]
            .as_str()
            .is_some_and(|error| error.contains("does not match its contract")),
        "the handler executed and answered Err: {reply}"
    );
    // the Err is Final in the journal — and the execution is untouched (the
    // malformed cancel never reached the engine). The handler publishes the
    // correlated reply BEFORE the guard records the outcome (the guard's
    // `store.complete` runs after the handler returns), so the journal read
    // must wait for the write — bounded on the actual condition, never a
    // fixed sleep.
    let mut attempt = 0;
    let staged_outcome: Value = loop {
        attempt += 1;
        let staged: (Option<Vec<u8>>,) =
            sqlx::query_as("SELECT outcome FROM command_journal WHERE command_id = $1")
                .bind(cancel_envelope)
                .fetch_one(&wired.factory.stack.workflows_pool)
                .await?;
        if let Some(outcome) = staged.0 {
            break serde_json::from_slice(&outcome)?;
        }
        if attempt > 150 {
            return Err("the staged cancel's outcome was never recorded in the journal".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert!(
        staged_outcome["outcome"]["Err"].is_string(),
        "the journal holds the Final Err: {staged_outcome}"
    );
    let admin = wired.workflows_admin();
    let (_, view) = admin.get(&format!("/v0/executions/{execution_id}")).await?;
    assert_eq!(
        view["status"], "running",
        "the Err'd cancel never touched the execution"
    );

    // cancel the story: the inline drive replays the recorded Err (Refused)
    // — the chain marks its one cancel_failed row
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "cancelled");
    let mut attempt = 0;
    loop {
        attempt += 1;
        let marked: (bool,) =
            sqlx::query_as("SELECT cancel_failed_at IS NOT NULL FROM work_items WHERE id = $1")
                .bind(story_uuid)
                .fetch_one(&wired.factory.stack.workitems_pool)
                .await?;
        if marked.0 {
            break;
        }
        if attempt > 150 {
            return Err("the executed-but-Err'd cancel never marked the chain".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // the next sweep re-drives with a FRESH v7 envelope: the cancel really
    // executes — the execution ends cancelled, the run stops, the
    // environment is destroyed, no PR
    wait_execution(&admin, &execution_id.to_string(), "cancelled").await?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = wired.factory.stack.launcher_store.run(run_id).await?;
        if matches!(
            run.as_ref().map(|run| &run.status),
            Some(aioverload_launcher::state::RunStatus::Stopped)
        ) {
            break;
        }
        if attempt > 450 {
            return Err("the run never stopped".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    wait_envs_gone(&wired.factory, &envs).await;
    assert!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .is_empty(),
        "no PR: the Err'd cancel was re-driven before any publish"
    );

    // the journal proof: the deterministic envelope's row still holds the
    // Final Err (never re-executed), and a FRESH envelope (neither the
    // deterministic cancel id nor the start id) holds the Ok that really
    // cancelled
    let rows: Vec<(Uuid, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT command_id, outcome FROM command_journal WHERE reply_subject = $1")
            .bind(format!("workflows.v0.execution.{execution_id}.evt.reply"))
            .fetch_all(&wired.factory.stack.workflows_pool)
            .await?;
    let start_envelope = aioverload_workitems::ids::start_envelope_id(execution_id);
    let mut err_rows = 0;
    let mut fresh_ok = 0;
    for (command_id, outcome) in &rows {
        let outcome: Value = serde_json::from_slice(&outcome.clone().expect("a completed row"))?;
        if *command_id == cancel_envelope {
            assert!(
                outcome["outcome"]["Err"].is_string(),
                "the deterministic envelope keeps its Final Err: {outcome}"
            );
            err_rows += 1;
        } else if *command_id != start_envelope && outcome["outcome"]["Ok"].is_object() {
            fresh_ok += 1;
        }
    }
    assert_eq!(err_rows, 1, "one deterministic-envelope Err row");
    assert_eq!(
        fresh_ok, 1,
        "exactly one fresh-envelope Ok — the sweep's re-drive really executed"
    );

    // the story keeps its one cancel_failed row and is never resurrected
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let (_, detail) = fixture
        .reporter
        .get(&format!("/v0/items/{story_id}"))
        .await?;
    assert_eq!(detail["item"]["status"], "cancelled");
    let activity = detail["activity"].as_array().expect("activity");
    assert_eq!(
        activity
            .iter()
            .filter(|row| row["kind"] == "cancel_failed")
            .count(),
        1,
        "the chain's one cancel_failed row: {activity:?}"
    );
    // a terminal script for the held model call, so its release answers
    // cleanly instead of panicking on the empty queue
    wired.model.push_script(integrated::ImplementScript {
        calls: vec![],
        text: "the run was stopped".to_string(),
    });
    wired.model.release();
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F8 — the normal race, stated plainly (ADR-0026 §7/§9): the publish
/// committed before the cancel lands — the PR exists (the orphan, left to
/// manual cleanup), the story is cancelled and never becomes `done`, the
/// attempt row is completed honestly.
#[tokio::test(flavor = "multi_thread")]
async fn f8_a_committed_publish_before_the_cancel_is_the_orphan_race() -> TestResult {
    let wired = wire_factory("f8c").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* v1 */ }\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f8c", "Publish then cancel").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    // the publish commits: the PR exists and the story reaches pr_review
    let pr_review = dump_on_err(
        &wired,
        execution_id,
        wait_item(&fixture.reporter, &story_id, "pr_review").await,
    )
    .await?;
    assert_eq!(
        pr_review["item"]["current_pr"]["provider"], "github",
        "the PR reference is recorded before the cancel: {pr_review}"
    );
    assert_eq!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .len(),
        1,
        "the PR exists before the cancel"
    );

    // cancel the story: the status commits; there is no live execution to
    // drive; the chain settles on the terminal reads
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/transition"),
            &json!({ "to": "cancelled" }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    assert_eq!(body["status"], "cancelled");
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    let (_, detail) = fixture
        .reporter
        .get(&format!("/v0/items/{story_id}"))
        .await?;
    assert_eq!(
        detail["item"]["status"], "cancelled",
        "the story is cancelled — never done, never resurrected"
    );
    assert_eq!(
        detail["item"]["current_pr"]["provider"], "github",
        "the attempt's PR reference stays recorded honestly"
    );
    assert_eq!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .len(),
        1,
        "the orphan PR is left to manual cleanup"
    );
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        !activity.iter().any(|row| row["kind"] == "cancel_failed"),
        "no cancel was needed: {activity:?}"
    );
    assert_eq!(
        activity
            .iter()
            .filter(|row| row["kind"] == "cancel_settled")
            .count(),
        1,
        "the chain settled on the terminal reads: {activity:?}"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F9 — the launcher's collect boundary (ADR-0026 §3/§9): a `../` path and
/// a >100-paths manifest fail the collect — the run finishes `failed` with
/// the diagnostic (never `succeeded` without its artifact), the execution
/// errors, the story returns to `in_review` with the error activity, and no
/// PR is published.
#[tokio::test(flavor = "multi_thread")]
async fn f9_collect_failures_fail_the_run() -> TestResult {
    let wired = wire_factory("f9a").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    let admin = wired.workflows_admin();

    // a `../` path in the manifest
    wired.model.push_script(ImplementScript::exec(
        "mkdir -p .aioverload && printf '%s' '{\"changed\":[\"../escape\"],\"deleted\":[]}' > .aioverload/changes.json",
        "done",
    ));
    let fixture = story_fixture(&wired, "f9a", "Escape the workspace").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = implement_run_id(execution_id);
    wait_execution(&admin, &execution_id.to_string(), "failed").await?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = wired.factory.stack.launcher_store.run(run_id).await?;
        if matches!(
            run.as_ref().map(|run| &run.status),
            Some(aioverload_launcher::state::RunStatus::Failed)
        ) {
            let error = run.and_then(|run| run.error).unwrap_or_default();
            assert!(
                error.contains("change-set collect failed"),
                "the failure names the collect: {error}"
            );
            break;
        }
        if attempt > 450 {
            dump_state(&wired, execution_id).await;
            return Err("the run never failed".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let detail = wait_item(&fixture.reporter, &story_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
    );

    // a manifest over the 100-paths bound
    let paths: Vec<String> = (1..=101).map(|index| format!("src/f{index}.rs")).collect();
    let manifest = json!({ "changed": paths, "deleted": [] });
    wired.model.push_script(ImplementScript::exec(
        &format!(
            "mkdir -p .aioverload && cat > .aioverload/changes.json <<'AIO_FACTORY_EOF'\n{}\nAIO_FACTORY_EOF",
            serde_json::to_string(&manifest)?
        ),
        "done",
    ));
    let fixture2 = story_fixture(&wired, "f9b", "Too many paths").await?;
    let story2_id = fixture2.story_id.clone();
    assign_and_wait_in_review(&fixture2, &story2_id).await?;
    let (status, body) = fixture2
        .reporter
        .post(
            &format!("/v0/items/{story2_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution2: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    wait_execution(&admin, &execution2.to_string(), "failed").await?;
    let detail = wait_item(&fixture2.reporter, &story2_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
    );

    // no PR in either case
    assert!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .is_empty(),
        "no PR on a collect failure"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F9 — the connector's publish boundary (ADR-0026 §3/§9): a
/// `.github/workflows/**` path and binary content pass the launcher's
/// collect (the run succeeds with its artifact) but fail the connector's
/// publish validation deterministically — the execution errors, the story
/// returns to `in_review` with the error activity, and no PR is published.
#[tokio::test(flavor = "multi_thread")]
async fn f9_publish_validation_failures_fail_the_execution() -> TestResult {
    let wired = wire_factory("f9b").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    let admin = wired.workflows_admin();

    // a workflow file: the collect passes, the publish refuses
    wired.model.push_script(ImplementScript::change_set(
        &[(".github/workflows/ci.yml", "on: push\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f9c", "Touch the workflows").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = implement_run_id(execution_id);
    // the collect passed: the run succeeded WITH its change-set artifact
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = wired.factory.stack.launcher_store.run(run_id).await?;
        if matches!(
            run.as_ref().map(|run| &run.status),
            Some(aioverload_launcher::state::RunStatus::Succeeded)
        ) {
            break;
        }
        if attempt > 450 {
            dump_state(&wired, execution_id).await;
            return Err("the run never succeeded (the collect should pass)".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let artifacts: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM run_artifacts WHERE run_id = $1 AND kind = 'change-set'",
    )
    .bind(run_id)
    .fetch_one(&wired.factory.stack.launcher_pool)
    .await?;
    assert_eq!(artifacts.0, 1, "the collect recorded the artifact");
    // the publish refused: the execution errors, the story returns
    wait_execution(&admin, &execution_id.to_string(), "failed").await?;
    let detail = wait_item(&fixture.reporter, &story_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
    );

    // binary content: same shape
    wired.model.push_script(ImplementScript::exec(
        "mkdir -p .aioverload && printf 'a\\0b' > src/bin.dat && printf '%s' '{\"changed\":[\"src/bin.dat\"],\"deleted\":[]}' > .aioverload/changes.json",
        "done",
    ));
    let fixture2 = story_fixture(&wired, "f9d", "Ship a binary").await?;
    let story2_id = fixture2.story_id.clone();
    assign_and_wait_in_review(&fixture2, &story2_id).await?;
    let (status, body) = fixture2
        .reporter
        .post(
            &format!("/v0/items/{story2_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution2: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    wait_execution(&admin, &execution2.to_string(), "failed").await?;
    let detail = wait_item(&fixture2.reporter, &story2_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
    );

    assert!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .is_empty(),
        "no PR on a publish-validation failure"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// Builds a tar.gz of the given (path, content) entries — the sim's
/// codeload override for the snapshot-refusal proofs.
fn tarball_of(entries: &[(&str, &str)]) -> Vec<u8> {
    let encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    for (path, content) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(content.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, *path, content.as_bytes())
            .expect("the entry");
    }
    builder
        .into_inner()
        .expect("the tar")
        .finish()
        .expect("the gzip")
}

/// F10 — snapshot integrity (ADR-0026 §3/§9): a tampered archive (SHA-256
/// mismatch) fails the run at the seed before the agent starts (zero model
/// requests); an unknown `target_repo` key, a root `.aioverload` entry and
/// an over-cap archive are deterministic errors — every story returns to
/// `in_review` with the error activity, and no PR is published.
#[tokio::test(flavor = "multi_thread")]
async fn f10_snapshot_integrity() -> TestResult {
    let mut wired = wire_factory("f10").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    let admin = wired.workflows_admin();

    // the tampered seed: the launcher's command face is paused BEFORE the
    // implementation starts, so the agent step's run create pends in the
    // stream — the tamper lands between the snapshot's store and the seed's
    // download with no race
    wired.factory.pause_launcher_commands();
    let fixture = story_fixture(&wired, "f10a", "Tamper with the seed").await?;
    let story_id = fixture.story_id.clone();
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(&story_id)
        .execute(&wired.factory.stack.workitems_pool)
        .await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = implement_run_id(execution_id);
    // the barrier: the snapshot object exists, and no run was created yet
    let mut attempt = 0;
    let snapshot_key = loop {
        attempt += 1;
        let keys = keys_under(&wired.factory, "connectors/github/snapshots").await?;
        if let Some(key) = keys.into_iter().next() {
            break key;
        }
        if attempt > 300 {
            return Err("the snapshot was never stored".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let runs: (i64,) = sqlx::query_as("SELECT count(*) FROM runs")
        .fetch_one(&wired.factory.stack.launcher_pool)
        .await?;
    assert_eq!(runs.0, 0, "the run create pends behind the paused face");
    // the tamper, then the resume: the seed downloads the tampered bytes
    {
        use aioverload_shared::object_store::ObjectStoreExt;
        wired
            .factory
            .objects
            .client
            .put(
                &aioverload_shared::object_store::path::Path::from(snapshot_key.as_str()),
                aioverload_shared::object_store::PutPayload::from(b"tampered".to_vec()),
            )
            .await?;
    }
    wired.factory.resume_launcher_commands().await?;
    wait_execution(&admin, &execution_id.to_string(), "failed").await?;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let run = wired.factory.stack.launcher_store.run(run_id).await?;
        if matches!(
            run.as_ref().map(|run| &run.status),
            Some(aioverload_launcher::state::RunStatus::Failed)
        ) {
            let error = run.and_then(|run| run.error).unwrap_or_default();
            assert!(
                error.contains("hashes to"),
                "the failure names the hash mismatch: {error}"
            );
            break;
        }
        if attempt > 450 {
            return Err("the run never failed".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(
        wired.model.requests().is_empty(),
        "the agent never started: zero model requests"
    );
    let detail = wait_item(&fixture.reporter, &story_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
    );

    // an unknown target_repo key: a deterministic snapshot error
    let fixture2 = story_fixture(&wired, "f10b", "Unknown repo").await?;
    let story2_id = fixture2.story_id.clone();
    // M4 (ADR-0029 §5): the decide re-checks the key against the project's
    // registered references, so the `unknown` key registers on the
    // business axis here — the run keeps its exact pre-M4 semantics: the
    // connector axis still refuses the key at effect time, the snapshot
    // step failing deterministically (the registered-but-unconfigured
    // drift of ADR-0029 §3)
    let (status, body) = fixture2
        .reporter
        .post(
            &format!("/v0/projects/{}/repositories", fixture2.project_id),
            &json!({ "key": "unknown", "provider": "github" }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the unknown-key registration failed: {status} {body}").into());
    }
    sqlx::query(
        "UPDATE work_items SET status = 'in_review', target_repo = 'unknown' WHERE id = $1::uuid",
    )
    .bind(&story2_id)
    .execute(&wired.factory.stack.workitems_pool)
    .await?;
    let (status, body) = fixture2
        .reporter
        .post(
            &format!("/v0/items/{story2_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution2: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    wait_execution(&admin, &execution2.to_string(), "failed").await?;
    let detail = wait_item(&fixture2.reporter, &story2_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
    );

    // a root `.aioverload` entry in the archive: refused by the connector
    wired.factory.sim.state.override_tarball(tarball_of(&[
        ("octo-platform-abc/src/main.rs", "fn main() {}\n"),
        ("octo-platform-abc/.aioverload/evil", "planted\n"),
    ]));
    let fixture3 = story_fixture(&wired, "f10c", "Plant a dot-dir").await?;
    let story3_id = fixture3.story_id.clone();
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(&story3_id)
        .execute(&wired.factory.stack.workitems_pool)
        .await?;
    let (status, body) = fixture3
        .reporter
        .post(
            &format!("/v0/items/{story3_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution3: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    wait_execution(&admin, &execution3.to_string(), "failed").await?;
    let detail = wait_item(&fixture3.reporter, &story3_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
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
    wired.factory.sim.state.override_tarball(random);
    let fixture4 = story_fixture(&wired, "f10d", "A huge repo").await?;
    let story4_id = fixture4.story_id.clone();
    sqlx::query("UPDATE work_items SET status = 'in_review' WHERE id = $1::uuid")
        .bind(&story4_id)
        .execute(&wired.factory.stack.workitems_pool)
        .await?;
    let (status, body) = fixture4
        .reporter
        .post(
            &format!("/v0/items/{story4_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution4: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    wait_execution(&admin, &execution4.to_string(), "failed").await?;
    let detail = wait_item(&fixture4.reporter, &story4_id, "in_review").await?;
    let activity = detail["activity"].as_array().expect("activity");
    assert!(
        activity
            .iter()
            .any(|row| row["kind"] == "implementation_failed"),
        "the error activity row: {activity:?}"
    );

    assert!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .is_empty(),
        "no PR on any integrity failure"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F11 — secret hygiene (ADR-0026 §3/§9): the installation token appears
/// only on the connector→GitHub leg (the sim's recorded auth headers); the
/// in-env `env` probe shows no GitHub/S3/AWS material; the JetStream
/// payloads, the databases, the object store, the execution contexts, the
/// recorded model requests and the captured logs contain neither the App
/// private key nor any token.
#[tokio::test(flavor = "multi_thread")]
async fn f11_secret_hygiene() -> TestResult {
    use futures::StreamExt;
    let wired = wire_factory("f11").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    // the implement turn carries the in-env `env` probe
    let mut script =
        ImplementScript::change_set(&[("src/main.rs", "fn main() { /* v1 */ }\n")], &[]);
    script.calls[0].arguments = json!({
        "cmd": ["sh", "-c", "echo '=== env probe ==='; env; mkdir -p .aioverload && printf '%s' '{\"changed\":[\"src/main.rs\"],\"deleted\":[]}' > .aioverload/changes.json && echo 'fn main() { /* v1 */ }' > src/main.rs"],
    });
    wired.model.push_script(script);
    let fixture = story_fixture(&wired, "f11", "Hunt the secrets").await?;
    let story_id = fixture.story_id.clone();
    assign_and_wait_in_review(&fixture, &story_id).await?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    wait_item(&fixture.reporter, &story_id, "pr_review").await?;

    // the in-env probe: no GitHub/S3/AWS material in the environment
    let requests = wired.model.requests();
    let probe = requests
        .iter()
        .map(|request| serde_json::to_string(request).unwrap_or_default())
        .find(|raw| raw.contains("=== env probe ==="))
        .expect("the env probe rode a recorded request");
    // the probe output ends at the JSON string's closing quote
    let env_section = probe
        .split("=== env probe ===")
        .nth(1)
        .unwrap_or_default()
        .split("\",")
        .next()
        .unwrap_or_default();
    for marker in [
        "GITHUB",
        "AWS",
        "S3",
        "SECRET",
        "TOKEN",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "ghs_",
    ] {
        assert!(
            !env_section.contains(marker),
            "the in-env probe shows no `{marker}` material: {env_section}"
        );
    }

    // the secrets to hunt
    let auth = wired
        .factory
        .sim
        .state
        .received_auth
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    let jwt = auth
        .iter()
        .find(|header| header.starts_with("Bearer eyJ"))
        .cloned()
        .unwrap_or_default();
    let installation_token = auth
        .iter()
        .find(|header| header.starts_with("Bearer ghs_sim_"))
        .cloned()
        .unwrap_or_default();
    assert!(!jwt.is_empty(), "the App JWT rode the token leg");
    assert!(
        !installation_token.is_empty(),
        "the installation token rode the API legs"
    );
    let secrets: Vec<(&str, String)> = vec![
        ("pem", "BEGIN PRIVATE KEY".to_string()),
        (
            "webhook-secret",
            integrated::FACTORY_WEBHOOK_SECRET.to_string(),
        ),
        ("jwt", jwt.trim_start_matches("Bearer ").to_string()),
        (
            "installation-token",
            installation_token.trim_start_matches("Bearer ").to_string(),
        ),
        ("s3-secret", integrated::FACTORY_S3_SECRET.to_string()),
        ("reporter-token", fixture.reporter_token().to_string()),
    ];

    // the databases
    let mut db_dump = String::new();
    for (pool, tables) in [
        (
            &wired.factory.stack.workitems_pool,
            vec![
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM work_items) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM proposals) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM activity) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM command_journal) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM implementation_attempts) t",
            ],
        ),
        (
            &wired.factory.stack.workflows_pool,
            vec![
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM executions) t",
                "SELECT coalesce(string_agg(t::text, ' '), '') FROM (SELECT * FROM command_journal) t",
            ],
        ),
        (
            &wired.factory.stack.launcher_pool,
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
        let connectors_pool = sqlx::PgPool::connect(&wired.factory.stack.connectors_db_url).await?;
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
    // the logs, the object store, the model requests, the JetStream payloads
    let logs = format!(
        "{}\n{}",
        wired.service.logs(),
        wired.factory.connector.logs()
    );
    let mut stored = String::new();
    for prefix in ["connectors/github/snapshots", "launcher/runs"] {
        for key in keys_under(&wired.factory, prefix).await? {
            stored.push_str(&key);
            let bytes = download(&wired.factory, &key).await?;
            stored.push_str(&String::from_utf8_lossy(&bytes));
        }
    }
    let model_requests = serde_json::to_string(&wired.model.requests())?;
    let mut jetstream_payloads = String::new();
    let jetstream = async_nats::jetstream::new(wired.factory.stack.bus.client().clone());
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
    for (name, secret) in &secrets {
        if secret.is_empty() {
            continue;
        }
        assert!(
            !db_dump.contains(secret.as_str()),
            "the {name} leaked into a database"
        );
        assert!(
            !logs.contains(secret.as_str()),
            "the {name} leaked into the logs"
        );
        assert!(
            !stored.contains(secret.as_str()),
            "the {name} leaked into the object store"
        );
        assert!(
            !model_requests.contains(secret.as_str()),
            "the {name} leaked into the model requests"
        );
        assert!(
            !jetstream_payloads.contains(secret.as_str()),
            "the {name} leaked into the JetStream payloads"
        );
    }
    // the token never crossed to the codeload leg
    assert!(
        wired
            .factory
            .sim
            .state
            .codeload_auth
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty(),
        "the installation token reached the redirect target"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F12 — dual-face parity (ADR-0026 §8/§9): the decide over the NATS face
/// drives the identical implementation — same ops layer, same semantics;
/// the resulting loop lands the PR and `pr_review` exactly like HTTP. (The
/// denial parity — machine admin, delegated agent, the 422s — is the domain
/// suite's `nats_decide_human_only` and R5-1.)
#[tokio::test(flavor = "multi_thread")]
async fn f12_the_nats_decide_drives_the_same_implementation() -> TestResult {
    let wired = wire_factory("f12").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* via nats */ }\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f12", "Decide over NATS").await?;
    let story_id = fixture.story_id.clone();
    let story_uuid = Uuid::parse_str(&story_id)?;
    assign_and_wait_in_review(&fixture, &story_id).await?;
    // the decide rides the NATS face with the reporter's own credential
    let envelope =
        aioverload_events::events::EventEnvelope::new("test-client", json!({ "approved": true }));
    let outcome = nats_command_envelope(
        &wired.factory.stack.bus,
        &wired.factory.stack.iam_base,
        fixture.reporter_token(),
        story_uuid,
        "decide",
        envelope,
    )
    .await?;
    let decided = outcome["Ok"]
        .as_object()
        .unwrap_or_else(|| panic!("the NATS decide succeeded: {outcome}"));
    assert_eq!(decided["status"], "implementing");
    let pr_review = wait_item(&fixture.reporter, &story_id, "pr_review").await?;
    assert_eq!(
        pr_review["item"]["current_pr"]["provider"], "github",
        "the NATS-face decide drove the identical loop: {pr_review}"
    );
    assert_eq!(
        wired
            .factory
            .sim
            .state
            .prs_of(integrated::FACTORY_REPOSITORY)
            .len(),
        1,
        "exactly one PR"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F14 — the initiator visibility (the members arm): the non-admin reporter
/// the work is for reads their own execution (detail and steps), run
/// record, artifact bytes (a 206 range) and output (the SSE stream) through
/// the real guarded faces — the chain carried their id from the item's
/// reporter to the execution row to the run row. Another human is refused
/// everywhere; the reporter acquires no stop, cancel or signal.
#[tokio::test(flavor = "multi_thread")]
async fn f14_the_reporter_reads_the_run_initiated_for_them() -> TestResult {
    let wired = wire_factory("f14").await?;
    wired.factory.sim.state.seed_repo(
        integrated::FACTORY_REPOSITORY,
        "main",
        &[("src/main.rs", "fn main() {}\n")],
    );
    wired.model.push_script(ImplementScript::change_set(
        &[("src/main.rs", "fn main() { /* visible */ }\n")],
        &[],
    ));
    let fixture = story_fixture(&wired, "f14", "Visible to the reporter").await?;
    let story_id = fixture.story_id.clone();
    let in_review = assign_and_wait_in_review(&fixture, &story_id).await?;
    let analysis_execution: Uuid = in_review["item"]["analysis_execution_id"]
        .as_str()
        .expect("the analysis execution")
        .parse()?;
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/decide"),
            &json!({ "approved": true }),
        )
        .await?;
    assert_eq!(status, reqwest::StatusCode::OK, "{body}");
    let execution_id: Uuid = body["implementation_execution_id"]
        .as_str()
        .expect("the execution id")
        .parse()?;
    let run_id = implement_run_id(execution_id);
    wait_item(&fixture.reporter, &story_id, "pr_review").await?;

    // the chain carried the reporter as the initiator, on both stores —
    // read from the item, never from any caller input
    let (execution_initiator,): (Option<Uuid>,) =
        sqlx::query_as("SELECT initiator_id FROM executions WHERE execution_id = $1")
            .bind(execution_id.to_string())
            .fetch_one(&wired.factory.stack.workflows_pool)
            .await?;
    assert_eq!(
        execution_initiator,
        Some(fixture.reporter_id),
        "the implementation execution names the reporter as its initiator"
    );
    let (analysis_initiator,): (Option<Uuid>,) =
        sqlx::query_as("SELECT initiator_id FROM executions WHERE execution_id = $1")
            .bind(analysis_execution.to_string())
            .fetch_one(&wired.factory.stack.workflows_pool)
            .await?;
    assert_eq!(
        analysis_initiator,
        Some(fixture.reporter_id),
        "the analysis execution names the reporter as its initiator"
    );
    let (run_initiator,): (Option<Uuid>,) =
        sqlx::query_as("SELECT initiator_id FROM runs WHERE id = $1")
            .bind(run_id)
            .fetch_one(&wired.factory.stack.launcher_pool)
            .await?;
    assert_eq!(
        run_initiator,
        Some(fixture.reporter_id),
        "the run names the reporter as its initiator"
    );

    // the reporter (a non-admin human) reads the execution, detail and steps
    let workflows_reporter = Api::new(&wired.workflows.base, &fixture.reporter_token);
    let (status, view) = workflows_reporter
        .get(&format!("/v0/executions/{execution_id}"))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter reads the execution: {view}"
    );
    let (status, detail) = workflows_reporter
        .get(&format!("/v0/executions/{execution_id}/steps"))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter reads the steps: {detail}"
    );
    let (status, _) = workflows_reporter
        .get(&format!("/v0/executions/{analysis_execution}"))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter reads the analysis execution"
    );

    // the run record, the change-set artifact bytes (a 206 range) and the
    // output stream
    let launcher_reporter = Api::new(&wired.factory.stack.launcher_base, &fixture.reporter_token);
    let (status, run) = launcher_reporter
        .get(&format!("/v0/agents/{run_id}"))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::OK,
        "the reporter reads the run: {run}"
    );
    assert!(
        run.get("initiator_id").is_none(),
        "the public run record never carries the initiator: {run}"
    );
    let artifact_id = run["artifacts"]
        .as_array()
        .expect("artifacts")
        .iter()
        .find(|artifact| artifact["kind"] == "change-set")
        .and_then(|artifact| artifact["id"].as_str())
        .expect("the change-set artifact")
        .to_string();
    let http = reqwest::Client::new();
    let response = http
        .get(format!(
            "{}/v0/agents/{run_id}/artifacts/{artifact_id}",
            wired.factory.stack.launcher_base
        ))
        .bearer_auth(&fixture.reporter_token)
        .header(reqwest::header::RANGE, "bytes=0-9")
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::PARTIAL_CONTENT,
        "the reporter reads a byte range of the change-set artifact"
    );
    assert_eq!(response.bytes().await?.len(), 10, "the range is honored");
    let response = http
        .get(format!(
            "{}/v0/agents/{run_id}/output",
            wired.factory.stack.launcher_base
        ))
        .bearer_auth(&fixture.reporter_token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "the reporter reads the output"
    );
    assert_eq!(
        response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/event-stream"),
        "the output is the SSE stream"
    );
    let body = response.text().await?;
    assert!(
        body.contains("\"seq\":1"),
        "the first frame replays from the store: {body}"
    );

    // another human is refused on every one of those reads
    let (outsider_token, _) = wired
        .factory
        .stack
        .create_human("outsider-f14", "outsider-password")
        .await?;
    let workflows_outsider = Api::new(&wired.workflows.base, &outsider_token);
    let launcher_outsider = Api::new(&wired.factory.stack.launcher_base, &outsider_token);
    for (api, path) in [
        (
            &workflows_outsider,
            format!("/v0/executions/{execution_id}"),
        ),
        (
            &workflows_outsider,
            format!("/v0/executions/{execution_id}/steps"),
        ),
        (&launcher_outsider, format!("/v0/agents/{run_id}")),
        (
            &launcher_outsider,
            format!("/v0/agents/{run_id}/artifacts/{artifact_id}"),
        ),
        (&launcher_outsider, format!("/v0/agents/{run_id}/output")),
    ] {
        let (status, body) = api.get(&path).await?;
        assert_eq!(
            status,
            reqwest::StatusCode::FORBIDDEN,
            "another human is refused on {path}: {body}"
        );
    }

    // the reporter acquires no stop, cancel or signal — the members arm
    // widens the read actions only
    let (status, body) = launcher_reporter
        .post(&format!("/v0/agents/{run_id}/stop"), &json!({}))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the reporter cannot stop the run: {body}"
    );
    let (status, body) = workflows_reporter
        .post(&format!("/v0/executions/{execution_id}/cancel"), &json!({}))
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the reporter cannot cancel the execution: {body}"
    );
    let (status, body) = workflows_reporter
        .post(
            &format!("/v0/executions/{execution_id}/signals"),
            &json!({ "topic": "never", "payload": {} }),
        )
        .await?;
    assert_eq!(
        status,
        reqwest::StatusCode::FORBIDDEN,
        "the reporter cannot signal the execution: {body}"
    );
    wired.factory.teardown_asserting_no_envs().await?;
    Ok(())
}

/// F13 — the panic path (ADR-0026 §9, the Drop-guard hygiene): a factory
/// vertical that panics mid-scenario (a run environment open, the model
/// gated) still leaves zero run environments AND zero test-owned
/// infrastructure containers — the per-test NATS (the stack's `containers`)
/// — while the process-shared Postgres/SeaweedFS pair is never this test's
/// to assert: the suite lease's last release tears it down, on the panic
/// path exactly as on the success path.
#[tokio::test(flavor = "multi_thread")]
async fn f13_a_panicked_factory_still_leaves_zero_residue() -> TestResult {
    let (tx, rx) = std::sync::mpsc::channel();
    let child = std::thread::spawn(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the panic-proof runtime");
        runtime.block_on(factory_panic_after_run_env(tx))
    });
    let outcome = child.join();
    let (envs, infra) = match rx.recv() {
        Ok(names) => names,
        Err(_no_names) => match outcome {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(Ok(())) => panic!("the proof thread ended without the names or the panic"),
            Ok(Err(error)) => panic!("the stack boot failed before the panic proof: {error}"),
        },
    };
    assert!(
        outcome.is_err(),
        "the deliberate panic unwound the proof thread"
    );
    let docker = support::docker().await?;
    let docker = docker.negotiate_version().await?;
    integrated::assert_envs_gone(&docker, &envs).await;
    for name in &infra {
        match docker.inspect_container(name, None).await.map(|_| ()) {
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => {}
            other => panic!("the infrastructure container {name} must be gone, got {other:?}"),
        }
    }
    Ok(())
}

/// Boots a factory vertical, drives a real analysis run far enough that its
/// environment exists (the model gated open), sends the environment and
/// infrastructure names across, then panics without a teardown — the unwind
/// through the Drop guards is the only cleanup.
async fn factory_panic_after_run_env(
    tx: std::sync::mpsc::Sender<(Vec<integrated::EnvNames>, Vec<String>)>,
) -> TestResult<()> {
    let wired = wire_factory("f13").await?;
    let fixture = story_fixture(&wired, "f13", "Panic mid-run").await?;
    let story_id = fixture.story_id.clone();
    // arm the model gate NOW: the analysis run's model call is held, so the
    // run (and its environment) stays open until the panic
    wired.model.arm();
    let (status, body) = fixture
        .reporter
        .post(
            &format!("/v0/items/{story_id}/assign"),
            &json!({ "assignee_id": fixture.agent_id, "delegation_id": fixture.delegation_id }),
        )
        .await?;
    if !status.is_success() {
        return Err(format!("the assignment failed: {status} {body}").into());
    }
    let mut attempt = 0;
    let envs = loop {
        attempt += 1;
        let envs = wired.factory.stack.run_env_names().await?;
        if !envs.is_empty() {
            break envs;
        }
        if attempt > 300 {
            return Err("the run environment never appeared".into());
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    };
    // prove each environment is RUNNING — the run is still open
    for env in &envs {
        let inspect = wired
            .factory
            .stack
            .docker
            .inspect_container(&env.container, None)
            .await
            .map_err(|e| format!("the run environment {} must exist: {e}", env.container))?;
        let running = inspect.state.and_then(|state| state.running);
        if running != Some(true) {
            return Err(format!(
                "the run environment {} must be running before the panic, got running={running:?}",
                env.container
            )
            .into());
        }
    }
    let infra: Vec<String> = wired
        .factory
        .stack
        .containers
        .iter()
        .map(|container| container.name.clone())
        .collect();
    tx.send((envs, infra)).expect("the names cross the panic");
    // the deliberate mid-scenario panic: no teardown, so the unwind through
    // the Drop guards is the only cleanup
    panic!("the deliberate mid-scenario panic");
}
