//! The workflow acceptance suite (ADR-0017, ADR-0018): the REAL workflows
//! service's agent step drives a REAL launcher run — real IAM, NATS,
//! Postgres, sandbox, harness session and the fake model — carrying the
//! three workflow coordinates (`job_id`, `workflow_execution_id`,
//! `step_execution_id`), driven to terminal semantics, with an engine retry
//! proving the launcher replays the same run (exactly one run, no second
//! harness turn).
//!
//! The only fake is the model endpoint (the established fake); everything
//! else is the production service composition, booted in process the way
//! the integrated suite boots it.
//!
//! CI publication order: this suite dev-depends on `aioverload-workflows`
//! through the normal Git dependency form (org rule: Git only, no path
//! override in tracked files). The publication order is **events → iam →
//! workflows → bridge → launcher** — both workflows and bridge precede the
//! launcher, so the launcher CI resolves the published workflows SHA. Until
//! the workflows repo is published the Git dependency cannot be locked
//! (Cargo.lock carries no `aioverload-workflows` entry, so `cargo metadata
//! --locked` fails on the missing entry and an unlocked resolve 404s on the
//! unpublished repo). Local verification used untracked temporary overrides
//! pointing at the sibling checkouts — never committed, now removed — and
//! the suite resumes once workflows is published and the Git lock is
//! regenerated. This is reported honestly rather than leaving a silently
//! red default.

mod common;

use std::sync::Arc;
use std::time::Duration;

use aioverload_launcher::config::{HarnessTransport, SandboxTransport};
use aioverload_workflows::contracts::{ExecutionStatus, StartExecutionRequest};
use aioverload_workflows::definition::WorkflowDefinition;
use aioverload_workflows::effects::EffectDeps;
use aioverload_workflows::engine::{Engine, EngineConfig};
use aioverload_workflows::events::Events;
use aioverload_workflows::ops::Ops;
use aioverload_workflows::store::Store;
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

/// The workflows service, booted in process over the integrated stack.
struct WorkflowsService {
    /// The operation layer (the faces' shared core).
    ops: Arc<Ops>,
    /// The store (shared across an engine restart).
    store: Store,
    /// The workflows database URL (for an engine restart).
    db_url: String,
    /// The service token (for an engine restart).
    service_token: String,
}

impl WorkflowsService {
    /// Boots the engine + operations over the store.
    async fn boot_engine(
        stack: &Stack,
        store: Store,
        db_url: &str,
        service_token: &str,
    ) -> TestResult<Arc<Ops>> {
        let minter = Arc::new(aioverload_workflows::commands::IamProofMinter::new(
            &stack.iam_base,
            service_token,
        )?);
        let deps = Arc::new(EffectDeps {
            bus: stack.bus.clone(),
            minter,
            launcher: aioverload_workflows::effects::LauncherReader::new(
                &stack.launcher_base,
                service_token,
            ),
        });
        let engine = Engine::boot(
            &EngineConfig {
                app_name: "aioverload-workflows".to_string(),
                app_version: "0.1.0".to_string(),
                database_url: db_url.to_string(),
                replica: Default::default(),
            },
            deps.clone(),
        )
        .await?;
        let events = Events::connected(stack.bus.clone());
        Ok(Ops::new(store, engine, events, deps))
    }

    /// Simulates a workflows restart: the engine shuts down (the in-flight
    /// execution stays PENDING) and a fresh engine boots over the same
    /// store, recovering it — the run completing in between is reconciled
    /// against the launcher's authoritative run record.
    async fn restart(&self, stack: &Stack) -> TestResult<WorkflowsService> {
        self.ops.engine.shutdown().await;
        let ops =
            Self::boot_engine(stack, self.store.clone(), &self.db_url, &self.service_token).await?;
        Ok(WorkflowsService {
            ops,
            store: self.store.clone(),
            db_url: self.db_url.clone(),
            service_token: self.service_token.clone(),
        })
    }
}

/// Creates the workflows database in the shared Postgres and boots the
/// workflows service (store, engine, operations) against the integrated
/// stack's IAM and NATS.
async fn boot_workflows(stack: &Stack) -> TestResult<WorkflowsService> {
    // the workflows database, next to iam/launcher/harness/sandbox
    let admin_url = stack.launcher_db_url.replace("/launcher", "/postgres");
    let admin_pool = sqlx::PgPool::connect(&admin_url).await?;
    sqlx::query("CREATE DATABASE workflows")
        .execute(&admin_pool)
        .await?;
    admin_pool.close().await;
    let workflows_db_url = stack.launcher_db_url.replace("/launcher", "/workflows");

    // the workflows service's own credential: a machine principal whose
    // token mints the agent command proofs
    let service_token = mint_machine_token(stack, "workflows-service").await?;

    let store = Store::connect_and_migrate(&workflows_db_url, Duration::from_secs(30)).await?;
    let ops =
        WorkflowsService::boot_engine(stack, store.clone(), &workflows_db_url, &service_token)
            .await?;
    Ok(WorkflowsService {
        ops,
        store,
        db_url: workflows_db_url,
        service_token,
    })
}

/// Mints a machine-principal token through iam's real API.
async fn mint_machine_token(stack: &Stack, name: &str) -> TestResult<String> {
    let http = reqwest::Client::new();
    let response = http
        .post(format!("{}/v0/principals", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .json(&json!({ "kind": "machine", "name": name, "scopes": ["events.sandbox"] }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the machine creation failed: {}", response.text().await?).into());
    }
    let id: Uuid = response.json::<Value>().await?["id"]
        .as_str()
        .expect("an id")
        .parse()?;
    let response = http
        .post(format!("{}/v0/api-keys", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .json(&json!({ "principal_id": id, "name": "workflows-key" }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the api key creation failed: {}", response.text().await?).into());
    }
    let api_key = response.json::<Value>().await?["plaintext"]
        .as_str()
        .expect("a key")
        .to_string();
    let response = http
        .post(format!("{}/v0/tokens/exchange", stack.iam_base))
        .json(&json!({ "api_key": api_key }))
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(format!("the exchange failed: {}", response.text().await?).into());
    }
    Ok(response.json::<Value>().await?["token"]
        .as_str()
        .expect("a token")
        .to_string())
}

/// Waits for a condition, polling.
async fn wait_for(what: &str, mut condition: impl FnMut() -> bool) -> TestResult<()> {
    for _ in 0..300 {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(format!("timed out waiting for {what}").into())
}

#[tokio::test(flavor = "multi_thread")]
async fn workflow_agent_step_drives_a_real_launcher_run() -> TestResult {
    let docker = bollard::Docker::connect_with_local_defaults()?;
    let mut started = Vec::new();
    let model = FakeModel::start("itest-model").await?;
    let stack = boot_integrated_stack(
        &docker,
        &mut started,
        &IntegratedModel {
            base_url: model.base.clone(),
            profile_id: "itest-local".to_string(),
            model: "itest-model".to_string(),
        },
        SandboxTransport::Nats,
        HarnessTransport::Http,
    )
    .await?;
    let workflows = boot_workflows(&stack).await?;

    // one agent step: the harness writes the proof, the step's short timeout
    // forces one engine retry while the run is gated
    let definition: WorkflowDefinition = serde_json::from_value(json!({
        "name": "acceptance",
        "version": 1,
        "steps": [
            { "id": "investigate", "kind": "agent", "timeout_secs": 10, "attempts": 3,
              "agent": { "harness": "ours", "prompt": "Write the proof file" } }
        ]
    }))?;
    workflows
        .ops
        .publish_definition(&definition, stack.admin.principal_id)
        .await
        .map_err(|e| e.to_string())?;
    let job_id = Uuid::now_v7();
    let started = workflows
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "acceptance".to_string(),
                version: 1,
                execution_id: None,
                input: json!({}),
                job_id: Some(job_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: None,
            },
            stack.admin.principal_id,
        )
        .await
        .map_err(|e| e.to_string())?;
    let execution_id = started.execution_id.clone();
    let step_execution_id =
        aioverload_workflows::ids::step_execution_id(&execution_id, "investigate");

    // the agent step created the run; the harness made its first model call;
    // the run waits on the gate — so the step's first attempt times out (5s)
    // and the engine retries it while the launcher holds the run
    wait_for("the first model call", || !model.requests().is_empty()).await?;
    tokio::time::sleep(Duration::from_secs(11)).await;
    // release the run: the retry (or the first attempt's late read) finds
    // the completion
    model.answer_the_text();

    // the execution completes
    let mut view = workflows
        .ops
        .execution_view(&execution_id)
        .await
        .map_err(|e| e.to_string())?;
    for _ in 0..300 {
        if view.status == ExecutionStatus::Completed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        view = workflows
            .ops
            .execution_view(&execution_id)
            .await
            .map_err(|e| e.to_string())?;
    }
    if view.status != ExecutionStatus::Completed {
        let run = stack.store.run(step_execution_id).await?;
        eprintln!("DEBUG run: {:?}", run.map(|r| (r.status, r.error)));
        let dbos_error: Option<(Option<String>,)> =
            sqlx::query_as("SELECT error FROM dbos.workflow_status WHERE workflow_uuid = $1")
                .bind(&execution_id)
                .fetch_optional(stack.store.pool())
                .await
                .unwrap_or(None);
        eprintln!("DEBUG dbos error: {:?}", dbos_error);
        let steps = workflows.ops.execution_detail(&execution_id).await;
        eprintln!("DEBUG detail: {:?}", steps.map(|d| d.steps));
    }
    assert_eq!(
        view.status,
        ExecutionStatus::Completed,
        "the execution completed: {view:?}"
    );
    let outcome = view.outcome.expect("the execution finished");
    assert_eq!(
        outcome.status,
        aioverload_workflows::contracts::OutcomeStatus::Completed,
        "the agent step drove the run to terminal: {:?}",
        outcome.error
    );

    // the run carries the three workflow coordinates (ADR-0017)
    let run = stack
        .store
        .run(step_execution_id)
        .await?
        .expect("the agent step created a run");
    assert_eq!(run.job_id, Some(job_id), "the run carries the job id");
    assert_eq!(
        run.workflow_execution_id,
        Some(Uuid::parse_str(&execution_id)?),
        "the run carries the workflow execution id"
    );
    assert_eq!(
        run.step_execution_id,
        Some(step_execution_id),
        "the run carries the step execution id"
    );
    assert!(
        run.status.is_terminal(),
        "the run reached a terminal state: {:?}",
        run.status
    );

    // exactly one run for the step, and exactly one harness turn (two model
    // calls: the exec tool call and the final answer) — the engine retry
    // replayed the same run, no second harness turn
    let (run_count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM runs WHERE step_execution_id = $1")
            .bind(step_execution_id)
            .fetch_one(stack.store.pool())
            .await?;
    assert_eq!(run_count, 1, "exactly one run for the agent step");
    assert_eq!(
        model.requests().len(),
        2,
        "exactly one harness turn (two model calls), no second turn after the retry"
    );
    assert_eq!(
        outcome.context["steps"]["investigate"]["attempt"], 2,
        "the engine retried the agent step once"
    );

    println!("WORKFLOW-ACCEPTANCE OK: {execution_id}");
    Ok(())
}

/// B2: the run completes while the workflows engine is down (the core
/// completion event is missed), and the recovered agent step reconciles
/// against the launcher's authoritative run record — the step is Completed,
/// with still exactly one run and one harness turn.
#[tokio::test(flavor = "multi_thread")]
async fn a_completion_missed_while_down_is_reconciled() -> TestResult {
    let docker = bollard::Docker::connect_with_local_defaults()?;
    let mut started = Vec::new();
    let model = FakeModel::start("itest-model").await?;
    let stack = boot_integrated_stack(
        &docker,
        &mut started,
        &IntegratedModel {
            base_url: model.base.clone(),
            profile_id: "itest-local".to_string(),
            model: "itest-model".to_string(),
        },
        SandboxTransport::Nats,
        HarnessTransport::Http,
    )
    .await?;
    let workflows = boot_workflows(&stack).await?;

    let definition: WorkflowDefinition = serde_json::from_value(json!({
        "name": "acceptance-restart",
        "version": 1,
        "steps": [
            { "id": "investigate", "kind": "agent", "timeout_secs": 30, "attempts": 3,
              "agent": { "harness": "ours", "prompt": "Write the proof file" } }
        ]
    }))?;
    workflows
        .ops
        .publish_definition(&definition, stack.admin.principal_id)
        .await
        .map_err(|e| e.to_string())?;
    let job_id = Uuid::now_v7();
    let started = workflows
        .ops
        .start_execution(
            &StartExecutionRequest {
                name: "acceptance-restart".to_string(),
                version: 1,
                execution_id: None,
                input: json!({}),
                job_id: Some(job_id),
                correlation_id: None,
                causation_id: None,
                initiator_id: None,
            },
            stack.admin.principal_id,
        )
        .await
        .map_err(|e| e.to_string())?;
    let execution_id = started.execution_id.clone();
    let step_execution_id =
        aioverload_workflows::ids::step_execution_id(&execution_id, "investigate");

    // the run is created; the harness made its first model call and waits on
    // the gate
    wait_for("the first model call", || !model.requests().is_empty()).await?;

    // the workflows engine goes down (the execution stays PENDING); the run
    // completes while it is down — the core completion event is missed
    workflows.ops.engine.shutdown().await;
    model.answer_the_text();
    // let the run reach its terminal state while the engine is down
    let mut run_terminal = false;
    for _ in 0..150 {
        if let Some(run) = stack.store.run(step_execution_id).await?
            && run.status.is_terminal()
        {
            run_terminal = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(run_terminal, "the run completed while the engine was down");

    // the engine restarts and recovers the PENDING execution; the agent step
    // reconciles against the launcher's run record and completes
    let workflows = workflows.restart(&stack).await?;
    let mut view = workflows
        .ops
        .execution_view(&execution_id)
        .await
        .map_err(|e| e.to_string())?;
    for _ in 0..300 {
        if view.status == ExecutionStatus::Completed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        view = workflows
            .ops
            .execution_view(&execution_id)
            .await
            .map_err(|e| e.to_string())?;
    }
    assert_eq!(
        view.status,
        ExecutionStatus::Completed,
        "the recovered execution completed: {view:?}"
    );
    let outcome = view.outcome.expect("the execution finished");
    assert_eq!(
        outcome.status,
        aioverload_workflows::contracts::OutcomeStatus::Completed,
        "the reconciled agent step completed: {:?}",
        outcome.error
    );
    assert_eq!(
        outcome.context["steps"]["investigate"]["status"], "success",
        "the agent step is Completed via reconciliation"
    );

    // still exactly one run and one harness turn — the reconciliation never
    // re-executed anything
    let (run_count,): (i64,) =
        sqlx::query_as("SELECT count(*) FROM runs WHERE step_execution_id = $1")
            .bind(step_execution_id)
            .fetch_one(stack.store.pool())
            .await?;
    assert_eq!(run_count, 1, "exactly one run for the agent step");
    assert_eq!(
        model.requests().len(),
        2,
        "exactly one harness turn (two model calls), no second turn after the restart"
    );

    println!("WORKFLOW-RESTART-RECONCILE OK: {execution_id}");
    Ok(())
}
