//! M3a concurrent DBOS boots and dead-executor recovery (ADR-0039 §4):
//! two workers with distinct stable replica/executor ids share one DBOS
//! system schema. Live workers' PENDING workflows are never re-enqueued by
//! a peer; a real SIGKILLed worker's PENDING workflow is recovered by its
//! peer only after the lease TTL expires, executes its side-effecting agent
//! step once, and a restarted worker retaining its stable id duplicates
//! nothing. A duplicate live replica id is refused before `DBOS::launch`.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::{AppConfig, RolesConfig};
use aioverload_workflows::definition::WorkflowDefinition;
use aioverload_workflows::interpreter::InterpretInput;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

fn worker_config(
    infra: &TestInfra,
    api_base: &str,
    harness_base: &str,
    replica_id: &str,
) -> AppConfig {
    let mut config = infra.app_config(
        RolesConfig {
            api: false,
            worker: true,
        },
        all_active(),
    );
    config.replica.id = replica_id.to_string();
    config.replica.lease_ttl_ms = 800;
    config.replica.heartbeat_interval_ms = 200;
    config.launcher.iam.url = api_base.to_string();
    config.launcher.sandbox.url = api_base.to_string();
    config.launcher.harness_api.url = harness_base.to_string();
    config.workflows.guard.iam_url = api_base.to_string();
    config.workflows.launcher.url = api_base.to_string();
    config.workitems.guard.iam_url = api_base.to_string();
    config.workitems.workflows.url = api_base.to_string();
    config.sandbox.guard.iam_url = api_base.to_string();
    config.github.guard.iam_url = api_base.to_string();
    config
}

async fn live_executor_rows(pool: &sqlx::PgPool, executor_id: &str) -> TestResult<i64> {
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dbos_executor_leases WHERE executor_id = $1 AND lease_until > now()",
    )
    .bind(executor_id)
    .fetch_one(pool)
    .await?;
    Ok(count)
}

async fn workflow_row(
    pool: &sqlx::PgPool,
    id: Uuid,
) -> TestResult<Option<(String, String, Option<String>, i64)>> {
    let row = sqlx::query_as(
        "SELECT status, executor_id, queue_name, COALESCE(recovery_attempts, 0) FROM dbos.workflow_status WHERE workflow_uuid = $1",
    )
    .bind(id.to_string())
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

async fn wait_executor_row(
    pool: &sqlx::PgPool,
    id: Uuid,
    executor: &str,
    timeout: Duration,
) -> TestResult<(String, String, Option<String>, i64)> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let last = workflow_row(pool, id).await?;
        if let Some(row) = last.clone()
            && row.1 == executor
        {
            return Ok(row);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "workflow {id} was not claimed by `{executor}` within {timeout:?}: {last:?}"
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn spawn_worker(
    config: &AppConfig,
    dir: &std::path::Path,
    name: &str,
) -> TestResult<tokio::process::Child> {
    std::fs::create_dir_all(dir)?;
    let config_path = dir.join(format!("{name}.json"));
    let log_path = dir.join(format!("{name}.log"));
    std::fs::write(&config_path, serde_json::to_string_pretty(config)?)?;
    let log = std::fs::File::create(&log_path)?;
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_aioverload-app"))
        .arg("--config")
        .arg(&config_path)
        .arg("--log-level")
        .arg("info")
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .kill_on_drop(true)
        .spawn()?;
    Ok(child)
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_dbos_workers_recover_only_dead_executors_with_one_effect() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let harness_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let api_base = format!("http://{}", api_listener.local_addr()?);
    let harness_base = format!("http://{}", harness_listener.local_addr()?);

    // 1. Provision the shared service identity and assemble worker-2 first
    //    so it migrates the DBOS system schema (required before any
    //    non-migrating api-only `dbos::Client`). Its private worker HTTP
    //    face is where app-api forwards streaming exec / HTTP exceptions.
    let w2_private_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let w2_private_base = format!("http://{}", w2_private_listener.local_addr()?);
    let mut w2_config = worker_config(&infra, &api_base, &harness_base, "worker-2");
    w2_config.sandbox.worker_url = Some(w2_private_base.clone());
    infra.provision_service_identity(&mut w2_config).await?;
    let service_token = w2_config.launcher.sandbox.service_token.clone();
    let github_token = w2_config.github.iam.service_token.clone();
    let worker2 = App::assemble(w2_config).await?;
    assert_eq!(worker2.workflows_engine().executor_id(), Some("worker-2"));
    let w2_private_router = worker2.worker_router()?;
    let w2_private_server = tokio::spawn(async move {
        let _ = axum::serve(
            w2_private_listener,
            w2_private_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // 2. API-only front (serves IAM, guarded HTTP and the read-only DBOS
    //    client; starts zero executors/consumers).
    let mut api_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: false,
        },
        all_active(),
    );
    api_config.http.bind = api_listener.local_addr()?.to_string();
    api_config.replica.id = "api-1".into();
    api_config.launcher.sandbox.service_token = service_token.clone();
    api_config.github.iam.service_token = github_token.clone();
    let api_app = App::assemble(api_config).await?;
    let api_workers = api_app.start_workers().await?;
    assert_eq!(api_workers.active_groups(), 0);
    let api_router = api_app.router()?;
    let api_server = tokio::spawn(async move {
        let _ = axum::serve(
            api_listener,
            api_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let harness = boot_harness(&mut infra, harness_listener, &api_base).await?;
    wait_healthy(&api_base, Duration::from_secs(10)).await?;
    let (admin_token, _) = exchange_admin(&api_base).await?;
    let http = reqwest::Client::new();

    let wf_pool = sqlx::PgPool::connect(&infra.workflows_db_url).await?;
    let log_dir = std::env::temp_dir().join(format!("m3a-dbOS-{}", Uuid::now_v7()));
    infra.temp_dirs.push(log_dir.clone());

    // 2. Spawn worker-1 as a real child process so we can SIGKILL it later.
    //    Its private /healthz serves only after start_workers() has armed
    //    every stream, consumer and reconciler.
    let mut w1_config = worker_config(&infra, &api_base, &harness_base, "worker-1");
    w1_config.launcher.sandbox.service_token = service_token.clone();
    w1_config.github.iam.service_token = github_token.clone();
    let w1_probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let w1_addr = w1_probe.local_addr()?;
    drop(w1_probe);
    w1_config.worker_bind = Some(w1_addr.to_string());
    w1_config.sandbox.worker_url = Some(format!("http://{w1_addr}"));
    let mut worker1 = spawn_worker(&w1_config, &log_dir, "worker-1")?;
    if let Err(error) = wait_healthy(&format!("http://{w1_addr}"), Duration::from_secs(20)).await {
        let logs = std::fs::read_to_string(log_dir.join("worker-1.log")).unwrap_or_default();
        return Err(format!("worker-1 did not become ready: {error}; logs: {logs}").into());
    }
    assert_eq!(live_executor_rows(&wf_pool, "worker-1").await?, 2);

    // 3. Publish a wait -> agent definition and start E1 on worker-1 (the
    //    only WORKFLOWS_CMD consumer so far). E1 parks PENDING on worker-1.
    let definition = json!({
        "definition": {
            "name": "ha-recovery",
            "version": 1,
            "steps": [
                { "id": "hold", "kind": "wait", "timeout_secs": 90,
                  "wait": { "type": "event", "topic": "go" } },
                { "id": "work", "kind": "agent", "timeout_secs": 90,
                  "agent": {
                      "harness": "ours",
                      "profile": "story-implementer",
                      "prompt": "Write m1.txt, read it back with exec, and report completion."
                  } }
            ]
        }
    });
    let published = http
        .post(format!("{api_base}/v0/definitions"))
        .bearer_auth(&admin_token)
        .json(&definition)
        .send()
        .await?;
    assert_eq!(
        published.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        published.text().await?
    );

    let e1 = Uuid::now_v7();
    let started = http
        .post(format!("{api_base}/v0/executions"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "ha-recovery",
            "version": 1,
            "execution_id": e1,
            "job_id": e1,
            "input": {},
        }))
        .send()
        .await?;
    assert_eq!(
        started.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        started.text().await?
    );
    let row1 = wait_executor_row(&wf_pool, e1, "worker-1", Duration::from_secs(10)).await?;
    assert_eq!(row1.0, "PENDING");

    // 4. Start worker-2's consumers and reconcilers in-process.
    let worker2_workers = worker2.start_workers().await?;

    // Start E2 directly on worker-2's own executor (PENDING on worker-2).
    let e2 = Uuid::now_v7();
    let hold_def: WorkflowDefinition = serde_json::from_value(json!({
        "name": "ha-live-hold",
        "version": 1,
        "steps": [
            { "id": "hold", "kind": "wait", "timeout_secs": 120,
              "wait": { "type": "event", "topic": "never" } }
        ]
    }))?;
    worker2
        .workflows_engine()
        .start(InterpretInput {
            execution_id: e2.to_string(),
            workflow_execution_id: e2,
            definition: hold_def,
            resolved: Default::default(),
            correlation_id: e2,
            causation_id: e2,
            job_id: None,
            initiator_id: None,
            input: json!({}),
        })
        .await?;
    assert_eq!(
        wait_executor_row(&wf_pool, e2, "worker-2", Duration::from_secs(5))
            .await?
            .1,
        "worker-2"
    );

    // Past two full TTLs: neither live worker's PENDING workflow is stolen
    // or re-enqueued by the other's dead-executor sweep.
    tokio::time::sleep(Duration::from_millis(1_800)).await;
    let row1_live = workflow_row(&wf_pool, e1).await?.expect("E1 row");
    assert_eq!(
        (row1_live.0.as_str(), row1_live.1.as_str()),
        ("PENDING", "worker-1")
    );
    let row2_live = workflow_row(&wf_pool, e2).await?.expect("E2 row");
    assert_eq!(
        (row2_live.0.as_str(), row2_live.1.as_str()),
        ("PENDING", "worker-2")
    );

    // A duplicate process configured with worker-2's live id refuses to
    // boot before touching DBOS.
    let mut duplicate = worker_config(&infra, &api_base, &harness_base, "worker-2");
    duplicate.launcher.sandbox.service_token = service_token.clone();
    duplicate.github.iam.service_token = github_token.clone();
    let duplicate_err = match App::assemble(duplicate).await {
        Ok(_) => return Err("a duplicate live replica id must be refused".into()),
        Err(error) => error.to_string(),
    };
    assert!(
        duplicate_err.contains("held by another live process"),
        "unexpected duplicate refusal: {duplicate_err}"
    );

    // 5. SIGKILL worker-1. Before TTL expiry E1 is still untouched; after
    //    expiry worker-2 re-enqueues and claims E1 from its last checkpoint.
    worker1.kill().await?;
    worker1.wait().await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        workflow_row(&wf_pool, e1).await?.expect("E1 row").1,
        "worker-1",
        "a freshly killed worker's lease is not stolen before TTL expiry"
    );
    let recovered = wait_executor_row(&wf_pool, e1, "worker-2", Duration::from_secs(10)).await?;
    assert!(
        recovered.0 == "PENDING" || recovered.0 == "ENQUEUED",
        "{recovered:?}"
    );

    // Signal the recovered wait step: worker-2 runs the agent step once.
    let signaled = http
        .post(format!("{api_base}/v0/executions/{e1}/signals"))
        .bearer_auth(&admin_token)
        .json(&json!({ "topic": "go", "payload": { "ok": true } }))
        .send()
        .await?;
    assert_eq!(
        signaled.status(),
        reqwest::StatusCode::ACCEPTED,
        "{}",
        signaled.text().await?
    );

    let expected_run = aioverload_workflows::ids::step_execution_id(&e1.to_string(), "work");
    let terminal = match wait_run_terminal(
        &api_base,
        &admin_token,
        expected_run,
        Duration::from_secs(60),
    )
    .await
    {
        Ok(terminal) => terminal,
        Err(error) => {
            let logs = std::fs::read_to_string(log_dir.join("worker-1.log")).unwrap_or_default();
            let run_view = http
                .get(format!("{api_base}/v0/agents/{expected_run}"))
                .bearer_auth(&admin_token)
                .send()
                .await?
                .text()
                .await?;
            let exec_view = http
                .get(format!("{api_base}/v0/executions/{e1}"))
                .bearer_auth(&admin_token)
                .send()
                .await?
                .text()
                .await?;
            let steps_view = http
                .get(format!("{api_base}/v0/executions/{e1}/steps"))
                .bearer_auth(&admin_token)
                .send()
                .await?
                .text()
                .await?;
            let notes: Vec<(String, bool)> = sqlx::query_as(
                "SELECT topic, consumed FROM dbos.notifications WHERE destination_uuid = $1",
            )
            .bind(e1.to_string())
            .fetch_all(&wf_pool)
            .await
            .unwrap_or_default();
            let all_workflows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
                "SELECT workflow_uuid, name, status, executor_id FROM dbos.workflow_status ORDER BY created_at",
            )
            .fetch_all(&wf_pool)
            .await
            .unwrap_or_default();
            let leases: Vec<(String, String, bool)> = sqlx::query_as(
                "SELECT app_name, executor_id, lease_until > now() FROM dbos_executor_leases ORDER BY app_name, executor_id",
            )
            .fetch_all(&wf_pool)
            .await
            .unwrap_or_default();
            return Err(format!("{error}; run={run_view}; exec={exec_view}; steps={steps_view}; notes={notes:?}; workflows={all_workflows:?}; leases={leases:?}; worker-1 logs:\n{logs}").into());
        }
    };
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    if let Some(env_id) = terminal["env_id"].as_str() {
        infra.track_env(expected_run, env_id.parse()?);
    }
    let exec_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let view: Value = http
            .get(format!("{api_base}/v0/executions/{e1}"))
            .bearer_auth(&admin_token)
            .send()
            .await?
            .json()
            .await?;
        if view["status"] == "completed" {
            break;
        }
        if tokio::time::Instant::now() >= exec_deadline {
            return Err(format!("E1 did not complete after recovery: {view}").into());
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    let launcher_pool = sqlx::PgPool::connect(&infra.launcher_db_url).await?;
    let run_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runs WHERE workflow_execution_id = $1")
            .bind(e1)
            .fetch_one(&launcher_pool)
            .await?;
    assert_eq!(
        run_count, 1,
        "exactly one side-effecting run for the recovered workflow"
    );
    let engine_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM dbos.workflow_status WHERE workflow_uuid = $1")
            .bind(e1.to_string())
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(engine_rows, 1, "exactly one DBOS workflow row for E1");

    // 6. Restart worker-1 with the SAME stable id: it reclaims its executor
    //    identity after expiry, runs boot recovery, and duplicates nothing.
    let mut restarted = spawn_worker(&w1_config, &log_dir, "worker-1-restarted")?;
    if let Err(error) = wait_healthy(&format!("http://{w1_addr}"), Duration::from_secs(20)).await {
        let logs =
            std::fs::read_to_string(log_dir.join("worker-1-restarted.log")).unwrap_or_default();
        return Err(
            format!("restarted worker-1 did not become ready: {error}; logs: {logs}").into(),
        );
    }
    assert_eq!(live_executor_rows(&wf_pool, "worker-1").await?, 2);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let run_count_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM runs WHERE workflow_execution_id = $1")
            .bind(e1)
            .fetch_one(&launcher_pool)
            .await?;
    assert_eq!(
        run_count_after, 1,
        "restarting worker-1 duplicated no side effect"
    );
    assert_eq!(
        workflow_row(&wf_pool, e2).await?.expect("E2 row").1,
        "worker-2",
        "live worker-2 was never touched"
    );

    // Clean shutdown of the restarted child (SIGTERM/Ctrl-C equivalent:
    // kill_on_drop + explicit kill here after proving reclaim).
    restarted.kill().await?;
    restarted.wait().await?;
    worker2.shutdown(worker2_workers).await;
    w2_private_server.abort();
    harness.shutdown();
    api_server.abort();
    wf_pool.close().await;
    launcher_pool.close().await;
    infra.cleanup().await;
    Ok(())
}
