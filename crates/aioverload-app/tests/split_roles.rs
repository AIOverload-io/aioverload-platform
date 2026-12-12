//! Split `app-api` + `app-worker` over real JetStream (ADR-0039 §4, M1 gate):
//! the API starts zero DBOS executors/consumers, hands run create/stop off
//! over the existing guarded, journaled JetStream command face, and the
//! worker executes the same `LaunchDefinedAgent` DBOS process exactly once.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::RolesConfig;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

#[tokio::test]
async fn split_api_hands_off_to_worker_over_jetstream_without_duplicate_runs() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let harness_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let app_base = format!("http://{}", api_listener.local_addr()?);
    let harness_base = format!("http://{}", harness_listener.local_addr()?);

    // 1. Boot the worker first (no HTTP face): DBOS LaunchDefinedAgent + Flow
    //    executor + shared NATS consumers + boot reconciler.
    let mut worker_config = infra.app_config(
        RolesConfig {
            api: false,
            worker: true,
        },
        all_active(),
    );
    worker_config.launcher.iam.url = app_base.clone();
    worker_config.launcher.sandbox.url = app_base.clone();
    worker_config.launcher.harness_api.url = harness_base.clone();
    worker_config.workflows.guard.iam_url = app_base.clone();
    worker_config.workflows.launcher.url = app_base.clone();
    worker_config.workitems.guard.iam_url = app_base.clone();
    worker_config.workitems.workflows.url = app_base.clone();
    worker_config.sandbox.guard.iam_url = app_base.clone();
    worker_config.github.guard.iam_url = app_base.clone();
    infra.provision_service_identity(&mut worker_config).await?;

    // 2. Boot the API second: active synchronous local writes + read-only
    //    DBOS client + JetStream handoff for worker-requiring effects.
    let mut api_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: false,
        },
        all_active(),
    );
    api_config.http.bind = api_listener.local_addr()?.to_string();
    api_config.launcher.harness_api.url = harness_base.clone();
    // Both split processes act under the same app service identity.
    api_config.launcher.sandbox.service_token =
        worker_config.launcher.sandbox.service_token.clone();
    api_config.github.iam.service_token = worker_config.github.iam.service_token.clone();
    // app-worker migrates the DBOS system schema on boot; app-api's
    // read-only `dbos::Client` never migrates and requires it to exist.
    let worker_app = App::assemble(worker_config).await?;
    assert!(worker_app.launch_defined_agent().is_some());
    assert!(worker_app.workflows_engine().is_executor());

    let api_app = App::assemble(api_config).await?;
    assert!(
        api_app.launch_defined_agent().is_none(),
        "app-api must never register or launch a DBOS executor"
    );
    assert!(!api_app.workflows_engine().is_executor());
    let api_workers = api_app.start_workers().await?;
    assert_eq!(
        api_workers.active_groups(),
        0,
        "app-api starts zero consumers/reconcilers/GC"
    );
    let api_server = tokio::spawn(async move {
        let router = api_app.router().expect("api router");
        let _ = axum::serve(
            api_listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    let worker_workers = worker_app.start_workers().await?;
    assert!(worker_workers.active_groups() >= 4);

    let harness = boot_harness(&mut infra, harness_listener, &app_base).await?;
    wait_healthy(&app_base, Duration::from_secs(10)).await?;
    let (admin_token, _) = exchange_admin(&app_base).await?;

    let run_id = Uuid::now_v7();
    let request = json!({
        "harness": "ours",
        "profile": "story-implementer",
        "prompt": "Write m1.txt, read it back with exec, and report completion.",
        "run_id": run_id,
    });

    // First HTTP create on app-api → JetStream PublishAck + worker command
    // handler → LaunchDefinedAgent DBOS workflow → 201 Created.
    let first = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&admin_token)
        .json(&request)
        .send()
        .await?;
    assert_eq!(
        first.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        first.text().await.unwrap_or_default()
    );
    let first_body: Value = reqwest::Client::new()
        .get(format!("{app_base}/v0/agents/{run_id}"))
        .bearer_auth(&admin_token)
        .send()
        .await?
        .json()
        .await?;
    let env_id: Uuid = first_body["env_id"].as_str().expect("env id").parse()?;
    let env_names = infra.track_env(run_id, env_id);

    // Replayed HTTP create → journaled JetStream command replay → 200 OK,
    // same run, no second environment or workflow.
    let replay = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&admin_token)
        .json(&request)
        .send()
        .await?;
    let replay_status = replay.status();
    let replay_text = replay.text().await?;
    assert_eq!(replay_status, reqwest::StatusCode::OK, "{replay_text}");
    let replay_body: Value = serde_json::from_str(&replay_text)?;
    assert_eq!(replay_body["env_id"], first_body["env_id"]);

    // Reusing the run id with a different prompt is an honest 409 conflict.
    let conflict = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "harness": "ours",
            "profile": "story-implementer",
            "prompt": "A different prompt on the same run id",
            "run_id": run_id,
        }))
        .send()
        .await?;
    assert_eq!(conflict.status(), reqwest::StatusCode::CONFLICT);

    // An active stop from app-api hands off over JetStream with the human
    // caller's delegated identity, stops the turn, and tears down the env.
    let stop_run_id = Uuid::now_v7();
    let stop_create = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "harness": "ours",
            "profile": "story-implementer",
            "prompt": "slow-turn: write m1.txt, then read it back",
            "run_id": stop_run_id,
        }))
        .send()
        .await?;
    assert_eq!(stop_create.status(), reqwest::StatusCode::CREATED);
    let stop_body: Value = stop_create.json().await?;
    let stop_env_id: Uuid = stop_body["env_id"].as_str().expect("env id").parse()?;
    let stop_env_names = infra.track_env(stop_run_id, stop_env_id);
    let stopped = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents/{stop_run_id}/stop"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    let stopped_status = stopped.status();
    let stopped_text = stopped.text().await?;
    assert_eq!(stopped_status, reqwest::StatusCode::OK, "{stopped_text}");
    assert_eq!(
        serde_json::from_str::<Value>(&stopped_text)?["status"],
        "stopped"
    );
    let stop_replay = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents/{stop_run_id}/stop"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(stop_replay.status(), reqwest::StatusCode::OK);
    wait_env_gone(&infra.docker, &stop_env_names, Duration::from_secs(20)).await;

    // Definition publish is a synchronous local store write on app-api;
    // execution start hands off over JetStream to the worker's Flow executor
    // (and reads back through app-api's read-only DBOS client).
    let definition = json!({
        "definition": {
            "name": "split-smoke",
            "version": 1,
            "steps": [
                { "id": "wait-go", "kind": "wait", "wait": { "type": "event", "topic": "go" } }
            ]
        }
    });
    let published = reqwest::Client::new()
        .post(format!("{app_base}/v0/definitions"))
        .bearer_auth(&admin_token)
        .json(&definition)
        .send()
        .await?;
    assert_eq!(
        published.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        published.text().await.unwrap_or_default()
    );
    let execution_id = Uuid::now_v7();
    let started = reqwest::Client::new()
        .post(format!("{app_base}/v0/executions"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "split-smoke",
            "version": 1,
            "execution_id": execution_id,
            "input": {},
        }))
        .send()
        .await?;
    assert_eq!(started.status(), reqwest::StatusCode::CREATED);
    let read = reqwest::Client::new()
        .get(format!("{app_base}/v0/executions/{execution_id}"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(read.status(), reqwest::StatusCode::OK);
    assert_eq!(read.json::<Value>().await?["status"], "running");

    let terminal =
        wait_run_terminal(&app_base, &admin_token, run_id, Duration::from_secs(90)).await?;
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    let output = reqwest::Client::new()
        .get(format!("{app_base}/v0/agents/{run_id}/output"))
        .bearer_auth(&admin_token)
        .send()
        .await?
        .text()
        .await?;
    assert!(output.contains(FINAL_ANSWER), "{output}");
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    let wf_pool = sqlx::PgPool::connect(&infra.workflows_db_url).await?;
    let launch_workflows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dbos.workflow_status WHERE workflow_uuid = $1 AND name = 'launch_defined_agent'",
    )
    .bind(run_id.to_string())
    .fetch_one(&wf_pool)
    .await?;
    assert_eq!(
        launch_workflows, 1,
        "exactly one LaunchDefinedAgent execution"
    );

    // Guard-first across the split: a non-owner human is denied on both read and stop.
    let iam_pool = aioverload_iam_server::db::connect(&infra.iam_db_url).await?;
    let iam_store = aioverload_iam_server::db::Store::new(iam_pool);
    let hash = aioverload_iam::apikey::KeyHasher::new().hash("split-outsider-password")?;
    let outsider_id = Uuid::now_v7();
    iam_store
        .create_principal(outsider_id, "human", "outsider", false, Some(&hash), None)
        .await?;
    let outsider_exchange = reqwest::Client::new()
        .post(format!("{app_base}/v0/tokens/exchange"))
        .json(&json!({ "username": "outsider", "password": "split-outsider-password" }))
        .send()
        .await?;
    let outsider_token = outsider_exchange.json::<Value>().await?["token"]
        .as_str()
        .expect("outsider token")
        .to_string();
    let denied_read = reqwest::Client::new()
        .get(format!("{app_base}/v0/agents/{run_id}"))
        .bearer_auth(&outsider_token)
        .send()
        .await?;
    assert_eq!(denied_read.status(), reqwest::StatusCode::FORBIDDEN);
    let denied_stop = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents/{run_id}/stop"))
        .bearer_auth(&outsider_token)
        .json(&json!({}))
        .send()
        .await?;
    assert_eq!(denied_stop.status(), reqwest::StatusCode::FORBIDDEN);

    harness.shutdown();
    worker_app.shutdown(worker_workers).await;
    api_server.abort();
    infra.cleanup().await;
    Ok(())
}
