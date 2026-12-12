//! Real M1 launch through `aioverload-app`: `POST /v0/agents` →
//! `LaunchDefinedAgent` (DBOS) → launcher → IAM delegation → Docker sandbox
//! → real harness → scripted model (`write_file` + `exec` in the sandbox) →
//! assistant output → automatic environment teardown with zero residue.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::RolesConfig;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

#[tokio::test]
async fn colocated_launch_executes_emits_output_and_tears_down_environment() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let harness_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let app_base = format!("http://{}", listener.local_addr()?);
    let harness_base = format!("http://{}", harness_listener.local_addr()?);

    let mut config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        all_active(),
    );
    config.http.bind = listener.local_addr()?.to_string();
    config.launcher.harness_api.url = harness_base;
    infra.provision_service_identity(&mut config).await?;

    let app = App::assemble(config).await?;
    let launch = app
        .launch_defined_agent()
        .expect("the worker runs LaunchDefinedAgent");
    assert!(launch.is_executor());
    let server =
        tokio::spawn(async move { app.serve(listener, std::future::pending::<()>()).await });
    let harness = boot_harness(&mut infra, harness_listener, &app_base).await?;
    wait_healthy(&app_base, Duration::from_secs(10)).await?;

    let (admin_token, admin_id) = exchange_admin(&app_base).await?;
    grant_launch_scopes(&infra, admin_id).await?;
    grant_service_teardown_role(&infra).await?;
    let run_id = Uuid::now_v7();
    let request = json!({
        "harness": "ours",
        "profile": "story-implementer",
        "prompt": "Write m1.txt in the workspace, print it with exec, and report completion.",
        "run_id": run_id,
    });

    let created = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&admin_token)
        .json(&request)
        .send()
        .await?;
    assert_eq!(
        created.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        created.text().await.unwrap_or_default()
    );
    let run: Value = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&admin_token)
        .json(&request)
        .send()
        .await?
        .json()
        .await?;
    let env_id: Uuid = run["env_id"]
        .as_str()
        .expect("the running run records its environment")
        .parse()?;
    assert_eq!(run["id"].as_str(), Some(run_id.to_string().as_str()));
    assert_eq!(
        run["owner_id"].as_str(),
        Some(admin_id.to_string().as_str())
    );
    let env_names = infra.track_env(run_id, env_id);

    // Idempotent replay of the same HTTP launch: 200, same run, no second session.
    let replay = reqwest::Client::new()
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&admin_token)
        .json(&request)
        .send()
        .await?;
    assert_eq!(replay.status(), reqwest::StatusCode::OK);
    let replayed: Value = replay.json().await?;
    assert_eq!(replayed["id"], run["id"]);
    assert_eq!(replayed["env_id"], run["env_id"]);

    let terminal =
        wait_run_terminal(&app_base, &admin_token, run_id, Duration::from_secs(90)).await?;
    assert_eq!(
        terminal["status"], "succeeded",
        "the real harness turn must succeed: {terminal}"
    );

    let output = reqwest::Client::new()
        .get(format!("{app_base}/v0/agents/{run_id}/output"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(output.status(), reqwest::StatusCode::OK);
    let output_text = output.text().await?;
    assert!(
        output_text.contains(FINAL_ANSWER),
        "the run output carries the assistant's final answer: {output_text}"
    );

    // The launcher's finalize destroys the environment right after the
    // terminal transition: zero exact residue.
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    // The direct co-located HTTP path drives the launcher's own R3A journal
    // with the in-memory caller bearer (no DBOS workflow, so no bearer is
    // ever persisted); the split worker's DBOS process is proven in
    // `human_split_commands.rs`.
    let launcher_pool = sqlx::PgPool::connect(&infra.launcher_db_url).await?;
    let journal: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, status FROM run_commands WHERE run_id = $1")
            .bind(run_id)
            .fetch_all(&launcher_pool)
            .await?;
    assert_eq!(
        journal,
        vec![("create".to_string(), "completed".to_string())]
    );
    let wf_pool = sqlx::PgPool::connect(&infra.workflows_db_url).await?;
    let workflow_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM dbos.workflow_status WHERE workflow_uuid = $1")
            .bind(run_id.to_string())
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(workflow_count, 0);
    let run_count: i64 = sqlx::query_scalar("SELECT count(*) FROM runs WHERE id = $1")
        .bind(run_id)
        .fetch_one(&sqlx::PgPool::connect(&infra.launcher_db_url).await?)
        .await?;
    assert_eq!(run_count, 1);
    assert!(
        harness.model.calls() >= 3,
        "write_file + exec + final answer"
    );

    harness.shutdown();
    server.abort();
    infra.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn colocated_human_owns_environment_and_dbos_launch_arbitrates_replays() -> TestResult {
    use aioverload_launcher::launch::{CommandError, LaunchRequest, OpOutcome};

    let mut infra = TestInfra::boot().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let harness_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let app_base = format!("http://{}", listener.local_addr()?);
    let harness_base = format!("http://{}", harness_listener.local_addr()?);

    let mut config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        all_active(),
    );
    config.http.bind = listener.local_addr()?.to_string();
    config.launcher.harness_api.url = harness_base;
    infra.provision_service_identity(&mut config).await?;

    let app = App::assemble(config).await?;
    let launch = app
        .launch_defined_agent()
        .expect("the worker runs LaunchDefinedAgent");
    let server =
        tokio::spawn(async move { app.serve(listener, std::future::pending::<()>()).await });
    let harness = boot_harness(&mut infra, harness_listener, &app_base).await?;
    wait_healthy(&app_base, Duration::from_secs(10)).await?;

    let http = reqwest::Client::new();
    let (admin_token, admin_id) = exchange_admin(&app_base).await?;
    grant_launch_scopes(&infra, admin_id).await?;
    let (bob_token, bob_id) = create_human(&infra, &app_base, "bob").await?;
    let (mallory_token, _) = create_human(&infra, &app_base, "mallory").await?;
    let launcher_pool = sqlx::PgPool::connect(&infra.launcher_db_url).await?;

    // Co-located HTTP with a non-admin human: the caller's in-memory bearer
    // owns the delegation and the environment (never service-driven).
    let bob_run = Uuid::now_v7();
    let created = http
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&bob_token)
        .json(&json!({
            "harness": "ours",
            "profile": "story-implementer",
            "prompt": "slow-turn: bob owns his co-located environment",
            "run_id": bob_run,
        }))
        .send()
        .await?;
    assert_eq!(created.status(), reqwest::StatusCode::CREATED);
    let body: Value = created.json().await?;
    assert_eq!(body["owner_id"], bob_id.to_string());
    let env_id: Uuid = body["env_id"].as_str().expect("env id").parse()?;
    let env_names = infra.track_env(bob_run, env_id);
    let (owner_id, service_owned_env): (Uuid, bool) =
        sqlx::query_as("SELECT owner_id, service_owned_env FROM runs WHERE id = $1")
            .bind(bob_run)
            .fetch_one(&launcher_pool)
            .await?;
    assert_eq!(owner_id, bob_id);
    assert!(
        !service_owned_env,
        "co-located HTTP launch is caller-driven, not service-driven"
    );
    let container = infra
        .docker
        .inspect_container(&env_names.container, None)
        .await?;
    let labels = container.config.and_then(|c| c.labels).unwrap_or_default();
    assert_eq!(
        labels.get(aioverload_sandbox::isolation::LABEL_CREATOR),
        Some(&bob_id.to_string()),
        "the co-located caller owns the environment"
    );
    let outsider_stop = http
        .post(format!("{app_base}/v0/agents/{bob_run}/stop"))
        .bearer_auth(&mallory_token)
        .send()
        .await?;
    assert_eq!(outsider_stop.status(), reqwest::StatusCode::FORBIDDEN);
    let stopped = http
        .post(format!("{app_base}/v0/agents/{bob_run}/stop"))
        .bearer_auth(&bob_token)
        .send()
        .await?;
    assert_eq!(stopped.status(), reqwest::StatusCode::OK);
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    // ADR-0020 §4 org-admin teardown leg for background finalize of the
    // caller-owned DBOS runs below (bob's stop above needed no such role).
    grant_service_teardown_role(&infra).await?;

    // Direct LaunchDefinedAgent DBOS path: concurrent different inputs on one
    // run id yield exactly one Executed and five Conflicts.
    let request_for = |run_id: Uuid, prompt: &str| LaunchRequest {
        harness: "ours".into(),
        prompt: prompt.to_string(),
        profile: Some("story-implementer".into()),
        run_id: Some(run_id),
        workspace: None,
        deployment: None,
        job_id: None,
        workflow_execution_id: None,
        step_execution_id: None,
    };
    let race_conflict = Uuid::now_v7();
    let mut futures = Vec::new();
    for index in 0..6 {
        let launch = launch.clone();
        futures.push(tokio::spawn(async move {
            launch
                .launch(
                    admin_id,
                    Some(admin_id),
                    &request_for(race_conflict, &format!("slow-turn: dbos variant {index}")),
                )
                .await
        }));
    }
    let mut executed = 0;
    let mut conflicts = 0;
    let mut conflict_env = None;
    for future in futures {
        match future.await? {
            Ok(OpOutcome::Executed(run)) => {
                executed += 1;
                conflict_env = run.env_id;
            }
            Ok(OpOutcome::Replayed(_)) => panic!("a concurrent different input must not replay"),
            Err(CommandError::Conflict(_)) => conflicts += 1,
            Err(other) => panic!("unexpected launch error: {other}"),
        }
    }
    assert_eq!((executed, conflicts), (1, 5));
    let env_names = infra.track_env(race_conflict, conflict_env.expect("env id"));
    let stopped = http
        .post(format!("{app_base}/v0/agents/{race_conflict}/stop"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(stopped.status(), reqwest::StatusCode::OK);
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    // Concurrent identical inputs: one Executed, five Replayed; once the run
    // is terminal, a replay reads the CURRENT terminal record, and a changed
    // prompt still conflicts.
    let race_same = Uuid::now_v7();
    let same_request = request_for(race_same, "slow-turn: dbos identical");
    let mut futures = Vec::new();
    for _ in 0..6 {
        let launch = launch.clone();
        let request = same_request.clone();
        futures.push(tokio::spawn(async move {
            launch.launch(admin_id, Some(admin_id), &request).await
        }));
    }
    let mut executed = 0;
    let mut replayed = 0;
    let mut same_env = None;
    for future in futures {
        match future.await? {
            Ok(OpOutcome::Executed(run)) => {
                executed += 1;
                same_env = run.env_id;
            }
            Ok(OpOutcome::Replayed(_)) => replayed += 1,
            Err(other) => panic!("unexpected launch error: {other}"),
        }
    }
    assert_eq!((executed, replayed), (1, 5));
    let env_names = infra.track_env(race_same, same_env.expect("env id"));
    let stopped = http
        .post(format!("{app_base}/v0/agents/{race_same}/stop"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(stopped.status(), reqwest::StatusCode::OK);
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    let terminal =
        wait_run_terminal(&app_base, &admin_token, race_same, Duration::from_secs(20)).await?;
    assert_eq!(terminal["status"], "stopped");
    match launch.launch(admin_id, Some(admin_id), &same_request).await {
        Ok(OpOutcome::Replayed(run)) => {
            assert!(
                run.status.is_terminal(),
                "replay reads current status: {run:?}"
            );
        }
        other => panic!("expected a terminal replay, got {other:?}"),
    }
    let changed = request_for(race_same, "a different prompt after completion");
    assert!(matches!(
        launch.launch(admin_id, Some(admin_id), &changed).await,
        Err(CommandError::Conflict(_))
    ));

    harness.shutdown();
    server.abort();
    infra.cleanup().await;
    Ok(())
}
