//! Split `app-api` + `app-worker` human caller identity, role propagation,
//! two-wait identical signals and concurrent `LaunchDefinedAgent`
//! arbitration over real JetStream, DBOS, Postgres and Docker.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::RolesConfig;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

#[tokio::test]
async fn split_human_commands_keep_caller_identity_roles_and_journal_arbitration() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let harness_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let app_base = format!("http://{}", api_listener.local_addr()?);
    let harness_base = format!("http://{}", harness_listener.local_addr()?);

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
    let service_id = infra.provision_service_identity(&mut worker_config).await?;

    let mut api_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: false,
        },
        all_active(),
    );
    api_config.http.bind = api_listener.local_addr()?.to_string();
    api_config.launcher.harness_api.url = harness_base.clone();
    api_config.launcher.sandbox.service_token =
        worker_config.launcher.sandbox.service_token.clone();
    api_config.github.iam.service_token = worker_config.github.iam.service_token.clone();

    let worker_app = App::assemble(worker_config).await?;
    let api_app = App::assemble(api_config).await?;
    let api_server = tokio::spawn(async move {
        let router = api_app.router().expect("api router");
        let _ = axum::serve(
            api_listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let worker_workers = worker_app.start_workers().await?;
    let harness = boot_harness(&mut infra, harness_listener, &app_base).await?;
    wait_healthy(&app_base, Duration::from_secs(10)).await?;

    let http = reqwest::Client::new();
    let (admin_token, admin_id) = exchange_admin(&app_base).await?;
    let (alice_token, alice_id) = create_human(&infra, &app_base, "alice").await?;
    let (mallory_token, _) = create_human(&infra, &app_base, "mallory").await?;
    let launcher_pool = sqlx::PgPool::connect(&infra.launcher_db_url).await?;
    let wf_pool = sqlx::PgPool::connect(&infra.workflows_db_url).await?;

    // 1. A non-admin human creates and stops their own run in split mode:
    //    the verified human is the run owner (never app-service), while the
    //    service credential owns the pipeline environment explicitly.
    let alice_run = Uuid::now_v7();
    let created = http
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "harness": "ours",
            "profile": "story-implementer",
            "prompt": "slow-turn: alice owns this run",
            "run_id": alice_run,
        }))
        .send()
        .await?;
    assert_eq!(
        created.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        created.text().await.unwrap_or_default()
    );
    let body: Value = created.json().await?;
    assert_eq!(body["owner_id"], alice_id.to_string());
    let env_id: Uuid = body["env_id"].as_str().expect("env id").parse()?;
    let env_names = infra.track_env(alice_run, env_id);
    let (owner_id, service_owned_env): (Uuid, bool) =
        sqlx::query_as("SELECT owner_id, service_owned_env FROM runs WHERE id = $1")
            .bind(alice_run)
            .fetch_one(&launcher_pool)
            .await?;
    assert_eq!(owner_id, alice_id, "split run owner is the human");
    assert!(
        service_owned_env,
        "split pipeline environment is service-attributed"
    );
    let container = infra
        .docker
        .inspect_container(&env_names.container, None)
        .await?;
    let labels = container.config.and_then(|c| c.labels).unwrap_or_default();
    assert_eq!(
        labels.get(aioverload_sandbox::isolation::LABEL_CREATOR),
        Some(&service_id.to_string()),
        "the service credential created the split environment"
    );
    assert_eq!(
        labels.get(aioverload_sandbox::isolation::LABEL_OWNER),
        Some(&alice_id.to_string()),
        "the environment's display owner is still the human run owner"
    );

    let outsider_stop = http
        .post(format!("{app_base}/v0/agents/{alice_run}/stop"))
        .bearer_auth(&mallory_token)
        .send()
        .await?;
    assert_eq!(outsider_stop.status(), reqwest::StatusCode::FORBIDDEN);

    let stopped = http
        .post(format!("{app_base}/v0/agents/{alice_run}/stop"))
        .bearer_auth(&alice_token)
        .send()
        .await?;
    let stop_status = stopped.status();
    let stop_body: Value = stopped.json().await?;
    assert_eq!(stop_status, reqwest::StatusCode::OK, "{stop_body}");
    assert_eq!(stop_body["status"], "stopped");
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    // 2. An org-admin stops another human's run in split mode: roles are
    //    loaded fresh from IAM at decision time through HumanRoleSource
    //    (never carried in the command proof) and reach Cedar.
    let admin_stopped_run = Uuid::now_v7();
    let created = http
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "harness": "ours",
            "profile": "story-implementer",
            "prompt": "slow-turn: admin will stop this",
            "run_id": admin_stopped_run,
        }))
        .send()
        .await?;
    assert_eq!(created.status(), reqwest::StatusCode::CREATED);
    let body: Value = created.json().await?;
    let env_id: Uuid = body["env_id"].as_str().expect("env id").parse()?;
    let env_names = infra.track_env(admin_stopped_run, env_id);
    let admin_stop = http
        .post(format!("{app_base}/v0/agents/{admin_stopped_run}/stop"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    let admin_stop_status = admin_stop.status();
    let admin_stop_body: Value = admin_stop.json().await?;
    assert_eq!(
        admin_stop_status,
        reqwest::StatusCode::OK,
        "org-admin stop over JetStream: {admin_stop_body}"
    );
    assert_eq!(admin_stop_body["owner_id"], alice_id.to_string());
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    // 3. Concurrent same-run/different-input launches: exactly one 201,
    //    every other caller gets 409, and one workflow + one run exist.
    let race_conflict = Uuid::now_v7();
    let mut futures = Vec::new();
    for index in 0..6 {
        let http = http.clone();
        let base = app_base.clone();
        let token = alice_token.clone();
        futures.push(tokio::spawn(async move {
            http.post(format!("{base}/v0/agents"))
                .bearer_auth(token)
                .json(&json!({
                    "harness": "ours",
                    "profile": "story-implementer",
                    "prompt": format!("slow-turn: conflicting prompt {index}"),
                    "run_id": race_conflict,
                }))
                .send()
                .await
                .expect("HTTP response")
                .status()
        }));
    }
    let mut statuses = Vec::new();
    for future in futures {
        statuses.push(future.await?);
    }
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == reqwest::StatusCode::CREATED)
            .count(),
        1,
        "exactly one creator wins: {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == reqwest::StatusCode::CONFLICT)
            .count(),
        5,
        "different inputs on the same run id conflict: {statuses:?}"
    );
    let raced: Value = http
        .get(format!("{app_base}/v0/agents/{race_conflict}"))
        .bearer_auth(&alice_token)
        .send()
        .await?
        .json()
        .await?;
    let env_id: Uuid = raced["env_id"].as_str().expect("env id").parse()?;
    let env_names = infra.track_env(race_conflict, env_id);
    let workflow_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM dbos.workflow_status WHERE workflow_uuid = $1 AND name = 'launch_defined_agent'",
    )
    .bind(race_conflict.to_string())
    .fetch_one(&wf_pool)
    .await?;
    assert_eq!(workflow_count, 1);
    let stopped = http
        .post(format!("{app_base}/v0/agents/{race_conflict}/stop"))
        .bearer_auth(&alice_token)
        .send()
        .await?;
    assert_eq!(stopped.status(), reqwest::StatusCode::OK);
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    // 4. Concurrent identical launches: one 201 + five 200, and a terminal
    //    replay returns 200 with the current (terminal) run record.
    let race_same = Uuid::now_v7();
    let same_request = json!({
        "harness": "ours",
        "profile": "story-implementer",
        "prompt": "slow-turn: identical concurrent launch",
        "run_id": race_same,
    });
    let mut futures = Vec::new();
    for _ in 0..6 {
        let http = http.clone();
        let base = app_base.clone();
        let token = alice_token.clone();
        let request = same_request.clone();
        futures.push(tokio::spawn(async move {
            let response = http
                .post(format!("{base}/v0/agents"))
                .bearer_auth(token)
                .json(&request)
                .send()
                .await
                .expect("HTTP response");
            let status = response.status();
            let body: Value = response.json().await.expect("run body");
            (status, body)
        }));
    }
    let mut statuses = Vec::new();
    let mut env_id = None;
    for future in futures {
        let (status, body) = future.await?;
        statuses.push(status);
        assert_eq!(body["owner_id"], alice_id.to_string());
        env_id = body["env_id"]
            .as_str()
            .and_then(|raw| Uuid::parse_str(raw).ok())
            .or(env_id);
    }
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == reqwest::StatusCode::CREATED)
            .count(),
        1,
        "one 201 among identical concurrent launches: {statuses:?}"
    );
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == reqwest::StatusCode::OK)
            .count(),
        5,
        "five 200 replays among identical concurrent launches: {statuses:?}"
    );
    let env_names = infra.track_env(race_same, env_id.expect("env id"));
    let stopped = http
        .post(format!("{app_base}/v0/agents/{race_same}/stop"))
        .bearer_auth(&alice_token)
        .send()
        .await?;
    assert_eq!(stopped.status(), reqwest::StatusCode::OK);
    wait_env_gone(&infra.docker, &env_names, Duration::from_secs(20)).await;

    let terminal_replay = http
        .post(format!("{app_base}/v0/agents"))
        .bearer_auth(&alice_token)
        .json(&same_request)
        .send()
        .await?;
    assert_eq!(terminal_replay.status(), reqwest::StatusCode::OK);
    let terminal_body: Value = terminal_replay.json().await?;
    assert_eq!(
        terminal_body["status"], "stopped",
        "a terminal replay reads the current run record, never a stale snapshot"
    );

    // 5. Non-admin start + S1 two wait steps signalled with the identical
    //    event + non-admin cancel; wrong person denied on both.
    let published = http
        .post(format!("{app_base}/v0/definitions"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "definition": {
                "name": "split-two-waits",
                "version": 1,
                "steps": [
                    { "id": "wait-1", "kind": "wait", "wait": { "type": "event", "topic": "go" } },
                    { "id": "wait-2", "kind": "wait", "wait": { "type": "event", "topic": "go" } }
                ]
            }
        }))
        .send()
        .await?;
    assert_eq!(published.status(), reqwest::StatusCode::CREATED);

    let two_waits = Uuid::now_v7();
    let started = http
        .post(format!("{app_base}/v0/executions"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "name": "split-two-waits",
            "version": 1,
            "execution_id": two_waits,
            "input": {},
        }))
        .send()
        .await?;
    let started_status = started.status();
    let started_body = started.text().await.unwrap_or_default();
    assert_eq!(
        started_status,
        reqwest::StatusCode::CREATED,
        "{started_body}"
    );
    let execution_owner: Uuid =
        sqlx::query_scalar("SELECT owner_id FROM executions WHERE execution_id = $1")
            .bind(two_waits.to_string())
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(
        execution_owner, alice_id,
        "split execution owner is the human"
    );

    let outsider_signal = http
        .post(format!("{app_base}/v0/executions/{two_waits}/signals"))
        .bearer_auth(&mallory_token)
        .json(&json!({ "topic": "go", "payload": { "round": 1 } }))
        .send()
        .await?;
    assert_eq!(outsider_signal.status(), reqwest::StatusCode::FORBIDDEN);

    let identical_signal = json!({ "topic": "go", "payload": { "round": 1 } });
    let first_signal = http
        .post(format!("{app_base}/v0/executions/{two_waits}/signals"))
        .bearer_auth(&alice_token)
        .json(&identical_signal)
        .send()
        .await?;
    assert_eq!(first_signal.status(), reqwest::StatusCode::ACCEPTED);

    // Wait until wait-1's DBOS recv checkpoint lands before signalling wait-2.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let steps: Value = http
            .get(format!("{app_base}/v0/executions/{two_waits}/steps"))
            .bearer_auth(&alice_token)
            .send()
            .await?
            .json()
            .await?;
        let completed = steps["steps"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter(|item| item["completed_at"].is_string())
                    .count()
            })
            .unwrap_or(0);
        if completed >= 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "wait-1 never consumed the first signal: {steps}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let second_signal = http
        .post(format!("{app_base}/v0/executions/{two_waits}/signals"))
        .bearer_auth(&alice_token)
        .json(&identical_signal)
        .send()
        .await?;
    assert_eq!(second_signal.status(), reqwest::StatusCode::ACCEPTED);
    wait_execution_status(
        &app_base,
        &alice_token,
        two_waits,
        "completed",
        Duration::from_secs(20),
    )
    .await?;

    let to_cancel = Uuid::now_v7();
    let started = http
        .post(format!("{app_base}/v0/executions"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "name": "split-two-waits",
            "version": 1,
            "execution_id": to_cancel,
            "input": {},
        }))
        .send()
        .await?;
    assert_eq!(started.status(), reqwest::StatusCode::CREATED);
    let outsider_cancel = http
        .post(format!("{app_base}/v0/executions/{to_cancel}/cancel"))
        .bearer_auth(&mallory_token)
        .send()
        .await?;
    assert_eq!(outsider_cancel.status(), reqwest::StatusCode::FORBIDDEN);
    let cancelled = http
        .post(format!("{app_base}/v0/executions/{to_cancel}/cancel"))
        .bearer_auth(&alice_token)
        .send()
        .await?;
    assert_eq!(cancelled.status(), reqwest::StatusCode::ACCEPTED);
    wait_execution_status(
        &app_base,
        &alice_token,
        to_cancel,
        "cancelled",
        Duration::from_secs(20),
    )
    .await?;

    // 6. Assigned human approval + org-admin assignee + wrong-person denial.
    let published = http
        .post(format!("{app_base}/v0/definitions"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "definition": {
                "name": "split-approvals",
                "version": 1,
                "steps": [
                    { "id": "gate-alice", "kind": "approval", "timeout_secs": 60,
                      "approval": { "approver": alice_id, "prompt": "Alice gate" } },
                    { "id": "gate-admin", "kind": "approval", "timeout_secs": 60,
                      "approval": { "approver": admin_id, "prompt": "Admin gate" } }
                ]
            }
        }))
        .send()
        .await?;
    assert_eq!(published.status(), reqwest::StatusCode::CREATED);
    let approvals_exec = Uuid::now_v7();
    let started = http
        .post(format!("{app_base}/v0/executions"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "name": "split-approvals",
            "version": 1,
            "execution_id": approvals_exec,
            "input": {},
        }))
        .send()
        .await?;
    assert_eq!(started.status(), reqwest::StatusCode::CREATED);

    for (step_id, decider_token, decider_id) in [
        ("gate-alice", &alice_token, alice_id),
        ("gate-admin", &admin_token, admin_id),
    ] {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let pending: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM approval_tasks WHERE execution_id = $1 AND step_id = $2 AND status = 'pending'",
            )
            .bind(approvals_exec.to_string())
            .bind(step_id)
            .fetch_one(&wf_pool)
            .await?;
            if pending == 1 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{step_id} never became pending"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let denied = http
            .post(format!(
                "{app_base}/v0/executions/{approvals_exec}/approvals/decide"
            ))
            .bearer_auth(&mallory_token)
            .json(&json!({ "step_id": step_id, "approved": true }))
            .send()
            .await?;
        assert_eq!(
            denied.status(),
            reqwest::StatusCode::FORBIDDEN,
            "{step_id} refuses a principal assigned to no gate of the execution"
        );
        if step_id == "gate-admin" {
            // Alice approves gate-alice on this execution, so she passes the
            // execution-level owner set; the atomic per-step SQL check still
            // refuses her on gate-admin with 409.
            let wrong_step = http
                .post(format!(
                    "{app_base}/v0/executions/{approvals_exec}/approvals/decide"
                ))
                .bearer_auth(&alice_token)
                .json(&json!({ "step_id": step_id, "approved": true }))
                .send()
                .await?;
            assert_eq!(wrong_step.status(), reqwest::StatusCode::CONFLICT);
        }
        let decided = http
            .post(format!(
                "{app_base}/v0/executions/{approvals_exec}/approvals/decide"
            ))
            .bearer_auth(decider_token)
            .json(&json!({ "step_id": step_id, "approved": true, "comment": "ship" }))
            .send()
            .await?;
        let status = decided.status();
        let body: Value = decided.json().await?;
        assert_eq!(status, reqwest::StatusCode::OK, "{step_id}: {body}");
        assert_eq!(body["decided_by"], decider_id.to_string());
    }
    wait_execution_status(
        &app_base,
        &alice_token,
        approvals_exec,
        "completed",
        Duration::from_secs(20),
    )
    .await?;

    harness.shutdown();
    worker_app.shutdown(worker_workers).await;
    api_server.abort();
    infra.cleanup().await;
    Ok(())
}
