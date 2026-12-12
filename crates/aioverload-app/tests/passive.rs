//! Passive store data protection (ADR-0038 §9, ADR-0039 M1 gate) on a
//! disposable seeded store: a non-terminal in-flight run, its live Docker
//! environment and an abandoned `PENDING` DBOS workflow. Booting the app
//! with the default (`passive`) modules must close nothing, sweep nothing,
//! recover nothing, subscribe nothing and permit no domain writes.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::{ModuleMode, ModulesConfig, RolesConfig};
use aioverload_sandbox::runtime::{DockerRuntime, RuntimeBackend, RuntimeSpec};
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

#[tokio::test]
async fn passive_boot_leaves_seeded_runs_envs_and_dbos_untouched_and_blocks_writes() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let mut seed_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        all_active(),
    );
    infra.provision_service_identity(&mut seed_config).await?;

    // Migrate every store and the DBOS system schema and bootstrap the
    // admin through a short-lived active owner, then shut it down
    // completely before the passive app boots.
    let seed_app = App::assemble(seed_config).await?;
    let seed_workers = seed_app.start_workers().await?;
    assert_eq!(seed_workers.active_groups(), 6);
    seed_app.shutdown(seed_workers).await;

    // Seed an abandoned PENDING DBOS row from a dead seeded executor.
    let pending_id = Uuid::now_v7();
    let wf_pool = sqlx::PgPool::connect(&infra.workflows_db_url).await?;
    sqlx::query(
        "INSERT INTO dbos.workflow_status \
         (workflow_uuid, status, name, executor_id, application_version, application_name, queue_name) \
         VALUES ($1, 'PENDING', 'interpret', 'seeded-dead-executor', '0.1.0', 'aioverload-workflows', '_dbos_internal_queue')",
    )
    .bind(pending_id.to_string())
    .execute(&wf_pool)
    .await?;

    // Seed a non-terminal seeded run and its real Docker environment.
    let inflight_run_id = Uuid::now_v7();
    let inflight_env_id = Uuid::now_v7();
    let launcher_pool = sqlx::PgPool::connect(&infra.launcher_db_url).await?;
    let launcher_store = aioverload_launcher::state::Store::new(launcher_pool);
    let admin_id: Uuid = sqlx::query_scalar("SELECT id FROM principals WHERE name = 'admin'")
        .fetch_one(&sqlx::PgPool::connect(&infra.iam_db_url).await?)
        .await?;
    let inflight_lease = launcher_store
        .create_run(
            inflight_run_id,
            admin_id,
            "ours",
            "ours",
            "seeded in-flight work",
            false,
            None,
            Some(admin_id),
            "seed",
            Duration::from_secs(30),
        )
        .await?;
    launcher_store
        .mark_spawned(&inflight_lease, Some(inflight_env_id), None)
        .await?;

    let runtime = DockerRuntime::connect(
        aioverload_sandbox::toolsets::ToolsetCatalog::builtins(),
        aioverload_sandbox::services::ServiceCatalog::builtins(),
    )
    .await?;
    let manifest = aioverload_sandbox::manifest::Manifest {
        name: format!("run-{inflight_run_id}"),
        owner: admin_id.to_string(),
        toolsets: vec!["shell".into()],
        toolset_env: Default::default(),
        services: Vec::new(),
        limits: Default::default(),
        network: Default::default(),
        bridge: None,
    };
    runtime
        .create_env(&RuntimeSpec::new(manifest, admin_id).with_env_id(inflight_env_id))
        .await?;
    let env_names = infra.track_env(inflight_run_id, inflight_env_id);

    // Boot the app in its default configuration: every module `passive`,
    // both roles enabled. Zero background effects may start.
    let mut passive_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        ModulesConfig::all(ModuleMode::Passive),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    passive_config.http.bind = listener.local_addr()?.to_string();
    passive_config.sandbox.gc.interval_secs = 1;
    passive_config.sandbox.gc.max_age_secs = 0;
    let app = App::assemble(passive_config).await?;
    assert!(app.launch_defined_agent().is_none());
    assert!(!app.workflows_engine().is_executor());
    let workers = app.start_workers().await?;
    assert_eq!(workers.active_groups(), 0);

    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.router()
                .expect("router")
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let (admin_token, _) = exchange_admin(&base).await?;
    let http = reqwest::Client::new();

    // Give any (forbidden) boot sweep or recovery a window to misbehave.
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let run_status: String = sqlx::query_scalar("SELECT status FROM runs WHERE id = $1")
        .bind(inflight_run_id)
        .fetch_one(&sqlx::PgPool::connect(&infra.launcher_db_url).await?)
        .await?;
    assert_eq!(
        run_status, "running",
        "passive boot must not close seeded runs"
    );

    let dbos_status: String =
        sqlx::query_scalar("SELECT status FROM dbos.workflow_status WHERE workflow_uuid = $1")
            .bind(pending_id.to_string())
            .fetch_one(&wf_pool)
            .await?;
    assert_eq!(
        dbos_status, "PENDING",
        "passive boot must not recover DBOS work"
    );

    let env_read = http
        .get(format!("{base}/v0/envs/{inflight_env_id}"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(env_read.status(), reqwest::StatusCode::OK);
    let run_read = http
        .get(format!("{base}/v0/agents/{inflight_run_id}"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(run_read.status(), reqwest::StatusCode::OK);
    assert_eq!(run_read.json::<Value>().await?["status"], "running");

    // No second audit subscriber: a foreign audit event on the bus is not persisted.
    let bus = aioverload_events::EventBus::connect(aioverload_events::BusOptions::new(
        infra.nats_url.clone(),
    ))
    .await?;
    let probe = aioverload_iam::AuditEvent::new(aioverload_iam::AuditKind::Allow, "external-probe")
        .with_action("seeded.probe")
        .with_resource("Probe::1");
    aioverload_iam::audit::AuditPublisher::new(bus, "external-probe")
        .publish(&probe)
        .await?;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let audit = http
        .get(format!("{base}/v0/audit?action=seeded.probe"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    let audit_body: Value = audit.json().await?;
    assert_eq!(
        audit_body["entries"].as_array().map(Vec::len).unwrap_or(0),
        0,
        "passive mode must not run a second audit subscriber"
    );

    // Every domain write route is unmounted in passive mode; reads stay live.
    let nil = Uuid::nil();
    for (method, path, body) in [
        (
            "POST",
            "/v0/agents".to_string(),
            json!({ "harness": "ours", "prompt": "x" }),
        ),
        (
            "POST",
            format!("/v0/agents/{inflight_run_id}/stop"),
            json!({}),
        ),
        (
            "POST",
            "/v0/envs".to_string(),
            json!({ "name": "x", "owner": "x", "toolsets": ["shell"] }),
        ),
        (
            "POST",
            format!("/v0/envs/{inflight_env_id}/exec"),
            json!({ "cmd": ["true"] }),
        ),
        ("DELETE", format!("/v0/envs/{inflight_env_id}"), json!(null)),
        (
            "POST",
            "/v0/items".to_string(),
            json!({ "type": "story", "title": "x" }),
        ),
        ("POST", "/v0/projects".to_string(), json!({ "name": "x" })),
        (
            "POST",
            "/v0/definitions".to_string(),
            json!({ "definition": {} }),
        ),
        (
            "POST",
            "/v0/executions".to_string(),
            json!({ "name": "x", "version": 1 }),
        ),
        ("POST", format!("/v0/executions/{nil}/cancel"), json!({})),
        (
            "POST",
            "/v0/principals".to_string(),
            json!({ "name": "x", "kind": "human" }),
        ),
        (
            "POST",
            "/v0/delegations".to_string(),
            json!({ "agent_name": "x", "scopes": [] }),
        ),
        ("POST", "/webhooks/github".to_string(), json!({})),
    ] {
        let response = http
            .request(method.parse()?, format!("{base}{path}"))
            .bearer_auth(&admin_token)
            .json(&body)
            .send()
            .await?;
        assert!(
            matches!(
                response.status(),
                reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED
            ),
            "{method} {path} must not be mounted in passive mode, got {}",
            response.status()
        );
    }

    for path in [
        "/v0/harnesses".to_string(),
        "/v0/projects".to_string(),
        "/v0/executions".to_string(),
        "/v0/definitions".to_string(),
        "/v0/principals".to_string(),
        "/v0/audit".to_string(),
    ] {
        let response = http
            .get(format!("{base}{path}"))
            .bearer_auth(&admin_token)
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK, "GET {path}");
    }

    // Explicit teardown of the seeded environment by the test owner, then zero residue.
    runtime.destroy_env(inflight_env_id).await?;
    assert_env_gone(&infra.docker, &env_names).await;
    server.abort();
    infra.cleanup().await;
    Ok(())
}
