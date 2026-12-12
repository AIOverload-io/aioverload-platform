//! Composition, public composite contracts, Portal assets, guard-first
//! routing and role gating through the real `aioverload-app` router.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::{ModuleMode, ModulesConfig, RolesConfig};
use aioverload_sandbox::runtime::{RuntimeBackend, RuntimeSpec};
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

#[tokio::test]
async fn composition_serves_public_composites_portal_and_guarded_routes() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    // Seed the migrated stores and the day-one admin through an active IAM
    // bootstrap first (passive mode intentionally never bootstraps an admin).
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let mut config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        ModulesConfig::all(ModuleMode::Passive),
    );
    config.http.bind = listener.local_addr()?.to_string();
    infra.provision_service_identity(&mut config).await?;
    aioverload_iam_server::bootstrap::IamModule::assemble(config.iam.clone(), Vec::new(), true)
        .await?;
    let workitems_pool = aioverload_workitems::store::connect(&infra.workitems_db_url).await?;
    aioverload_workitems::store::migrate(&workitems_pool).await?;
    let app = App::assemble(config).await?;
    assert!(app.launch_defined_agent().is_none());
    assert!(!app.workflows_engine().is_executor());
    let workers = app.start_workers().await?;
    assert_eq!(
        workers.active_groups(),
        0,
        "passive mode starts zero workers"
    );

    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.router()
                .expect("router")
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let http = reqwest::Client::new();

    let health = http.get(format!("{base}/healthz")).send().await?;
    assert_eq!(health.status(), reqwest::StatusCode::OK);
    assert_eq!(health.json::<Value>().await?["status"], "ok");

    let composite = http.get(format!("{base}/openapi.json")).send().await?;
    assert_eq!(composite.status(), reqwest::StatusCode::OK);
    let doc: Value = composite.json().await?;
    assert_eq!(doc["info"]["title"], "AiOverload Control Plane");
    assert!(doc["paths"]["/v0/agents"].is_object());
    assert!(doc["paths"]["/v0/envs"].is_object());
    assert!(doc["paths"]["/webhooks/github"].is_object());

    for module in [
        "iam",
        "launcher",
        "workflows",
        "workitems",
        "sandbox",
        "connectors",
    ] {
        let response = http
            .get(format!("{base}/v0/openapi/{module}"))
            .send()
            .await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK, "{module}");
        let module_doc: Value = response.json().await?;
        assert!(module_doc["paths"].is_object(), "{module}");
    }
    let missing = http
        .get(format!("{base}/v0/openapi/not-a-module"))
        .send()
        .await?;
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);

    for (path, content_type) in [
        ("/", "text/html"),
        ("/assets/styles.css", "text/css"),
        ("/assets/api.js", "text/javascript"),
        ("/assets/app.js", "text/javascript"),
    ] {
        let response = http.get(format!("{base}{path}")).send().await?;
        assert_eq!(response.status(), reqwest::StatusCode::OK, "{path}");
        assert!(
            response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .contains(content_type),
            "{path}"
        );
        assert!(
            response.headers().contains_key("content-security-policy"),
            "{path} keeps the portal CSP"
        );
    }

    // Guard-first: every hosted domain route still requires a verified token.
    for (method, path) in [
        ("GET", "/v0/agents/00000000-0000-7000-8000-000000000000"),
        ("GET", "/v0/harnesses"),
        ("GET", "/v0/envs"),
        ("GET", "/v0/toolsets"),
        ("GET", "/v0/definitions"),
        ("GET", "/v0/executions"),
        ("GET", "/v0/projects"),
        ("GET", "/v0/items/00000000-0000-7000-8000-000000000000"),
        ("GET", "/v0/principals"),
        ("GET", "/v0/audit"),
    ] {
        let response = http
            .request(method.parse()?, format!("{base}{path}"))
            .send()
            .await?;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "{method} {path} must require a token"
        );
    }

    // M1 exposes no fake registry surfaces.
    for path in ["/v0/agent-definitions", "/v0/tools"] {
        let response = http.get(format!("{base}{path}")).send().await?;
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND, "{path}");
    }

    // Public token exchange still works in passive mode; writes are not mounted.
    let (token, _) = exchange_admin(&base).await?;
    let write = http
        .post(format!("{base}/v0/projects"))
        .bearer_auth(&token)
        .json(&json!({ "name": "denied-in-passive" }))
        .send()
        .await?;
    assert_eq!(write.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
    let project_count: i64 = sqlx::query_scalar("SELECT count(*) FROM projects")
        .fetch_one(&sqlx::PgPool::connect(&infra.workitems_db_url).await?)
        .await?;
    assert_eq!(project_count, 0, "no domain write landed in passive mode");

    server.abort();
    infra.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn active_roles_gate_dbos_executors_and_workers() -> TestResult {
    let mut infra = TestInfra::boot().await?;

    // Co-located api + worker: both DBOS executors launch and all six worker groups arm.
    let mut base_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        all_active(),
    );
    infra.provision_service_identity(&mut base_config).await?;
    let co_app = App::assemble(base_config.clone()).await?;
    let launch = co_app
        .launch_defined_agent()
        .expect("co-located worker registers LaunchDefinedAgent");
    assert!(launch.is_executor());
    assert!(co_app.workflows_engine().is_executor());
    let co_workers = co_app.start_workers().await?;
    assert_eq!(co_workers.active_groups(), 6);
    co_app.shutdown(co_workers).await;

    // Split api-only on the same disposable stores: no DBOS executor, no workers,
    // even with every module active.
    let mut api_config = base_config;
    api_config.roles = RolesConfig {
        api: true,
        worker: false,
    };
    let api_app = App::assemble(api_config).await?;
    assert!(api_app.launch_defined_agent().is_none());
    assert!(!api_app.workflows_engine().is_executor());
    let api_workers = api_app.start_workers().await?;
    assert_eq!(api_workers.active_groups(), 0);
    api_app.shutdown(api_workers).await;

    infra.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn docker_runtime_backend_creates_execs_and_destroys_with_zero_residue() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let mut config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        all_active(),
    );
    config.http.bind = listener.local_addr()?.to_string();
    infra.provision_service_identity(&mut config).await?;
    let app = App::assemble(config).await?;
    let workers = app.start_workers().await?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.router()
                .expect("router")
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    let (token, creator) = exchange_admin(&base).await?;

    let manifest = aioverload_sandbox::manifest::Manifest {
        name: "app-runtime-itest".into(),
        owner: creator.to_string(),
        toolsets: vec!["shell".into()],
        toolset_env: Default::default(),
        services: Vec::new(),
        limits: Default::default(),
        network: Default::default(),
        bridge: None,
    };
    let env_id = Uuid::now_v7();
    let spec = RuntimeSpec::new(manifest, creator).with_env_id(env_id);
    spec.validate()?;

    // Drive the app's guarded HTTP face (which routes reads through RuntimeBackend).
    let created = reqwest::Client::new()
        .post(format!("{base}/v0/envs?env_id={env_id}"))
        .bearer_auth(&token)
        .json(&spec.manifest)
        .send()
        .await?;
    assert_eq!(created.status(), reqwest::StatusCode::CREATED);

    // Read through the app's RuntimeBackend-wired router.
    let listed = reqwest::Client::new()
        .get(format!("{base}/v0/envs"))
        .bearer_auth(&token)
        .send()
        .await?;
    assert_eq!(listed.status(), reqwest::StatusCode::OK);
    let envs: Value = listed.json().await?;
    assert!(envs.as_array().is_some_and(|list| !list.is_empty()));

    // Direct backend exec + destroy over the same Docker engine.
    let runtime = aioverload_sandbox::runtime::DockerRuntime::connect(
        aioverload_sandbox::toolsets::ToolsetCatalog::builtins(),
        aioverload_sandbox::services::ServiceCatalog::builtins(),
    )
    .await?;
    let outcome = runtime
        .exec(env_id, vec!["echo".into(), "runtime-ok".into()])
        .await?;
    assert_eq!(outcome.exit_code, 0);
    assert!(String::from_utf8_lossy(&outcome.stdout).contains("runtime-ok"));

    let hex = env_id.simple();
    let direct_names = EnvNames {
        container: format!("aioverload-app-runtime-itest-{hex}-toolset-shell"),
        boot: format!("aioverload-boot-{hex}"),
        network: format!("aioverload-net-{hex}"),
        volume: format!("aioverload-ws-{hex}"),
    };
    infra.track_names(&direct_names);
    runtime.destroy_env(env_id).await?;
    assert_env_gone(&infra.docker, &direct_names).await;

    server.abort();
    workers.shutdown().await;
    infra.cleanup().await;
    Ok(())
}

#[tokio::test]
async fn healthz_reports_degraded_when_postgres_stops() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let mut config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        all_active(),
    );
    infra.provision_service_identity(&mut config).await?;
    let app = App::assemble(config).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.router()
                .expect("router")
                .into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    wait_healthy(&base, Duration::from_secs(5)).await?;

    let pg_name = infra.containers[0].name.clone();
    infra
        .docker
        .stop_container(
            &pg_name,
            Some(
                bollard::query_parameters::StopContainerOptionsBuilder::default()
                    .t(2)
                    .build(),
            ),
        )
        .await?;
    let degraded = reqwest::Client::new()
        .get(format!("{base}/healthz"))
        .send()
        .await?;
    assert_eq!(degraded.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(degraded.json::<Value>().await?["status"], "degraded");

    server.abort();
    infra.cleanup().await;
    Ok(())
}
