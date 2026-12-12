//! S3: `api`-only and `passive` boots never dial the Docker socket at
//! assembly; the first real runtime operation negotiates lazily and fails
//! honestly when the engine is unreachable. Single test in this binary so
//! overriding `DOCKER_HOST` touches no other test.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::{ModuleMode, ModulesConfig, RolesConfig};
use serde_json::{Value, json};
use support::*;

#[tokio::test]
async fn api_only_and_passive_boot_without_docker_and_runtime_calls_fail_honestly() -> TestResult {
    let mut infra = TestInfra::boot().await?;

    // A loopback port with no listener: any Docker dial is refused at once.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")?;
    let closed_port = closed.local_addr()?.port();
    drop(closed);
    // SAFETY: this integration test binary contains exactly one test.
    unsafe {
        std::env::set_var("DOCKER_HOST", format!("tcp://127.0.0.1:{closed_port}"));
    }

    // 0. Active worker-only boot migrates the DBOS system schema (required
    //    before any non-migrating api-only client) — also without Docker.
    let mut worker_config = infra.app_config(
        RolesConfig {
            api: false,
            worker: true,
        },
        ModulesConfig::all(ModuleMode::Active),
    );
    worker_config.http.bind = "127.0.0.1:0".into();
    infra.provision_service_identity(&mut worker_config).await?;
    let service_token = worker_config.launcher.sandbox.service_token.clone();
    let github_token = worker_config.github.iam.service_token.clone();
    let worker_app = App::assemble(worker_config).await?;
    assert!(worker_app.workflows_engine().is_executor());
    let worker_workers = worker_app.start_workers().await?;
    worker_app.shutdown(worker_workers).await;

    // 1. Active api-only boot: zero workers/executors start, and assembly
    //    never touches the unreachable Docker endpoint.
    let mut api_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: false,
        },
        ModulesConfig::all(ModuleMode::Active),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let base = format!("http://{}", listener.local_addr()?);
    api_config.http.bind = listener.local_addr()?.to_string();
    api_config.launcher.sandbox.service_token = service_token.clone();
    api_config.github.iam.service_token = github_token.clone();
    let api_app = App::assemble(api_config).await?;
    assert!(!api_app.workflows_engine().is_executor());
    let router = api_app.router()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });
    wait_healthy(&base, Duration::from_secs(10)).await?;

    let http = reqwest::Client::new();
    let (admin_token, _) = exchange_admin(&base).await?;
    let connectors_doc = http
        .get(format!("{base}/v0/openapi/connectors"))
        .send()
        .await?;
    assert_eq!(connectors_doc.status(), reqwest::StatusCode::OK);
    let github_alias = http.get(format!("{base}/v0/openapi/github")).send().await?;
    assert_eq!(
        github_alias.status(),
        reqwest::StatusCode::NOT_FOUND,
        "only the clean v0 module name is served"
    );

    // An actual runtime operation dials lazily and fails honestly.
    let create = http
        .post(format!("{base}/v0/envs"))
        .bearer_auth(&admin_token)
        .json(&json!({ "name": "lazy-probe", "owner": "admin", "toolsets": ["shell"] }))
        .send()
        .await?;
    let status = create.status();
    let body: Value = create.json().await?;
    assert!(
        status.is_server_error(),
        "an unreachable engine fails the runtime call honestly, got {status}: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("negotiate the engine API version")),
        "the error names the lazy engine negotiation: {body}"
    );
    server.abort();

    // 2. Passive api+worker boot: also zero Docker requirement at assembly.
    let mut passive_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: true,
        },
        ModulesConfig::all(ModuleMode::Passive),
    );
    passive_config.http.bind = "127.0.0.1:0".into();
    passive_config.launcher.sandbox.service_token = service_token;
    passive_config.github.iam.service_token = github_token;
    let passive_app = App::assemble(passive_config).await?;
    let workers = passive_app.start_workers().await?;
    assert_eq!(workers.active_groups(), 0);
    let _router = passive_app.router()?;
    passive_app.shutdown(workers).await;

    infra.cleanup().await;
    Ok(())
}
