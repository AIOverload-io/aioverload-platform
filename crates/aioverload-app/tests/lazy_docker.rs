//! S3 / M3a: `api`-only and `passive` boots never dial the Docker socket,
//! and on a split `app-api` no sandbox route touches the engine either:
//! non-secret mutations hand off over the sandbox NATS command face (an
//! honest timeout when no worker is up), while a secret-bearing bridge
//! manifest with no `sandbox.worker_url` fails closed with `503` before
//! any side effect. Single test in this binary so overriding `DOCKER_HOST`
//! touches no other test.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::{ModuleMode, ModulesConfig, RolesConfig};
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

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

    // 1. Active api-only boot: zero workers/executors start, and neither
    //    assembly nor any sandbox route touches the unreachable Docker
    //    endpoint. On Unix, point DOCKER_HOST at a nonexistent Unix socket
    //    too: bollard's connect_with_defaults checks socket existence at
    //    construction time, so an API without the socket mounted must not
    //    construct a Docker client at all.
    #[cfg(unix)]
    unsafe {
        std::env::set_var(
            "DOCKER_HOST",
            "unix:///nonexistent/aioverload-lazy-docker.sock",
        );
    }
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
    api_config.command_timeout_ms = 1_200;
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

    // A secret-bearing bridge manifest with no worker HTTP endpoint fails
    // closed with 503 before any broker or engine side effect.
    let secret_create = http
        .post(format!("{base}/v0/envs"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "name": "lazy-secret-probe",
            "owner": "admin",
            "toolsets": ["shell"],
            "bridge": {
                "image": "aioverload-bridge:test",
                "env": { "BRIDGE_NATS_SEED": "SUAC SyntheticSeedNeverPublished000000000000" }
            }
        }))
        .send()
        .await?;
    assert_eq!(
        secret_create.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let secret_body: Value = secret_create.json().await?;
    assert!(
        secret_body["error"]
            .as_str()
            .is_some_and(|message| message.contains("sandbox.worker_url")),
        "the refusal names the missing private worker endpoint: {secret_body}"
    );
    let env_count: i64 = sqlx::query_scalar("SELECT count(*) FROM environments")
        .fetch_one(&sqlx::PgPool::connect(&infra.sandbox_db_url).await?)
        .await?;
    assert_eq!(
        env_count, 0,
        "the refused secret create had zero side effects"
    );

    // A non-secret create on app-api hands off to the sandbox NATS command
    // face (never dialing Docker locally): with no worker consuming, it
    // answers the honest command-reply timeout.
    let create = http
        .post(format!("{base}/v0/envs?env_id={}", Uuid::now_v7()))
        .bearer_auth(&admin_token)
        .json(&json!({ "name": "lazy-probe", "owner": "admin", "toolsets": ["shell"] }))
        .send()
        .await?;
    let status = create.status();
    let body: Value = create.json().await?;
    assert_eq!(status, reqwest::StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|message| message.contains("no reply for command")),
        "app-api handed off over the sandbox command face without dialing Docker: {body}"
    );
    server.abort();

    // 2. Passive api+worker boot: also zero Docker requirement at assembly.
    #[cfg(unix)]
    unsafe {
        std::env::set_var("DOCKER_HOST", format!("tcp://127.0.0.1:{closed_port}"));
    }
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
