//! M3a split runtime transport (ADR-0039 §4, §5, §6):
//! a real `aioverload-app` `app-api` child process boots with `DOCKER_HOST`
//! pointing at a nonexistent socket (no Docker engine reachable) and serves
//! every sandbox route by handing off to an `app-worker` owning real Docker:
//! non-secret create, idempotent exec, file copies, guarded inspect and
//! destroy ride the guarded sandbox NATS command face; streaming NDJSON
//! exec, the org-admin env list and a secret-bearing bridge manifest ride
//! the private worker HTTP face. The bridge secrets never enter JetStream
//! payloads/headers or any database record, and teardown leaves zero
//! Docker residue.

mod support;

use std::time::Duration;

use aioverload_app::App;
use aioverload_app::config::RolesConfig;
use aioverload_sandbox::toolsets::PYTHON_UV;
use serde_json::{Value, json};
use support::*;
use uuid::Uuid;

const SYNTHETIC_SEED: &str = "SUAC SyntheticM3aBridgeSeedNeverOnTheBus0000000001";
const SYNTHETIC_API_KEY: &str = "aio_synthetic_m3a_bridge_api_key_never_on_the_bus";

#[tokio::test(flavor = "multi_thread")]
async fn api_without_docker_uses_worker_and_never_leaks_bridge_secrets() -> TestResult {
    let mut infra = TestInfra::boot().await?;
    let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let api_addr = api_listener.local_addr()?;
    let api_base = format!("http://{api_addr}");
    drop(api_listener);

    // 1. In-process Docker-owning worker (migrates DBOS + sandbox stores,
    //    arms consumers, serves its private guarded sandbox HTTP face).
    let worker_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let worker_base = format!("http://{}", worker_listener.local_addr()?);
    let mut worker_config = infra.app_config(
        RolesConfig {
            api: false,
            worker: true,
        },
        all_active(),
    );
    worker_config.replica.id = "worker-1".into();
    worker_config.sandbox.worker_url = Some(worker_base.clone());
    worker_config.launcher.iam.url = api_base.clone();
    worker_config.launcher.sandbox.url = api_base.clone();
    worker_config.workflows.guard.iam_url = api_base.clone();
    worker_config.workflows.launcher.url = api_base.clone();
    worker_config.workitems.guard.iam_url = api_base.clone();
    worker_config.workitems.workflows.url = api_base.clone();
    worker_config.sandbox.guard.iam_url = api_base.clone();
    worker_config.github.guard.iam_url = api_base.clone();
    infra.provision_service_identity(&mut worker_config).await?;
    let service_token = worker_config.launcher.sandbox.service_token.clone();
    let github_token = worker_config.github.iam.service_token.clone();
    let worker_app = App::assemble(worker_config).await?;
    let worker_groups = worker_app.start_workers().await?;
    let worker_router = worker_app.worker_router()?;
    let worker_server = tokio::spawn(async move {
        let _ = axum::serve(
            worker_listener,
            worker_router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await;
    });

    // 2. Spawn the real app-api binary with NO reachable Docker socket.
    let mut api_config = infra.app_config(
        RolesConfig {
            api: true,
            worker: false,
        },
        all_active(),
    );
    api_config.http.bind = api_addr.to_string();
    api_config.replica.id = "api-1".into();
    api_config.sandbox.worker_url = Some(worker_base.clone());
    api_config.launcher.iam.url = api_base.clone();
    api_config.launcher.sandbox.service_token = service_token;
    api_config.github.iam.service_token = github_token;
    api_config.github.guard.iam_url = api_base.clone();
    api_config.workflows.guard.iam_url = api_base.clone();
    api_config.workitems.guard.iam_url = api_base.clone();
    api_config.sandbox.guard.iam_url = api_base.clone();

    let log_dir = std::env::temp_dir().join(format!("m3a-split-sandbox-{}", Uuid::now_v7()));
    infra.temp_dirs.push(log_dir.clone());
    std::fs::create_dir_all(&log_dir)?;
    let config_path = log_dir.join("api.json");
    let log_path = log_dir.join("api.log");
    std::fs::write(&config_path, serde_json::to_string_pretty(&api_config)?)?;
    let log = std::fs::File::create(&log_path)?;
    // A closed loopback port parses as a valid engine URL without dialing,
    // and refuses any Docker connection immediately on every OS.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")?;
    let closed_port = closed.local_addr()?.port();
    drop(closed);
    let mut api_child = tokio::process::Command::new(env!("CARGO_BIN_EXE_aioverload-app"))
        .arg("--config")
        .arg(&config_path)
        .arg("--log-level")
        .arg("info")
        .env("DOCKER_HOST", format!("tcp://127.0.0.1:{closed_port}"))
        .stdin(std::process::Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .kill_on_drop(true)
        .spawn()?;
    if let Err(error) = wait_healthy(&api_base, Duration::from_secs(20)).await {
        let logs = std::fs::read_to_string(&log_path).unwrap_or_default();
        return Err(format!("app-api did not boot without Docker: {error}; logs: {logs}").into());
    }
    let (admin_token, admin_id) = exchange_admin(&api_base).await?;
    let http = reqwest::Client::new();

    // 3. Non-secret get-or-create + replay through app-api → NATS → worker.
    let env_id = Uuid::now_v7();
    infra.track_env(env_id, env_id);
    let manifest = json!({
        "name": format!("run-{env_id}"),
        "owner": admin_id.to_string(),
        "toolsets": ["shell"],
    });
    let created = http
        .post(format!("{api_base}/v0/envs?env_id={env_id}"))
        .bearer_auth(&admin_token)
        .json(&manifest)
        .send()
        .await?;
    assert_eq!(
        created.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        created.text().await?
    );
    let replay = http
        .post(format!("{api_base}/v0/envs?env_id={env_id}"))
        .bearer_auth(&admin_token)
        .json(&manifest)
        .send()
        .await?;
    assert_eq!(replay.status(), reqwest::StatusCode::OK);

    // 4. Idempotent exec (NATS command face) + replay.
    let exec_command_id = Uuid::now_v7();
    let exec_body = json!({ "cmd": ["echo", "split-nats-exec"], "command_id": exec_command_id });
    let exec = http
        .post(format!("{api_base}/v0/envs/{env_id}/exec"))
        .bearer_auth(&admin_token)
        .json(&exec_body)
        .send()
        .await?;
    assert_eq!(
        exec.status(),
        reqwest::StatusCode::OK,
        "{}",
        exec.text().await?
    );
    let ndjson = exec.text().await?;
    assert!(ndjson.contains("split-nats-exec"), "{ndjson}");
    assert!(ndjson.contains("\"exit\""), "{ndjson}");
    let exec_replay = http
        .post(format!("{api_base}/v0/envs/{env_id}/exec"))
        .bearer_auth(&admin_token)
        .json(&exec_body)
        .send()
        .await?;
    assert_eq!(exec_replay.status(), reqwest::StatusCode::OK);
    assert!(exec_replay.text().await?.contains("split-nats-exec"));

    // 5. Streaming NDJSON exec (command_id: None) forwarded over the private
    //    worker HTTP exception.
    let stream_exec = http
        .post(format!("{api_base}/v0/envs/{env_id}/exec"))
        .bearer_auth(&admin_token)
        .json(&json!({ "cmd": ["sh", "-c", "echo first; sleep 0.1; echo split-http-stream"] }))
        .send()
        .await?;
    assert_eq!(
        stream_exec.status(),
        reqwest::StatusCode::OK,
        "{}",
        stream_exec.text().await?
    );
    let streamed = stream_exec.text().await?;
    assert!(
        streamed.contains("first") && streamed.contains("split-http-stream"),
        "{streamed}"
    );

    // 6. File copy-in / copy-out over the NATS command face.
    let copy_in = http
        .post(format!("{api_base}/v0/envs/{env_id}/files"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "direction": "in",
            "files": [{ "path": "m3a.txt", "content_base64": "aGVsbG8tbTNh" }],
            "command_id": Uuid::now_v7(),
        }))
        .send()
        .await?;
    assert_eq!(
        copy_in.status(),
        reqwest::StatusCode::OK,
        "{}",
        copy_in.text().await?
    );
    assert_eq!(copy_in.json::<Value>().await?["copied"], 1);
    let copy_out = http
        .post(format!("{api_base}/v0/envs/{env_id}/files"))
        .bearer_auth(&admin_token)
        .json(&json!({
            "direction": "out",
            "paths": ["m3a.txt"],
            "command_id": Uuid::now_v7(),
        }))
        .send()
        .await?;
    assert_eq!(copy_out.status(), reqwest::StatusCode::OK);
    assert_eq!(
        copy_out.json::<Value>().await?["files"][0]["content_base64"],
        "aGVsbG8tbTNh"
    );

    // 7. Guarded read (NATS `inspect`) and org-admin list (worker HTTP).
    let read = http
        .get(format!("{api_base}/v0/envs/{env_id}"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(
        read.status(),
        reqwest::StatusCode::OK,
        "{}",
        read.text().await?
    );
    assert_eq!(read.json::<Value>().await?["env_id"], env_id.to_string());
    let listed = http
        .get(format!("{api_base}/v0/envs"))
        .bearer_auth(&admin_token)
        .send()
        .await?;
    assert_eq!(listed.status(), reqwest::StatusCode::OK);
    let envs: Vec<Value> = listed.json().await?;
    assert!(
        envs.iter().any(|env| env["env_id"] == env_id.to_string()),
        "{envs:?}"
    );

    // 8. Secret-bearing bridge manifest: composed ONLY over the private
    //    worker HTTP face — never published to JetStream, stored redacted.
    let bridge_env_id = Uuid::now_v7();
    infra.track_env(bridge_env_id, bridge_env_id);
    let bridge_manifest = json!({
        "name": format!("run-{bridge_env_id}"),
        "owner": admin_id.to_string(),
        "toolsets": ["shell"],
        "bridge": {
            "image": PYTHON_UV.image,
            "command": ["python3", "-m", "http.server", "9000"],
            "env": {
                "BRIDGE_NATS_SEED": SYNTHETIC_SEED,
                "BRIDGE_API_KEY": SYNTHETIC_API_KEY,
            }
        }
    });
    let bridge_create = http
        .post(format!("{api_base}/v0/envs?env_id={bridge_env_id}"))
        .bearer_auth(&admin_token)
        .json(&bridge_manifest)
        .send()
        .await?;
    assert_eq!(
        bridge_create.status(),
        reqwest::StatusCode::CREATED,
        "{}",
        bridge_create.text().await?
    );

    // 9. Secret scan across every JetStream payload + header and every
    //    sandbox/launcher DB row.
    let bus = aioverload_events::EventBus::connect(infra.nats_url.as_str()).await?;
    let jetstream_dump = dump_all_jetstream(&bus).await?;
    assert!(
        !jetstream_dump.contains(SYNTHETIC_SEED) && !jetstream_dump.contains(SYNTHETIC_API_KEY),
        "bridge secrets must never appear in JetStream payloads or headers"
    );
    let sandbox_pool = sqlx::PgPool::connect(&infra.sandbox_db_url).await?;
    let stored_rows: Vec<(serde_json::Value, Option<serde_json::Value>)> =
        sqlx::query_as("SELECT manifest, record FROM environments")
            .fetch_all(&sandbox_pool)
            .await?;
    for (stored_manifest, record) in &stored_rows {
        let rendered = format!("{stored_manifest}{record:?}");
        assert!(!rendered.contains(SYNTHETIC_SEED) && !rendered.contains(SYNTHETIC_API_KEY));
    }
    let stored_bridge: serde_json::Value =
        sqlx::query_scalar("SELECT manifest FROM environments WHERE env_id = $1")
            .bind(bridge_env_id)
            .fetch_one(&sandbox_pool)
            .await?;
    assert_eq!(
        stored_bridge["bridge"]["env"],
        json!({
            "BRIDGE_API_KEY": aioverload_sandbox::manifest::REDACTED,
            "BRIDGE_NATS_SEED": aioverload_sandbox::manifest::REDACTED,
        }),
        "the persisted bridge manifest is redacted: {stored_bridge}"
    );
    let launcher_pool = sqlx::PgPool::connect(&infra.launcher_db_url).await?;
    let run_rows: Vec<(String, String)> =
        sqlx::query_as("SELECT prompt, COALESCE(error, '') FROM runs")
            .fetch_all(&launcher_pool)
            .await?;
    for (prompt, error) in &run_rows {
        assert!(!prompt.contains(SYNTHETIC_SEED) && !error.contains(SYNTHETIC_SEED));
    }

    // 10. Destroy both environments through app-api → NATS → worker and
    //     verify zero Docker residue.
    for id in [env_id, bridge_env_id] {
        let command_id = Uuid::now_v7();
        let destroyed = http
            .delete(format!("{api_base}/v0/envs/{id}?command_id={command_id}"))
            .bearer_auth(&admin_token)
            .send()
            .await?;
        assert_eq!(
            destroyed.status(),
            reqwest::StatusCode::NO_CONTENT,
            "{}",
            destroyed.text().await?
        );
        // Once gone, the HTTP guard uniformly denies a missing environment
        // with 403 before any handler runs — identical to the local HTTP face.
        let gone = http
            .delete(format!("{api_base}/v0/envs/{id}?command_id={command_id}"))
            .bearer_auth(&admin_token)
            .send()
            .await?;
        assert_eq!(gone.status(), reqwest::StatusCode::FORBIDDEN);
        assert_env_gone(&infra.docker, &EnvNames::of(id, id)).await;
    }

    api_child.kill().await?;
    api_child.wait().await?;
    worker_app.shutdown(worker_groups).await;
    worker_server.abort();
    sandbox_pool.close().await;
    launcher_pool.close().await;
    infra.cleanup().await;
    Ok(())
}

/// Dumps every retained JetStream payload and header value across all
/// streams on this test's disposable NATS server.
async fn dump_all_jetstream(bus: &aioverload_events::EventBus) -> TestResult<String> {
    use futures::StreamExt;
    let jetstream = async_nats::jetstream::new(bus.client().clone());
    let mut streams = jetstream.streams();
    let mut out = String::new();
    while let Some(info) = streams.next().await {
        let info = info?;
        let mut stream = jetstream.get_stream(&info.config.name).await?;
        let state = stream.info().await?.state.clone();
        for sequence in state.first_sequence..=state.last_sequence {
            if let Ok(message) = stream.direct_get(sequence).await {
                out.push_str(&String::from_utf8_lossy(&message.payload));
                for (_, values) in message.headers.iter() {
                    for value in values {
                        out.push_str(value.as_str());
                    }
                }
            }
        }
    }
    Ok(out)
}
