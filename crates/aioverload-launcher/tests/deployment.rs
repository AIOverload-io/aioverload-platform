//! The AgentDeployment slice (ADR-0017, ADR-0019, ADR-0021): two real
//! deployments — one **D1** (an external agent in the environment, the
//! bridge a sidecar it dials) and one **D2** (the platform's own harness,
//! the session owned by the deployment owner through the chained
//! delegation) — composed through the real launcher against the real iam,
//! sandbox, harness and the real bridge container image, on an
//! **operator-mode NATS** with one account-signed credential per
//! deployment.
//!
//! The journey, per shape: compose through `POST /v0/agents` (iam provisions
//! the deployment credential — no org-admin call anywhere), wire the
//! deployment's bus network (the shared NATS and an iam forwarder join it —
//! the platform-infra attachment a controller owns in production) — the
//! bridge, started by the sandbox at environment creation, waits out the
//! unwired bus with its initial-connect retry and turns `ready` once wired —
//! then drive the bridge's command face:
//! `message` relays to the agent (D1) or the harness session (D2), `output`
//! events flow back, a foreign principal is denied, the agent side holds no
//! credential and no route to NATS, a duplicate command replays without a
//! second turn, the bridge renews its user JWT at half-life, and the stop is
//! graceful through the bridge, then the credential revoke, then the forced
//! R0 cleanup independent of both — proven once more with the bridge already
//! dead. A separate scenario proves the transport cut: revoking one
//! deployment's credential disconnects its bridge live while the other's
//! keeps working, and a credential of one deployment is refused on the
//! other's subjects by the server itself.
//!
//! Prerequisite — the `aioverload-bridge:test` image, a Docker fixture
//! (never a Cargo dependency): build it from a checkout of the public
//! bridge repository with `tests/bridge.Dockerfile` (the exact commands
//! live in that file's header). CI does it in the test job with the
//! accepted bridge SHA pinned in `.github/workflows/ci.yml`; locally, build
//! it once before `cargo test --test deployment`. The suite pushes the
//! image to a throwaway registry and pins it into the launcher's
//! `deployment.bridge_image` — platform-pinned, never caller-supplied.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

use aioverload_events::command::{BoxFuture, ProofMinter, command_subject, payload_hash};
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_events::{EventEnvelope, Received, SharedResult};

use common::{
    ALICE_NAME, ALICE_PASSWORD, BOB_NAME, BOB_PASSWORD, Container, IntegratedModel, Stack,
    TestResult, boot_integrated_stack_with, env_leftovers, remove_container,
};

/// The bridge image the test builds from the committed bridge sources.
const BRIDGE_IMAGE: &str = "aioverload-bridge:test";
/// The python image the forwarder and the D1 agent run (the sandbox's
/// python-uv toolset image — already pulled by the environment).
const PYTHON_IMAGE: &str = "ghcr.io/astral-sh/uv:0.9.30-python3.13-bookworm-slim";
/// The D2 model's one answer.
const ANSWER: &str = "the deployment answer";
/// The forwarder's alias on every bus network: the iam address bridges dial.
const IAM_BUS_ALIAS: &str = "iam-bus";
/// The NATS alias on every bus network.
const NATS_BUS_ALIAS: &str = "nats";

/// A raw-socket NATS probe with a per-deployment JWT credential (ADR-0021):
/// connects presenting the user JWT and the server-nonce signature, then
/// reads the server's own `-ERR` lines — async clients surface permission
/// violations asynchronously, the PING/PONG flush makes them exact.
async fn jwt_probe(
    nats_port: &str,
    jwt: &str,
    seed: &str,
    frame: &str,
) -> TestResult<Option<String>> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut stream =
        tokio::net::TcpStream::connect(("127.0.0.1", nats_port.parse::<u16>()?)).await?;
    let (read, mut write) = stream.split();
    let mut lines = BufReader::new(read).lines();
    // the server greets with INFO carrying the nonce; CONNECT presents the
    // JWT plus the nonce signature, then PING answers +OK then PONG
    // (verbose) — read until the PONG so no stale line pollutes the verdict
    let info = lines
        .next_line()
        .await?
        .ok_or("the server sent no INFO banner")?;
    let nonce = serde_json::from_str::<Value>(info.trim_start_matches("INFO "))
        .ok()
        .and_then(|banner| banner["nonce"].as_str().map(str::to_string))
        .ok_or("the INFO banner carries no nonce")?;
    let key_pair = nkeys::KeyPair::from_seed(seed)?;
    let signature =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key_pair.sign(nonce.as_bytes())?);
    write
        .write_all(
            format!(
                "CONNECT {{\"jwt\":\"{jwt}\",\"sig\":\"{signature}\",\"verbose\":true}}\r\nPING\r\n"
            )
            .as_bytes(),
        )
        .await?;
    loop {
        match lines.next_line().await?.as_deref() {
            Some("PONG") => break,
            Some(line) if line.starts_with("-ERR") => {
                return Err(
                    format!("the deployment credential was refused outright: {line}").into(),
                );
            }
            Some(_) => continue,
            None => return Err("the probe connection ended at the handshake".into()),
        }
    }
    // one frame, then a flush: a permission violation answers -ERR before
    // the PONG
    write
        .write_all(format!("{frame}\r\nPING\r\n").as_bytes())
        .await?;
    while let Some(line) = lines.next_line().await? {
        if line.starts_with("-ERR") {
            return Ok(Some(line));
        }
        if line == "PONG" {
            return Ok(None);
        }
    }
    Err("the probe connection ended without an answer".into())
}

/// Everything a probe can fail with is a test failure; `None` means "not
/// yet, keep polling".
async fn poll<T>(
    what: &str,
    timeout: Duration,
    mut probe: impl AsyncFnMut() -> TestResult<Option<T>>,
) -> TestResult<T> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(value) = probe().await? {
            return Ok(value);
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out after {timeout:?} waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Mints command proofs through iam's own `POST /v0/command-proofs`, as
/// the publishing principal — the production minting path.
struct IamMinter {
    /// The HTTP client.
    http: reqwest::Client,
    /// The iam API base URL.
    iam_base: String,
    /// The publisher's bearer token.
    token: String,
}

impl ProofMinter for IamMinter {
    fn mint<'a>(
        &'a self,
        subject: &'a Subject,
        payload_hash: &'a str,
    ) -> BoxFuture<'a, SharedResult<String>> {
        Box::pin(async move {
            let response = self
                .http
                .post(format!("{}/v0/command-proofs", self.iam_base))
                .bearer_auth(&self.token)
                .json(&json!({
                    "subject": subject.to_string(),
                    "payload_hash": payload_hash,
                }))
                .send()
                .await
                .map_err(|e| format!("minting the proof failed: {e}"))?;
            let status = response.status();
            let body: Value = response.json().await.unwrap_or(Value::Null);
            if !status.is_success() {
                return Err(format!("iam refused the proof: {status} {body}").into());
            }
            body["proof"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "iam answered without a proof".into())
        })
    }
}

/// A minter for one publisher's token.
fn minter(stack: &Stack, token: &str) -> IamMinter {
    IamMinter {
        http: reqwest::Client::new(),
        iam_base: stack.iam_base.clone(),
        token: token.to_string(),
    }
}

/// The D2 model endpoint: every call answers the same text immediately —
/// the deployment scenario drives turns by command, not by scripted
/// tool-call rounds. Only the model is fake; every other leg is real.
struct AnswerModel {
    /// The base URL.
    base: String,
    /// The server task.
    task: tokio::task::JoinHandle<()>,
    /// The recorded request bodies.
    requests: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl AnswerModel {
    /// Boots the endpoint on an ephemeral port.
    async fn start(model: &str) -> TestResult<Self> {
        let requests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let route_requests = requests.clone();
        let model = model.to_string();
        let app = axum::Router::new().route(
            "/responses",
            axum::routing::post(move |body: String| {
                let requests = route_requests.clone();
                let model = model.clone();
                async move {
                    let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                    requests.lock().expect("the requests").push(request);
                    let message = json!({
                        "type": "message",
                        "id": "msg_deploy_1",
                        "role": "assistant",
                        "status": "completed",
                        "content": [{ "type": "output_text", "text": ANSWER, "annotations": [] }],
                    });
                    let item = json!({
                        "type": "response.output_item.done",
                        "output_index": 0,
                        "item": message,
                    });
                    let terminal = json!({
                        "type": "response.completed",
                        "response": {
                            "id": "resp_deploy",
                            "object": "response",
                            "created_at": 1_700_000_000,
                            "status": "completed",
                            "model": model,
                            "output": [message],
                            "usage": { "input_tokens": 1, "output_tokens": 1, "total_tokens": 2 },
                        },
                    });
                    let body = format!(
                        "data: {item}\n\ndata: {terminal}\n\ndata: [DONE]\n\n",
                        item = item,
                        terminal = terminal
                    );
                    axum::response::Response::builder()
                        .status(axum::http::StatusCode::OK)
                        .header(
                            axum::http::header::CONTENT_TYPE,
                            axum::http::HeaderValue::from_static("text/event-stream"),
                        )
                        .body(axum::body::Body::from(body))
                        .expect("the SSE response builds")
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(AnswerModel {
            base: format!("http://{addr}"),
            task,
            requests,
        })
    }

    /// How many model round-trips were requested.
    fn calls(&self) -> usize {
        self.requests.lock().expect("the requests").len()
    }
}

/// The deployment's bus network name, derived exactly like the sandbox
/// derives it.
fn bus_network_name(env_id: Uuid) -> String {
    format!(
        "{}-bus-{}",
        aioverload_sandbox::orchestrator::NAME_PREFIX,
        env_id.simple()
    )
}

/// The host-side half of the iam reachability chain: the test's iam binds
/// loopback, so a wildcard proxy on the host relays the forwarder
/// container's traffic to it. Works on Docker Desktop and on Linux CI
/// (the container targets `host.docker.internal`, pinned to the host
/// gateway below).
async fn spawn_host_proxy(iam_base: &str) -> TestResult<(u16, tokio::task::JoinHandle<()>)> {
    let iam_port: u16 = iam_base
        .rsplit(':')
        .next()
        .and_then(|port| port.parse().ok())
        .ok_or("the iam base URL carries no port")?;
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut inbound, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Ok(mut outbound) =
                    tokio::net::TcpStream::connect(("127.0.0.1", iam_port)).await
                else {
                    return;
                };
                let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
            });
        }
    });
    Ok((port, task))
}

/// The forwarder script: a TCP relay from the bus network to the host
/// proxy — the container-side half of the iam reachability chain.
const FORWARDER_SCRIPT: &str = r#"
import asyncio, sys
port = int(sys.argv[1])
async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
async def handle(reader, writer):
    try:
        up_reader, up_writer = await asyncio.open_connection("host.docker.internal", port)
    except Exception:
        writer.close()
        return
    await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))
async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", 8080)
    async with server:
        await server.serve_forever()
asyncio.run(main())
"#;

/// Starts the iam forwarder on the default bridge network (no published
/// port; the bus networks join it later, one `connect` per deployment).
async fn start_forwarder(docker: &bollard::Docker, name: &str, proxy_port: u16) -> TestResult<()> {
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image(PYTHON_IMAGE)
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling {PYTHON_IMAGE} failed: {e}"))?;
    }
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some(PYTHON_IMAGE.into()),
                cmd: Some(vec![
                    "python3".into(),
                    "-c".into(),
                    FORWARDER_SCRIPT.into(),
                    proxy_port.to_string(),
                ]),
                labels: Some(
                    [(
                        aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                        "false".to_string(),
                    )]
                    .into(),
                ),
                host_config: Some(bollard::models::HostConfig {
                    extra_hosts: Some(vec!["host.docker.internal:host-gateway".to_string()]),
                    ..bollard::models::HostConfig::default()
                }),
                ..bollard::models::ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the forwarder failed: {e}"))?;
    docker
        .start_container(name, None)
        .await
        .map_err(|e| format!("starting the forwarder failed: {e}"))?;
    Ok(())
}

/// Attaches one container to one bus network under one alias — the
/// platform-infra attachment a controller owns in production.
async fn connect_to_bus(
    docker: &bollard::Docker,
    network: &str,
    container: &str,
    alias: &str,
) -> TestResult<()> {
    docker
        .connect_network(
            network,
            bollard::models::NetworkConnectRequest {
                container: container.to_string(),
                endpoint_config: Some(bollard::models::EndpointSettings {
                    aliases: Some(vec![alias.to_string()]),
                    ..bollard::models::EndpointSettings::default()
                }),
            },
        )
        .await
        .map_err(|e| format!("connecting {container} to {network} failed: {e}"))?;
    Ok(())
}

/// The bridge container of one environment, found by its labels.
async fn bridge_container(docker: &bollard::Docker, env_id: Uuid) -> TestResult<String> {
    let containers = docker
        .list_containers(Some(
            bollard::query_parameters::ListContainersOptionsBuilder::default()
                .all(true)
                .filters(&HashMap::from([(
                    "label".to_string(),
                    vec![
                        format!("{}={env_id}", aioverload_sandbox::isolation::LABEL_ENV),
                        format!(
                            "{}={}",
                            aioverload_sandbox::isolation::LABEL_ROLE,
                            aioverload_sandbox::isolation::ROLE_BRIDGE
                        ),
                    ],
                )]))
                .build(),
        ))
        .await
        .map_err(|e| format!("listing the bridge container failed: {e}"))?;
    containers
        .first()
        .and_then(|container| container.names.clone())
        .and_then(|names| names.first().cloned())
        .map(|name| name.trim_start_matches('/').to_string())
        .ok_or_else(|| format!("no bridge container for the env {env_id}").into())
}

/// Wires one deployment's bus network (NATS and the iam forwarder join it)
/// and waits for the bridge's `ready` status. The bridge was started by the
/// sandbox at environment creation and waits out the unwired bus with its
/// initial-connect retry, so no restart is needed: the ready subscription
/// and the platform's streams precede the wiring, and the one-shot `ready`
/// cannot be missed.
async fn wire_and_boot_bridge(
    stack: &Stack,
    forwarder: &str,
    env_id: Uuid,
    deployment_id: Uuid,
) -> TestResult<()> {
    let network = bus_network_name(env_id);
    let nats = stack
        .containers
        .iter()
        .find(|container| container.name.contains("-nats-"))
        .map(|container| container.name.clone())
        .ok_or("the stack's NATS container")?;
    // the ready status is published once: the subscription precedes the
    // wiring that lets the bridge reach the bus and publish it
    let filter = SubjectFilter::new(format!("bridge.v0.deployment.{deployment_id}.evt.status"))?;
    let mut statuses = stack.bus.subscribe::<Value>(&filter).await?;
    // the bridge's streams pre-exist — the platform's job in production:
    // the bridge's scoped credential may INFO them, never CREATE them
    let js = stack.bus.jetstream();
    js.get_or_create_stream(
        &aioverload_events::stream::StreamSpec::new(
            "BRIDGE_CMD",
            vec![SubjectFilter::new("bridge.v0.deployment.*.cmd.>")?],
        )
        .with_retention(aioverload_events::stream::Retention::WorkQueue)
        .with_duplicate_window(Duration::from_secs(900)),
    )
    .await?;
    js.get_or_create_stream(
        &aioverload_events::stream::StreamSpec::new(
            "BRIDGE_EVT",
            vec![SubjectFilter::new("bridge.v0.deployment.*.evt.>")?],
        )
        .with_retention(aioverload_events::stream::Retention::Limits),
    )
    .await?;
    connect_to_bus(&stack.docker, &network, &nats, NATS_BUS_ALIAS).await?;
    connect_to_bus(&stack.docker, &network, forwarder, IAM_BUS_ALIAS).await?;
    poll(
        "the bridge's ready status",
        Duration::from_secs(90),
        async || match tokio::time::timeout(Duration::from_millis(500), statuses.next()).await {
            Ok(Some(Ok(received))) if received.envelope.payload["status"] == "ready" => {
                Ok(Some(()))
            }
            _ => Ok(None),
        },
    )
    .await?;
    Ok(())
}

/// The command subject of one bridge verb.
fn bridge_subject(deployment_id: Uuid, verb: &str) -> Subject {
    command_subject(
        "bridge",
        Version::V0,
        "deployment",
        deployment_id.to_string(),
        verb,
    )
    .expect("the bridge subject builds")
}

/// A typed subscription to one deployment's reply or output subject.
async fn tap<'a>(
    stack: &'a Stack,
    deployment_id: Uuid,
    kind: &str,
) -> TestResult<
    std::pin::Pin<Box<dyn futures::Stream<Item = SharedResult<Received<Value>>> + Send + 'a>>,
> {
    let filter = SubjectFilter::new(format!("bridge.v0.deployment.{deployment_id}.evt.{kind}"))?;
    // the typed stream borrows its filter (Rust 2024 impl-trait capture);
    // the tap outlives the function, so the filter leaks — one tiny
    // allocation per tap, in test code
    let filter: &'static SubjectFilter = Box::leak(Box::new(filter));
    Ok(Box::pin(stack.bus.subscribe::<Value>(filter).await?))
}

/// Publishes one bridge command through the durable, guarded path.
async fn publish_bridge(
    stack: &Stack,
    publisher: &IamMinter,
    deployment_id: Uuid,
    verb: &str,
    command_id: Uuid,
    payload: Value,
) -> TestResult<()> {
    let mut envelope = EventEnvelope::new("deployment-tests".to_string(), payload);
    envelope.id = command_id;
    let envelope = envelope.with_correlation_id(command_id);
    stack
        .bus
        .clone()
        .publish_command(&bridge_subject(deployment_id, verb), &envelope, publisher)
        .await?;
    Ok(())
}

/// Republishes a command envelope WITHOUT `Nats-Msg-Id` — the honest
/// redelivery: the transport dedup would drop it, the bridge must replay.
async fn republish_bridge(
    stack: &Stack,
    publisher: &IamMinter,
    deployment_id: Uuid,
    verb: &str,
    envelope: &EventEnvelope<Value>,
) -> TestResult<()> {
    let subject = bridge_subject(deployment_id, verb);
    let payload = serde_json::to_vec(envelope)?;
    let proof = publisher.mint(&subject, &payload_hash(&payload)).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(aioverload_events::command::PROOF_HEADER, proof.as_str());
    stack
        .bus
        .clone()
        .jetstream()
        .publish_with_headers(&subject, headers, payload)
        .await?;
    Ok(())
}

/// The next reply for one command id, within the timeout.
async fn await_reply(
    replies: &mut (impl futures::Stream<Item = SharedResult<Received<Value>>> + Unpin),
    command_id: Uuid,
    timeout: Duration,
) -> TestResult<Value> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("no reply for the command {command_id}").into());
        }
        match tokio::time::timeout(remaining, replies.next()).await {
            Ok(Some(Ok(received))) => {
                if received.envelope.payload["command_id"] == command_id.to_string()
                    || received.envelope.correlation_id == Some(command_id)
                {
                    return Ok(received.envelope.payload);
                }
            }
            Ok(Some(Err(error))) => {
                return Err(format!("the reply stream failed: {error}").into());
            }
            Ok(None) => return Err("the reply stream ended".into()),
            Err(_) => return Err(format!("no reply for the command {command_id}").into()),
        }
    }
}

/// Waits for one bridge status value (`agent_connected`, …) on the status
/// stream — the one-shot events are subscribed before the action that
/// triggers them.
async fn await_status(
    statuses: &mut (impl futures::Stream<Item = SharedResult<Received<Value>>> + Unpin),
    want: &str,
    timeout: Duration,
) -> TestResult<()> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("no `{want}` status from the bridge").into());
        }
        match tokio::time::timeout(remaining, statuses.next()).await {
            Ok(Some(Ok(received))) => {
                if received.envelope.payload["status"] == want {
                    return Ok(());
                }
            }
            Ok(Some(Err(error))) => {
                return Err(format!("the status stream failed: {error}").into());
            }
            Ok(None) => return Err("the status stream ended".into()),
            Err(_) => return Err(format!("no `{want}` status from the bridge").into()),
        }
    }
}

/// Starts the throwaway registry on a fixed host port, bound to every
/// interface. Two engine behaviors pin this, both proven on Docker
/// Desktop: the daemon runs inside the VM and reaches a host-published
/// port only when the host port was explicitly published (an ephemeral
/// publish is never forwarded into the VM — the `localhost` reference
/// times out), and a 127.0.0.1-only publish is unreachable from the
/// daemon. The candidates are probed so a busy port skips to the next.
async fn start_registry(docker: &bollard::Docker, name: &str) -> TestResult<Container> {
    use futures::StreamExt;
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image("registry:2")
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling registry:2 failed: {e}"))?;
    }
    for port in [15500_u16, 15501, 15502, 15503] {
        // a cheap host-side probe: a taken port skips the candidate before
        // the engine ever sees it
        if std::net::TcpListener::bind(("0.0.0.0", port)).is_err() {
            continue;
        }
        let created = docker
            .create_container(
                Some(
                    bollard::query_parameters::CreateContainerOptionsBuilder::default()
                        .name(name)
                        .build(),
                ),
                bollard::models::ContainerCreateBody {
                    image: Some("registry:2".into()),
                    labels: Some(
                        [(
                            aioverload_sandbox::isolation::LABEL_MANAGED.to_string(),
                            "false".to_string(),
                        )]
                        .into(),
                    ),
                    host_config: Some(bollard::models::HostConfig {
                        port_bindings: Some(
                            std::iter::once((
                                "5000/tcp".to_string(),
                                Some(vec![bollard::models::PortBinding {
                                    host_ip: Some("0.0.0.0".into()),
                                    host_port: Some(port.to_string()),
                                }]),
                            ))
                            .collect(),
                        ),
                        ..bollard::models::HostConfig::default()
                    }),
                    ..bollard::models::ContainerCreateBody::default()
                },
            )
            .await;
        if let Err(error) = created {
            // a lost race against another process taking the port: the
            // next candidate, anything else is honest
            if error.to_string().contains("already in use")
                || error.to_string().contains("already allocated")
            {
                continue;
            }
            return Err(format!("creating the registry failed: {error}").into());
        }
        docker
            .start_container(name, None)
            .await
            .map_err(|e| format!("starting the registry failed: {e}"))?;
        return Ok(Container {
            name: name.to_string(),
            port: port.to_string(),
        });
    }
    Err("no free fixed port for the throwaway registry".into())
}

/// Pushes the locally-built bridge image to a throwaway registry the
/// sandbox can pull from: the sandbox pulls every image at creation, and
/// a local-only image name resolves nowhere — the registry container is
/// the test's stand-in for the platform's published bridge image.
async fn push_bridge_image(docker: &bollard::Docker, registry_port: &str) -> TestResult<String> {
    // the registry publishes on every interface: the daemon reaches it as
    // `localhost` (proven on Docker Desktop, where the VM's loopback is
    // not the host's); 127.0.0.1 in the reference dials the VM itself
    let repo = format!("localhost:{registry_port}/aioverload-bridge");
    // the container is started, not ready: the registry answers /v2/ when
    // it serves
    poll(
        "the registry's readiness",
        Duration::from_secs(60),
        async || {
            let answer = reqwest::Client::new()
                .get(format!("http://127.0.0.1:{registry_port}/v2/"))
                .send()
                .await;
            Ok(matches!(answer, Ok(response) if response.status().is_success()).then_some(()))
        },
    )
    .await?;
    docker
        .tag_image(
            BRIDGE_IMAGE,
            Some(
                bollard::query_parameters::TagImageOptionsBuilder::default()
                    .repo(repo.as_str())
                    .tag("test")
                    .build(),
            ),
        )
        .await
        .map_err(|e| format!("tagging the bridge image failed: {e}"))?;
    let mut push = Box::pin(
        docker.push_image(
            &repo,
            Some(
                bollard::query_parameters::PushImageOptionsBuilder::default()
                    .tag("test")
                    .build(),
            ),
            None,
        ),
    );
    while let Some(progress) = push.next().await {
        progress.map_err(|e| format!("pushing the bridge image failed: {e}"))?;
    }
    Ok(format!("{repo}:test"))
}

/// Polls iam's audit query until the denial of one principal on one action
/// landed — the durable face's only denial surface.
async fn wait_for_deny(stack: &Stack, principal: &str, action: &str) -> TestResult<()> {
    poll("the audited denial", Duration::from_secs(30), async || {
        let response = stack
            .client()
            .get(format!("{}/v0/audit?limit=500", stack.iam_base))
            .bearer_auth(&stack.admin.token)
            .send()
            .await?;
        if !response.status().is_success() {
            return Err(format!("iam's audit query failed: {}", response.status()).into());
        }
        let audit: Value = response.json().await?;
        let found = audit["entries"].as_array().is_some_and(|entries| {
            entries.iter().any(|entry| {
                entry["kind"].as_str() == Some("deny")
                    && entry["action"].as_str() == Some(action)
                    && entry["principal_id"].as_str() == Some(principal)
            })
        });
        Ok(found.then_some(()))
    })
    .await
}

/// The D1 agent stand-in: speaks the bridge's wire protocol (ADR-0019 §2)
/// — dials `bridge:9000`, says `hello`, answers every `message` with one
/// `output` chunk and `done`, answers `stop` with `stopped`. The turn
/// counter proves duplicates never re-enter the agent. The deployment id
/// comes from the `DEPLOYMENT_ID` variable the launcher's composition
/// injected into the toolset's environment — the agent learns it at
/// startup, nothing is passed on the command line.
const AGENT_SCRIPT: &str = r#"
import json, os, socket
deployment_id = os.environ["DEPLOYMENT_ID"]
log = open("/tmp/agent.log", "a", buffering=1)
sock = socket.create_connection(("bridge", 9000), timeout=10)
sock.settimeout(None)
stream = sock.makefile("rw", encoding="utf-8", newline="\n")
def send(frame):
    stream.write(json.dumps(frame) + "\n")
    stream.flush()
send({"frame": "hello", "protocol": 1, "deployment_id": deployment_id, "agent": "agent"})
log.write("hello sent\n")
turns = 0
for line in stream:
    frame = json.loads(line)
    kind = frame["frame"]
    log.write("received: %s\n" % line.strip())
    if kind == "message":
        turns += 1
        cid = frame["command_id"]
        send({"frame": "output", "command_id": cid, "chunk": "agent turn %d: %s" % (turns, frame["content"])})
        send({"frame": "done", "command_id": cid})
        log.write("answered turn %d\n" % turns)
    elif kind == "stop":
        send({"frame": "stopped", "command_id": frame["command_id"]})
"#;

/// Deploys and starts the D1 agent in the environment's primary container:
/// the script lands base64-encoded (no quoting games), then runs detached —
/// the agent reads its deployment id from the `DEPLOYMENT_ID` variable the
/// launcher's composition injected into the toolset's environment.
async fn start_agent(stack: &Stack, token: &str, env_id: Uuid) -> TestResult<()> {
    let sandbox = aioverload_sandbox::SandboxClient::with_bearer_token(&stack.sandbox_base, token)?;
    let script_b64 = base64::engine::general_purpose::STANDARD.encode(AGENT_SCRIPT);
    let write = sandbox
        .exec(
            env_id,
            vec![
                "sh".to_string(),
                "-c".to_string(),
                format!("echo {script_b64} | base64 -d > /tmp/agent.py"),
            ],
        )
        .await?;
    if write.exit_code != 0 {
        return Err(format!("writing the agent script failed: {write:?}").into());
    }
    let start = sandbox
        .exec(
            env_id,
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "nohup python3 /tmp/agent.py > /tmp/agent.log 2>&1 & echo started".to_string(),
            ],
        )
        .await?;
    if start.exit_code != 0 {
        return Err(format!("starting the agent failed: {start:?}").into());
    }
    Ok(())
}

/// Runs one probe in the environment's primary container and returns its
/// stdout, asserting the exit code.
async fn probe_env(
    stack: &Stack,
    token: &str,
    env_id: Uuid,
    cmd: Vec<String>,
) -> TestResult<String> {
    let sandbox = aioverload_sandbox::SandboxClient::with_bearer_token(&stack.sandbox_base, token)?;
    let outcome = sandbox.exec(env_id, cmd).await?;
    if outcome.exit_code != 0 {
        return Err(format!("the probe failed: {outcome:?}").into());
    }
    Ok(String::from_utf8_lossy(&outcome.stdout).to_string())
}

/// The D1 scenario: the external agent behind the bridge.
#[allow(clippy::too_many_lines)]
async fn scenario_d1(stack: &Stack, forwarder: &str) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;

    // --- the composition ---------------------------------------------
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(&alice.token)
        .json(&json!({
            "harness": "ours",
            "profile": "d1",
            "prompt": "the d1 deployment's recorded prompt",
            "deployment": { "shape": "d1" },
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "the d1 composition is accepted: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    let run_id: Uuid = dto["id"].as_str().expect("the run id").parse()?;
    let env_id: Uuid = dto["env_id"].as_str().expect("the env id").parse()?;
    let deployment_id: Uuid = dto["deployment_id"]
        .as_str()
        .expect("the deployment id rides the response")
        .parse()?;
    assert_eq!(dto["status"].as_str(), Some("running"));
    assert!(
        dto.get("session_id").is_none() || dto["session_id"].is_null(),
        "a d1 deployment has no harness session: {dto}"
    );

    // the deployment record stores no secret material — there is nothing
    // secret to store for a d1, and the record carries the coordinates only
    let record = stack
        .store
        .deployment(deployment_id)
        .await?
        .expect("the deployment record");
    assert_eq!(record.run_id, run_id);
    assert_eq!(record.owner_id, alice.principal_id);
    assert!(record.session_id.is_none());
    assert!(record.delegation_id.is_none());

    // --- the wiring and the bridge boot --------------------------------
    wire_and_boot_bridge(stack, forwarder, env_id, deployment_id).await?;

    // --- the agent dials the bridge -------------------------------------
    // the status subscription precedes the agent start: `agent_connected`
    // is published once, on the hello
    let mut statuses = tap(stack, deployment_id, "status").await?;
    start_agent(stack, &alice.token, env_id).await?;
    await_status(&mut statuses, "agent_connected", Duration::from_secs(60)).await?;

    // --- message/output over the bridge face ----------------------------
    let mut replies = tap(stack, deployment_id, "reply").await?;
    let mut outputs = tap(stack, deployment_id, "output").await?;
    let alice_minter = minter(stack, &alice.token);
    let command_id = Uuid::now_v7();
    publish_bridge(
        stack,
        &alice_minter,
        deployment_id,
        "message",
        command_id,
        json!({ "content": "hello agent" }),
    )
    .await?;
    let reply = await_reply(&mut replies, command_id, Duration::from_secs(60)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "the owner's message is relayed: {reply}"
    );
    // the agent's output chunk was republished, causally chained
    let output = poll(
        "the agent's output event",
        Duration::from_secs(30),
        async || match tokio::time::timeout(Duration::from_millis(500), outputs.next()).await {
            Ok(Some(Ok(received))) => {
                let payload = &received.envelope.payload;
                Ok((payload["chunk"]
                    .as_str()
                    .is_some_and(|chunk| chunk.contains("agent turn 1: hello agent")))
                .then_some(payload.clone()))
            }
            _ => Ok(None),
        },
    )
    .await?;
    println!("the d1 agent answered through the bridge: {output}");

    // --- a duplicate replays without a second agent turn ----------------
    let duplicate_id = Uuid::now_v7();
    let mut envelope = EventEnvelope::new(
        "deployment-tests".to_string(),
        json!({ "content": "count carefully" }),
    );
    envelope.id = duplicate_id;
    let envelope = envelope.with_correlation_id(duplicate_id);
    publish_bridge(
        stack,
        &alice_minter,
        deployment_id,
        "message",
        duplicate_id,
        envelope.payload.clone(),
    )
    .await?;
    let reply = await_reply(&mut replies, duplicate_id, Duration::from_secs(60)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "the first send: {reply}"
    );
    republish_bridge(stack, &alice_minter, deployment_id, "message", &envelope).await?;
    let replayed = await_reply(&mut replies, duplicate_id, Duration::from_secs(60)).await?;
    assert!(
        replayed["outcome"]["Ok"].is_object(),
        "the duplicate replays the recorded reply: {replayed}"
    );
    // the next fresh message is the agent's turn 3 — the duplicate never
    // re-entered the agent (hello was turn 1, "count carefully" turn 2)
    let third_id = Uuid::now_v7();
    publish_bridge(
        stack,
        &alice_minter,
        deployment_id,
        "message",
        third_id,
        json!({ "content": "after the duplicate" }),
    )
    .await?;
    let reply = await_reply(&mut replies, third_id, Duration::from_secs(60)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "the third send: {reply}"
    );
    poll(
        "the agent's turn-3 output",
        Duration::from_secs(30),
        async || match tokio::time::timeout(Duration::from_millis(500), outputs.next()).await {
            Ok(Some(Ok(received))) => Ok(received.envelope.payload["chunk"]
                .as_str()
                .is_some_and(|chunk| chunk.contains("agent turn 3: after the duplicate"))
                .then_some(())),
            _ => Ok(None),
        },
    )
    .await?;

    // --- the foreign principal is denied --------------------------------
    // on the durable face a denial is audited, never replied: the reply
    // channel carries the commands that reached the store — so the proof
    // is the audited deny and the silence, exactly like the launcher's own
    // command-face suite
    let bob_minter = minter(stack, &bob.token);
    let foreign_id = Uuid::now_v7();
    publish_bridge(
        stack,
        &bob_minter,
        deployment_id,
        "message",
        foreign_id,
        json!({ "content": "bob was here" }),
    )
    .await?;
    let denied = await_reply(&mut replies, foreign_id, Duration::from_secs(10)).await;
    assert!(
        denied.is_err(),
        "a foreign command gets no reply on the durable face: {denied:?}"
    );
    wait_for_deny(
        stack,
        &bob.principal_id.to_string(),
        "bridge.deployments.message",
    )
    .await?;

    // --- the agent side: the deployment id from the env, no credential,
    // no route to NATS ---------------------------------------------------
    let absence = probe_env(
        stack,
        &alice.token,
        env_id,
        vec![
            "python3".to_string(),
            "-c".to_string(),
            r#"
import os, socket
leaks = [k for k in os.environ if k.startswith("BRIDGE_") or "API_KEY" in k]
print("credential-vars=" + (",".join(leaks) if leaks else "none"))
print("deployment-id=" + os.environ.get("DEPLOYMENT_ID", "missing"))
try:
    socket.create_connection(("nats", 4222), timeout=3)
    print("nats-name=reachable")
except Exception:
    print("nats-name=unreachable")
"#
            .to_string(),
        ],
    )
    .await?;
    assert!(
        absence.contains(&format!("deployment-id={deployment_id}")),
        "the agent learns its deployment id from its container environment: {absence}"
    );
    assert!(
        absence.contains("credential-vars=none"),
        "the agent container holds no deployment credential: {absence}"
    );
    assert!(
        absence.contains("nats-name=unreachable"),
        "the agent has no route to NATS: {absence}"
    );

    // --- the reconnect: a new hello replaces the connection --------------
    let sandbox =
        aioverload_sandbox::SandboxClient::with_bearer_token(&stack.sandbox_base, &alice.token)?;
    sandbox
        .exec(
            env_id,
            vec![
                "sh".to_string(),
                "-c".to_string(),
                "pkill -f agent.py || true".to_string(),
            ],
        )
        .await?;
    start_agent(stack, &alice.token, env_id).await?;
    // the fresh agent's hello replaces the connection (one agent per
    // deployment); the same status stream carries the new `agent_connected`
    await_status(&mut statuses, "agent_connected", Duration::from_secs(60)).await?;
    let reconnect_id = Uuid::now_v7();
    publish_bridge(
        stack,
        &alice_minter,
        deployment_id,
        "message",
        reconnect_id,
        json!({ "content": "after the reconnect" }),
    )
    .await?;
    let reply = await_reply(&mut replies, reconnect_id, Duration::from_secs(60)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "the reconnected agent serves: {reply}"
    );
    poll(
        "the reconnected agent's output",
        Duration::from_secs(30),
        async || match tokio::time::timeout(Duration::from_millis(500), outputs.next()).await {
            Ok(Some(Ok(received))) => Ok(received.envelope.payload["chunk"]
                .as_str()
                .is_some_and(|chunk| chunk.contains("agent turn 1: after the reconnect"))
                .then_some(())),
            _ => Ok(None),
        },
    )
    .await?;

    // --- the renewal: the bridge re-minted its user JWT at half-life -----
    // the deployment user TTL is 20s in this stack and the scenario has run
    // longer than that: the bridge's renewal loop must have renewed through
    // iam's possession-proof route — the audit trail is the honest surface
    poll(
        "the bridge's credential renewal on the audit trail",
        Duration::from_secs(60),
        async || {
            let response = stack
                .client()
                .get(format!("{}/v0/audit?limit=500", stack.iam_base))
                .bearer_auth(&stack.admin.token)
                .send()
                .await?;
            let audit: Value = response.json().await?;
            let renewed = audit["entries"].as_array().is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry["action"].as_str() == Some("iam.deployment_credential.renew")
                        && entry["resource"]
                            .as_str()
                            .is_some_and(|resource| resource.contains(&deployment_id.to_string()))
                })
            });
            Ok(renewed.then_some(()))
        },
    )
    .await?;

    // --- the stop: graceful through the bridge, then the credential
    // revoke, then the forced cleanup --------------------------------------
    let response = stack
        .client()
        .post(format!("{}/v0/agents/{run_id}/stop", stack.launcher_base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "the stop is accepted: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    assert_eq!(dto["status"].as_str(), Some("stopped"), "the run stopped");
    poll(
        "the d1 environment's disappearance",
        Duration::from_secs(60),
        async || {
            let leftovers = env_leftovers(&stack.docker, env_id).await?;
            Ok(leftovers.is_empty().then_some(leftovers))
        },
    )
    .await?;
    println!("the d1 deployment stopped gracefully and left nothing");
    Ok(())
}

/// A second launcher replica over the same store and real services, used
/// to prove a live deployment is never reclaimed after its first turn.
fn peer_launcher(
    stack: &Stack,
    replica_id: &str,
) -> TestResult<aioverload_launcher::launch::Launcher> {
    let mut config = common::test_config(
        &stack.iam_base,
        &stack.nats_url,
        &stack.sandbox_base,
        &stack.harness_base,
        &stack.signing_public,
        &stack.launcher_db_url,
        None,
    );
    config.replica.id = replica_id.to_string();
    config.replica.lease_ttl_ms = 3_000;
    config.replica.heartbeat_interval_ms = 500;
    config.sandbox.service_token = Some(stack.admin.token.clone());
    let registry = aioverload_launcher::config::HarnessRegistry::assemble(&config.catalog)?;
    let iam = aioverload_launcher::IamClient::new(
        &stack.iam_base,
        Duration::from_secs(2),
        Duration::from_secs(5),
    )?;
    Ok(aioverload_launcher::launch::Launcher::new(
        stack.store.clone(),
        iam,
        registry,
        Arc::new(config),
        aioverload_launcher::launch::LauncherEvents::connected(stack.bus.clone()),
        None,
    ))
}

async fn run_lease(stack: &Stack, run_id: Uuid) -> TestResult<(String, i64, bool)> {
    let row: (Option<String>, i64, bool) = sqlx::query_as(
        "SELECT owner_replica_id, fencing_epoch, COALESCE(lease_until > now(), false) FROM runs WHERE id = $1",
    )
    .bind(run_id)
    .fetch_one(stack.store.pool())
    .await?;
    Ok((row.0.unwrap_or_default(), row.1, row.2))
}

/// The D2 scenario: the platform's own harness behind the bridge, the
/// session owned by the deployment owner through the chained delegation.
#[allow(clippy::too_many_lines)]
async fn scenario_d2(stack: &Stack, forwarder: &str, model: &AnswerModel) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let bob = stack.exchange_password(BOB_NAME, BOB_PASSWORD).await?;

    // --- the caller creates the X→D delegation (the route is
    // self-resource: only the owner delegates), then composes -------------
    let response = stack
        .client()
        .post(format!("{}/v0/delegations", stack.iam_base))
        .bearer_auth(&alice.token)
        .json(&json!({
            "agent_name": "deployment-d2",
            "scopes": ["events.agent"],
            "ttl_seconds": 3600,
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "the delegation is created: {}",
        response.text().await?
    );
    let delegation: Value = response.json().await?;
    let delegation_id: Uuid = delegation["delegation_id"]
        .as_str()
        .expect("the delegation id")
        .parse()?;

    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(&alice.token)
        .json(&json!({
            "harness": "ours",
            "prompt": "the d2 deployment's first prompt",
            // the agent identity derives from the delegation inside iam
            // (ADR-0021 §3) — a caller-supplied agent_id is rejected by the
            // contract
            "deployment": {
                "shape": "d2",
                "delegation_id": delegation_id,
            },
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "the d2 composition is accepted: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    let run_id: Uuid = dto["id"].as_str().expect("the run id").parse()?;
    let env_id: Uuid = dto["env_id"].as_str().expect("the env id").parse()?;
    let session_id: Uuid = dto["session_id"]
        .as_str()
        .expect("the d2 session id")
        .parse()?;
    let deployment_id: Uuid = dto["deployment_id"]
        .as_str()
        .expect("the deployment id")
        .parse()?;

    // --- the harness recorded the OWNER, not the deployment principal ----
    let harness_store = stack
        .harness_store
        .clone()
        .expect("the integrated stack boots the real harness");
    let session = harness_store.get_session(session_id).await?;
    assert_eq!(
        session.principal_id, alice.principal_id,
        "the chained exchange's on-behalf-of makes the harness record the owner"
    );

    // the record carries the coordinates, never the credential — and no
    // agent id: the launcher never learns the identity iam derived from the
    // delegation (ADR-0021 §3)
    let record = stack
        .store
        .deployment(deployment_id)
        .await?
        .expect("the deployment record");
    assert_eq!(record.agent_id, None);
    assert_eq!(record.delegation_id, Some(delegation_id));
    assert_eq!(record.session_id, Some(session_id));

    // no org-admin provisioning happened anywhere: the agent's API key was
    // created by iam inside the provision route, so the audit trail holds
    // no api-key creation at all (the suite boots a fresh iam database)
    let response = stack
        .client()
        .get(format!("{}/v0/audit?limit=500", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .send()
        .await?;
    let audit: Value = response.json().await?;
    let apikey_creations = audit["entries"]
        .as_array()
        .map(|entries| {
            entries
                .iter()
                .filter(|entry| entry["action"].as_str() == Some("iam.apikey.create"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        apikey_creations, 0,
        "no org-admin API-key provisioning call happened: {audit}"
    );

    // --- the wiring and the bridge boot ----------------------------------
    wire_and_boot_bridge(stack, forwarder, env_id, deployment_id).await?;

    // --- the monitor's prompt ran the first turn --------------------------
    // the run stays `running` — a deployment is long-lived; the turn's
    // events are the proof the prompt was served
    poll(
        "the d2 prompt turn's events on the run",
        Duration::from_secs(120),
        async || {
            let events = stack.store.replay(run_id, 0).await?;
            Ok(events
                .iter()
                .any(|sequenced| {
                    sequenced.event.kind == "agent_message"
                        && sequenced.event.data["content"]
                            .as_str()
                            .is_some_and(|content| content.contains(ANSWER))
                })
                .then_some(()))
        },
    )
    .await?;
    let run = stack.store.run(run_id).await?.expect("the run record");
    assert_eq!(
        run.status,
        aioverload_launcher::state::RunStatus::Running,
        "the deployment's run stays running until the stop"
    );

    // --- the answered turn does NOT end the deployment's lease ------------
    // Past one full TTL after the first turn answered, the long-lived D2
    // deployment must still be renewing its lease: a peer's reconcile leaves
    // the run running, its epoch untouched, and its environment intact.
    tokio::time::sleep(Duration::from_millis(4_000)).await;
    assert_eq!(
        run_lease(stack, run_id).await?,
        ("deployment-daemon".to_string(), 1, true),
        "the D2 holder kept renewing past the initial TTL after the turn answered"
    );
    let peer = peer_launcher(stack, "deployment-peer")?;
    assert_eq!(
        peer.reconcile().await?,
        0,
        "a peer never reclaims a live D2 deployment whose first turn answered"
    );
    assert_eq!(
        stack
            .store
            .run(run_id)
            .await?
            .expect("the run record")
            .status,
        aioverload_launcher::state::RunStatus::Running,
        "the D2 run is still running after the peer's reconcile"
    );
    assert_eq!(
        run_lease(stack, run_id).await?.1,
        1,
        "no adoption bumped the fencing epoch"
    );
    assert!(
        !env_leftovers(&stack.docker, env_id).await?.is_empty(),
        "the live D2 environment survives a peer's reconcile"
    );

    // --- message/output over the bridge face ------------------------------
    let mut replies = tap(stack, deployment_id, "reply").await?;
    let mut outputs = tap(stack, deployment_id, "output").await?;
    let alice_minter = minter(stack, &alice.token);
    let calls_before = model.calls();
    let command_id = Uuid::now_v7();
    publish_bridge(
        stack,
        &alice_minter,
        deployment_id,
        "message",
        command_id,
        json!({ "content": "one more turn" }),
    )
    .await?;
    let reply = await_reply(&mut replies, command_id, Duration::from_secs(120)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "the bridge relayed the message to the harness session: {reply}"
    );
    poll(
        "the turn's output on the deployment's output subject",
        Duration::from_secs(60),
        async || match tokio::time::timeout(Duration::from_millis(500), outputs.next()).await {
            Ok(Some(Ok(received))) => {
                let payload = received.envelope.payload.clone();
                Ok(payload.to_string().contains(ANSWER).then_some(payload))
            }
            _ => Ok(None),
        },
    )
    .await?;
    assert_eq!(
        model.calls(),
        calls_before + 1,
        "the relayed message ran exactly one model turn"
    );

    // --- a duplicate replays from the harness journal: no second turn -----
    let duplicate_id = Uuid::now_v7();
    let mut duplicate = EventEnvelope::new(
        "deployment-tests".to_string(),
        json!({ "content": "one more turn" }),
    );
    duplicate.id = duplicate_id;
    let duplicate = duplicate.with_correlation_id(duplicate_id);
    publish_bridge(
        stack,
        &alice_minter,
        deployment_id,
        "message",
        duplicate_id,
        duplicate.payload.clone(),
    )
    .await?;
    let reply = await_reply(&mut replies, duplicate_id, Duration::from_secs(120)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "the first send: {reply}"
    );
    republish_bridge(stack, &alice_minter, deployment_id, "message", &duplicate).await?;
    let replayed = await_reply(&mut replies, duplicate_id, Duration::from_secs(120)).await?;
    assert!(
        replayed["outcome"]["Ok"].is_object(),
        "the duplicate replays: {replayed}"
    );
    assert_eq!(
        model.calls(),
        calls_before + 2,
        "the duplicate ran no second model turn"
    );

    // --- the foreign principal is denied -----------------------------------
    let bob_minter = minter(stack, &bob.token);
    let foreign_id = Uuid::now_v7();
    publish_bridge(
        stack,
        &bob_minter,
        deployment_id,
        "message",
        foreign_id,
        json!({ "content": "bob was here" }),
    )
    .await?;
    let denied = await_reply(&mut replies, foreign_id, Duration::from_secs(10)).await;
    assert!(
        denied.is_err(),
        "a foreign command gets no reply on the durable face: {denied:?}"
    );
    wait_for_deny(
        stack,
        &bob.principal_id.to_string(),
        "bridge.deployments.message",
    )
    .await?;

    // --- the deployment credential lives in the bridge alone ----------------
    // (the d2 environment's toolset is busybox: the probe is a shell one)
    let absence = probe_env(
        stack,
        &alice.token,
        env_id,
        vec![
            "sh".to_string(),
            "-c".to_string(),
            "env | grep -E 'BRIDGE|API_KEY' || echo credential-vars=none".to_string(),
        ],
    )
    .await?;
    assert!(
        absence.contains("credential-vars=none"),
        "the d2 environment's toolset holds no deployment credential: {absence}"
    );

    // --- the stop: graceful through the bridge, forced cleanup after --------
    let response = stack
        .client()
        .post(format!("{}/v0/agents/{run_id}/stop", stack.launcher_base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "the stop is accepted: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    assert_eq!(dto["status"].as_str(), Some("stopped"));
    poll(
        "the d2 environment's disappearance",
        Duration::from_secs(60),
        async || {
            let leftovers = env_leftovers(&stack.docker, env_id).await?;
            Ok(leftovers.is_empty().then_some(leftovers))
        },
    )
    .await?;
    assert!(
        !run_lease(stack, run_id).await?.2,
        "the stop released the D2 run's lease"
    );
    assert_eq!(
        peer.reconcile().await?,
        0,
        "a stopped D2 deployment is never reclaimed"
    );
    println!("the d2 deployment stopped gracefully and left nothing");
    Ok(())
}

/// The create idempotence of a deployment (ADR-0016, ADR-0020): an
/// identical retry with the same run id replays the current run — 200, no
/// second environment, no second deployment — a different spec with the
/// same run id is a 409, and the record's primary keys stay
/// defense-in-depth, never the answer. (The crash half of the discipline —
/// a crashed creator is reconciled, never silently re-run — is the shared
/// journal's, proven by the idempotence suite.)
async fn scenario_idempotent_compose(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let run_id = Uuid::now_v7();
    let body = json!({
        "harness": "ours",
        "profile": "d1",
        "prompt": "the idempotent deployment",
        "run_id": run_id,
        "deployment": { "shape": "d1" },
    });
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(&alice.token)
        .json(&body)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "the first compose is created: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    let env_id: Uuid = dto["env_id"].as_str().expect("the env id").parse()?;
    let deployment_id: Uuid = dto["deployment_id"]
        .as_str()
        .expect("the deployment id")
        .parse()?;

    // the identical retry replays the current run: 200, same everything
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(&alice.token)
        .json(&body)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "the identical retry replays: {}",
        response.text().await?
    );
    let replayed: Value = response.json().await?;
    assert_eq!(replayed["id"], run_id.to_string());
    assert_eq!(replayed["deployment_id"], deployment_id.to_string());
    assert_eq!(
        replayed["env_id"],
        env_id.to_string(),
        "no second environment was created"
    );
    // exactly one deployment record and one bridge container exist
    let record = stack
        .store
        .deployment_for_run(run_id)
        .await?
        .expect("the one deployment record");
    assert_eq!(record.deployment_id, deployment_id);
    bridge_container(&stack.docker, env_id).await?;

    // a different spec with the same run id is a conflict
    let mut conflict = body.clone();
    conflict["prompt"] = json!("a different prompt");
    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(&alice.token)
        .json(&conflict)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CONFLICT,
        "a different spec with the same run id conflicts: {}",
        response.text().await?
    );

    // the stop destroys the one environment; the never-wired bridge makes
    // the graceful leg time out bounded — the forced cleanup still answers
    let response = stack
        .client()
        .post(format!("{}/v0/agents/{run_id}/stop", stack.launcher_base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    poll(
        "the idempotent deployment's disappearance",
        Duration::from_secs(60),
        async || {
            let leftovers = env_leftovers(&stack.docker, env_id).await?;
            Ok(leftovers.is_empty().then_some(leftovers))
        },
    )
    .await?;
    println!("the deployment create is idempotent: replay 200, conflict 409, one environment");
    Ok(())
}

/// Provisions a throwaway D1 credential through iam's real route — the
/// cross-denial probes authenticate with exactly what a bridge holds,
/// without touching a running deployment's bridge-only material.
async fn provision_probe_credential(
    stack: &Stack,
    token: &str,
    deployment_id: Uuid,
) -> TestResult<(String, String)> {
    let response = stack
        .client()
        .post(format!("{}/v0/deployment-credentials", stack.iam_base))
        .bearer_auth(token)
        .json(&json!({ "deployment_id": deployment_id, "shape": "d1" }))
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    assert_eq!(
        status,
        reqwest::StatusCode::CREATED,
        "the probe credential provisions: {body}"
    );
    Ok((
        body["jwt"].as_str().expect("the jwt").to_string(),
        body["seed"].as_str().expect("the seed").to_string(),
    ))
}

/// The per-deployment confinement proof on the operator-mode bus
/// (ADR-0021): two IAM-provisioned deployment credentials, and the server's
/// own `-ERR` lines prove each is confined to its own deployment subtree —
/// a publish on the other deployment's subjects and a subscribe outside the
/// bridge subtree are refused by name, while the own subtree works.
async fn scenario_cross_denial(stack: &Stack) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;
    let port = stack
        .nats_url
        .rsplit(':')
        .next()
        .ok_or("the nats URL carries no port")?
        .to_string();
    let deployment_a = Uuid::now_v7();
    let deployment_b = Uuid::now_v7();
    let (jwt_a, seed_a) = provision_probe_credential(stack, &alice.token, deployment_a).await?;
    let (jwt_b, seed_b) = provision_probe_credential(stack, &alice.token, deployment_b).await?;

    // the positive control: A publishes on its own event subtree
    let own = jwt_probe(
        &port,
        &jwt_a,
        &seed_a,
        &format!("PUB bridge.v0.deployment.{deployment_a}.evt.status 2\r\nhi"),
    )
    .await?;
    assert_eq!(own, None, "A publishes on its own subtree: {own:?}");

    // A's credential is refused on B's subjects — publish and subscribe
    let cross_publish = jwt_probe(
        &port,
        &jwt_a,
        &seed_a,
        &format!("PUB bridge.v0.deployment.{deployment_b}.evt.status 2\r\nhi"),
    )
    .await?;
    assert!(
        cross_publish
            .as_deref()
            .is_some_and(|line| line.contains("Permissions Violation")),
        "A's credential is refused on B's subjects by the server: {cross_publish:?}"
    );
    let cross_subscribe = jwt_probe(
        &port,
        &jwt_a,
        &seed_a,
        &format!("SUB bridge.v0.deployment.{deployment_b}.cmd.> 1"),
    )
    .await?;
    assert!(
        cross_subscribe
            .as_deref()
            .is_some_and(|line| line.contains("Permissions Violation")),
        "A's credential cannot subscribe to B's commands: {cross_subscribe:?}"
    );
    // and B's credential is refused on A's — the denial is symmetric
    let cross_back = jwt_probe(
        &port,
        &jwt_b,
        &seed_b,
        &format!("PUB bridge.v0.deployment.{deployment_a}.evt.status 2\r\nhi"),
    )
    .await?;
    assert!(
        cross_back
            .as_deref()
            .is_some_and(|line| line.contains("Permissions Violation")),
        "B's credential is refused on A's subjects by the server: {cross_back:?}"
    );

    // outside the bridge subtree entirely: refused by name
    let foreign = jwt_probe(
        &port,
        &jwt_a,
        &seed_a,
        &format!("PUB launcher.v0.run.{}.cmd.create 2\r\nhi", Uuid::now_v7()),
    )
    .await?;
    assert!(
        foreign
            .as_deref()
            .is_some_and(|line| line.contains("Permissions Violation")),
        "a publish outside the bridge subtree is refused by the server: {foreign:?}"
    );
    // the platform pre-creates the streams: a deployment credential may
    // INFO them, never CREATE them
    let stream_create = jwt_probe(
        &port,
        &jwt_a,
        &seed_a,
        "PUB $JS.API.STREAM.CREATE.BRIDGE_CMD 2\r\nhi",
    )
    .await?;
    assert!(
        stream_create
            .as_deref()
            .is_some_and(|line| line.contains("Permissions Violation")),
        "a deployment credential cannot create streams: {stream_create:?}"
    );
    println!("the per-deployment credentials are confined to their own subtrees (server-enforced)");
    Ok(())
}

/// The transport cut (ADR-0021 §7): revoking one deployment's credential
/// disconnects its bridge live while the other deployment keeps working —
/// and the stop after a revoke still cleans up (the revoke is idempotent).
async fn scenario_revoke(stack: &Stack, forwarder: &str) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;

    // two live D1 deployments
    let mut deployments = Vec::new();
    for name in ["revoke-a", "revoke-b"] {
        let response = stack
            .client()
            .post(format!("{}/v0/agents", stack.launcher_base))
            .bearer_auth(&alice.token)
            .json(&json!({
                "harness": "ours",
                "profile": "d1",
                "prompt": format!("the {name} deployment"),
                "deployment": { "shape": "d1" },
            }))
            .send()
            .await?;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::CREATED,
            "the {name} composition is accepted: {}",
            response.text().await?
        );
        let dto: Value = response.json().await?;
        let run_id: Uuid = dto["id"].as_str().expect("the run id").parse()?;
        let env_id: Uuid = dto["env_id"].as_str().expect("the env id").parse()?;
        let deployment_id: Uuid = dto["deployment_id"]
            .as_str()
            .expect("the deployment id")
            .parse()?;
        wire_and_boot_bridge(stack, forwarder, env_id, deployment_id).await?;
        // the agent dials its bridge: the status subscription precedes the
        // start so the one-shot `agent_connected` cannot be missed
        let mut statuses = tap(stack, deployment_id, "status").await?;
        start_agent(stack, &alice.token, env_id).await?;
        await_status(&mut statuses, "agent_connected", Duration::from_secs(60)).await?;
        deployments.push((run_id, env_id, deployment_id));
    }
    let (_, _env_a, deployment_a) = deployments[0];
    let (_, _env_b, deployment_b) = deployments[1];

    // both agents answer before the cut
    let mut replies_a = tap(stack, deployment_a, "reply").await?;
    let mut replies_b = tap(stack, deployment_b, "reply").await?;
    let alice_minter = minter(stack, &alice.token);
    let before_a = Uuid::now_v7();
    publish_bridge(
        stack,
        &alice_minter,
        deployment_a,
        "message",
        before_a,
        json!({ "content": "before the cut" }),
    )
    .await?;
    let reply = await_reply(&mut replies_a, before_a, Duration::from_secs(60)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "A answers before the cut: {reply}"
    );

    // the explicit revoke of A — the immediate cut, separate from any stop
    let response = stack
        .client()
        .post(format!(
            "{}/v0/deployment-credentials/{deployment_a}/revoke",
            stack.iam_base
        ))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::NO_CONTENT,
        "the revoke is accepted: {}",
        response.text().await?
    );

    // B keeps working — the full roundtrip also gives the transport push
    // its bounded moment to land
    let after_b = Uuid::now_v7();
    publish_bridge(
        stack,
        &alice_minter,
        deployment_b,
        "message",
        after_b,
        json!({ "content": "after the cut" }),
    )
    .await?;
    let reply = await_reply(&mut replies_b, after_b, Duration::from_secs(60)).await?;
    assert!(
        reply["outcome"]["Ok"].is_object(),
        "B keeps working after A's revocation: {reply}"
    );

    // A's bridge is cut: a new command sits unanswered
    let after_a = Uuid::now_v7();
    publish_bridge(
        stack,
        &alice_minter,
        deployment_a,
        "message",
        after_a,
        json!({ "content": "after the cut" }),
    )
    .await?;
    let cut = await_reply(&mut replies_a, after_a, Duration::from_secs(10)).await;
    assert!(
        cut.is_err(),
        "A's revoked bridge never answers again: {cut:?}"
    );

    // the audit trail holds the revocation
    let response = stack
        .client()
        .get(format!("{}/v0/audit?limit=500", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .send()
        .await?;
    let audit: Value = response.json().await?;
    let revoked = audit["entries"].as_array().is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry["action"].as_str() == Some("iam.deployment_credential.revoke")
                && entry["resource"]
                    .as_str()
                    .is_some_and(|resource| resource.contains(&deployment_a.to_string()))
        })
    });
    assert!(revoked, "the revocation is on the audit trail: {audit}");

    // the stops still clean everything: A's graceful leg finds a cut
    // bridge (bounded), the idempotent revoke repairs/no-ops, the forced
    // destroy proceeds regardless
    for (run_id, env_id, _) in deployments {
        let response = stack
            .client()
            .post(format!("{}/v0/agents/{run_id}/stop", stack.launcher_base))
            .bearer_auth(&alice.token)
            .send()
            .await?;
        assert_eq!(
            response.status(),
            reqwest::StatusCode::OK,
            "the stop is accepted: {}",
            response.text().await?
        );
        poll(
            "a revoked deployment's disappearance",
            Duration::from_secs(60),
            async || {
                let leftovers = env_leftovers(&stack.docker, env_id).await?;
                Ok(leftovers.is_empty().then_some(leftovers))
            },
        )
        .await?;
    }
    println!("the revocation cut A live while B kept working; both cleaned up");
    Ok(())
}

/// The cleanup invariant: a dead bridge never blocks the forced R0
/// cleanup — the graceful leg warns and the destroy proceeds.
async fn scenario_dead_bridge(stack: &Stack, forwarder: &str) -> TestResult<()> {
    let alice = stack.exchange_password(ALICE_NAME, ALICE_PASSWORD).await?;

    let response = stack
        .client()
        .post(format!("{}/v0/agents", stack.launcher_base))
        .bearer_auth(&alice.token)
        .json(&json!({
            "harness": "ours",
            "profile": "d1",
            "prompt": "the dead-bridge deployment",
            "deployment": { "shape": "d1" },
        }))
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::CREATED,
        "the composition is accepted: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    let run_id: Uuid = dto["id"].as_str().expect("the run id").parse()?;
    let env_id: Uuid = dto["env_id"].as_str().expect("the env id").parse()?;
    let deployment_id: Uuid = dto["deployment_id"]
        .as_str()
        .expect("the deployment id")
        .parse()?;

    // the bridge boots (wired like the others), then dies before the stop
    wire_and_boot_bridge(stack, forwarder, env_id, deployment_id).await?;
    let bridge = bridge_container(&stack.docker, env_id).await?;
    stack
        .docker
        .stop_container(&bridge, None)
        .await
        .map_err(|e| format!("stopping the bridge failed: {e}"))?;

    let response = stack
        .client()
        .post(format!("{}/v0/agents/{run_id}/stop", stack.launcher_base))
        .bearer_auth(&alice.token)
        .send()
        .await?;
    assert_eq!(
        response.status(),
        reqwest::StatusCode::OK,
        "the stop is accepted with a dead bridge: {}",
        response.text().await?
    );
    let dto: Value = response.json().await?;
    assert_eq!(dto["status"].as_str(), Some("stopped"));
    poll(
        "the dead-bridge environment's disappearance",
        Duration::from_secs(60),
        async || {
            let leftovers = env_leftovers(&stack.docker, env_id).await?;
            Ok(leftovers.is_empty().then_some(leftovers))
        },
    )
    .await?;
    // the stop order held even with the bridge dead: the graceful leg
    // warned, the credential revoke landed, the forced destroy proceeded
    let response = stack
        .client()
        .get(format!("{}/v0/audit?limit=500", stack.iam_base))
        .bearer_auth(&stack.admin.token)
        .send()
        .await?;
    let audit: Value = response.json().await?;
    let revoked = audit["entries"].as_array().is_some_and(|entries| {
        entries.iter().any(|entry| {
            entry["action"].as_str() == Some("iam.deployment_credential.revoke")
                && entry["resource"]
                    .as_str()
                    .is_some_and(|resource| resource.contains(&deployment_id.to_string()))
        })
    });
    assert!(
        revoked,
        "the stop revoked the dead bridge's credential: {audit}"
    );
    println!("the forced cleanup ran with the bridge dead — nothing is left");
    Ok(())
}

/// The whole slice on one stack: D1, D2, and the dead-bridge cleanup.
#[tokio::test]
async fn the_deployment_slice() -> TestResult<()> {
    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?
        .negotiate_version()
        .await
        .map_err(|e| format!("no engine version: {e}"))?;
    let mut started: Vec<Container> = Vec::new();
    let model = AnswerModel::start("itest-model").await?;
    let run = Uuid::now_v7().simple().to_string();
    let forwarder = format!("launcher-test-iam-forward-{run}");
    // the throwaway registry holding the bridge image, started first: the
    // tweak pins the deployment config to its address. It stays OUT of
    // `started` — boot_datastores reads the Postgres and NATS ports by
    // index there — and joins the stack's containers after the boot.
    let registry = match start_registry(&docker, &format!("launcher-test-registry-{run}")).await {
        Ok(registry) => registry,
        Err(error) => {
            model.task.abort();
            return Err(error);
        }
    };
    let bridge_image = match push_bridge_image(&docker, &registry.port).await {
        Ok(reference) => reference,
        Err(error) => {
            remove_container(&docker, &registry.name).await;
            model.task.abort();
            return Err(error);
        }
    };
    let tweak = |config: &mut aioverload_launcher::config::LauncherConfig| {
        config.deployment.bridge_image = bridge_image.clone();
        config.deployment.nats_url = Some(format!("nats://{NATS_BUS_ALIAS}:4222"));
        config.deployment.iam_url = Some(format!("http://{IAM_BUS_ALIAS}:8080"));
        config.replica.id = "deployment-daemon".to_string();
        config.replica.lease_ttl_ms = 3_000;
        config.replica.heartbeat_interval_ms = 500;
        let mut d1 = aioverload_launcher::config::HarnessProfile::default();
        d1.manifest.toolsets = vec!["python-uv".to_string()];
        config.profiles.insert("d1".to_string(), d1);
    };
    let boot = boot_integrated_stack_with(
        &docker,
        &mut started,
        &IntegratedModel {
            base_url: model.base.clone(),
            profile_id: "itest-local".to_string(),
            model: "itest-model".to_string(),
        },
        aioverload_launcher::config::SandboxTransport::Http,
        aioverload_launcher::config::HarnessTransport::Nats,
        Some(&tweak),
        // operator-mode NATS (ADR-0021): every connection authenticates
        // with an account-signed user JWT — the services with
        // fixture-minted credentials, the bridges with their
        // per-deployment ones
        true,
    )
    .await;
    let mut stack = match boot {
        Ok(stack) => stack,
        Err(error) => {
            for container in &started {
                remove_container(&docker, &container.name).await;
            }
            remove_container(&docker, &registry.name).await;
            model.task.abort();
            return Err(error);
        }
    };
    // the registry joins the stack's containers: the Drop guard removes it
    // with the rest, and the zero-residue proof covers it
    stack.containers.push(registry);
    let engine = stack.docker.clone();
    let mut names: Vec<String> = stack
        .containers
        .iter()
        .map(|container| container.name.clone())
        .collect();
    names.push(forwarder.clone());
    let rollout_dir = stack.rollout_dir.clone();

    let result = async {
        // the iam reachability chain: host proxy (loopback iam → wildcard),
        // then the forwarder container the bus networks join — tracked by
        // the stack's Drop guard, so a panicking assertion leaks nothing
        let (proxy_port, proxy_task) = spawn_host_proxy(&stack.iam_base).await?;
        start_forwarder(&stack.docker, &forwarder, proxy_port).await?;
        stack.containers.push(Container {
            name: forwarder.clone(),
            port: String::new(),
        });
        let scenario = async {
            scenario_d1(&stack, &forwarder).await?;
            scenario_idempotent_compose(&stack).await?;
            scenario_d2(&stack, &forwarder, &model).await?;
            scenario_cross_denial(&stack).await?;
            scenario_revoke(&stack, &forwarder).await?;
            scenario_dead_bridge(&stack, &forwarder).await?;
            Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
        }
        .await;
        proxy_task.abort();
        scenario
    }
    .await;

    let teardown = stack.teardown().await;
    model.task.abort();
    teardown?;
    result?;
    common::assert_containers_gone(&engine, &names).await;
    if let Some(dir) = rollout_dir {
        let _ = std::fs::remove_dir_all(dir);
    }
    println!("the deployment slice ran end to end: d1, d2, dead-bridge cleanup");
    Ok(())
}
