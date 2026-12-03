//! Two deployments on one bus (ADR-0019 §4, §7), proven in two layers:
//!
//! 1. **The credential model, server-side** — the spike's test-rendered
//!    ACL config with one user per role, every assertion read from the
//!    server's own `-ERR`/`MSG` lines over raw sockets (the deterministic
//!    pattern: async clients surface permission errors asynchronously).
//!    Cross-deployment publish/subscribe is refused by name, the JetStream
//!    durable API is confined to the deployment's own durable, the D2
//!    harness-leg grants are exact, and a wrong password is refused.
//! 2. **The subject routing, end to end** — two in-process bridges with
//!    their per-deployment durables on one bus: caller A's commands reach
//!    agent A and never agent B, and stopping deployment A leaves
//!    deployment B fully working.
//!
//! **Named seam (events).** The positive layer runs on an unauthenticated
//! bus: async-nats 0.50 ignores `user:pass` URL userinfo (the CONNECT
//! message is built from `ConnectOptions` only — verified in its source
//! and empirically), and events' `BusOptions` carries no user/password
//! path (its credentials file is the nkeys/user_jwt shape, which needs the
//! deferred operator mode). So an `EventBus` cannot yet present a scoped
//! user/password credential — the small additive events change
//! (`BusOptions` user/password, or a `ConnectOptions` passthrough) is the
//! named follow-up that lets the bridge run under its scoped credential.
//! Until then the slice's buses are engine-internal Docker networks, and
//! the credential model is proven server-side by the probe layer.

mod common;

use std::time::Duration;

use aioverload_bridge::wire::Frame;
use aioverload_events::EventBus;
use common::*;
use futures::StreamExt;
use serde_json::json;
use uuid::Uuid;

/// The NATS server image.
const NATS_IMAGE: &str = "nats:2.12.4";

/// One rendered user.
struct NatsUser {
    /// The login.
    user: String,
    /// The password.
    password: String,
    /// The publish allow-list (empty = unrestricted).
    publish: Vec<String>,
    /// The subscribe allow-list (empty = unrestricted).
    subscribe: Vec<String>,
}

/// Renders the server config: every user with its exact permissions.
fn render_config(users: &[NatsUser]) -> String {
    let mut config = String::from("port: 4222\nauthorization {\n\ttimeout: 2\n\tusers: [\n");
    for user in users {
        if user.publish.is_empty() && user.subscribe.is_empty() {
            config.push_str(&format!(
                "\t\t{{user: \"{}\", password: \"{}\"}},\n",
                user.user, user.password
            ));
            continue;
        }
        let publish = user
            .publish
            .iter()
            .map(|subject| format!("\"{subject}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let subscribe = user
            .subscribe
            .iter()
            .map(|subject| format!("\"{subject}\""))
            .collect::<Vec<_>>()
            .join(", ");
        config.push_str(&format!(
            "\t\t{{user: \"{}\", password: \"{}\", permissions: {{\n\t\t\tpublish: {{allow: [{}]}},\n\t\t\tsubscribe: {{allow: [{}]}}\n\t\t}}}},\n",
            user.user, user.password, publish, subscribe
        ));
    }
    config.push_str("\t]\n}\n");
    config
}

/// Starts the ACL NATS with the rendered config uploaded before start
/// (the scratch image has no shell — the spike's tar pattern), with the
/// client port published for the in-process probes.
async fn start_acl_nats(
    docker: &bollard::Docker,
    name: &str,
    config: &str,
) -> TestResult<Container> {
    let mut pull = docker.create_image(
        Some(
            bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image(NATS_IMAGE)
                .build(),
        ),
        None,
        None,
    );
    while let Some(progress) = pull.next().await {
        progress.map_err(|e| format!("pulling {NATS_IMAGE} failed: {e}"))?;
    }
    docker
        .create_container(
            Some(
                bollard::query_parameters::CreateContainerOptionsBuilder::default()
                    .name(name)
                    .build(),
            ),
            bollard::models::ContainerCreateBody {
                image: Some(NATS_IMAGE.into()),
                cmd: Some(vec!["--config".into(), "/nats.conf".into(), "-js".into()]),
                host_config: Some(bollard::models::HostConfig {
                    port_bindings: Some(
                        std::iter::once((
                            "4222/tcp".to_string(),
                            Some(vec![bollard::models::PortBinding {
                                host_ip: Some("127.0.0.1".into()),
                                host_port: None,
                            }]),
                        ))
                        .collect(),
                    ),
                    ..bollard::models::HostConfig::default()
                }),
                ..bollard::models::ContainerCreateBody::default()
            },
        )
        .await
        .map_err(|e| format!("creating the ACL NATS container failed: {e}"))?;
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(config.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, "nats.conf", config.as_bytes())?;
    let archive = builder.into_inner()?;
    docker
        .upload_to_container(
            name,
            Some(
                bollard::query_parameters::UploadToContainerOptionsBuilder::default()
                    .path("/")
                    .build(),
            ),
            bollard::body_full(bytes::Bytes::from(archive)),
        )
        .await
        .map_err(|e| format!("uploading the NATS config failed: {e}"))?;
    docker.start_container(name, None).await?;
    let inspect = docker.inspect_container(name, None).await?;
    let port = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.clone())
        .and_then(|ports| ports.get("4222/tcp").cloned())
        .and_then(|bindings| bindings.and_then(|bindings| bindings.first().cloned()))
        .and_then(|binding| binding.host_port)
        .ok_or("the ACL NATS container has no published port")?;
    Ok(Container {
        name: name.to_string(),
        port,
    })
}

/// A raw-socket NATS client reading the server's own `-ERR`/`MSG` lines —
/// the deterministic denial probe (async clients surface permission errors
/// asynchronously; the PING/PONG flush makes them exact).
struct Probe {
    /// The write half.
    writer: tokio::net::tcp::OwnedWriteHalf,
    /// The read half.
    reader: tokio::io::BufReader<tokio::net::tcp::OwnedReadHalf>,
}

impl Probe {
    /// Connects and authenticates; a refused authentication is an error
    /// naming the server's line.
    async fn connect(addr: &str, user: &str, password: &str) -> TestResult<Self> {
        use tokio::io::AsyncWriteExt;
        let stream = tokio::net::TcpStream::connect(addr).await?;
        let (read, write) = stream.into_split();
        let mut probe = Probe {
            writer: write,
            reader: tokio::io::BufReader::new(read),
        };
        let banner = probe.read_line().await?;
        if !banner.starts_with("INFO") {
            return Err(format!("the server sent no INFO banner: {banner}").into());
        }
        probe
            .writer
            .write_all(
                format!(
                    "CONNECT {{\"user\":\"{user}\",\"pass\":\"{password}\",\"verbose\":false,\"name\":\"probe\"}}\r\nPING\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let line = probe.read_line().await?;
        if line != "PONG" {
            return Err(format!("the credentials were refused: {line}").into());
        }
        Ok(probe)
    }

    /// Reads one line, bounded.
    async fn read_line(&mut self) -> TestResult<String> {
        use tokio::io::AsyncBufReadExt;
        let mut line = String::new();
        let read =
            tokio::time::timeout(Duration::from_secs(5), self.reader.read_line(&mut line)).await;
        match read {
            Ok(Ok(_)) => Ok(line.trim().to_string()),
            Ok(Err(e)) => Err(format!("reading the server failed: {e}").into()),
            Err(_) => Err("the server never answered".into()),
        }
    }

    /// Publishes one message and expects the server to refuse it by name.
    /// The trailing PONG of the flush is consumed, so the next assertion
    /// reads its own answer.
    async fn expect_pub_denied(&mut self, subject: &str) -> TestResult<String> {
        use tokio::io::AsyncWriteExt;
        self.writer
            .write_all(format!("PUB {subject} 1\r\nx\r\nPING\r\n").as_bytes())
            .await?;
        let line = self.read_line().await?;
        if !line.starts_with("-ERR") {
            return Err(format!("the publish to `{subject}` was not refused: {line}").into());
        }
        let pong = self.read_line().await?;
        if pong != "PONG" {
            return Err(format!("the flush after the refused publish answered: {pong}").into());
        }
        Ok(line)
    }

    /// Publishes one message and expects it accepted (no `-ERR` before the
    /// PONG).
    async fn expect_pub_allowed(&mut self, subject: &str) -> TestResult<()> {
        use tokio::io::AsyncWriteExt;
        self.writer
            .write_all(format!("PUB {subject} 1\r\nx\r\nPING\r\n").as_bytes())
            .await?;
        let line = self.read_line().await?;
        if line != "PONG" {
            return Err(format!("the publish to `{subject}` was refused: {line}").into());
        }
        Ok(())
    }

    /// Subscribes and expects the server to refuse it by name. The
    /// trailing PONG of the flush is consumed, so the next assertion reads
    /// its own answer.
    async fn expect_sub_denied(&mut self, subject: &str) -> TestResult<String> {
        use tokio::io::AsyncWriteExt;
        self.writer
            .write_all(format!("SUB {subject} 1\r\nPING\r\n").as_bytes())
            .await?;
        let line = self.read_line().await?;
        if !line.starts_with("-ERR") {
            return Err(format!("the subscribe to `{subject}` was not refused: {line}").into());
        }
        let pong = self.read_line().await?;
        if pong != "PONG" {
            return Err(format!("the flush after the refused subscribe answered: {pong}").into());
        }
        Ok(line)
    }

    /// Subscribes and expects it accepted.
    async fn expect_sub_allowed(&mut self, subject: &str) -> TestResult<()> {
        use tokio::io::AsyncWriteExt;
        self.writer
            .write_all(format!("SUB {subject} 1\r\nPING\r\n").as_bytes())
            .await?;
        let line = self.read_line().await?;
        if line != "PONG" {
            return Err(format!("the subscribe to `{subject}` was refused: {line}").into());
        }
        Ok(())
    }

    /// The loopback: subscribes and publishes on an allowed subject and
    /// reads its own message back — the credential round-trips, not just
    /// authenticates.
    async fn expect_loopback(&mut self, subject: &str) -> TestResult<()> {
        use tokio::io::AsyncWriteExt;
        self.writer
            .write_all(
                format!("SUB {subject} 1\r\nPUB {subject} 5\r\nhello\r\nPING\r\n").as_bytes(),
            )
            .await?;
        let mut looped = false;
        for _ in 0..10 {
            let line = self.read_line().await?;
            if line.starts_with("MSG") {
                let payload = self.read_line().await?;
                looped = payload == "hello";
                break;
            }
            if line.starts_with("-ERR") {
                return Err(format!("the loopback on `{subject}` was refused: {line}").into());
            }
        }
        if !looped {
            return Err(format!("the allowed publish on `{subject}` never looped back").into());
        }
        Ok(())
    }
}

/// The bridge user's exact grants for one deployment.
fn bridge_grants(deployment_id: Uuid, stream: &str) -> (Vec<String>, Vec<String>) {
    let durable = format!("bridge-cmd-{deployment_id}");
    (
        vec![
            format!("bridge.v0.deployment.{deployment_id}.evt.>"),
            "iam.v0.audit.>".to_string(),
            format!("$JS.API.STREAM.INFO.{stream}"),
            format!("$JS.API.CONSUMER.INFO.{stream}.{durable}"),
            format!("$JS.API.CONSUMER.DURABLE.CREATE.{stream}.{durable}"),
            format!("$JS.API.CONSUMER.MSG.NEXT.{stream}.{durable}"),
        ],
        vec![
            format!("bridge.v0.deployment.{deployment_id}.cmd.>"),
            "_INBOX.>".to_string(),
        ],
    )
}

/// The caller user's exact grants for one deployment.
fn caller_grants(deployment_id: Uuid) -> (Vec<String>, Vec<String>) {
    (
        vec![format!("bridge.v0.deployment.{deployment_id}.cmd.>")],
        vec![
            format!("bridge.v0.deployment.{deployment_id}.evt.>"),
            "_INBOX.>".to_string(),
        ],
    )
}

/// The ACL matrix, read from the server's own lines: every
/// cross-deployment and wildcard attempt is refused by name, the
/// JetStream durable API is confined to the deployment's own durable, the
/// D2 harness-leg grants are exact, the allowed paths loop back, and a
/// wrong password is refused.
#[tokio::test]
async fn the_acl_matrix_refuses_cross_deployment_access_by_name() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let docker = bollard::Docker::connect_with_defaults()?;
    let mut cleanup = Cleanup::new(docker.clone());

    let deployment_a = Uuid::now_v7();
    let deployment_b = Uuid::now_v7();
    let session_d2 = Uuid::now_v7();
    let stream = format!("BRIDGE_CMD_{run}");
    let password = |name: &str| format!("{name}-{}", Uuid::now_v7().simple());
    let (bridge_a_pub, bridge_a_sub) = bridge_grants(deployment_a, &stream);
    let (bridge_b_pub, bridge_b_sub) = bridge_grants(deployment_b, &stream);
    let (caller_a_pub, caller_a_sub) = caller_grants(deployment_a);
    let (caller_b_pub, caller_b_sub) = caller_grants(deployment_b);
    let bridge_a_password = password("bridge-a");
    let bridge_b_password = password("bridge-b");
    let caller_a_password = password("caller-a");
    let caller_b_password = password("caller-b");
    let bridge_d2_password = password("bridge-d2");
    let operator_password = password("operator");
    let users = vec![
        NatsUser {
            user: "operator".to_string(),
            password: operator_password.clone(),
            publish: vec![],
            subscribe: vec![],
        },
        NatsUser {
            user: "bridge-a".to_string(),
            password: bridge_a_password.clone(),
            publish: bridge_a_pub,
            subscribe: bridge_a_sub,
        },
        NatsUser {
            user: "bridge-b".to_string(),
            password: bridge_b_password.clone(),
            publish: bridge_b_pub,
            subscribe: bridge_b_sub,
        },
        NatsUser {
            user: "caller-a".to_string(),
            password: caller_a_password.clone(),
            publish: caller_a_pub,
            subscribe: caller_a_sub,
        },
        NatsUser {
            user: "caller-b".to_string(),
            password: caller_b_password.clone(),
            publish: caller_b_pub,
            subscribe: caller_b_sub,
        },
        NatsUser {
            user: "bridge-d2".to_string(),
            password: bridge_d2_password.clone(),
            publish: vec![format!("harness.v0.session.{session_d2}.cmd.>")],
            subscribe: vec![
                format!("harness.v0.session.{session_d2}.evt.>"),
                "_INBOX.>".to_string(),
            ],
        },
    ];
    let nats = start_acl_nats(
        &docker,
        &format!("bridge-iso-nats-{run}"),
        &render_config(&users),
    )
    .await?;
    cleanup.track(&nats.name);
    let addr = format!("127.0.0.1:{}", nats.port);

    // the operator has full access
    let mut probe = Probe::connect(&addr, "operator", &operator_password).await?;
    probe
        .expect_loopback(&format!("bridge.v0.deployment.{deployment_a}.evt.status"))
        .await?;

    // bridge-a: its own subtree works, everything else is refused by name.
    // (No loopback here by design: the bridge publishes evt and subscribes
    // cmd — no subject overlap; only the operator loops back.)
    let mut probe = Probe::connect(&addr, "bridge-a", &bridge_a_password).await?;
    probe
        .expect_pub_allowed(&format!("bridge.v0.deployment.{deployment_a}.evt.output"))
        .await?;
    probe
        .expect_sub_allowed(&format!("bridge.v0.deployment.{deployment_a}.cmd.>"))
        .await?;
    probe.expect_pub_allowed("iam.v0.audit.allow").await?;
    // the JetStream durable API: its own durable is allowed, B's is refused
    probe
        .expect_pub_allowed(&format!(
            "$JS.API.CONSUMER.MSG.NEXT.{stream}.bridge-cmd-{deployment_a}"
        ))
        .await?;
    let denied = probe
        .expect_pub_denied(&format!(
            "$JS.API.CONSUMER.MSG.NEXT.{stream}.bridge-cmd-{deployment_b}"
        ))
        .await?;
    assert!(denied.contains("Permissions"), "refused by name: {denied}");
    // cross-deployment data subjects are refused by name
    let denied = probe
        .expect_pub_denied(&format!("bridge.v0.deployment.{deployment_b}.evt.output"))
        .await?;
    assert!(denied.contains("Permissions"), "refused by name: {denied}");
    let denied = probe
        .expect_sub_denied(&format!("bridge.v0.deployment.{deployment_b}.cmd.>"))
        .await?;
    assert!(denied.contains("Permissions"), "refused by name: {denied}");
    let denied = probe.expect_sub_denied("bridge.v0.deployment.>").await?;
    assert!(
        denied.contains("Permissions"),
        "the wildcard is refused: {denied}"
    );
    let denied = probe
        .expect_pub_denied(&format!("harness.v0.session.{session_d2}.cmd.message"))
        .await?;
    assert!(
        denied.contains("Permissions"),
        "the harness leg is not bridge-a's: {denied}"
    );

    // caller-a: publish its commands, subscribe its events, nothing of B's
    let mut probe = Probe::connect(&addr, "caller-a", &caller_a_password).await?;
    probe
        .expect_pub_allowed(&format!("bridge.v0.deployment.{deployment_a}.cmd.message"))
        .await?;
    probe
        .expect_sub_allowed(&format!("bridge.v0.deployment.{deployment_a}.evt.reply"))
        .await?;
    let denied = probe
        .expect_pub_denied(&format!("bridge.v0.deployment.{deployment_b}.cmd.message"))
        .await?;
    assert!(denied.contains("Permissions"), "refused by name: {denied}");
    let denied = probe
        .expect_sub_denied(&format!("bridge.v0.deployment.{deployment_b}.evt.>"))
        .await?;
    assert!(denied.contains("Permissions"), "refused by name: {denied}");

    // the D2 user: its session's command leg works, another session's is refused
    let mut probe = Probe::connect(&addr, "bridge-d2", &bridge_d2_password).await?;
    probe
        .expect_pub_allowed(&format!("harness.v0.session.{session_d2}.cmd.message"))
        .await?;
    probe
        .expect_sub_allowed(&format!("harness.v0.session.{session_d2}.evt.>"))
        .await?;
    let denied = probe
        .expect_pub_denied(&format!(
            "harness.v0.session.{}.cmd.message",
            Uuid::now_v7()
        ))
        .await?;
    assert!(
        denied.contains("Permissions"),
        "another session is refused: {denied}"
    );

    // a wrong password is refused at CONNECT
    let wrong = Probe::connect(&addr, "bridge-a", "wrong-password").await;
    assert!(wrong.is_err(), "a wrong password is refused");
    Ok(())
}

/// The positive isolation on one bus: caller A's commands reach agent A
/// and never agent B, caller B's reach agent B, and stopping deployment A
/// leaves deployment B fully working. (The per-deployment durable filters
/// are the routing; the credential confinement is the probe layer above.)
#[tokio::test]
async fn caller_commands_never_cross_deployments_and_one_stop_leaves_the_other_working()
-> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let docker = bollard::Docker::connect_with_defaults()?;
    let mut cleanup = Cleanup::new(docker.clone());
    let postgres = start_container(
        &docker,
        &format!("bridge-iso2-pg-{run}"),
        POSTGRES_IMAGE,
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    cleanup.track(&postgres.name);
    let nats = start_nats(&docker, &format!("bridge-iso2-nats-{run}")).await?;
    cleanup.track(&nats.name);
    let nats_url = format!("nats://127.0.0.1:{}", nats.port);
    let iam = boot_iam(&nats_url, &postgres.port, &run).await?;
    let bus = EventBus::connect(nats_url.as_str()).await?;

    let deployment_a = Uuid::now_v7();
    let deployment_b = Uuid::now_v7();
    let stream = format!("BRIDGE_CMD_{run}");
    let evt_stream = format!("BRIDGE_EVT_{run}");
    let owner = create_principal(&iam, "owner", "owner-pass", &[]).await?;
    let bridge_a = boot_bridge_d1(
        &nats_url,
        &iam,
        deployment_a,
        owner.principal_id,
        &stream,
        &evt_stream,
        &format!("bridge-cmd-{deployment_a}"),
        true,
    )
    .await?;
    let bridge_b = boot_bridge_d1(
        &nats_url,
        &iam,
        deployment_b,
        owner.principal_id,
        &stream,
        &evt_stream,
        &format!("bridge-cmd-{deployment_b}"),
        true,
    )
    .await?;
    let mut agent_a = FakeAgent::connect(&bridge_a.agent_addr, deployment_a, "agent").await?;
    let mut agent_b = FakeAgent::connect(&bridge_b.agent_addr, deployment_b, "agent").await?;
    // let both agents register
    tokio::time::sleep(Duration::from_millis(300)).await;

    let minter = IamMinter::new(&iam.base, &owner.token);
    let subject_a = aioverload_events::command::command_subject(
        "bridge",
        aioverload_events::subject::Version::V0,
        "deployment",
        deployment_a.to_string(),
        "message",
    )?;
    let subject_b = aioverload_events::command::command_subject(
        "bridge",
        aioverload_events::subject::Version::V0,
        "deployment",
        deployment_b.to_string(),
        "message",
    )?;

    // caller → deployment A: the full round-trip; agent B saw nothing
    let command_id =
        publish_command(&bus, &minter, &subject_a, json!({ "content": "for A" })).await?;
    let frame = agent_a.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(frame, Frame::Message { command_id: id, .. } if id == command_id),
        "agent A got its command: {frame:?}"
    );
    let frame_b = agent_b.recv(Duration::from_secs(1)).await;
    assert!(frame_b.is_err(), "agent B saw nothing: {frame_b:?}");
    agent_a.send(&Frame::Done { command_id }).await?;
    let reply = await_reply(&bus, deployment_a, command_id, Duration::from_secs(5)).await?;
    assert_eq!(reply["outcome"]["Ok"]["done"], json!(true));

    // caller → deployment B: works independently
    let command_id_b =
        publish_command(&bus, &minter, &subject_b, json!({ "content": "for B" })).await?;
    let frame = agent_b.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(frame, Frame::Message { command_id: id, .. } if id == command_id_b),
        "agent B got its command: {frame:?}"
    );
    agent_b
        .send(&Frame::Done {
            command_id: command_id_b,
        })
        .await?;
    let reply = await_reply(&bus, deployment_b, command_id_b, Duration::from_secs(5)).await?;
    assert_eq!(reply["outcome"]["Ok"]["done"], json!(true));

    // stopping deployment A leaves deployment B fully working
    bridge_a.stop();
    let command_id =
        publish_command(&bus, &minter, &subject_a, json!({ "content": "anyone?" })).await?;
    let reply = await_reply(&bus, deployment_a, command_id, Duration::from_secs(3)).await;
    assert!(reply.is_err(), "deployment A is down: {reply:?}");

    let command_id_b = publish_command(
        &bus,
        &minter,
        &subject_b,
        json!({ "content": "still there?" }),
    )
    .await?;
    let frame = agent_b.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(frame, Frame::Message { command_id: id, .. } if id == command_id_b),
        "deployment B still works: {frame:?}"
    );
    agent_b
        .send(&Frame::Done {
            command_id: command_id_b,
        })
        .await?;
    let reply = await_reply(&bus, deployment_b, command_id_b, Duration::from_secs(5)).await?;
    assert_eq!(reply["outcome"]["Ok"]["done"], json!(true));
    bridge_b.stop();
    Ok(())
}
