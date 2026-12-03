//! The bridge command face against the real platform (ADR-0013, ADR-0016,
//! ADR-0019 §3): real NATS (JetStream WorkQueue + limits streams), real
//! Postgres, the real iam in-process — caller proofs minted by iam's own
//! `POST /v0/command-proofs`, the owner gate resolved from the bridge's
//! immutable config, decisions on iam's audit trail.
//!
//! The claims under test, per the round's brief:
//!
//! - the owner messages the agent: the command relays to the D1 agent, the
//!   outputs and the reply come back correlated and causally chained;
//! - a valid non-owner caller is denied by the owner gate — no reply, no
//!   agent frame, and the denial on iam's audit trail;
//! - a duplicate delivery executes once: the replayed reply is identical
//!   and the agent saw exactly one message frame;
//! - a disconnected caller resumes from the `BRIDGE_EVT` stream by
//!   re-attaching its durable consumer from the last ack;
//! - a down bridge fails the caller's bounded wait honestly, and the
//!   queued command is processed when the bridge returns;
//! - a proof minted for another subject is denied (the `aud` binding);
//! - a stop command relays to the agent and back.

mod common;

use std::time::Duration;

use aioverload_bridge::face;
use aioverload_bridge::wire::Frame;
use aioverload_events::command::{PROOF_HEADER, ProofMinter, payload_hash};
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_events::{EventBus, EventEnvelope};
use common::*;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// The stream names of the face tests (per-run, so parallel suites never
/// share a stream).
fn streams(run: &str) -> (String, String) {
    (format!("BRIDGE_CMD_{run}"), format!("BRIDGE_EVT_{run}"))
}

/// The command subject of one deployment.
fn command_subject_of(deployment_id: Uuid, verb: &str) -> Subject {
    aioverload_events::command::command_subject(
        "bridge",
        Version::V0,
        "deployment",
        deployment_id.to_string(),
        verb,
    )
    .expect("the command subject builds")
}

/// Republishes an exact envelope with a fresh proof and a fresh
/// `Nats-Msg-Id` — a duplicate delivery that bypasses the stream's own
/// dedup, so the bridge's in-memory dedup is what answers.
async fn republish_envelope(
    bus: &EventBus,
    minter: &IamMinter,
    subject: &aioverload_events::subject::Subject,
    envelope: &EventEnvelope<Value>,
) -> TestResult<()> {
    let payload = serde_json::to_vec(envelope)?;
    let hash = payload_hash(&payload);
    let proof = minter.mint(subject, &hash).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(PROOF_HEADER, proof.as_str());
    headers.insert(
        async_nats::header::NATS_MESSAGE_ID,
        Uuid::now_v7().to_string(),
    );
    bus.client()
        .publish_with_headers(subject.to_string(), headers, payload.into())
        .await?;
    Ok(())
}

/// The whole face stack: containers, iam, one deployment's bridge, one
/// connected fake agent, and the owner/foreign callers.
struct FaceStack {
    /// The cleanup guard.
    _cleanup: Cleanup,
    /// The bus.
    bus: EventBus,
    /// The iam stack.
    iam: Iam,
    /// The deployment id.
    deployment_id: Uuid,
    /// The bridge handle (kept alive; dropping aborts the bridge).
    _bridge: BridgeHandle,
    /// The connected fake agent.
    agent: FakeAgent,
    /// The owner caller.
    owner: Token,
    /// The foreign caller.
    foreign: Token,
    /// The command stream name (the event stream name rides
    /// [`FaceStack::evt_stream`]).
    _stream: String,
    /// The event stream name.
    evt_stream: String,
}

/// Boots the stack: containers, iam, the owner and foreign callers, the
/// bridge, and a connected agent (the `agent_connected` status is the
/// synchronization point).
async fn boot_face(run: &str) -> TestResult<FaceStack> {
    let docker = bollard::Docker::connect_with_defaults()?;
    let mut cleanup = Cleanup::new(docker.clone());
    let postgres = start_container(
        &docker,
        &format!("bridge-face-pg-{run}"),
        POSTGRES_IMAGE,
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    cleanup.track(&postgres.name);
    let nats = start_nats(&docker, &format!("bridge-face-nats-{run}")).await?;
    cleanup.track(&nats.name);
    let nats_url = format!("nats://127.0.0.1:{}", nats.port);
    let iam = boot_iam(&nats_url, None, &postgres.port, run).await?;
    let bus = EventBus::connect(nats_url.as_str()).await?;

    let owner = create_principal(&iam, "owner", "owner-pass", &[]).await?;
    let foreign = create_principal(&iam, "foreign", "foreign-pass", &[]).await?;
    let deployment_id = Uuid::now_v7();
    let (stream, evt_stream) = streams(run);
    let bridge = boot_bridge_d1(
        &nats_url,
        None,
        &iam,
        deployment_id,
        owner.principal_id,
        &stream,
        &evt_stream,
        &format!("bridge-cmd-{deployment_id}"),
        true,
    )
    .await?;

    // the agent connects; the status event is the synchronization point
    let mut statuses = subscribe_envelopes(
        &bus,
        &format!("bridge.v0.deployment.{deployment_id}.evt.status"),
    )
    .await?;
    let agent = FakeAgent::connect(&bridge.agent_addr, deployment_id, "agent").await?;
    let connected = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(received) = statuses.next().await {
            let received = received?;
            if received.payload["status"] == "agent_connected" {
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
        }
        Err("the status channel closed".into())
    })
    .await;
    match connected {
        Ok(result) => result?,
        Err(_) => return Err("the agent_connected status never arrived".into()),
    }

    Ok(FaceStack {
        _cleanup: cleanup,
        bus,
        iam,
        deployment_id,
        _bridge: bridge,
        agent,
        owner,
        foreign,
        _stream: stream,
        evt_stream,
    })
}

/// The owner messages the agent: the frame relays down, the outputs and
/// the reply come back correlated and causally chained to the command.
#[tokio::test]
async fn the_owner_messages_the_agent() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let mut stack = boot_face(&run).await?;
    let mut outputs = subscribe_outputs(&stack.bus, stack.deployment_id).await?;
    let minter = IamMinter::new(&stack.iam.base, &stack.owner.token);
    let subject = command_subject_of(stack.deployment_id, "message");
    let command_id = publish_command(
        &stack.bus,
        &minter,
        &subject,
        json!({ "content": "hello agent" }),
    )
    .await?;

    // the agent receives the frame, keyed by the command id
    let frame = stack.agent.recv(Duration::from_secs(5)).await?;
    let Frame::Message {
        command_id: frame_command,
        content,
    } = frame
    else {
        panic!("the agent received a message frame, got: {frame:?}");
    };
    assert_eq!(frame_command, command_id);
    assert_eq!(content, "hello agent");

    // the agent streams two chunks and completes
    stack
        .agent
        .send(&Frame::Output {
            command_id,
            chunk: "hello ".to_string(),
        })
        .await?;
    stack
        .agent
        .send(&Frame::Output {
            command_id,
            chunk: "world".to_string(),
        })
        .await?;
    stack.agent.send(&Frame::Done { command_id }).await?;

    // the reply arrives, correlated, with the ok outcome
    let reply = await_reply(
        &stack.bus,
        stack.deployment_id,
        command_id,
        Duration::from_secs(5),
    )
    .await?;
    assert_eq!(reply["command_id"], json!(command_id.to_string()));
    assert_eq!(reply["outcome"]["Ok"]["done"], json!(true));

    // the two outputs arrive in order, causally chained to the command
    let mut chunks = Vec::new();
    for _ in 0..2 {
        let received = tokio::time::timeout(Duration::from_secs(5), outputs.next())
            .await?
            .expect("an output event")?;
        assert_eq!(received.correlation_id, Some(command_id));
        assert_eq!(received.causation_id, Some(command_id));
        chunks.push(
            received.payload["chunk"]
                .as_str()
                .expect("a chunk")
                .to_string(),
        );
    }
    assert_eq!(chunks, vec!["hello ".to_string(), "world".to_string()]);
    Ok(())
}

/// A valid non-owner caller is denied by the owner gate: no reply, no
/// agent frame, and the denial lands on iam's audit trail.
#[tokio::test]
async fn a_foreign_caller_is_denied() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let mut stack = boot_face(&run).await?;
    let mut denials = subscribe_envelopes(&stack.bus, "iam.v0.audit.deny").await?;
    let minter = IamMinter::new(&stack.iam.base, &stack.foreign.token);
    let subject = command_subject_of(stack.deployment_id, "message");
    let command_id = publish_command(
        &stack.bus,
        &minter,
        &subject,
        json!({ "content": "let me in" }),
    )
    .await?;

    // no reply within the bounded wait — the denial is final, not a reply
    let reply = await_reply(
        &stack.bus,
        stack.deployment_id,
        command_id,
        Duration::from_secs(3),
    )
    .await;
    assert!(reply.is_err(), "a denied command gets no reply: {reply:?}");

    // the agent never saw a frame
    let frame = stack.agent.recv(Duration::from_secs(1)).await;
    assert!(frame.is_err(), "the agent saw no frame: {frame:?}");

    // the denial is on iam's audit trail, naming the action and the caller
    let denial = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(received) = denials.next().await {
            let received = received?;
            let payload = &received.payload;
            if payload["action"] == "bridge.deployments.message"
                && payload["principal_id"] == json!(stack.foreign.principal_id.to_string())
            {
                return Ok::<Value, Box<dyn std::error::Error + Send + Sync>>(payload.clone());
            }
        }
        Err("the audit channel closed".into())
    })
    .await;
    let denial = match denial {
        Ok(result) => result?,
        Err(_) => return Err("the denial never reached iam's audit trail".into()),
    };
    assert_eq!(
        denial["reason"].as_str().expect("a reason"),
        "no policy permits this request",
        "the Cedar owner gate denied the foreign caller: {denial}"
    );
    Ok(())
}

/// A duplicate delivery executes once: the replayed reply is identical,
/// republished on the channel, and the agent saw exactly one frame.
#[tokio::test]
async fn a_duplicate_command_executes_once() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let mut stack = boot_face(&run).await?;
    let minter = IamMinter::new(&stack.iam.base, &stack.owner.token);
    let subject = command_subject_of(stack.deployment_id, "message");
    let envelope = EventEnvelope::new("bridge-tests", json!({ "content": "once" }));
    let command_id = envelope.id;
    stack
        .bus
        .publish_command(&subject, &envelope, &minter)
        .await?;

    let frame = stack.agent.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(frame, Frame::Message { .. }),
        "the agent got the message: {frame:?}"
    );
    stack.agent.send(&Frame::Done { command_id }).await?;
    let first = await_reply(
        &stack.bus,
        stack.deployment_id,
        command_id,
        Duration::from_secs(5),
    )
    .await?;
    assert_eq!(first["outcome"]["Ok"]["done"], json!(true));

    // the duplicate: same envelope id, fresh proof, fresh Nats-Msg-Id —
    // past the stream's dedup, the bridge's own dedup answers
    let mut replies = subscribe_envelopes(
        &stack.bus,
        &format!("bridge.v0.deployment.{}.evt.reply", stack.deployment_id),
    )
    .await?;
    republish_envelope(&stack.bus, &minter, &subject, &envelope).await?;
    let replay = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(received) = replies.next().await {
            let received = received?;
            if received.correlation_id == Some(command_id) {
                return Ok::<Value, Box<dyn std::error::Error + Send + Sync>>(received.payload);
            }
        }
        Err("the reply channel closed".into())
    })
    .await;
    let replay = match replay {
        Ok(result) => result?,
        Err(_) => return Err("the replayed reply never arrived".into()),
    };
    assert_eq!(replay, first, "the replayed reply is identical");

    // the agent saw exactly one message frame
    let frame = stack.agent.recv(Duration::from_secs(1)).await;
    assert!(
        frame.is_err(),
        "the duplicate never reached the agent: {frame:?}"
    );
    Ok(())
}

/// A disconnected caller resumes from the `BRIDGE_EVT` stream:
/// re-attaching the same durable consumer from its last ack delivers the
/// replies published while it was gone.
#[tokio::test]
async fn the_caller_resumes_from_the_event_stream() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let mut stack = boot_face(&run).await?;
    let minter = IamMinter::new(&stack.iam.base, &stack.owner.token);
    let subject = command_subject_of(stack.deployment_id, "message");
    let reply_filter = SubjectFilter::new(format!(
        "bridge.v0.deployment.{}.evt.reply",
        stack.deployment_id
    ))?;

    // the caller's durable consumer on the event stream
    let evt = stack.bus.jetstream().get_stream(&stack.evt_stream).await?;
    let consumer = evt
        .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
            "caller-resume",
            Some(reply_filter.clone()),
        ))
        .await?;
    let mut messages = consumer.messages::<Value>().await?;

    // command 1: the reply is read and acked
    let command_1 =
        publish_command(&stack.bus, &minter, &subject, json!({ "content": "one" })).await?;
    let frame = stack.agent.recv(Duration::from_secs(5)).await?;
    assert!(matches!(frame, Frame::Message { .. }));
    stack
        .agent
        .send(&Frame::Done {
            command_id: command_1,
        })
        .await?;
    let first = tokio::time::timeout(Duration::from_secs(5), messages.next())
        .await?
        .expect("the first reply")?;
    assert_eq!(first.envelope.correlation_id, Some(command_1));
    first.ack().await?;
    drop(messages);
    drop(consumer);

    // the caller is gone; command 2's reply lands in the stream
    let command_2 =
        publish_command(&stack.bus, &minter, &subject, json!({ "content": "two" })).await?;
    let frame = stack.agent.recv(Duration::from_secs(5)).await?;
    assert!(matches!(frame, Frame::Message { .. }));
    stack
        .agent
        .send(&Frame::Done {
            command_id: command_2,
        })
        .await?;
    // give the reply a beat to land in the stream
    tokio::time::sleep(Duration::from_millis(300)).await;

    // the caller re-attaches the same durable: it resumes from the last ack
    let consumer = evt
        .durable_consumer(&aioverload_events::stream::ConsumerSpec::new(
            "caller-resume",
            Some(reply_filter),
        ))
        .await?;
    let mut messages = consumer.messages::<Value>().await?;
    let second = tokio::time::timeout(Duration::from_secs(5), messages.next())
        .await?
        .expect("the resumed reply")?;
    assert_eq!(
        second.envelope.correlation_id,
        Some(command_2),
        "the resumed consumer delivers what it missed"
    );
    second.ack().await?;
    Ok(())
}

/// A down bridge fails the caller's bounded wait honestly; the queued
/// command is processed when the bridge returns.
#[tokio::test]
async fn commands_wait_for_a_down_bridge() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let docker = bollard::Docker::connect_with_defaults()?;
    let mut cleanup = Cleanup::new(docker.clone());
    let postgres = start_container(
        &docker,
        &format!("bridge-down-pg-{run}"),
        POSTGRES_IMAGE,
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    cleanup.track(&postgres.name);
    let nats = start_nats(&docker, &format!("bridge-down-nats-{run}")).await?;
    cleanup.track(&nats.name);
    let nats_url = format!("nats://127.0.0.1:{}", nats.port);
    let iam = boot_iam(&nats_url, None, &postgres.port, &run).await?;
    let bus = EventBus::connect(nats_url.as_str()).await?;
    let owner = create_principal(&iam, "owner", "owner-pass", &[]).await?;
    let deployment_id = Uuid::now_v7();
    let (stream, evt_stream) = streams(&run);

    // the streams exist (the platform pre-provisions), no bridge serves
    face::ensure_streams(&bus, &stream, &evt_stream).await?;
    let minter = IamMinter::new(&iam.base, &owner.token);
    let subject = command_subject_of(deployment_id, "message");
    let command_id = publish_command(
        &bus,
        &minter,
        &subject,
        json!({ "content": "anyone there?" }),
    )
    .await?;

    // the caller's bounded wait fails honestly
    let reply = await_reply(&bus, deployment_id, command_id, Duration::from_secs(3)).await;
    assert!(reply.is_err(), "no bridge, no reply: {reply:?}");

    // the bridge boots: the queued command is processed
    let bridge = boot_bridge_d1(
        &nats_url,
        None,
        &iam,
        deployment_id,
        owner.principal_id,
        &stream,
        &evt_stream,
        &format!("bridge-cmd-{deployment_id}"),
        true,
    )
    .await?;
    let mut agent = FakeAgent::connect(&bridge.agent_addr, deployment_id, "agent").await?;
    let frame = agent.recv(Duration::from_secs(5)).await?;
    let Frame::Message {
        command_id: frame_command,
        ..
    } = frame
    else {
        panic!("the queued command reached the agent, got: {frame:?}");
    };
    assert_eq!(
        frame_command, command_id,
        "the same command, from the queue"
    );
    agent.send(&Frame::Done { command_id }).await?;
    let reply = await_reply(&bus, deployment_id, command_id, Duration::from_secs(5)).await?;
    assert_eq!(reply["outcome"]["Ok"]["done"], json!(true));
    bridge.stop();
    Ok(())
}

/// A proof minted for another subject is denied — the `aud` binding of
/// ADR-0016 bites before anything runs.
#[tokio::test]
async fn a_proof_for_another_subject_is_denied() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let mut stack = boot_face(&run).await?;
    let minter = IamMinter::new(&stack.iam.base, &stack.owner.token);
    let subject = command_subject_of(stack.deployment_id, "message");
    let other = command_subject_of(Uuid::now_v7(), "message");
    let envelope = EventEnvelope::new("bridge-tests", json!({ "content": "wrong aud" }));
    let command_id = envelope.id;
    let payload = serde_json::to_vec(&envelope)?;
    let hash = payload_hash(&payload);
    // the proof names the OTHER deployment's subject
    let proof = minter.mint(&other, &hash).await?;
    let mut headers = async_nats::HeaderMap::new();
    headers.insert(PROOF_HEADER, proof.as_str());
    headers.insert(async_nats::header::NATS_MESSAGE_ID, command_id.to_string());
    stack
        .bus
        .client()
        .publish_with_headers(subject.to_string(), headers, payload.into())
        .await?;

    // denied: no reply, no agent frame
    let reply = await_reply(
        &stack.bus,
        stack.deployment_id,
        command_id,
        Duration::from_secs(3),
    )
    .await;
    assert!(
        reply.is_err(),
        "a wrong-audience proof gets no reply: {reply:?}"
    );
    let frame = stack.agent.recv(Duration::from_secs(1)).await;
    assert!(frame.is_err(), "the agent saw no frame: {frame:?}");
    Ok(())
}

/// A stop command relays to the agent and back.
#[tokio::test]
async fn a_stop_command_relays() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let mut stack = boot_face(&run).await?;
    let minter = IamMinter::new(&stack.iam.base, &stack.owner.token);
    let subject = command_subject_of(stack.deployment_id, "stop");
    let command_id = publish_command(&stack.bus, &minter, &subject, json!({})).await?;

    let frame = stack.agent.recv(Duration::from_secs(5)).await?;
    let Frame::Stop {
        command_id: frame_command,
    } = frame
    else {
        panic!("the agent received a stop frame, got: {frame:?}");
    };
    assert_eq!(frame_command, command_id);
    stack.agent.send(&Frame::Stopped { command_id }).await?;

    let reply = await_reply(
        &stack.bus,
        stack.deployment_id,
        command_id,
        Duration::from_secs(5),
    )
    .await?;
    assert_eq!(reply["outcome"]["Ok"]["stopped"], json!(true));
    Ok(())
}

/// The delegation introspection client is fail-closed on a mismatched
/// record: an iam answering for a DIFFERENT delegation id than requested
/// is an error (never trusted), a matching one loads.
#[tokio::test]
async fn the_delegation_source_refuses_a_mismatched_record() -> TestResult<()> {
    use axum::extract::Path;
    use axum::routing::get;
    use axum::{Json, Router};

    let requested = Uuid::now_v7();
    let other = Uuid::now_v7();
    let app = Router::new().route(
        "/v0/delegations/{id}",
        get(move |Path(id): Path<Uuid>| async move {
            // the fake answers with the OTHER id half of the time: the
            // client must refuse anything but the requested one
            let answered = if id == requested { other } else { id };
            Json(json!({
                "delegation_id": answered,
                "delegator_id": Uuid::now_v7(),
                "agent_id": Uuid::now_v7(),
                "scopes": ["events.session"],
                "created_at": chrono::Utc::now(),
                "expires_at": chrono::Utc::now() + chrono::Duration::minutes(10),
                "revoked": false,
                "revoked_at": null,
            }))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let source = face::IamCommandDelegations::new(
        &format!("http://{addr}"),
        Duration::from_millis(500),
        Duration::from_millis(1000),
    )?;

    // a mismatched record is fail-closed
    let mismatched =
        aioverload_events::command::DelegationSource::delegation(&source, requested, "any-proof")
            .await;
    let error = mismatched.expect_err("a mismatched record is refused");
    assert!(
        error.to_string().contains("answered for delegation"),
        "the error names the mismatch: {error}"
    );

    // a matching record loads
    let matched =
        aioverload_events::command::DelegationSource::delegation(&source, other, "any-proof")
            .await?
            .expect("a matching record loads");
    assert_eq!(matched.id, other);
    server.abort();
    Ok(())
}
