//! The D1 relay against a real bus: the agent dials the bridge, the wire
//! protocol flows, and every failure is honest (ADR-0019 §1–§2).
//!
//! The claims under test:
//!
//! - the `hello` validation: a wrong deployment, a wrong protocol version
//!   or a wrong agent alias is refused with an error frame and a close;
//! - a message round-trips: the frame down, the outputs republished with
//!   the command's correlation and causation, the `done` completing the
//!   relayed call;
//! - a stop round-trips as `stop`/`stopped`;
//! - an agent disconnecting mid-command fails the relayed call honestly;
//! - a message with no agent connected fails honestly;
//! - a second valid `hello` replaces the connection and the in-flight
//!   command fails honestly.

mod common;

use std::time::Duration;

use aioverload_bridge::face::BridgeEvents;
use aioverload_bridge::relay::AgentRelay;
use aioverload_bridge::wire::{Frame, PROTOCOL_VERSION};
use aioverload_events::EventBus;
use common::*;
use futures::StreamExt;
use serde_json::{Value, json};
use uuid::Uuid;

/// A D1 relay over a real bus, with its listener address.
struct D1Stack {
    /// The cleanup guard.
    _cleanup: Cleanup,
    /// The bus.
    bus: EventBus,
    /// The relay.
    relay: AgentRelay,
    /// The listener address.
    addr: String,
    /// The deployment id.
    deployment_id: Uuid,
    /// The serving tasks.
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// Boots a D1 relay on an ephemeral localhost port.
async fn boot_d1(run: &str) -> TestResult<D1Stack> {
    let docker = bollard::Docker::connect_with_defaults()?;
    let mut cleanup = Cleanup::new(docker.clone());
    let nats = start_nats(&docker, &format!("bridge-d1-nats-{run}")).await?;
    cleanup.track(&nats.name);
    let bus = EventBus::connect(format!("nats://127.0.0.1:{}", nats.port).as_str()).await?;
    let deployment_id = Uuid::now_v7();
    let events = BridgeEvents::new(bus.clone(), deployment_id, "bridge-service");
    let relay = AgentRelay::new(
        deployment_id,
        "agent".to_string(),
        events,
        Duration::from_millis(800),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let task = relay.listen_on(listener);
    Ok(D1Stack {
        _cleanup: cleanup,
        bus,
        relay,
        addr,
        deployment_id,
        tasks: vec![task],
    })
}

impl Drop for D1Stack {
    fn drop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
    }
}

/// Subscribes the deployment's status channel — call BEFORE connecting
/// the fake agent, so the `agent_connected` event cannot race the
/// subscription.
async fn subscribe_status(
    bus: &EventBus,
    deployment_id: Uuid,
) -> TestResult<
    impl futures::Stream<Item = TestResult<aioverload_events::EventEnvelope<Value>>>
    + Send
    + Unpin
    + use<>,
> {
    subscribe_envelopes(
        bus,
        &format!("bridge.v0.deployment.{deployment_id}.evt.status"),
    )
    .await
}

/// Waits for one status value on a status stream, bounded.
async fn wait_status(
    statuses: &mut (
             impl futures::Stream<Item = TestResult<aioverload_events::EventEnvelope<Value>>>
             + Send
             + Unpin
         ),
    expected: &str,
) -> TestResult<()> {
    let wait = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(received) = statuses.next().await {
            let received = received?;
            if received.payload["status"] == expected {
                return Ok::<(), Box<dyn std::error::Error + Send + Sync>>(());
            }
        }
        Err("the status channel closed".into())
    })
    .await;
    match wait {
        Ok(result) => result,
        Err(_) => Err(format!("the `{expected}` status never arrived").into()),
    }
}

/// The hello validation: a wrong deployment, a wrong protocol version or
/// a wrong agent alias is refused with an error frame and a close.
#[tokio::test]
async fn the_hello_validation_refuses_bad_handshakes() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d1(&run).await?;

    // wrong deployment
    let mut agent = FakeAgent::connect_raw(&stack.addr).await?;
    agent
        .send(&Frame::Hello {
            protocol: PROTOCOL_VERSION,
            deployment_id: Uuid::now_v7(),
            agent: "agent".to_string(),
        })
        .await?;
    let frame = agent.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(
            frame,
            Frame::Error {
                command_id: None,
                ..
            }
        ),
        "a wrong deployment is refused: {frame:?}"
    );
    agent.assert_closed().await?;

    // wrong protocol version
    let mut agent = FakeAgent::connect_raw(&stack.addr).await?;
    agent
        .send(&Frame::Hello {
            protocol: PROTOCOL_VERSION + 1,
            deployment_id: stack.deployment_id,
            agent: "agent".to_string(),
        })
        .await?;
    let frame = agent.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(
            frame,
            Frame::Error {
                command_id: None,
                ..
            }
        ),
        "a wrong protocol is refused: {frame:?}"
    );
    agent.assert_closed().await?;

    // wrong agent alias
    let mut agent = FakeAgent::connect_raw(&stack.addr).await?;
    agent
        .send(&Frame::Hello {
            protocol: PROTOCOL_VERSION,
            deployment_id: stack.deployment_id,
            agent: "impostor".to_string(),
        })
        .await?;
    let frame = agent.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(
            frame,
            Frame::Error {
                command_id: None,
                ..
            }
        ),
        "a wrong alias is refused: {frame:?}"
    );
    agent.assert_closed().await?;

    // a non-hello first frame
    let mut agent = FakeAgent::connect_raw(&stack.addr).await?;
    agent
        .send(&Frame::Message {
            command_id: Uuid::now_v7(),
            content: "hi".to_string(),
        })
        .await?;
    let frame = agent.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(
            frame,
            Frame::Error {
                command_id: None,
                ..
            }
        ),
        "a non-hello first frame is refused: {frame:?}"
    );
    agent.assert_closed().await?;
    Ok(())
}

/// A message round-trips: the frame down, the outputs republished with
/// the command's correlation and causation, the done completing the call.
#[tokio::test]
async fn a_message_round_trips_with_correlation() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d1(&run).await?;
    let mut statuses = subscribe_status(&stack.bus, stack.deployment_id).await?;
    let mut agent = FakeAgent::connect(&stack.addr, stack.deployment_id, "agent").await?;
    wait_status(&mut statuses, "agent_connected").await?;

    let mut outputs = subscribe_outputs(&stack.bus, stack.deployment_id).await?;
    let command_id = Uuid::now_v7();
    let relay = stack.relay.clone();
    let call = tokio::spawn(async move { relay.message(command_id, "ping".to_string()).await });

    let frame = agent.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(frame, Frame::Message { command_id: id, .. } if id == command_id),
        "the message frame carries the command id: {frame:?}"
    );
    agent
        .send(&Frame::Output {
            command_id,
            chunk: "pong".to_string(),
        })
        .await?;
    agent.send(&Frame::Done { command_id }).await?;

    let outcome = call.await?;
    let value = outcome.expect("the call succeeds");
    assert_eq!(value["done"], json!(true));

    let received = tokio::time::timeout(Duration::from_secs(5), outputs.next())
        .await?
        .expect("an output event")?;
    assert_eq!(received.correlation_id, Some(command_id));
    assert_eq!(received.causation_id, Some(command_id));
    assert_eq!(received.payload["chunk"], json!("pong"));
    Ok(())
}

/// A stop round-trips as stop/stopped.
#[tokio::test]
async fn a_stop_round_trips() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d1(&run).await?;
    let mut statuses = subscribe_status(&stack.bus, stack.deployment_id).await?;
    let mut agent = FakeAgent::connect(&stack.addr, stack.deployment_id, "agent").await?;
    wait_status(&mut statuses, "agent_connected").await?;
    let command_id = Uuid::now_v7();
    let relay = stack.relay.clone();
    let call = tokio::spawn(async move { relay.stop(command_id).await });
    let frame = agent.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(frame, Frame::Stop { command_id: id } if id == command_id),
        "the stop frame carries the command id: {frame:?}"
    );
    agent.send(&Frame::Stopped { command_id }).await?;
    let outcome = call.await?;
    assert_eq!(outcome.expect("the stop succeeds")["stopped"], json!(true));
    Ok(())
}

/// An agent disconnecting mid-command fails the relayed call honestly.
#[tokio::test]
async fn a_disconnect_mid_command_fails_honestly() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d1(&run).await?;
    let mut statuses = subscribe_status(&stack.bus, stack.deployment_id).await?;
    let mut agent = FakeAgent::connect(&stack.addr, stack.deployment_id, "agent").await?;
    wait_status(&mut statuses, "agent_connected").await?;
    let command_id = Uuid::now_v7();
    let relay = stack.relay.clone();
    let call = tokio::spawn(async move { relay.message(command_id, "ping".to_string()).await });
    let frame = agent.recv(Duration::from_secs(5)).await?;
    assert!(matches!(frame, Frame::Message { .. }));
    drop(agent); // the agent vanishes mid-turn
    let outcome = call.await?;
    let error = outcome.expect_err("the call fails honestly");
    assert!(
        error.contains("disconnected"),
        "the failure names the disconnect: {error}"
    );
    Ok(())
}

/// A message with no agent connected fails honestly, immediately.
#[tokio::test]
async fn a_message_with_no_agent_fails_honestly() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d1(&run).await?;
    let outcome = stack
        .relay
        .message(Uuid::now_v7(), "anyone?".to_string())
        .await;
    let error = outcome.expect_err("no agent, an honest failure");
    assert!(
        error.contains("not connected"),
        "the failure names the missing agent: {error}"
    );
    Ok(())
}

/// A second valid hello replaces the connection; the in-flight command
/// fails honestly and the new agent serves the next one.
#[tokio::test]
async fn a_second_hello_replaces_the_connection() -> TestResult<()> {
    let run = Uuid::now_v7().simple().to_string();
    let stack = boot_d1(&run).await?;
    let mut statuses = subscribe_status(&stack.bus, stack.deployment_id).await?;
    let mut first = FakeAgent::connect(&stack.addr, stack.deployment_id, "agent").await?;
    wait_status(&mut statuses, "agent_connected").await?;
    let command_id = Uuid::now_v7();
    let relay = stack.relay.clone();
    let call = tokio::spawn(async move { relay.message(command_id, "ping".to_string()).await });
    let frame = first.recv(Duration::from_secs(5)).await?;
    assert!(matches!(frame, Frame::Message { .. }));

    // the agent reconnects (a restart): the in-flight command fails
    let mut second = FakeAgent::connect(&stack.addr, stack.deployment_id, "agent").await?;
    wait_status(&mut statuses, "agent_connected").await?;
    let outcome = call.await?;
    let error = outcome.expect_err("the in-flight command fails on the replace");
    assert!(
        error.contains("reconnected"),
        "the failure names the reconnect: {error}"
    );

    // the new connection serves the next command
    let command_id = Uuid::now_v7();
    let relay = stack.relay.clone();
    let call = tokio::spawn(async move { relay.message(command_id, "again".to_string()).await });
    let frame = second.recv(Duration::from_secs(5)).await?;
    assert!(
        matches!(frame, Frame::Message { command_id: id, .. } if id == command_id),
        "the new agent got the frame: {frame:?}"
    );
    second.send(&Frame::Done { command_id }).await?;
    assert!(call.await?.is_ok(), "the new agent completes the command");
    Ok(())
}
