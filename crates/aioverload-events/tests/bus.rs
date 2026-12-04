//! Bus integration tests over a real NATS server in testcontainers.
//!
//! Each test starts its own `nats` container (JetStream enabled, so the same fixture
//! serves the JetStream tests too) and exercises the typed layer of the bus: envelope
//! roundtrips, typed subject routing, request-reply with retry, and reconnects after a
//! server restart.

use std::time::Duration;
use std::time::Instant;

use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::core::IntoContainerPort;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use uuid::Uuid;

use aioverload_events::bus::{BusOptions, EventBus, Received};
use aioverload_events::events::EventEnvelope;
use aioverload_events::lifecycle::{AgentLaunched, EnvCreated, EnvReady};
use aioverload_events::rpc::RpcOptions;
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_shared::SharedResult;

/// Everything a bus test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// How long to wait for a message before giving up.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Starts a NATS server with JetStream enabled; the container is removed when the
/// test ends.
async fn start_nats() -> TestResult<(ContainerAsync<Nats>, String)> {
    let container = Nats::default()
        .with_cmd(&NatsServerCmd::default().with_jetstream())
        .start()
        .await?;
    let port = container.get_host_port_ipv4(4222).await?;
    Ok((container, format!("nats://127.0.0.1:{port}")))
}

/// Reserves a free host port by binding to it and dropping the listener.
///
/// The reconnect test needs a FIXED host port: Docker re-randomizes dynamically
/// allocated ports when a container restarts, which would leave the client
/// reconnecting to a port nothing listens on anymore.
fn reserve_host_port() -> std::io::Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))?;
    Ok(listener.local_addr()?.port())
}

/// Starts a NATS server bound to a fixed host port, so the container can be
/// killed and restarted without moving the port.
///
/// Docker binds the port only after the reservation above released it, so a
/// concurrent grabber can steal the port in between (TOCTOU); on that race the
/// container start fails and we retry with a fresh port.
async fn start_nats_on_fixed_port() -> TestResult<(ContainerAsync<Nats>, String)> {
    const ATTEMPTS: usize = 5;
    let mut last_error: Option<Box<dyn std::error::Error + Send + Sync>> = None;
    for _ in 0..ATTEMPTS {
        let host_port = reserve_host_port()?;
        match Nats::default()
            .with_cmd(&NatsServerCmd::default().with_jetstream())
            .with_mapped_port(host_port, 4222.tcp())
            .start()
            .await
        {
            Ok(container) => return Ok((container, format!("nats://127.0.0.1:{host_port}"))),
            Err(error) => last_error = Some(error.into()),
        }
    }
    Err(last_error.expect("at least one start attempt was made"))
}

/// A sample `env.created` payload.
fn env_created(name: &str) -> EnvCreated {
    EnvCreated {
        env_id: Uuid::now_v7(),
        name: name.to_owned(),
        image: "python:3.13".to_owned(),
        metadata: Default::default(),
    }
}

/// Waits for the next event on a typed bus stream, failing the test on timeout.
async fn receive<T>(
    events: &mut (impl Stream<Item = SharedResult<Received<T>>> + Unpin),
) -> Received<T>
where
    T: serde::de::DeserializeOwned,
{
    tokio::time::timeout(RECEIVE_TIMEOUT, events.next())
        .await
        .expect("timed out waiting for a bus event")
        .expect("event stream ended")
        .expect("event should parse")
}

#[tokio::test]
async fn envelope_roundtrips_over_typed_subjects() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;

    let subject = Subject::new("sandbox", Version::V0, "env.created")?;
    let filter = SubjectFilter::new("sandbox.v0.env.>")?;
    let mut events = bus.subscribe::<EnvCreated>(&filter).await?;

    let envelope = EventEnvelope::new("sandbox-service", env_created("demo"));
    bus.publish(&subject, &envelope).await?;

    let received = receive(&mut events).await;
    assert_eq!(received.subject, subject);
    assert_eq!(received.envelope.id, envelope.id);
    assert_eq!(received.envelope.source, "sandbox-service");
    assert_eq!(
        received.envelope.schema_version,
        aioverload_events::SCHEMA_VERSION
    );
    assert_eq!(received.envelope.timestamp, envelope.timestamp);
    assert_eq!(received.envelope.payload, envelope.payload);
    Ok(())
}

#[tokio::test]
async fn typed_filters_route_by_domain_and_version() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;

    // This consumer only speaks sandbox.v0.>, so agent.v0.launched must never arrive.
    let filter = SubjectFilter::new("sandbox.v0.>")?;
    let mut sandbox_events = bus.subscribe::<EnvCreated>(&filter).await?;

    let launched = EventEnvelope::new(
        "launcher-service",
        AgentLaunched {
            agent_id: Uuid::now_v7(),
            env_id: None,
            harness: "claude".to_owned(),
            launched_by: Uuid::now_v7(),
            metadata: Default::default(),
        },
    );
    bus.publish(&Subject::new("agent", Version::V0, "launched")?, &launched)
        .await?;

    let created = EventEnvelope::new("sandbox-service", env_created("routed"));
    bus.publish(
        &Subject::new("sandbox", Version::V0, "env.created")?,
        &created,
    )
    .await?;

    let received = receive(&mut sandbox_events).await;
    assert_eq!(
        received.subject,
        Subject::new("sandbox", Version::V0, "env.created")?
    );
    assert_eq!(received.envelope.id, created.id);

    // nothing else arrives: the agent event was filtered out by the typed scheme
    assert!(
        tokio::time::timeout(Duration::from_millis(300), sandbox_events.next())
            .await
            .is_err(),
        "agent.v0.launched must not arrive on a sandbox.v0.> filter"
    );
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct EchoRequest {
    value: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct EchoReply {
    value: String,
}

#[tokio::test]
async fn request_reply_retries_until_the_responder_is_up() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(BusOptions::new(&url).with_name("request-reply-test")).await?;
    let subject = Subject::new("sandbox", Version::V0, "env.echo")?;

    // The responder subscribes only after 600ms: earlier attempts fail with
    // `no responders` and must be retried.
    let responder_bus = bus.clone();
    let serve_subject = subject.clone();
    let responder = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        responder_bus
            .serve(&serve_subject, |request: EchoRequest| async move {
                Ok::<EchoReply, Box<dyn std::error::Error + Send + Sync>>(EchoReply {
                    value: format!("echo: {}", request.value),
                })
            })
            .await
    });

    let reply = bus
        .request_with_options(
            &subject,
            &EchoRequest {
                value: "hi".to_owned(),
            },
            &RpcOptions {
                retries: 10,
                retry_delay: Duration::from_millis(150),
            },
        )
        .await;
    let reply: EchoReply =
        reply.map_err(|e| format!("request should succeed once the responder is up: {e}"))?;
    assert_eq!(
        reply,
        EchoReply {
            value: "echo: hi".to_owned()
        }
    );
    responder.abort();
    Ok(())
}

#[tokio::test]
async fn request_reply_surfaces_responder_errors_without_retrying() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let subject = Subject::new("sandbox", Version::V0, "env.missing")?;

    let responder_bus = bus.clone();
    let serve_subject = subject.clone();
    let responder = tokio::spawn(async move {
        responder_bus
            .serve(&serve_subject, |request: EchoRequest| async move {
                Err::<EchoReply, Box<dyn std::error::Error + Send + Sync>>(
                    format!("env {} not found", request.value).into(),
                )
            })
            .await
    });

    let started = Instant::now();
    let reply: Result<EchoReply, _> = bus
        .request_with_options(
            &subject,
            &EchoRequest {
                value: "env-42".to_owned(),
            },
            &RpcOptions {
                retries: 10,
                retry_delay: Duration::from_millis(150),
            },
        )
        .await;

    let error = reply.expect_err("a failing handler must surface as an error");
    assert!(
        error.to_string().contains("env env-42 not found"),
        "error should carry the responder's message, got: {error}"
    );
    // an application error is a valid response: no retries happened
    assert!(
        started.elapsed() < Duration::from_millis(700),
        "handler errors must not be retried, took {:?}",
        started.elapsed()
    );
    responder.abort();
    Ok(())
}

#[tokio::test]
async fn bus_reconnects_after_a_server_restart() -> TestResult {
    let (container, url) = start_nats_on_fixed_port().await?;
    let bus = EventBus::connect(&url).await?;
    let subject = Subject::new("sandbox", Version::V0, "env.ready")?;
    let filter = SubjectFilter::new("sandbox.v0.env.>")?;
    let mut events = bus.subscribe::<EnvReady>(&filter).await?;

    let first = EventEnvelope::new(
        "sandbox-service",
        EnvReady {
            env_id: Uuid::now_v7(),
            services: vec!["postgres".to_owned()],
            metadata: Default::default(),
        },
    );
    bus.publish(&subject, &first).await?;
    let received = receive(&mut events).await;
    assert_eq!(received.envelope.id, first.id);

    // Hard-kill and restart the server: the client stays subscribed, publishes
    // buffer while disconnected, and the connection re-establishes itself.
    container.stop_with_timeout(Some(0)).await?;
    container.start().await?;

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if Instant::now() > deadline {
            panic!("bus did not reconnect within 30s after a server restart");
        }
        let probe = EventEnvelope::new(
            "sandbox-service",
            EnvReady {
                env_id: Uuid::now_v7(),
                services: vec![],
                metadata: Default::default(),
            },
        );
        // Publishes succeed even while disconnected (buffered); errors are retried.
        let _ = bus.publish(&subject, &probe).await;
        if tokio::time::timeout(Duration::from_millis(500), events.next())
            .await
            .is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Ok(())
}

#[tokio::test]
async fn serve_survives_an_unsendable_reply() -> TestResult {
    let (_container, url) = start_nats().await?;
    // One-second request timeout: the unsent reply surfaces quickly on the caller.
    let bus = EventBus::connect(BusOptions::new(&url).with_request_timeout(Duration::from_secs(1)))
        .await?;
    let subject = Subject::new("sandbox", Version::V0, "env.echo")?;

    let responder_bus = bus.clone();
    let serve_subject = subject.clone();
    let responder = tokio::spawn(async move {
        responder_bus
            .serve(&serve_subject, |request: String| async move {
                if request == "big" {
                    // Oversized reply: the 1MB server payload limit rejects the publish.
                    Ok::<String, Box<dyn std::error::Error + Send + Sync>>("x".repeat(2_000_000))
                } else {
                    Ok(format!("echo: {request}"))
                }
            })
            .await
    });

    // First request: the reply cannot be sent, so the caller times out.
    let big: Result<String, _> = bus
        .request_with_options(
            &subject,
            &"big".to_owned(),
            &RpcOptions {
                retries: 0,
                retry_delay: Duration::from_millis(50),
            },
        )
        .await;
    assert!(big.is_err(), "the oversized reply cannot reach the caller");

    // The responder loop survived the failed reply and still serves requests.
    let reply = bus
        .request::<String, String>(&subject, &String::from("hi"))
        .await?;
    assert_eq!(reply, "echo: hi");
    responder.abort();
    Ok(())
}

#[tokio::test]
async fn unparsable_response_surfaces_as_an_error() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;

    // A raw responder that answers outside the tagged wire protocol.
    let subject = Subject::new("sandbox", Version::V0, "env.garbage")?;
    let responder_bus = bus.clone();
    let serve_subject = subject.clone();
    let responder = tokio::spawn(async move {
        let mut requests = responder_bus
            .client()
            .subscribe(serve_subject.to_string())
            .await?;
        while let Some(message) = requests.next().await {
            if let Some(reply) = message.reply {
                responder_bus
                    .client()
                    .publish(reply, "garbage".into())
                    .await?;
            }
        }
        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
    });

    let reply = bus
        .request::<String, EchoReply>(&subject, &String::from("ping"))
        .await;
    let error = reply.expect_err("a garbage response must surface as an error");
    assert!(
        error.to_string().contains("malformed response"),
        "expected a malformed-response error, got: {error}"
    );
    responder.abort();
    Ok(())
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct HandlerShape {
    a: String,
}

#[derive(Debug, serde::Serialize)]
struct SenderShape {
    b: String,
}

#[tokio::test]
async fn unparsable_requests_are_answered_as_errors() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let subject = Subject::new("sandbox", Version::V0, "env.mismatch")?;

    // The responder only understands HandlerShape...
    let responder_bus = bus.clone();
    let serve_subject = subject.clone();
    let responder = tokio::spawn(async move {
        responder_bus
            .serve(&serve_subject, |request: HandlerShape| async move {
                Ok::<HandlerShape, Box<dyn std::error::Error + Send + Sync>>(request)
            })
            .await
    });

    // ...but the caller sends SenderShape: the request payload cannot parse.
    let reply = bus
        .request::<SenderShape, HandlerShape>(&subject, &SenderShape { b: "value".into() })
        .await;
    let error = reply.expect_err("a request the responder cannot parse must surface as an error");
    assert!(
        error.to_string().contains("malformed request payload"),
        "expected a malformed-request error, got: {error}"
    );
    responder.abort();
    Ok(())
}

#[tokio::test]
async fn the_default_connect_stays_fail_fast() -> TestResult {
    let host_port = reserve_host_port()?;
    let url = format!("nats://127.0.0.1:{host_port}");
    let start = Instant::now();
    let error = EventBus::connect(&url)
        .await
        .err()
        .expect("the default connect fails on a dead server");
    let message = error.to_string();
    assert!(
        message.contains("failed to connect to NATS"),
        "the plain connection error: {message}"
    );
    assert!(
        !message.contains("retries"),
        "no retry budget is claimed when none was configured: {message}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "one dial, no retry budget — a retried connect would take multiples of \
         this plus the delays: {:?}",
        start.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn a_retrying_connect_waits_for_a_late_server() -> TestResult {
    // Warm the image cache first, so the container start below stays well
    // inside the connect's retry budget even on a cold Docker host.
    let (warmup, _url) = start_nats().await?;
    drop(warmup);

    let host_port = reserve_host_port()?;
    let url = format!("nats://127.0.0.1:{host_port}");
    // The connect starts before anything listens on the port: the first
    // attempts are refused and retried.
    let connect = tokio::spawn(async move {
        EventBus::connect(
            BusOptions::new(&url)
                .with_name("late-server-test")
                .with_initial_connect_retry(80, Duration::from_millis(250)),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !connect.is_finished(),
        "the connect keeps waiting while the server is down"
    );

    // NATS arrives late on the reserved port; the pending connect succeeds.
    let _container = Nats::default()
        .with_mapped_port(host_port, 4222.tcp())
        .start()
        .await?;
    let bus = tokio::time::timeout(Duration::from_secs(30), connect)
        .await
        .expect("the connect outlives the retry budget")
        .expect("the connect task panicked")?;

    // The bus the retry produced is fully usable.
    let subject = Subject::new("sandbox", Version::V0, "env.created")?;
    let filter = SubjectFilter::new("sandbox.v0.env.>")?;
    let mut events = bus.subscribe::<EnvCreated>(&filter).await?;
    let envelope = EventEnvelope::new("sandbox-service", env_created("late-server"));
    bus.publish(&subject, &envelope).await?;
    let received = receive(&mut events).await;
    assert_eq!(received.envelope.id, envelope.id);
    Ok(())
}

#[tokio::test]
async fn retry_exhaustion_is_bounded_and_honest() -> TestResult {
    let host_port = reserve_host_port()?;
    let url = format!("nats://127.0.0.1:{host_port}");
    let start = Instant::now();
    let error = EventBus::connect(
        BusOptions::new(&url)
            .with_user_and_password("bridge", "exhaustion-s3cret")
            .with_initial_connect_retry(3, Duration::from_millis(200)),
    )
    .await
    .err()
    .expect("a dead server exhausts the retry budget");
    let message = error.to_string();
    assert!(
        message.contains("after 3 retries"),
        "the exhaustion names the spent budget: {message}"
    );
    assert!(
        !message.contains("exhaustion-s3cret"),
        "the password must not leak: {message}"
    );
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_millis(600),
        "the three retry delays really happened: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "the wait is bounded, never a hang (four dials plus the delays, with \
         margin for a loaded Docker host): {elapsed:?}"
    );
    Ok(())
}
