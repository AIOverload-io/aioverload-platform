//! Authentication integration tests over a real NATS server in testcontainers.
//!
//! Covers the explicit user/password path of `BusOptions`: a successful
//! authenticated roundtrip, refusal of wrong or missing credentials, per-user
//! subject permissions from a server `authorization` block (the ACL shape the
//! bridge relies on), and the no-secret guarantee for errors, `Debug` and logs.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::{Stream, StreamExt};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use uuid::Uuid;

use aioverload_events::bus::{BusOptions, EventBus, Received};
use aioverload_events::events::EventEnvelope;
use aioverload_events::lifecycle::EnvCreated;
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_shared::SharedResult;
use aioverload_shared::tracing;

/// Everything an auth test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// How long to wait for a message before giving up.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

const USER: &str = "bridge";
const PASSWORD: &str = "br1dge-s3cret";
const WRONG_PASSWORD: &str = "not-the-password";
const ADMIN_USER: &str = "admin";
const ADMIN_PASSWORD: &str = "adm1n-s3cret";

/// A server config with two static users: `admin` may do anything, `bridge` may
/// only publish and subscribe under `sandbox.v0.>` — the per-user subject ACLs
/// the bridge gets from its deployment config.
const SCOPED_CONFIG: &str = r#"
port: 4222
authorization {
  users: [
    { user: admin, password: "adm1n-s3cret", permissions: { publish: ">", subscribe: ">" } }
    { user: bridge, password: "br1dge-s3cret", permissions: { publish: ["sandbox.v0.>"], subscribe: ["sandbox.v0.>"] } }
  ]
}
"#;

/// Starts a NATS server requiring the static `bridge` user/password.
async fn start_nats_with_auth() -> TestResult<(ContainerAsync<Nats>, String)> {
    let container = Nats::default()
        .with_cmd(
            &NatsServerCmd::default()
                .with_user(USER)
                .with_password(PASSWORD),
        )
        .start()
        .await?;
    let port = container.get_host_port_ipv4(4222).await?;
    Ok((container, format!("nats://127.0.0.1:{port}")))
}

/// Starts a NATS server from a config file copied into the container.
async fn start_nats_with_config(config: &str) -> TestResult<(ContainerAsync<Nats>, String)> {
    let container = Nats::default()
        .with_copy_to("/etc/nats/auth-test.conf", config.as_bytes().to_vec())
        .with_cmd(["-c", "/etc/nats/auth-test.conf"])
        .start()
        .await?;
    let port = container.get_host_port_ipv4(4222).await?;
    Ok((container, format!("nats://127.0.0.1:{port}")))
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
async fn connects_and_roundtrips_with_user_and_password() -> TestResult {
    let (_container, url) = start_nats_with_auth().await?;
    let bus = EventBus::connect(
        BusOptions::new(&url)
            .with_name("auth-test")
            .with_user_and_password(USER, PASSWORD),
    )
    .await?;

    let subject = Subject::new("sandbox", Version::V0, "env.created")?;
    let filter = SubjectFilter::new("sandbox.v0.env.>")?;
    let mut events = bus.subscribe::<EnvCreated>(&filter).await?;

    let envelope = EventEnvelope::new("sandbox-service", env_created("authenticated"));
    bus.publish(&subject, &envelope).await?;

    let received = receive(&mut events).await;
    assert_eq!(received.subject, subject);
    assert_eq!(received.envelope.id, envelope.id);
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_is_refused_without_leaking_it() -> TestResult {
    let (_container, url) = start_nats_with_auth().await?;
    let error =
        EventBus::connect(BusOptions::new(&url).with_user_and_password(USER, WRONG_PASSWORD))
            .await
            .err()
            .expect("a wrong password must be refused");
    let message = error.to_string();
    assert!(
        message.contains("authorization"),
        "expected an authorization failure, got: {message}"
    );
    assert!(
        !message.contains(WRONG_PASSWORD),
        "the attempted password must not leak: {message}"
    );
    assert!(
        !message.contains(PASSWORD),
        "the real password must not leak: {message}"
    );
    Ok(())
}

#[tokio::test]
async fn missing_credentials_are_refused() -> TestResult {
    let (_container, url) = start_nats_with_auth().await?;
    let error = EventBus::connect(&url)
        .await
        .err()
        .expect("connecting without credentials must be refused");
    assert!(
        error.to_string().contains("authorization"),
        "expected an authorization failure, got: {error}"
    );
    Ok(())
}

#[tokio::test]
async fn a_wrong_password_fails_at_once_even_with_retries() -> TestResult {
    let (_container, url) = start_nats_with_auth().await?;
    let start = Instant::now();
    let error = EventBus::connect(
        BusOptions::new(&url)
            .with_user_and_password(USER, WRONG_PASSWORD)
            .with_initial_connect_retry(5, Duration::from_secs(3)),
    )
    .await
    .err()
    .expect("a wrong password must be refused");
    let message = error.to_string();
    assert!(
        message.contains("authorization"),
        "expected an authorization failure, got: {message}"
    );
    assert!(
        !message.contains(WRONG_PASSWORD),
        "the attempted password must not leak: {message}"
    );
    assert!(
        !message.contains(PASSWORD),
        "the real password must not leak: {message}"
    );
    assert!(
        !message.contains("retries"),
        "an authorization refusal spends no retry budget: {message}"
    );
    // One attempt only: a single retry would have cost the 3s delay on top of
    // the handshakes, so beating the delay proves no repeated auth handshake.
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "the refusal was immediate, not retried: {:?}",
        start.elapsed()
    );
    Ok(())
}

#[tokio::test]
async fn per_subject_permissions_are_enforced() -> TestResult {
    let (_container, url) = start_nats_with_config(SCOPED_CONFIG).await?;
    let admin =
        EventBus::connect(BusOptions::new(&url).with_user_and_password(ADMIN_USER, ADMIN_PASSWORD))
            .await?;
    let bridge =
        EventBus::connect(BusOptions::new(&url).with_user_and_password(USER, PASSWORD)).await?;

    let allowed = Subject::new("sandbox", Version::V0, "env.created")?;
    let allowed_filter = SubjectFilter::new("sandbox.v0.env.>")?;
    let forbidden = Subject::new("audit", Version::V0, "trail")?;
    let forbidden_filter = SubjectFilter::new("audit.v0.>")?;
    let mut bridge_events = bridge.subscribe::<EnvCreated>(&allowed_filter).await?;

    // Allowed: the scoped user publishes and subscribes under sandbox.v0.>.
    let envelope = EventEnvelope::new("sandbox-service", env_created("allowed"));
    bridge.publish(&allowed, &envelope).await?;
    let received = receive(&mut bridge_events).await;
    assert_eq!(received.envelope.id, envelope.id);

    // Forbidden publish: audit.v0.> is outside the user's permissions. Core NATS
    // reports the violation asynchronously, so the proof is that the message
    // never reaches a subscriber that may listen there.
    let mut admin_events = admin.subscribe::<EnvCreated>(&forbidden_filter).await?;
    bridge
        .publish(
            &forbidden,
            &EventEnvelope::new("bridge", env_created("forbidden")),
        )
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), admin_events.next())
            .await
            .is_err(),
        "a publish outside the user's permissions must never arrive"
    );

    // Forbidden subscribe, same proof in the other direction.
    let mut denied_events = bridge.subscribe::<EnvCreated>(&forbidden_filter).await?;
    admin
        .publish(
            &forbidden,
            &EventEnvelope::new("admin", env_created("admin-only")),
        )
        .await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(500), denied_events.next())
            .await
            .is_err(),
        "a subscribe outside the user's permissions must never deliver"
    );

    // The violations did not kill the scoped connection.
    let again = EventEnvelope::new("sandbox-service", env_created("still-allowed"));
    bridge.publish(&allowed, &again).await?;
    let received = receive(&mut bridge_events).await;
    assert_eq!(received.envelope.id, again.id);
    Ok(())
}

/// A `tracing_subscriber` writer that keeps every formatted log line in memory.
#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("log capture mutex")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn no_log_or_debug_output_contains_the_password() -> TestResult {
    // DEBUG is the deepest level the guarantee covers: async-nats 0.50 logs the
    // raw CONNECT frame (password included) at TRACE, which the platform never
    // enables — documented in the README.
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer({
            let capture = capture.clone();
            move || capture.clone()
        })
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|e| format!("install the log capture subscriber: {e}"))?;

    let (_container, url) = start_nats_with_auth().await?;

    // A successful authenticated connect, a refused one, and a Debug of the
    // options — everything that could carry the secret lands in the capture.
    let bus =
        EventBus::connect(BusOptions::new(&url).with_user_and_password(USER, PASSWORD)).await?;
    let refused =
        EventBus::connect(BusOptions::new(&url).with_user_and_password(USER, WRONG_PASSWORD)).await;
    assert!(refused.is_err(), "the wrong password must still be refused");
    let debugged = format!(
        "{:?}",
        BusOptions::new(&url).with_user_and_password(USER, PASSWORD)
    );

    let logs = String::from_utf8(capture.0.lock().expect("log capture mutex").clone())?;
    assert!(
        logs.contains("connecting to NATS"),
        "the capture must actually hold the bus logs: {logs}"
    );
    for secret in [PASSWORD, WRONG_PASSWORD] {
        assert!(
            !logs.contains(secret),
            "no log line may contain a password: {logs}"
        );
        assert!(
            !debugged.contains(secret),
            "Debug may not contain a password: {debugged}"
        );
    }
    drop(bus);
    Ok(())
}
