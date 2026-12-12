//! JetStream integration tests against a real NATS + JetStream in testcontainers.
//!
//! Streams are created and reused, publishes are acknowledged, durable consumers
//! replay the whole history when they are new, and unacknowledged messages are
//! redelivered after the consumer's `ack_wait`.

use std::time::Duration;

use futures::{Stream, StreamExt};
use testcontainers::ContainerAsync;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::nats::{Nats, NatsServerCmd};
use uuid::Uuid;

use aioverload_events::bus::EventBus;
use aioverload_events::events::EventEnvelope;
use aioverload_events::lifecycle::{EnvCreated, EnvReady};
use aioverload_events::stream::{ConsumeError, ConsumerSpec, JetMessage, StreamSpec};
use aioverload_events::subject::{Subject, SubjectFilter, Version};
use aioverload_shared::SharedResult;

/// Everything a JetStream test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// How long to wait for a message before giving up.
const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long to wait to observe the *absence* of messages.
const QUIET_WINDOW: Duration = Duration::from_millis(500);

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

/// A sample `env.created` payload.
fn env_created(name: &str) -> EnvCreated {
    EnvCreated {
        env_id: Uuid::now_v7(),
        name: name.to_owned(),
        image: "python:3.13".to_owned(),
        metadata: Default::default(),
    }
}

/// Waits for the next message on a typed JetStream stream, failing the test on
/// timeout.
async fn receive<T>(
    messages: &mut (impl Stream<Item = Result<JetMessage<T>, ConsumeError>> + Unpin),
) -> JetMessage<T>
where
    T: serde::de::DeserializeOwned,
{
    tokio::time::timeout(RECEIVE_TIMEOUT, messages.next())
        .await
        .expect("timed out waiting for a JetStream message")
        .expect("message stream ended")
        .expect("message should parse")
}

/// The stream fixture every test uses: capturing the platform's sandbox subjects.
fn sandbox_spec() -> SharedResult<StreamSpec> {
    Ok(StreamSpec::new(
        "SANDBOX",
        vec![SubjectFilter::new("sandbox.v0.>")?],
    ))
}

#[tokio::test]
async fn streams_are_created_fetched_and_reused_idempotently() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let jetstream = bus.jetstream();

    let spec = sandbox_spec()?;
    let stream = jetstream.get_or_create_stream(&spec).await?;
    assert_eq!(stream.name(), "SANDBOX");

    // get-or-create is idempotent: same stream, no error.
    let again = jetstream.get_or_create_stream(&spec).await?;
    assert_eq!(again.name(), "SANDBOX");

    // The server's create is an upsert: on an existing stream it yields the stream
    // again (configuration unchanged by an identical spec).
    let upserted = jetstream.create_stream(&spec).await?;
    assert_eq!(upserted.name(), "SANDBOX");

    // get fetches it by name.
    let fetched = jetstream.get_stream("SANDBOX").await?;
    let info = fetched.info().await?;
    assert_eq!(info.state.messages, 0);
    Ok(())
}

#[tokio::test]
async fn publish_is_acked_and_durable_consumers_replay_from_the_beginning() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let jetstream = bus.jetstream();
    let stream = jetstream.get_or_create_stream(&sandbox_spec()?).await?;

    let subject = Subject::new("sandbox", Version::V0, "env.created")?;
    let mut published = Vec::new();
    for index in 0..3u64 {
        let envelope = EventEnvelope::new("sandbox-service", env_created(&format!("env-{index}")));
        let ack = jetstream.publish(&subject, &envelope).await?;
        assert_eq!(ack.stream, "SANDBOX", "ack names the storing stream");
        assert_eq!(ack.sequence, index + 1, "sequences advance");
        assert!(!ack.duplicate);
        published.push(envelope);
    }

    // First durable consumer: replays from the beginning, explicit acks.
    let filter = SubjectFilter::new("sandbox.v0.env.created")?;
    let consumer = stream
        .durable_consumer(&ConsumerSpec::new("history", Some(filter.clone())))
        .await?;
    let mut messages = consumer.messages::<EnvCreated>().await?;
    for envelope in &published {
        let message = receive(&mut messages).await;
        assert_eq!(message.subject, subject);
        assert_eq!(message.envelope.id, envelope.id);
        assert_eq!(message.envelope.payload.name, envelope.payload.name);
        message.ack().await?;
    }
    // everything acked: nothing new arrives
    assert!(
        tokio::time::timeout(QUIET_WINDOW, messages.next())
            .await
            .is_err(),
        "acked messages must not be redelivered"
    );

    // A NEW durable consumer replays the whole history from the beginning.
    let second = stream
        .durable_consumer(&ConsumerSpec::new("history-2", Some(filter)))
        .await?;
    let mut replay = second.messages::<EnvCreated>().await?;
    for envelope in &published {
        let message = receive(&mut replay).await;
        assert_eq!(message.envelope.id, envelope.id);
        message.ack().await?;
    }
    assert!(
        tokio::time::timeout(QUIET_WINDOW, replay.next())
            .await
            .is_err(),
        "replay must end when the history is exhausted"
    );
    Ok(())
}

#[tokio::test]
async fn unacknowledged_messages_are_redelivered_after_ack_wait() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let jetstream = bus.jetstream();
    let stream = jetstream.get_or_create_stream(&sandbox_spec()?).await?;

    let subject = Subject::new("sandbox", Version::V0, "env.ready")?;
    let envelope = EventEnvelope::new(
        "sandbox-service",
        EnvReady {
            env_id: Uuid::now_v7(),
            services: vec!["postgres".to_owned()],
            metadata: Default::default(),
        },
    );
    jetstream.publish(&subject, &envelope).await?;

    // ack_wait of 1s: not acking the message triggers a redelivery.
    let consumer = stream
        .durable_consumer(
            &ConsumerSpec::new("redelivery", None).with_ack_wait(Duration::from_secs(1)),
        )
        .await?;
    let mut messages = consumer.messages::<EnvReady>().await?;

    let first = receive(&mut messages).await;
    assert_eq!(first.envelope.id, envelope.id);

    let redelivered = tokio::time::timeout(Duration::from_secs(10), messages.next())
        .await
        .expect("the unacknowledged message must be redelivered")
        .expect("message stream ended")
        .expect("message should parse");
    assert_eq!(
        redelivered.envelope.id, envelope.id,
        "the redelivered message is the same event"
    );
    redelivered.ack().await?;

    // acked now: quiet.
    assert!(
        tokio::time::timeout(QUIET_WINDOW, messages.next())
            .await
            .is_err(),
        "an acked message must stop being redelivered"
    );
    Ok(())
}

#[tokio::test]
async fn poison_messages_can_be_terminated_without_infinite_redelivery() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let jetstream = bus.jetstream();
    let stream = jetstream.get_or_create_stream(&sandbox_spec()?).await?;

    // One good event, then a poison message: bytes that are not an envelope at all.
    let subject = Subject::new("sandbox", Version::V0, "env.ready")?;
    let good = EventEnvelope::new(
        "sandbox-service",
        EnvReady {
            env_id: Uuid::now_v7(),
            services: vec!["postgres".to_owned()],
            metadata: Default::default(),
        },
    );
    jetstream.publish(&subject, &good).await?;
    bus.client()
        .publish(subject.to_string(), "not an envelope".into())
        .await?;

    // ack_wait of 1s: an unacknowledged poison message would redeliver quickly.
    let consumer = stream
        .durable_consumer(&ConsumerSpec::new("poison", None).with_ack_wait(Duration::from_secs(1)))
        .await?;
    let mut messages = consumer.messages::<EnvReady>().await?;

    let first = receive(&mut messages).await;
    assert_eq!(first.envelope.id, good.id);
    first.ack().await?;

    // The poison message surfaces as an error that carries the raw message.
    let next = tokio::time::timeout(RECEIVE_TIMEOUT, messages.next())
        .await
        .expect("timed out waiting for the poison message")
        .expect("message stream ended");
    let error = next.expect_err("the unparsable message must surface as an error");
    let malformed = error
        .malformed()
        .expect("the parse error carries the raw message");
    assert_eq!(malformed.subject(), "sandbox.v0.env.ready");
    assert!(
        malformed.cause().contains("envelope"),
        "the cause explains the parse failure: {}",
        malformed.cause()
    );
    malformed.terminate().await?;

    // Terminated: no redelivery even after the 1s ack_wait would have fired.
    assert!(
        tokio::time::timeout(Duration::from_millis(2500), messages.next())
            .await
            .is_err(),
        "a terminated poison message must not redeliver"
    );
    Ok(())
}

#[tokio::test]
async fn publish_with_id_deduplicates_within_the_duplicate_window() -> TestResult {
    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let jetstream = bus.jetstream();
    let stream = jetstream.get_or_create_stream(&sandbox_spec()?).await?;

    let subject = Subject::new("sandbox", Version::V0, "env.created")?;
    let first = jetstream
        .publish_with_id(
            &subject,
            &EventEnvelope::new("sandbox-service", env_created("one")),
            "stable-id",
        )
        .await?;
    assert!(!first.duplicate);

    // Same id, different payload: stored once, flagged duplicate.
    let second = jetstream
        .publish_with_id(
            &subject,
            &EventEnvelope::new("sandbox-service", env_created("two")),
            "stable-id",
        )
        .await?;
    assert!(
        second.duplicate,
        "the same Nats-Msg-Id within the window dedups"
    );
    assert_eq!(
        second.sequence, first.sequence,
        "the duplicate ack points at the stored message"
    );

    // Plain publish sends no id, so it never deduplicates.
    let third = jetstream
        .publish(
            &subject,
            &EventEnvelope::new("sandbox-service", env_created("three")),
        )
        .await?;
    assert!(!third.duplicate);

    let info = stream.info().await?;
    assert_eq!(
        info.state.messages, 2,
        "two stored messages: one id-deduped, one plain"
    );
    Ok(())
}

struct StaticProofMinter;

impl aioverload_events::command::ProofMinter for StaticProofMinter {
    fn mint<'a>(
        &'a self,
        _subject: &'a Subject,
        _payload_hash: &'a str,
    ) -> aioverload_events::command::BoxFuture<'a, SharedResult<String>> {
        Box::pin(async { Ok("test-proof".to_string()) })
    }
}

#[tokio::test]
async fn await_reply_skips_unrelated_replies_under_one_deadline() -> TestResult {
    use aioverload_events::command::{CommandReply, command_subject};

    let (_container, url) = start_nats().await?;
    let bus = EventBus::connect(&url).await?;
    let commands = SubjectFilter::new("sandbox.v0.env.*.cmd.exec")?;
    bus.jetstream()
        .get_or_create_stream(&StreamSpec::new("REPLY_CMD", vec![commands.clone()]))
        .await?;

    let env_id = Uuid::now_v7();
    let subject = command_subject("sandbox", Version::V0, "env", env_id.to_string(), "exec")?;
    let reply_subject = Subject::new("sandbox", Version::V0, format!("env.{env_id}.evt.reply"))?;

    // Two concurrent commands on the same resource share one reply subject;
    // the responder answers the second command first.
    let first = EventEnvelope::new("caller", serde_json::json!({ "cmd": "first" }));
    let second = EventEnvelope::new("caller", serde_json::json!({ "cmd": "second" }));
    let mut subscriber = bus.client().subscribe(commands.to_string()).await?;
    bus.client().flush().await?;

    let responder_bus = bus.clone();
    let responder_reply = reply_subject.clone();
    let responder = tokio::spawn(async move {
        let mut received = Vec::new();
        while received.len() < 2 {
            let message = subscriber.next().await.expect("two commands arrive");
            let envelope: EventEnvelope<serde_json::Value> =
                serde_json::from_slice(&message.payload).expect("command envelope parses");
            received.push(envelope);
        }
        for envelope in received.iter().rev() {
            let reply = EventEnvelope::new(
                "worker",
                CommandReply::ok(envelope.id, envelope.payload["cmd"].clone()),
            );
            responder_bus
                .publish(&responder_reply, &reply)
                .await
                .expect("reply publishes");
        }
    });

    let (first_result, second_result) = tokio::join!(
        bus.publish_command_await_reply::<_, String, _>(
            &subject,
            &reply_subject,
            &first,
            &StaticProofMinter,
            RECEIVE_TIMEOUT,
        ),
        bus.publish_command_await_reply::<_, String, _>(
            &subject,
            &reply_subject,
            &second,
            &StaticProofMinter,
            RECEIVE_TIMEOUT,
        ),
    );
    responder.await?;
    assert_eq!(first_result?, "first");
    assert_eq!(second_result?, "second");

    // Unrelated replies arriving faster than `bound` must neither error the
    // wait nor reset its single overall deadline.
    let noise_bus = bus.clone();
    let noise_reply = reply_subject.clone();
    let noise = tokio::spawn(async move {
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let unrelated = EventEnvelope::new(
                "worker",
                CommandReply::ok(Uuid::now_v7(), serde_json::json!("noise")),
            );
            let _ = noise_bus.publish(&noise_reply, &unrelated).await;
        }
    });
    let pending = EventEnvelope::new("caller", serde_json::json!({ "cmd": "never-answered" }));
    let started = std::time::Instant::now();
    let error = bus
        .publish_command_await_reply::<_, String, _>(
            &subject,
            &reply_subject,
            &pending,
            &StaticProofMinter,
            Duration::from_millis(150),
        )
        .await
        .expect_err("an unanswered command times out");
    let elapsed = started.elapsed();
    noise.await?;
    assert!(error.to_string().contains("timed out"), "{error}");
    assert!(
        elapsed < Duration::from_millis(700),
        "the deadline is global, not reset per unrelated reply: {elapsed:?}"
    );
    Ok(())
}
