//! The session command journal (ADR-0016), proven against a real
//! Postgres: first-writer-wins across two store instances, transient
//! recovery, terminal crash reconciliation, get-or-create adoption, and
//! verbatim replay after a restart — the guarantees the future NATS
//! command face will lean on (a JetStream redelivery is just another
//! begin with the same id).

mod common;

use std::time::Duration;

use aioverload_harness::ops::{self, CreateContent, MessagePlan, OpsError};
use aioverload_harness::session::{
    BeginCommand, CrashRecovery, SessionEvent, SessionEventData, SessionRecord, SessionStatus,
    SessionStore, TurnExit, UserMessage,
};
use common::Containers;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// One real Postgres, migrated, with two store instances on it — the
/// two-replica shape the journal must arbitrate.
async fn two_stores() -> TestResult<(Containers, SessionStore, SessionStore, String)> {
    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let mut containers = Containers::connect().await?;
    let (_, db_url) = common::start_postgres(&mut containers, &run).await?;
    let pool = aioverload_harness::session::connect(&db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let first = SessionStore::new(pool.clone());
    let second = SessionStore::new(pool);
    Ok((containers, first, second, db_url))
}

/// A create content for the tests.
fn content(session_id: Uuid, principal: Uuid) -> CreateContent {
    CreateContent {
        session_id,
        provider_profile: "ollama".to_string(),
        model: "llama3".to_string(),
        system_prompt: "you are under test".to_string(),
        env_id: None,
        tools: vec!["echo".to_string()],
        principal_id: principal,
    }
}

/// Ages a command's lease behind the store's back — what a crash plus a
/// quiet period looks like.
async fn age_lease(store: &SessionStore, command_id: Uuid) -> TestResult<()> {
    sqlx::query(
        "UPDATE session_commands SET lease_until = now() - interval '1 second' WHERE command_id = $1",
    )
    .bind(command_id)
    .execute(store.pool())
    .await?;
    Ok(())
}

/// Two instances race one command id: exactly one wins the claim, the
/// loser reports the command in flight, and once the winner completes,
/// the loser's redelivery replays the stored result.
#[tokio::test]
async fn two_instances_race_one_command() -> TestResult<()> {
    let (_containers, first, second, _url) = two_stores().await?;
    let command_id = Uuid::now_v7();
    let session_id = Uuid::now_v7();

    let (one, two) = tokio::join!(
        first.begin_command(
            command_id,
            session_id,
            "message",
            "hash-a",
            Duration::from_secs(60),
            CrashRecovery::Terminal,
        ),
        second.begin_command(
            command_id,
            session_id,
            "message",
            "hash-a",
            Duration::from_secs(60),
            CrashRecovery::Terminal,
        ),
    );
    let outcomes = [one?, two?];
    let fresh = outcomes
        .iter()
        .filter(|outcome| matches!(outcome, BeginCommand::Fresh))
        .count();
    assert_eq!(
        fresh, 1,
        "exactly one instance claims the command: {outcomes:?}"
    );
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, BeginCommand::InProgress)),
        "the loser reports the command in flight: {outcomes:?}"
    );

    // the winner completes; the loser's redelivery replays the result
    first
        .complete_command(command_id, &serde_json::json!({"done": true}))
        .await?;
    match second
        .begin_command(
            command_id,
            session_id,
            "message",
            "hash-a",
            Duration::from_secs(60),
            CrashRecovery::Terminal,
        )
        .await?
    {
        BeginCommand::Replay(result) => assert_eq!(result["done"], true),
        other => panic!("the redelivery replays the stored result: {other:?}"),
    }
    Ok(())
}

/// Get-or-create: the same id with the same content replays the created
/// session (the creation runs once), different content is a conflict,
/// and a crashed creation is adopted from the sessions table — never
/// re-inserted, never doubled.
#[tokio::test]
async fn create_is_idempotent_and_crash_adopting() -> TestResult<()> {
    let (_containers, first, second, _url) = two_stores().await?;
    let principal = Uuid::now_v7();
    let session_id = Uuid::now_v7();
    let request = content(session_id, principal);

    // the creation executes once
    let created = ops::create_session(&first, &request).await?;
    assert!(created.was_executed());
    let record = created.into_inner();
    assert_eq!(record.id, session_id);
    assert_eq!(record.principal_id, principal);

    // the redelivery — even from another instance — replays the record
    let replayed = ops::create_session(&second, &request).await?;
    assert!(!replayed.was_executed(), "the redelivery replays");
    assert_eq!(replayed.into_inner(), record);

    // different content under the same id is an honest conflict
    let mut different = content(session_id, principal);
    different.model = "mistral-small".to_string();
    match ops::create_session(&second, &different).await {
        Err(OpsError::Conflict(message)) => {
            assert!(message.contains("different content"), "{message}");
        }
        other => panic!("different content conflicts: {other:?}"),
    }

    // a crashed creator: the command row is in flight, its lease expired,
    // and the session row landed — the redelivery adopts it
    let crashed_id = Uuid::now_v7();
    let crashed = content(crashed_id, principal);
    let won = first
        .begin_command(
            crashed_id,
            crashed_id,
            "create",
            &crashed.hash(),
            Duration::from_secs(900),
            CrashRecovery::Retry,
        )
        .await?;
    assert!(
        matches!(won, BeginCommand::Fresh),
        "the crash seed wins: {won:?}"
    );
    // the creator crashes between the insert and the completion
    first
        .insert_session(&SessionRecord {
            id: crashed_id,
            principal_id: principal,
            provider_profile: "ollama".to_string(),
            model: "llama3".to_string(),
            system_prompt: "you are under test".to_string(),
            env_id: None,
            tools: vec!["echo".to_string()],
            status: SessionStatus::Active,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .await?;
    age_lease(&first, crashed_id).await?;

    let adopted = ops::create_session(&second, &crashed).await?;
    assert!(
        !adopted.was_executed(),
        "the crashed creation is adopted, not re-run"
    );
    assert_eq!(adopted.into_inner().id, crashed_id);

    // and a crashed creation whose row never landed re-runs cleanly
    let lost_id = Uuid::now_v7();
    let lost = content(lost_id, principal);
    let won = first
        .begin_command(
            lost_id,
            lost_id,
            "create",
            &lost.hash(),
            Duration::from_secs(900),
            CrashRecovery::Retry,
        )
        .await?;
    assert!(matches!(won, BeginCommand::Fresh));
    age_lease(&first, lost_id).await?;
    let recreated = ops::create_session(&second, &lost).await?;
    assert!(
        recreated.was_executed(),
        "a crashed creation with no row re-runs"
    );
    assert_eq!(recreated.into_inner().id, lost_id);
    Ok(())
}

/// A message executes once: the redelivery replays the turn's stored
/// events verbatim — after a restart too — and a crashed message is
/// terminal, never silently re-run.
#[tokio::test]
async fn a_message_replays_verbatim_after_a_restart() -> TestResult<()> {
    let (containers, first, _second, db_url) = two_stores().await?;
    let principal = Uuid::now_v7();
    let session_id = Uuid::now_v7();
    let request = content(session_id, principal);
    ops::create_session(&first, &request).await?;

    // the first instance runs the turn: the user message and the exit
    // land in the store, then the command completes
    let command_id = Uuid::now_v7();
    let turn_id = Uuid::now_v7();
    match ops::begin_message(&first, session_id, command_id, "hello").await? {
        MessagePlan::Fresh => {}
        other => panic!("the first message is fresh: {other:?}"),
    }
    first
        .append_event(
            &SessionEvent::new(SessionEventData::Message(UserMessage {
                session_id,
                seq: 0,
                at: chrono::Utc::now(),
                message_id: turn_id,
                content: "hello".to_string(),
            })),
            &aioverload_harness::EventsQuotaConfig::default(),
        )
        .await?;
    first
        .append_event(
            &SessionEvent::new(SessionEventData::Exit(TurnExit {
                session_id,
                seq: 0,
                at: chrono::Utc::now(),
                turn_id,
                reason: "answered".to_string(),
            })),
            &aioverload_harness::EventsQuotaConfig::default(),
        )
        .await?;
    ops::complete_message(&first, command_id, session_id, turn_id, "answered").await?;

    // the restart: a brand-new pool, the daemon's memory gone
    drop(first);
    let restarted = SessionStore::new(aioverload_harness::session::connect(&db_url).await?);
    let replayed = ops::begin_message(&restarted, session_id, command_id, "hello").await?;
    let MessagePlan::Replay {
        turn_id: replayed_turn,
        outcome,
        events,
    } = replayed
    else {
        panic!("the redelivery replays the stored turn: {replayed:?}");
    };
    // the replay carries everything the exact reply rebuild needs
    assert_eq!(replayed_turn, turn_id);
    assert_eq!(outcome, "answered");
    let kinds: Vec<&str> = events.iter().map(|e| e.data.kind_segment()).collect();
    assert_eq!(kinds, ["message", "exit"], "the turn's events, in order");
    assert_eq!(events[0].data.payload_json()["content"], "hello");
    assert_eq!(events[1].data.payload_json()["reason"], "answered");

    // a crashed message: the turn may have run partially — the outcome
    // is honestly unknown, so the redelivery replays the terminal error
    let crashed_command = Uuid::now_v7();
    match ops::begin_message(&restarted, session_id, crashed_command, "again").await? {
        MessagePlan::Fresh => {}
        other => panic!("the crash seed is fresh: {other:?}"),
    }
    age_lease(&restarted, crashed_command).await?;
    match ops::begin_message(&restarted, session_id, crashed_command, "again").await {
        Err(OpsError::Failed(message)) => {
            assert!(
                message.contains("outcome is unknown"),
                "the crash replays the terminal honesty: {message}"
            );
        }
        other => panic!("a crashed message is terminal: {other:?}"),
    }

    // a transient failure (the turn never started) is retaken and re-run
    let retry_command = Uuid::now_v7();
    match ops::begin_message(&restarted, session_id, retry_command, "third").await? {
        MessagePlan::Fresh => {}
        other => panic!("the retry seed is fresh: {other:?}"),
    }
    ops::fail_message(
        &restarted,
        retry_command,
        session_id,
        Uuid::now_v7(), // the turn never started: no event carries this id
        "the session already runs a turn",
    )
    .await?;
    match ops::begin_message(&restarted, session_id, retry_command, "third").await? {
        MessagePlan::Fresh => {}
        other => panic!("a transient failure is taken over and re-run: {other:?}"),
    }
    let _ = containers;
    Ok(())
}

/// A message id reused with different content is a conflict, and a stop
/// is idempotent: the double stop replays the recorded flag, and a
/// crashed stop is taken over and re-run — re-stopping doubles nothing.
#[tokio::test]
async fn conflicts_and_idempotent_stops() -> TestResult<()> {
    let (_containers, first, second, _url) = two_stores().await?;
    let principal = Uuid::now_v7();
    let session_id = Uuid::now_v7();
    ops::create_session(&first, &content(session_id, principal)).await?;

    // same command id, different content: conflict
    let command_id = Uuid::now_v7();
    match ops::begin_message(&first, session_id, command_id, "one").await? {
        MessagePlan::Fresh => {}
        other => panic!("the seed is fresh: {other:?}"),
    }
    match ops::begin_message(&second, session_id, command_id, "two").await {
        Err(OpsError::Conflict(message)) => {
            assert!(message.contains("different request"), "{message}");
        }
        other => panic!("different content conflicts: {other:?}"),
    }

    // the double stop: one effect, one replayed flag
    let turns = aioverload_harness::agent_loop::TurnHub::new();
    let stop_id = Uuid::now_v7();
    let first_stop = ops::stop_session(&first, &turns, session_id, stop_id).await?;
    assert!(first_stop.was_executed());
    assert!(!first_stop.into_inner(), "no turn was running");
    let second_stop = ops::stop_session(&second, &turns, session_id, stop_id).await?;
    assert!(!second_stop.was_executed(), "the double stop replays");
    assert!(!second_stop.into_inner());

    // a crashed stop: taken over and re-run (the effect is idempotent)
    let crashed_stop = Uuid::now_v7();
    let won = first
        .begin_command(
            crashed_stop,
            session_id,
            "stop",
            &ops::request_hash("stop", session_id, &serde_json::Value::Null),
            Duration::from_secs(900),
            CrashRecovery::Retry,
        )
        .await?;
    assert!(matches!(won, BeginCommand::Fresh));
    age_lease(&first, crashed_stop).await?;
    let retaken = ops::stop_session(&second, &turns, session_id, crashed_stop).await?;
    assert!(
        retaken.was_executed(),
        "a crashed stop is taken over and re-run"
    );
    Ok(())
}
