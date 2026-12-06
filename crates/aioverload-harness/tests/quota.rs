//! The session event quotas (ADR-0027 §6), proven against a real
//! Postgres: the exact count/payload/byte boundaries, race-safe
//! concurrency across two store instances, the exempt-but-counted
//! terminal kinds, and the turn that aborts explicitly — its `error` and
//! `exit` still recording — instead of dropping events silently.

mod common;

use std::sync::Arc;

use aioverload_harness::EventsQuotaConfig;
use aioverload_harness::session::{
    EventAppend, QuotaLimit, SessionEvent, SessionEventData, SessionRecord, SessionStatus,
    SessionStore, TurnExit, UserMessage,
};
use common::Containers;
use sqlx::Row;
use uuid::Uuid;

/// Everything a test can fail with.
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// A sink that drops the gate's decisions — the quota tests assert the
/// store, not the audit trail.
struct NoopSink;

impl aioverload_iam::audit::AuditSink for NoopSink {
    fn audit<'a>(
        &'a self,
        _event: &'a aioverload_iam::audit::AuditEvent,
    ) -> aioverload_iam::audit::BoxFuture<'a, aioverload_shared::SharedResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// One real Postgres, migrated, with one store on it.
async fn one_store() -> TestResult<(Containers, SessionStore)> {
    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let mut containers = Containers::connect().await?;
    let (_, db_url) = common::start_postgres(&mut containers, &run).await?;
    let pool = aioverload_harness::session::connect(&db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    Ok((containers, SessionStore::new(pool)))
}

/// A quota with the given limits.
fn quota_with(max_events: i64, max_payload: i64, max_bytes: i64) -> EventsQuotaConfig {
    EventsQuotaConfig {
        max_events_per_stream: max_events,
        max_event_payload_bytes: max_payload,
        max_stream_bytes: max_bytes,
    }
}

/// One message event for a session.
fn message(session_id: Uuid, content: &str) -> SessionEvent {
    SessionEvent::new(SessionEventData::Message(UserMessage {
        session_id,
        seq: 0, // the store assigns the real sequence
        at: chrono::Utc::now(),
        message_id: Uuid::now_v7(),
        content: content.to_string(),
    }))
}

/// One error event for a session.
fn error(session_id: Uuid, message: &str) -> SessionEvent {
    SessionEvent::new(SessionEventData::Error(
        aioverload_harness::session::SessionError {
            session_id,
            seq: 0,
            at: chrono::Utc::now(),
            message: message.to_string(),
        },
    ))
}

/// One exit event for a session.
fn exit(session_id: Uuid, reason: &str) -> SessionEvent {
    SessionEvent::new(SessionEventData::Exit(TurnExit {
        session_id,
        seq: 0,
        at: chrono::Utc::now(),
        turn_id: Uuid::now_v7(),
        reason: reason.to_string(),
    }))
}

/// The payload length the store measures for one event.
fn payload_len(event: &SessionEvent) -> i64 {
    serde_json::to_vec(&event.data.payload_json())
        .expect("the payload serializes")
        .len() as i64
}

/// One active session, directly in the store.
async fn insert_session(store: &SessionStore) -> TestResult<Uuid> {
    let session = store
        .insert_session(&SessionRecord {
            id: Uuid::now_v7(),
            principal_id: Uuid::now_v7(),
            provider_profile: "scripted".to_string(),
            model: "scripted".to_string(),
            system_prompt: String::new(),
            env_id: None,
            tools: Vec::new(),
            status: SessionStatus::Active,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .await?;
    Ok(session.id)
}

/// The session's exact counters, read behind the store's back.
async fn counters(store: &SessionStore, session_id: Uuid) -> TestResult<(i64, i64)> {
    let row = sqlx::query("SELECT events_count, events_bytes FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(store.pool())
        .await?;
    Ok((row.get("events_count"), row.get("events_bytes")))
}

/// The legacy rows of a pre-quota database get their exact counters from
/// the 0004 backfill: counts and payload bytes ARE computable in SQL —
/// the byte half measures the stored jsonb text rendering, the
/// SQL-computable truth of what was submitted.
#[tokio::test]
async fn the_backfill_counts_existing_events_exactly() -> TestResult<()> {
    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let mut containers = Containers::connect().await?;
    let (_, db_url) = common::start_postgres(&mut containers, &run).await?;
    let pool = aioverload_harness::session::connect(&db_url).await?;
    // the schema as the 0003 world knew it — the migrator cannot stop
    // mid-chain, so the pre-quota migrations apply file by file
    for migration in [
        include_str!("../migrations/0001_init.sql"),
        include_str!("../migrations/0002_session_commands.sql"),
        include_str!("../migrations/0003_command_replies.sql"),
    ] {
        sqlx::raw_sql(migration).execute(&pool).await?;
    }
    let session_id = Uuid::now_v7();
    sqlx::query("INSERT INTO sessions (id, principal_id, provider_profile, model) VALUES ($1, $2, 'scripted', 'scripted')")
        .bind(session_id)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await?;
    let empty_id = Uuid::now_v7();
    sqlx::query("INSERT INTO sessions (id, principal_id, provider_profile, model) VALUES ($1, $2, 'scripted', 'scripted')")
        .bind(empty_id)
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await?;
    // three legacy events with known jsonb text renderings: `{"a": 1}`
    // (8 bytes), `[1, 2]` (6), `"x"` (3)
    for (seq, payload) in [(1, "{\"a\":1}"), (2, "[1,2]"), (3, "\"x\"")] {
        sqlx::query("INSERT INTO session_events (id, session_id, seq, kind, payload) VALUES ($1, $2, $3, 'message', $4::jsonb)")
            .bind(Uuid::now_v7())
            .bind(session_id)
            .bind(seq)
            .bind(payload)
            .execute(&pool)
            .await?;
    }
    sqlx::raw_sql(include_str!("../migrations/0004_event_quotas.sql"))
        .execute(&pool)
        .await?;

    let store = SessionStore::new(pool);
    assert_eq!(counters(&store, session_id).await?, (3, 17));
    assert_eq!(
        counters(&store, empty_id).await?,
        (0, 0),
        "a session without events keeps the zero default"
    );
    // and the stream continues holelessly past the backfilled counters
    let event = message(session_id, "after the upgrade");
    let appended = store
        .append_event(&event, &quota_with(50_000, 262_144, 268_435_456))
        .await?;
    let EventAppend::Appended(stored) = appended else {
        panic!("the append after the backfill lands: {appended:?}");
    };
    assert_eq!(stored.data.seq(), 4, "the sequence continues, no hole");
    let (count, bytes) = counters(&store, session_id).await?;
    assert_eq!(count, 4);
    assert_eq!(
        bytes,
        17 + payload_len(&event),
        "the counter measures the submitted payload"
    );
    Ok(())
}

/// The count quota refuses at the exact boundary: `max` events land, the
/// next classifies `RefusedQuota(Events)` and the counters stay exact.
#[tokio::test]
async fn the_count_quota_refuses_at_the_exact_boundary() -> TestResult<()> {
    let (_containers, store) = one_store().await?;
    let session_id = insert_session(&store).await?;
    let quota = quota_with(3, i64::MAX, i64::MAX);
    let mut expected_bytes = 0;
    for n in 0..3 {
        let event = message(session_id, &format!("event {n}"));
        expected_bytes += payload_len(&event);
        let appended = store.append_event(&event, &quota).await?;
        assert!(
            matches!(appended, EventAppend::Appended(_)),
            "event {n} lands: {appended:?}"
        );
    }
    let refused = store
        .append_event(&message(session_id, "one too many"), &quota)
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::Events));
    assert_eq!(counters(&store, session_id).await?, (3, expected_bytes));
    assert_eq!(store.list_events(session_id).await?.len(), 3);
    Ok(())
}

/// The payload cap is checked in code before the statement: an oversized
/// event refuses without touching the counters, at the exact boundary.
#[tokio::test]
async fn the_payload_cap_refuses_one_oversized_event() -> TestResult<()> {
    let (_containers, store) = one_store().await?;
    let session_id = insert_session(&store).await?;
    let event = message(session_id, "a perfectly ordinary event");
    let len = payload_len(&event);
    let appended = store
        .append_event(&event, &quota_with(i64::MAX, len, i64::MAX))
        .await?;
    assert!(
        matches!(appended, EventAppend::Appended(_)),
        "an event exactly at the cap lands: {appended:?}"
    );
    let oversized = message(session_id, "a perfectly ordinary event");
    let oversized_len = payload_len(&oversized);
    let refused = store
        .append_event(
            &oversized,
            &quota_with(i64::MAX, oversized_len - 1, i64::MAX),
        )
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::PayloadBytes));
    assert_eq!(
        counters(&store, session_id).await?,
        (1, len),
        "a refused event consumes nothing"
    );
    Ok(())
}

/// The byte quota refuses at the exact boundary: the event that would
/// cross `max_stream_bytes` classifies `RefusedQuota(Bytes)`; one byte
/// more of headroom and it lands.
#[tokio::test]
async fn the_byte_quota_refuses_at_the_exact_boundary() -> TestResult<()> {
    let (_containers, store) = one_store().await?;
    let session_id = insert_session(&store).await?;
    let first = message(session_id, "the first");
    let second = message(session_id, "the second");
    let exact = payload_len(&first) + payload_len(&second);
    let quota = quota_with(i64::MAX, i64::MAX, exact);
    for event in [&first, &second] {
        let appended = store.append_event(event, &quota).await?;
        assert!(
            matches!(appended, EventAppend::Appended(_)),
            "an event exactly at the byte boundary lands: {appended:?}"
        );
    }
    let third = message(session_id, "the third");
    let refused = store.append_event(&third, &quota).await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::Bytes));
    assert_eq!(counters(&store, session_id).await?, (2, exact));

    // with headroom for the third event, the same shape lands — measured
    // on this session's own events, whose payloads carry its id
    let roomier = insert_session(&store).await?;
    let first_r = message(roomier, "the first");
    let second_r = message(roomier, "the second");
    let third_r = message(roomier, "the third");
    let with_headroom = payload_len(&first_r) + payload_len(&second_r) + payload_len(&third_r);
    let quota = quota_with(i64::MAX, i64::MAX, with_headroom);
    for event in [&first_r, &second_r, &third_r] {
        let appended = store.append_event(event, &quota).await?;
        assert!(
            matches!(appended, EventAppend::Appended(_)),
            "with headroom the event lands: {appended:?}"
        );
    }
    Ok(())
}

/// N parallel appends straddling the cap land exactly `max` rows with
/// exact counters — the parent row's lock serializes them, so no racing
/// pair both passes at the boundary (A6).
#[tokio::test]
async fn concurrent_appends_never_pass_the_cap() -> TestResult<()> {
    let (_containers, store) = one_store().await?;
    let session_id = insert_session(&store).await?;
    let quota = quota_with(10, i64::MAX, i64::MAX);
    let mut submitted = std::collections::HashMap::new();
    let mut tasks = Vec::new();
    for n in 0..20 {
        let event = message(session_id, &format!("racer {n}"));
        submitted.insert(event.id, payload_len(&event));
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store.append_event(&event, &quota).await
        }));
    }
    let mut appended = 0;
    let mut refused = 0;
    for task in tasks {
        match task.await? {
            Ok(EventAppend::Appended(_)) => appended += 1,
            Ok(EventAppend::RefusedQuota(QuotaLimit::Events)) => refused += 1,
            other => panic!("a racer lands or refuses on the count quota: {other:?}"),
        }
    }
    assert_eq!((appended, refused), (10, 10), "exactly the cap lands");
    let events = store.list_events(session_id).await?;
    assert_eq!(events.len(), 10);
    // the counter measures the submitted payloads, matched back by event id
    let expected_bytes: i64 = events.iter().map(|event| submitted[&event.id]).sum();
    assert_eq!(
        counters(&store, session_id).await?,
        (10, expected_bytes),
        "the counters are exact, not approximate"
    );
    let seqs: Vec<u64> = events.iter().map(|event| event.data.seq()).collect();
    assert_eq!(seqs, (1..=10).collect::<Vec<u64>>(), "no holes");
    Ok(())
}

/// The terminal kinds `error` and `exit` are exempt from the count quota
/// — the session must always record its own ending — but they still bump
/// the counters, and the overshoot stays bounded (A6).
#[tokio::test]
async fn the_terminal_kinds_are_exempt_but_counted() -> TestResult<()> {
    let (_containers, store) = one_store().await?;
    let session_id = insert_session(&store).await?;
    let quota = quota_with(2, i64::MAX, i64::MAX);
    let first = message(session_id, "event 0");
    let second = message(session_id, "event 1");
    for event in [&first, &second] {
        let appended = store.append_event(event, &quota).await?;
        assert!(matches!(appended, EventAppend::Appended(_)));
    }
    let refused = store
        .append_event(&message(session_id, "over the cap"), &quota)
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::Events));

    // the ending still records — and consumes storage like any event
    let error_event = error(session_id, "the turn hit the quota");
    let exit_event = exit(session_id, "error");
    let appended = store.append_event(&error_event, &quota).await?;
    assert!(
        matches!(appended, EventAppend::Appended(_)),
        "the error kind is exempt: {appended:?}"
    );
    let appended = store.append_event(&exit_event, &quota).await?;
    assert!(
        matches!(appended, EventAppend::Appended(_)),
        "the exit kind is exempt: {appended:?}"
    );
    // …but the exemption is not a bypass: ordinary kinds still refuse
    let refused = store
        .append_event(&message(session_id, "still over"), &quota)
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::Events));

    let events = store.list_events(session_id).await?;
    let kinds: Vec<&str> = events
        .iter()
        .map(|event| event.data.kind_segment())
        .collect();
    assert_eq!(kinds, ["message", "message", "error", "exit"]);
    let seqs: Vec<u64> = events.iter().map(|event| event.data.seq()).collect();
    assert_eq!(seqs, [1, 2, 3, 4], "no holes");
    let expected_bytes = payload_len(&first)
        + payload_len(&second)
        + payload_len(&error_event)
        + payload_len(&exit_event);
    assert_eq!(
        counters(&store, session_id).await?,
        (4, expected_bytes),
        "the exempt events bumped the counters, measured on the submitted payloads"
    );
    Ok(())
}

/// The exemption covers the count/byte quotas only: a terminal kind stays
/// payload-capped like any event.
#[tokio::test]
async fn the_terminal_kinds_stay_payload_capped() -> TestResult<()> {
    let (_containers, store) = one_store().await?;
    let session_id = insert_session(&store).await?;
    let quota = quota_with(i64::MAX, 16, i64::MAX);
    let refused = store
        .append_event(
            &error(session_id, "an error message far beyond sixteen bytes"),
            &quota,
        )
        .await?;
    assert_eq!(refused, EventAppend::RefusedQuota(QuotaLimit::PayloadBytes));
    assert_eq!(counters(&store, session_id).await?, (0, 0));
    assert!(store.list_events(session_id).await?.is_empty());
    Ok(())
}

/// An append to a session that does not exist is an honest error, never
/// a silent refusal.
#[tokio::test]
async fn an_append_to_a_missing_session_is_an_error() -> TestResult<()> {
    let (_containers, store) = one_store().await?;
    let missing = Uuid::now_v7();
    let result = store
        .append_event(
            &message(missing, "into the void"),
            &quota_with(10, 1024, 1024),
        )
        .await;
    let error = result.expect_err("a missing session refuses the append");
    assert!(error.to_string().contains("no such session"), "{error}");
    Ok(())
}

/// A quota refusal aborts the turn with an explicit error — and the
/// turn's `error` and `exit` events still record, exempt and counted
/// (A6's harness half).
#[tokio::test]
async fn a_quota_refusal_aborts_the_turn_and_the_ending_records() -> TestResult<()> {
    use aioverload_harness::agent_loop::{TurnContext, TurnLimits, TurnMessage, run_turn};
    use aioverload_harness::providers::{ModelItem, ScriptedProvider, ScriptedStep, TokenUsage};

    let run = format!("{}-{}", std::process::id(), Uuid::now_v7().simple());
    let mut containers = Containers::connect().await?;
    let (_, db_url) = common::start_postgres(&mut containers, &run).await?;
    let (_, nats_url) = common::start_nats(&mut containers, &run).await?;
    let pool = aioverload_harness::session::connect(&db_url).await?;
    aioverload_harness::session::migrate(&pool).await?;
    let store = SessionStore::new(pool);
    let bus = aioverload_events::EventBus::connect(
        aioverload_events::BusOptions::new(nats_url.as_str()).with_name("harness-quota-test"),
    )
    .await?;
    // one event fits; the turn's second ordinary event refuses
    let events = Arc::new(aioverload_harness::session::SessionEvents::connected(
        store.clone(),
        bus,
        None,
        quota_with(1, i64::MAX, i64::MAX),
    ));
    let catalog = aioverload_harness::tools::ToolCatalog::load_committed()?;
    let mcp = Arc::new(aioverload_harness::tools::mcp::McpHost::empty());
    let registry = Arc::new(aioverload_harness::tools::ToolRegistry::new(
        catalog, mcp, None, 60,
    ));
    let routes = aioverload_harness::openapi::contracts()?;
    let contracts = aioverload_harness::permissions::cedar_contracts(routes, registry.catalog());
    let policy_store = aioverload_harness::permissions::policy_store(&contracts)?;
    let authorizer = Arc::new(aioverload_iam::authorizer::Authorizer::new(policy_store));
    let gate = aioverload_harness::permissions::ToolGate::new(
        authorizer,
        Arc::new(NoopSink) as Arc<dyn aioverload_iam::audit::AuditSink>,
    );
    let provider = Arc::new(ScriptedProvider::new(vec![ScriptedStep::reply(vec![
        ModelItem::Text("an answer that cannot record".to_string()),
        ModelItem::Done(TokenUsage::default()),
    ])]));
    let session = store
        .insert_session(&SessionRecord {
            id: Uuid::now_v7(),
            principal_id: Uuid::now_v7(),
            provider_profile: "scripted".to_string(),
            model: "scripted".to_string(),
            system_prompt: String::new(),
            env_id: None,
            tools: Vec::new(),
            status: SessionStatus::Active,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        })
        .await?;
    let (live, _receiver) = tokio::sync::broadcast::channel(64);
    let context = TurnContext {
        session: session.clone(),
        principal: aioverload_iam::principal::Principal {
            id: Uuid::now_v7(),
            kind: aioverload_iam::principal::PrincipalKind::Human,
            name: "alice".to_string(),
            roles: Default::default(),
            scopes: Default::default(),
            on_behalf_of: None,
            disabled: false,
        },
        provider,
        bearer: None,
        registry,
        gate,
        events,
        limits: TurnLimits {
            max_turn_steps: 4,
            max_context_tokens: 4_000,
        },
        live,
    };
    let outcome = run_turn(
        context,
        TurnMessage {
            message_id: Uuid::now_v7(),
            content: "hello".to_string(),
        },
        tokio_util::sync::CancellationToken::new(),
    )
    .await?;
    assert!(
        matches!(
            outcome,
            aioverload_harness::agent_loop::TurnOutcome::Errored
        ),
        "the turn aborts on the quota: {outcome:?}"
    );

    let recorded = store.list_events(session.id).await?;
    let kinds: Vec<&str> = recorded
        .iter()
        .map(|event| event.data.kind_segment())
        .collect();
    assert_eq!(
        kinds,
        ["message", "error", "exit"],
        "the user message landed, the answer refused, the ending recorded"
    );
    let error_event = &recorded[1];
    assert_eq!(
        error_event.data.payload_json()["message"],
        "session event quota exceeded (max_events_per_stream)",
        "the explicit error names the limit — and nothing else"
    );
    assert_eq!(recorded[2].data.payload_json()["reason"], "error");
    // the exempt ending consumed storage like any event; the exact byte
    // metering on submitted payloads is proven in the store-level tests
    // (the turn's own events are not observable before their stamp)
    let (count, bytes) = counters(&store, session.id).await?;
    assert_eq!(count, 3, "the exempt ending bumped the counter");
    assert!(bytes > 0);
    Ok(())
}
