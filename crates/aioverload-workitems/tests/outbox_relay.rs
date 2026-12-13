//! M3b workitems transactional outbox (ADR-0039 §4): project/item lifecycle
//! events and their activity rows commit in the SAME Postgres transaction as
//! the state change, a refused transition writes no outbox row, and two
//! worker relays deliver one broker-visible event per id on
//! `WORKITEMS_EVENTS`.

mod support;

use std::sync::Arc;
use std::time::Duration;

use aioverload_events::EventBus;
use aioverload_events::outbox::{OutboxRelay, ensure_events_stream};
use aioverload_iam::principal::PrincipalKind;
use aioverload_workitems::contracts::{CreateItemRequest, CreateProjectRequest, TransitionRequest};
use aioverload_workitems::events::Events;
use aioverload_workitems::ops::Ops;
use aioverload_workitems::start::{CancelError, FlowCommandPort};
use aioverload_workitems::store::{JOURNAL_LEASE, Store};
use serde_json::Value;
use support::*;
use uuid::Uuid;

struct NoopFlow;

impl FlowCommandPort for NoopFlow {
    fn service_token(&self) -> String {
        String::new()
    }

    fn start_workflow<'a>(
        &'a self,
        _workflow: (String, u32),
        execution_id: Uuid,
        _job_id: Uuid,
        _correlation_id: Uuid,
        _input: Value,
        _initiator_id: Uuid,
    ) -> aioverload_iam::BoxFuture<'a, aioverload_shared::SharedResult<Uuid>> {
        Box::pin(async move { Ok(execution_id) })
    }

    fn cancel_execution<'a>(
        &'a self,
        _execution_id: Uuid,
        _envelope_id: Uuid,
        _correlation_id: Uuid,
    ) -> aioverload_iam::BoxFuture<'a, Result<(), CancelError>> {
        Box::pin(async move { Ok(()) })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn workitems_outbox_commits_atomically_and_relays_once_across_two_workers() -> TestResult {
    let docker = docker().await?;
    let suffix = Uuid::now_v7().simple().to_string();
    let suffix = &suffix[suffix.len() - 12..];
    let pg = start_container(
        &docker,
        &format!("workitems-outbox-pg-{suffix}"),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".to_string()],
        vec![],
    )
    .await?;
    let nats = start_container(
        &docker,
        &format!("workitems-outbox-nats-{suffix}"),
        "nats:2-alpine",
        "4222/tcp",
        vec![],
        vec!["-js".to_string()],
    )
    .await?;
    let admin_url = format!(
        "postgres://postgres:postgres@127.0.0.1:{}/postgres",
        pg.port
    );
    let mut admin_pool = None;
    for _ in 0..60 {
        if let Ok(pool) = sqlx::PgPool::connect(&admin_url).await
            && sqlx::query("SELECT 1").execute(&pool).await.is_ok()
        {
            admin_pool = Some(pool);
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let admin_pool = admin_pool.ok_or("the test Postgres never became ready")?;
    sqlx::query("CREATE DATABASE workitems")
        .execute(&admin_pool)
        .await?;
    admin_pool.close().await;
    let store = Store::connect_and_migrate(
        &format!(
            "postgres://postgres:postgres@127.0.0.1:{}/workitems",
            pg.port
        ),
        JOURNAL_LEASE,
    )
    .await?;
    let bus = EventBus::connect(format!("nats://127.0.0.1:{}", nats.port)).await?;
    let ops = Ops::new(
        store.clone(),
        Events::connected(store.clone()),
        Arc::new(aioverload_iam::OutboxAuditSink::new(
            store.clone(),
            "workitems-service",
        )),
        aioverload_workitems::guard::IamDelegationSource::new(
            "http://127.0.0.1:1",
            Duration::from_millis(200),
            Duration::from_millis(200),
        )?,
        Arc::new(NoopFlow),
        ("story".to_string(), 1),
        ("implementation".to_string(), 1),
    );

    let owner = Uuid::now_v7();
    let project_id = Uuid::now_v7();
    ops.create_project(
        &CreateProjectRequest {
            id: Some(project_id),
            name: "Outbox".to_string(),
            description: String::new(),
        },
        owner,
        PrincipalKind::Human,
        false,
    )
    .await?;
    let epic = ops
        .create_item(
            &CreateItemRequest {
                id: None,
                type_name: "epic".to_string(),
                parent_id: None,
                title: "the outbox epic".to_string(),
                description: String::new(),
                acceptance_criteria: String::new(),
                project_id: Some(project_id),
                target_repo: None,
            },
            owner,
            false,
        )
        .await?;
    let story = ops
        .create_item(
            &CreateItemRequest {
                id: None,
                type_name: "story".to_string(),
                parent_id: Some(epic.id),
                title: "the outbox story".to_string(),
                description: String::new(),
                acceptance_criteria: String::new(),
                project_id: Some(project_id),
                target_repo: None,
            },
            owner,
            false,
        )
        .await?;
    ops.transition_item(
        story.id,
        &TransitionRequest {
            to: "cancelled".to_string(),
        },
        owner,
        false,
    )
    .await?;

    // A refused transition writes neither a state change nor an outbox row.
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM workitems_outbox")
        .fetch_one(store.pool())
        .await?;
    assert_eq!(
        before, 4,
        "project.created + epic.created + story.created + item.status_changed"
    );
    assert!(
        ops.transition_item(
            story.id,
            &TransitionRequest {
                to: "done".to_string(),
            },
            owner,
            false,
        )
        .await
        .is_err(),
        "an illegal transition is refused"
    );
    let after: i64 = sqlx::query_scalar("SELECT count(*) FROM workitems_outbox")
        .fetch_one(store.pool())
        .await?;
    assert_eq!(after, before, "the refused transition wrote no outbox row");

    ensure_events_stream(
        &bus,
        "WORKITEMS_EVENTS",
        &[
            "workitems.v0.item.*",
            "workitems.v0.project.*",
            "workitems.v0.proposal.*",
            "workitems.v0.implementation.*",
        ],
    )
    .await?;
    let relay_a = OutboxRelay::new(store.clone(), bus.clone(), "wi-worker-a");
    let relay_b = OutboxRelay::new(store.clone(), bus.clone(), "wi-worker-b");
    let (a, b) = tokio::join!(relay_a.pump_once(), relay_b.pump_once());
    assert_eq!(a? + b?, 4);
    let js = async_nats::jetstream::new(bus.client().clone());
    let mut stream = js.get_stream("WORKITEMS_EVENTS").await?;
    assert_eq!(stream.info().await?.state.messages, 4);
    let subjects: Vec<String> =
        sqlx::query_scalar("SELECT subject FROM workitems_outbox ORDER BY created_at, id")
            .fetch_all(store.pool())
            .await?;
    assert_eq!(
        subjects,
        vec![
            "workitems.v0.project.created",
            "workitems.v0.item.created",
            "workitems.v0.item.created",
            "workitems.v0.item.status_changed",
        ]
    );

    // A claimed batch comes back in `(created_at, id)` order even when
    // insertion and primary-key order disagree (`UPDATE .. RETURNING` alone
    // does not preserve the subquery's order).
    let first = Uuid::now_v7();
    let second = Uuid::now_v7();
    let third = Uuid::now_v7();
    for (id, offset) in [(third, 3), (first, 1), (second, 2)] {
        sqlx::query(
            "INSERT INTO workitems_outbox (id, subject, envelope, created_at)
             VALUES ($1, 'workitems.v0.project.created', '{}', now() - ($2 * interval '1 second'))",
        )
        .bind(id)
        .bind(offset)
        .execute(store.pool())
        .await?;
    }
    let claimed = aioverload_events::outbox::OutboxStore::claim_outbox(
        &store,
        "order-probe",
        Uuid::now_v7(),
        10,
        Duration::from_secs(15),
    )
    .await?;
    assert_eq!(
        claimed.iter().map(|row| row.id).collect::<Vec<_>>(),
        vec![third, second, first],
        "claim_outbox returns the batch in (created_at, id) order"
    );

    pg.remove(&docker).await;
    nats.remove(&docker).await;
    Ok(())
}
