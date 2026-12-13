//! M3b review fix: one snapshot retention pass runs the snapshot sweep and
//! the orphan sweep independently, emits per-class error metrics, and
//! releases its scheduled tick for retry when either sweep fails.

mod support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_connectors::github::config::RetentionConfig;
use aioverload_connectors::github::retention::run_retention_pass;
use aioverload_connectors::github::snapshot::SNAPSHOT_PREFIX;
use aioverload_connectors::store::ConnectorStore;
use aioverload_shared::object_store::memory::InMemory;
use aioverload_shared::object_store::path::Path;
use aioverload_shared::object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use aioverload_shared::opentelemetry::metrics::{
    Counter, InstrumentBuilder, InstrumentProvider, Meter, MeterProvider, SyncInstrument,
};
use aioverload_shared::opentelemetry::{InstrumentationScope, KeyValue};
use chrono::{DateTime, Utc};
use sha2::Digest;
use support::{TestResult, docker, start_container};
use uuid::Uuid;

type RecordedAdds = Arc<Mutex<Vec<(String, Vec<KeyValue>, u64)>>>;

#[derive(Clone, Default)]
struct RecordingMeterProvider {
    adds: RecordedAdds,
}

impl MeterProvider for RecordingMeterProvider {
    fn meter_with_scope(&self, _scope: InstrumentationScope) -> Meter {
        Meter::new(Arc::new(RecordingMeter {
            adds: self.adds.clone(),
        }))
    }
}

struct RecordingMeter {
    adds: RecordedAdds,
}

impl InstrumentProvider for RecordingMeter {
    fn u64_counter(&self, builder: InstrumentBuilder<'_, Counter<u64>>) -> Counter<u64> {
        Counter::new(Arc::new(RecordingCounter {
            name: builder.name.to_string(),
            adds: self.adds.clone(),
        }))
    }
}

struct RecordingCounter {
    name: String,
    adds: RecordedAdds,
}

impl SyncInstrument<u64> for RecordingCounter {
    fn measure(&self, value: u64, attributes: &[KeyValue]) {
        self.adds.lock().unwrap_or_else(|p| p.into_inner()).push((
            self.name.clone(),
            attributes.to_vec(),
            value,
        ));
    }
}

fn error_count(adds: &[(String, Vec<KeyValue>, u64)], class: &str) -> u64 {
    adds.iter()
        .filter(|(name, attrs, _)| {
            name == "retention_errors_total"
                && attrs
                    .iter()
                    .any(|kv| kv.key.as_str() == "class" && kv.value.as_str() == class)
        })
        .map(|(_, _, value)| *value)
        .sum()
}

#[tokio::test(flavor = "multi_thread")]
async fn first_sweep_failure_still_runs_orphans_counts_metric_and_retries_tick() -> TestResult {
    let meter = RecordingMeterProvider::default();
    aioverload_shared::opentelemetry::global::set_meter_provider(meter.clone());

    let docker = docker().await?;
    let suffix = Uuid::now_v7().simple().to_string();
    let pg = start_container(
        &docker,
        &format!("connectors-retention-pass-{}", &suffix[suffix.len() - 12..]),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    let result = scenario(&pg.port, &meter).await;
    pg.remove(&docker).await;
    result
}

async fn scenario(pg_port: &str, meter: &RecordingMeterProvider) -> TestResult {
    let url = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres");
    let store = {
        let mut attempt = 0;
        loop {
            match ConnectorStore::connect_and_migrate(&url, Duration::from_secs(45)).await {
                Ok(store) => break store,
                Err(_) if attempt < 60 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(error) => return Err(error),
            }
        }
    };
    let objects: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let config = RetentionConfig {
        enabled: true,
        ..RetentionConfig::default()
    };
    let now =
        DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).expect("valid instant");

    let body = b"snapshot-body";
    let sha256: String = sha2::Sha256::digest(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let snapshot_key = format!("{SNAPSHOT_PREFIX}{sha256}.tar.gz");
    objects
        .put(
            &Path::from(snapshot_key.as_str()),
            PutPayload::from(body.to_vec()),
        )
        .await?;
    store
        .upsert_snapshot(
            &sha256,
            &snapshot_key,
            body.len() as i64,
            Some(now - chrono::Duration::days(2)),
            now - chrono::Duration::days(3),
        )
        .await?;

    let orphan_sha: String = sha2::Sha256::digest(b"orphan-body")
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let orphan_key = format!("{SNAPSHOT_PREFIX}{orphan_sha}.tar.gz");
    objects
        .put(
            &Path::from(orphan_key.as_str()),
            PutPayload::from(b"orphan-body".to_vec()),
        )
        .await?;

    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION fail_snapshot_sweep() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             RAISE EXCEPTION 'injected snapshot sweep failure';
         END;
         $$;
         CREATE TRIGGER test_fail_snapshot_sweep BEFORE UPDATE OR DELETE ON github_snapshots
             FOR EACH ROW EXECUTE FUNCTION fail_snapshot_sweep();",
    )
    .execute(store.pool())
    .await?;

    let pass_now = now + chrono::Duration::hours(25);
    let failed = run_retention_pass(&store, &objects, &config, pass_now).await;
    assert!(
        failed.is_err(),
        "the injected snapshot sweep failure surfaces"
    );
    assert!(
        objects
            .head(&Path::from(orphan_key.as_str()))
            .await
            .is_err(),
        "the orphan sweep still deleted the expired orphan object after the snapshot sweep failed"
    );
    let tombstoned: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM github_snapshots WHERE sha256 = $1")
            .bind(&sha256)
            .fetch_one(store.pool())
            .await?;
    assert_eq!(
        tombstoned, None,
        "the failed snapshot sweep tombstoned nothing"
    );
    {
        let adds = meter.adds.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            error_count(&adds, "snapshot"),
            1,
            "the snapshot failure emitted retention_errors_total{{class=\"snapshot\"}}: {adds:?}"
        );
    }

    let tick = aioverload_events::ticks::run_tick(
        &store,
        "connector.retention.test",
        42,
        "worker-a",
        Duration::from_secs(30),
        || run_retention_pass(&store, &objects, &config, pass_now),
    )
    .await;
    assert!(tick.is_err(), "a failed sweep fails the tick");

    sqlx::raw_sql("DROP TRIGGER test_fail_snapshot_sweep ON github_snapshots;")
        .execute(store.pool())
        .await?;
    let retried = aioverload_events::ticks::run_tick(
        &store,
        "connector.retention.test",
        42,
        "worker-b",
        Duration::from_secs(30),
        || run_retention_pass(&store, &objects, &config, pass_now),
    )
    .await?;
    assert!(
        retried,
        "the failed pass released tick 42 so a peer retried it immediately"
    );
    let tombstoned: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM github_snapshots WHERE sha256 = $1")
            .bind(&sha256)
            .fetch_one(store.pool())
            .await?;
    assert!(
        tombstoned.is_some(),
        "the retried pass tombstoned the expired snapshot"
    );
    Ok(())
}
