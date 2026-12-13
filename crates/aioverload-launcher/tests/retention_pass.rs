//! M3b review fix: one retention pass runs the artifact sweep and the
//! orphan sweep independently, emits per-class error metrics, and releases
//! its scheduled tick for retry when either sweep fails.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aioverload_launcher::artifacts::{Artifacts, CLASS_RUN_OUTPUT};
use aioverload_launcher::config::RetentionConfig;
use aioverload_launcher::retention::run_retention_pass;
use aioverload_launcher::state::{ArtifactMeta, RunLease, RunStatus, Store};
use aioverload_shared::object_store::memory::InMemory;
use aioverload_shared::object_store::path::Path;
use aioverload_shared::object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use aioverload_shared::opentelemetry::metrics::{
    Counter, InstrumentBuilder, InstrumentProvider, Meter, MeterProvider, SyncInstrument,
};
use aioverload_shared::opentelemetry::{InstrumentationScope, KeyValue};
use chrono::{DateTime, Utc};
use common::{TestResult, remove_container, start_container};
use sha2::Digest;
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

    let docker = bollard::Docker::connect_with_defaults()
        .map_err(|e| format!("no container engine: {e}"))?;
    let pg = start_container(
        &docker,
        &format!(
            "launcher-retention-pass-{}",
            &Uuid::now_v7().simple().to_string()[24..]
        ),
        "postgres:16-alpine",
        "5432/tcp",
        vec!["POSTGRES_PASSWORD=postgres".into()],
        vec![],
    )
    .await?;
    let result = scenario(&docker, &pg.port, &meter).await;
    remove_container(&docker, &pg.name).await;
    result
}

async fn scenario(
    _docker: &bollard::Docker,
    pg_port: &str,
    meter: &RecordingMeterProvider,
) -> TestResult {
    let url = format!("postgres://postgres:postgres@127.0.0.1:{pg_port}/postgres");
    let pool = {
        let mut attempt = 0;
        loop {
            match aioverload_launcher::state::connect(&url).await {
                Ok(pool) => break pool,
                Err(_) if attempt < 60 => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(error) => return Err(error),
            }
        }
    };
    aioverload_launcher::state::migrate(&pool).await?;
    let store = Store::new(pool);
    let objects: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let artifacts = Artifacts::new(objects.clone(), "test");
    let config = RetentionConfig {
        enabled: true,
        ..RetentionConfig::default()
    };
    let now =
        DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).expect("valid instant");

    let owner = Uuid::now_v7();
    let run_id = Uuid::now_v7();
    store
        .create_run(
            run_id,
            owner,
            "claude-code",
            "claude-cli",
            "seeded for the retention pass",
            false,
            None,
            None,
            "local",
            Duration::from_secs(30),
        )
        .await?;
    assert!(
        store
            .finish(
                &RunLease {
                    run_id,
                    owner_replica_id: "local".into(),
                    fencing_epoch: 1,
                },
                RunStatus::Succeeded,
                Some(0),
                None,
            )
            .await?
    );
    let body = b"{\"retention\":\"pass\"}";
    let artifact_id = Uuid::now_v7();
    let artifact_key = format!("test/runs/{run_id}/output-{artifact_id}.jsonl");
    objects
        .put(
            &Path::from(artifact_key.as_str()),
            PutPayload::from(body.to_vec()),
        )
        .await?;
    store
        .add_artifact(
            artifact_id,
            run_id,
            "output",
            &artifact_key,
            Some(body.len() as i64),
            &ArtifactMeta {
                sha256: sha2::Sha256::digest(body)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect(),
                content_type: "application/x-ndjson".into(),
                schema_version: 1,
                retention_class: CLASS_RUN_OUTPUT.into(),
                expires_at: Some(now - chrono::Duration::days(2)),
            },
        )
        .await?;

    let orphan_key = format!("test/runs/{run_id}/orphan-{run_id}.jsonl");
    objects
        .put(
            &Path::from(orphan_key.as_str()),
            PutPayload::from(b"orphan".to_vec()),
        )
        .await?;

    sqlx::raw_sql(
        "CREATE OR REPLACE FUNCTION fail_artifact_sweep() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             RAISE EXCEPTION 'injected artifact sweep failure';
         END;
         $$;
         CREATE TRIGGER test_fail_artifact_sweep BEFORE UPDATE OR DELETE ON run_artifacts
             FOR EACH ROW EXECUTE FUNCTION fail_artifact_sweep();",
    )
    .execute(store.pool())
    .await?;

    let pass_now = now + chrono::Duration::hours(25);
    let failed = run_retention_pass(&store, &artifacts, &config, pass_now).await;
    assert!(
        failed.is_err(),
        "the injected artifact sweep failure surfaces"
    );
    assert!(
        objects
            .head(&Path::from(orphan_key.as_str()))
            .await
            .is_err(),
        "the orphan sweep still deleted the expired orphan object after the artifact sweep failed"
    );
    let tombstoned: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM run_artifacts WHERE id = $1")
            .bind(artifact_id)
            .fetch_one(store.pool())
            .await?;
    assert_eq!(
        tombstoned, None,
        "the failed artifact sweep tombstoned nothing"
    );
    {
        let adds = meter.adds.lock().unwrap_or_else(|p| p.into_inner());
        assert_eq!(
            error_count(&adds, "artifacts"),
            1,
            "the artifact failure emitted retention_errors_total{{class=\"artifacts\"}}: {adds:?}"
        );
    }

    let tick = aioverload_events::ticks::run_tick(
        &store,
        "launcher.retention.test",
        42,
        "worker-a",
        Duration::from_secs(30),
        || run_retention_pass(&store, &artifacts, &config, pass_now),
    )
    .await;
    assert!(tick.is_err(), "a failed sweep fails the tick");

    sqlx::raw_sql("DROP TRIGGER test_fail_artifact_sweep ON run_artifacts;")
        .execute(store.pool())
        .await?;
    let retried = aioverload_events::ticks::run_tick(
        &store,
        "launcher.retention.test",
        42,
        "worker-b",
        Duration::from_secs(30),
        || run_retention_pass(&store, &artifacts, &config, pass_now),
    )
    .await?;
    assert!(
        retried,
        "the failed pass released tick 42 so a peer retried it immediately"
    );
    let tombstoned: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM run_artifacts WHERE id = $1")
            .bind(artifact_id)
            .fetch_one(store.pool())
            .await?;
    assert!(
        tombstoned.is_some(),
        "the retried pass tombstoned the expired artifact"
    );
    Ok(())
}
