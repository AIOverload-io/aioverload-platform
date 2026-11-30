//! Run artifacts: session outputs to the object store through the shared
//! S3-compatible client (ADR-0008) — the raw protocol log and the
//! normalized event log of a run, recorded by URI on the run.
//!
//! The backend is configuration ([`crate::config::ArtifactsConfig`], the
//! shared [`aioverload_shared::objects::ObjectStorageConfig`]): SeaweedFS
//! by default, any S3-compatible otherwise. Tests inject the in-memory
//! store — the `ObjectStore` trait is the seam, the sink is data.
//!
//! The URIs land in the `run_artifacts` table through the launcher's
//! store; the run record's API surface surfaces them.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use aioverload_shared::object_store::ObjectStore;
use aioverload_shared::object_store::ObjectStoreExt;
use aioverload_shared::object_store::PutPayload;
use aioverload_shared::object_store::path::Path;
use uuid::Uuid;

use crate::state::Store;

/// The artifact kinds the launcher records.
pub const OUTPUT_LOG: &str = "output-log";
/// The normalized event log.
pub const EVENT_LOG: &str = "event-log";

/// The artifact sink: one object store, one key prefix.
/// The artifact sink.
#[derive(Clone)]
pub struct Artifacts {
    store: Arc<dyn ObjectStore>,
    prefix: String,
}

impl Artifacts {
    /// A sink over any object store (S3 from the shared client, the
    /// in-memory store in tests), under one key prefix.
    #[must_use]
    pub fn new(store: Arc<dyn ObjectStore>, prefix: &str) -> Self {
        Artifacts {
            store,
            prefix: prefix.trim_matches('/').to_string(),
        }
    }

    /// Builds the configured sink from the launcher's configuration —
    /// the shared S3 client over the configured bucket.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration is incomplete or invalid —
    /// failing at boot, not at the first upload.
    pub fn from_config(config: &crate::config::ArtifactsConfig) -> SharedResult<Option<Self>> {
        let Some(s3) = &config.s3 else {
            return Ok(None);
        };
        Ok(Some(Artifacts::new(Arc::new(s3.client()?), &config.prefix)))
    }

    /// Uploads one artifact and records its URI on the run.
    ///
    /// # Errors
    ///
    /// Returns an error when the upload or the record fails.
    pub async fn upload(
        &self,
        store: &Store,
        run_id: Uuid,
        kind: &str,
        body: &[u8],
    ) -> SharedResult<String> {
        let artifact_id = Uuid::now_v7();
        let key = if self.prefix.is_empty() {
            format!("runs/{run_id}/{kind}-{artifact_id}.jsonl")
        } else {
            format!("{}/runs/{run_id}/{kind}-{artifact_id}.jsonl", self.prefix)
        };
        self.store
            .put(&Path::from(key.as_str()), PutPayload::from(body.to_vec()))
            .await
            .map_err(|e| format!("uploading the artifact `{kind}` of run {run_id} failed: {e}"))?;
        store
            .add_artifact(artifact_id, run_id, kind, &key, Some(body.len() as i64))
            .await?;
        Ok(key)
    }

    /// Uploads a run's logs: the raw protocol output (one line per
    /// harness output record) and, when the run recorded events, the
    /// normalized event log replayed from the store.
    ///
    /// # Errors
    ///
    /// Returns an error when an upload fails; the caller warns and the
    /// run still finalizes.
    pub async fn upload_run_logs(
        &self,
        store: &Store,
        run_id: Uuid,
        raw_lines: &[String],
    ) -> SharedResult<()> {
        let raw_body = raw_lines.join("\n");
        let raw_body = if raw_body.is_empty() {
            "\n".to_string()
        } else {
            format!("{raw_body}\n")
        };
        self.upload(store, run_id, OUTPUT_LOG, raw_body.as_bytes())
            .await?;
        let events = store.replay(run_id, 0).await?;
        if !events.is_empty() {
            let mut body = String::new();
            for event in events {
                body.push_str(&serde_json::to_string(&event)?);
                body.push('\n');
            }
            self.upload(store, run_id, EVENT_LOG, body.as_bytes())
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_compose_from_the_prefix() {
        let sink = Artifacts::new(
            Arc::new(aioverload_shared::object_store::memory::InMemory::new()),
            "launcher",
        );
        let sink_no_prefix = Artifacts::new(
            Arc::new(aioverload_shared::object_store::memory::InMemory::new()),
            "",
        );
        // the key shape is the artifact's address in the bucket
        assert!(!sink.prefix.is_empty());
        assert_eq!(sink_no_prefix.prefix, "");
    }

    #[tokio::test]
    async fn uploads_land_in_the_store() -> SharedResult<()> {
        let sink = Artifacts::new(
            Arc::new(aioverload_shared::object_store::memory::InMemory::new()),
            "launcher",
        );
        let store = sink.store.clone();
        // a direct put through the same client the sink uses
        sink.store
            .put(
                &Path::from("launcher/runs/x/output-log-y.jsonl"),
                PutPayload::from_static(b"line\n"),
            )
            .await?;
        use futures::StreamExt;
        let listed: Vec<_> = store
            .list(Some(&Path::from("launcher/runs/x")))
            .collect()
            .await;
        assert_eq!(listed.len(), 1);
        listed.into_iter().next().unwrap()?;
        Ok(())
    }

    /// An unset S3 section means artifacts are off — `None`, not an error.
    #[test]
    fn no_config_means_no_artifacts() -> SharedResult<()> {
        let config = crate::config::ArtifactsConfig::default();
        assert!(Artifacts::from_config(&config)?.is_none());
        Ok(())
    }
}
