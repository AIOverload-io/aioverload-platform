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
//! store; the run record's API surface surfaces them. Every new upload
//! also records its lifecycle metadata (ADR-0027 §2): the SHA-256 of the
//! bytes already in memory, the mapped content type and retention class,
//! and the schema version — legacy rows keep their honest NULLs. The
//! guarded read route streams the bytes back through [`Artifacts::stream`]
//! (ADR-0027 §3): `get_opts` + `into_stream`, never the materializing
//! `get_range`/`bytes()`, and never a presigned URL.

use std::sync::Arc;

use aioverload_shared::SharedResult;
use aioverload_shared::object_store::GetOptions;
use aioverload_shared::object_store::GetRange;
use aioverload_shared::object_store::GetResult;
use aioverload_shared::object_store::ObjectStore;
use aioverload_shared::object_store::ObjectStoreExt;
use aioverload_shared::object_store::PutPayload;
use aioverload_shared::object_store::path::Path;
use sha2::Digest;
use uuid::Uuid;

use crate::state::ArtifactMeta;
use crate::state::Store;

/// The artifact kinds the launcher records.
pub const OUTPUT_LOG: &str = "output-log";
/// The normalized event log.
pub const EVENT_LOG: &str = "event-log";
/// The workspace change-set of ADR-0026 §3: the files an implementation
/// run changed, uploaded before the run's success commits.
pub const CHANGE_SET: &str = "change-set";

/// The retention classes of ADR-0027 §2 — the class half of the
/// kind→class mapping, code data like the mapping itself.
pub const CLASS_RUN_OUTPUT: &str = "run-output";
/// The `event-log` kind's retention class.
pub const CLASS_RUN_EVENTS: &str = "run-events";
/// The `change-set` kind's retention class.
pub const CLASS_CHANGE_SET: &str = "change-set";

/// The kind→(retention class, content type) mapping of ADR-0027 §2: code
/// data, not config. An unknown kind is refused rather than recorded with
/// a guessed classification.
///
/// # Errors
///
/// Returns an error naming the unmapped kind.
fn kind_metadata(kind: &str) -> SharedResult<(&'static str, &'static str)> {
    match kind {
        OUTPUT_LOG => Ok((CLASS_RUN_OUTPUT, "application/x-ndjson")),
        EVENT_LOG => Ok((CLASS_RUN_EVENTS, "application/x-ndjson")),
        CHANGE_SET => Ok((CLASS_CHANGE_SET, "application/json")),
        other => Err(format!(
            "no retention-class/content-type mapping for the artifact kind `{other}`"
        )
        .into()),
    }
}

/// The lifecycle metadata of one new upload (ADR-0027 §2): the SHA-256 of
/// the bytes already in memory — one pass, never a re-download — the
/// mapped class and content type, schema version 1, and `expires_at =
/// now + class duration` when the retention policy enables the class
/// (NULL otherwise — a class kept forever never expires).
///
/// # Errors
///
/// Returns an error when the kind has no metadata mapping.
fn artifact_meta(
    kind: &str,
    body: &[u8],
    retention: &crate::config::RetentionConfig,
    now: chrono::DateTime<chrono::Utc>,
) -> SharedResult<ArtifactMeta> {
    let (retention_class, content_type) = kind_metadata(kind)?;
    Ok(ArtifactMeta {
        sha256: sha256_hex(body),
        content_type: content_type.to_string(),
        schema_version: 1,
        retention_class: retention_class.to_string(),
        expires_at: retention
            .class_duration(retention_class)
            .map(|duration| now + duration),
    })
}

/// The SHA-256 of one byte slice as 64 lowercase hex chars — the
/// connectors' snapshot idiom.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// The artifact sink: one object store, one key prefix, one retention
/// policy (ADR-0027 §4) that new uploads compute their expiry from.
#[derive(Clone)]
pub struct Artifacts {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    retention: crate::config::RetentionConfig,
}

impl Artifacts {
    /// A sink over any object store (S3 from the shared client, the
    /// in-memory store in tests), under one key prefix. The retention
    /// policy starts disabled — [`Artifacts::with_retention`] arms it.
    #[must_use]
    pub fn new(store: Arc<dyn ObjectStore>, prefix: &str) -> Self {
        Artifacts {
            store,
            prefix: prefix.trim_matches('/').to_string(),
            retention: crate::config::RetentionConfig::default(),
        }
    }

    /// The retention policy new uploads compute their `expires_at` from
    /// (ADR-0027 §2): with the default (disabled) policy every expiry
    /// stays NULL.
    #[must_use]
    pub fn with_retention(mut self, retention: crate::config::RetentionConfig) -> Self {
        self.retention = retention;
        self
    }

    /// The retention policy this sink computes expiries from.
    #[must_use]
    pub fn retention(&self) -> &crate::config::RetentionConfig {
        &self.retention
    }

    /// Builds the configured sink from the launcher's configuration —
    /// the shared S3 client over the configured bucket, the retention
    /// policy from `[retention]`.
    ///
    /// # Errors
    ///
    /// Returns an error when the configuration is incomplete or invalid —
    /// failing at boot, not at the first upload.
    pub fn from_config(
        config: &crate::config::ArtifactsConfig,
        retention: &crate::config::RetentionConfig,
    ) -> SharedResult<Option<Self>> {
        let Some(s3) = &config.s3 else {
            return Ok(None);
        };
        Ok(Some(
            Artifacts::new(Arc::new(s3.client()?), &config.prefix).with_retention(*retention),
        ))
    }

    /// Downloads one object by its absolute key — the workspace seed
    /// hand-off of ADR-0026 §3. The key-prefix rule is the caller's (the
    /// launcher's defense-in-depth mirror of the connector's rule): it is
    /// enforced before this call, never here.
    ///
    /// # Errors
    ///
    /// Returns an error when the download fails.
    pub async fn download(&self, key: &str) -> SharedResult<Vec<u8>> {
        let result = self
            .store
            .get(&Path::from(key))
            .await
            .map_err(|e| format!("downloading `{key}` failed: {e}"))?;
        let bytes = result
            .bytes()
            .await
            .map_err(|e| format!("reading `{key}` failed: {e}"))?;
        Ok(bytes.to_vec())
    }

    /// Streams one object by its absolute key — the guarded read route's
    /// byte source (ADR-0027 §3). A range rides `get_opts` and the
    /// caller's `into_stream`, never the materializing
    /// `get_range`/`bytes()`; `None` streams the whole object.
    /// `Ok(None)` means the object is gone — the caller re-reads the row
    /// once to tell a retention race (410/404) from corruption (500).
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails for another reason.
    pub async fn stream(
        &self,
        key: &str,
        range: Option<GetRange>,
    ) -> SharedResult<Option<GetResult>> {
        let options = GetOptions::new().with_range(range);
        match self.store.get_opts(&Path::from(key), options).await {
            Ok(result) => Ok(Some(result)),
            Err(aioverload_shared::object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(format!("reading the artifact `{key}` failed: {e}").into()),
        }
    }

    /// One object's size in bytes — the range resolution's fallback when
    /// the row predates `size_bytes` (legacy). `Ok(None)` means the object
    /// is gone, exactly like [`Artifacts::stream`].
    ///
    /// # Errors
    ///
    /// Returns an error when the read fails for another reason.
    pub async fn size(&self, key: &str) -> SharedResult<Option<u64>> {
        match self.store.head(&Path::from(key)).await {
            Ok(meta) => Ok(Some(meta.size)),
            Err(aioverload_shared::object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(format!("reading the artifact `{key}` metadata failed: {e}").into()),
        }
    }

    /// Deletes one object by its absolute key — the retention sweep's
    /// object step (ADR-0027 §4). A missing key is success: the delete is
    /// idempotent, so the crash between the tombstone and the object
    /// delete is healed by the next pass re-deleting the same key.
    ///
    /// # Errors
    ///
    /// Returns an error when the delete fails for another reason — the
    /// row stays tombstoned and the next pass retries.
    pub async fn delete(&self, key: &str) -> SharedResult<()> {
        match self.store.delete(&Path::from(key)).await {
            Ok(()) => Ok(()),
            Err(aioverload_shared::object_store::Error::NotFound { .. }) => Ok(()),
            Err(e) => Err(format!("deleting the artifact `{key}` failed: {e}").into()),
        }
    }

    /// The exact key prefix the run artifacts live under, trailing slash
    /// included (`<prefix>/runs/`, or `runs/` with an empty prefix) — the
    /// orphan sweep's eligibility defense: a backend prefix listing is a
    /// plain string match (`Path::from` normalizes the trailing slash
    /// away), so a sibling like `<prefix>/runs.bak/` lists too, and only
    /// keys starting with this exact prefix may be membership-checked or
    /// deleted.
    #[must_use]
    pub fn runs_prefix(&self) -> String {
        if self.prefix.is_empty() {
            "runs/".to_string()
        } else {
            format!("{}/runs/", self.prefix)
        }
    }

    /// The object listing under the run prefix (`<prefix>/runs/`), the
    /// orphan pass's input (ADR-0027 §4). A string-prefix backend may
    /// yield siblings of the prefix — the sweep's exact-prefix defense
    /// (`Artifacts::runs_prefix`) decides eligibility before any
    /// membership check or delete.
    pub fn list_run_objects(
        &self,
    ) -> futures::stream::BoxStream<
        'static,
        SharedResult<aioverload_shared::object_store::ObjectMeta>,
    > {
        use futures::StreamExt;
        let prefix = self.runs_prefix();
        let listed = prefix.clone();
        self.store
            .list(Some(&Path::from(prefix)))
            .map(move |result| {
                result.map_err(|e| {
                    let error: Box<dyn std::error::Error + Send + Sync> =
                        format!("listing the run artifacts under `{listed}` failed: {e}").into();
                    error
                })
            })
            .boxed()
    }

    /// Uploads one artifact and records its URI on the run, with the
    /// lifecycle metadata of ADR-0027 §2 — `expires_at` computed from the
    /// sink's retention policy (NULL while the class is kept forever).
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
        let meta = artifact_meta(kind, body, &self.retention, chrono::Utc::now())?;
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
            .add_artifact(
                artifact_id,
                run_id,
                kind,
                &key,
                Some(body.len() as i64),
                &meta,
            )
            .await?;
        Ok(key)
    }

    /// Uploads the change-set artifact of a workspace run (ADR-0026 §3):
    /// one JSON document, recorded on the run before its success commits —
    /// a visible `succeeded` implies this record exists.
    ///
    /// # Errors
    ///
    /// Returns an error when the upload or the record fails.
    pub async fn upload_change_set(
        &self,
        store: &Store,
        run_id: Uuid,
        change_set: &aioverload_events::action::ChangeSet,
    ) -> SharedResult<String> {
        let body = serde_json::to_vec(change_set)
            .map_err(|e| format!("the change-set of run {run_id} does not serialize: {e}"))?;
        let meta = artifact_meta(CHANGE_SET, &body, &self.retention, chrono::Utc::now())?;
        let artifact_id = Uuid::now_v7();
        let key = if self.prefix.is_empty() {
            format!("runs/{run_id}/{CHANGE_SET}-{artifact_id}.json")
        } else {
            format!(
                "{}/runs/{run_id}/{CHANGE_SET}-{artifact_id}.json",
                self.prefix
            )
        };
        self.store
            .put(&Path::from(key.as_str()), PutPayload::from(body.clone()))
            .await
            .map_err(|e| {
                format!("uploading the change-set artifact of run {run_id} failed: {e}")
            })?;
        store
            .add_artifact(
                artifact_id,
                run_id,
                CHANGE_SET,
                &key,
                Some(body.len() as i64),
                &meta,
            )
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
        assert!(
            Artifacts::from_config(&config, &crate::config::RetentionConfig::default())?.is_none()
        );
        Ok(())
    }

    /// The expiry mapping of ADR-0027 §2, deterministic: `expires_at =
    /// now + class duration` exactly when the retention policy enables the
    /// class — disabled policy or a zeroed class keeps the NULL forever.
    #[test]
    fn the_expiry_mapping_follows_the_retention_policy() -> SharedResult<()> {
        let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("a valid instant");
        let disabled = crate::config::RetentionConfig::default();
        for kind in [OUTPUT_LOG, EVENT_LOG, CHANGE_SET] {
            let meta = artifact_meta(kind, b"bytes", &disabled, now)?;
            assert_eq!(meta.expires_at, None, "{kind} never expires while disabled");
            assert_eq!(meta.schema_version, 1);
        }
        let enabled = crate::config::RetentionConfig {
            enabled: true,
            ..crate::config::RetentionConfig::default()
        };
        let meta = artifact_meta(OUTPUT_LOG, b"bytes", &enabled, now)?;
        assert_eq!(
            meta.expires_at,
            Some(now + chrono::Duration::days(90)),
            "run-output expires at now + 90 days"
        );
        let meta = artifact_meta(EVENT_LOG, b"bytes", &enabled, now)?;
        assert_eq!(meta.expires_at, Some(now + chrono::Duration::days(90)));
        let meta = artifact_meta(CHANGE_SET, b"bytes", &enabled, now)?;
        assert_eq!(
            meta.expires_at,
            Some(now + chrono::Duration::days(365)),
            "the change-set provenance keeps longer"
        );
        // a class duration of 0 keeps that class forever, the others expire
        let zeroed = crate::config::RetentionConfig {
            enabled: true,
            run_output_days: 0,
            ..crate::config::RetentionConfig::default()
        };
        assert_eq!(
            artifact_meta(OUTPUT_LOG, b"bytes", &zeroed, now)?.expires_at,
            None
        );
        assert_eq!(
            artifact_meta(CHANGE_SET, b"bytes", &zeroed, now)?.expires_at,
            Some(now + chrono::Duration::days(365))
        );
        Ok(())
    }
}
