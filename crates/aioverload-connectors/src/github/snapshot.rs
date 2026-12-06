//! The `github.repo.snapshot` action handler (ADR-0026 §3): download the
//! repository archive at the catalog-pinned base SHA, validate and
//! repackage it while streaming, hash it and store it under the connector's
//! own content-addressed prefix. The launcher's seed hand-off consumes the
//! stored archive; no credential ever rides it — the object store carries
//! source bytes, never secrets.
//!
//! The archive is hostile input: the GitHub top-level prefix directory is
//! stripped (one root only), only regular files and directories are kept,
//! any absolute path, `..` component, symlink/hardlink/device entry or root
//! `.aioverload` entry is a deterministic error, and three streaming bounds
//! bite — 25 MiB compressed, 100 MiB decompressed (a hard stop against
//! decompression bombs), 10,000 entries. The repackaged tar.gz is
//! canonicalized (zero mtimes, fixed modes) so a re-execution recomputes
//! the identical SHA-256 and the store put is idempotent.

use std::collections::BTreeMap;
use std::io::Read;
use std::sync::Arc;
use std::time::Instant;

use aioverload_events::action::ActionCommand;
use aioverload_events::command_guard::CommandRequest;
use aioverload_shared::object_store::ObjectStore;
use aioverload_shared::object_store::ObjectStoreExt;
use aioverload_shared::object_store::PutPayload;
use serde_json::{Value, json};
use sha2::Digest;

use crate::consumer::Timing;
use crate::github::client::{GithubCallError, GithubClient, with_short_retry};
use crate::github::config::{RepositoryEntry, RetentionConfig};
use crate::store::ConnectorStore;

/// The object-store prefix the connector writes snapshots under — the only
/// prefix the launcher's seed reads (ADR-0026 §3).
pub const SNAPSHOT_PREFIX: &str = "connectors/github/snapshots/";
/// The compressed bound of a snapshot (ADR-0026 §3): 25 MiB on the wire.
pub const SNAPSHOT_MAX_COMPRESSED: usize = 25 * 1024 * 1024;
/// The decompressed bound (ADR-0026 §3): 100 MiB — far above any v0
/// repository's need, a hard stop against decompression bombs, and a bound
/// on the in-env extraction disk.
pub const SNAPSHOT_MAX_DECOMPRESSED: u64 = 100 * 1024 * 1024;
/// The entry bound (ADR-0026 §3): 10,000 entries — extraction time and
/// inodes.
pub const SNAPSHOT_MAX_ENTRIES: usize = 10_000;

/// The `github.repo.snapshot` handler: the GitHub client, the timing
/// budget, the repository catalog, the object store and the snapshot
/// tracking of ADR-0027 §5.
pub struct SnapshotHandler {
    /// The GitHub App client.
    client: GithubClient,
    /// The timing budget.
    timing: Timing,
    /// The allowlisted repository catalog (ADR-0026 §4).
    repositories: Arc<BTreeMap<String, RepositoryEntry>>,
    /// The object store of the hand-off; `None` fails the action
    /// deterministically (a deployment without it cannot implement
    /// stories — the boot warning says so).
    objects: Option<Arc<dyn ObjectStore>>,
    /// The connector's own store: the snapshot row upserts after the put
    /// (ADR-0027 §5).
    store: ConnectorStore,
    /// The retention policy new snapshots compute their `expires_at`
    /// from (ADR-0027 §5); the default (disabled) policy keeps every
    /// expiry NULL.
    retention: RetentionConfig,
}

impl SnapshotHandler {
    /// Assembles the handler.
    #[must_use]
    pub fn new(
        client: GithubClient,
        timing: Timing,
        repositories: Arc<BTreeMap<String, RepositoryEntry>>,
        objects: Option<Arc<dyn ObjectStore>>,
        store: ConnectorStore,
        retention: RetentionConfig,
    ) -> Self {
        SnapshotHandler {
            client,
            timing,
            repositories,
            objects,
            store,
            retention,
        }
    }

    /// The effect, inside the hold: resolve the catalog key, pin the base
    /// SHA, download, repackage, store, and output the seed coordinates.
    ///
    /// # Errors
    ///
    /// Returns the deterministic cause of the failure.
    pub async fn execute(&self, request: &CommandRequest<ActionCommand>) -> Result<Value, String> {
        let command = &request.envelope.payload;
        let key = command.action.params["repository"]
            .as_str()
            .ok_or("the action params carry no `repository` string")?;
        let entry = self
            .repositories
            .get(key)
            .ok_or_else(|| format!("the repository catalog carries no `{key}` entry"))?;
        let objects = self.objects.as_ref().ok_or_else(|| {
            "the snapshot hand-off needs the objects.s3 configuration".to_string()
        })?;
        let deadline = Instant::now() + self.timing.hold;

        // the base branch pins the exact base SHA (ADR-0026 §3)
        let base_sha = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client
                .branch_head(entry.installation, &entry.owner_repo, &entry.base_branch)
        })
        .await
        .map_err(|e| e.to_string())?;
        // the archive at that SHA, streamed under the compressed bound
        let tarball = with_short_retry(deadline, self.timing.max_retry_after, || {
            self.client.download_tarball(
                entry.installation,
                &entry.owner_repo,
                &base_sha,
                SNAPSHOT_MAX_COMPRESSED,
            )
        })
        .await
        .map_err(|e| e.to_string())?;
        // validate and repackage — bounded CPU, off the async executor
        let snapshot = tokio::task::spawn_blocking(move || repackage_tarball(&tarball))
            .await
            .map_err(|e| format!("the snapshot repackaging failed to run: {e}"))?
            .map_err(|e| e.to_string())?;
        // the content-addressed key makes the put idempotent: a re-execution
        // recomputes the identical bytes and overwrites nothing else
        let snapshot_key = format!("{SNAPSHOT_PREFIX}{}.tar.gz", snapshot.sha256);
        let payload = snapshot.bytes;
        with_short_retry(deadline, self.timing.max_retry_after, || {
            let objects = objects.clone();
            let snapshot_key = snapshot_key.clone();
            let payload = payload.clone();
            async move {
                objects
                    .put(
                        &aioverload_shared::object_store::path::Path::from(snapshot_key.as_str()),
                        PutPayload::from(payload),
                    )
                    .await
                    .map(|_| ())
                    .map_err(|e| GithubCallError::Transient {
                        cause: format!("the snapshot upload failed: {e}"),
                        retry_after: None,
                        reset: None,
                    })
            }
        })
        .await
        .map_err(|e| e.to_string())?;
        // the tracking row follows the put (ADR-0027 §5): the put is
        // idempotent, the upsert is the re-adoption/resurrection path — a
        // tombstoned snapshot comes back (deleted_at cleared, expires_at
        // recomputed from the active policy), a hard-deleted one is
        // recreated. A failure here fails the action: the engine retries
        // and the re-execution heals (re-put + upsert).
        let now = chrono::Utc::now();
        let expires_at = self
            .retention
            .snapshot_duration()
            .map(|duration| now + duration);
        self.store
            .upsert_snapshot(
                &snapshot.sha256,
                &snapshot_key,
                payload.len() as i64,
                expires_at,
                now,
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(json!({
            "base_sha": base_sha,
            "snapshot_key": snapshot_key,
            "snapshot_sha256": snapshot.sha256,
            "size_bytes": payload.len(),
        }))
    }
}

/// A validated, repackaged snapshot: the canonical tar.gz bytes, their
/// SHA-256 and the kept entry count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepackagedSnapshot {
    /// The canonical tar.gz bytes.
    pub bytes: Vec<u8>,
    /// The lowercase hex SHA-256 of `bytes` — the store key's name and the
    /// launcher's seed verification.
    pub sha256: String,
    /// The kept entries (files and directories).
    pub entries: usize,
}

/// Validates and repackages a GitHub tarball (ADR-0026 §3): strip the
/// single top-level prefix, keep only regular files and directories, refuse
/// every dangerous shape deterministically, and rewrite the archive
/// canonicalized (zero mtimes, fixed modes, numeric owners) so the output
/// is a pure function of the input — the content-addressed store key and
/// the idempotent re-execution ride on it.
///
/// # Errors
///
/// Returns the rule the archive breaks.
pub fn repackage_tarball(archive: &[u8]) -> Result<RepackagedSnapshot, String> {
    let decoder = flate2::read::GzDecoder::new(archive);
    let decompressed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut counting = CountingReader::new(decoder, decompressed.clone());
    let mut input = tar::Archive::new(&mut counting);
    let encoder = flate2::GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), flate2::Compression::default());
    let mut output = tar::Builder::new(encoder);
    let mut read = 0usize;
    let mut entries = 0usize;
    let mut root: Option<String> = None;
    let exceeded =
        || decompressed.load(std::sync::atomic::Ordering::SeqCst) > SNAPSHOT_MAX_DECOMPRESSED;
    let parse_error = |error: &dyn std::fmt::Display| {
        if exceeded() {
            format!("the tarball decompresses past the {SNAPSHOT_MAX_DECOMPRESSED}-byte bound")
        } else {
            format!("the tarball does not parse: {error}")
        }
    };
    for entry in input.entries().map_err(|e| parse_error(&e))? {
        let mut entry = entry.map_err(|e| parse_error(&e))?;
        read += 1;
        if read > SNAPSHOT_MAX_ENTRIES {
            return Err(format!(
                "the tarball carries more than {SNAPSHOT_MAX_ENTRIES} entries"
            ));
        }
        let kind = entry.header().entry_type();
        match kind {
            // git-archive wraps the commit id in a pax global header — not a
            // file, carried over nothing
            tar::EntryType::XGlobalHeader => continue,
            tar::EntryType::Regular | tar::EntryType::Directory => {}
            other => {
                return Err(format!(
                    "the tarball carries a {other:?} entry — only regular files and directories are kept"
                ));
            }
        }
        let raw_path = entry
            .path()
            .map_err(|e| parse_error(&e))?
            .to_str()
            .ok_or_else(|| "the tarball carries a non-UTF-8 path".to_string())?
            .to_string();
        let Some((entry_root, path)) = strip_and_validate(&raw_path)? else {
            // the top-level prefix directory itself
            continue;
        };
        entries += 1;
        match &root {
            None => root = Some(entry_root),
            Some(root) if *root != entry_root => {
                return Err(format!(
                    "the tarball carries more than one top-level directory (`{root}` and `{entry_root}`)"
                ));
            }
            _ => {}
        }
        let mode = match kind {
            tar::EntryType::Directory => 0o755,
            _ if entry.header().mode().unwrap_or(0) & 0o111 != 0 => 0o755,
            _ => 0o644,
        };
        let mut content = Vec::new();
        entry
            .read_to_end(&mut content)
            .map_err(|e| parse_error(&e))?;
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(mode);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_size(content.len() as u64);
        header.set_cksum();
        output
            .append_data(&mut header, &path, &content[..])
            .map_err(|e| format!("the repackaged archive does not write: {e}"))?;
    }
    if exceeded() {
        return Err(format!(
            "the tarball decompresses past the {SNAPSHOT_MAX_DECOMPRESSED}-byte bound"
        ));
    }
    let encoder = output
        .into_inner()
        .map_err(|e| format!("the repackaged archive does not finish: {e}"))?;
    let bytes = encoder
        .finish()
        .map_err(|e| format!("the repackaged archive does not compress: {e}"))?;
    let sha256 = sha256_hex(&bytes);
    Ok(RepackagedSnapshot {
        bytes,
        sha256,
        entries,
    })
}

/// Strips the GitHub top-level prefix directory and validates the rest of
/// the path (ADR-0026 §3): no absolute path, no empty/`.`/`..` component,
/// never the `.aioverload` workspace metadata as the first component.
/// `None` marks the prefix directory entry itself.
fn strip_and_validate(raw_path: &str) -> Result<Option<(String, String)>, String> {
    if raw_path.starts_with('/') {
        return Err(format!("the tarball path `{raw_path}` is absolute"));
    }
    let raw_path = raw_path.trim_end_matches('/');
    let mut parts = raw_path.split('/');
    let root = parts.next().unwrap_or_default();
    let rest: Vec<&str> = parts.collect();
    if root.is_empty() {
        return Err(format!(
            "the tarball path `{raw_path}` has no prefix directory"
        ));
    }
    if rest.is_empty() {
        return Ok(None);
    }
    for part in &rest {
        if part.is_empty() || *part == "." || *part == ".." {
            return Err(format!(
                "the tarball path `{raw_path}` carries an empty, `.` or `..` component"
            ));
        }
    }
    if rest[0] == ".aioverload" {
        return Err(format!(
            "the tarball path `{raw_path}` rides the `.aioverload` workspace metadata"
        ));
    }
    Ok(Some((root.to_string(), rest.join("/"))))
}

/// Counts the decompressed bytes pulled through it and errors past the
/// bound — the decompression-bomb stop of ADR-0026 §3. The counter is
/// shared so the repackaging loop can tell the bound apart from corruption.
struct CountingReader<R> {
    inner: R,
    count: Arc<std::sync::atomic::AtomicU64>,
}

impl<R> CountingReader<R> {
    fn new(inner: R, count: Arc<std::sync::atomic::AtomicU64>) -> Self {
        CountingReader { inner, count }
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buf)?;
        let total = self
            .count
            .fetch_add(read as u64, std::sync::atomic::Ordering::SeqCst)
            + read as u64;
        if total > SNAPSHOT_MAX_DECOMPRESSED {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the decompressed bound is exceeded",
            ));
        }
        Ok(read)
    }
}

/// The lowercase hex SHA-256 of the bytes — the launcher's own idiom.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha2::Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a tarball in memory, git-archive shaped: a pax global header,
    /// the top-level prefix directory, then the given entries.
    fn tarball(entries: &[(&str, &str, tar::EntryType, u32)]) -> Vec<u8> {
        let encoder = flate2::GzBuilder::new()
            .mtime(0)
            .write(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(encoder);
        let mut pax = tar::Header::new_gnu();
        pax.set_entry_type(tar::EntryType::XGlobalHeader);
        pax.set_size(0);
        pax.set_cksum();
        builder
            .append_data(&mut pax, "pax_global_header", &[][..])
            .expect("the pax header");
        for (path, content, kind, mode) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(*kind);
            header.set_mode(*mode);
            header.set_mtime(1_700_000_000);
            header.set_uid(1000);
            header.set_gid(1000);
            header.set_size(content.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, content.as_bytes())
                .expect("the entry");
        }
        let encoder = builder.into_inner().expect("the tar finishes");
        encoder.finish().expect("the gzip finishes")
    }

    fn file<'a>(path: &'a str, content: &'a str) -> (&'a str, &'a str, tar::EntryType, u32) {
        (path, content, tar::EntryType::Regular, 0o644)
    }

    #[test]
    fn the_repackage_strips_the_prefix_and_canonicalizes() {
        let archive = tarball(&[
            ("octo-platform-abc123", "", tar::EntryType::Directory, 0o755),
            (
                "octo-platform-abc123/src",
                "",
                tar::EntryType::Directory,
                0o755,
            ),
            file("octo-platform-abc123/src/main.rs", "fn main() {}\n"),
            (
                "octo-platform-abc123/run.sh",
                "#!/bin/sh\n",
                tar::EntryType::Regular,
                0o755,
            ),
        ]);
        let snapshot = repackage_tarball(&archive).expect("a valid archive");
        assert_eq!(
            snapshot.entries, 3,
            "the kept entries (the prefix dirs and the pax header are not kept)"
        );
        // the output is canonical: stripped paths, fixed modes, zeroed
        // metadata — the prefix directory entries themselves are skipped
        let decoder = flate2::read::GzDecoder::new(&snapshot.bytes[..]);
        let mut tar = tar::Archive::new(decoder);
        let mut seen = Vec::new();
        for entry in tar.entries().expect("the entries") {
            let entry = entry.expect("the entry");
            let path = entry
                .path()
                .expect("the path")
                .to_string_lossy()
                .to_string();
            let mode = entry.header().mode().expect("the mode");
            let mtime = entry.header().mtime().expect("the mtime");
            let uid = entry.header().uid().expect("the uid");
            seen.push((path, mode, mtime, uid));
        }
        assert_eq!(
            seen,
            vec![
                ("src".to_string(), 0o755, 0, 0),
                ("src/main.rs".to_string(), 0o644, 0, 0),
                ("run.sh".to_string(), 0o755, 0, 0),
            ]
        );
        // deterministic: the same input repackages to the same bytes and hash
        let again = repackage_tarball(&archive).expect("a valid archive");
        assert_eq!(snapshot.bytes, again.bytes);
        assert_eq!(snapshot.sha256, again.sha256);
        assert_eq!(snapshot.sha256.len(), 64);
    }

    #[test]
    fn the_path_rules_bite() {
        // the kept shapes
        assert_eq!(
            strip_and_validate("octo-r-abc/src/main.rs").unwrap(),
            Some(("octo-r-abc".to_string(), "src/main.rs".to_string()))
        );
        assert_eq!(strip_and_validate("octo-r-abc").unwrap(), None);
        assert_eq!(strip_and_validate("octo-r-abc/").unwrap(), None);
        // the refused shapes
        for bad in [
            "/etc/passwd",
            "octo-r-abc/src/../../escape",
            "octo-r-abc/../escape",
            "octo-r-abc//double",
            "octo-r-abc/./dot",
            "octo-r-abc/.aioverload/changes.json",
            "octo-r-abc/.aioverload",
        ] {
            assert!(strip_and_validate(bad).is_err(), "{bad} is refused");
        }
    }

    #[test]
    fn the_dangerous_shapes_are_refused() {
        for (name, entries) in [
            (
                "symlink",
                vec![("octo-r-abc/link", "", tar::EntryType::Symlink, 0o777)],
            ),
            (
                "hardlink",
                vec![("octo-r-abc/hard", "", tar::EntryType::Link, 0o644)],
            ),
            (
                "fifo",
                vec![("octo-r-abc/pipe", "", tar::EntryType::Fifo, 0o644)],
            ),
            (
                "two roots",
                vec![file("octo-r-abc/x", "x"), file("other-root/y", "y")],
            ),
        ] {
            let archive = tarball(&entries);
            let error = repackage_tarball(&archive).unwrap_err();
            assert!(!error.is_empty(), "{name} is refused: {error}");
        }
        // a corrupt archive is a deterministic error, never a panic
        assert!(repackage_tarball(b"not a gzip").is_err());
    }

    #[test]
    fn the_decompressed_and_entry_bounds_bite() {
        // the decompressed bound: one file over 100 MiB (highly compressible)
        let big = "x".repeat(SNAPSHOT_MAX_DECOMPRESSED as usize + 1);
        let archive = tarball(&[file("octo-r-abc/big.txt", &big)]);
        let error = repackage_tarball(&archive).unwrap_err();
        assert!(error.contains("decompresses past"), "{error}");
        // the entry bound
        let entries: Vec<String> = (0..SNAPSHOT_MAX_ENTRIES + 1)
            .map(|i| format!("octo-r-abc/f{i}"))
            .collect();
        let refs: Vec<(&str, &str, tar::EntryType, u32)> = entries
            .iter()
            .map(|path| (path.as_str(), "", tar::EntryType::Regular, 0o644))
            .collect();
        let archive = tarball(&refs);
        let error = repackage_tarball(&archive).unwrap_err();
        assert!(error.contains("entries"), "{error}");
    }

    #[test]
    fn the_compressed_bound_is_the_downloads() {
        // the compressed cap lives in the client's capped download; here the
        // repackage of a near-cap archive still fits the decompressed one
        let content = "y".repeat(1024 * 1024);
        let archive = tarball(&[file("octo-r-abc/one.txt", &content)]);
        let snapshot = repackage_tarball(&archive).expect("a valid archive");
        assert!(snapshot.bytes.len() < SNAPSHOT_MAX_COMPRESSED);
    }
}
