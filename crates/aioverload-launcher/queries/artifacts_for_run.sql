-- The live artifacts of one run, newest first — tombstoned rows (ADR-0027
-- §4) never list.
SELECT id, run_id, kind, uri, size_bytes, sha256, content_type, schema_version, retention_class, expires_at, created_at
FROM run_artifacts
WHERE run_id = $1 AND deleted_at IS NULL
ORDER BY created_at DESC
