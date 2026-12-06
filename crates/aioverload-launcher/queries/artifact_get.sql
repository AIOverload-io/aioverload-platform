-- One artifact of one run for the guarded read (ADR-0027 §3): the pair is
-- the lookup, so an id belonging to another run answers the same uniform
-- 404 as an unknown id. The tombstone marker rides the row — a tombstoned
-- artifact answers 410 without touching the object store.
SELECT id, run_id, kind, uri, size_bytes, sha256, content_type, schema_version, retention_class, expires_at, deleted_at, created_at
FROM run_artifacts
WHERE id = $1 AND run_id = $2
