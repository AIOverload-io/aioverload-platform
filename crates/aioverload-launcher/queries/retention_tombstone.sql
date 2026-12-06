-- The artifact sweep's first step (ADR-0027 §4): tombstone one bounded
-- batch of expired, live artifacts whose run is terminal — first-writer-wins
-- (the outer `deleted_at IS NULL` guard re-evaluates on the locked row), so
-- concurrent sweepers or a crash mid-pass never double-process a row. From
-- this instant reads answer 410. The terminal join rides the launcher's own
-- runs table — no cross-service read — and a NULL expires_at (a legacy row,
-- or a class kept forever) is never selected: a row is never deleted for
-- lacking metadata.
WITH picked AS (
    SELECT a.id
    FROM run_artifacts a
    JOIN runs r ON r.id = a.run_id
    WHERE a.deleted_at IS NULL
      AND a.expires_at IS NOT NULL
      AND a.expires_at < $1
      AND a.retention_class = $2
      AND r.status IN ('succeeded', 'failed', 'stopped')
    ORDER BY a.expires_at
    LIMIT $3
)
UPDATE run_artifacts a
SET deleted_at = $1
FROM picked
WHERE a.id = picked.id
  AND a.deleted_at IS NULL
RETURNING a.id, a.uri
