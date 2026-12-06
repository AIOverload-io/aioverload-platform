-- The snapshot sweep's first step (ADR-0027 §5, the §4 shape): tombstone
-- one bounded batch of expired, live snapshots — first-writer-wins (the
-- outer `deleted_at IS NULL` guard re-evaluates on the locked row), so
-- concurrent sweepers or a crash mid-pass never double-process a row. A
-- NULL expires_at (retention disabled at upsert, or a legacy row) is
-- never selected: a row is never deleted for lacking metadata.
WITH picked AS (
    SELECT s.sha256
    FROM github_snapshots s
    WHERE s.deleted_at IS NULL
      AND s.expires_at IS NOT NULL
      AND s.expires_at < $1
    ORDER BY s.expires_at
    LIMIT $2
)
UPDATE github_snapshots s
SET deleted_at = $1
FROM picked
WHERE s.sha256 = picked.sha256
  AND s.deleted_at IS NULL
RETURNING s.sha256, s.key
