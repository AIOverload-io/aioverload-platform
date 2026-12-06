-- The snapshot sweep's second step (ADR-0027 §5): every tombstoned row,
-- inside or past the grace, oldest first, one bounded batch — a row past
-- the grace gets its object deleted here, before the hard delete removes
-- the row. The object delete is idempotent — a row whose object is
-- already gone re-deletes as a success, and a crash between the tombstone
-- and the object delete is healed by the next pass re-deleting the same
-- keys. Each key is re-verified still-tombstoned immediately before its
-- delete (the snapshot-specific resurrection guard), so a re-put object
-- is never re-deleted.
SELECT sha256, key
FROM github_snapshots
WHERE deleted_at IS NOT NULL
ORDER BY deleted_at, sha256
LIMIT $1
