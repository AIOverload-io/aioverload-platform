-- The artifact sweep's second step (ADR-0027 §4): every tombstoned row,
-- inside or past the grace, oldest first, one bounded batch — a row past
-- the grace gets its object deleted here, before the hard delete removes
-- the row. The object delete is idempotent — a row whose object is
-- already gone re-deletes as a success, and a crash between the tombstone
-- and the object delete is healed by the next pass re-deleting the same
-- keys.
SELECT id, uri
FROM run_artifacts
WHERE deleted_at IS NOT NULL
ORDER BY deleted_at, id
LIMIT $1
