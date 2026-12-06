-- The snapshot-specific guard of ADR-0027 §5: re-verify the row is still
-- tombstoned immediately before its object delete. A resurrection (the
-- upsert's `deleted_at = NULL`) that landed since the batch selection
-- skips the delete, so a re-put object is never re-deleted.
SELECT EXISTS(
    SELECT 1
    FROM github_snapshots
    WHERE sha256 = $1
      AND deleted_at IS NOT NULL
) AS "still_tombstoned!"
