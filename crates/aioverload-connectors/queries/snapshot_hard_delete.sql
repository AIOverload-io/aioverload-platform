-- The snapshot sweep's last step (ADR-0027 §5, the §4 shape): hard-delete
-- the tombstone rows whose grace has elapsed. A row whose object delete
-- kept failing for the whole grace leaves its object behind; the orphan
-- pass reaps it once the row is gone.
DELETE FROM github_snapshots s
USING (
    SELECT sha256
    FROM github_snapshots
    WHERE deleted_at IS NOT NULL
      AND deleted_at < $1
    ORDER BY deleted_at, sha256
    LIMIT $2
) picked
WHERE s.sha256 = picked.sha256
