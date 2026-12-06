-- The artifact sweep's last step (ADR-0027 §4): hard-delete the tombstone
-- rows whose 410 grace has elapsed — the id becomes a 404. A row whose
-- object delete kept failing for the whole grace leaves its object behind;
-- the orphan pass reaps it once the row is gone.
DELETE FROM run_artifacts a
USING (
    SELECT id
    FROM run_artifacts
    WHERE deleted_at IS NOT NULL
      AND deleted_at < $1
    ORDER BY deleted_at, id
    LIMIT $2
) picked
WHERE a.id = picked.id
