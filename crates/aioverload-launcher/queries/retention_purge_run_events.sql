-- The run-event row purge of ADR-0027 §6: one bounded batch of events whose
-- run is terminal and past the configured delay, backed by the
-- (status, finished_at) composite index of migration 0008. The runs rows,
-- the artifacts, the command journals and the per-run counters (they stay
-- historical) are never touched.
DELETE FROM run_events
WHERE (run_id, seq) IN (
    SELECT e.run_id, e.seq
    FROM run_events e
    JOIN runs r ON r.id = e.run_id
    WHERE r.status IN ('succeeded', 'failed', 'stopped')
      AND r.finished_at < $1
    ORDER BY r.finished_at, e.run_id, e.seq
    LIMIT $2
)
