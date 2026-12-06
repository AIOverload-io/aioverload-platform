-- The run event quotas of ADR-0027 §6: per-run counters on the parent row,
-- so the append's quota check is O(1) and race-safe across replicas — the
-- row lock serializes concurrent appends of one run, and the counter is
-- exact, not approximate. The backfill is honest: counts and payload bytes
-- ARE computable in SQL from run_events (unlike artifact hashes), so
-- existing rows get their exact counters — the byte half measures the
-- stored jsonb text rendering, the SQL-computable truth of what was
-- submitted.
ALTER TABLE runs
    ADD COLUMN events_count bigint NOT NULL DEFAULT 0,
    ADD COLUMN events_bytes bigint NOT NULL DEFAULT 0;

UPDATE runs
SET events_count = counted.n,
    events_bytes = counted.bytes
FROM (
    SELECT run_id, COUNT(*) AS n, COALESCE(SUM(octet_length(data::text)), 0) AS bytes
    FROM run_events
    GROUP BY run_id
) AS counted
WHERE runs.id = counted.run_id;
