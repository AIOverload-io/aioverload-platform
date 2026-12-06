-- The session event quotas of ADR-0027 §6: per-session counters on the
-- parent row, so the append's quota check is O(1) and race-safe — the row
-- lock serializes concurrent appends of one session. The backfill is
-- honest: counts and payload bytes ARE computable in SQL from
-- session_events, so existing rows get their exact counters — the byte
-- half measures the stored jsonb text rendering, the SQL-computable truth
-- of what was submitted.
ALTER TABLE sessions
    ADD COLUMN events_count bigint NOT NULL DEFAULT 0,
    ADD COLUMN events_bytes bigint NOT NULL DEFAULT 0;

UPDATE sessions
SET events_count = counted.n,
    events_bytes = counted.bytes
FROM (
    SELECT session_id, COUNT(*) AS n, COALESCE(SUM(octet_length(payload::text)), 0) AS bytes
    FROM session_events
    GROUP BY session_id
) AS counted
WHERE sessions.id = counted.session_id;
