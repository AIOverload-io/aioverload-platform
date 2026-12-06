-- The diagnostic read behind a refused session event append (ADR-0027 §6):
-- the session's exact counters, so the caller names the limit that bit. Off
-- the hot path: it runs only when the append returned zero rows.
SELECT events_count, events_bytes
FROM sessions
WHERE id = $1
