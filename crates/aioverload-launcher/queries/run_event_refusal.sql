-- The diagnostic read behind a refused event append (ADR-0027 §6): the
-- run's status and exact counters, so the caller tells a terminal refusal
-- (silent) from a quota refusal (explicit) and names the limit that bit.
-- Off the hot path: it runs only when the append inserted zero rows.
SELECT status, events_count, events_bytes
FROM runs
WHERE id = $1
