-- The diagnostic read behind a refused event append (ADR-0027 §6): the
-- run's status, exact counters and current fencing owner/epoch, so the
-- caller tells a terminal or stale-epoch refusal (silent) from a quota
-- refusal (explicit) and names the limit that bit. Off the hot path: it
-- runs only when the append inserted zero rows.
SELECT status, events_count, events_bytes, owner_replica_id, fencing_epoch
FROM runs
WHERE id = $1
