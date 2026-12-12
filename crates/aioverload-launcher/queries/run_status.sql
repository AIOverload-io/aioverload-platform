-- Lightweight status probe for cross-replica output follow: an api
-- replica with no in-memory channel polls durable events by seq and
-- checks this status to close right after the terminal run's last event.
SELECT status
FROM runs
WHERE id = $1
