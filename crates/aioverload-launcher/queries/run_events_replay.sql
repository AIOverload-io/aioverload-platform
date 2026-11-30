-- Every event of one run from `after` on, in order — the durable replay
-- behind the output stream.
SELECT seq, kind, data, created_at
FROM run_events
WHERE run_id = $1 AND seq > $2
ORDER BY seq
