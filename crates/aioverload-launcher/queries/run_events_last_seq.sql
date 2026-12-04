-- The last sequence number recorded for one run: where a replay resumes.
SELECT COALESCE(MAX(seq), 0) AS last_seq
FROM run_events
WHERE run_id = $1
