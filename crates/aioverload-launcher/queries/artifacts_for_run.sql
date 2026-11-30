-- The artifacts of one run, newest first.
SELECT id, run_id, kind, uri, size_bytes, created_at
FROM run_artifacts
WHERE run_id = $1
ORDER BY created_at DESC
