-- Record one uploaded artifact on its run.
INSERT INTO run_artifacts (id, run_id, kind, uri, size_bytes)
VALUES ($1, $2, $3, $4, $5)
