-- One streamed event, appended in per-run order.
INSERT INTO run_events (run_id, seq, kind, data)
VALUES ($1, $2, $3, $4)
