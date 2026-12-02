-- One streamed event, appended in per-run order — refused once the run is
-- terminal: a closed run records no more content. The guard rides the
-- insert itself, so the refusal is atomic across replicas (a monitor's
-- late chunks after a stop lose to the terminal transition). `stopping`
-- stays writable: the harness's wind-down events still record.
INSERT INTO run_events (run_id, seq, kind, data)
SELECT $1, $2, $3, $4
WHERE EXISTS (
    SELECT 1 FROM runs
    WHERE id = $1 AND status NOT IN ('succeeded', 'failed', 'stopped')
)
