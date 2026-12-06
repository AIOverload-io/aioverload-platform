-- One streamed event, appended in per-run order under the run's event
-- quota (ADR-0027 §6): the parent row's counters bump in the same
-- statement as the insert, so the check is atomic across replicas — two
-- racing appends serialize on the run row and can never both pass at the
-- boundary. Refused (zero rows) once the run is terminal — a closed run
-- records no more content — and once a quota is exceeded; the caller
-- classifies the refusal with one diagnostic read. `stopping` stays
-- writable: the harness's wind-down events still record.
WITH quota AS (
    UPDATE runs
    SET events_count = events_count + 1,
        events_bytes = events_bytes + $5
    WHERE id = $1
      AND status NOT IN ('succeeded', 'failed', 'stopped')
      AND events_count < $6
      AND events_bytes + $5 <= $7
    RETURNING id
)
INSERT INTO run_events (run_id, seq, kind, data)
SELECT $1, $2, $3, $4
WHERE EXISTS (SELECT 1 FROM quota)
