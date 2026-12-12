-- The stop claims the run: only a non-terminal run can enter `stopping`,
-- and exactly one concurrent stop wins the transition — the conditional
-- update is the first-writer-wins decision, atomic across replicas.
-- A stop by the run's current owner keeps the epoch so the monitor's
-- wind-down events still record while `stopping`; a stop landing on
-- another replica (or a pre-0011 row) adopts ownership and bumps the
-- fencing epoch, fencing out the previous owner's writes and destroys.
UPDATE runs
SET status = 'stopping',
    fencing_epoch = CASE WHEN owner_replica_id = $2
                         THEN fencing_epoch
                         ELSE fencing_epoch + 1 END,
    owner_replica_id = $2,
    lease_until = now() + $3 * interval '1 millisecond',
    updated_at = now()
WHERE id = $1 AND status IN ('launching', 'running')
RETURNING fencing_epoch
