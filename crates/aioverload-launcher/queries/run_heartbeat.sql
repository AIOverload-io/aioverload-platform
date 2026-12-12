-- Renew one non-terminal run's lease under its current
-- (owner_replica_id, fencing_epoch). Zero rows means the run closed or
-- was adopted by another replica, so the caller stops heartbeating it.
-- `updated_at` is a state-change timestamp and stays untouched.
UPDATE runs
SET lease_until = now() + $4 * interval '1 millisecond'
WHERE id = $1
  AND owner_replica_id = $2
  AND fencing_epoch = $3
  AND status IN ('launching', 'running', 'stopping')
RETURNING id
