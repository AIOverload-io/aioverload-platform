-- Renew this incarnation's DBOS executor lease. Zero rows means the claim
-- was lost or released, so the heartbeat loop stops.
UPDATE dbos_executor_leases
SET lease_until = now() + $5 * interval '1 millisecond',
    updated_at = now()
WHERE app_name = $1
  AND executor_id = $2
  AND boot_id = $3
  AND fencing_epoch = $4
RETURNING executor_id
