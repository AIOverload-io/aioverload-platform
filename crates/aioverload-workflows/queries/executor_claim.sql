-- Claim one DBOS executor identity for this process incarnation (`boot_id`)
-- BEFORE DBOS::launch() runs its own-executor recovery. A live holder's
-- lease cannot be taken over; an expired or cleanly released lease is
-- adopted with fencing_epoch + 1.
INSERT INTO dbos_executor_leases (app_name, executor_id, boot_id, lease_until, fencing_epoch, updated_at)
VALUES ($1, $2, $3, now() + $4 * interval '1 millisecond', 1, now())
ON CONFLICT (app_name, executor_id) DO UPDATE
SET boot_id = EXCLUDED.boot_id,
    lease_until = EXCLUDED.lease_until,
    fencing_epoch = dbos_executor_leases.fencing_epoch + 1,
    updated_at = now()
WHERE dbos_executor_leases.lease_until <= now()
   OR dbos_executor_leases.boot_id = EXCLUDED.boot_id
RETURNING fencing_epoch
