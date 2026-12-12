-- Clean drain: expire this incarnation's executor lease immediately after
-- DBOS shuts down (leaving any unfinished workflows PENDING under this
-- executor id) so a restarted self or a peer can recover them at once.
UPDATE dbos_executor_leases
SET lease_until = now(),
    updated_at = now()
WHERE app_name = $1
  AND executor_id = $2
  AND boot_id = $3
