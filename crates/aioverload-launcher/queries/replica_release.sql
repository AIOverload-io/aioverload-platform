-- Clean drain: release this incarnation's replica identity immediately so
-- a restarted process with the same stable id can claim it without waiting
-- out the crash TTL. Only the matching boot_id may release it.
UPDATE launcher_replicas
SET lease_until = now(),
    updated_at = now()
WHERE replica_id = $1
  AND boot_id = $2
