-- The environment destroy is confirmed by the current
-- (owner_replica_id, fencing_epoch): the reconciler's sweep never retries
-- a confirmed environment, and a stale owner whose epoch was superseded
-- cannot confirm (or mask) a destroy. Valid both when reconcile destroys
-- a claimed run's environment just before its terminal transition and
-- when finalize/stop/sweep confirm after it. Bookkeeping only — the
-- record's updated_at stays untouched.
UPDATE runs
SET env_destroyed = true
WHERE id = $1
  AND owner_replica_id = $2
  AND fencing_epoch = $3
RETURNING id
