-- Atomically claim reclaimable non-terminal runs for this replica and
-- bump their fencing epoch so any stale owner is fenced out in the same
-- write. A run is reclaimable when its lease is absent/expired (crashed
-- or pre-0011 owner), or — at boot only ($4) — when it belongs to this
-- same replica id and this process holds the live launcher_replicas row
-- for $5 (proving the previous incarnation of this id is gone). Another
-- live replica's leased runs are never matched, and excluded ids (this
-- process's active runs) are never reclaimed. Postgres re-evaluates the
-- WHERE under the row lock, so concurrent reconcilers claim disjoint sets.
UPDATE runs
SET owner_replica_id = $1,
    fencing_epoch = fencing_epoch + 1,
    lease_until = now() + $2 * interval '1 millisecond',
    updated_at = now()
WHERE status IN ('launching', 'running', 'stopping')
  AND NOT (id = ANY($3))
  AND (
      lease_until IS NULL
      OR lease_until <= now()
      OR (
          $4::boolean
          AND owner_replica_id = $1
          AND EXISTS (
              SELECT 1 FROM launcher_replicas
              WHERE replica_id = $1 AND boot_id = $5 AND lease_until > now()
          )
      )
  )
RETURNING id, owner_id, harness, harness_kind, prompt, status, env_id, session_id,
          agent_id, delegation_id, exit_code, error, created_at, updated_at,
          started_at, finished_at, job_id, workflow_execution_id, step_execution_id,
          owner_replica_id, fencing_epoch
