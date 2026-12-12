-- The delegation is minted: the agent principal and its record persist with
-- the run, so a crashed launch can be reconciled against iam's introspection.
-- Only the current (owner_replica_id, fencing_epoch) on a non-terminal run
-- may record it; a fenced-out or closed launch writes nothing.
UPDATE runs
SET agent_id = $2, delegation_id = $3, updated_at = now()
WHERE id = $1
  AND owner_replica_id = $4
  AND fencing_epoch = $5
  AND status IN ('launching', 'running', 'stopping')
RETURNING id
