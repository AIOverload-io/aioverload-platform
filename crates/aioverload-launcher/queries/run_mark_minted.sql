-- The delegation is minted: the agent principal and its record persist with
-- the run, so a crashed launch can be reconciled against iam's introspection.
UPDATE runs
SET agent_id = $2, delegation_id = $3, updated_at = now()
WHERE id = $1
RETURNING id
