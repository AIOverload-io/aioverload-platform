-- The deployment a run created, when it did (no secret material).
SELECT deployment_id, run_id, owner_id, shape, env_id, session_id, agent_id, delegation_id, created_at
FROM deployments
WHERE run_id = $1
