-- Record one deployment at composition: the ids of what it composes, never
-- the secret material.
INSERT INTO deployments (deployment_id, run_id, owner_id, shape, env_id, session_id, agent_id, delegation_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
