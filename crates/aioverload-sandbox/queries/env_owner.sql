-- Resolve one environment's platform owner from the idempotence store on a
-- split app-api (no container-engine dial): the creating principal recorded
-- by ops::create_env, identical to the engine's LABEL_CREATOR.
SELECT owner_id
FROM environments
WHERE env_id = $1
