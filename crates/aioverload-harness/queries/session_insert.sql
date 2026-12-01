-- Persist one session; the store owns the timestamps.
INSERT INTO sessions (id, principal_id, provider_profile, model, system_prompt, env_id, tools, status, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', now(), now())
RETURNING id, principal_id, provider_profile, model, system_prompt, env_id, tools, status, created_at, updated_at
