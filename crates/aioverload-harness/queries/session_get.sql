-- Read one session.
SELECT id, principal_id, provider_profile, model, system_prompt, env_id, tools, status, created_at, updated_at
FROM sessions
WHERE id = $1
