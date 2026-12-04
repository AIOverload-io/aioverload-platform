-- First-writer-wins: a duplicate deployment id inserts nothing and returns no
-- row — the caller answers a conflict, never a replay of the secrets.
INSERT INTO deployment_credentials (
    deployment_id, owner_id, shape, delegation_id, agent_id, session_id,
    user_public_key, publish_subjects, subscribe_subjects, expires_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (deployment_id) DO NOTHING
RETURNING deployment_id
