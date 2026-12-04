SELECT deployment_id, owner_id, shape, delegation_id, agent_id, session_id,
       user_public_key, publish_subjects, subscribe_subjects, created_at,
       expires_at, revoked_at
FROM deployment_credentials
WHERE deployment_id = $1
