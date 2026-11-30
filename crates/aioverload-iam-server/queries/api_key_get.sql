-- One API key by id, with its stored hash.
SELECT id, principal_id, name, hash, created_at, last_used_at, revoked_at
FROM api_keys
WHERE id = $1
