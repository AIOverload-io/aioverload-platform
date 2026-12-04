-- Store an API key: only the argon2id hash ever lands here.
INSERT INTO api_keys (id, principal_id, name, hash)
VALUES ($1, $2, $3, $4)
RETURNING created_at
