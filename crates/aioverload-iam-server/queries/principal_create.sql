-- Create a principal. Agents record the delegator they act for.
INSERT INTO principals (id, kind, name, disabled, password_hash, delegator_id)
VALUES ($1, $2, $3, $4, $5, $6)
RETURNING created_at
