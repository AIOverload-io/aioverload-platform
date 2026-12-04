-- Every revoked binding, for the account-JWT rebuild: the entry stays while
-- the last minted JWT (expires_at) could still be unexpired, and is pruned
-- by the caller afterwards.
SELECT user_public_key, revoked_at, expires_at
FROM deployment_credentials
WHERE revoked_at IS NOT NULL
