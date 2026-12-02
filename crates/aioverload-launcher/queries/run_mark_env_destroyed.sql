-- The environment destroy is confirmed: the reconciler's sweep never
-- retries a confirmed environment. Bookkeeping only — the terminal
-- record's updated_at stays untouched.
UPDATE runs
SET env_destroyed = true
WHERE id = $1
