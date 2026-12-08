-- The disable critical section: one serialized writer at a time on the
-- principal-disable path, so the last-admin count and the update are one
-- atomic decision (the F1+F2 residual window closed — two concurrent
-- disables of the last two org-admins can no longer both pass the count).
-- The lock is transaction-scoped: it releases at commit or rollback, so a
-- refused disable never holds the section. The key is a fixed constant
-- (Store::DISABLE_LOCK_KEY) — the same key for every caller, one global
-- section; disables are rare admin operations, never a hot path.
SELECT pg_advisory_xact_lock($1::bigint)
