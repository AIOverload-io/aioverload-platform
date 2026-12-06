-- The snapshot write path of ADR-0027 §5: the handler has always re-put
-- the object first (the put is idempotent — identical bytes, same key), so
-- the row never points at missing bytes. A re-execution that recomputes
-- the identical bytes is the re-adoption path: one row, one object,
-- refreshed last_used_at. Clearing deleted_at and recomputing expires_at
-- is the resurrection half: a snapshot tombstoned by a previous retention
-- pass comes back to life, and a hard-deleted row is recreated by the
-- insert arm — either way the next sweep sees a live, unexpired row and
-- never re-deletes the fresh object.
INSERT INTO github_snapshots (sha256, key, size_bytes, expires_at, created_at, last_used_at)
VALUES ($1, $2, $3, $4, $5, $5)
ON CONFLICT (sha256) DO UPDATE
SET last_used_at = $5,
    deleted_at = NULL,
    expires_at = $4
