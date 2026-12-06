-- The snapshot orphan pass's membership check (ADR-0027 §5, the §4
-- shape): which of these listed keys still have a row. A row is a
-- reference whether it is live or tombstoned — a tombstoned row's object
-- belongs to the tombstone path, never to the orphan pass.
SELECT key
FROM github_snapshots
WHERE key = ANY($1)
