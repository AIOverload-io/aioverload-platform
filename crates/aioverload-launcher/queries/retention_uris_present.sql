-- The orphan pass's membership check (ADR-0027 §4): which of these listed
-- keys still have a row. A row is a reference whether it is live or
-- tombstoned — a tombstoned row's object belongs to the tombstone path,
-- never to the orphan pass.
SELECT uri
FROM run_artifacts
WHERE uri = ANY($1)
