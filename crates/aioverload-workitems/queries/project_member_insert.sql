-- Add a project member; the composite primary key makes the add idempotent
-- (ADR-0029 §2) — the first writer wins, a replayed add conflicts and is a
-- no-op whose read returns the existing row.
INSERT INTO project_members (project_id, principal_id, added_by) VALUES ($1, $2, $3)
ON CONFLICT (project_id, principal_id) DO NOTHING
