-- The imported fields of an externally edited item (ADR-0035 §4): ONLY the
-- title and the description follow the external source — the internal
-- state (status, assignee, delegation, project, target_repo, the attempt
-- counters, the acceptance criteria) is never reset by an external edit.
-- Runs in the freshness guard's transaction, only when the guard won.
UPDATE work_items SET title = $2, description = $3, updated_at = now()
WHERE id = $1
