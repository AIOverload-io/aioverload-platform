-- Every project, oldest first — the unscoped read (the org-admin view and
-- the storage tests). The list face's rows come from
-- project_list_visible.sql instead (ADR-0029 §4): own ∨ member, the
-- org-admin caller unfiltered.
SELECT id, name, description, owner_id, status, created_at, updated_at FROM projects ORDER BY created_at, id
