-- Create a project (ADR-0029 §2): the id is caller-supplied or
-- `Uuid::now_v7()` at the ops layer (the item pattern — the DB never
-- generates ids); the status starts `active` (the DB default).
INSERT INTO projects (id, name, description, owner_id) VALUES ($1, $2, $3, $4)
