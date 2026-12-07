-- Create a work item, filed under a project when the caller carries one
-- (ADR-0029 §11: the column is nullable in the transition — the faces
-- pass NULL until M4 makes the project required).
INSERT INTO work_items (id, type_name, parent_id, title, description, acceptance_criteria, status, reporter_id, target_repo, project_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
