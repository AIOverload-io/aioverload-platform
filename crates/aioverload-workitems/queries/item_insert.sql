-- Create a work item.
INSERT INTO work_items (id, type_name, parent_id, title, description, acceptance_criteria, status, reporter_id, target_repo)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
