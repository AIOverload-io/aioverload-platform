-- Assign an item to an agent: the new assignment's seq, ids, assignee and
-- delegation reference, and the in_progress status — first-writer-wins on
-- the expected status.
UPDATE work_items
SET status = 'in_progress', assignee_id = $2, delegation_id = $3, assignment_seq = $4,
    current_job_id = $5, analysis_execution_id = $6, updated_at = now()
WHERE id = $1 AND status = $7
