-- Assign an item to an agent: the new assignment's seq, ids, assignee and
-- delegation reference, and the in_progress status — first-writer-wins on
-- the expected status. The analysis initiator is persisted in the same
-- write (ADR-0035 §5): the authenticated human assigner for an imported
-- item, the reporter for a human-reported one — every reconciler re-drive
-- replays it verbatim.
UPDATE work_items
SET status = 'in_progress', assignee_id = $2, delegation_id = $3, assignment_seq = $4,
    current_job_id = $5, analysis_execution_id = $6, analysis_initiator_id = $8, updated_at = now()
WHERE id = $1 AND status = $7
