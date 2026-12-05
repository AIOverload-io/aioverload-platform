-- Read one work item.
SELECT id, type_name, parent_id, title, description, acceptance_criteria, status, reporter_id, assignee_id, delegation_id, assignment_seq, current_job_id, analysis_execution_id, created_at, updated_at
FROM work_items WHERE id = $1
