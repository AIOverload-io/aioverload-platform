-- The items filed under a project, oldest first — the same row shape as
-- item_get (the provider-neutral reference of the latest completed
-- implementation attempt included, the filing column carried for M4's
-- item_detail).
SELECT i.id, i.type_name, i.parent_id, i.title, i.description, i.acceptance_criteria, i.status, i.reporter_id, i.assignee_id, i.delegation_id, i.assignment_seq, i.current_job_id, i.analysis_execution_id, i.target_repo, i.implementation_seq, i.implementation_job_id, i.implementation_execution_id, i.project_id, i.created_at, i.updated_at,
       a.pr_provider, a.pr_url, a.pr_ref
FROM work_items i
LEFT JOIN LATERAL (
    SELECT pr_provider, pr_url, pr_ref
    FROM implementation_attempts
    WHERE work_item_id = i.id AND run_id IS NOT NULL
    ORDER BY created_at DESC, id DESC
    LIMIT 1
) a ON true
WHERE i.project_id = $1
ORDER BY i.created_at, i.id
