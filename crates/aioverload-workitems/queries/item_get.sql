-- Read one work item, with the provider-neutral reference of its latest
-- completed implementation attempt (the PR fields stay null while in
-- flight), the project it is filed under (ADR-0029 §11 — NULL while
-- the item is a legacy unfiled one) and, since ADR-0035 R1, its external
-- reference when the item is imported (NULL for a platform-native item).
SELECT i.id, i.type_name, i.parent_id, i.title, i.description, i.acceptance_criteria, i.status, i.reporter_id, i.assignee_id, i.delegation_id, i.assignment_seq, i.current_job_id, i.analysis_execution_id, i.target_repo, i.implementation_seq, i.implementation_job_id, i.implementation_execution_id, i.project_id, i.created_at, i.updated_at,
       a.pr_provider, a.pr_url, a.pr_ref,
       r.provider AS "provider?", r.repository_key AS "repository_key?", r.external_id AS "external_id?", r.external_number AS "external_number?", r.url AS "url?", r.labels AS "labels?", r.external_updated_at AS "external_updated_at?"
FROM work_items i
LEFT JOIN LATERAL (
    SELECT pr_provider, pr_url, pr_ref
    FROM implementation_attempts
    WHERE work_item_id = i.id AND run_id IS NOT NULL
    ORDER BY created_at DESC, id DESC
    LIMIT 1
) a ON true
LEFT JOIN work_item_external_refs r ON r.item_id = i.id
WHERE i.id = $1
