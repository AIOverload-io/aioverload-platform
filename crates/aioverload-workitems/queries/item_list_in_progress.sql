-- The reconciler sweep: every in_progress item with its analysis execution.
SELECT id, assignment_seq, current_job_id, analysis_execution_id FROM work_items WHERE status = 'in_progress'
