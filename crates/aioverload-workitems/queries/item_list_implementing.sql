-- The reconciler sweep: every implementing item with its implementation
-- execution.
SELECT id, implementation_seq, implementation_job_id, implementation_execution_id FROM work_items WHERE status = 'implementing'
