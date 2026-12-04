-- The execution a Job owns, when one exists (the cardinality check).
SELECT execution_id FROM executions WHERE job_id = $1
