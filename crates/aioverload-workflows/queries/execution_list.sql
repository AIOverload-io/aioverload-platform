-- List every execution projection row, newest first.
SELECT execution_id, definition_name, definition_version, owner_id, job_id, correlation_id, causation_id, input_hash, initiator_id, created_at
FROM executions ORDER BY created_at DESC
