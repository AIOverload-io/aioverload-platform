-- Load the execution projection row.
SELECT definition_name, definition_version, owner_id, job_id, correlation_id, causation_id, input_hash, initiator_id, created_at
FROM executions WHERE execution_id = $1
