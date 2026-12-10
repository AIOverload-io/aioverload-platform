-- Claim an execution id; the first writer wins, a redelivery reads the row.
INSERT INTO executions (execution_id, definition_name, definition_version, owner_id, job_id, correlation_id, causation_id, input_hash, initiator_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (execution_id) DO NOTHING
RETURNING execution_id
