-- Record the outcome of a reserved command.
UPDATE connector_command_journal SET status = 'completed', outcome = $2, completed_at = now()
WHERE command_id = $1
