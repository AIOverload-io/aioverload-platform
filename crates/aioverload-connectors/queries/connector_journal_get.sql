-- Read a command's journal row.
SELECT status, outcome, reserved_at FROM connector_command_journal WHERE command_id = $1
