-- Read a command's journal row.
SELECT status, outcome, reserved_at FROM command_journal WHERE command_id = $1
