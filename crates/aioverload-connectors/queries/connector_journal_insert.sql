-- Reserve a command id; the first writer wins.
INSERT INTO connector_command_journal (command_id, status) VALUES ($1, 'pending')
ON CONFLICT (command_id) DO NOTHING
