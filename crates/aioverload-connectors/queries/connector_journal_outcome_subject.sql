-- The recorded outcome event subject of a command, when attached.
SELECT outcome_subject FROM connector_command_journal WHERE command_id = $1
