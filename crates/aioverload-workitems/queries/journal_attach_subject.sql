-- Attach the outcome event subject to a reserved command.
UPDATE command_journal SET outcome_subject = $2 WHERE command_id = $1
