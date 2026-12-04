-- Attach the outcome event subject to a reserved command — the handler
-- knows it; a guard-level replay republishes the recorded outcome there.
UPDATE connector_command_journal SET outcome_subject = $2 WHERE command_id = $1
