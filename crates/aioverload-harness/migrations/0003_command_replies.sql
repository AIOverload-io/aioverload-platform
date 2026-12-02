-- The face-level reply journal (ADR-0016): the exact command reply a face
-- answered, so a redelivery of the same envelope replays it verbatim.
-- NULL for commands with no recorded reply (HTTP-executed commands, or a
-- crash in the narrow window between the operation's completion and the
-- reply record) — the face then reconstructs a semantically equal reply
-- from the stored result. 0001 and 0002 are untouched: this is a new
-- migration.
ALTER TABLE session_commands ADD COLUMN reply jsonb;
