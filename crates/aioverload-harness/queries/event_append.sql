-- Append one session event under the session's event quota (ADR-0027 §6):
-- the parent row's counters bump in the same statement as the insert, and
-- the next sequence number is assigned inside it — a concurrent append of
-- the same next slot loses to the UNIQUE (session_id, seq) constraint
-- instead of double-numbering, and the row lock on the parent serializes
-- concurrent appends so two racing appends can never both pass the quota
-- at the boundary. The terminal kinds error/exit are exempt from the
-- count/byte refusal ($8): the session must always be able to record its
-- own ending — they still bump the counters, and the exemption is writable
-- only from the turn's terminal path, so the overshoot is bounded by the
-- command journal. Zero rows returned means a quota refusal (or a missing
-- session); the caller classifies with one diagnostic read.
WITH quota AS (
    UPDATE sessions
    SET events_count = events_count + 1,
        events_bytes = events_bytes + $5
    WHERE id = $2
      AND ($8 OR (events_count < $6 AND events_bytes + $5 <= $7))
    RETURNING id
)
INSERT INTO session_events (id, session_id, seq, kind, payload, at)
SELECT $1, $2, (SELECT COALESCE(MAX(seq), 0) + 1 FROM session_events WHERE session_id = $2), $3, $4, now()
WHERE EXISTS (SELECT 1 FROM quota)
RETURNING id, session_id, seq, kind, payload, at
