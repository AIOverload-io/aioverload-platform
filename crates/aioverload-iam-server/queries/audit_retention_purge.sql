-- The audit retention purge of ADR-0027 §7: one bounded batch of rows
-- older than the configured floor, backed by the existing
-- audit_events_time_idx. The trail is a sink, never an input — no guard
-- decision, ownership resolution or delegation check reads audit_events,
-- so purging old rows never changes a decision (the A12 proof).
DELETE FROM audit_events
WHERE id IN (
    SELECT id
    FROM audit_events
    WHERE occurred_at < $1
    ORDER BY occurred_at
    LIMIT $2
)
