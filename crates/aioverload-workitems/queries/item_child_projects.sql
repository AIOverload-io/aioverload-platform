-- The project filings of an item's children (ADR-0029 §2, M4): the
-- one-time filing of a legacy item moves every edge below it too — a child
-- filed under a different project would leave the hierarchy provably
-- cross-project, so the filing reads them and refuses.
SELECT project_id FROM work_items WHERE parent_id = $1
