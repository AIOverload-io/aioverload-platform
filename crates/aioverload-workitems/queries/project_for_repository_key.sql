-- Resolve the project an imported issue files under (ADR-0035 §4): the
-- repository key joins the business axis through project_repositories,
-- joined to the project state — zero rows is the unknown-key refusal, more
-- than one is the ambiguous-registration refusal (a configuration smell,
-- archived rows included), exactly one archived row is the archived
-- refusal, exactly one active row is the association.
SELECT p.id, p.status FROM project_repositories r
JOIN projects p ON p.id = r.project_id
WHERE r.key = $1
