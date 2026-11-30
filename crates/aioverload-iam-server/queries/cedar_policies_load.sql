-- Every enabled Cedar policy, for the hot-reloadable store.
SELECT id, policy_text, generated, enabled
FROM cedar_policies
WHERE enabled
ORDER BY id
