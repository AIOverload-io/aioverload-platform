-- Every principal, light: ids, kinds, names, states.
SELECT id, kind, name, disabled, created_at
FROM principals
ORDER BY created_at, id
