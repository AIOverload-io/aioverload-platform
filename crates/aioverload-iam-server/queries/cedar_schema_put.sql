-- Store the generated Cedar schema (single row).
INSERT INTO cedar_schema (id, schema, updated_at)
VALUES (1, $1::jsonb, now())
ON CONFLICT (id) DO UPDATE SET schema = $1::jsonb, updated_at = now()
