-- Record one uploaded artifact on its run, with its lifecycle metadata
-- (ADR-0027 §2). New uploads always carry sha256, content_type,
-- schema_version and retention_class; expires_at is NULL until a class
-- duration is configured.
INSERT INTO run_artifacts (id, run_id, kind, uri, size_bytes, sha256, content_type, schema_version, retention_class, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
