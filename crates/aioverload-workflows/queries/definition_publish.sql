-- Publish a new immutable definition version; a duplicate (name, version) violates the PK.
INSERT INTO definitions (name, version, spec, sha256, published_by)
VALUES ($1, $2, $3, $4, $5)
