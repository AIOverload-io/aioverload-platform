-- Load one published definition.
SELECT spec, sha256, published_at FROM definitions WHERE name = $1 AND version = $2
