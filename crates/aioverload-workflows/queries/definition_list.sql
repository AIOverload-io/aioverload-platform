-- List every published definition version.
SELECT name, version, spec, sha256, published_at FROM definitions ORDER BY name, version
