-- One run enters the store at the start of its pipeline, in `launching`.
INSERT INTO runs (id, owner_id, harness, harness_kind, prompt, status)
VALUES ($1, $2, $3, $4, $5, 'launching')
