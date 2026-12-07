-- The project an item is filed under (ADR-0029 §11): NULL while the item
-- is a legacy unfiled one. The create/edit hierarchy validation reads the
-- parent's filing (M4: story.parent ⇒ same project) from here.
SELECT project_id FROM work_items WHERE id = $1
