ALTER TABLE permission
  ADD COLUMN path_lowercase VARCHAR(255) GENERATED ALWAYS AS (LOWER(path)) VIRTUAL,
  ADD INDEX permission_path_lowercase_actor_idx (path_lowercase, actor);
