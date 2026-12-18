DROP INDEX CONCURRENTLY IF EXISTS permission_path_lowercase_actor_idx;
CREATE INDEX CONCURRENTLY IF NOT EXISTS permission_path_lowercase_actor_idx ON permission (lower(path), actor);
