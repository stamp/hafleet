-- Schema version 3: agent secret rotation.

-- A pending secret is accepted alongside the current one until the agent
-- first uses it; then it replaces the current secret.
ALTER TABLE hosts ADD COLUMN next_secret BLOB;
-- Set by an admin to make the agent rotate on its next run.
ALTER TABLE hosts ADD COLUMN rotate_requested INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hosts ADD COLUMN secret_rotated_at INTEGER NOT NULL DEFAULT 0;

PRAGMA user_version = 3;
