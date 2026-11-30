-- Schema version 4: hosts get their own name and tags; sites go away.
-- Each site becomes a tag with the same name and its hosts get that tag.
-- A host is named after its site, plus the hostname when the site had
-- more than one host. Site settings become tag settings. Also adds the
-- event history (version changes, backups) for the timelines.
--
-- Runs with foreign keys off (the runner sets that on the connection), as
-- tables referenced by others are rebuilt.

CREATE TABLE tags (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);
INSERT INTO tags (id, name, created_at) SELECT id, name, created_at FROM sites;

CREATE TABLE tag_settings (
    tag_id     INTEGER PRIMARY KEY REFERENCES tags(id) ON DELETE CASCADE,
    settings   BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);
INSERT INTO tag_settings (tag_id, settings, updated_at) SELECT site_id, settings, updated_at FROM site_settings;

CREATE TABLE hosts_v4 (
    id                TEXT PRIMARY KEY,
    name              TEXT NOT NULL,
    hostname          TEXT NOT NULL,
    kind              TEXT NOT NULL,
    agent_version     TEXT NOT NULL DEFAULT '',
    secret            BLOB NOT NULL,
    created_at        INTEGER NOT NULL,
    last_seen         INTEGER NOT NULL DEFAULT 0,
    revoked           INTEGER NOT NULL DEFAULT 0,
    next_secret       BLOB,
    rotate_requested  INTEGER NOT NULL DEFAULT 0,
    secret_rotated_at INTEGER NOT NULL DEFAULT 0
);
INSERT INTO hosts_v4 (id, name, hostname, kind, agent_version, secret, created_at, last_seen, revoked,
                      next_secret, rotate_requested, secret_rotated_at)
SELECT h.id,
       CASE WHEN (SELECT COUNT(*) FROM hosts o WHERE o.site_id = h.site_id) > 1
            THEN s.name || ' ' || h.hostname ELSE s.name END,
       h.hostname, h.kind, h.agent_version, h.secret, h.created_at, h.last_seen, h.revoked,
       h.next_secret, h.rotate_requested, h.secret_rotated_at
FROM hosts h JOIN sites s ON s.id = h.site_id;

CREATE TABLE host_tags (
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    tag_id  INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, tag_id)
);
INSERT INTO host_tags (host_id, tag_id) SELECT id, site_id FROM hosts;

CREATE TABLE enroll_tokens_v4 (
    token_hash BLOB PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    tags       TEXT NOT NULL DEFAULT '[]', -- JSON list of tag names
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER,
    host_id    TEXT
);
INSERT INTO enroll_tokens_v4 (token_hash, name, tags, created_at, expires_at, used_at)
SELECT t.token_hash, '', json_array(s.name), t.created_at, t.expires_at, t.used_at
FROM enroll_tokens t JOIN sites s ON s.id = t.site_id;

DROP TABLE enroll_tokens;
ALTER TABLE enroll_tokens_v4 RENAME TO enroll_tokens;
DROP TABLE hosts;
ALTER TABLE hosts_v4 RENAME TO hosts;
DROP TABLE site_settings;
DROP TABLE sites;

CREATE TABLE events (
    id      INTEGER PRIMARY KEY,
    host_id TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    at      INTEGER NOT NULL,
    kind    TEXT NOT NULL,   -- update, backup
    key     TEXT NOT NULL,   -- component or backup location
    detail  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX events_host_at ON events(host_id, at);
-- One event per host, kind, key and time: re-sent reports add nothing.
CREATE UNIQUE INDEX events_unique ON events(host_id, kind, key, at);

PRAGMA user_version = 4;
