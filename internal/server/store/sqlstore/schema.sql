-- Schema version 1. Applied when PRAGMA user_version = 0.

CREATE TABLE sites (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

CREATE TABLE enroll_tokens (
    token_hash BLOB PRIMARY KEY,
    site_id    INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER
);

CREATE TABLE hosts (
    id            TEXT PRIMARY KEY,
    site_id       INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    hostname      TEXT NOT NULL,
    kind          TEXT NOT NULL,
    agent_version TEXT NOT NULL DEFAULT '',
    secret        BLOB NOT NULL,
    created_at    INTEGER NOT NULL,
    last_seen     INTEGER NOT NULL DEFAULT 0,
    revoked       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX hosts_site ON hosts(site_id);

CREATE TABLE reports (
    id          INTEGER PRIMARY KEY,
    host_id     TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    received_at INTEGER NOT NULL,
    body        BLOB NOT NULL
);
CREATE INDEX reports_host_received ON reports(host_id, received_at);

PRAGMA user_version = 1;
