-- Schema version 2: alerts, site settings and server key-value state.

CREATE TABLE site_settings (
    site_id    INTEGER PRIMARY KEY REFERENCES sites(id) ON DELETE CASCADE,
    settings   BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE alerts (
    id             INTEGER PRIMARY KEY,
    host_id        TEXT NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    key            TEXT NOT NULL,
    area           TEXT NOT NULL,
    level          INTEGER NOT NULL,
    title          TEXT NOT NULL,
    detail         TEXT NOT NULL DEFAULT '',
    opened_at      INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL,
    closed_at      INTEGER,
    acked_at       INTEGER,
    snoozed_until  INTEGER,
    notified_level INTEGER NOT NULL DEFAULT 0,
    notified_at    INTEGER
);
-- At most one open alert per host and check.
CREATE UNIQUE INDEX alerts_open ON alerts(host_id, key) WHERE closed_at IS NULL;
CREATE INDEX alerts_closed ON alerts(closed_at);

CREATE TABLE kv (
    key        TEXT PRIMARY KEY,
    value      BLOB NOT NULL,
    updated_at INTEGER NOT NULL
);

PRAGMA user_version = 2;
