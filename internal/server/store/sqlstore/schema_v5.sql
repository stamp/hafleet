-- Portal users who log in with passkeys or single-use login links.
CREATE TABLE users (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE COLLATE NOCASE,
    handle     BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

CREATE TABLE passkeys (
    id         TEXT PRIMARY KEY,   -- credential ID, base64url
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    data       TEXT NOT NULL,      -- webauthn.Credential as JSON
    created_at INTEGER NOT NULL,
    last_used  INTEGER
);
CREATE INDEX passkeys_user ON passkeys(user_id);

-- Only the SHA-256 of a link's token is stored.
CREATE TABLE login_links (
    hash       BLOB PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL,   -- user ID, 0 for the admin token
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);

PRAGMA user_version = 5;
