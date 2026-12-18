CREATE TABLE peers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    public_key TEXT UNIQUE,
    ip TEXT NOT NULL UNIQUE,
    allowed_ips TEXT NOT NULL,
    key_mode TEXT NOT NULL CHECK (key_mode IN ('client', 'server')),
    enabled INTEGER NOT NULL DEFAULT 1,
    invite_token_hash TEXT,
    invite_expires_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
