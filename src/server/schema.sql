-- Retain the v0.1.0 snapshot as the source of truth for drafts and signed releases.
CREATE TABLE IF NOT EXISTS state (
    id INTEGER PRIMARY KEY,
    instance TEXT NOT NULL,
    data BLOB NOT NULL
) STRICT;

-- Derived from the signed release on startup and replaced in the publish transaction.
CREATE TABLE IF NOT EXISTS feeds (
    target TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    seq INTEGER NOT NULL,
    digest TEXT NOT NULL,
    envelope BLOB NOT NULL
) STRICT;

-- Heartbeats update one row only. Old reports remain visible while a new release rolls out.
CREATE TABLE IF NOT EXISTS receipts (
    target TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    digest TEXT NOT NULL,
    received INTEGER NOT NULL
) STRICT;
