import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

DEFAULT_DB_PATH = "/data/memory.db"
SCHEMA_VERSION = 3

SCHEMA = """
CREATE TABLE clients (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    key_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE memories (
    id INTEGER PRIMARY KEY,
    key TEXT,
    text TEXT NOT NULL,
    area TEXT NOT NULL,
    type TEXT NOT NULL CHECK (type IN ('fact', 'decision', 'note')),
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX memories_area_type ON memories(area, type);
CREATE UNIQUE INDEX memories_area_key ON memories(area, key);

CREATE VIRTUAL TABLE memories_fts USING fts5(
    text,
    content='memories',
    content_rowid='id',
    tokenize='trigram'
);

CREATE TRIGGER memories_ai AFTER INSERT ON memories BEGIN
    INSERT INTO memories_fts(rowid, text) VALUES (new.id, new.text);
END;

CREATE TRIGGER memories_ad AFTER DELETE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, text) VALUES ('delete', old.id, old.text);
END;

CREATE TRIGGER memories_au AFTER UPDATE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, text) VALUES ('delete', old.id, old.text);
    INSERT INTO memories_fts(rowid, text) VALUES (new.id, new.text);
END;

CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    project TEXT NOT NULL,
    type TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    data TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL,
    idempotency_key TEXT
);

CREATE INDEX events_project_time ON events(project, occurred_at);
CREATE UNIQUE INDEX events_project_idem ON events(project, idempotency_key);
"""

MIGRATION_2 = """
ALTER TABLE memories ADD COLUMN key TEXT;
CREATE UNIQUE INDEX memories_area_key ON memories(area, key);
"""

MIGRATION_3 = """
CREATE TABLE oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL REFERENCES clients(name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_codes (
    code_hash TEXT PRIMARY KEY,
    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    client_name TEXT NOT NULL REFERENCES clients(name) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource TEXT,
    password_fingerprint TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    client_name TEXT NOT NULL REFERENCES clients(name) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    password_fingerprint TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX oauth_tokens_client_name ON oauth_tokens(client_name);
"""

SCHEMA = SCHEMA + MIGRATION_3


@contextmanager
def open_db(path) -> Iterator[sqlite3.Connection]:
    # check_same_thread=False: FastAPI runs sync dependencies and handlers in different threadpool threads
    conn = sqlite3.connect(str(path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(path) -> None:
    if str(path) != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=5.0)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise RuntimeError(f"database schema version {version} is newer than supported {SCHEMA_VERSION}")
        if version == 0:
            conn.executescript(SCHEMA + f"\nPRAGMA user_version = {SCHEMA_VERSION};")
        elif version == 1:
            conn.executescript(
                MIGRATION_2 + MIGRATION_3 + f"\nPRAGMA user_version = {SCHEMA_VERSION};"
            )
        elif version == 2:
            conn.executescript(MIGRATION_3 + f"\nPRAGMA user_version = {SCHEMA_VERSION};")
    finally:
        conn.close()
