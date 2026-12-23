import sqlite3

from app import db


def test_init_db_creates_schema_and_version(tmp_path):
    path = tmp_path / "t.db"
    db.init_db(path)
    with db.open_db(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {
            "clients",
            "memories",
            "memories_fts",
            "events",
            "oauth_clients",
            "oauth_codes",
            "oauth_tokens",
        } <= tables
        db.init_db(path)  # повторный вызов идемпотентен


def test_init_db_migrates_v1_to_v3(tmp_path):
    path = tmp_path / "t.db"
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE memories (
                id INTEGER PRIMARY KEY,
                text TEXT NOT NULL,
                area TEXT NOT NULL,
                type TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT INTO memories(id, text, area, type, source, created_at, updated_at)
            VALUES (1, 'старая запись', 'infra', 'fact', 't', '2026-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z');
            PRAGMA user_version = 1;
            """
        )
    finally:
        conn.close()
    db.init_db(path)
    with db.open_db(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        columns = {r[1] for r in conn.execute("PRAGMA table_info(memories)")}
        assert "key" in columns
        row = conn.execute("SELECT id, text, key FROM memories WHERE id = 1").fetchone()
        assert dict(row) == {"id": 1, "text": "старая запись", "key": None}
        indexes = {r[1] for r in conn.execute("PRAGMA index_list(memories)")}
        assert "memories_area_key" in indexes
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"oauth_clients", "oauth_codes", "oauth_tokens"} <= tables


def test_init_db_migrates_v2_to_v3(tmp_path):
    path = tmp_path / "t.db"
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE clients (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                key_hash TEXT NOT NULL UNIQUE,
                scopes TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            INSERT INTO clients(name, key_hash, scopes, created_at)
            VALUES ('opencode', 'h1', '{}', '2026-01-01T00:00:00.000000Z');
            PRAGMA user_version = 2;
            """
        )
    finally:
        conn.close()
    db.init_db(path)
    with db.open_db(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        assert [tuple(row) for row in conn.execute("SELECT name FROM clients").fetchall()] == [
            ("opencode",)
        ]
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"oauth_clients", "oauth_codes", "oauth_tokens"} <= tables
        # FK-каскад: удаление clients удаляет OAuth-строки
        conn.execute(
            "INSERT INTO oauth_clients(client_id, client_name, name, redirect_uris, created_at) "
            "VALUES ('oc_t', 'opencode', 't', '[]', '2026-01-01T00:00:00.000000Z')"
        )
        conn.execute("DELETE FROM clients WHERE name='opencode'")
        assert conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0] == 0


def test_fts_triggers_stay_in_sync(tmp_path):
    path = tmp_path / "t.db"
    db.init_db(path)
    with db.open_db(path) as conn:
        conn.execute(
            "INSERT INTO memories(id,text,area,type,source,created_at,updated_at) "
            "VALUES (1,'сервер памяти','infra','fact','t','2026-01-01T00:00:00.000000Z','2026-01-01T00:00:00.000000Z')"
        )
        match = lambda q: conn.execute(
            "SELECT rowid FROM memories_fts WHERE memories_fts MATCH ?", (q,)
        ).fetchall()
        assert [r[0] for r in match('"сервер"')] == [1]
        conn.execute("UPDATE memories SET text='новая заметка' WHERE id=1")
        assert match('"сервер"') == [] and [r[0] for r in match('"заметка"')] == [1]
        conn.execute("DELETE FROM memories WHERE id=1")
        assert match('"заметка"') == []
