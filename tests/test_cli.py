import io
import json
import os
import re
import sqlite3
import time

import pytest

from app import auth, db
from app.cli import main
from app.errors import AppError


def test_create_list_revoke_key(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MEMORY_DB", str(tmp_path / "t.db"))

    assert main(["create-key", "--name", "phone", "--scopes", '{"memory_write":["inbox"]}']) == 0
    token = capsys.readouterr().out.strip()
    assert token.startswith("mem_")
    with db.open_db(tmp_path / "t.db") as conn:
        client = auth.authenticate(conn, f"Bearer {token}")
        assert client.name == "phone" and client.scopes == {"memory_write": ["inbox"]}

    assert main(["create-key", "--name", "phone", "--scopes", '{"memory_write":["inbox"]}']) == 1
    assert "error:" in capsys.readouterr().err

    assert main(["list-keys"]) == 0
    out = capsys.readouterr().out
    assert "phone" in out and '{"memory_write": ["inbox"]}' in out
    assert token not in out and auth.hash_token(token) not in out

    assert main(["revoke-key", "--name", "phone"]) == 0
    capsys.readouterr()
    with db.open_db(tmp_path / "t.db") as conn:
        with pytest.raises(AppError):
            auth.authenticate(conn, f"Bearer {token}")
    assert main(["revoke-key", "--name", "phone"]) == 1
    assert "error:" in capsys.readouterr().err

    assert main(["create-key", "--name", "bad", "--scopes", "{not json"]) == 1
    assert "error:" in capsys.readouterr().err
    assert main(["create-key", "--name", "bad", "--scopes", '{"root":["*"]}']) == 1
    assert "error:" in capsys.readouterr().err


def test_hash_password_and_create_oauth_client(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MEMORY_DB", str(tmp_path / "t.db"))
    monkeypatch.setattr("sys.stdin", io.StringIO("cli-password\n"))
    assert main(["hash-password"]) == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("pbkdf2_sha256$600000$") and "cli-password" not in out

    assert (
        main(["create-oauth-client", "--name", "chatgpt", "--scopes", '{"memory_read":["*"]}'])
        == 0
    )
    created_out = capsys.readouterr().out
    assert "chatgpt" in created_out and "oauth-disabled" not in created_out
    with db.open_db(tmp_path / "t.db") as conn:
        row = conn.execute("SELECT key_hash FROM clients WHERE name='chatgpt'").fetchone()
        assert row["key_hash"].startswith("oauth-disabled:")
    assert (
        main(["create-oauth-client", "--name", "chatgpt", "--scopes", '{"memory_read":["*"]}'])
        == 1
    )
    assert "error:" in capsys.readouterr().err


def test_backup_copies_db_and_prunes_old(tmp_path, monkeypatch, capsys):
    db_path = tmp_path / "memory.db"
    backup_dir = tmp_path / "backups"
    backup_dir.mkdir()
    monkeypatch.setenv("MEMORY_DB", str(db_path))
    monkeypatch.setenv("MEMORY_BACKUP_DIR", str(backup_dir))

    db.init_db(db_path)
    with db.open_db(db_path) as conn:
        conn.execute(
            "INSERT INTO memories(text, area, type, source, created_at, updated_at) "
            "VALUES ('бэкап-запись', 'infra', 'fact', 'cli', '2026-12-21T00:00:00.000000Z', '2026-12-21T00:00:00.000000Z')"
        )
        conn.execute(
            "INSERT INTO clients(name, key_hash, scopes, created_at) VALUES ('cli', 'h', '{}', '2026-12-21T00:00:00.000000Z')"
        )

    old = backup_dir / "memory-old.db"
    old.write_bytes(b"old")
    eight_days_ago = time.time() - 8 * 86400
    os.utime(old, (eight_days_ago, eight_days_ago))
    keep = backup_dir / "memory-keep.db"
    keep.write_bytes(b"keep")
    unrelated = backup_dir / "other-old.db"
    unrelated.write_bytes(b"other")
    os.utime(unrelated, (eight_days_ago, eight_days_ago))

    assert main(["backup"]) == 0
    stdout = capsys.readouterr().out.strip()
    created = re.findall(r"memory-\d{8}-\d{6}\.db", stdout)
    assert len(created) == 1
    copy = backup_dir / created[0]
    assert copy.exists()
    conn = sqlite3.connect(copy)
    try:
        assert conn.execute("SELECT text FROM memories").fetchall() == [("бэкап-запись",)]
        assert conn.execute("SELECT name FROM clients").fetchall() == [("cli",)]
    finally:
        conn.close()
    assert not old.exists()
    assert keep.exists()
    assert unrelated.exists()
