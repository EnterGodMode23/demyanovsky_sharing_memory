import sqlite3

import httpx
import pytest

from app import auth, db, service
from app.errors import AppError
from conftest import mcp_call

ALL = {
    "memory_read": ["*"],
    "memory_write": ["*"],
    "events_read": ["*"],
    "events_write": ["*"],
}


@pytest.fixture
def path(tmp_path):
    p = tmp_path / "t.db"
    db.init_db(p)
    return p


def client_for(path, name, scopes):
    with db.open_db(path) as conn:
        token = auth.create_client(conn, name, scopes)
        return auth.authenticate(conn, f"Bearer {token}")


def sync(path, client, **kw):
    with db.open_db(path) as conn:
        return service.sync_batch(conn, client, **kw)


def test_sync_batch_upserts_memories_idempotently(path):
    client = client_for(path, "sync-agent", ALL)
    first = sync(
        path,
        client,
        memories=[
            {"key": "car-app:db", "text": "используем SQLite", "area": "car-app", "type": "decision"},
            {"key": "car-app:db", "text": "используем SQLite", "area": "other", "type": "decision"},
        ],
    )
    assert [m["status"] for m in first["memories"]] == ["created", "created"]
    assert first["events"] == []
    with db.open_db(path) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM memories ORDER BY id")]
    assert rows[0]["key"] == "car-app:db" and rows[0]["source"] == "sync-agent"
    assert rows[0]["area"] == "car-app" and rows[1]["area"] == "other"
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE memories SET updated_at='2020-01-01T00:00:00.000000Z' WHERE id=?",
            (rows[0]["id"],),
        )
        conn.commit()
    finally:
        conn.close()

    same = sync(
        path,
        client,
        memories=[{"key": "car-app:db", "text": "используем SQLite", "area": "car-app", "type": "decision"}],
    )
    assert same["memories"] == [{"key": "car-app:db", "id": rows[0]["id"], "status": "unchanged"}]
    with db.open_db(path) as conn:
        unchanged = dict(conn.execute("SELECT * FROM memories WHERE id=?", (rows[0]["id"],)).fetchone())
    assert unchanged["updated_at"] == "2020-01-01T00:00:00.000000Z"

    updated = sync(
        path,
        client,
        memories=[
            {
                "key": "car-app:db",
                "text": "используем SQLite WAL",
                "area": "car-app",
                "type": "fact",
                "source": "sync-tool",
            }
        ],
    )
    assert updated["memories"] == [{"key": "car-app:db", "id": rows[0]["id"], "status": "updated"}]
    with db.open_db(path) as conn:
        row = dict(conn.execute("SELECT * FROM memories WHERE id=?", (rows[0]["id"],)).fetchone())
    assert row["text"] == "используем SQLite WAL" and row["type"] == "fact"
    assert row["source"] == "sync-tool" and row["created_at"] == rows[0]["created_at"]
    assert row["updated_at"] > "2020-01-01T00:00:00.000000Z"


def test_sync_batch_events_and_atomic_permissions(path):
    client = client_for(path, "sync-agent", ALL)
    event = {
        "project": "health",
        "type": "weight",
        "data": {"kg": 80},
        "occurred_at": "2026-12-23T08:00:00+03:00",
        "idempotency_key": "health:2026-12-23",
    }
    first = sync(path, client, events=[event])
    assert first["events"] == [{"id": 1, "status": "created", "idempotency_key": "health:2026-12-23"}]
    second = sync(path, client, events=[{**event, "data": {"kg": 999}}])
    assert second["events"] == [{"id": 1, "status": "existing", "idempotency_key": "health:2026-12-23"}]

    phone = client_for(path, "phone", {"memory_write": ["inbox"]})
    with pytest.raises(AppError) as e:
        sync(
            path,
            phone,
            memories=[
                {"key": "ok", "text": "заметка", "area": "inbox", "type": "note"},
                {"key": "bad", "text": "нельзя", "area": "car-app", "type": "note"},
            ],
        )
    assert e.value.status == 403 and e.value.message.startswith("memories[1]")
    with db.open_db(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0] == 0

    monitor = client_for(path, "relmar-monitor", {"events_write": ["relmar"]})
    with pytest.raises(AppError) as e:
        sync(
            path,
            monitor,
            events=[
                {"project": "relmar", "type": "status", "data": {"ok": True}},
                {"project": "other", "type": "status", "data": {}},
            ],
        )
    assert e.value.status == 403 and e.value.message.startswith("events[1]")
    with db.open_db(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE project='relmar'").fetchone()[0] == 0

    with pytest.raises(AppError) as e:
        sync(path, client, memories=[{"text": "нет ключа", "area": "car-app", "type": "note"}])
    assert e.value.status == 422 and e.value.message.startswith("memories[0]")
    with pytest.raises(AppError) as e:
        sync(path, client, memories=[{"key": "k", "text": "x", "area": "car-app", "type": "note", "extra": 1}])
    assert e.value.status == 422 and "unknown field" in e.value.message


def test_sync_batch_limits(path):
    client = client_for(path, "sync-agent", ALL)
    with pytest.raises(AppError) as e:
        sync(path, client, memories=[{}] * 201)
    assert e.value.status == 422
    with pytest.raises(AppError) as e:
        sync(path, client, events=[{}] * 501)
    assert e.value.status == 422
    for bad in ("not a list", {"a": 1}):
        with pytest.raises(AppError) as e:
            sync(path, client, memories=bad)
        assert e.value.status == 422


def test_sync_http_and_mcp(live_server):
    base_url, db_path = live_server
    with db.open_db(db_path) as conn:
        token = auth.create_client(conn, "sync-agent", ALL)
    body = {
        "memories": [{"key": "health:goal", "text": "цель — 80 кг", "area": "health", "type": "fact"}],
        "events": [
            {
                "project": "health",
                "type": "weight",
                "data": {"kg": 80},
                "idempotency_key": "w:1",
            }
        ],
    }
    with httpx.Client(base_url=base_url, headers={"Authorization": f"Bearer {token}"}) as client:
        r = client.post("/v1/sync", json=body)
        assert r.status_code == 200
        assert r.json() == {
            "memories": [{"key": "health:goal", "id": 1, "status": "created"}],
            "events": [{"id": 1, "status": "created", "idempotency_key": "w:1"}],
        }
        r = client.post("/v1/sync", json=body)
        assert r.status_code == 200
        assert r.json()["memories"][0]["status"] == "unchanged"
        assert r.json()["events"][0]["status"] == "existing"

        r = client.get("/v1/memories", params={"area": "health", "compact": True})
        assert r.status_code == 200
        item = r.json()["items"][0]
        assert item["key"] == "health:goal" and "source" not in item and item["text"] == "цель — 80 кг"
        r = client.get("/v1/events", params={"project": "health", "compact": True})
        assert set(r.json()["items"][0]) == {"id", "project", "type", "occurred_at", "data"}

    is_err, result = mcp_call(base_url, token, "sync", body)
    assert is_err is False
    assert result == {
        "memories": [{"key": "health:goal", "id": 1, "status": "unchanged"}],
        "events": [{"id": 1, "status": "existing", "idempotency_key": "w:1"}],
    }

    is_err, found = mcp_call(
        base_url,
        token,
        "search_memory",
        {"area": "health", "updated_since": "2020-01-01T00:00:00Z", "compact": False},
    )
    assert is_err is False and found["items"][0]["key"] == "health:goal"
    assert "source" in found["items"][0] and "created_at" in found["items"][0]
