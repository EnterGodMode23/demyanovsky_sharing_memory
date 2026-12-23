import pytest

from app import auth, db, service
from app.errors import AppError

ALL = {"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"]}
PHONE = {"memory_write": ["inbox"]}
PHONE_RELMAR = {"memory_read": ["relmar"], "memory_write": ["inbox", "relmar"]}


@pytest.fixture
def path(tmp_path):
    p = tmp_path / "t.db"
    db.init_db(p)
    return p


def client_for(path, name, scopes):
    with db.open_db(path) as conn:
        token = auth.create_client(conn, name, scopes)
        return auth.authenticate(conn, f"Bearer {token}")


def save(path, client, text, area, type_, source=None):
    with db.open_db(path) as conn:
        return service.save_memory(conn, client, text=text, area=area, type=type_, source=source)


def search(path, client, **kw):
    with db.open_db(path) as conn:
        return service.search_memory(conn, client, **kw)


def ids(result):
    return [item["id"] for item in result["items"]]


def test_save_memory_defaults_and_permissions(path):
    opencode = client_for(path, "opencode", ALL)
    m = save(path, opencode, "сервер памяти живёт на vpn-admin", "infra", "fact")
    assert set(m) == {"id", "key", "text", "area", "type", "source", "created_at", "updated_at"}
    assert m["id"] == 1 and m["source"] == "opencode" and m["key"] is None
    assert m["created_at"] == m["updated_at"]
    assert m["created_at"].endswith("Z")

    m2 = save(path, opencode, "решение", "relmar", "decision", source="codex-chat")
    assert m2["source"] == "codex-chat"

    phone = client_for(path, "phone", PHONE)
    with pytest.raises(AppError) as e:
        save(path, phone, "нельзя", "infra", "fact")
    assert e.value.status == 403 and e.value.code == "forbidden"

    for text, area, type_, source in [
        ("   ", "infra", "fact", None),
        ("ок", "infra", "idea", None),
        ("ок", "Bad Area", "fact", None),
        ("x" * 65537, "infra", "fact", None),
        ("ок", "infra", "fact", "s" * 129),
        ("", "infra", "fact", None),
    ]:
        with pytest.raises(AppError) as e:
            save(path, opencode, text, area, type_, source)
        assert e.value.status == 422, (text[:10], area, type_)


def test_search_fts_cyrillic_case_and_substring(path):
    opencode = client_for(path, "opencode", ALL)
    save(path, opencode, "сервер памяти живёт на vpn-admin", "infra", "fact")
    save(path, opencode, "решение: проверяем цены ежедневно", "relmar", "decision")
    save(path, opencode, "заметка про 50% скидку", "personal", "note")

    assert ids(search(path, opencode, q="сервер")) == [1]
    assert ids(search(path, opencode, q="СЕРВЕР")) == [1]
    assert ids(search(path, opencode, q="сервера")) == []
    assert ids(search(path, opencode, q="пам")) == [1]
    assert ids(search(path, opencode, q="па")) == [1]
    assert ids(search(path, opencode, q="50%")) == [3]
    assert ids(search(path, opencode, q="%")) == [3]
    assert ids(search(path, opencode, q='"сервер" OR *')) == []
    assert ids(search(path, opencode, q="AND NEAR(")) == []
    assert ids(search(path, opencode, q="сервер", type="decision")) == []


def test_search_filters_scope_and_pagination(path):
    opencode = client_for(path, "opencode", ALL)
    a = save(path, opencode, "заметка один", "relmar", "note")
    b = save(path, opencode, "факт два", "infra", "fact")
    c = save(path, opencode, "факт три", "personal", "fact")

    assert ids(search(path, opencode, area="relmar")) == [a["id"]]
    assert ids(search(path, opencode, type="fact")) == [c["id"], b["id"]]
    assert ids(search(path, opencode)) == [c["id"], b["id"], a["id"]]

    page = search(path, opencode, limit=1, offset=1)
    assert ids(page) == [b["id"]] and page["limit"] == 1 and page["offset"] == 1
    for bad in ({"limit": 0}, {"limit": 101}, {"offset": -1}):
        with pytest.raises(AppError) as e:
            search(path, opencode, **bad)
        assert e.value.status == 422

    with db.open_db(path) as conn:
        service.update_memory(conn, opencode, a["id"], text="заметка один, обновлено")
    assert ids(search(path, opencode))[0] == a["id"]

    relmar_reader = client_for(path, "reader", {"memory_read": ["relmar"]})
    assert ids(search(path, relmar_reader)) == [a["id"]]
    assert ids(search(path, relmar_reader, q="заметка")) == [a["id"]]
    with pytest.raises(AppError) as e:
        search(path, relmar_reader, area="infra")
    assert e.value.status == 403

    phone = client_for(path, "phone", PHONE)
    for kw in ({}, {"area": "inbox"}):
        with pytest.raises(AppError) as e:
            search(path, phone, **kw)
        assert e.value.status == 403


def test_search_updated_since_and_compact(path):
    opencode = client_for(path, "opencode", ALL)
    m1 = save(path, opencode, "первая", "infra", "fact")
    m2 = save(path, opencode, "вторая", "infra", "fact")
    long_text = "a" * 600 + " сервер памяти " + "b" * 300
    m3 = save(path, opencode, long_text, "infra", "fact")
    with db.open_db(path) as conn:
        conn.execute("UPDATE memories SET updated_at='2026-01-01T00:00:00.000000Z' WHERE id=?", (m1["id"],))
        conn.execute("UPDATE memories SET updated_at='2026-01-02T00:00:00.000000Z' WHERE id=?", (m2["id"],))
        conn.execute("UPDATE memories SET updated_at='2026-01-03T00:00:00.000000Z' WHERE id=?", (m3["id"],))

    boundary = "2026-01-01T00:00:00.000000Z"
    res = search(path, opencode, updated_since=boundary)
    assert ids(res) == [m2["id"], m3["id"]]
    assert ids(search(path, opencode, updated_since="2026-01-02T00:00:00.000000Z")) == [m3["id"]]
    assert ids(search(path, opencode, updated_since="2026-01-03T00:00:00.000000Z")) == []
    assert ids(search(path, opencode, q="вторая", updated_since=boundary)) == [m2["id"]]
    with pytest.raises(AppError) as e:
        search(path, opencode, updated_since="2026-01-01T00:00:00")
    assert e.value.status == 422

    compact = search(path, opencode, q="сервер памяти", compact=True)
    item = compact["items"][0]
    assert set(item) == {"id", "area", "type", "text", "updated_at", "truncated"}
    assert item["id"] == m3["id"] and item["truncated"] is True
    assert "сервер памяти" in item["text"] and len(item["text"]) <= 402
    short = search(path, opencode, area="infra", q="первая", compact=True)["items"][0]
    assert short["text"] == "первая" and "truncated" not in short and "source" not in short
    assert len(search(path, opencode, area="infra", compact=False)["items"]) == 3


def test_update_memory_changes_fields_and_fts(path):
    opencode = client_for(path, "opencode", ALL)
    phone = client_for(path, "phone", PHONE)
    mover = client_for(path, "mover", {"memory_write": ["inbox", "relmar"]})

    m = save(path, phone, "идея для relmar: добавить отчёт", "inbox", "note")
    with db.open_db(path) as conn:
        conn.execute(
            "UPDATE memories SET updated_at='2020-01-01T00:00:00.000000Z' WHERE id=?", (m["id"],)
        )

    with db.open_db(path) as conn:
        updated = service.update_memory(conn, phone, m["id"], text="идея: отчёт по ценам")
    assert updated["text"] == "идея: отчёт по ценам"
    assert updated["created_at"] == m["created_at"] and updated["source"] == "phone"
    assert updated["updated_at"] > "2020-01-01T00:00:00.000000Z"
    assert ids(search(path, opencode, q="добавить")) == []
    assert ids(search(path, opencode, q="отчёт по ценам")) == [m["id"]]

    with pytest.raises(AppError) as e:
        with db.open_db(path) as conn:
            service.update_memory(conn, phone, m["id"], area="relmar")
    assert e.value.status == 403
    with db.open_db(path) as conn:
        row = dict(conn.execute("SELECT * FROM memories WHERE id=?", (m["id"],)).fetchone())
    assert row["area"] == "inbox" and row["type"] == "note"

    with db.open_db(path) as conn:
        moved = service.update_memory(conn, mover, m["id"], area="relmar", type="decision")
    assert moved["area"] == "relmar" and moved["type"] == "decision"
    assert ids(search(path, opencode, q="отчёт по ценам", area="relmar")) == [m["id"]]

    with pytest.raises(AppError) as e:
        with db.open_db(path) as conn:
            service.update_memory(conn, opencode, 9999, text="нет такой")
    assert e.value.status == 404

    for kw in ({}, {"text": None}, {"area": None}, {"text": "   "}, {"type": "idea"}, {"area": "Bad"}):
        with pytest.raises(AppError) as e:
            with db.open_db(path) as conn:
                service.update_memory(conn, opencode, m["id"], **kw)
        assert e.value.status == 422, kw

    monitor = client_for(path, "relmar-monitor", {"events_write": ["relmar"]})
    with pytest.raises(AppError) as e:
        with db.open_db(path) as conn:
            service.update_memory(conn, monitor, m["id"], text="нельзя")
    assert e.value.status == 403
