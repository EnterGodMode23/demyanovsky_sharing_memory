import httpx
import pytest

from app import auth, db
from conftest import mcp_call, mcp_list_tools

AGENT = {"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"]}
MONITOR = {"events_write": ["relmar"]}


def make_token(db_path, name, scopes):
    with db.open_db(db_path) as conn:
        return auth.create_client(conn, name, scopes)


def test_mcp_lists_six_tools(live_server):
    base_url, db_path = live_server
    token = make_token(db_path, "opencode", AGENT)
    names = mcp_list_tools(base_url, token)
    assert sorted(names) == [
        "add_event",
        "get_events",
        "save_memory",
        "search_memory",
        "sync",
        "update_memory",
    ]


def test_mcp_save_in_one_session_search_in_another(live_server):
    base_url, db_path = live_server
    token = make_token(db_path, "opencode", AGENT)
    is_err, saved = mcp_call(
        base_url, token, "save_memory", {"text": "сервер памяти живёт на vpn-admin", "area": "infra", "type": "fact"}
    )
    assert is_err is False and saved["id"] == 1 and saved["source"] == "opencode"
    assert "text" not in saved and set(saved) == {"id", "area", "type", "source", "updated_at"}

    is_err, found = mcp_call(base_url, token, "search_memory", {"q": "сервер памяти"})
    assert is_err is False and [m["id"] for m in found["items"]] == [1]
    assert found["limit"] == 10 and found["offset"] == 0
    assert "source" not in found["items"][0]

    is_err, updated = mcp_call(base_url, token, "update_memory", {"id": 1, "type": "decision"})
    assert is_err is False and updated["type"] == "decision"
    is_err, found = mcp_call(base_url, token, "search_memory", {"q": "сервер", "type": "decision"})
    assert is_err is False and [m["id"] for m in found["items"]] == [1]


def test_mcp_auth_and_permissions(live_server):
    base_url, db_path = live_server
    phone = make_token(db_path, "phone", {"memory_write": ["inbox"]})
    is_err, payload = mcp_call(base_url, phone, "search_memory", {"q": "x"})
    assert is_err is True and "forbidden" in str(payload).lower()
    is_err, payload = mcp_call(base_url, phone, "save_memory", {"text": "x", "area": "relmar", "type": "fact"})
    assert is_err is True and "forbidden" in str(payload).lower()
    is_err, saved = mcp_call(base_url, phone, "save_memory", {"text": "заметка", "area": "inbox", "type": "note"})
    assert is_err is False and saved["source"] == "phone"

    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    r = httpx.post(base_url + "/mcp", json=body, headers=headers)
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized"
    r = httpx.post(base_url + "/mcp", json=body, headers={**headers, "Authorization": "Bearer nope"})
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized"
    with pytest.raises(Exception):
        mcp_call(base_url, "mem_wrong", "search_memory", {"q": "x"})


def test_mcp_events_idempotency_and_from_alias(live_server):
    base_url, db_path = live_server
    monitor = make_token(db_path, "relmar-monitor", MONITOR)
    agent = make_token(db_path, "codex", AGENT)
    args = {
        "project": "relmar",
        "type": "price_observed",
        "data": {"price": 100},
        "occurred_at": "2026-12-20T10:00:00Z",
        "idempotency_key": "k:1",
    }
    is_err, e1 = mcp_call(base_url, monitor, "add_event", args)
    assert is_err is False and e1["id"] == 1 and e1["created"] is True
    assert "data" not in e1 and set(e1) == {"id", "project", "type", "occurred_at", "source", "created"}
    is_err, e2 = mcp_call(base_url, monitor, "add_event", {**args, "data": {"price": 999}})
    assert is_err is False and e2["id"] == e1["id"] and e2["created"] is False
    is_err, e3 = mcp_call(
        base_url, monitor, "add_event", {**args, "occurred_at": "2026-12-21T10:00:00Z", "idempotency_key": None}
    )
    assert is_err is False and e3["id"] != e1["id"] and e3["created"] is True

    is_err, res = mcp_call(
        base_url,
        agent,
        "get_events",
        {"project": "relmar", "from": "2026-12-20T00:00:00Z", "to": "2026-12-21T00:00:00Z"},
    )
    assert is_err is False and [e["id"] for e in res["items"]] == [e1["id"]]
    assert res["limit"] == 20 and res["offset"] == 0
    assert res["items"][0]["data"] == {"price": 100}
    assert "source" not in res["items"][0]
    is_err, full = mcp_call(base_url, agent, "get_events", {"project": "relmar", "compact": False})
    assert is_err is False and "source" in full["items"][0] and "created_at" in full["items"][0]

    is_err, payload = mcp_call(base_url, monitor, "get_events", {"project": "relmar"})
    assert is_err is True and "forbidden" in str(payload).lower()
    is_err, payload = mcp_call(base_url, agent, "get_events", {"project": "relmar", "limit": 501})
    assert is_err is True and "validation_error" in str(payload).lower()


def test_mcp_accepts_public_host_header(live_server):
    base_url, db_path = live_server
    token = make_token(db_path, "opencode", AGENT)
    is_err, saved = mcp_call(
        base_url,
        token,
        "save_memory",
        {"text": "через публичный хост", "area": "infra", "type": "fact"},
        extra_headers={"Host": "memory.demyanovskiy.ru"},
    )
    assert is_err is False and saved["id"] == 1
