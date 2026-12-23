from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import auth, db
from app.main import create_app


@pytest.fixture
def api(tmp_path):
    db_path = str(tmp_path / "t.db")
    app = create_app(db_path)
    with db.open_db(db_path) as conn:
        tokens = {
            "opencode": auth.create_client(
                conn,
                "opencode",
                {"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"]},
            ),
            "codex": auth.create_client(
                conn,
                "codex",
                {"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"], "events_write": ["*"]},
            ),
            "phone": auth.create_client(conn, "phone", {"memory_write": ["inbox"]}),
            "monitor": auth.create_client(conn, "relmar-monitor", {"events_write": ["relmar"]}),
            "reader": auth.create_client(conn, "reader", {"memory_read": ["relmar"], "events_read": ["relmar"]}),
        }
    headers = {name: {"Authorization": f"Bearer {token}"} for name, token in tokens.items()}
    with TestClient(app) as client:
        yield SimpleNamespace(client=client, db_path=db_path, tokens=tokens, headers=headers)


def error_code(resp):
    body = resp.json()
    assert set(body) == {"error"} and set(body["error"]) == {"code", "message"}
    return body["error"]["code"]


def test_auth_required_and_healthz(api):
    r = api.client.get("/healthz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}

    for headers in ({}, {"Authorization": "Bearer nope"}, {"Authorization": "Basic abc"}):
        r = api.client.get("/v1/memories", headers=headers)
        assert r.status_code == 401 and error_code(r) == "unauthorized"
    r = api.client.post(
        "/v1/memories", json={"text": "x", "area": "inbox", "type": "note"}, headers={"Authorization": "Bearer nope"}
    )
    assert r.status_code == 401 and error_code(r) == "unauthorized"


def test_memory_endpoints(api):
    c = api.client
    r = c.post(
        "/v1/memories",
        json={"text": "решение по релмару", "area": "relmar", "type": "decision"},
        headers=api.headers["opencode"],
    )
    assert r.status_code == 201
    memory = r.json()
    assert memory["source"] == "opencode" and memory["area"] == "relmar"
    assert set(memory) == {"id", "key", "text", "area", "type", "source", "created_at", "updated_at"}
    mid = memory["id"]

    r = c.get("/v1/memories", params={"q": "решение"}, headers=api.headers["codex"])
    assert r.status_code == 200
    body = r.json()
    assert [m["id"] for m in body["items"]] == [mid]
    assert body["limit"] == 20 and body["offset"] == 0

    r = c.get(
        "/v1/memories",
        params={"area": "relmar", "type": "decision", "limit": 5, "offset": 0},
        headers=api.headers["opencode"],
    )
    assert r.status_code == 200 and len(r.json()["items"]) == 1 and r.json()["limit"] == 5

    r = c.patch(f"/v1/memories/{mid}", json={"type": "fact"}, headers=api.headers["opencode"])
    assert r.status_code == 200 and r.json()["type"] == "fact"

    r = c.patch("/v1/memories/9999", json={"type": "fact"}, headers=api.headers["opencode"])
    assert r.status_code == 404 and error_code(r) == "not_found"

    r = c.patch(f"/v1/memories/{mid}", json={"text": "нельзя"}, headers=api.headers["phone"])
    assert r.status_code == 403 and error_code(r) == "forbidden"

    r = c.patch(f"/v1/memories/{mid}", json={}, headers=api.headers["opencode"])
    assert r.status_code == 422 and error_code(r) == "validation_error"

    r = c.patch(f"/v1/memories/{mid}", json={"text": None}, headers=api.headers["opencode"])
    assert r.status_code == 422 and error_code(r) == "validation_error"

    r = c.post(
        "/v1/memories",
        json={"text": "x", "area": "inbox", "type": "note", "extra": 1},
        headers=api.headers["opencode"],
    )
    assert r.status_code == 422 and error_code(r) == "validation_error"

    r = c.post(
        "/v1/memories",
        json={"text": "x", "area": "infra", "type": "idea"},
        headers=api.headers["opencode"],
    )
    assert r.status_code == 422 and error_code(r) == "validation_error"

    r = c.post(
        "/v1/memories",
        json={"text": "заметка с телефона", "area": "inbox", "type": "note"},
        headers=api.headers["phone"],
    )
    assert r.status_code == 201 and r.json()["source"] == "phone"
    r = c.get("/v1/memories", headers=api.headers["phone"])
    assert r.status_code == 403 and error_code(r) == "forbidden"

    r = c.get("/v1/memories", params={"limit": 101}, headers=api.headers["opencode"])
    assert r.status_code == 422 and error_code(r) == "validation_error"


def test_event_endpoints(api):
    c = api.client
    payload = {
        "project": "relmar",
        "type": "price_observed",
        "data": {"price": 100, "sku": "a-1"},
        "occurred_at": "2026-12-20T10:00:00+03:00",
        "idempotency_key": "price_observed:2026-12-20:sku-1",
    }
    r = c.post("/v1/events", json=payload, headers=api.headers["monitor"])
    assert r.status_code == 201
    event = r.json()
    assert event["data"] == {"price": 100, "sku": "a-1"} and isinstance(event["data"], dict)
    assert event["occurred_at"] == "2026-12-20T07:00:00.000000Z"
    assert event["source"] == "relmar-monitor"
    assert "idempotency_key" not in event
    assert set(event) == {"id", "project", "type", "occurred_at", "data", "source", "created_at"}

    r = c.post("/v1/events", json={**payload, "data": {"price": 999}}, headers=api.headers["monitor"])
    assert r.status_code == 200 and r.json()["id"] == event["id"] and r.json()["data"]["price"] == 100

    r = c.post(
        "/v1/events",
        json={"project": "other", "type": "status", "data": {"ok": True}},
        headers=api.headers["codex"],
    )
    assert r.status_code == 201

    r = c.get(
        "/v1/events",
        params={
            "project": "relmar",
            "type": "price_observed",
            "from": "2026-12-20T00:00:00Z",
            "to": "2026-12-21T00:00:00Z",
        },
        headers=api.headers["codex"],
    )
    assert r.status_code == 200
    body = r.json()
    assert [e["id"] for e in body["items"]] == [event["id"]]
    assert isinstance(body["items"][0]["data"], dict)
    assert body["limit"] == 100 and body["offset"] == 0

    r = c.get(
        "/v1/events",
        params={"project": "relmar", "from": "2026-12-21T00:00:00Z"},
        headers=api.headers["codex"],
    )
    assert r.status_code == 200 and r.json()["items"] == []

    r = c.get("/v1/events", params={"project": "relmar"}, headers=api.headers["reader"])
    assert r.status_code == 200 and len(r.json()["items"]) == 1
    r = c.get("/v1/events", params={"project": "other"}, headers=api.headers["reader"])
    assert r.status_code == 403 and error_code(r) == "forbidden"
    r = c.get("/v1/events", params={"project": "relmar"}, headers=api.headers["monitor"])
    assert r.status_code == 403 and error_code(r) == "forbidden"

    r = c.get("/v1/events", headers=api.headers["codex"])
    assert r.status_code == 422 and error_code(r) == "validation_error"

    r = c.get("/v1/events", params={"project": "relmar", "limit": 501}, headers=api.headers["codex"])
    assert r.status_code == 422 and error_code(r) == "validation_error"

    r = c.post(
        "/v1/events",
        json={"project": "relmar", "type": "status", "data": {}, "extra": 1},
        headers=api.headers["monitor"],
    )
    assert r.status_code == 422 and error_code(r) == "validation_error"

    big = {"project": "relmar", "type": "status", "data": {"blob": "x" * 1_100_000}}
    r = c.post("/v1/events", json=big, headers=api.headers["monitor"])
    assert r.status_code == 413 and error_code(r) == "payload_too_large"


def test_chunked_body_over_limit_returns_413(api):
    payload = b'{"text":"' + b"x" * 1_100_000 + b'","area":"inbox","type":"note"}'

    def chunks():
        for i in range(0, len(payload), 65536):
            yield payload[i : i + 65536]

    headers = {**api.headers["opencode"], "Content-Type": "application/json"}
    r = api.client.post("/v1/memories", content=chunks(), headers=headers)
    assert r.status_code == 413 and error_code(r) == "payload_too_large"

    small = b'{"text":"chunked ok","area":"inbox","type":"note"}'
    r = api.client.post("/v1/memories", content=iter([small]), headers=headers)
    assert r.status_code == 201 and r.json()["text"] == "chunked ok"


def test_edge_values_and_disabled_docs(api):
    c = api.client
    r = c.get("/v1/memories", params={"offset": 10**30}, headers=api.headers["opencode"])
    assert r.status_code == 422 and error_code(r) == "validation_error"
    r = c.patch("/v1/memories/999999999999999999999999", json={"type": "fact"}, headers=api.headers["opencode"])
    assert r.status_code == 404 and error_code(r) == "not_found"
    r = c.get("/v1/events", params={"project": "relmar", "from": "9999-12-31T23:59:59-05:00"}, headers=api.headers["codex"])
    assert r.status_code == 422 and error_code(r) == "validation_error"
    r = c.patch("/v1/memories/1", json={"text": "x", "area": None}, headers=api.headers["opencode"])
    assert r.status_code == 422 and error_code(r) == "validation_error"
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert c.get(path).status_code == 404
