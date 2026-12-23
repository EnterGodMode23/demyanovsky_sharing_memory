import threading

import pytest

from app import auth, db, service
from app.errors import AppError

ALL = {"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"]}
MONITOR = {"events_write": ["relmar"]}
AGENT = {"events_read": ["*"]}


@pytest.fixture
def path(tmp_path):
    p = tmp_path / "t.db"
    db.init_db(p)
    return p


def client_for(path, name, scopes):
    with db.open_db(path) as conn:
        token = auth.create_client(conn, name, scopes)
        return auth.authenticate(conn, f"Bearer {token}")


def add(path, client, **kw):
    with db.open_db(path) as conn:
        return service.add_event(conn, client, **kw)


def get(path, client, **kw):
    with db.open_db(path) as conn:
        return service.get_events(conn, client, **kw)


def test_add_event_defaults_and_validation(path):
    monitor = client_for(path, "relmar-monitor", MONITOR)
    before = service.now_utc()
    ev, created = add(path, monitor, project="relmar", type="price_observed", data={"sku": "a", "price": 100})
    after = service.now_utc()
    assert created is True
    assert set(ev) == {"id", "project", "type", "occurred_at", "data", "source", "created_at"}
    assert ev["source"] == "relmar-monitor" and ev["data"] == {"sku": "a", "price": 100}
    assert before <= ev["occurred_at"] <= after and before <= ev["created_at"] <= after

    ev2, _ = add(
        path, monitor, project="relmar", type="price_observed", data={}, occurred_at="2026-12-21T12:00:00+03:00"
    )
    assert ev2["occurred_at"] == "2026-12-21T09:00:00.000000Z"

    bad_calls = [
        {"project": "relmar", "type": "price_observed", "data": {}, "occurred_at": "2026-12-21T12:00:00"},
        {"project": "relmar", "type": "price_observed", "data": []},
        {"project": "relmar", "type": "price_observed", "data": "x"},
        {"project": "relmar", "type": "price_observed", "data": {"blob": "x" * 70000}},
        {"project": "relmar", "type": "price_observed", "data": {"t": "я" * 33000}},
        {"project": "Bad", "type": "price_observed", "data": {}},
        {"project": "relmar", "type": "price observed", "data": {}},
    ]
    for kw in bad_calls:
        with pytest.raises(AppError) as e:
            add(path, monitor, **kw)
        assert e.value.status == 422, kw

    opencode = client_for(path, "opencode", ALL)
    with pytest.raises(AppError) as e:
        add(path, opencode, project="relmar", type="price_observed", data={})
    assert e.value.status == 403


def test_get_events_range_order_and_scope(path):
    monitor = client_for(path, "relmar-monitor", MONITOR)
    t1 = "2026-12-14T00:00:00.000000Z"
    t2 = "2026-12-16T12:00:00.000000Z"
    t3 = "2026-12-21T00:00:00.000000Z"
    add(path, monitor, project="relmar", type="status", data={"n": 2}, occurred_at=t2)
    add(path, monitor, project="relmar", type="price_observed", data={"n": 1}, occurred_at=t1)
    add(path, monitor, project="relmar", type="price_observed", data={"n": 3}, occurred_at=t3)
    add(path, monitor, project="relmar", type="price_observed", data={"n": 2}, occurred_at=t2)

    agent = client_for(path, "codex", AGENT)
    res = get(path, agent, project="relmar", from_=t1, to=t3)
    assert [e["occurred_at"] for e in res["items"]] == [t1, t2, t2]
    assert [e["id"] for e in res["items"]] == [2, 1, 4]
    assert res["items"][0]["data"] == {"n": 1}
    assert res["limit"] == 100 and res["offset"] == 0

    res = get(path, agent, project="relmar", type="price_observed")
    assert [e["id"] for e in res["items"]] == [2, 4, 3]
    res = get(path, agent, project="relmar", type="price_observed", from_=t1, to=t3)
    assert [e["id"] for e in res["items"]] == [2, 4]

    page = get(path, agent, project="relmar", limit=1, offset=1)
    assert [e["id"] for e in page["items"]] == [1] and page["limit"] == 1 and page["offset"] == 1

    compact = get(path, agent, project="relmar", compact=True)
    assert set(compact["items"][0]) == {"id", "project", "type", "occurred_at", "data"}

    for bad in ({"limit": 0}, {"limit": 501}, {"offset": -1}):
        with pytest.raises(AppError) as e:
            get(path, agent, project="relmar", **bad)
        assert e.value.status == 422

    for bad in ({"project": None}, {"project": ""}, {"project": "Bad"}):
        with pytest.raises(AppError) as e:
            get(path, agent, **bad)
        assert e.value.status == 422

    with pytest.raises(AppError) as e:
        get(path, agent, project="relmar", from_="2026-12-14T00:00:00")
    assert e.value.status == 422
    with pytest.raises(AppError) as e:
        get(path, agent, project="relmar", type="bad type")
    assert e.value.status == 422

    other_reader = client_for(path, "other-reader", {"events_read": ["other"]})
    with pytest.raises(AppError) as e:
        get(path, other_reader, project="relmar")
    assert e.value.status == 403
    memonly = client_for(path, "memonly", {"memory_read": ["*"]})
    with pytest.raises(AppError) as e:
        get(path, memonly, project="relmar")
    assert e.value.status == 403


def test_add_event_idempotency(path):
    monitor = client_for(path, "relmar-monitor", MONITOR)
    other = client_for(path, "other-monitor", {"events_write": ["other"]})
    key = "price_observed:2026-12-21:sku-1"
    ev, created = add(path, monitor, project="relmar", type="price_observed", data={"price": 100}, idempotency_key=key)
    assert created is True

    dup, created = add(
        path, monitor, project="relmar", type="price_observed", data={"price": 999}, idempotency_key=key
    )
    assert created is False and dup["id"] == ev["id"] and dup["data"] == {"price": 100}
    with db.open_db(path) as conn:
        count = conn.execute("SELECT COUNT(*) FROM events WHERE project='relmar'").fetchone()[0]
    assert count == 1

    ev_other, created = add(
        path, other, project="other", type="price_observed", data={"price": 1}, idempotency_key=key
    )
    assert created is True and ev_other["id"] != ev["id"]

    a, _ = add(path, monitor, project="relmar", type="status", data={"s": "ok"})
    b, _ = add(path, monitor, project="relmar", type="status", data={"s": "ok"})
    assert a["id"] != b["id"]
    with db.open_db(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM events WHERE project='relmar'").fetchone()[0] == 3

    for bad_key in ("bad key!", "k" * 129, ""):
        with pytest.raises(AppError) as e:
            add(path, monitor, project="relmar", type="status", data={}, idempotency_key=bad_key)
        assert e.value.status == 422
    ok, created = add(path, monitor, project="relmar", type="status", data={}, idempotency_key="k" * 128)
    assert created is True and ok["id"] > 0


def test_add_event_concurrent_same_key(path):
    monitor = client_for(path, "relmar-monitor", MONITOR)
    for attempt in range(10):
        key = f"race:{attempt}"
        barrier = threading.Barrier(2)
        results = []

        def worker():
            barrier.wait()
            with db.open_db(path) as conn:
                results.append(
                    service.add_event(
                        conn, monitor, project="relmar", type="price_observed", data={"n": attempt}, idempotency_key=key
                    )
                )

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert len(results) == 2
        assert len({ev["id"] for ev, _ in results}) == 1
        assert sorted(created for _, created in results) == [False, True]
