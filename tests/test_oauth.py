import base64
import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlsplit

import httpx

from app import auth, db
from app.cli import main as cli_main
from conftest import mcp_call, mcp_list_tools

PASSWORD = "owner-test-password"


def _configure(db_path, monkeypatch):
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password(PASSWORD))
    with db.open_db(db_path) as conn:
        auth.create_oauth_client(conn, "chatgpt", {"memory_read": ["*"], "memory_write": ["*"]})


def _register(base_url, **overrides):
    body = {
        "client_name": "ChatGPT",
        "redirect_uris": [
            "https://chatgpt.com/connector_platform_oauth_redirect",
            "https://chatgpt.com/connector/oauth/abc_DEF-123",
        ],
    }
    body.update(overrides)
    return httpx.post(base_url + "/oauth/register", json=body, timeout=10)


def test_oauth_metadata(live_server):
    base_url, _ = live_server
    prm = httpx.get(base_url + "/.well-known/oauth-protected-resource", timeout=10)
    assert prm.status_code == 200
    assert prm.json() == {
        "resource": base_url,
        "authorization_servers": [base_url],
        "scopes_supported": ["memory_read", "memory_write", "events_read", "events_write"],
    }
    meta = httpx.get(base_url + "/.well-known/oauth-authorization-server", timeout=10).json()
    assert meta["issuer"] == base_url
    assert meta["authorization_endpoint"] == base_url + "/oauth/authorize"
    assert meta["token_endpoint"] == base_url + "/oauth/token"
    assert meta["registration_endpoint"] == base_url + "/oauth/register"
    assert meta["code_challenge_methods_supported"] == ["S256"]
    assert meta["token_endpoint_auth_methods_supported"] == ["none"]
    assert meta["response_types_supported"] == ["code"]
    assert meta["grant_types_supported"] == ["authorization_code", "refresh_token"]


def test_dcr_allowlist_and_config(live_server, monkeypatch):
    base_url, db_path = live_server
    # без env/клиента chatgpt — 503
    r = _register(base_url)
    assert r.status_code == 503 and r.json()["error"] == "temporarily_unavailable"
    _configure(db_path, monkeypatch)
    r = _register(base_url)
    assert r.status_code == 201
    data = r.json()
    assert data["client_id"].startswith("oc_") and "client_secret" not in data
    assert data["token_endpoint_auth_method"] == "none"
    assert set(data["redirect_uris"]) == {
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://chatgpt.com/connector/oauth/abc_DEF-123",
    }
    bad = [
        ["http://chatgpt.com/connector_platform_oauth_redirect"],
        ["https://evil.com/connector_platform_oauth_redirect"],
        ["https://chatgpt.com:443/connector_platform_oauth_redirect"],
        ["https://chatgpt.com/connector/oauth/"],
        ["https://chatgpt.com/connector/oauth/a/b"],
        ["https://chatgpt.com/connector/oauth/a?x=1"],
        ["https://chatgpt.com/connector/oauth/a#frag"],
        ["https://user@chatgpt.com/connector/oauth/a"],
        ["https://chatgpt.com/connector/oauth/кириллица"],
        ["https://chatgpt.com/connector/other"],
        [],
    ]
    for uris in bad:
        r = _register(base_url, redirect_uris=uris)
        assert r.status_code == 400 and r.json()["error"] == "invalid_client_metadata", uris
    r = _register(base_url, token_endpoint_auth_method="client_secret_basic")
    assert r.status_code == 400 and r.json()["error"] == "invalid_client_metadata"
    r = httpx.post(
        base_url + "/oauth/register",
        content=b"not-json",
        headers={"content-type": "application/json"},
        timeout=10,
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_client_metadata"


def test_mcp_401_has_www_authenticate(live_server):
    base_url, _ = live_server
    r = httpx.get(base_url + "/mcp", timeout=10)
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized"
    assert r.headers["www-authenticate"] == (
        f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
    )


def _verifier():
    return secrets.token_urlsafe(64)


def _challenge(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _authorize_params(cid, verifier, **overrides):
    params = {
        "response_type": "code",
        "client_id": cid,
        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
        "code_challenge": _challenge(verifier),
        "code_challenge_method": "S256",
        "state": "st-123",
        "scope": "memory_read memory_write",
    }
    params.update(overrides)
    return params


def _login(base_url, params, password=PASSWORD):
    return httpx.post(
        base_url + "/oauth/authorize",
        data={**params, "password": password},
        follow_redirects=False,
        timeout=10,
    )


def _code_from(response):
    assert response.status_code == 302, response.text
    loc = urlsplit(response.headers["location"])
    q = parse_qs(loc.query)
    assert q["state"] == ["st-123"]
    return q["code"][0]


def _token(base_url, data):
    return httpx.post(base_url + "/oauth/token", data=data, timeout=10)


def test_authorize_form_wrong_password_and_validation(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    r = httpx.get(base_url + "/oauth/authorize", params=_authorize_params(cid, v), timeout=10)
    assert r.status_code == 200 and "<form" in r.text and 'type="password"' in r.text
    r = _login(base_url, _authorize_params(cid, v), password="wrong")
    assert r.status_code == 401 and "location" not in r.headers
    assert (
        httpx.get(
            base_url + "/oauth/authorize",
            params=_authorize_params(cid, v, code_challenge_method="plain"),
            timeout=10,
        ).status_code
        == 400
    )
    assert (
        httpx.get(
            base_url + "/oauth/authorize",
            params=_authorize_params(cid, v, redirect_uri="https://evil.com/x"),
            timeout=10,
        ).status_code
        == 400
    )
    assert (
        httpx.get(
            base_url + "/oauth/authorize",
            params=_authorize_params(cid, v, client_id="oc_unknown"),
            timeout=10,
        ).status_code
        == 400
    )
    assert (
        httpx.get(
            base_url + "/oauth/authorize",
            params=_authorize_params(cid, v, resource="https://evil.com"),
            timeout=10,
        ).status_code
        == 400
    )
    r = httpx.get(
        base_url + "/oauth/authorize",
        params=_authorize_params(cid, v, scope="root"),
        timeout=10,
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_scope"
    for uri in [
        "https://chatgpt.com/connector/oauth/a?x=1",
        "https://chatgpt.com/connector/oauth/a#frag",
        "https://user@chatgpt.com/connector/oauth/a",
        "https://chatgpt.com:443/connector_platform_oauth_redirect",
        "https://chatgpt.com/connector/oauth/a/b",
        "https://chatgpt.com/connector/oauth/кириллица",
    ]:
        r = httpx.get(
            base_url + "/oauth/authorize",
            params=_authorize_params(cid, v, redirect_uri=uri),
            timeout=10,
        )
        assert r.status_code == 400, uri
    for content_type, content in [
        ("application/json", b"{}"),
        ("application/x-www-form-urlencoded", b""),
    ]:
        r = httpx.post(
            base_url + "/oauth/authorize",
            content=content,
            headers={"content-type": content_type},
            follow_redirects=False,
            timeout=10,
        )
        assert r.status_code == 400 and r.json()["error"] == "invalid_request"
    # битый хеш пароля в env не даёт 500
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", "garbage")
    r = _login(base_url, _authorize_params(cid, v))
    assert r.status_code == 401
    monkeypatch.delenv("MEMORY_OAUTH_PASSWORD_HASH")
    assert (
        httpx.get(
            base_url + "/oauth/authorize",
            params=_authorize_params(cid, v),
            timeout=10,
        ).status_code
        == 503
    )


def test_code_flow_and_token_use(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    params = _authorize_params(cid, v, scope="memory_read memory_write events_read events_write")
    resp = _login(base_url, params)
    assert resp.headers["location"].startswith(
        "https://chatgpt.com/connector_platform_oauth_redirect?"
    )
    code = _code_from(resp)
    with db.open_db(db_path) as conn:
        row = conn.execute("SELECT code_hash FROM oauth_codes").fetchone()
        assert row["code_hash"] == auth.hash_token(code) and row["code_hash"] != code
    token_data = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": cid,
        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
        "code_verifier": v,
        "resource": base_url,
    }
    r = _token(base_url, token_data)
    assert r.status_code == 200, r.text
    tok = r.json()
    assert tok["token_type"] == "Bearer" and tok["expires_in"] == 3600
    assert tok["access_token"].startswith("mem_oa_") and tok["refresh_token"].startswith("mem_or_")
    assert tok["scope"] == "memory_read memory_write"
    assert "cache-control" in r.headers and "no-store" in r.headers["cache-control"]
    with db.open_db(db_path) as conn:
        hashes = {row["token_hash"] for row in conn.execute("SELECT token_hash FROM oauth_tokens")}
        assert hashes == {
            auth.hash_token(tok["access_token"]),
            auth.hash_token(tok["refresh_token"]),
        }
    # повтор кода
    r2 = _token(base_url, token_data)
    assert r2.status_code == 400 and r2.json()["error"] == "invalid_grant"
    # неверный verifier / redirect / resource / client
    for field, value in [
        ("code_verifier", _verifier()),
        ("redirect_uri", "https://chatgpt.com/connector/oauth/abc_DEF-123"),
        ("resource", base_url + "/mcp"),
        ("client_id", "oc_unknown"),
    ]:
        fresh = _code_from(_login(base_url, params))
        bad = {**token_data, "code": fresh, field: value}
        r = _token(base_url, bad)
        assert r.status_code == 400 and r.json()["error"] == "invalid_grant", field
    # access-токен работает в /v1, source = chatgpt
    headers = {"Authorization": f"Bearer {tok['access_token']}"}
    r = httpx.post(
        base_url + "/v1/memories",
        headers=headers,
        json={"text": "из ChatGPT", "area": "inbox", "type": "note"},
        timeout=10,
    )
    assert r.status_code == 201 and r.json()["source"] == "chatgpt"
    # истёкший/неизвестный/битый код и мусорное тело
    r = httpx.post(
        base_url + "/oauth/token",
        content=b"grant_type=bogus",
        headers={"content-type": "text/plain"},
        timeout=10,
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_request"
    fresh = _code_from(_login(base_url, params))
    with db.open_db(db_path) as conn:
        conn.execute("UPDATE oauth_codes SET expires_at='2000-01-01T00:00:00.000000Z'")
    r = _token(base_url, {**token_data, "code": fresh})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"


def test_refresh_rotation_and_expiry(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    code = _code_from(_login(base_url, _authorize_params(cid, v)))
    tok = _token(
        base_url,
        {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": cid,
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
            "code_verifier": v,
        },
    ).json()
    r = _token(
        base_url,
        {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid},
    )
    assert r.status_code == 200
    new = r.json()
    assert new["refresh_token"] != tok["refresh_token"]
    r = _token(
        base_url,
        {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid},
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = httpx.get(
        base_url + "/v1/memories",
        headers={"Authorization": f"Bearer {new['access_token']}"},
        timeout=10,
    )
    assert r.status_code == 200
    with db.open_db(db_path) as conn:
        conn.execute(
            "UPDATE oauth_tokens SET expires_at='2000-01-01T00:00:00.000000Z' WHERE kind='refresh'"
        )
    r = _token(
        base_url,
        {"grant_type": "refresh_token", "refresh_token": new["refresh_token"], "client_id": cid},
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = httpx.get(
        base_url + "/v1/memories",
        headers={"Authorization": f"Bearer {new['access_token']}"},
        timeout=10,
    )
    assert r.status_code == 200  # access ещё жив


def test_password_change_invalidates_tokens_and_codes(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    params = _authorize_params(cid, v)
    code = _code_from(_login(base_url, params))
    tok = _token(
        base_url,
        {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": cid,
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
            "code_verifier": v,
        },
    ).json()
    code2 = _code_from(_login(base_url, params))
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password("rotated"))
    r = _token(
        base_url,
        {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid},
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = _token(
        base_url,
        {
            "grant_type": "authorization_code",
            "code": code2,
            "client_id": cid,
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
            "code_verifier": v,
        },
    )
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = httpx.get(
        base_url + "/v1/memories",
        headers={"Authorization": f"Bearer {tok['access_token']}"},
        timeout=10,
    )
    assert r.status_code == 401


def test_code_and_refresh_single_use_under_concurrency(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    params = _authorize_params(cid, v)
    code = _code_from(_login(base_url, params))
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "client_id": cid,
        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
        "code_verifier": v,
    }
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: _token(base_url, data), range(2)))
    assert sorted(r.status_code for r in responses) == [200, 400]
    assert next(r for r in responses if r.status_code == 400).json()["error"] == "invalid_grant"
    # отдельный валидный flow для refresh-гонки
    v2 = _verifier()
    tok = _token(
        base_url,
        {
            "grant_type": "authorization_code",
            "code": _code_from(_login(base_url, _authorize_params(cid, v2))),
            "client_id": cid,
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
            "code_verifier": v2,
        },
    ).json()
    refresh = {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid}
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(lambda _: _token(base_url, refresh), range(2)))
    assert sorted(r.status_code for r in responses) == [200, 400]
    assert next(r for r in responses if r.status_code == 400).json()["error"] == "invalid_grant"


def _issue_access(base_url, cid):
    v = _verifier()
    code = _code_from(_login(base_url, _authorize_params(cid, v)))
    r = _token(
        base_url,
        {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": cid,
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
            "code_verifier": v,
        },
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_oauth_token_works_with_mcp_and_scope(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    tok = _issue_access(base_url, cid)
    assert sorted(mcp_list_tools(base_url, tok["access_token"])) == sorted(
        ["add_event", "get_events", "save_memory", "search_memory", "sync", "update_memory"]
    )
    is_err, saved = mcp_call(
        base_url,
        tok["access_token"],
        "save_memory",
        {"text": "через ChatGPT MCP", "area": "inbox", "type": "note"},
    )
    assert not is_err and saved["source"] == "chatgpt"
    # урезанные права: только чтение (revoke каскадно удаляет старую регистрацию)
    with db.open_db(db_path) as conn:
        auth.revoke_client(conn, "chatgpt")
        auth.create_oauth_client(conn, "chatgpt", {"memory_read": ["*"]})
    cid2 = _register(base_url).json()["client_id"]
    tok2 = _issue_access(base_url, cid2)
    r = httpx.post(
        base_url + "/v1/memories",
        headers={"Authorization": f"Bearer {tok2['access_token']}"},
        json={"text": "нельзя", "area": "inbox", "type": "note"},
        timeout=10,
    )
    assert r.status_code == 403
    is_err, _ = mcp_call(
        base_url,
        tok2["access_token"],
        "save_memory",
        {"text": "нельзя", "area": "inbox", "type": "note"},
    )
    assert is_err


def test_dcr_limits_redirect_uris_and_client_count(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    many_uris = [f"https://chatgpt.com/connector/oauth/id{i}" for i in range(6)]
    r = _register(base_url, redirect_uris=many_uris)
    assert r.status_code == 400 and r.json()["error"] == "invalid_client_metadata"
    r = _register(base_url, redirect_uris=many_uris[:5])
    assert r.status_code == 201
    created_ids = []
    for _ in range(20):
        r = _register(base_url)
        assert r.status_code == 201
        created_ids.append(r.json()["client_id"])
    with db.open_db(db_path) as conn:
        rows = [row["client_id"] for row in conn.execute("SELECT client_id FROM oauth_clients")]
        assert len(rows) == 20
        assert created_ids[-1] in rows


def test_expired_and_used_oauth_rows_are_cleaned(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    tok = _issue_access(base_url, cid)
    old_access_hash = auth.hash_token(tok["access_token"])
    with db.open_db(db_path) as conn:
        conn.execute(
            "UPDATE oauth_tokens SET expires_at='2000-01-01T00:00:00.000000Z' WHERE token_hash=?",
            (old_access_hash,),
        )
    tok2 = _issue_access(base_url, cid)
    with db.open_db(db_path) as conn:
        assert (
            conn.execute(
                "SELECT 1 FROM oauth_tokens WHERE token_hash=?", (old_access_hash,)
            ).fetchone()
            is None
        )
        assert (
            conn.execute(
                "SELECT 1 FROM oauth_tokens WHERE token_hash=?",
                (auth.hash_token(tok2["access_token"]),),
            ).fetchone()
            is not None
        )
        assert conn.execute("SELECT COUNT(*) FROM oauth_codes WHERE used_at IS NOT NULL").fetchone()[0] == 0


def test_authorize_login_rate_limit(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    params = _authorize_params(cid, v)
    for _ in range(5):
        assert _login(base_url, params, password="wrong").status_code == 401
    r = _login(base_url, params, password="wrong")
    assert r.status_code == 429 and "location" not in r.headers
    assert "retry-after" in r.headers
    r = _login(base_url, params)
    assert r.status_code == 429 and "location" not in r.headers


def test_revoke_during_authorize_does_not_500(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    original = auth.verify_password

    def revoke_then_verify(password, encoded):
        with db.open_db(db_path) as conn:
            auth.revoke_client(conn, "chatgpt")
        return original(password, encoded)

    monkeypatch.setattr(auth, "verify_password", revoke_then_verify)
    r = _login(base_url, _authorize_params(cid, v))
    assert r.status_code == 503 and r.json()["error"] == "temporarily_unavailable"
    with db.open_db(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM oauth_codes").fetchone()[0] == 0


def test_oauth_token_expiry_and_revoke(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    tok = _issue_access(base_url, cid)
    with db.open_db(db_path) as conn:
        conn.execute(
            "UPDATE oauth_tokens SET expires_at='2000-01-01T00:00:00.000000Z' WHERE kind='access'"
        )
    r = httpx.get(
        base_url + "/mcp",
        headers={"Authorization": f"Bearer {tok['access_token']}"},
        timeout=10,
    )
    assert r.status_code == 401
    assert "resource_metadata" in r.headers["www-authenticate"]
    tok = _issue_access(base_url, cid)
    monkeypatch.setenv("MEMORY_DB", db_path)
    assert cli_main(["revoke-key", "--name", "chatgpt"]) == 0
    with db.open_db(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM oauth_tokens").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM oauth_codes").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0] == 0
    r = httpx.get(
        base_url + "/v1/memories",
        headers={"Authorization": f"Bearer {tok['access_token']}"},
        timeout=10,
    )
    assert r.status_code == 401
    r = _token(
        base_url,
        {
            "grant_type": "refresh_token",
            "refresh_token": tok["refresh_token"],
            "client_id": "oc_gone",
        },
    )
    assert r.status_code == 503 and r.json()["error"] == "temporarily_unavailable"
    # статический ключ продолжает работать независимо от OAuth
    with db.open_db(db_path) as conn:
        token = auth.create_client(conn, "opencode", {"memory_read": ["*"], "memory_write": ["*"]})
    r = httpx.get(
        base_url + "/v1/memories",
        headers={"Authorization": f"Bearer {token}"},
        timeout=10,
    )
    assert r.status_code == 200
