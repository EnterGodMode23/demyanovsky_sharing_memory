import httpx

from app import auth, db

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
