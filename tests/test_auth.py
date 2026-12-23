import pytest

from app import auth, db
from app.errors import AppError


@pytest.fixture
def conn(tmp_path):
    path = tmp_path / "t.db"
    db.init_db(path)
    with db.open_db(path) as c:
        yield c


def test_create_client_stores_only_hash(conn):
    token = auth.create_client(conn, "opencode", {"memory_read": ["*"]})
    assert token.startswith("mem_")
    row = conn.execute("SELECT key_hash FROM clients WHERE name='opencode'").fetchone()
    assert row["key_hash"] == auth.hash_token(token) and token != row["key_hash"]


def test_authenticate_and_allows(conn):
    token = auth.create_client(conn, "phone", {"memory_write": ["inbox"]})
    c = auth.authenticate(conn, f"Bearer {token}")
    assert c.name == "phone" and c.allows("memory_write", "inbox")
    assert not c.allows("memory_write", "relmar") and not c.allows("memory_read", "inbox")
    assert auth.authenticate(conn, f"bearer {token}").name == "phone"
    for bad in (None, "", "Bearer nope", token, "Bearer ", "Basic abc"):
        with pytest.raises(AppError) as e:
            auth.authenticate(conn, bad)
        assert e.value.status == 401
        assert e.value.code == "unauthorized"


def test_create_client_validation_and_revoke(conn):
    auth.create_client(conn, "opencode", {"memory_read": ["*"]})
    bad_cases = [
        ("opencode", {"memory_read": ["*"]}),  # дубликат имени
        ("Bad", {"memory_read": ["*"]}),
        ("*", {"memory_read": ["*"]}),
        ("phone", {"bogus": ["*"]}),
        ("phone", {"memory_write": []}),
        ("phone", {"memory_write": ["*", "inbox"]}),
        ("phone", {"memory_write": ["Bad Area"]}),
        ("phone", {"memory_write": "inbox"}),
    ]
    for name, scopes in bad_cases:
        with pytest.raises(AppError) as e:
            auth.create_client(conn, name, scopes)
        assert e.value.status == 422, (name, scopes)

    phone_token = auth.create_client(conn, "phone", {"memory_write": ["inbox"]})
    relmar_token = auth.create_client(
        conn, "relmar-monitor", {"events_write": ["relmar"]}
    )
    assert auth.hash_token(phone_token) != auth.hash_token(relmar_token)
    listed = {c["name"]: c for c in auth.list_clients(conn)}
    assert set(listed) == {"opencode", "phone", "relmar-monitor"}
    assert listed["phone"]["scopes"] == {"memory_write": ["inbox"]}
    assert set(listed["phone"]) == {"name", "scopes", "created_at"}

    assert auth.revoke_client(conn, "phone") is True
    assert auth.revoke_client(conn, "phone") is False
    with pytest.raises(AppError) as e:
        auth.authenticate(conn, f"Bearer {phone_token}")
    assert e.value.status == 401
    assert auth.authenticate(conn, f"Bearer {relmar_token}").name == "relmar-monitor"


def test_password_hash_and_fingerprint(monkeypatch):
    encoded = auth.hash_password("s3cret-owner")
    assert encoded.startswith("pbkdf2_sha256$600000$")
    assert auth.verify_password("s3cret-owner", encoded)
    assert not auth.verify_password("wrong", encoded)
    assert not auth.verify_password("x", "garbage")
    monkeypatch.delenv("MEMORY_OAUTH_PASSWORD_HASH", raising=False)
    assert auth.password_fingerprint() is None
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", encoded)
    fp = auth.password_fingerprint()
    assert fp and len(fp) == 16
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password("other"))
    assert auth.password_fingerprint() != fp


@pytest.mark.parametrize(
    "encoded",
    [
        "pbkdf2_sha256$0$c2FsdA$aGFzaA",
        "pbkdf2_sha256$-1$c2FsdA$aGFzaA",
        "pbkdf2_sha256$999999999999999999999999$c2FsdA$aGFzaA",
        "pbkdf2_sha256$600000$!!!$aGFzaA",
        "pbkdf2_sha256$600000$c2FsdA$!!!",
        "",
        "garbage",
    ],
)
def test_verify_password_rejects_broken_hashes(encoded):
    assert auth.verify_password("pw", encoded) is False


def test_verify_password_rejects_excessive_iterations_before_pbkdf2(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("pbkdf2 must not be called")

    monkeypatch.setattr(auth.hashlib, "pbkdf2_hmac", fail)
    encoded = "pbkdf2_sha256$1000000000$c2FsdA$aGFzaA"
    assert auth.verify_password("pw", encoded) is False


def test_static_key_survives_broken_oauth_env(conn, monkeypatch):
    token = auth.create_client(conn, "opencode", {"memory_read": ["*"]})
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", "garbage")
    assert auth.authenticate(conn, f"Bearer {token}").name == "opencode"


def test_create_oauth_client(conn):
    auth.create_oauth_client(conn, "chatgpt", {"memory_read": ["*"], "memory_write": ["*"]})
    row = conn.execute("SELECT key_hash, scopes FROM clients WHERE name='chatgpt'").fetchone()
    assert row["key_hash"].startswith("oauth-disabled:")
    with pytest.raises(AppError):
        auth.create_oauth_client(conn, "chatgpt", {"memory_read": ["*"]})
    with pytest.raises(AppError):
        auth.create_oauth_client(conn, "bad", {"root": ["*"]})


def test_authenticate_oauth_access_token(conn, monkeypatch):
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password("pw"))
    auth.create_oauth_client(conn, "chatgpt", {"memory_read": ["*"]})
    conn.execute(
        "INSERT INTO oauth_clients(client_id, client_name, name, redirect_uris, created_at) "
        "VALUES ('oc_t', 'chatgpt', 'ChatGPT', '[]', '2026-01-01T00:00:00.000000Z')"
    )
    fp = auth.password_fingerprint()
    conn.execute(
        "INSERT INTO oauth_tokens(token_hash, oauth_client_id, client_name, kind, password_fingerprint, expires_at, created_at) "
        "VALUES (?, 'oc_t', 'chatgpt', 'access', ?, '2999-01-01T00:00:00.000000Z', '2026-01-01T00:00:00.000000Z')",
        (auth.hash_token("mem_oa_test"), fp),
    )
    c = auth.authenticate(conn, "Bearer mem_oa_test")
    assert c.name == "chatgpt" and c.scopes == {"memory_read": ["*"]}
    # refresh-токен, чужая соль/пароль, истёкший токен и отсутствие env не проходят
    conn.execute("UPDATE oauth_tokens SET kind='refresh'")
    with pytest.raises(AppError) as e:
        auth.authenticate(conn, "Bearer mem_oa_test")
    assert e.value.status == 401
    conn.execute("UPDATE oauth_tokens SET kind='access', expires_at='2000-01-01T00:00:00.000000Z'")
    with pytest.raises(AppError):
        auth.authenticate(conn, "Bearer mem_oa_test")
    conn.execute("UPDATE oauth_tokens SET expires_at='2999-01-01T00:00:00.000000Z'")
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password("new"))
    with pytest.raises(AppError):
        auth.authenticate(conn, "Bearer mem_oa_test")
    monkeypatch.delenv("MEMORY_OAUTH_PASSWORD_HASH")
    with pytest.raises(AppError):
        auth.authenticate(conn, "Bearer mem_oa_test")
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password("pw"))
    auth.revoke_client(conn, "chatgpt")
    assert conn.execute("SELECT COUNT(*) FROM oauth_tokens").fetchone()[0] == 0
    with pytest.raises(AppError):
        auth.authenticate(conn, "Bearer mem_oa_test")
