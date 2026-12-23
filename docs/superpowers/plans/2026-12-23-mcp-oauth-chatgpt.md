# MCP OAuth для ChatGPT Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Добавить в сервис личной памяти встроенный OAuth 2.1 для ChatGPT, сохранив статические Bearer-ключи для OpenCode, Codex и остальных клиентов.

**Architecture:** Тот же FastAPI/SQLite-процесс получает OAuth discovery, DCR, HTML-вход владельца по паролю, выдачу opaque access/refresh-токенов с PKCE и новую схему БД v3. OAuth-токены ссылаются на обычного клиента `clients.name = 'chatgpt'`; `auth.authenticate()` проверяет сначала статические ключи, затем OAuth access-токены, поэтому `/v1/*`, `/mcp` и проверка `scopes` работают без изменений.

**Tech Stack:** Python 3.12, FastAPI, существующий `mcp` SDK, SQLite, stdlib (`hashlib`, `hmac`, `secrets`, `urllib.parse`, `html`, `base64`), pytest + httpx, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-23-mcp-oauth-chatgpt-design.md`

## Global Constraints

- Python 3.12; новых runtime-зависимостей нет: только `fastapi`, `uvicorn`, `mcp`; dev: `pytest`, `httpx`.
- Схема БД: `SCHEMA_VERSION = 3`; существующие таблицы не перестраиваются; миграции v1→v3 и v2→v3.
- Статические ключи (`mem_...`), их формат, `cli create-key/list-keys/revoke-key`, `/v1/*` и MCP-инструменты не ломаются.
- `MEMORY_PUBLIC_URL` по умолчанию `https://memory.demyanovskiy.ru`; `MEMORY_OAUTH_PASSWORD_HASH` — строка `pbkdf2_sha256$600000$<salt_b64>$<hash_b64>`.
- OAuth-клиент памяти — ровно `chatgpt`; права всегда берутся из `clients.scopes`, OAuth `scope` их не расширяет.
- Разрешённые redirect URI: `https://chatgpt.com/connector_platform_oauth_redirect` и `https://chatgpt.com/connector/oauth/[A-Za-z0-9_-]{1,128}`.
- Токены/коды: access — 1 час, refresh — 30 дней скользяще с ротацией, код — 5 минут одноразово; в БД только SHA-256.
- Пароль/токены/коды/хеши не попадают в репозиторий, логи, stdout CLI и чат.
- Время в БД — UTC-строка `YYYY-MM-DDTHH:MM:SS.ffffffZ`; OAuth-ошибки — `{"error": "...", "error_description": "..."}`, заголовок `Cache-Control: no-store` на authorize/token.

## Review Focus

- Некорректное тело `/oauth/token` или `/oauth/authorize` (не form-urlencoded, пустое, мусор в JSON DCR) возвращает 400 `invalid_request`/`invalid_client_metadata`, а не 500 — тесты в Task 3 и Task 4.
- Битая строка `MEMORY_OAUTH_PASSWORD_HASH` или её отсутствие: вход не падает 500, а даёт 401/503; статические ключи продолжают работать — тесты в Task 2 и Task 4.
- Одновременный повтор кода или refresh-токена: успешен ровно один запрос, второй получает 400 `invalid_grant` — тест в Task 4.
- Redirect URI с `?`, `#`, `@`, портом, лишним сегментом, юникодом или чужим хостом отклоняется DCR и authorize — тесты в Task 3 и Task 4.
- Отзыв `chatgpt` во время существующей сессии или смена пароля: старый access/refresh перестаёт работать без 500, каскад не оставляет осиротевших строк — тесты в Task 2, Task 4 и Task 5.

---

### Task 1: Схема БД v3 и миграции

**Files:**
- Modify: `app/db.py`
- Test: `tests/test_db.py`

**Interfaces:**
- Produces: `db.SCHEMA_VERSION == 3`; таблицы `oauth_clients`, `oauth_codes`, `oauth_tokens`; `init_db` обновляет v1/v2 до v3.
- Consumes: существующие `open_db`, `init_db`.

- [ ] **Step 1: Обновить тесты БД (падающие)**

В `tests/test_db.py`:
- в `test_init_db_creates_schema_and_version` ожидать `user_version == 3` и таблицы `oauth_clients`, `oauth_codes`, `oauth_tokens` в `tables`;
- в тесте миграции v1 ожидать `user_version == 3` и наличие новых таблиц (переименовать в `test_init_db_migrates_v1_to_v3`);
- добавить:

```python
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
        assert conn.execute("SELECT name FROM clients").fetchall() == [("opencode",)]
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"oauth_clients", "oauth_codes", "oauth_tokens"} <= tables
        # FK-каскад: удаление clients удаляет OAuth-строки
        conn.execute(
            "INSERT INTO oauth_clients(client_id, client_name, name, redirect_uris, created_at) "
            "VALUES ('oc_t', 'opencode', 't', '[]', '2026-01-01T00:00:00.000000Z')"
        )
        conn.execute("DELETE FROM clients WHERE name='opencode'")
        assert conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0] == 0
```

- [ ] **Step 2: Запустить тесты БД и убедиться, что они падают**

Run: `uv run pytest tests/test_db.py -q`
Expected: FAIL: `user_version == 2` вместо 3 / таблицы отсутствуют.

- [ ] **Step 3: Реализовать схему v3**

В `app/db.py`:
- `SCHEMA_VERSION = 3`;
- в `SCHEMA` после `events`-индексов добавить таблицы из спеки (`oauth_clients`, `oauth_codes`, `oauth_tokens` с `password_fingerprint TEXT NOT NULL`) и `CREATE INDEX oauth_tokens_client_name ON oauth_tokens(client_name);`; все FK на `clients(name)` — `ON DELETE CASCADE`, FK на `oauth_clients(client_id)` — `ON DELETE CASCADE`;
- `MIGRATION_3` — те же `CREATE TABLE`/`CREATE INDEX` без `clients`/`memories`/`events`;
- `init_db`: `version == 0` → `SCHEMA`; `version == 1` → `MIGRATION_2 + MIGRATION_3`; `version == 2` → `MIGRATION_3`; в каждом случае в конце `PRAGMA user_version = 3`.

- [ ] **Step 4: Запустить тесты БД**

Run: `uv run pytest tests/test_db.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add app/db.py tests/test_db.py
git commit -m "feat: add oauth tables and schema v3 migration"
```

---

### Task 2: Пароли владельца и OAuth-токены в аутентификации

**Files:**
- Modify: `app/auth.py`
- Test: `tests/test_auth.py`

**Interfaces:**
- Produces:
  - `auth.PBKDF2_ITERATIONS = 600_000`;
  - `auth.hash_password(password: str) -> str` → `pbkdf2_sha256$600000$<salt_b64>$<hash_b64>` (salt 16 байт, `hashlib.pbkdf2_hmac("sha256", ...)`, base64url без `=`);
  - `auth.verify_password(password: str, encoded: str) -> bool` (константное сравнение `hmac.compare_digest`; битый формат → `False`, не исключение);
  - `auth.password_fingerprint() -> str | None` — если `MEMORY_OAUTH_PASSWORD_HASH` пуст/не задан → `None`, иначе первые 16 hex-символов SHA-256 от строки env;
  - `auth.create_oauth_client(conn, name: str, scopes: dict) -> None` — как `create_client`, но `key_hash = "oauth-disabled:" + secrets.token_hex(32)` и ничего не возвращает;
  - `auth.authenticate(conn, authorization: str | None) -> Client` дополнительно принимает OAuth access-токены (`oauth_tokens.kind='access'`, `expires_at > now`, `password_fingerprint` совпадает с текущим, клиент существует).
- Consumes: таблицы Task 1, `_now_utc`, `hash_token`, `validate_slug`, `validate_scopes`.

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_auth.py`:

```python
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


def test_create_oauth_client(conn, monkeypatch):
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
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `uv run pytest tests/test_auth.py -q`
Expected: FAIL с `AttributeError: ... hash_password` / `password_fingerprint`.

- [ ] **Step 3: Реализовать в `app/auth.py`**

Добавить импорты `hmac`, `os`, `base64` и константы/функции из блока Interfaces. `create_oauth_client` переиспользует `validate_slug`/`validate_scopes`; при `IntegrityError` — `AppError(422, "validation_error", f"client {name!r} already exists")`. В `authenticate`: сначала прежний поиск по `clients.key_hash`; если `None` и `password_fingerprint()` не `None`, искать по `oauth_tokens` с join на `clients` по `name = oauth_tokens.client_name` и условиями `token_hash = hash_token(token)`, `kind = 'access'`, `expires_at > _now_utc()`, `password_fingerprint = fp`; иначе прежний `unauthorized`.

- [ ] **Step 4: Запустить тесты**

Run: `uv run pytest tests/test_auth.py tests/test_db.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add app/auth.py tests/test_auth.py
git commit -m "feat: add oauth password hashing and token authentication"
```

---

### Task 3: Discovery, DCR, CLI и заголовок 401 для `/mcp`

**Files:**
- Create: `app/oauth.py`
- Modify: `app/main.py`, `app/cli.py`, `tests/conftest.py`
- Test: `tests/test_oauth.py`, `tests/test_cli.py`

**Interfaces:**
- Produces:
  - `app/oauth.py`: `OAUTH_CLIENT_NAME = "chatgpt"`, `STABLE_REDIRECT_URI = "https://chatgpt.com/connector_platform_oauth_redirect"`, `is_allowed_redirect_uri(uri: str) -> bool`, `www_authenticate_header(public_url: str) -> str`, `router = APIRouter()` с `GET /.well-known/oauth-protected-resource`, `GET /.well-known/oauth-authorization-server`, `POST /oauth/register` (остальные маршруты добавит Task 4);
  - `app/main.py`: `create_app(db_path: str | None = None, public_url: str | None = None) -> FastAPI`; `app.state.public_url = public_url or os.environ.get("MEMORY_PUBLIC_URL") or "https://memory.demyanovskiy.ru"`; `app.include_router(oauth.router)` до `app.mount("/", ...)`; middleware `/mcp` на 401 добавляет `WWW-Authenticate: www_authenticate_header(app.state.public_url)`;
  - `app/cli.py`: `hash-password` (читает пароль: если `sys.stdin.isatty()` — `getpass.getpass` дважды, иначе одну строку из stdin; печатает только `auth.hash_password`); `create-oauth-client --name NAME --scopes JSON` (печатает `created oauth client <name>` без секретов).
  - `tests/conftest.py`: `_live` сначала выбирает свободный порт и передаёт `public_url=f"http://127.0.0.1:{port}"` в `create_app`.
- Consumes: `auth`, `db`, `AppError`.

- [ ] **Step 1: Написать падающие тесты**

`tests/conftest.py`: в `_live` перенести `port = _free_port()` до `app = create_app(db_path, public_url=f"http://127.0.0.1:{port}")`; `live_server` по-прежнему отдаёт `(base_url, db_path)`.

Создать `tests/test_oauth.py`:

```python
import httpx

from app import auth, db

PASSWORD = "owner-test-password"


def _configure(db_path, monkeypatch):
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password(PASSWORD))
    with db.open_db(db_path) as conn:
        auth.create_oauth_client(conn, "chatgpt", {"memory_read": ["*"], "memory_write": ["*"]})


def _register(base_url, **overrides):
    body = {"client_name": "ChatGPT", "redirect_uris": [
        "https://chatgpt.com/connector_platform_oauth_redirect",
        "https://chatgpt.com/connector/oauth/abc_DEF-123",
    ]}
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
    r = httpx.post(base_url + "/oauth/register", content=b"not-json", headers={"content-type": "application/json"}, timeout=10)
    assert r.status_code == 400 and r.json()["error"] == "invalid_client_metadata"


def test_mcp_401_has_www_authenticate(live_server):
    base_url, _ = live_server
    r = httpx.get(base_url + "/mcp", timeout=10)
    assert r.status_code == 401 and r.json()["error"]["code"] == "unauthorized"
    assert r.headers["www-authenticate"] == (
        f'Bearer resource_metadata="{base_url}/.well-known/oauth-protected-resource"'
    )
```

В `tests/test_cli.py` добавить `import io` и тест:

```python
def test_hash_password_and_create_oauth_client(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("MEMORY_DB", str(tmp_path / "t.db"))
    monkeypatch.setattr("sys.stdin", io.StringIO("cli-password\n"))
    assert main(["hash-password"]) == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("pbkdf2_sha256$600000$") and "cli-password" not in out

    assert main(["create-oauth-client", "--name", "chatgpt", "--scopes", '{"memory_read":["*"]}']) == 0
    created_out = capsys.readouterr().out
    assert "chatgpt" in created_out and "oauth-disabled" not in created_out
    with db.open_db(tmp_path / "t.db") as conn:
        row = conn.execute("SELECT key_hash FROM clients WHERE name='chatgpt'").fetchone()
        assert row["key_hash"].startswith("oauth-disabled:")
    assert main(["create-oauth-client", "--name", "chatgpt", "--scopes", '{"memory_read":["*"]}']) == 1
    assert "error:" in capsys.readouterr().err
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `uv run pytest tests/test_oauth.py tests/test_cli.py -q`
Expected: FAIL: `app.oauth` не найден / неизвестная команда CLI.

- [ ] **Step 3: Реализовать `app/oauth.py` (metadata + DCR), `app/main.py`, `app/cli.py`**

- `app/oauth.py`:
  - `is_allowed_redirect_uri(uri)`: `isinstance(uri, str)` и либо `uri == STABLE_REDIRECT_URI`, либо `re.fullmatch(r"https://chatgpt\.com/connector/oauth/[A-Za-z0-9_-]{1,128}", uri)`.
  - `www_authenticate_header(public_url) -> f'Bearer resource_metadata="{public_url}/.well-known/oauth-protected-resource"'`.
  - `_oauth_error(status, error, description)` → `JSONResponse(..., headers={"Cache-Control": "no-store"})`.
  - `_configured(request)` → `bool`: env `MEMORY_OAUTH_PASSWORD_HASH` непустой и в `clients` есть `name='chatgpt'` (открывать `db.open_db(request.app.state.db_path)`).
  - `GET /.well-known/oauth-protected-resource` и `GET /.well-known/oauth-authorization-server`: JSON по `request.app.state.public_url`, как в тесте и спеке.
  - `POST /oauth/register`: `await request.json()` в try/except (невалидный JSON/не объект → 400 `invalid_client_metadata`); проверить `_configured` (иначе 503 `temporarily_unavailable`); `redirect_uris` — непустой список строк, каждая `is_allowed_redirect_uri`; `token_endpoint_auth_method` отсутствует или `"none"`; `grant_types` при наличии содержит `"authorization_code"` и только из `{"authorization_code","refresh_token"}`; `response_types` при наличии == `["code"]`; `client_name` строка 1..128, по умолчанию `"ChatGPT"`; сгенерировать `client_id = "oc_" + secrets.token_urlsafe(24)`, вставить в `oauth_clients` (`client_name='chatgpt'`, `redirect_uris` JSON, `created_at`), вернуть 201 JSON: `client_id`, `client_name`, `redirect_uris`, `token_endpoint_auth_method: "none"`, `grant_types: ["authorization_code","refresh_token"]`, `response_types: ["code"]`, `client_id_issued_at` (unix seconds int).
- `app/main.py`: `create_app(db_path=None, public_url=None)`, state, include router before mount, 401 header in middleware.
- `app/cli.py`: добавить импорт `getpass`, `hash_password`/`create_oauth_client`; `hash-password`: при `sys.stdin.isatty()` дважды `getpass.getpass`, проверить совпадение (иначе `ValueError("passwords do not match")`), иначе одна строка `sys.stdin.readline()` с `rstrip("\r\n")` (пустой пароль → `ValueError`); `create-oauth-client` как `_cmd_create_key`, но без печати токена.

- [ ] **Step 4: Запустить тесты**

Run: `uv run pytest tests/test_oauth.py tests/test_cli.py tests/test_auth.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add app/oauth.py app/main.py app/cli.py tests/conftest.py tests/test_oauth.py tests/test_cli.py
git commit -m "feat: add oauth discovery, dynamic client registration and CLI"
```

---

### Task 4: Authorize, token, PKCE и refresh

**Files:**
- Modify: `app/oauth.py`
- Test: `tests/test_oauth.py`

**Interfaces:**
- Produces:
  - `GET /oauth/authorize` → HTML-форма входа (200) или OAuth-ошибка 400/503;
  - `POST /oauth/authorize` (form-urlencoded) → 302 на `redirect_uri?code=...&state=...`, неверный пароль → 401 HTML, ошибки → 400/503;
  - `POST /oauth/token` (form-urlencoded) → JSON `{access_token, token_type, expires_in, refresh_token, scope}` для `authorization_code` и `refresh_token`; ошибки 400/503.
- Consumes: `auth.hash_token`, `auth.verify_password`, `auth.password_fingerprint`, `auth.PERMISSIONS`, таблицы v3.

- [ ] **Step 1: Написать падающие тесты**

Добавить в `tests/test_oauth.py` helpers и тесты:

```python
import base64
import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qs, urlsplit


def _verifier():
    return secrets.token_urlsafe(64)


def _challenge(verifier):
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _authorize_params(client_id, verifier, **overrides):
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
        "code_challenge": _challenge(verifier),
        "code_challenge_method": "S256",
        "state": "st-123",
        "scope": "memory_read memory_write",
    }
    params.update(overrides)
    return params


def _login(base_url, params, password=PASSWORD):
    return httpx.post(base_url + "/oauth/authorize", data={**params, "password": password},
                      follow_redirects=False, timeout=10)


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
    assert httpx.get(base_url + "/oauth/authorize", params=_authorize_params(cid, v, code_challenge_method="plain"), timeout=10).status_code == 400
    assert httpx.get(base_url + "/oauth/authorize", params=_authorize_params(cid, v, redirect_uri="https://evil.com/x"), timeout=10).status_code == 400
    assert httpx.get(base_url + "/oauth/authorize", params=_authorize_params(cid, v, client_id="oc_unknown"), timeout=10).status_code == 400
    assert httpx.get(base_url + "/oauth/authorize", params=_authorize_params(cid, v, resource="https://evil.com"), timeout=10).status_code == 400
    r = httpx.get(base_url + "/oauth/authorize", params=_authorize_params(cid, v, scope="root"), timeout=10)
    assert r.status_code == 400 and r.json()["error"] == "invalid_scope"
    # битый хеш пароля в env не даёт 500
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", "garbage")
    r = _login(base_url, _authorize_params(cid, v))
    assert r.status_code == 401
    monkeypatch.delenv("MEMORY_OAUTH_PASSWORD_HASH")
    assert httpx.get(base_url + "/oauth/authorize", params=_authorize_params(cid, v), timeout=10).status_code == 503


def test_code_flow_and_token_use(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    params = _authorize_params(cid, v, scope="memory_read memory_write events_read events_write")
    resp = _login(base_url, params)
    assert resp.headers["location"].startswith("https://chatgpt.com/connector_platform_oauth_redirect?")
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
        hashes = {r["token_hash"] for r in conn.execute("SELECT token_hash FROM oauth_tokens")}
        assert hashes == {auth.hash_token(tok["access_token"]), auth.hash_token(tok["refresh_token"])}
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
    r = httpx.post(base_url + "/v1/memories", headers=headers,
                   json={"text": "из ChatGPT", "area": "inbox", "type": "note"}, timeout=10)
    assert r.status_code == 201 and r.json()["source"] == "chatgpt"
    # истёкший/неизвестный/битый код и мусорное тело
    r = httpx.post(base_url + "/oauth/token", content=b"grant_type=bogus", headers={"content-type": "text/plain"}, timeout=10)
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
    tok = _token(base_url, {"grant_type": "authorization_code", "code": code, "client_id": cid,
                            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                            "code_verifier": v}).json()
    r = _token(base_url, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid})
    assert r.status_code == 200
    new = r.json()
    assert new["refresh_token"] != tok["refresh_token"]
    r = _token(base_url, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = httpx.get(base_url + "/v1/memories", headers={"Authorization": f"Bearer {new['access_token']}"}, timeout=10)
    assert r.status_code == 200
    with db.open_db(db_path) as conn:
        conn.execute("UPDATE oauth_tokens SET expires_at='2000-01-01T00:00:00.000000Z' WHERE kind='refresh'")
    r = _token(base_url, {"grant_type": "refresh_token", "refresh_token": new["refresh_token"], "client_id": cid})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = httpx.get(base_url + "/v1/memories", headers={"Authorization": f"Bearer {new['access_token']}"}, timeout=10)
    assert r.status_code == 200  # access ещё жив


def test_password_change_invalidates_tokens_and_codes(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    params = _authorize_params(cid, v)
    code = _code_from(_login(base_url, params))
    tok = _token(base_url, {"grant_type": "authorization_code", "code": code, "client_id": cid,
                            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                            "code_verifier": v}).json()
    code2 = _code_from(_login(base_url, params))
    monkeypatch.setenv("MEMORY_OAUTH_PASSWORD_HASH", auth.hash_password("rotated"))
    r = _token(base_url, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = _token(base_url, {"grant_type": "authorization_code", "code": code2, "client_id": cid,
                          "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                          "code_verifier": v})
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant"
    r = httpx.get(base_url + "/v1/memories", headers={"Authorization": f"Bearer {tok['access_token']}"}, timeout=10)
    assert r.status_code == 401


def test_code_and_refresh_single_use_under_concurrency(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    v = _verifier()
    params = _authorize_params(cid, v)
    code = _code_from(_login(base_url, params))
    data = {"grant_type": "authorization_code", "code": code, "client_id": cid,
            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect", "code_verifier": v}
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = sorted(r.status_code for r in pool.map(lambda _: _token(base_url, data), range(2)))
    assert statuses == [200, 400]
    # отдельный валидный flow для refresh-гонки
    v2 = _verifier()
    tok = _token(base_url, {"grant_type": "authorization_code",
                            "code": _code_from(_login(base_url, _authorize_params(cid, v2))),
                            "client_id": cid,
                            "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                            "code_verifier": v2}).json()
    refresh = {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": cid}
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = sorted(pool.map(lambda _: _token(base_url, refresh).status_code, range(2)))
    assert statuses == [200, 400]
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают**

Run: `uv run pytest tests/test_oauth.py -q`
Expected: FAIL: `/oauth/authorize` и `/oauth/token` возвращают 404.

- [ ] **Step 3: Реализовать authorize и token в `app/oauth.py`**

- Общие helpers:
  - `_parse_form(request)` — проверить `content-type` начинается с `application/x-www-form-urlencoded` (иначе `invalid_request`), декодировать `urllib.parse.parse_qs(await request.body(), keep_blank_values=True)`, вернуть dict первых значений; битый/пустой body → 400 `invalid_request`;
  - `_base(request) = request.app.state.public_url`;
  - `_client_row(conn, client_id)` — строка `oauth_clients` с `client_name = OAUTH_CLIENT_NAME`;
  - `_validate_authorize(request, params)` — проверяет `response_type == "code"`, `client_id`, точное `redirect_uri` в JSON-списке, `code_challenge` по `^[A-Za-z0-9_-]{43,128}$`, `code_challenge_method == "S256"`, `scope` (пусто или слова из `auth.PERMISSIONS`, иначе `invalid_scope`), `resource` (если есть: `_base(request)` или `_base(request) + "/mcp"`, иначе `invalid_request`); возвращает `(client_row, clean_params)`; ошибки — `_oauth_error(400, ...)`;
  - `_render_login(params, error=None)` — HTML-страница с `<form method="post" action="/oauth/authorize">`, скрытыми полями из `params` (все значения через `html.escape(..., quote=True)`), `input type="password" name="password"`, кнопкой; заголовки `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`);
  - `_random_token(prefix)` — `prefix + secrets.token_urlsafe(32)`; `_expires(seconds)` — UTC-строка как `auth._now_utc` + timedelta; `_issue_tokens(conn, oauth_client_id, client_name, fingerprint)` — берёт `clients.scopes` для `client_name` (если клиента нет → `invalid_grant`), создаёт access/refresh, вставляет хеши в `oauth_tokens`, возвращает JSON-словарь токенов (`scope = " ".join(sorted(scopes))`); `_pkce_ok(verifier, challenge)` — `43 <= len(verifier) <= 128`, regex `[A-Za-z0-9._~-]+`, `BASE64URL(SHA256(verifier)) == challenge`.
- `GET /oauth/authorize`: `_configured` (иначе 503), `_validate_authorize` на query params, вернуть `_render_login`.
- `POST /oauth/authorize`: `_configured` (503), `_parse_form`, `_validate_authorize`, `auth.verify_password(password, env_hash)` (битый env → `False`), при неверном → 401 `_render_login(error="Неверный пароль")`; иначе код `_random_token("mem_oc_")` (в БД `auth.hash_token`), `expires_at = now+300`, `password_fingerprint`, `resource`, вставка в `oauth_codes`, редирект 302 на `redirect_uri` с добавлением `code` и (если был) `state` через `urlsplit`/`urlencode`; `Cache-Control: no-store`.
- `POST /oauth/token`: `_parse_form` (ошибка 400 `invalid_request`), проверить `grant_type`; если env hash отсутствует/пуст → 503 `temporarily_unavailable`; `fp = auth.password_fingerprint()`;
  - `authorization_code`: обязательные `code`, `client_id`, `redirect_uri`, `code_verifier`; найти `oauth_codes` по `auth.hash_token(code)`; условия: строка есть, `used_at IS NULL`, `expires_at > now`, `password_fingerprint == fp`, `oauth_client_id == client_id`, `redirect_uri == redirect_uri`, `(params.get("resource") or None) == code_row["resource"]`, `_pkce_ok`; иначе `invalid_grant`. Атомарно `UPDATE oauth_codes SET used_at=? WHERE code_hash=? AND used_at IS NULL`; `rowcount != 1` → `invalid_grant`; `_issue_tokens(...)`; вернуть JSON с `Cache-Control: no-store`.
  - `refresh_token`: обязательные `refresh_token`, `client_id`; найти `oauth_tokens` по хешу с `kind='refresh'`, `expires_at > now`, `password_fingerprint == fp`, `oauth_client_id == client_id`; иначе `invalid_grant`. В транзакции `DELETE FROM oauth_tokens WHERE token_hash=? AND kind='refresh'`; `rowcount != 1` → `invalid_grant`; `_issue_tokens(...)`; вернуть JSON.
  - иначе 400 `unsupported_grant_type`.

- [ ] **Step 4: Запустить тесты**

Run: `uv run pytest tests/test_oauth.py tests/test_auth.py tests/test_db.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add app/oauth.py tests/test_oauth.py
git commit -m "feat: implement oauth authorization code flow with PKCE and refresh"
```

---

### Task 5: MCP/HTTP-интеграция, отзыв и проверка прав

**Files:**
- Test: `tests/test_oauth.py` (добавления; код реализации уже готов в Task 2–4, здесь только исправления, если тесты вскроют баг)

**Interfaces:**
- Consumes: `mcp_call`, `mcp_list_tools`, `live_server`, `main` из `app.cli`, `auth`, `db`.

- [ ] **Step 1: Написать тесты интеграции**

Добавить в `tests/test_oauth.py` (импортировать `main` из `app.cli`, `mcp_call`, `mcp_list_tools` из `conftest`, как в `tests/test_mcp.py`):

```python
from app.cli import main as cli_main
from conftest import mcp_call, mcp_list_tools


def _issue_access(base_url, cid):
    v = _verifier()
    code = _code_from(_login(base_url, _authorize_params(cid, v)))
    r = _token(base_url, {"grant_type": "authorization_code", "code": code, "client_id": cid,
                          "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                          "code_verifier": v})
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
    is_err, saved = mcp_call(base_url, tok["access_token"], "save_memory",
                             {"text": "через ChatGPT MCP", "area": "inbox", "type": "note"})
    assert not is_err and saved["source"] == "chatgpt"
    # урезанные права: только чтение (revoke каскадно удаляет старую регистрацию)
    with db.open_db(db_path) as conn:
        auth.revoke_client(conn, "chatgpt")
        auth.create_oauth_client(conn, "chatgpt", {"memory_read": ["*"]})
    cid2 = _register(base_url).json()["client_id"]
    tok2 = _issue_access(base_url, cid2)
    r = httpx.post(base_url + "/v1/memories", headers={"Authorization": f"Bearer {tok2['access_token']}"},
                   json={"text": "нельзя", "area": "inbox", "type": "note"}, timeout=10)
    assert r.status_code == 403
    is_err, _ = mcp_call(base_url, tok2["access_token"], "save_memory",
                         {"text": "нельзя", "area": "inbox", "type": "note"})
    assert is_err


def test_oauth_token_expiry_and_revoke(live_server, monkeypatch):
    base_url, db_path = live_server
    _configure(db_path, monkeypatch)
    cid = _register(base_url).json()["client_id"]
    tok = _issue_access(base_url, cid)
    with db.open_db(db_path) as conn:
        conn.execute("UPDATE oauth_tokens SET expires_at='2000-01-01T00:00:00.000000Z' WHERE kind='access'")
    r = httpx.get(base_url + "/mcp", headers={"Authorization": f"Bearer {tok['access_token']}"}, timeout=10)
    assert r.status_code == 401
    assert "resource_metadata" in r.headers["www-authenticate"]
    tok = _issue_access(base_url, cid)
    monkeypatch.setenv("MEMORY_DB", db_path)
    assert cli_main(["revoke-key", "--name", "chatgpt"]) == 0
    with db.open_db(db_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM oauth_tokens").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM oauth_codes").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0] == 0
    r = httpx.get(base_url + "/v1/memories", headers={"Authorization": f"Bearer {tok['access_token']}"}, timeout=10)
    assert r.status_code == 401
    r = _token(base_url, {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                          "client_id": "oc_gone"})
    assert r.status_code == 503 and r.json()["error"] == "temporarily_unavailable"
    # статический ключ продолжает работать независимо от OAuth
    with db.open_db(db_path) as conn:
        token = auth.create_client(conn, "opencode", {"memory_read": ["*"], "memory_write": ["*"]})
    r = httpx.get(base_url + "/v1/memories", headers={"Authorization": f"Bearer {token}"}, timeout=10)
    assert r.status_code == 200
```

- [ ] **Step 2: Запустить тесты и убедиться, что они падают/вскрывают баги**

Run: `uv run pytest tests/test_oauth.py -q`
Expected: тесты интеграции выполняются; если где-то 500/неверный статус — исправить код Task 2–4, пока не PASS.

- [ ] **Step 3: Исправить найденные несоответствия (если есть), не меняя интерфейсы Tasks 2–4**

Run: `uv run pytest -q`
Expected: все тесты PASS (старые + новые).

- [ ] **Step 4: Commit**

```bash
git add app tests
git commit -m "test: cover oauth with MCP, scopes and revocation"
```

---

### Task 6: Документация, деплой и живая проверка

**Files:**
- Modify: `README.md`, `PROGRESS.md`, `docker-compose.yml`
- Deploy: `/opt/memory` на `vpn-admin`

**Interfaces:**
- Consumes: всё реализованное в Task 1–5; CLI `hash-password`, `create-oauth-client`; env `MEMORY_PUBLIC_URL`, `MEMORY_OAUTH_PASSWORD_HASH`.

- [ ] **Step 1: Обновить `README.md` и `PROGRESS.md`**

В README добавить:
- раздел «OAuth для ChatGPT»: env `MEMORY_PUBLIC_URL`, `MEMORY_OAUTH_PASSWORD_HASH` (пример получения через `python -m app.cli hash-password`), `create-oauth-client --name chatgpt --scopes ...`, подключение в `chatgpt.com/plugins` (URL `https://memory.demyanovskiy.ru/mcp`, Authentication OAuth), вход паролем владельца, работа в мобильном ChatGPT;
- отзыв: `revoke-key --name chatgpt` и смена/удаление `MEMORY_OAUTH_PASSWORD_HASH`;
- в существующем разделе про ключи отметить, что OpenCode/Codex/телефон-скрипт продолжают использовать статические ключи;
- обновить версию схемы до v3 и список таблиц.

В `PROGRESS.md` отметить Task 11 «OAuth 2.1 для ChatGPT» и статус после деплоя.

- [ ] **Step 2: Обновить `docker-compose.yml`**

Добавить в `environment` сервиса `memory`:
```yaml
MEMORY_PUBLIC_URL: https://memory.demyanovskiy.ru
```
и `env_file: - /opt/memory/oauth.env` (один файл с `MEMORY_OAUTH_PASSWORD_HASH=...`, `chmod 600` на хосте; в репозитории значения нет). Проверить, что файл не попадает в git (`.gitignore` не нужен, он вне репозитория).

- [ ] **Step 3: Финальная проверка кода**

Run: `uv run pytest -q`
Expected: все тесты PASS.
Run: `git status --short`; закоммитить README/PROGRESS/docker-compose и запушить `main` в `origin` (после зелёных тестов).

- [ ] **Step 4: Задеплоить на `vpn-admin`**

На сервере (команды через Gateway/SSH; секреты не выводить):
1. Сделать бэкап: `cd /opt/memory && docker exec memory python -m app.cli backup`.
2. Скачать архив `main` с GitHub и обновить `app/`, `README.md`, `docker-compose.yml` (как в прошлом деплое).
3. Сгенерировать пароль владельца: `openssl rand -base64 32 > /opt/memory/oauth-password.txt`, `chmod 600 /opt/memory/oauth-password.txt`; сообщить пользователю путь к файлу (не печатать пароль в чат).
4. Получить хеш без вывода пароля: `docker exec -i memory python -m app.cli hash-password < /opt/memory/oauth-password.txt > /tmp/oauth.hash` (если контейнер ещё старой версии — запустить хеширование после обновления кода или в новом контейнере), затем записать `/opt/memory/oauth.env` с `MEMORY_OAUTH_PASSWORD_HASH=<hash>` (`chmod 600`), удалить `/tmp/oauth.hash`.
5. `cd /opt/memory && docker compose build && docker compose up -d`; дождаться healthy.
6. Проверить схему: `PRAGMA user_version` == 3, `clients=...`, старые записи/события на месте.
7. Создать OAuth-клиент:
   `docker exec memory python -m app.cli create-oauth-client --name chatgpt --scopes '{"memory_read":["*"],"memory_write":["*"],"events_read":["*"]}'`.
8. Анонимно по HTTPS проверить `GET /.well-known/oauth-protected-resource`, `GET /.well-known/oauth-authorization-server`, `GET /healthz`, `GET /mcp` → 401 + `WWW-Authenticate`.

- [ ] **Step 5: Живая проверка OAuth и MCP**

С сервера скриптом (пароль читается из `/opt/memory/oauth-password.txt` в переменную внутри процесса, не печатается):
- DCR на разрешённый redirect URI → `client_id`;
- `POST /oauth/authorize` с паролем → 302, забрать `code` из `Location` без перехода на chatgpt.com;
- `POST /oauth/token` с PKCE → получить access/refresh; проверить refresh-ротацию;
- `mcp_list_tools`/`mcp_call` по HTTPS с OAuth access-токеном: `save_memory` в `inbox` с `source="chatgpt"`, затем `search_memory`;
- удалить тестовую запись памяти SQL-запросом, проверить `memories=0`, `events=0`, `clients` (4 старых + `chatgpt`), FTS integrity-check;
- убедиться, что статический ключ `opencode` по-прежнему отвечает 200 (без вывода токена).
- В `PROGRESS.md` записать результат деплоя и проверок, закоммитить и запушить.

- [ ] **Step 6: Ручное подключение ChatGPT (пользователь)**

Пользователю: открыть `chatgpt.com/plugins` → **+** → **Add custom MCP server** → URL `https://memory.demyanovskiy.ru/mcp`, Authentication **OAuth** → Create as plugin → установить → при первом запросе ввести пароль из `/opt/memory/oauth-password.txt` (или из менеджера паролей, куда его сохранить) → проверить в чате через `@` и в мобильном ChatGPT.
