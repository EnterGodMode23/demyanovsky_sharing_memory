# Personal Memory Service Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Один небольшой сервис на `vpn-admin` с HTTP API и MCP: память (факты, решения, заметки) с поиском и события проектов с идемпотентной записью и выборкой за период.

**Architecture:** Один процесс FastAPI (uvicorn, 1 воркер) отдаёт `/v1/*`, `/healthz` и смонтированный MCP Streamable HTTP `/mcp`; обе обёртки вызывают общие функции `app/service.py`. Авторизация — Bearer-ключи из таблицы `clients` (SHA-256), данные — один SQLite-файл с FTS5 (trigram). Деплой — Docker Compose на `vpn-admin` в сети `remnawave-network` за существующим Caddy.

**Tech Stack:** Python 3.12, FastAPI, `mcp` 2.x (официальный Python SDK), SQLite FTS5, pytest + httpx, Docker Compose.

**Spec:** `docs/superpowers/specs/2026-12-21-personal-memory-design.md`

## Global Constraints

- Python 3.12; зависимости: `fastapi`, `uvicorn`, `mcp`; dev: `pytest`, `httpx`. Один воркер uvicorn.
- Домен `memory.demyanovskiy.ru` (DNS only, A → `139.100.225.63`), Caddy проксирует на `http://memory:8000` в сети `remnawave-network`, порты наружу не публикуются.
- БД: `/data/memory.db` (хост `/opt/memory/data`), бэкапы: `/data/backups` (хост `/opt/memory/backups`), ежедневно, хранить 7 дней.
- Ключ: `mem_` + 32 случайных байта base64url; в БД только SHA-256 hex. Заголовок `Authorization: Bearer <token>` на `/v1/*` и `/mcp`; `/healthz` публичный.
- Scopes JSON: `memory_read`, `memory_write`, `events_read`, `events_write`; значения — списки слагов или `["*"]`; отсутствие раздела = нет доступа.
- Слаги (`area`, `project`, `type` события, имя клиента): `^[a-z0-9][a-z0-9_-]{0,63}$`. Типы памяти: `fact`, `decision`, `note`.
- Время: UTC-строка `YYYY-MM-DDTHH:MM:SS.ffffffZ`; на вход ISO 8601 только с часовым поясом.
- Лимиты: `text` ≤ 65536 символов (не пустой/не пробельный), `source` ≤ 128 символов, `data` события — JSON-объект ≤ 65536 байт в компактной сериализации, `idempotency_key` `^[A-Za-z0-9._:-]{1,128}$`, тело запроса ≤ 1 МБ, память `limit` 1..100 (по умолчанию 20), события `limit` 1..500 (по умолчанию 100), `offset` ≥ 0.
- Ошибки API: `{"error": {"code": "...", "message": "..."}}`; статусы 401 `unauthorized`, 403 `forbidden`, 404 `not_found`, 413 `payload_too_large`, 422 `validation_error`.
- Секреты не попадают в репозиторий, конфиги, логи и ответы чата.

## Review Focus

- FTS-запрос с кавычками/операторами (`"`, `OR`, `*`, `NEAR`) и `%`/`_` в коротком запросе: трактуются буквально, без ошибок синтаксиса и без ложных совпадений — тест в Task 2.
- Время с не-UTC смещением (`+03:00`) нормализуется, время без пояса отклоняется 422; `from` включается, `to` не включается — тест в Task 3.
- Повтор `add_event` с тем же `idempotency_key` (в том числе с другим телом) возвращает первое событие; `NULL`-ключи не конфликтуют — тест в Task 3.
- MCP за Caddy с чужим `Host` (`memory.demyanovskiy.ru`) не должен отклоняться DNS-rebinding защитой (421) — тест в Task 5.
- Перенос памяти в другую область требует права записи и на старую, и на новую; при отказе запись не меняется — тест в Task 2.

---

### Task 1: Каркас проекта, БД и авторизация

**Files:**
- Create: `pyproject.toml`, `.gitignore`, `app/__init__.py`, `app/errors.py`, `app/db.py`, `app/auth.py`
- Test: `tests/test_db.py`, `tests/test_auth.py`

**Interfaces:**
- Produces:
  - `app/errors.py`: `AppError(status: int, code: str, message: str)` (атрибуты `status`, `code`, `message`).
  - `app/db.py`: `DEFAULT_DB_PATH = "/data/memory.db"`, `open_db(path) -> Iterator[sqlite3.Connection]` (contextmanager; `row_factory=sqlite3.Row`, `foreign_keys=ON`, `busy_timeout=5000`), `init_db(path) -> None` (создаёт каталог, включает WAL, применяет схему при `user_version=0`, ставит `user_version=1`).
  - `app/auth.py`: `PERMISSIONS = ("memory_read", "memory_write", "events_read", "events_write")`, `Client(id: int, name: str, scopes: dict[str, list[str]])` с `allows(permission: str, target: str) -> bool`, `generate_token() -> str`, `hash_token(token: str) -> str`, `create_client(conn, name: str, scopes: dict) -> str` (возвращает токен один раз), `list_clients(conn) -> list[dict]` (ключи `name`, `scopes`, `created_at`), `revoke_client(conn, name: str) -> bool`, `authenticate(conn, authorization: str | None) -> Client`.

- [ ] **Step 1: Инициализировать проект**

`git init`; создать `pyproject.toml` (name `memory`, `requires-python = ">=3.12"`, зависимости `fastapi`, `uvicorn`, `mcp`; группа `dev`: `pytest`, `httpx`; build-backend `hatchling`, `[tool.hatch.build.targets.wheel] packages = ["app"]`, `[tool.pytest.ini_options] testpaths = ["tests"]`), `.gitignore` (`.venv/`, `__pycache__/`, `.pytest_cache/`, `*.pyc`, `data/`, `*.db*`, `.env`), пустой `app/__init__.py`. Выполнить `uv sync`.

- [ ] **Step 2: Написать падающие тесты БД** — `tests/test_db.py`

```python
def test_init_db_creates_schema_and_version(tmp_path):
    path = tmp_path / "t.db"
    db.init_db(path)
    with db.open_db(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"clients", "memories", "memories_fts", "events"} <= tables
        db.init_db(path)  # повторный вызов идемпотентен

def test_fts_triggers_stay_in_sync(tmp_path):
    path = tmp_path / "t.db"; db.init_db(path)
    with db.open_db(path) as conn:
        conn.execute("INSERT INTO memories(id,text,area,type,source,created_at,updated_at) VALUES (1,'сервер памяти','infra','fact','t','2026-01-01T00:00:00.000000Z','2026-01-01T00:00:00.000000Z')")
        match = lambda q: conn.execute("SELECT rowid FROM memories_fts WHERE memories_fts MATCH ?", (q,)).fetchall()
        assert [r[0] for r in match('"сервер"')] == [1]
        conn.execute("UPDATE memories SET text='новая заметка' WHERE id=1")
        assert match('"сервер"') == [] and [r[0] for r in match('"заметка"')] == [1]
        conn.execute("DELETE FROM memories WHERE id=1")
        assert match('"заметка"') == []
```

- [ ] **Step 3: Запустить и убедиться, что тесты падают** — `uv run pytest tests/test_db.py -v` → FAIL (нет `app.db`).

- [ ] **Step 4: Реализовать `app/errors.py` и `app/db.py`**

Схема БД (ровно как в спецификации §6, с триггерами `memories_ai`/`memories_ad`/`memories_au` и индексами `memories_area_type`, `events_project_time`, уникальным `events_project_idem` на `(project, idempotency_key)`).

- [ ] **Step 5: Запустить тесты БД** — `uv run pytest tests/test_db.py -v` → PASS.

- [ ] **Step 6: Написать падающие тесты авторизации** — `tests/test_auth.py`

```python
def test_create_client_stores_only_hash(tmp_path):
    path = tmp_path / "t.db"; db.init_db(path)
    with db.open_db(path) as conn:
        token = auth.create_client(conn, "opencode", {"memory_read": ["*"]})
        assert token.startswith("mem_")
        row = conn.execute("SELECT key_hash FROM clients WHERE name='opencode'").fetchone()
        assert row["key_hash"] == auth.hash_token(token) and token != row["key_hash"]

def test_authenticate_and_allows(tmp_path):
    path = tmp_path / "t.db"; db.init_db(path)
    with db.open_db(path) as conn:
        token = auth.create_client(conn, "phone", {"memory_write": ["inbox"]})
        c = auth.authenticate(conn, f"Bearer {token}")
        assert c.name == "phone" and c.allows("memory_write", "inbox")
        assert not c.allows("memory_write", "relmar") and not c.allows("memory_read", "inbox")
        for bad in (None, "", "Bearer nope", token):
            with pytest.raises(AppError) as e:
                auth.authenticate(conn, bad)
            assert e.value.status == 401

def test_create_client_validation_and_revoke(tmp_path):
    # дубликат имени, неизвестное право, "*" в имени/области, пустой список, кривой слаг → AppError 422
    # revoke_client удаляет клиента, после чего authenticate даёт 401; повторный revoke → False
```

- [ ] **Step 7: Запустить и убедиться, что тесты падают** — `uv run pytest tests/test_auth.py -v` → FAIL.

- [ ] **Step 8: Реализовать `app/auth.py`** (правила валидации из Global Constraints; `authenticate` принимает схему `Bearer` без учёта регистра, ищет `hash_token(token)`).

- [ ] **Step 9: Запустить все тесты и закоммитить** — `uv run pytest -v` → PASS; `git add pyproject.toml uv.lock .gitignore app tests && git commit -m "add project skeleton, sqlite schema and client keys"`.

---

### Task 2: Память — сохранить, найти, обновить

**Files:**
- Create: `app/service.py`, `tests/test_memory.py`

**Interfaces:**
- Consumes: `AppError`, `db.open_db`, `auth.Client`.
- Produces (в `app/service.py`):
  - `now_utc() -> str`, `parse_utc(value: str) -> str` (ISO 8601 с поясом → канонический UTC; без пояса → `AppError(422, "validation_error", ...)`).
  - `save_memory(conn, client, *, text: str, area: str, type: str, source: str | None = None) -> dict`
  - `search_memory(conn, client, *, q: str | None = None, area: str | None = None, type: str | None = None, limit: int = 20, offset: int = 0) -> dict` → `{"items": [memory, ...], "limit": int, "offset": int}`
  - `update_memory(conn, client, memory_id: int, *, text: str | None = None, area: str | None = None, type: str | None = None) -> dict`
  - Форма memory: `{id, text, area, type, source, created_at, updated_at}`.

- [ ] **Step 1: Написать падающие тесты памяти** — `tests/test_memory.py`

Ключевые проверки (фикстура `client_for(path, name, scopes)` создаёт ключ и возвращает `Client` через `auth.authenticate`):

```python
def test_save_memory_defaults_and_permissions(path):
    # save_memory(..., text="сервер памяти живёт на vpn-admin", area="infra", type="fact") от клиента opencode
    # → source == "opencode"; явный source="codex-chat" сохраняется
    # client phone (memory_write ["inbox"]) с area="infra" → AppError 403
    # text="   " / type="idea" / area="Bad Area" / text длиннее 65536 → AppError 422

def test_search_fts_cyrillic_case_and_substring(path):
    # сохранены: "сервер памяти живёт на vpn-admin" (infra/fact),
    #            "решение: проверяем цены ежедневно" (relmar/decision),
    #            "заметка про 50% скидку" (personal/note)
    # q="сервер" → [1]; q="СЕРВЕР" → [1]; q="сервера" → []; q="пам" → [1]
    # q="па" (2 символа, LIKE) → [1]; q="50%" → только заметка про 50%; q="%" → только заметка про 50% (не все записи)
    # q='"сервер" OR *' и q='AND NEAR(' → без исключений, буквальное совпадение/пусто

def test_search_filters_scope_and_pagination(path):
    # фильтры area и type; q=None → сортировка updated_at DESC, id DESC
    # limit=1, offset=1 листает; limit=0 и limit=101 → 422
    # клиент с memory_read ["relmar"]: q без area ищет только в relmar;
    #   area="infra" → 403; клиент без memory_read → 403

def test_update_memory_changes_fields_and_fts(path):
    # меняем text: updated_at обновляется, created_at/source нет; старый текст не находится, новый находится
    # перенос inbox → relmar клиентом с memory_write ["inbox"] → 403, запись не изменилась
    # клиент с memory_write ["inbox", "relmar"] переносит; type="decision"
    # несуществующий id → 404; пустой патч или text=None/area=None → 422
```

- [ ] **Step 2: Запустить и убедиться, что тесты падают** — `uv run pytest tests/test_memory.py -v` → FAIL.

- [ ] **Step 3: Реализовать память в `app/service.py`**

Детали, которые нельзя оставлять на догадки:
- Валидация полей идёт до проверки прав: формат/пустота → 422, затем `client.allows("memory_write", area)` → 403.
- `search_memory`: `q = (q or "").strip() or None`; при `area` — сначала валидация слага (422), затем `client.allows("memory_read", area)` (403); без `area` — если у клиента `"*"`, без фильтра, иначе `area IN (...)` по списку из scopes (пустой список → 403).
- FTS: при `len(q) >= 3` — `JOIN memories_fts ON memories_fts.rowid = memories.id WHERE memories_fts MATCH ?`, аргумент `'"' + q.replace('"', '""') + '"'`, сортировка `bm25(memories_fts), updated_at DESC, id DESC`. При `len(q) < 3` — `LIKE ? ESCAPE '\'` с экранированием `\`, `%`, `_`, сортировка `updated_at DESC, id DESC`. Фильтр `type` добавляется в оба варианта.
- `update_memory`: поля, переданные как `None`, → 422; пустой набор полей → 422; проверка `memory_write` на текущую область и на новую (если меняется); `updated_at = now_utc()`.
- Возврат строк через `dict(row)`.

- [ ] **Step 4: Запустить тесты** — `uv run pytest tests/test_memory.py tests/test_db.py tests/test_auth.py -v` → PASS.

- [ ] **Step 5: Закоммитить** — `git add app/service.py tests/test_memory.py && git commit -m "add memory operations with fts search and scope checks"`.

---

### Task 3: События и идемпотентность

**Files:**
- Modify: `app/service.py`
- Test: `tests/test_events.py`

**Interfaces:**
- Produces:
  - `add_event(conn, client, *, project: str, type: str, data: dict, occurred_at: str | None = None, idempotency_key: str | None = None) -> tuple[dict, bool]` — `(event, created)`; при повторе по ключу `created=False` и возвращается первое событие.
  - `get_events(conn, client, *, project: str, type: str | None = None, from_: str | None = None, to: str | None = None, limit: int = 100, offset: int = 0) -> dict` → `{"items": [event, ...], "limit": int, "offset": int}`.
  - Форма event: `{id, project, type, occurred_at, data, source, created_at}` (`data` — объект, `idempotency_key` в ответ не входит).

- [ ] **Step 1: Написать падающие тесты событий** — `tests/test_events.py`

```python
def test_add_event_defaults_and_validation(path):
    # occurred_at=None → близко к now_utc; occurred_at="2026-12-21T12:00:00+03:00" → "2026-12-21T09:00:00.000000Z"
    # occurred_at="2026-12-21T12:00:00" (без пояса) → 422
    # data=[] / data="x" → 422; data={"blob": "x"*70000} → 422
    # project="Bad" / type="price observed" → 422; source == имя клиента
    # клиент без events_write на проект → 403

def test_get_events_range_order_and_scope(path):
    # события проекта relmar: t1, t2, t3 (типы price_observed/status)
    # from=t1, to=t3 → [t1, t2] (from включён, to исключён); только type=price_observed → фильтр
    # сортировка occurred_at ASC, id ASC; limit=1/offset=1; limit=0 и limit=501 → 422
    # клиент без events_read на relmar → 403; project обязателен (None/"" → 422)

def test_add_event_idempotency(path):
    # add_event(..., idempotency_key="price_observed:2026-12-21:sku-1") → (ev, True)
    # повтор с тем же ключом и другим data → (тот же id, False), в таблице одна строка, data первого запроса
    # тот же ключ в проекте other → новое событие (created=True)
    # без ключа два одинаковых вызова → две строки; ключ "bad key!" или длиннее 128 → 422
```

- [ ] **Step 2: Запустить и убедиться, что тесты падают** — `uv run pytest tests/test_events.py -v` → FAIL.

- [ ] **Step 3: Реализовать `add_event` и `get_events` в `app/service.py`**

- Валидация: слаги `project` и `type`, `data` — `dict`, компактный `json.dumps(data, ensure_ascii=False, separators=(",", ":"))` ≤ 65536 байт UTF-8, `idempotency_key` по regex; `occurred_at` через `parse_utc`, по умолчанию `now_utc()`.
- `add_event`: проверка `events_write` на `project`; при наличии ключа — `SELECT` по `(project, idempotency_key)` и возврат существующего; вставка в `events`.
- `get_events`: проверка `events_read` на `project`; `occurred_at >= from` и `occurred_at < to`; сортировка `occurred_at ASC, id ASC`; `json.loads` для `data`.

- [ ] **Step 4: Запустить тесты** — `uv run pytest tests/test_events.py tests/test_memory.py -v` → PASS.

- [ ] **Step 5: Закоммитить** — `git add app/service.py tests/test_events.py && git commit -m "add project events with idempotency key"`.

---

### Task 4: HTTP API

**Files:**
- Create: `app/schemas.py`, `app/api.py`, `app/main.py`
- Test: `tests/test_api.py`

**Interfaces:**
- Consumes: `service.*`, `auth.authenticate`, `db.open_db`, `db.init_db`, `AppError`.
- Produces:
  - `app/schemas.py`: `MemoryCreate(text, area, type, source=None)`, `MemoryUpdate(text=None, area=None, type=None)`, `EventCreate(project, type, data: dict, occurred_at=None, idempotency_key=None)` — все с `model_config = ConfigDict(extra="forbid")`, без доменной валидации (ею занимается `service`).
  - `app/api.py`: `router` (prefix `/v1`), `get_conn`, `get_client`.
  - `app/main.py`: `create_app(db_path: str | None = None) -> FastAPI` (по умолчанию путь из env `MEMORY_DB` или `db.DEFAULT_DB_PATH`; вызывает `db.init_db`; `app.state.db_path`; обработчики ошибок; лимит тела 1 МБ; роуты; MCP подключается в Task 5). Модульного `app = create_app()` нет — запуск через `uvicorn app.main:create_app --factory`.

- [ ] **Step 1: Написать падающие тесты API** — `tests/test_api.py`

Фикстура `api` создаёт `create_app(str(tmp_path / "t.db"))` и `TestClient`, ключи через `auth.create_client` в том же файле БД.

```python
def test_auth_required_and_healthz(api):
    # GET /healthz без токена → 200 {"status": "ok"}
    # GET /v1/memories без Authorization / с "Bearer nope" → 401, тело {"error": {"code": "unauthorized", ...}}

def test_memory_endpoints(api):
    # POST /v1/memories {"text": "...", "area": "relmar", "type": "decision"} → 201, source == имя клиента
    # GET /v1/memories?q=... → 200 {"items": [...], "limit": 20, "offset": 0}
    # GET /v1/memories?area=relmar&type=decision&limit=5&offset=0 → фильтры
    # PATCH /v1/memories/{id} {"type": "fact"} → 200; чужой id → 404; нет прав → 403; {} → 422 с конвертом ошибки

def test_event_endpoints(api):
    # POST /v1/events {project, type, data, idempotency_key} → 201; повтор → 200, тот же id
    # GET /v1/events?project=relmar&type=price_observed&from=...&to=... → 200, data — объект, не строка
    # GET /v1/events без project → 422; limit=501 → 422; неизвестное поле в теле → 422
    # POST /v1/events с телом > 1 МБ → 413 {"error": {"code": "payload_too_large", ...}}
```

- [ ] **Step 2: Запустить и убедиться, что тесты падают** — `uv run pytest tests/test_api.py -v` → FAIL.

- [ ] **Step 3: Реализовать `app/schemas.py`, `app/api.py`, `app/main.py`**

- `get_conn(request)` — `with db.open_db(request.app.state.db_path) as conn: yield conn`; `get_client(request, conn=Depends(get_conn))` — `auth.authenticate(conn, request.headers.get("authorization"))`.
- Эндпоинты: `POST /v1/memories` (201), `GET /v1/memories`, `PATCH /v1/memories/{memory_id}`, `POST /v1/events` (201 если `created`, иначе 200 через `Response`), `GET /v1/events` (query-параметр `from_` с `alias="from"`), `GET /healthz`.
- Обработчики: `AppError` → `JSONResponse(status_code=exc.status, content={"error": {"code": exc.code, "message": exc.message}})`; `RequestValidationError` → 422 `validation_error` с коротким текстом; middleware, отклоняющий `Content-Length > 1_000_000` с 413 `payload_too_large`.
- `PATCH`: передавать в сервис только `body.model_dump(exclude_unset=True)`.

- [ ] **Step 4: Запустить тесты** — `uv run pytest tests/test_api.py -v` → PASS.

- [ ] **Step 5: Закоммитить** — `git add app/schemas.py app/api.py app/main.py tests/test_api.py && git commit -m "add http api with bearer auth and error envelope"`.

---

### Task 5: MCP-сервер

**Files:**
- Create: `app/mcp_server.py`, `tests/test_mcp.py`
- Modify: `app/main.py`, `tests/conftest.py` (новый файл: фикстура живого сервера и помощники MCP-клиента)

**Interfaces:**
- Consumes: `service.*`, `auth.authenticate`, `db.open_db`, `AppError`, `create_app`.
- Produces:
  - `app/mcp_server.py`: `build_mcp(db_path: str) -> MCPServer`; инструменты `save_memory`, `search_memory`, `update_memory`, `add_event`, `get_events` (первый параметр `ctx: Context`, у `get_events` параметр `from_` с `Field(alias="from")`); ошибки `AppError` → `ToolError(message)`; возврат — те же dict/структуры, что у HTTP (`search_memory` и `get_events` возвращают `{"items", "limit", "offset"}`).
  - `tests/conftest.py`: фикстура `live_server(tmp_path)` → `(base_url, db_path)` (uvicorn в потоке на свободном порту 127.0.0.1, опрос `/healthz` до готовности); `mcp_call(base_url, token, tool, args, extra_headers=None) -> tuple[bool, Any]`; `mcp_list_tools(base_url, token, extra_headers=None) -> list[str]`.

- [ ] **Step 1: Добавить фикстуру и помощники в `tests/conftest.py`**

```python
@contextmanager
def _live(tmp_path):
    db_path = str(tmp_path / "live.db")
    app = create_app(db_path)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True); thread.start()
    wait_http(f"http://127.0.0.1:{port}/healthz")
    try:
        yield f"http://127.0.0.1:{port}", db_path
    finally:
        server.should_exit = True; thread.join(timeout=5)

def mcp_call(base_url, token, tool, args, extra_headers=None):
    async def run():
        headers = {"Authorization": f"Bearer {token}", **(extra_headers or {})}
        http_client = create_mcp_http_client(headers=headers)  # mcp.client.streamable_http
        async with http_client:
            async with streamable_http_client(base_url + "/mcp", http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(tool, args)
                    text = result.content[0].text if result.content else ""
                    try:
                        payload = json.loads(text)
                    except ValueError:
                        payload = text
                    return bool(result.isError), payload
    return asyncio.run(run())
```

- [ ] **Step 2: Написать падающие тесты MCP** — `tests/test_mcp.py`

```python
def test_mcp_lists_five_tools(live_server):
    # ключ opencode; mcp_list_tools(...) == ["save_memory","search_memory","update_memory","add_event","get_events"]

def test_mcp_save_in_one_session_search_in_another(live_server):
    # mcp_call(save_memory, {...}) → (False, {"id": ...})
    # новый вызов mcp_call(search_memory, {"q": ...}) находит запись

def test_mcp_auth_and_permissions(live_server):
    # phone: mcp_call(search_memory, {"q": "x"}) → isError True, текст про forbidden
    # без токена/с неверным токеном: подключение или initialize завершается ошибкой (HTTP 401)

def test_mcp_events_idempotency_and_from_alias(live_server):
    # add_event дважды с одним idempotency_key → одинаковый id
    # get_events {"project": "relmar", "from": "...", "to": "..."} → items за период

def test_mcp_accepts_public_host_header(live_server):
    # mcp_call(..., extra_headers={"Host": "memory.demyanovskiy.ru"}) → работает, не 421
```

- [ ] **Step 3: Запустить и убедиться, что тесты падают** — `uv run pytest tests/test_mcp.py -v` → FAIL.

- [ ] **Step 4: Реализовать `app/mcp_server.py` и смонтировать MCP в `app/main.py`**

- `MCPServer("memory", instructions=...)`: искать перед сохранением, сохранять по явному «запомни», не хранить пароли/токены, входящие — область `inbox`.
- Общий помощник инструмента: взять `ctx.headers or {}`, открыть `db.open_db(db_path)`, `auth.authenticate(conn, headers.get("authorization"))`, вызвать сервис; `AppError` → `raise ToolError(e.message) from e`.
- В `create_app`: `mcp = build_mcp(path)`; `lifespan` с `async with mcp.session_manager.run(): yield`; после `include_router` — `app.mount("/", mcp.streamable_http_app(streamable_http_path="/mcp", stateless_http=True, transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False)))` (защита выключена намеренно: авторизация Bearer, снаружи Caddy; иначе чужой `Host` даёт 421).

- [ ] **Step 5: Запустить тесты** — `uv run pytest tests/test_mcp.py -v` → PASS.

- [ ] **Step 6: Закоммитить** — `git add app/mcp_server.py app/main.py tests/conftest.py tests/test_mcp.py && git commit -m "add mcp server over streamable http"`.

---

### Task 6: CLI — ключи и бэкап

**Files:**
- Create: `app/cli.py`, `tests/test_cli.py`

**Interfaces:**
- Consumes: `db.init_db`, `db.open_db`, `auth.create_client/list_clients/revoke_client`, `AppError`.
- Produces: `main(argv: list[str] | None = None) -> int`; подкоманды:
  - `create-key --name NAME --scopes JSON` — печатает токен в stdout (один раз);
  - `list-keys` — строки `name<TAB>created_at<TAB>scopes-json`, без токенов и хэшей;
  - `revoke-key --name NAME`;
  - `backup` — копия через `sqlite3.Connection.backup` в `$MEMORY_BACKUP_DIR/memory-YYYYMMDD-HHMMSS.db` (по умолчанию `/data/backups`), удаляет `memory-*.db` старше 7 суток.
  - Путь БД — `$MEMORY_DB` (по умолчанию `/data/memory.db`). `if __name__ == "__main__": raise SystemExit(main())`.

- [ ] **Step 1: Написать падающие тесты CLI** — `tests/test_cli.py`

```python
def test_create_list_revoke_key(tmp_path, monkeypatch, capsys):
    # MEMORY_DB=tmp_path/"t.db"; main(["create-key","--name","phone","--scopes",'{"memory_write":["inbox"]}']) == 0
    # stdout.strip() — токен mem_..., он проходит auth.authenticate; повторное имя → 1 и "error:" в stderr
    # main(["list-keys"]) == 0: есть "phone" и scopes, нет токена и хэша
    # main(["revoke-key","--name","phone"]) == 0; токен больше не аутентифицируется; повторный revoke → 1
    # битый JSON/неизвестное право в --scopes → 1

def test_backup_copies_db_and_prunes_old(tmp_path, monkeypatch, capsys):
    # создать БД с записью, старый файл memory-old.db с mtime 8 дней назад и свежий memory-keep.db
    # main(["backup"]) == 0; в MEMORY_BACKUP_DIR есть memory-*.db с той же записью; старый удалён, свежий остался
```

- [ ] **Step 2: Запустить и убедиться, что тесты падают** — `uv run pytest tests/test_cli.py -v` → FAIL.

- [ ] **Step 3: Реализовать `app/cli.py`** (argparse; `AppError` и `ValueError` → сообщение `error: ...` в stderr и код 1; `backup` печатает путь созданной копии).

- [ ] **Step 4: Запустить тесты** — `uv run pytest tests/test_cli.py -v` → PASS.

- [ ] **Step 5: Закоммитить** — `git add app/cli.py tests/test_cli.py && git commit -m "add cli for keys and sqlite backups"`.

---

### Task 7: Сквозные сценарии приёмки

**Files:**
- Create: `tests/test_scenarios.py`

**Interfaces:**
- Consumes: `live_server`, `mcp_call`, `TestClient`, `create_app`, `auth.create_client`, `db.open_db`.

- [ ] **Step 1: Написать тесты трёх сценариев** — `tests/test_scenarios.py`

```python
def test_scenario_1_memory_between_chats(live_server):
    # MCP-сессия с ключом opencode: save_memory("сервер памяти живёт на vpn-admin", area="infra", type="fact")
    # новая MCP-сессия с ключом codex: search_memory(q="сервер памяти") находит эту запись

def test_scenario_2_phone_note_to_inbox(live_server):
    # HTTP с ключом phone: POST /v1/memories {"text":"идея для RELMAR","area":"inbox","type":"note"} → 201, source=="phone"
    # phone: GET /v1/memories → 403; POST с area="relmar" → 403
    # ключ opencode: PATCH /v1/memories/{id} {"area":"relmar","type":"decision"} → 200; поиск в relmar находит

def test_scenario_3_monitoring_history(live_server):
    # ключ relmar-monitor: 3 события price_observed за неделю + повтор одного с тем же idempotency_key
    # ключ codex: GET /v1/events?project=relmar&type=price_observed&from=...&to=... → 3 события по порядку, без дублей
    # тот же запрос через MCP get_events → те же 3 события
    # relmar-monitor: GET /v1/events?project=relmar → 403; GET /v1/memories → 403; POST событие в project="other" → 403
```

- [ ] **Step 2: Запустить и убедиться, что тесты проходят** — `uv run pytest tests/test_scenarios.py -v` → PASS (если падают — чинить код, а не ослаблять проверки).

- [ ] **Step 3: Закоммитить** — `git add tests/test_scenarios.py && git commit -m "add acceptance scenarios"`.

---

### Task 8: Docker, Compose и README

**Files:**
- Create: `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `README.md`

**Interfaces:**
- Produces: образ с `uvicorn app.main:create_app --factory` на порту 8000; compose-сервис `memory` в внешней сети `remnawave-network` без публикации портов.

- [ ] **Step 1: Создать файлы упаковки**

`Dockerfile`: `FROM python:3.12-slim`, `WORKDIR /app`, `COPY pyproject.toml ./`, `COPY app ./app`, `RUN pip install --no-cache-dir .`, `ENV MEMORY_DB=/data/memory.db MEMORY_BACKUP_DIR=/data/backups`, `EXPOSE 8000`, `CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]`.
`.dockerignore`: `.venv`, `.git`, `tests`, `docs`, `__pycache__`, `.pytest_cache`, `*.db*`.
`docker-compose.yml`: сервис `memory`, `build: .`, `container_name: memory`, `restart: unless-stopped`, `environment` с `MEMORY_DB` и `MEMORY_BACKUP_DIR`, тома `/opt/memory/data:/data` и `/opt/memory/backups:/data/backups`, `networks: [remnawave-network]`, healthcheck `python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"`, внешняя сеть `remnawave-network`.
`README.md`: запуск локально (`uv sync`, `uv run pytest`, `uv run uvicorn app.main:create_app --factory`), деплой на `vpn-admin`, блок Caddy для `memory.demyanovskiy.ru`, создание ключей и примеры scopes, cron бэкапа, восстановление (остановить контейнер, положить копию вместо `/opt/memory/data/memory.db`, удалить `-wal`/`-shm`, запустить), конфиги OpenCode V2 (`type: remote`, `oauth: false`, `headers.Authorization: "Bearer {env:MEMORY_TOKEN}"`) и Codex (`bearer_token_env_var = "MEMORY_TOKEN"`), сводка HTTP API и MCP.

- [ ] **Step 2: Проверить, что тесты не сломаны, и закоммитить** — `uv run pytest -v` → PASS; `git add Dockerfile .dockerignore docker-compose.yml README.md && git commit -m "add container packaging and deployment docs"`.

---

### Task 9: Живой деплой на `vpn-admin` и проверка

**Files:** сервер `vpn-admin` (`/opt/memory/*`, `/opt/remnawave/caddy/Caddyfile`, `/etc/cron.d/memory-backup`); при необходимости — правки `README.md`.

**Interfaces:**
- Consumes: собранный проект, DNS `memory.demyanovskiy.ru → 139.100.225.63` (уже резолвится, серое облако), доступ Gateway к `vpn-admin`.

- [ ] **Step 1: Подготовить сервер и доставить код**

На `vpn-admin`: `mkdir -p /opt/memory/data /opt/memory/backups`. Локально собрать `tar.gz` с `app/`, `pyproject.toml`, `Dockerfile`, `.dockerignore`, `docker-compose.yml`, `README.md` (без `.venv`, `.git`, тестов), передать через Gateway (`execute_command` со `stdin` → `base64 -d > /opt/memory/release.tar.gz`; если base64 длиннее лимита stdin, передавать частями) и распаковать в `/opt/memory/`.

- [ ] **Step 2: Собрать и запустить контейнер**

`cd /opt/memory && docker compose build && docker compose up -d`; проверить `docker ps` (статус healthy) и `docker exec caddy wget -qO- http://memory:8000/healthz` → `{"status": "ok"}`.

- [ ] **Step 3: Подключить Caddy**

Сделать копию `/opt/remnawave/caddy/Caddyfile`, добавить блок

```
memory.demyanovskiy.ru {
    encode
    request_body {
        max_size 1MB
    }
    reverse_proxy memory:8000
}
```

проверить `docker exec caddy caddy validate --config /etc/caddy/Caddyfile`, выполнить `docker exec caddy caddy reload --config /etc/caddy/Caddyfile`; с локальной машины `GET https://memory.demyanovskiy.ru/healthz` → 200 `{"status":"ok"}` (сертификат Caddy выпускает сам).

- [ ] **Step 4: Создать ключи, не светя их в чате**

Создать ключи `opencode`, `codex` (`memory_read/write: ["*"]`, `events_read: ["*"]`), `phone` (`memory_write: ["inbox"]`), `relmar-monitor` (`events_write: ["relmar"]`), записать токены в `/opt/memory/keys.env` с правами `600`; в вывод команд и чат токены не печатать. Проверить `list-keys`.

- [ ] **Step 5: Настроить бэкап**

Создать `/etc/cron.d/memory-backup` с `0 4 * * * root docker exec memory python -m app.cli backup`; выполнить бэкап вручную; убедиться, что в `/opt/memory/backups/` появился `memory-*.db` и в нём есть данные.

- [ ] **Step 6: Живая приёмка**

На сервере (токены читаются из `/opt/memory/keys.env`, в вывод не попадают): HTTP-сценарии 2 и 3 через `curl` к `https://memory.demyanovskiy.ru` (заметка в inbox, события `price_observed` в проекте `acceptance`, выборка за период, повторы с `idempotency_key`); MCP-сценарий 1 и 3 — MCP-клиентом по HTTPS с ключом `opencode`/`codex`. Локально: прописать ключ `opencode` в переменную окружения `MEMORY_TOKEN` и сервер `memory` в глобальный `opencode.jsonc` (раздел `mcp.servers`, `type: remote`, `url: https://memory.demyanovskiy.ru/mcp`, `oauth: false`, `headers.Authorization: "Bearer {env:MEMORY_TOKEN}"`), проверить `opencode mcp list` → `connected`. Codex на машине не установлен — его конфиг остаётся в README.

- [ ] **Step 7: Финальная проверка и коммит**

`uv run pytest -v` → PASS; `git status` чистый (секретов и данных в репозитории нет); при правках README — коммит.
