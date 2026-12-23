# Сервис личной памяти

Один процесс FastAPI + SQLite: HTTP API `/v1/*`, MCP Streamable HTTP `/mcp` и `/healthz`.
Полная спецификация — `docs/superpowers/specs/2026-12-21-personal-memory-design.md`; экономия токенов MCP и sync — `docs/superpowers/specs/2026-12-23-mcp-token-efficiency-design.md`.

## Локально

```bash
uv sync
uv run pytest
uv run uvicorn app.main:create_app --factory --port 8000
```

По умолчанию БД лежит в `/data/memory.db`; для локального запуска задайте `MEMORY_DB=./memory.db` и `MEMORY_BACKUP_DIR=./backups`.

Ключи создаются только CLI на сервере (или локально с тем же `MEMORY_DB`):

```bash
uv run python -m app.cli create-key --name opencode --scopes '{"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"]}'
uv run python -m app.cli create-key --name phone --scopes '{"memory_write": ["inbox"]}'
uv run python -m app.cli create-key --name relmar-monitor --scopes '{"events_write": ["relmar"]}'
uv run python -m app.cli list-keys
uv run python -m app.cli revoke-key --name phone
uv run python -m app.cli backup
```

Токен печатается один раз при создании; в БД хранится только SHA-256. Права (`scopes`): `memory_read`, `memory_write` (области памяти), `events_read`, `events_write` (проекты); значения — список слагов или `["*"]`, отсутствующий раздел = нет доступа.

## Деплой на `vpn-admin`

DNS: A-запись `memory.demyanovskiy.ru → 139.100.225.63` (DNS only).

```bash
# на сервере
mkdir -p /opt/memory/data /opt/memory/backups
# доставить Dockerfile, .dockerignore, docker-compose.yml, pyproject.toml, uv.lock, app/ в /opt/memory/
cd /opt/memory && docker compose build && docker compose up -d
docker ps                       # memory healthy
docker exec caddy wget -qO- http://memory:8000/healthz
```

Контейнер подключён к внешней сети `remnawave-network` и не публикует порты на хост.

### Caddy

В `/opt/remnawave/caddy/Caddyfile` добавить блок и перезагрузить конфиг без простоя:

```
memory.demyanovskiy.ru {
    encode
    request_body {
        max_size 1MB
    }
    reverse_proxy memory:8000
}
```

```bash
docker exec caddy caddy validate --config /etc/caddy/Caddyfile
docker exec caddy caddy reload --config /etc/caddy/Caddyfile
curl -s https://memory.demyanovskiy.ru/healthz   # {"status":"ok"}
```

Сертификат Caddy выпускает сам.

### Ключи

Создать ключи CLI внутри контейнера, токены сохранить в менеджер паролей и в переменные окружения клиентов (в репозиторий и конфиги токены не попадают):

```bash
docker exec memory python -m app.cli create-key --name opencode --scopes '{"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"]}'
docker exec memory python -m app.cli create-key --name codex --scopes '{"memory_read": ["*"], "memory_write": ["*"], "events_read": ["*"]}'
docker exec memory python -m app.cli create-key --name phone --scopes '{"memory_write": ["inbox"]}'
docker exec memory python -m app.cli create-key --name relmar-monitor --scopes '{"events_write": ["relmar"]}'
docker exec memory python -m app.cli list-keys
```

### Бэкапы

Cron на хосте (`/etc/cron.d/memory-backup`):

```
0 4 * * * root docker exec memory python -m app.cli backup
```

`backup` делает согласованную копию через SQLite backup API в `/data/backups/memory-YYYYMMDD-HHMMSS.db` (на хосте `/opt/memory/backups/`) и удаляет копии старше 7 дней.

Восстановление: остановить контейнер (`cd /opt/memory && docker compose stop memory`), положить выбранную копию вместо `/opt/memory/data/memory.db`, удалить `/opt/memory/data/memory.db-wal` и `/opt/memory/data/memory.db-shm`, запустить (`docker compose start memory`), проверить `/healthz`.

## HTTP API

Все `/v1/*` требуют `Authorization: Bearer <token>`. Ошибки: `{"error": {"code": "...", "message": "..."}}` (401 `unauthorized`, 403 `forbidden`, 404 `not_found`, 413 `payload_too_large`, 422 `validation_error`, 500 `internal_error`). Тело запроса ≤ 1 МБ.

| Операция | Запрос | Ответ |
| --- | --- | --- |
| Сохранить память | `POST /v1/memories` `{text, area, type, source?}` | 201, запись |
| Найти память | `GET /v1/memories?q=&area=&type=&updated_since=&limit=&offset=&compact=` | 200, `{items, limit, offset}` |
| Обновить память | `PATCH /v1/memories/{id}` `{text?, area?, type?}` | 200, запись |
| Добавить событие | `POST /v1/events` `{project, type, data, occurred_at?, idempotency_key?}` | 201 новое / 200 повтор по ключу |
| Получить события | `GET /v1/events?project=&type=&from=&to=&limit=&offset=&compact=` | 200, `{items, limit, offset}` |
| Пакетный sync | `POST /v1/sync` `{memories?: [...], events?: [...]}` | 200, `{memories: [{key,id,status}], events: [{id,status,idempotency_key?}]}` |
| Здоровье | `GET /healthz` (без ключа) | 200, `{"status":"ok"}` |

- Память: `type` ∈ `fact` / `decision` / `note`; `q` — буквальная подстрока (FTS5 trigram, для запросов < 3 символов — `LIKE`); без `q` — свежие сверху; `limit` 1..100 (по умолчанию 20). `updated_since` — строгий фильтр `updated_at >`, при отсутствии `q` сортировка по возрастанию для инкрементального чтения. `compact=true` убирает `source`/`created_at`, оставляет `key` при наличии и режет текст до 400 символов (`truncated: true`).
- События: `data` — JSON-объект; `from` включительно, `to` исключительно; сортировка `occurred_at ASC, id ASC`; `limit` 1..500 (по умолчанию 100); повтор `idempotency_key` в проекте возвращает первое событие. `compact=true` убирает `source` и `created_at`.
- Sync: память upsert по `(area, key)` (ключ `[A-Za-z0-9._:-]{1,128}`), статусы `created`/`updated`/`unchanged`; событие идемпотентно по `idempotency_key`, статусы `created`/`existing`; до 200 памяти и 500 событий за запрос; ошибка любого элемента отклоняет весь батч, права проверяются по `area`/`project`.
- Время — ISO 8601 с часовым поясом, хранится и возвращается в UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).

## MCP

`POST/GET/DELETE https://memory.demyanovskiy.ru/mcp` — Streamable HTTP, stateless, тот же Bearer-ключ (без ключа — 401). Инструменты: `save_memory(text, area, type, source?)`, `search_memory(q?, area?, type?, updated_since?, limit?, offset?, compact?)`, `update_memory(id, text?, area?, type?)`, `add_event(project, type, data, occurred_at?, idempotency_key?)`, `get_events(project, type?, from?, to?, limit?, offset?, compact?)`, `sync(memories?, events?)`. Ответы MCP по умолчанию компактные: `save_memory`/`update_memory` не возвращают `text`, `add_event` не возвращает `data` (есть `created`), `search_memory` режет текст до 400 символов (`compact=false` — полные записи, `limit` по умолчанию 10), `get_events` без `source`/`created_at` (`compact=false` — полные, `limit` по умолчанию 20). Ошибки прав/валидации — `isError: true`.

### OpenCode V2

Глобальный `opencode.jsonc`, токен — в переменной окружения `MEMORY_TOKEN`:

```jsonc
{
  "mcp": {
    "servers": {
      "memory": {
        "type": "remote",
        "url": "https://memory.demyanovskiy.ru/mcp",
        "oauth": false,
        "headers": { "Authorization": "Bearer {env:MEMORY_TOKEN}" }
      }
    }
  }
}
```

### Codex CLI

`~/.codex/config.toml`, токен — в `MEMORY_TOKEN`:

```toml
[mcp_servers.memory]
url = "https://memory.demyanovskiy.ru/mcp"
bearer_token_env_var = "MEMORY_TOKEN"
```

Клиент, умеющий только stdio, подключается через мост на своей стороне (в v1 не поставляется). Телефон и скрипты ходят обычными HTTP-запросами к `/v1/*`.
