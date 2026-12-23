# PROGRESS — сервер персональной памяти

Обновлено: 2026-12-23. Ветка `main`. Task 9 выполнен; добавлены оптимизация MCP v1.1 (Task 10) и OAuth 2.1 для ChatGPT (Task 11).

## Что реализовано

- Task 11 (OAuth 2.1 для ChatGPT):
  - статические Bearer-ключи для OpenCode/Codex/телефона/скриптов сохранены; для ChatGPT добавлен встроенный OAuth 2.1 (один владелец, пароль в PBKDF2-хеше `MEMORY_OAUTH_PASSWORD_HASH`, PKCE S256, DCR только с redirect URI на `chatgpt.com`, клиент памяти `chatgpt`);
  - discovery `/.well-known/oauth-protected-resource` и `/.well-known/oauth-authorization-server`, `POST /oauth/register`, `GET/POST /oauth/authorize`, `POST /oauth/token` (authorization_code + refresh_token с ротацией); `WWW-Authenticate` с `resource_metadata` на 401 для `/mcp`;
  - схема БД v3: таблицы `oauth_clients`, `oauth_codes`, `oauth_tokens` с каскадным удалением при `revoke-key`; в БД только SHA-256 хеши кодов/токенов; смена/удаление `MEMORY_OAUTH_PASSWORD_HASH` инвалидирует все OAuth-сессии;
  - CLI: `hash-password`, `create-oauth-client`; OAuth access-токены принимаются в `auth.authenticate`, поэтому `/v1/*` и MCP работают с `source="chatgpt"` и обычными проверками `scopes`;
  - спека `docs/superpowers/specs/2026-12-23-mcp-oauth-chatgpt-design.md`, план `docs/superpowers/plans/2026-12-23-mcp-oauth-chatgpt.md`, тесты `tests/test_oauth.py` и обновления существующих (49 passed);
  - усиление после ревью: ограничение итераций PBKDF2, лимит redirect URI (5) и регистраций (20) с очисткой истёкших кодов/токенов, throttle входа (5 ошибок → 429), проверка пароля в threadpool, generic-ошибка authorize, кавычки в `oauth.env`;
  - деплой на `vpn-admin`: бэкап `memory-20261223-004008.db`, образ собран, БД мигрирована до v3, `oauth.env` (chmod 600) и клиент `chatgpt` созданы, контейнер healthy; живая HTTPS-проверка discovery, 401 `WWW-Authenticate`, DCR, authorize, token, refresh-ротация и MCP `tools/list` — PASS; пароль владельца передан вне чата и на сервере не хранится.

- Task 10 (экономия токенов MCP):
  - MCP-ответы по умолчанию компактные: `save_memory`/`update_memory` без эха `text`, `add_event` без эха `data` (с `created`), `search_memory` режет текст до 400 символов с фрагментом вокруг `q` и `limit=10`, `get_events` без `source`/`created_at` и `limit=20`; `compact=false` возвращает полные данные.
  - `updated_since` (строгое `updated_at >`) для памяти в HTTP и MCP; без `q` сортировка по возрастанию для инкрементального чтения.
  - `POST /v1/sync` и MCP `sync`: пакетный upsert памяти по `(area, key)` (статусы `created`/`updated`/`unchanged`, без поднятия `updated_at` при совпадении) и событий по `idempotency_key` (`created`/`existing`); лимиты 200/500, атомарная валидация и проверка прав до записи.
  - Схема БД v2: `memories.key`, уникальный индекс `(area, key)`; миграция v1→v2 в `init_db`.
  - Спека: `docs/superpowers/specs/2026-12-23-mcp-token-efficiency-design.md`; тесты: `tests/test_sync.py` и обновления существующих (34 passed).
  - Живой деплой v1.1 на `vpn-admin` (коммит `31a1f42`): бэкап `memory-20261223-001045.db`, образ пересобран, контейнер healthy, схема v2 (`user_version=2`, 4 клиента); HTTPS-проверки HTTP/MCP sync, compact и `updated_since` для памяти и событий — PASS; тестовые записи удалены (`memories=0`, `events=0`, FTS integrity ok).

- Task 1–4: каркас, SQLite-схема (FTS5 trigram), ключи/scopes (`app/auth.py`), сервис памяти и событий (`app/service.py`), HTTP API `/v1/*` + `/healthz` (`app/api.py`, `app/main.py`, `app/schemas.py`).
- Task 5 (коммит `9498cd3`): MCP Streamable HTTP `/mcp` (`app/mcp_server.py`) с пятью инструментами; HTTP-middleware на `/mcp` проверяет Bearer и отдаёт 401 в общем конверте ошибок; DNS-rebinding защита выключена для работы за Caddy.
- Task 6 (коммит `6a81822`): CLI `python -m app.cli` — `create-key`, `list-keys`, `revoke-key`, `backup` (копия через `sqlite3.backup`, хранение 7 дней, env `MEMORY_DB`/`MEMORY_BACKUP_DIR`).
- Task 7 (коммиты `622036c`, `98a9df1`): `tests/test_scenarios.py` — три сквозных сценария приёмки (память между чатами через MCP, голосовая заметка phone → inbox → перенос в relmar, история мониторинга relmar с идемпотентностью). Попутно исправлены два бага HTTP-слоя: явный `conn.commit()` до ответа (yield-зависимость закрывается после ответа) и `check_same_thread=False` для SQLite-соединения (sync-зависимости и обработчики в разных потоках threadpool).
- Task 8 (коммит `631a6fd`): `Dockerfile` (python:3.12-slim, `uvicorn app.main:create_app --factory` на 8000), `.dockerignore`, `docker-compose.yml` (сервис `memory`, сеть `remnawave-network` внешняя, тома `/opt/memory/{data,backups}`, healthcheck), `README.md`.
- Ревью ветки субагентом и исправления (коммит после `631a6fd`):
  - лимит тела 1 МБ теперь считает реальные байты (ASGI middleware `BodyLimitMiddleware`), chunked-запрос >1 МБ → 413; есть тест;
  - `add_event` ловит `sqlite3.IntegrityError` при гонке одинакового `idempotency_key` и возвращает первое событие; тест с потоками;
  - `Dockerfile` ставит зависимости по `uv.lock` (`uv sync --frozen --no-dev`);
  - граничные значения: `offset` > 2^63−1 → 422, огромный `id` → 404, переполнение даты → 422; явный `null` в PATCH → 422; `/docs`, `/redoc`, `/openapi.json` отключены.
- Task 9: живой деплой на `vpn-admin`:
  - код в `/opt/memory` (по `uv.lock`), образ собран, контейнер `memory` healthy, порты не опубликованы;
  - Caddy: бэкап `/opt/remnawave/caddy/Caddyfile.bak.*`, блок `memory.demyanovskiy.ru` с `encode`, `request_body { max_size 1MB }`, `reverse_proxy memory:8000`; validate + reload, HTTPS-сертификат Let's Encrypt, `GET /healthz` → 200;
  - ключи `opencode`, `codex`, `phone`, `relmar-monitor` в `/opt/memory/keys.env` (chmod 600), `list-keys` показывает 4 клиента;
  - cron `/etc/cron.d/memory-backup` (`0 4 * * * root docker exec memory python -m app.cli backup`), ручной бэкап `memory-20261222-142146.db` проверен (clients 4);
  - живая приёмка по HTTPS: HTTP-сценарии 2 и 3 (15 проверок) и MCP-сценарии 1 и 3 (34 проверки) — PASS; тестовые записи удалены, БД: clients 4, memories 0, events 0, FTS integrity-check ok;
  - локально `MEMORY_TOKEN` установлен в пользовательскую переменную окружения из ключа `opencode` (значение не выводилось); `opencode.json` содержит сервер `memory`;
  - временный SSH-ключ развёртывания и временные файлы удалены.

## Принятые решения

- `get_events` в MCP принимает алиас `from`; ошибки инструментов — `ToolError("<code>: <message>")`.
- `add_event` через MCP возвращает само событие без флага `created` (как HTTP-тело).
- В CLI ошибки (`AppError`, `ValueError`, `sqlite3.Error`, `OSError`) печатаются как `error: ...` в stderr с кодом возврата 1; `backup` не создаёт БД, если её нет.
- HTTP-обработчики записи коммитят явно до ответа (`conn.commit()`), потому что FastAPI закрывает yield-зависимости после отправки ответа.
- В глобальный `~/.config/opencode/opencode.json` добавлен сервер `memory` (`type: remote`, `url: https://memory.demyanovskiy.ru/mcp`, `oauth: false`, `Authorization: Bearer {env:MEMORY_TOKEN}`).
- Gateway MCP в OpenCode подвисает на синхронных job-вызовах; для деплоя использовался временный локальный HTTP-клиент к `https://trygateway.sh/mcp` (вне репозитория, удалён) и прямой SSH с временным ключом (ключ удалён с сервера и локально).
- `opencode mcp list` после деплоя показывает закэшированный статус `memory` с ошибкой TLS-пробы до деплоя (вызов отвечает ~0.2 с и не делает сетевых запросов); нужен перезапуск OpenCode, чтобы подхватились `MEMORY_TOKEN` и новый сертификат.

## Проверки

- `uv run pytest -q`: 62 passed (после Task 11).
- `tests/test_scenarios.py` прогнан 15 раз подряд после фиксов — 0 падений.
- Живая приёмка v1 на `vpn-admin`: HTTP-сценарии 2 и 3 — 15/15 PASS; MCP-сценарии 1 и 3 — 34/34 PASS; `https://memory.demyanovskiy.ru/healthz` → 200.
- Живая проверка v1.1 на `vpn-admin`: HTTP и MCP `sync` (создание/повтор/unchanged/existing), компактные ответы, `updated_since`, события через `relmar-monitor` — PASS.
- После очистки тестовых записей: `clients=4`, `memories=0`, `events=0`, FTS integrity-check ok, `user_version=2`.
- После деплоя Task 11: `clients=5` (добавлен `chatgpt`), `memories=0`, `events=0`, `user_version=3`, `https://memory.demyanovskiy.ru/healthz` → 200.
- Живая OAuth-проверка на `vpn-admin`: discovery 200, `/mcp` без токена 401 с `resource_metadata`, DCR 201, authorize form 200 и submit 302, token 200, refresh 200, MCP `tools/list` отдаёт 6 инструментов.
- Ручной бэкап через CLI создан и открывается; cron-запуск в 04:00 не дожидались.

## Что осталось

- Пользователю: подключить ChatGPT по OAuth (`chatgpt.com/plugins` → Add custom MCP server → `https://memory.demyanovskiy.ru/mcp` → OAuth) с паролем владельца; перенести пароль в менеджер паролей и удалить локальный файл.
- Перезапустить OpenCode (чтобы подхватить пользовательский `MEMORY_TOKEN` и сбросить кэш статуса MCP) и убедиться, что `memory` в `/mcps` / `opencode mcp list` стал connected.
- Удалить старый GitHub-репозиторий `EnterGodMode23/default-project` после выдачи scope `delete_repo` (или вручную в веб-интерфейсе).
- Локальный Docker недоступен — сборка образа проверялась только на `vpn-admin`.
- Codex на машине не установлен — его конфиг остаётся в README.

## С какого места продолжать

Код v1.1 закоммичен и запушен в `main` (`31a1f42`), задеплоен и проверен на `vpn-admin`. Осталось перезапустить OpenCode и проверить подключение `memory`; старый репозиторий удалить после `gh auth refresh -h github.com -s delete_repo`.
