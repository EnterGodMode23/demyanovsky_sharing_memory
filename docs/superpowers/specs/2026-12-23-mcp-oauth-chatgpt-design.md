# OAuth 2.1 для ChatGPT и мультиклиентский доступ к памяти

Дата: 2026-12-23
Статус: на согласовании

## Зачем

Одной личной памятью (`https://memory.demyanovskiy.ru`) пользуются несколько клиентов: OpenCode, Codex, телефон, ChatGPT и, возможно, новые. Статические Bearer-ключи уже дают независимые права и отзыв для OpenCode, Codex, скриптов и HTTP-клиентов на телефоне. ChatGPT их использовать не может: он не отправляет произвольные API-ключи и ожидает OAuth 2.1 (варианты `OAuth`, `No authentication`, `OAuth or no authentication`).

Цель — оставить статические ключи как есть и добавить OAuth 2.1 на тот же сервер, чтобы ChatGPT (веб и мобильное приложение) подключался к `/mcp` по OAuth. Пользователь один — владелец сервиса.

## Цели

- ChatGPT подключается к `https://memory.demyanovskiy.ru/mcp` через **Add custom MCP server → Authentication: OAuth**.
- OpenCode, Codex, телефонные HTTP-клиенты и скрипты продолжают работать со статическими Bearer-ключами без изменений.
- Права ChatGPT задаются отдельным клиентом `chatgpt` в существующей таблице `clients` и отзываются существующей командой `revoke-key`.
- OAuth-токены принимаются везде, где сейчас принимаются статические ключи: `/v1/*` и `/mcp`, включая проверку `scopes` и поле `source`.
- Секреты не попадают в репозиторий, логи и чат.

## Не цели

- Много пользователей, регистрация, роли, вход через Google/Telegram и т.п.
- OAuth-провайдер для OpenCode/Codex/других клиентов: им достаточно статических ключей.
- Веб-интерфейс управления токенами, удаление/редактирование записей памяти, CORS.
- Изменение API памяти/событий и MCP-инструментов (`save_memory`, `sync` и т.д.).

## Подходы

1. **Встроенный OAuth 2.1 в сервис + статические ключи для остальных (выбран).**
   Плюсы: нет внешних сервисов и аккаунтов, один контейнер, всё в текущей SQLite/БД, права и отзыв через уже привычный `clients`/`cli`. Минусы: нужно аккуратно реализовать OAuth-эндпоинты и PKCE; объём — новая таблица/несколько таблиц, ~200–300 строк кода и тесты.
2. **Внешний IdP (Auth0/Stytch/Keycloak/Authentik).**
   Плюсы: проверенная реализация OAuth, меньше своей криптографии. Минусы: внешний аккаунт или ещё один контейнер, настройка discovery/audience/redirect URI, лишняя инфраструктура на `vpn-admin`; для одного пользователя избыточно.
3. **Secure MCP Tunnel + локальный мост с `MEMORY_TOKEN`.**
   Плюсы: не менять сервер. Минусы: ПК должен быть постоянно включён, нужен клиент туннеля и доступ к нему в аккаунте/воркспейсе, это не даёт нормального доступа с телефона без ПК.
4. **Отдельный `/mcp` без авторизации.**
   Не рассматриваем: любой, кто узнает URL, получит доступ к личной памяти и записи.

Выбран подход 1.

## Архитектура

Всё остаётся в одном FastAPI-приложении и одном SQLite-файле. Добавляются:

- discovery-эндпоинты OAuth;
- HTML-форма входа владельца;
- выдача и обновление непрозрачных токенов;
- динамическая регистрация OAuth-клиента (DCR) с ограничением redirect URI только на ChatGPT;
- расширение `auth.authenticate()` для OAuth access-токенов.

### Роли и идентичность

- **Владелец** один. Вход в OAuth-окне — по длинному паролю, хеш которого лежит в переменной окружения `MEMORY_OAUTH_PASSWORD_HASH` (не в БД и не в репозитории). Хеш — `pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>` (stdlib `hashlib.pbkdf2_hmac`), проверка через `hmac.compare_digest`. В production пароль генерируется длинным случайным (≥ 32 байта энтропии) и хранится только у владельца.
- **OAuth-клиент ChatGPT** динамически регистрируется через DCR (RFC 7591) и получает `client_id` без секрета (public client + PKCE). Регистрация разрешена только для redirect URI на `https://chatgpt.com/...`, чтобы чужие приложения не могли зарегистрироваться.
- **Клиент памяти `chatgpt`** — обычная строка в `clients` с правами (`scopes`). Создаётся админом новой CLI-командой; статический Bearer-токен для неё не выдаётся (в `key_hash` пишется случайное недоступное значение). OAuth-токены ссылаются на `clients.name = 'chatgpt'`; при отзыве клиента каскадно удаляются его токены, коды и OAuth-регистрации.

### Схема БД (v3)

`SCHEMA_VERSION = 3`; для существующих БД v1/v2 добавляется `MIGRATION_3`, создающая только новые таблицы (существующие таблицы не перестраиваются).

```sql
CREATE TABLE oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_name TEXT NOT NULL REFERENCES clients(name) ON DELETE CASCADE,
    name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,  -- JSON-массив
    created_at TEXT NOT NULL
);

CREATE TABLE oauth_codes (
    code_hash TEXT PRIMARY KEY,
    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    client_name TEXT NOT NULL REFERENCES clients(name) ON DELETE CASCADE,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    resource TEXT,
    password_fingerprint TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE oauth_tokens (
    token_hash TEXT PRIMARY KEY,
    oauth_client_id TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
    client_name TEXT NOT NULL REFERENCES clients(name) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
    password_fingerprint TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX oauth_tokens_client_name ON oauth_tokens(client_name);
```

В БД хранятся только SHA-256 хеши кодов и токенов. Права берутся из `clients.scopes` по `client_name`, а не из OAuth-запроса: админ задаёт их один раз, отзыв и изменение прав действуют на все выданные токены.

`password_fingerprint` — первые 16 hex-символов SHA-256 от текущей строки `MEMORY_OAUTH_PASSWORD_HASH`. Он записывается в код и токены и сверяется при обмене кода, обновлении и каждой аутентификации по OAuth-токену. Смена или удаление `MEMORY_OAUTH_PASSWORD_HASH` сразу инвалидирует все существующие OAuth-коды и токены (статические Bearer-ключи не затрагиваются). Это делает ротацию пароля владельца полноценным «разлогином» ChatGPT без ручного `revoke-key`.

### Эндпоинты

`MEMORY_PUBLIC_URL` (по умолчанию `https://memory.demyanovskiy.ru`) — внешний базовый URL для metadata, redirect и проверки `resource`.

- `GET /.well-known/oauth-protected-resource` — RFC 9728:
  ```json
  {
    "resource": "https://memory.demyanovskiy.ru",
    "authorization_servers": ["https://memory.demyanovskiy.ru"],
    "scopes_supported": ["memory_read", "memory_write", "events_read", "events_write"]
  }
  ```
- `GET /.well-known/oauth-authorization-server` — RFC 8414:
  `issuer`, `authorization_endpoint`, `token_endpoint`, `registration_endpoint`,
  `response_types_supported: ["code"]`,
  `grant_types_supported: ["authorization_code", "refresh_token"]`,
  `token_endpoint_auth_methods_supported: ["none"]`,
  `code_challenge_methods_supported: ["S256"]`, `scopes_supported`.
  CIMD не рекламируем (`client_id_metadata_document_supported` отсутствует); ChatGPT использует DCR.
- `POST /oauth/register` — DCR: принимает `redirect_uris`, `client_name`, при необходимости `grant_types`/`response_types`/`token_endpoint_auth_method`. Разрешает только два вида redirect URI:
  - точный `https://chatgpt.com/connector_platform_oauth_redirect`;
  - `https://chatgpt.com/connector/oauth/<id>`, где `<id>` — один сегмент пути `[A-Za-z0-9_-]{1,128}` (без `/`, `?`, `#`, `@`, порта и других хостов).
  Возвращает `client_id`, `redirect_uris`, `client_name`, `token_endpoint_auth_method: "none"`, `grant_types`, `response_types`, `client_id_issued_at`. Требует, чтобы клиент памяти `chatgpt` существовал, иначе 503/ошибка конфигурации.
- `GET /oauth/authorize` — проверяет `response_type=code`, `client_id`, точное совпадение `redirect_uri` с зарегистрированным, `code_challenge` + `code_challenge_method=S256`, `state`, `scope`, `resource`. Если `resource` передан, допустимы `MEMORY_PUBLIC_URL` или `MEMORY_PUBLIC_URL + "/mcp"`. Возвращает простую HTML-страницу с паролем и скрытыми полями (без внешних ресурсов, с экранированием, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`). Если OAuth не настроен (`MEMORY_OAUTH_PASSWORD_HASH` пуст или клиента `chatgpt` нет) — 503 с понятным текстом.
- `POST /oauth/authorize` — `application/x-www-form-urlencoded` (разбирается stdlib `urllib.parse`, без новой зависимости `python-multipart`). Неверный пароль → 401 и та же форма без редиректа. Верный → одноразовый код (5 минут), в БД только хеш; 302 на `redirect_uri` с `code` и исходным `state`.
- `POST /oauth/token` — `application/x-www-form-urlencoded`, OAuth-ошибки в формате `{"error": "...", "error_description": "..."}`:
  - `grant_type=authorization_code`: проверяет хеш кода, срок, `used_at IS NULL`, совпадение `oauth_client_id`, `redirect_uri`, `resource`, PKCE (`BASE64URL(SHA256(code_verifier)) == code_challenge`); помечает код использованным. Возвращает `access_token` (TTL 1 час, префикс `mem_oa_`), `refresh_token` (TTL 30 дней, префикс `mem_or_`), `token_type: "Bearer"`, `expires_in: 3600`, `scope` (ключи прав клиента `chatgpt`). Повтор кода → `invalid_grant`.
  - `grant_type=refresh_token`: проверяет refresh-токен, срок, `kind='refresh'` и `password_fingerprint`, ротирует его (старый удаляется, выдаётся новая пара access+refresh) в одной транзакции; повтор старого → `invalid_grant`.
  - Ответы с `Cache-Control: no-store`.

**Параметр `scope`.** `scopes_supported` в metadata перечисляет все четыре права, но реальные права всегда берутся из `clients.scopes`. В `authorize`/`token` переданный `scope` может содержать только известные имена прав (иначе `invalid_scope`); отсутствующие у клиента `chatgpt` права не ошибка — они просто не выдаются. В ответе `token` поле `scope` — отсортированный список ключей прав, реально настроенных у клиента `chatgpt`. Запрошенный `scope` никогда не расширяет права и отдельно в токене не хранится.

**Срок refresh-токена.** Скользящий: каждая ротация выдаёт новый refresh-токен на 30 дней с момента ротации. Пока ChatGPT периодически обновляет токен, подключение живёт без повторного ввода пароля; доступ отзывается через `revoke-key --name chatgpt` или смену `MEMORY_OAUTH_PASSWORD_HASH`. Access-токен всегда живёт 1 час.

Логин-сессия и cookie не используются: пароль вводится при каждой авторизации, а ChatGPT дальше пользуется access/refresh-токенами.

### Интеграция с авторизацией

`auth.authenticate(conn, authorization)`:

1. Как сейчас: ищет SHA-256 статического ключа в `clients.key_hash`.
2. Если не найден — ищет SHA-256 токена в `oauth_tokens` с `kind='access'`, `expires_at > now` и `password_fingerprint`, совпадающим с текущим `MEMORY_OAUTH_PASSWORD_HASH`; подтягивает `clients` по `client_name` и возвращает тот же `Client(id, name, scopes)`. Если `MEMORY_OAUTH_PASSWORD_HASH` не задан, OAuth-токены не принимаются.
3. Иначе — `401 unauthorized`.

`/v1/*` и MCP-инструменты продолжают вызывать тот же `authenticate`, поэтому проверка `scopes`, `source = client.name` (`chatgpt`) и все существующие ошибки работают без изменений.

Для `/mcp` middleware при `401` добавляет заголовок:

```
WWW-Authenticate: Bearer resource_metadata="<MEMORY_PUBLIC_URL>/.well-known/oauth-protected-resource"
```

(тело ошибки остаётся прежним JSON). Остальные ответы не меняются.

### CLI

- `python -m app.cli create-oauth-client --name chatgpt --scopes '<json>'` — создаёт строку в `clients` без выдачи статического токена (в `key_hash` — случайное значение с префиксом `oauth-disabled:`), печатает подтверждение без секретов.
- `python -m app.cli revoke-key --name chatgpt` — без изменений; каскадно удаляет OAuth-токены, коды и регистрации.
- `python -m app.cli hash-password` — читает пароль из stdin (в интерактивном режиме — без эха, дважды) и печатает строку хеша для `MEMORY_OAUTH_PASSWORD_HASH`. Пароль не печатается и не логируется. Для тестов/автоматизации достаточно передачи через stdin.

### Конфигурация и деплой

- `MEMORY_PUBLIC_URL` — внешний URL (в compose можно зафиксировать `https://memory.demyanovskiy.ru`).
- `MEMORY_OAUTH_PASSWORD_HASH` — хеш пароля владельца; на сервере кладётся в `/opt/memory/oauth.env` (`chmod 600`) и подключается в `docker-compose.yml` через `env_file`. В репозиторий и чат не попадает.
- На сервере после миграции: `create-oauth-client --name chatgpt --scopes '{"memory_read":["*"],"memory_write":["*"],"events_read":["*"]}'` (права можно сузить/расширить, пересоздав клиента).
- Бэкап БД перед обновлением — как обычно, `python -m app.cli backup`.

### Подключение в ChatGPT

1. `chatgpt.com/plugins` → **+** → **Add custom MCP server**.
2. Server URL: `https://memory.demyanovskiy.ru/mcp`.
3. Authentication: **OAuth** → Create as plugin → установить.
4. При первом обращении ChatGPT откроет нашу страницу входа; ввести пароль владельца.
5. Проверить в чате через `@` и в мобильном приложении ChatGPT (тот же аккаунт/плагин).

### Телефон и другие клиенты

- ChatGPT на телефоне использует тот же OAuth-плагин.
- Любой другой телефонный/скриптовый клиент с поддержкой HTTP Bearer получает отдельный статический ключ через `create-key` (например, `phone` с `memory_write: ["inbox"]`); изменений не требуется.
- Новые клиенты в будущем: если клиент умеет только OAuth — понадобится отдельная OAuth-регистрация/allowlist (вне этой задачи); если умеет Bearer — просто новый ключ.

## Безопасность

- PKCE S256 обязателен; `plain` и отсутствие challenge отклоняются.
- Redirect URI только из allowlist ChatGPT и только точное совпадение с зарегистрированным.
- Коды одноразовые (5 минут), refresh-токены ротируются (30 дней), access-токены живут 1 час; все в БД только в виде SHA-256.
- `resource` проверяется на authorize и token; чужой `resource` → ошибка.
- DCR не даёт доступа к данным без пароля владельца; регистрация ограничена redirect URI ChatGPT.
- Длинный случайный пароль владельца делает онлайн-перебор нереалистичным; ответы с ошибками не раскрывают, существует ли клиент/код.
- Токены, коды, пароль и хеш пароля не попадают в логи, ответы об ошибках и документацию.
- Отзыв доступа: `revoke-key --name chatgpt` (все OAuth-сессии ChatGPT), смена/удаление `MEMORY_OAUTH_PASSWORD_HASH` (сразу все OAuth-сессии) или `revoke-key --name <статический клиент>`.
- Refresh-токен скользящий (30 дней от последней ротации); потерянный refresh-токен действует до истечения, пока не отозван клиент или не сменён пароль.

## Тесты

- Metadata: PRM и AS metadata содержат корректные URL, grant types, PKCE S256, scopes.
- DCR: разрешённый redirect URI создаёт клиента; чужой redirect URI отклоняется; без клиента `chatgpt` — ошибка конфигурации.
- Полный flow на живом сервере (`live_server`):
  - `GET /oauth/authorize` отдаёт форму; неверный пароль → 401 без кода; верный → 302 с `code` и `state`.
  - `POST /oauth/token` с верным `code_verifier` выдаёт пару токенов; повтор кода, неверный verifier, чужой redirect_uri, чужой resource отклоняются.
  - `scope`: запрос всех четырёх прав при клиенте без `events_write` не ломает flow, `scope` в ответе содержит только настроенные права; неизвестное право → `invalid_scope`.
  - Access-токен работает в `/v1/memories` и MCP `/mcp`; `source` = `chatgpt`; при урезанных правах `chatgpt` запись/чтение вне scope даёт 403.
  - `/mcp` без токена/с истёкшим токеном → 401 и `WWW-Authenticate` с `resource_metadata`.
  - Refresh-токен выдаёт новую пару и новый 30-дневный срок; старый refresh после ротации отклоняется; истёкший access → 401.
  - Смена/удаление `MEMORY_OAUTH_PASSWORD_HASH` инвалидирует существующие access/refresh-токены и коды; статические ключи продолжают работать.
  - `revoke-key --name chatgpt` инвалидирует выданные токены.
  - DCR отклоняет `http://`, чужие хосты, порт, лишние сегменты пути и `@` в redirect URI; принимает стабильный путь и `/connector/oauth/<id>` с `[A-Za-z0-9_-]`.
  - Статические ключи (`opencode`, `phone` и т.п.) продолжают работать как раньше.
- Миграция: существующая БД v2 обновляется до v3 без потери данных; v1 → v3; новая БД сразу v3; тесты схемы обновлены.
- CLI: `hash-password` и проверка хеша; `create-oauth-client` не печатает секрет и создаёт клиента с нужными scopes.
- Живая проверка после деплоя: discovery по HTTPS, полный OAuth flow с реальным redirect URI ChatGPT (или эмуляцией), запись/чтение через `/mcp` с OAuth-токеном, отзыв и повторная выдача.

## Открытые вопросы / решения, принятые без уточнения

- Права клиента `chatgpt` по умолчанию: `memory_read: ["*"]`, `memory_write: ["*"]`, `events_read: ["*"]` (как у `opencode`/`codex`). Если нужны события из ChatGPT — добавить `events_write` при создании клиента.
- Внешний IdP не подключаем: для одного владельца встроенный OAuth с длинным паролем и PKCE достаточен.
- Пароль владельца хранится только в виде хеша в окружении контейнера; сам пароль — у владельца в менеджере паролей.
