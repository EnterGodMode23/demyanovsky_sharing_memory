# Экономия токенов MCP и пакетный sync — дизайн v1.1

Дата: 2026-12-23
Статус: реализовано

## Цель

Снизить расход токенов при работе агентов с MCP и дать клиентам дешёвый инкрементальный синк памяти/событий без дублей.

## Изменения

### 1. Компактные ответы MCP

MCP-инструменты по умолчанию возвращают только нужные для решения поля; полные данные доступны через `compact=false` у `search_memory` и `get_events`. HTTP API сохраняет полные ответы и принимает `compact=true` для списков.

- `save_memory`, `update_memory` → `{id, area, type, source, updated_at}` (без эха `text`).
- `add_event` → `{id, project, type, occurred_at, source, created}` (без эха `data`).
- `search_memory` compact: `{id, area, type, text, updated_at}` (+ `key`, если задан; + `truncated: true`, если текст обрезан). Текст длиннее 400 символов обрезается; при `q` фрагмент центрируется вокруг первого вхождения. `limit` по умолчанию в MCP — 10.
- `get_events` compact: `{id, project, type, occurred_at, data}`; `limit` по умолчанию в MCP — 20.

### 2. Фильтр `updated_since` для памяти

`GET /v1/memories` и `search_memory` принимают `updated_since` (ISO 8601 с часовым поясом). Фильтр строгий: `updated_at > updated_since` (в UTC), чтобы не перечитывать границу. Если `q` не задан, сортировка при `updated_since` — `updated_at ASC, id ASC` для постраничного инкрементального чтения; иначе сохраняется текущая сортировка.

### 3. Пакетный sync

Новый `POST /v1/sync` и MCP-инструмент `sync(memories?, events?)`. Запрос:

```json
{
  "memories": [{"key": "car-app:db", "text": "...", "area": "car-app", "type": "decision", "source": "sync"}],
  "events": [{"project": "health", "type": "weight", "data": {"kg": 80}, "occurred_at": "...", "idempotency_key": "health:2026-12-23"}]
}
```

- Память в sync требует `key` (`[A-Za-z0-9._:-]{1,128}`), уникальный в пределах `area`. Upsert по `(area, key)`: нет записи — создать; изменились `text`/`type`/`source` — обновить и поднять `updated_at`; совпало — `unchanged` без изменения `updated_at`. `source` при обновлении не затирается, если не передан.
- События — как `add_event`: повтор `idempotency_key` в проекте возвращает существующее событие (`existing`).
- Лимиты: до 200 памяти и 500 событий за запрос; тело по-прежнему ≤ 1 МБ.
- Все элементы валидируются и проверяются по правам до записи; ошибка в любом элементе отклоняет весь батч (422/403), частичной записи нет.
- Ответ компактный: `memories: [{key, id, status}]` (`created`/`updated`/`unchanged`), `events: [{id, status, idempotency_key?}]` (`created`/`existing`).

### 4. Схема БД

Миграция `user_version` 1 → 2: `memories.key TEXT NULL` и уникальный индекс `(area, key)` (NULL не конфликтуют). `init_db` применяет миграцию к существующей БД; новые БД создаются сразу v2.

## Вне рамок

- Двусторонняя синхронизация с разрешением конфликтов и удалениями.
- Курсор по `id`/`created_at` для событий (используются существующие `from`/`to`).
- Сжатие `data` событий и потоковая передача больших батчей.
