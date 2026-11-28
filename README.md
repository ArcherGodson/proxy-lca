# Proxy for Low-connectivity areas

**Релиз 1.0**

Локальный прокси-сервис: автоматически собирает публичные прокси, проверяет их живость и скорость, держит актуальный пул и раздаёт трафик через HTTP/HTTPS/SOCKS5. Работает в двух режимах: как **готовый прокси-шлюз** для приложений и как **живая динамическая база прокси** для встраивания в собственные инструменты.

![Дашборд](docs/dashboard.png)

## Возможности

- **Пул прокси**: сбор из нескольких публичных источников (proxifly free-proxy-list, HTTP/HTTPS/SOCKS4/SOCKS5), дедупликация, верификация, ранжирование по скорости
- **Три протокола на входе**: HTTP/HTTPS через Squid (`:3128`), SOCKS5 (`:1080`, все upstream-протоколы включая socks4/socks5)
- **Все upstream-протоколы**: http, https, socks5, socks4/socks4a — единый tunneling-слой (`app/upstream.py`)
- **Health-check**: параллельная проверка живости с настраиваемым concurrency, измерение двух метрик — отклик прокси и время ответа удалённого хоста, определение внешнего IP (`exit_ip`)
- **Fail-closed Squid**: `never_direct` — никакого прямого выхода в обход пула
- **Pool guard**: поллер автоматически запускает health-check/sync, пока число проверенных живых прокси ниже порога
- **REST API + SPA-дашборд** (`:9000`): статистика, пул с сортировкой/фильтрами, журналы системных событий и пользовательских запросов (с IP клиентов), горячие настройки без рестарта
- **Журналирование**: системные события (sync/health/pool/settings) и запросы пользователей — раздельные ленты

## Архитектура

```
                ┌──────────────────────── Docker container ────────────────────────┐
                │                                                                  │
 клиенты ──────>│  Squid :3128 (http/https CONNECT, parents = пул)                  │
 (http/socks5)  │  SOCKS5 :1080 (Python-форвардер → upstream любого протокола)     │
                │         │                                                        │
                │         ▼                                                        │
                │  app/ (Python): sync → verify → rank → pool → health_check        │
                │         │                                                        │
                │         ▼                                                        │
                │  data/proxy_pool.json  ◄─── REST API :9000 + Web UI               │
                └──────────────────────────────────────────────────────────────────┘
                          ▲                                    ▲
              публичные списки прокси                внешние хосты
              (proxifly и др.)                      (через upstream-прокси)
```

Ключевые файлы:

| Файл | Назначение |
|------|-----------|
| `app/sync.py` | Загрузка кандидатов из источников, верификация, ранжирование |
| `app/upstream.py` | Установка туннеля через http/https/socks5/socks4(a) |
| `app/health_check.py` | Параллельная проверка живости, exit_ip, remote latency |
| `app/runtime.py` | Джобы: sync, health-check, ensure_pool, pool_guard |
| `app/squid.py` | Генерация squid.conf из пула + reload |
| `app/socks5_proxy.py` | SOCKS5-форвардер для всех upstream-протоколов |
| `app/api.py` | REST API (FastAPI) |
| `app/settings_store.py` | Настройки: env → `data/settings.json`, применение на лету |
| `app/static/index.html` | SPA-дашборд |

## Быстрый старт

```bash
docker compose up -d --build
# или
docker build -t proxy-lca .
docker run -d --name proxy-lca \
  -p 3128:3128 -p 1080:1080 -p 9000:9000 \
  -v ./data:/app/data proxy-lca
```

Дашборд: <http://localhost:9000>

Проверка:

```bash
curl http://localhost:9000/api/health
curl -x http://localhost:3128 https://example.com   # HTTP-прокси
curl --socks5 localhost:1080 https://example.com    # SOCKS5
```

## Режим 1: прокси-шлюз

Сервис как готовая точка входа — приложение просто направляет трафик на один адрес.

### HTTP/HTTPS (Squid, порт 3128)

```bash
curl -x http://localhost:3128 https://example.com
export https_proxy=http://localhost:3128   # для большинства CLI/библиотек
```

Squid сам выбирает живой parent-прокси из пула (round-robin по `cache_peer`). Работают только upstream-протоколы **http/https** — ограничение Squid.

### SOCKS5 (порт 1080)

```bash
curl --socks5-hostname localhost:1080 https://example.com
export ALL_PROXY=socks5h://localhost:1080
```

Наш Python-форвардер использует **весь** пул, включая socks4/socks5-апстримы — поэтому покрытие больше, чем у HTTP-порта.

### Для Telegram-клиентов

SOCKS5 подходит для MTProto-прокси в официальных клиентах (Настройки → Данные и память → Прокси → SOCKS5): `host=IP-сервера, port=1080`.

## Режим 2: динамическая база прокси

Сервис как источник проверенных прокси для ваших приложений — без проксирования трафика через него.

### REST API

```bash
# Валидированные прокси с метриками
curl http://localhost:9000/api/pool
# → {"proxies": {"1.2.3.4:1080": {"protocol":"socks5","latency_ms":612.3,
#     "remote_latency_ms":1840.0,"exit_ip":"82.39.237.186",
#     "last_check_status":"alive", "rank":3, "squid_usable":false, ...}}}

curl http://localhost:9000/api/stats       # сводка: пул, ping, uptime, флаги sync/health
curl -X POST http://localhost:9000/api/sync          # принудительная синхронизация
curl -X POST http://localhost:9000/api/health-check  # принудительная проверка живости
curl -X POST http://localhost:9000/api/check-proxy \
  -H 'Content-Type: application/json' -d '{"ip":"1.2.3.4","port":1080}'  # точечная проверка
curl 'http://localhost:9000/api/requests?limit=200'  # журнал пользовательских запросов
curl 'http://localhost:9000/api/events?limit=200'    # системный журнал
curl http://localhost:9000/api/settings              # текущие настройки
curl -X POST http://localhost:9000/api/settings \
  -H 'Content-Type: application/json' -d '{"settings":{"sync_interval":7200}}'
```

### Файл пула

`data/proxy_pool.json` — то же состояние на диске (bind-mount `./data`), можно забирать в свои скрипты напрямую:

```json
{"ip":"1.2.3.4","port":1080,"protocol":"socks5","valid":true,
 "latency_ms":612.3,"remote_latency_ms":1840.0,"exit_ip":"82.39.237.186",
 "rank":3,"last_checked":1730000000.0,"verified_at":1730000000.0}
```

### Поля записи пула

| Поле | Смысл |
|------|-------|
| `protocol` | http / https / socks5 / socks4 / socks4a |
| `latency_ms` | отклик самого прокси (установка туннеля), мс |
| `remote_latency_ms` | время полного ответа удалённого хоста через прокси, мс |
| `exit_ip` | внешний IP, под которым прокси выходит в интернет |
| `rank` | ранг по скорости (меньше — быстрее) |
| `valid` / `last_checked` | результат последнего health-check |
| `verified_at` | результат sync-верификации |
| `last_check_status` (в API) | `alive` / `dead` / `synced` / `checking` / `unknown` |
| `squid_usable` (в API) | прокси реально попадает в Squid (http/https, без дублей по IP) |

### Пример интеграции

```python
import requests
pool = requests.get("http://proxy-host:9000/api/pool", timeout=5).json()["proxies"]
alive = [p for p in pool.values() if p["last_check_status"] == "alive"]
# выбираете по rank/latency/exit_ip под свои нужды
```

## Health-check: что измеряется

- **Ping** — время ответа самого прокси (TCP + handshake/CONNECT)
- **Health check** — время ответа удалённого хоста (`api.ipify.org`) через туннель прокси; заодно возвращает `exit_ip`
- Проверка параллельная (`health_check_concurrency`, default 50), пачками (`health_check_batch_size`), с ранним стопом при достижении `min_pool_size` живых
- `pool_guard` (default 60 сек) следит за числом **проверенных** живых — пока меньше `min_pool_size`, запускает health-check, затем sync

## Настройки

Дефолты задаются env-переменными, переопределяются в UI (⚙ Настройки) или `POST /api/settings` — применяются без рестарта (пересоздаются джобы планировщика), хранятся в `data/settings.json`.

| Ключ | Default | Описание |
|------|---------|----------|
| `sync_sources` | 5 URL proxifly | Источники кандидатов (по одному на строку) |
| `sync_interval` | 14400 (4ч) | Интервал синхронизации, сек |
| `health_check_interval` | 3600 (1ч) | Интервал health-check, сек |
| `pool_guard_interval` | 60 | Интервал поллера «мало живых», сек |
| `ensure_pool_interval` | 600 | Интервал ensure_min_pool, сек |
| `requests_tail_interval` | 2 | Интервал чтения Squid access.log, сек |
| `min_pool_size` | 10 | Порог живых для остановки проверки и guard |
| `max_pool_size` | 100 | Размер пула после sync |
| `low_alive_threshold` | 3 | Порог «мало живых» на запрос |
| `health_check_concurrency` | 50 | Параллельных проверок |
| `health_check_batch_size` | 50 | Размер пачки проверки |

Env-переменные контейнера: `SQUID_HTTP_PORT` (3128), `SQUID_HTTPS_PORT` (8443), `SQUID_SOCKS_PORT` (1080), `POOL_FILE` (`/app/data/proxy_pool.json`).

## Дашборд

Вкладки: **Дашборд** (статус сервера, пул с сортировкой/фильтром/точечной проверкой ✓), **Журнал** (системные события), **Запросы** (пользовательские запросы с IP клиентов), **Настройки**.

- Карточка «Сервер»: онлайн / обновление (sync) / проверка (health) / офлайн + toast при потере связи с backend
- Статусы прокси: `живой` / `мёртвый` / `синхронизирован` / `проверяется` / `не проверен`
- При обрыве backend таблицы сохраняют последние данные с меткой времени актуальности

## Замечания и ограничения

- **Squid-порт (:3128)** обслуживает только http/https-апстримы; socks-апстримы работают через **SOCKS5-порт (:1080)**
- Бесплатные прокси нестабильны — `pool_guard` и health-check постоянно перепроверяют пул; часть записей может быть мёртвой между циклами
- `exit_ip`/`remote_latency_ms` требуют доступности `api.ipify.org` через прокси; при её недоступности прокси остаётся `alive`, поля будут `null`
- Журналы хранятся в памяти (ring-buffer 500) — очищаются при рестарте
- Fail-closed: Squid не выпускает трафик мимо пула (`never_direct`)

## Структура проекта

```
.
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── data/                  # proxy_pool.json, settings.json (runtime)
├── certs/                 # CA для Squid ssl_bump (генерируется)
├── app/
│   ├── upstream.py        # tunneling http/https/socks4/socks5
│   ├── sync.py            # источники → кандидаты → verify → rank
│   ├── verify.py          # верификация кандидатов при sync
│   ├── ranker.py          # ранжирование пула
│   ├── health_check.py    # проверка живости + exit_ip + remote latency
│   ├── runtime.py         # джобы и триггеры
│   ├── state.py           # разделяемое состояние
│   ├── squid.py           # генерация и reload squid.conf
│   ├── socks5_proxy.py    # SOCKS5-форвардер
│   ├── access_tail.py     # tail squid access.log → журнал запросов
│   ├── event_log.py       # ring-buffer событий
│   ├── settings_store.py  # настройки
│   ├── api.py             # FastAPI
│   └── static/index.html  # дашборд
├── tests/
├── zabbix_template.xml    # шаблон мониторинга
└── zabbix_create_template.py
```

## License

MIT
