# Инструкция по использованию Proxy for Low-connectivity areas

## Что было исправлено

1. **Совместимость с Python 3.9** - заменён синтаксис `Type | None` на `Optional[Type]` для совместимости с Python 3.9
2. **URL источника прокси** - исправлен путь к файлу с прокси в GitHub
3. **Конфигурация Squid** - упрощены ACL и правила доступа для работы в локальной сети

## Быстрый старт

### 1. Запуск контейнера

```bash
# Запуск через docker-compose
docker-compose up -d

# Или сборка и запуск вручную
docker build -t proxy-lca .
docker run -d \
  --name proxy-lca \
  -p 3128:3128 \
  -p 8443:8443 \
  -p 1080:1080 \
  -p 9000:9000 \
  -v ./data:/app/data \
  -v ./certs:/app/certs \
  proxy-lca
```

### 2. Проверка работоспособности

```bash
# Проверка health endpoint
curl http://localhost:9000/api/health

# Проверка пула прокси
curl http://localhost:9000/api/pool

# Проверка статистики
curl http://localhost:9000/api/stats
```

## Использование прокси

### HTTP Proxy (порт 3128)

```bash
# Через curl
curl -x http://localhost:3128 http://example.com
curl -x http://localhost:3128 https://example.com

# Проверка IP
curl -x http://localhost:3128 http://ipv4.icanhazip.com
```

### SOCKS5 Proxy (порт 1080)

```bash
# Через curl
curl --socks5 localhost:1080 http://example.com

# Через переменную окружения
export ALL_PROXY=socks5h://localhost:1080
curl http://example.com
```

### HTTPS через CONNECT (порт 3128)

```bash
# Squid поддерживает HTTPS через метод CONNECT
curl -x http://localhost:3128 https://example.com
```

## REST API

### Health Check
```bash
curl http://localhost:9000/api/health
```

### Получить пул прокси
```bash
curl http://localhost:9000/api/pool
```

### Получить статистику
```bash
curl http://localhost:9000/api/stats
```

### Ручная синхронизация
```bash
curl -X POST http://localhost:9000/api/sync
```

### Ручная проверка живости прокси
```bash
curl -X POST http://localhost:9000/api/health-check
```

## Настройка

Переменные окружения (в docker-compose.yml):

| Переменная | По умолчанию | Описание |
|------------|-------------|----------|
| `SYNC_SOURCE_URL` | URL из README | Источник списка прокси |
| `SYNC_INTERVAL` | `4h` | Интервал синхронизации |
| `SQUID_HTTP_PORT` | `3128` | Порт HTTP-прокси |
| `SQUID_HTTPS_PORT` | `8443` | Порт HTTPS-прокси |
| `SQUID_SOCKS_PORT` | `1080` | Порт SOCKS5-прокси |
| `POOL_FILE` | `/app/data/proxy_pool.json` | Путь к файлу пула |
| `MAX_POOL_SIZE` | `100` | Максимальное количество прокси |
| `PING_TIMEOUT` | `5` | Таймаут проверки (сек) |
| `HEALTH_CHECK_INTERVAL` | `1h` | Интервал проверки живости |

## Логи

```bash
# Просмотр логов контейнера
docker logs proxy-lca

# Логи в реальном времени
docker logs -f proxy-lca

# Логи Squid
docker exec proxy-lca tail -f /var/log/squid/access.log
```

## Остановка

```bash
# Через docker-compose
docker-compose down

# Вручную
docker stop proxy-lca
docker rm proxy-lca
```

## Структура данных

Пул прокси сохраняется в `./data/proxy_pool.json`:

```json
{
  "updated_at": "2026-11-18T20:17:43.967486+00:00",
  "proxies": [
    {
      "ip": "47.254.213.60",
      "port": 1081,
      "protocol": "http",
      "latency_ms": 5.07,
      "rank": 1,
      "country": "",
      "anonymity": "",
      "valid": true,
      "verified_at": 1731951463.967486
    }
  ]
}
```

## Как это работает

1. **Синхронизация** - скрипт загружает список прокси из GitHub каждые 4 часа
2. **Валидация** - проверяет каждый прокси на доступность и скорость
3. **Ранжирование** - сортирует прокси по latency (от быстрого к медленному)
4. **Squid** - генерирует конфиг с проверенными прокси как parent proxies
5. **SOCKS5** - отдельный сервер форвардит трафик через Squid

## MITM сертификаты

Для HTTPS-трафика генерируется CA-сертификат в `./certs/ca.pem`.

Для использования с curl:
```bash
curl --cacert ./certs/ca.pem -x http://localhost:3128 https://example.com
```

## Тесты

```bash
python3 -m pytest tests/ -v
```
