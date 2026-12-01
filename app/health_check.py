"""Модуль для периодической проверки живости прокси."""

import asyncio
import logging
import re
import ssl
import time
from typing import Any, Optional

from app.settings_store import get as setting
from app.upstream import upstream_connect

logger = logging.getLogger(__name__)

# Настройки проверки (дефолты; актуальные значения — в settings)
HEALTH_CHECK_BATCH_SIZE = 50      # проверяем пачками по 50
HEALTH_CHECK_MIN_ALIVE = 10        # если >= 10 живых — останавливаемся
HEALTH_CHECK_TIMEOUT = 5           # таймаут проверки одного прокси (сек)
HEALTH_CHECK_CONCURRENCY = 20      # параллельных проверок
HEALTH_CHECK_URL = "https://web.telegram.org"  # URL для HTTP-проверки
# IP-echo сервисы для определения exit_ip: пробуем по очереди,
# т.к. отдельные прокси/сети могут резать конкретный хост или порт.
# Сначала HTTPS (:443 — почти всегда разрешён через CONNECT/SOCKS),
# затем HTTP (:80 — часто заблокирован бесплатными прокси).
EXIT_IP_ENDPOINTS = [
    ("api.ipify.org", "/", True),
    ("checkip.amazonaws.com", "/", True),
    ("ifconfig.me", "/ip", True),
    ("icanhazip.com", "/", False),
    ("ident.me", "/", False),
    ("api.ipify.org", "/", False),
]
_EXIT_IP_TIMEOUT = 4.0  # на одну попытку к сервису
_EXIT_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_EXIT_IP6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}\b"
)


class HealthCheckState:
    """Состояние текущей проверки."""

    def __init__(self):
        self.in_progress = False
        self.total_checked = 0
        self.alive_count = 0
        self.dead_count = 0
        self.current_batch = []
        self.start_time = 0
        self.last_check_time = None
        self.concurrency = 0
        self.batch_size = 0

    def to_dict(self) -> dict:
        elapsed = time.time() - self.start_time if self.start_time else 0
        last_check = None
        if self.last_check_time:
            from datetime import datetime, timezone
            last_check = datetime.fromtimestamp(self.last_check_time, tz=timezone.utc).isoformat()
        return {
            "in_progress": self.in_progress,
            "total_checked": self.total_checked,
            "alive_count": self.alive_count,
            "dead_count": self.dead_count,
            "current_batch_size": len(self.current_batch),
            "elapsed_seconds": round(elapsed, 1),
            "last_check_time": last_check,
            "concurrency": self.concurrency,
            "batch_size": self.batch_size,
        }

    def reset(self):
        """Сбросить состояние после проверки."""
        self.in_progress = False
        self.total_checked = 0
        self.alive_count = 0
        self.dead_count = 0
        self.current_batch = []
        self.start_time = 0
        self.last_check_time = None


# Глобальное состояние
health_state = HealthCheckState()


async def _read_response(reader: asyncio.StreamReader, limit: int = 16384) -> bytes:
    """Прочитать HTTP-ответ целиком (с заголовками), с ограничением по размеру."""
    chunks: list[bytes] = []
    total = 0
    while total < limit:
        chunk = await reader.read(min(4096, limit - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def _extract_ip(data: bytes) -> Optional[str]:
    """Достать IP из тела/заголовков ответа (plain text или JSON)."""
    text = data.decode("latin-1", "replace")
    m = _EXIT_IP_RE.search(text)
    if m:
        return m.group(0)
    m6 = _EXIT_IP6_RE.search(text)
    return m6.group(0) if m6 else None


async def _try_exit_endpoint(
    proxy: dict[str, Any], host: str, path: str, use_tls: bool, timeout: float
) -> tuple[Optional[str], Optional[float]]:
    """Один запрос к IP-echo сервису через туннель прокси.

    use_tls=True — TLS поверх туннеля до :443 (start_tls, Python 3.11+).
    """
    start = time.monotonic()
    port = 443 if use_tls else 80
    conn, _reason = await upstream_connect(proxy, host, port, timeout=timeout)
    if conn is None:
        return None, None
    reader, writer = conn
    try:
        if use_tls:
            ctx = ssl.create_default_context()
            await asyncio.wait_for(
                writer.start_tls(ctx, server_hostname=host), timeout=timeout
            )
        # HTTP/1.0 + Connection: close — сервер обязан закрыть соединение
        # и не использовать chunked-кодирование, упрощая чтение.
        writer.write(
            f"GET {path} HTTP/1.0\r\nHost: {host}\r\n"
            "User-Agent: proxy-health/1.0\r\n"
            "Accept: text/plain\r\n\r\n".encode()
        )
        await writer.drain()
        data = await asyncio.wait_for(_read_response(reader), timeout)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    elapsed = (time.monotonic() - start) * 1000
    ip = _extract_ip(data)
    return (ip, round(elapsed, 2)) if ip else (None, None)


async def _fetch_exit_info(
    proxy: dict[str, Any], timeout: float
) -> tuple[Optional[str], Optional[float]]:
    """Получить внешний IP, под которым прокси выходит в интернет.

    Перебирает IP-echo сервисы, пока один не ответит. Время ответа
    удалённого хоста через прокси возвращается вместе с IP.
    Неудача не влияет на валидность прокси — возвращает (None, None).
    """
    for host, path, use_tls in EXIT_IP_ENDPOINTS:
        try:
            ip, latency = await _try_exit_endpoint(
                proxy, host, path, use_tls, min(timeout, _EXIT_IP_TIMEOUT)
            )
            if ip:
                return ip, latency
        except Exception:
            continue
    return None, None


async def check_proxy_health(proxy: dict[str, Any]) -> dict[str, Any]:
    """Проверить один прокси на доступность.

    Returns:
        Прокси с полями valid=True/False и latency_ms.
    """
    ip = proxy["ip"]
    port = proxy["port"]
    key = f"{ip}:{port}"

    start = time.monotonic()
    try:
        # Туннель до web.telegram.org:443 через прокси — единая проверка
        # для всех протоколов (http CONNECT, https+CONNECT, socks4/5).
        conn, _reason = await upstream_connect(
            proxy, "web.telegram.org", 443, timeout=HEALTH_CHECK_TIMEOUT
        )
        if conn is not None:
            reader, writer = conn
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            latency = (time.monotonic() - start) * 1000
            proxy["valid"] = True
            proxy["latency_ms"] = round(latency, 2)
            proxy["last_checked"] = time.time()
            proxy["exit_ip"], proxy["remote_latency_ms"] = await _fetch_exit_info(
                proxy, HEALTH_CHECK_TIMEOUT
            )
            logger.debug(
                "HEALTH OK  %s proxy=%.2fms remote=%sms exit_ip=%s",
                key, latency, proxy["remote_latency_ms"], proxy["exit_ip"],
            )
            return proxy
    except Exception:
        pass

    proxy["valid"] = False
    proxy["latency_ms"] = float("inf")
    proxy["last_checked"] = time.time()
    proxy["exit_ip"] = None
    proxy["remote_latency_ms"] = None
    logger.debug("HEALTH DOWN %s", key)
    return proxy


async def health_check_cycle(
    pool: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Запустить цикл проверки живости прокси.

    Алгоритм:
    1. Берём пачку из HEALTH_CHECK_BATCH_SIZE прокси
    2. Проверяем их параллельно
    3. Считаем живых
    4. Если живых >= HEALTH_CHECK_MIN_ALIVE — останавливаемся
    5. Иначе повторяем с следующей пачкой
    6. Возвращаем обновлённый пул (без мёртвых)

    Args:
        pool: полный список прокси.

    Returns:
        Обновлённый пул с валидными прокси.
    """
    global health_state

    batch_size = int(setting("health_check_batch_size", HEALTH_CHECK_BATCH_SIZE))
    concurrency = int(setting("health_check_concurrency", HEALTH_CHECK_CONCURRENCY))
    min_alive = int(setting("min_pool_size", HEALTH_CHECK_MIN_ALIVE))

    health_state.in_progress = True
    health_state.concurrency = concurrency
    health_state.batch_size = batch_size
    health_state.total_checked = 0
    health_state.alive_count = 0
    health_state.dead_count = 0
    health_state.start_time = time.time()
    health_state.current_batch = []

    valid_proxies = []
    dead_proxies = []
    remaining = list(pool)  # копия

    batch_num = 0
    while remaining:
        # Берём следующую пачку
        batch = remaining[:batch_size]
        remaining = remaining[batch_size:]
        health_state.current_batch = batch
        batch_num += 1

        logger.info(
            "Health check batch #%d: %d proxies to check",
            batch_num,
            len(batch),
        )

        # Проверяем параллельно
        semaphore = asyncio.Semaphore(concurrency)

        async def _check(p: dict) -> dict:
            async with semaphore:
                return await check_proxy_health(p)

        tasks = [_check(p) for p in batch]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Собираем результаты
        for result in results:
            if isinstance(result, Exception):
                logger.warning("Health check error: %s", result)
                continue

            health_state.total_checked += 1
            if result.get("valid"):
                valid_proxies.append(result)
                health_state.alive_count += 1
            else:
                dead_proxies.append(result)
                health_state.dead_count += 1

        logger.info(
            "Batch #%d complete: %d alive, %d dead (total: %d alive)",
            batch_num,
            health_state.alive_count,
            health_state.dead_count,
            health_state.alive_count,
        )

        # Проверяем условие остановки
        if health_state.alive_count >= min_alive:
            logger.info(
                "Reached minimum alive count (%d), stopping health check",
                min_alive,
            )
            break

    # Обновляем состояние
    health_state.in_progress = False
    health_state.current_batch = []
    health_state.last_check_time = time.time()

    # Обновляем пул: живые + старые живые, которых не проверяли
    alive_ips = {f"{p['ip']}:{p['port']}" for p in valid_proxies}
    untouched = [p for p in pool if f"{p['ip']}:{p['port']}" not in alive_ips and p not in dead_proxies]

    final_pool = valid_proxies + untouched

    logger.info(
        "Health check complete: %d alive, %d dead, %d untouched, final pool: %d",
        len(valid_proxies),
        len(dead_proxies),
        len(untouched),
        len(final_pool),
    )

    return final_pool


def get_health_metrics(
    total_pool: int,
    working_pool: int,
) -> dict:
    """Получить метрики для health-эндпоинта.

    Args:
        total_pool: общее количество прокси в файле
        working_pool: количество валидных прокси

    Returns:
        Словарь с метриками.
    """
    return health_state.to_dict()
