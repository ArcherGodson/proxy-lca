"""Модуль для периодической проверки живости прокси."""

import asyncio
import logging
import re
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
EXIT_IP_HOST = "api.ipify.org"                # сервис определения внешнего IP
_EXIT_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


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


async def _fetch_exit_info(
    proxy: dict[str, Any], timeout: float
) -> tuple[Optional[str], Optional[float]]:
    """Запросить api.ipify.org через туннель прокси.

    Returns:
        (exit_ip, remote_latency_ms) — внешний IP и время полного ответа
        удалённого хоста через прокси. (None, None) при неудаче —
        на валидность прокси не влияет.
    """
    start = time.monotonic()
    try:
        conn, _reason = await upstream_connect(proxy, EXIT_IP_HOST, 80, timeout=timeout)
        if conn is None:
            return None, None
        reader, writer = conn
        try:
            writer.write(
                f"GET / HTTP/1.1\r\nHost: {EXIT_IP_HOST}\r\n"
                "User-Agent: proxy-health/1.0\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
        elapsed = (time.monotonic() - start) * 1000
        match = _EXIT_IP_RE.search(data.decode("latin-1"))
        return (match.group(0) if match else None), round(elapsed, 2)
    except Exception:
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
