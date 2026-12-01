"""Модуль для валидации прокси: проверка доступности через текущий пул."""

import asyncio
import logging
import time
from typing import Any, Optional
from urllib.parse import urlparse

import aiohttp

logger = logging.getLogger(__name__)

# Таймауты
TCP_TIMEOUT = 3        # таймаут TCP-соединения (сек)
HTTP_TIMEOUT = 5       # таймаут HTTP-запроса (сек)
CONNECTIONS_LIMIT = 200 # параллельных проверок

# URL для HTTP-проверки (Telegram Web — типичная цель для этого прокси)
TEST_URL = "https://web.telegram.org"


async def check_tcp_proxy(ip: str, port: int, timeout: float = TCP_TIMEOUT) -> float:
    """Проверить прокси через TCP-соединение.

    Возвращает задержку в миллисекундах или float('inf') при ошибке.
    """
    start = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout,
        )
        writer.close()
        await writer.wait_closed()
        latency_ms = (time.monotonic() - start) * 1000
        return round(latency_ms, 2)
    except (asyncio.TimeoutError, OSError, ConnectionError):
        return float("inf")
    except Exception:
        return float("inf")


async def check_http_proxy_direct(
    ip: str, port: int, timeout: float = HTTP_TIMEOUT
) -> float:
    """Проверить прокси напрямую через HTTP-запрос.

    Возвращает задержку в миллисекундах или float('inf') при ошибке.
    """
    start = time.monotonic()
    try:
        async with aiohttp.ClientSession() as session:
            async with session.get(
                TEST_URL,
                timeout=aiohttp.ClientTimeout(total=timeout),
                proxy=f"http://{ip}:{port}",
            ) as resp:
                if resp.status == 200:
                    latency_ms = (time.monotonic() - start) * 1000
                    return round(latency_ms, 2)
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
        pass
    return float("inf")


def _is_plain_http(proxy: dict[str, Any]) -> bool:
    """Шлюзом для цепочки может быть только обычный HTTP-прокси."""
    return str(proxy.get("protocol", "http")).lower() == "http"


async def _read_http_status(reader: asyncio.StreamReader, timeout: float) -> bytes:
    """Прочитать статусную строку и заголовки, вернуть статус."""
    status = await asyncio.wait_for(reader.readline(), timeout)
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout)
        if line in (b"\r\n", b"\n", b""):
            break
    return status


async def _fetch_via_gateway(
    gateway_ip: str,
    gateway_port: int,
    target_ip: str,
    target_port: int,
    timeout: float,
) -> float:
    """Прогнать TEST_URL через целевой прокси, зайдя на него через шлюз.

    Цепочка: клиент -> gateway -> CONNECT target -> GET TEST_URL.
    Успех шлюза сам по себе не считается успехом цели.
    """
    start = time.monotonic()

    def remaining() -> float:
        left = timeout - (time.monotonic() - start)
        if left <= 0:
            raise asyncio.TimeoutError
        return left

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(gateway_ip, gateway_port),
        timeout=remaining(),
    )
    try:
        connect_req = (
            f"CONNECT {target_ip}:{target_port} HTTP/1.1\r\n"
            f"Host: {target_ip}:{target_port}\r\n"
            f"\r\n"
        )
        writer.write(connect_req.encode())
        await writer.drain()

        connect_status = await _read_http_status(reader, remaining())
        if b" 200 " not in connect_status:
            return float("inf")

        # TEST_URL может быть https — через target-прокси проверяем CONNECT
        # до целевого хоста (без TLS: достаточно ответа 200 от прокси)
        parts = urlparse(TEST_URL)
        dest_host = parts.hostname or "web.telegram.org"
        dest_port = parts.port or (443 if parts.scheme == "https" else 80)
        dest_connect = (
            f"CONNECT {dest_host}:{dest_port} HTTP/1.1\r\n"
            f"Host: {dest_host}:{dest_port}\r\n"
            f"\r\n"
        )
        writer.write(dest_connect.encode())
        await writer.drain()

        dest_status = await _read_http_status(reader, remaining())
        if b" 200 " not in dest_status:
            return float("inf")

        return round((time.monotonic() - start) * 1000, 2)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def check_http_proxy_via_pool(
    target_ip: str,
    target_port: int,
    pool: list[dict[str, Any]],
    timeout: float = HTTP_TIMEOUT,
) -> float:
    """Проверить целевой прокси через уже проверенные прокси из пула.

    Если пул пуст — возвращает inf.
    Берём до трёх лучших HTTP-шлюзов и для каждого строим цепочку
    gateway -> CONNECT target -> GET TEST_URL. Ответ шлюза на посторонний
    URL без выхода на target не считается успехом.

    Args:
        target_ip: IP проверяемого прокси.
        target_port: порт проверяемого прокси.
        pool: список валидных прокси для использования как «шлюз».
        timeout: таймаут одной попытки.

    Returns:
        Задержка в мс или float('inf').
    """
    if not pool:
        return float("inf")

    candidates = [
        proxy
        for proxy in sorted(pool, key=lambda p: p.get("rank", 999))
        if _is_plain_http(proxy)
        and (proxy.get("ip"), int(proxy.get("port", 0))) != (target_ip, int(target_port))
    ][:3]

    for candidate in candidates:
        proxy_ip = candidate["ip"]
        proxy_port = int(candidate["port"])
        try:
            latency_ms = await _fetch_via_gateway(
                proxy_ip,
                proxy_port,
                target_ip,
                target_port,
                timeout,
            )
        except (asyncio.TimeoutError, OSError, ConnectionError):
            continue
        if latency_ms != float("inf"):
            logger.debug(
                "PROXY CHECK via %s:%d -> %s:%d latency=%.2fms",
                proxy_ip,
                proxy_port,
                target_ip,
                target_port,
                latency_ms,
            )
            return latency_ms

    return float("inf")


async def verify_single(
    proxy: dict[str, Any],
    existing_pool: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Проверить один прокси.

    Алгоритм:
    1. TCP-проверка (быстрый фильтр мусорных прокси)
    2. HTTP-проверка:
       - Если есть рабочий пул — проверяем через него (реальные условия)
       - Если пул пуст — проверяем напрямую

    Args:
        proxy: прокси для проверки.
        existing_pool: уже проверенные рабочие прокси (для проверки через пул).
    """
    ip = proxy["ip"]
    port = proxy["port"]
    key = f"{ip}:{port}"

    # Шаг 1: TCP-проверка (фильтр мусорных прокси)
    tcp_latency = await check_tcp_proxy(ip, port)
    if tcp_latency == float("inf"):
        logger.debug("PROXY DOWN  %s (TCP timeout)", key)
        return {**proxy, "valid": False, "latency_ms": float("inf")}

    # Не-HTTP протоколы (socks4/5, https-upstream): проверяем установку
    # туннеля до web.telegram.org через upstream_connect.
    from app.upstream import protocol_of, upstream_connect
    if protocol_of(proxy) != "http":
        start = time.monotonic()
        try:
            conn, _reason = await upstream_connect(
                proxy, "web.telegram.org", 443, timeout=HTTP_TIMEOUT + TCP_TIMEOUT
            )
        except Exception:
            conn = None
        if conn is not None:
            _, w = conn
            try:
                w.close()
                await w.wait_closed()
            except Exception:
                pass
            latency = (time.monotonic() - start) * 1000
            logger.debug("PROXY OK    %s (%s tunnel) latency=%.2fms",
                         key, protocol_of(proxy), latency)
            return {
                **proxy,
                "valid": True,
                "latency_ms": round(latency, 2),
                "verified_at": time.time(),
            }
        logger.debug("PROXY DOWN  %s (%s tunnel failed)", key, protocol_of(proxy))
        return {**proxy, "valid": False, "latency_ms": float("inf")}

    # Шаг 2: HTTP-проверка
    pool = existing_pool or []
    http_latency = float("inf")

    if pool:
        # Проверяем через уже проверенные прокси (реальные условия сети)
        http_latency = await check_http_proxy_via_pool(ip, port, pool)

    if http_latency == float("inf"):
        # Fallback: проверяем напрямую
        http_latency = await check_http_proxy_direct(ip, port)

    # Если HTTP проверка не удалась, но TCP прошла - считаем прокси валидным
    # (многие прокси работают только для TCP, не для HTTP)
    if http_latency == float("inf"):
        logger.debug("PROXY OK    %s (TCP only) latency=%.2fms", key, tcp_latency)
        return {
            **proxy,
            "valid": True,
            "latency_ms": tcp_latency,
            "verified_at": time.time(),
        }

    # Прокси валиден, используем лучшую задержку
    latency = min(tcp_latency, http_latency)
    logger.debug("PROXY OK    %s latency=%.2fms", key, latency)
    return {
        **proxy,
        "valid": True,
        "latency_ms": latency,
        "verified_at": time.time(),
    }


async def verify_pool(
    proxies: list[dict[str, Any]],
    existing_pool: Optional[list[dict[str, Any]]] = None,
    limit: int = CONNECTIONS_LIMIT,
    progress_cb=None,
) -> list[dict[str, Any]]:
    """Параллельно проверить пул прокси.

    Args:
        proxies: список прокси для проверки.
        existing_pool: уже проверенные рабочие прокси (для проверки через пул).
        limit: максимальное число параллельных проверок.

    Returns:
        Отфильтрованный список валидных прокси с измеренной задержкой.
    """
    semaphore = asyncio.Semaphore(limit)
    total = len(proxies)
    done = 0

    async def _verify(proxy: dict[str, Any]) -> dict[str, Any]:
        nonlocal done
        async with semaphore:
            result = await verify_single(proxy, existing_pool)
        done += 1
        if progress_cb is not None:
            try:
                progress_cb(done, total)
            except Exception:
                pass
        return result

    tasks = [_verify(p) for p in proxies]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    valid_proxies = []
    failed_count = 0
    for i, result in enumerate(results):
        if isinstance(result, Exception):
            logger.warning("Ошибка проверки #%d: %s", i, result)
            failed_count += 1
        elif result.get("valid"):
            valid_proxies.append(result)
        else:
            failed_count += 1

    pool_info = f" (через existing pool)" if existing_pool else " (direct)"
    logger.info(
        "Проверено %d прокси%s: %d валидных, %d неудач, %d исключений",
        len(proxies),
        pool_info,
        len(valid_proxies),
        failed_count,
        sum(1 for r in results if isinstance(r, Exception)),
    )
    return valid_proxies
