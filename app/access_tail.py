"""Хвост access.log Squid: журналирование HTTP-запросов и контроль пула.

Squid пишет access.log в native-формате; этот таск читает новые строки
и складывает запросы пользователей в общий журнал событий. Попутно
следит за числом живых прокси и при нехватке просит синхронизацию.
"""

import asyncio
import logging
import os
import time

from app import state
from app.event_log import add_event
from app.settings_store import get as setting

logger = logging.getLogger(__name__)

ACCESS_LOG = os.getenv("SQUID_ACCESS_LOG", "/var/log/squid/access.log")
POLL_INTERVAL = 2.0
ALIVE_CHECK_INTERVAL = 5.0

_last_alive_check = 0.0


def _parse_line(line: str) -> tuple[str, str, str] | None:
    """Разобрать строку access.log -> (client, message, level)."""
    parts = line.split()
    # squid native: ts elapsed client result bytes method url hier type
    if len(parts) < 7:
        return None
    client, result, method, url = parts[2], parts[3], parts[5], parts[6]
    status = result.rsplit("/", 1)[-1]
    level = "info" if status.startswith("2") else "warn"
    return client, f"{method} {url} → {status}", level


def _check_pool_level() -> None:
    """При малом числе живых прокси — запросить синхронизацию."""
    global _last_alive_check
    now = time.time()
    if now - _last_alive_check < ALIVE_CHECK_INTERVAL:
        return
    _last_alive_check = now
    alive = sum(1 for p in state.pool if p.get("valid", True))
    if alive < int(setting("low_alive_threshold", 3)) and not state.needs_sync:
        state.needs_sync = True
        add_event("pool", f"HTTP traffic: only {alive} alive proxies", "warn")
        # Запускаем поиск немедленно, не дожидаясь планировщика
        try:
            from app.runtime import ensure_min_pool
            asyncio.get_running_loop().create_task(ensure_min_pool())
        except Exception:
            pass


async def tail_access_log() -> None:
    """Читать новые строки access.log и журналировать HTTP-запросы."""
    pos = 0
    started = False
    logger.info("Tailing Squid access log: %s", ACCESS_LOG)
    while True:
        try:
            size = os.path.getsize(ACCESS_LOG)
            if not started:
                pos = size  # не реплеим старый лог
                started = True
            elif size < pos:
                pos = size  # ротация/усечение — пропускаем старое
            if size > pos:
                with open(ACCESS_LOG, "rb") as f:
                    f.seek(pos)
                    data = f.read()
                nl = data.rfind(b"\n")
                if nl >= 0:
                    pos += nl + 1
                    for line in data[: nl + 1].decode("utf-8", "replace").splitlines():
                        parsed = _parse_line(line)
                        if parsed:
                            client, message, level = parsed
                            add_event(
                                "request", message, level,
                                proto="http", client=client,
                            )
        except OSError:
            pass
        _check_pool_level()
        await asyncio.sleep(POLL_INTERVAL)
