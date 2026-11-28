"""Точка входа — запускает FastAPI + cron-синхронизацию."""

import asyncio
import logging
import threading

import uvicorn
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from app import state
from app.config import (
    POOL_FILE,
    SQUID_HTTP_PORT,
    SQUID_HTTPS_PORT,
    SQUID_SOCKS_PORT,
)
from app import settings_store
from app.runtime import ensure_min_pool, publish_pool, run_health_check, run_sync_cycle
from app.sync import load_existing_pool

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


async def sync_cycle() -> None:
    """Полный цикл синхронизации: fetch -> verify -> rank -> save -> reload."""
    await run_sync_cycle()


async def init_pool() -> None:
    """Инициализация: загрузка существующего пула или первый запуск."""
    loaded = await load_existing_pool(POOL_FILE)
    if loaded:
        logger.info("Pool loaded: %d proxies", len(loaded))
        await publish_pool(loaded)
    else:
        logger.warning("Empty pool, running initial sync...")
        await sync_cycle()
    state.ready = True


def run_socks5_proxy():
    """Запустить SOCKS5 прокси в отдельном потоке."""
    from app.socks5_proxy import start_socks5_proxy

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(
            start_socks5_proxy(
                port=SQUID_SOCKS_PORT,
                proxy_pool_getter=lambda: state.pool,
            )
        )
    finally:
        loop.close()


async def pool_guard() -> None:
    """Поллер: пока живых прокси меньше min_pool_size — гонять health-check.

    Health-check сам запустит sync, если после проверки живых всё ещё мало.
    """
    from app.event_log import add_event
    from app.health_check import health_state
    from app.settings_store import get as setting

    if state.sync_running or health_state.in_progress:
        return
    # «Живой» — только подтверждённый проверкой (health-check или запросом).
    # synced/unknown не считаем: иначе протухший пул выглядит здоровым.
    alive = len([
        p for p in state.pool
        if p.get("valid") and p.get("last_checked")
    ])
    min_pool = int(setting("min_pool_size"))
    if alive >= min_pool:
        return
    add_event("pool", f"Pool guard: {alive} alive < {min_pool}, health check...", "warn")
    logger.warning("Pool guard: %d alive < %d, running health check", alive, min_pool)
    await run_health_check()


async def main() -> None:
    """Основной цикл приложения."""
    state.main_loop = asyncio.get_running_loop()
    settings = settings_store.load()

    from app.event_log import add_event
    add_event("system", "Server started")
    logger.info("Starting proxy-for-low-connectivity-areas...")
    logger.info(
        "Ports: HTTP=%d HTTPS=%d SOCKS=%d",
        SQUID_HTTP_PORT,
        SQUID_HTTPS_PORT,
        SQUID_SOCKS_PORT,
    )
    logger.info("Sync interval: %ds", settings["sync_interval"])
    logger.info("Health check interval: %ds", settings["health_check_interval"])

    # Инициализация пула
    await init_pool()

    # Запуск Squid
    from app.squid import start_squid
    start_squid()
    state.squid_running = True

    # Запуск SOCKS5 прокси в отдельном потоке
    socks_thread = threading.Thread(target=run_socks5_proxy, daemon=True)
    socks_thread.start()
    logger.info("SOCKS5 proxy thread started")

    # Cron-планировщик (интервалы — из настроек, применяются на лету)
    scheduler = AsyncIOScheduler()
    scheduler.add_job(sync_cycle, "interval", seconds=settings["sync_interval"], id="sync")
    scheduler.add_job(run_health_check, "interval", seconds=settings["health_check_interval"], id="health_check")
    # Каждые N минут проверяем, что живых прокси достаточно
    scheduler.add_job(ensure_min_pool, "interval", seconds=settings["ensure_pool_interval"], id="ensure_pool")
    # Поллер: пока живых < min_pool_size — частый health-check
    scheduler.add_job(pool_guard, "interval", seconds=settings["pool_guard_interval"], id="pool_guard")
    # Журналирование HTTP-запросов из access.log Squid + контроль пула
    from app.access_tail import tail_access_log
    asyncio.create_task(tail_access_log())

    def _reschedule_jobs() -> None:
        """Пересоздать джобы с новыми интервалами из настроек."""
        s = settings_store.get_all()
        for job_id, func, key in (
            ("sync", sync_cycle, "sync_interval"),
            ("health_check", run_health_check, "health_check_interval"),
            ("ensure_pool", ensure_min_pool, "ensure_pool_interval"),
            ("pool_guard", pool_guard, "pool_guard_interval"),
        ):
            try:
                scheduler.remove_job(job_id)
            except Exception:
                pass
            scheduler.add_job(func, "interval", seconds=int(s[key]), id=job_id)
        logger.info("Scheduler jobs rescheduled from settings")

    state.scheduler = scheduler
    state.on_settings_change = _reschedule_jobs
    scheduler.start()
    logger.info(
        "Cron scheduler started (sync=%ds, health_check=%ds, ensure_pool=%ds)",
        settings["sync_interval"],
        settings["health_check_interval"],
        settings["ensure_pool_interval"],
    )

    # Запуск API (blocking)
    logger.info("Starting FastAPI on :9000")
    config = uvicorn.Config(
        "app.api:app",
        host="0.0.0.0",
        port=9000,
        log_level="info",
    )
    server = uvicorn.Server(config)
    await server.serve()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Shutting down...")
