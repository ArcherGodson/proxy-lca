"""Публикация пула и циклы sync/health с одним состоянием."""

import asyncio
import logging
from typing import Optional

from app import state
from app.event_log import add_event
from app.config import (
    POOL_FILE,
    SQUID_CONFIG_PATH,
    SQUID_HTTP_PORT,
    SYNC_SOURCE_URL,
)
from app.settings_store import get as setting
from app.health_check import health_check_cycle, health_state
from app.ranker import rank_proxies
from app.squid import reload_squid, write_squid_conf
from app.sync import fetch_all_proxies, fetch_proxies, save_pool
from app.verify import verify_pool

logger = logging.getLogger(__name__)

# Не даём sync и health-check одновременно переписывать пул и squid.conf.
_lock = asyncio.Lock()


async def _write_pool(pool: list, *, synced: bool = False) -> None:
    await save_pool(pool, POOL_FILE)
    await write_squid_conf(
        pool,
        config_path=SQUID_CONFIG_PATH,
        http_port=SQUID_HTTP_PORT,
    )
    reload_squid()
    state.set_pool(pool, synced=synced)


async def publish_pool(pool: list, *, synced: bool = False) -> None:
    """Сохранить пул, перегенерировать squid.conf и обновить общее состояние."""
    async with _lock:
        await _write_pool(pool, synced=synced)


async def run_sync_cycle(source_url: Optional[str] = None) -> None:
    """Полный цикл: fetch -> verify -> rank -> save -> reload."""
    if state.sync_running:
        add_event("sync", "Sync skipped: already running", "warn")
        logger.info("Sync already running, skipping")
        return
    async with _lock:
        state.sync_running = True
        state.sync_attempts += 1
        state.sync_stage = "fetch"
        state.sync_progress = {}
        attempt = state.sync_attempts
        sources = setting("sync_sources")
        add_event("sync", f"Sync attempt #{attempt} started: {source_url or sources}")
        logger.info("=== Start sync cycle #%d from %s ===", attempt, source_url or sources)
        try:
            if source_url:
                raw = await fetch_proxies(source_url)
            else:
                raw = await fetch_all_proxies(sources)
            logger.info("Step 1/4: fetched %d proxies", len(raw))

            max_pool = int(setting("max_pool_size"))
            # max_pool_size <= 0 — без ограничений: верифицируем всех кандидатов
            verify_limit = len(raw) if max_pool <= 0 else min(len(raw), max_pool * 50)
            if len(raw) > verify_limit:
                logger.info("Limiting to %d proxies for verification", verify_limit)
                # Чередуем протоколы (round-robin), чтобы socks-списки
                # не вытеснялись более длинными http/https.
                import itertools
                groups: dict[str, list] = {}
                for p in raw:
                    groups.setdefault(str(p.get("protocol", "http")).lower(), []).append(p)
                raw = [
                    p
                    for chunk in itertools.zip_longest(*groups.values())
                    for p in chunk
                    if p is not None
                ][:verify_limit]

            state.sync_stage = "verify"

            def _progress(done: int, total: int) -> None:
                state.sync_progress = {"done": done, "total": total}

            valid = await verify_pool(
                raw, existing_pool=state.pool, progress_cb=_progress
            )
            state.sync_progress = {}
            logger.info("Step 2/4: %d valid", len(valid))

            state.sync_stage = "rank"
            ranked = rank_proxies(valid, max_size=max_pool)
            logger.info("Step 3/4: ranked %d", len(ranked))

            state.sync_stage = "save"
            await _write_pool(ranked, synced=True)
            state.sync_stage = ""
            state.sync_failures = 0
            add_event("sync", f"Sync #{attempt} complete: {len(ranked)} proxies")
            logger.info("=== Sync cycle #%d complete ===", attempt)
        except Exception as e:
            state.sync_failures += 1
            add_event(
                "sync",
                f"Sync #{attempt} failed (consecutive failures: {state.sync_failures}): {e}",
                "error",
            )
            logger.error("Sync cycle #%d failed", attempt, exc_info=True)
        finally:
            state.sync_running = False
            state.sync_stage = ""
            state.sync_progress = {}


async def run_health_check() -> list:
    """Проверить живость текущего пула и опубликовать результат.

    Если после проверки живых прокси меньше MIN_POOL_SIZE —
    автоматически запускается цикл синхронизации.
    """
    async with _lock:
        add_event("health", "Health check started")
        logger.info("=== Start health check cycle ===")
        try:
            new_pool = await health_check_cycle(list(state.pool))
            await _write_pool(new_pool)
            alive = health_state.alive_count
            dead = health_state.dead_count
            add_event(
                "health",
                f"Health check done: {alive} alive, {dead} dead, {len(new_pool)} in pool",
            )
            logger.info("=== Health check cycle complete ===")
        except Exception as e:
            add_event("health", f"Health check failed: {e}", "error")
            logger.error("Health check cycle failed", exc_info=True)
            raise

    # Проверяем, не пора ли синхронизироваться
    alive_count = len([p for p in new_pool if p.get("valid")])
    min_pool = setting("min_pool_size")
    if alive_count < min_pool:
        logger.warning(
            "Alive proxies %d < MIN_POOL_SIZE %d, triggering sync",
            alive_count,
            min_pool,
        )
        await run_sync_cycle()

    return new_pool


async def ensure_min_pool() -> None:
    """Гарантировать наличие минимум MIN_POOL_SIZE живых прокси.

    Запускает синхронизацию, если SOCKS5/HTTP запросили её
    (state.needs_sync) или живых прокси меньше лимита.
    """
    if state.sync_running:
        return

    needs_sync = state.needs_sync
    state.needs_sync = False

    alive = len([p for p in state.pool if p.get("valid")])
    min_pool = setting("min_pool_size")
    if needs_sync or alive < min_pool:
        reason = "SOCKS5/HTTP request" if needs_sync else f"alive {alive} < {min_pool}"
        add_event("pool", f"Low pool ({reason}), syncing...", "warn")
        logger.warning("Pool low (%s), running sync cycle", reason)
        await run_sync_cycle()
