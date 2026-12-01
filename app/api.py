"""REST API для управления прокси-сервером (FastAPI)."""

import asyncio
import logging
import math
import time
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI
from pydantic import BaseModel

from app import conntrack, state
from app.event_log import add_event
from app.health_check import get_health_metrics, health_state
from app.runtime import run_health_check, run_sync_cycle
from app.sync import load_existing_pool

logger = logging.getLogger(__name__)

# --- Pydantic models ---


class ProxyInfo(BaseModel):
    ip: str
    port: int
    protocol: str
    latency_ms: Optional[float] = None
    rank: int
    country: str = ""
    anonymity: str = ""
    added_at: str = ""
    last_check_at: str = ""
    last_check_status: str = "unknown"
    checking: bool = False
    squid_usable: bool = False
    exit_ip: Optional[str] = None
    remote_latency_ms: Optional[float] = None
    active_sessions: int = 0
    clients: list[str] = []


class PoolResponse(BaseModel):
    updated_at: str
    total: int
    proxies: dict[str, ProxyInfo]


class HealthCheckMetrics(BaseModel):
    in_progress: bool
    total_checked: int
    alive_count: int
    dead_count: int
    current_batch_size: int
    elapsed_seconds: float
    last_check_time: Optional[str]
    concurrency: int = 0
    batch_size: int = 0


class StatsResponse(BaseModel):
    pool_size: int
    avg_latency_ms: float
    best_latency_ms: float
    squid_running: bool
    uptime_seconds: float
    last_sync: Optional[str]
    synced: bool = False
    sync_running: bool = False
    sync_stage: str = ""
    sync_progress: dict = {}
    total_pool_size: int
    working_pool_size: int
    active_users: int = 0
    health_check: HealthCheckMetrics


class SyncRequest(BaseModel):
    source_url: Optional[str] = None


# --- App ---

app = FastAPI(
    title="Proxy for Low-connectivity areas",
    description="HTTP/HTTPS/SOCKS5 proxy with auto-synced upstream pool",
    version="1.1.0",
)

@app.on_event("startup")
async def startup_event():
    """Загрузка пула, если процесс поднят напрямую через uvicorn, без main()."""
    if state.ready:
        return

    from app.config import POOL_FILE
    from app.squid import start_squid

    state.set_pool(await load_existing_pool(POOL_FILE))
    logger.info("Пул загружен: %d прокси", len(state.pool))
    start_squid()
    state.squid_running = True
    state.ready = True


@app.get("/", include_in_schema=False)
async def index():
    """Веб-интерфейс управления."""
    from pathlib import Path
    from fastapi.responses import FileResponse
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/api/health", tags="health")
async def health():
    """Health-check endpoint."""
    return {"status": "ok", "uptime_seconds": time.time() - state.start_time}


def _ts_to_iso(value) -> str:
    """Epoch -> ISO-строка; нечисловое значение возвращаем как есть."""
    if value is None:
        return ""
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    return str(value)


def _finite_or_none(value) -> Optional[float]:
    """inf/nan -> None (JSON их не поддерживает)."""
    if value is None:
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) else None


@app.get("/api/pool", response_model=PoolResponse, tags="pool")
async def get_pool():
    """Получить текущий пул прокси, ключ — 'ip:port'."""
    proxies = state.pool
    updated_at = ""
    if proxies:
        verified_at = proxies[0].get("verified_at", 0)
        updated_at = _ts_to_iso(verified_at)

    result: dict[str, ProxyInfo] = {}
    batch_keys = {
        f"{p.get('ip')}:{p.get('port')}"
        for p in health_state.current_batch
        if p.get("ip") and p.get("port")
    }
    # Squid дедуплицирует parent'ов по IP и умеет только http/https —
    # повторяем эту логику, чтобы показать, какие прокси реально в Squid.
    squid_usable: dict[str, bool] = {}
    seen_squid_ips: set[str] = set()
    _users, per_upstream = conntrack.snapshot(proxies)
    for p in proxies:
        key = f"{p.get('ip')}:{p.get('port')}"
        proto = str(p.get("protocol", "http")).lower()
        usable = proto in ("http", "https") and p.get("ip") not in seen_squid_ips
        if usable:
            seen_squid_ips.add(p.get("ip"))
        squid_usable[key] = usable

    for p in proxies:
        ip, port = p.get("ip", ""), p.get("port", 0)
        key = f"{ip}:{port}"
        checking = key in batch_keys or key in state.checking_keys

        # Статус «живой» — только после health-check (last_checked).
        # verified_at от sync — отдельный статус «синхронизирован».
        last_checked = p.get("last_checked")
        verified_at = p.get("verified_at")
        if checking:
            last_check_at = ""
            last_check_status = "checking"
        elif last_checked:
            last_check_at = _ts_to_iso(last_checked)
            last_check_status = "alive" if p.get("valid", True) else "dead"
        elif verified_at:
            last_check_at = _ts_to_iso(verified_at)
            last_check_status = "synced"
        else:
            last_check_at = ""
            last_check_status = "unknown"

        result[key] = ProxyInfo(
            ip=ip,
            port=port,
            protocol=p.get("protocol", "http"),
            latency_ms=_finite_or_none(p.get("latency_ms")),
            rank=p.get("rank", 0),
            country=p.get("country", ""),
            anonymity=p.get("anonymity", ""),
            added_at=_ts_to_iso(p.get("added_at")),
            last_check_at=last_check_at,
            last_check_status=last_check_status,
            checking=checking,
            squid_usable=squid_usable.get(key, False),
            exit_ip=p.get("exit_ip"),
            remote_latency_ms=_finite_or_none(p.get("remote_latency_ms")),
            active_sessions=(
                per_upstream.get(key, 0)
                + state.upstream_sessions.get(key, 0)
            ),
            clients=sorted(state.upstream_clients.get(key, ())),
        )

    return PoolResponse(
        updated_at=updated_at,
        total=len(result),
        proxies=result,
    )


@app.get("/api/connections", tags="sessions")
async def get_connections():
    """Текущие клиентские подключения (live-снимок).

    SOCKS5-сессии обогащаются точными данными (цель, upstream, время).
    Squid-клиенты — только ip:port и последняя цель из access.log
    (для активного CONNECT-туннеля это и есть текущая цель).
    """
    proto_by_key = {
        f"{p.get('ip')}:{p.get('port')}": str(p.get("protocol", "http"))
        for p in state.pool
    }
    now = time.time()
    out: list[dict] = []
    seen: set[str] = set()

    for c in conntrack.client_connections():
        ep = c["client"]
        seen.add(ep)
        row = {
            "client": ep,
            "proto": c["proto"],
            "dest": "",
            "upstream": "",
            "upstream_proto": "",
            "since": None,
        }
        sess = state.client_sessions.get(ep)
        if sess:
            row.update(
                dest=sess.get("dest", ""),
                upstream=sess.get("upstream", ""),
                upstream_proto=proto_by_key.get(sess.get("upstream", ""), ""),
                since=sess.get("since"),
            )
        else:
            sd = state.squid_dests.get(ep)
            if sd and now - sd[1] < 300:
                row["dest"] = sd[0]
        out.append(row)

    # SOCKS5-сессии, не попавшие в /proc-снимок (редко, но возможно)
    for ep, sess in state.client_sessions.items():
        if ep in seen:
            continue
        out.append({
            "client": ep,
            "proto": "socks5",
            "dest": sess.get("dest", ""),
            "upstream": sess.get("upstream", ""),
            "upstream_proto": proto_by_key.get(sess.get("upstream", ""), ""),
            "since": sess.get("since"),
        })

    out.sort(key=lambda r: (r["client"], r["proto"]))
    return {"connections": out, "total": len(out)}


@app.get("/api/stats", response_model=StatsResponse, tags="stats")
async def get_stats():
    """Получить статистику сервера."""
    proxies = state.pool
    latencies = [
        v for v in (_finite_or_none(p.get("latency_ms")) for p in proxies)
        if v is not None
    ]
    if latencies:
        avg_lat = sum(latencies) / len(latencies)
        best_lat = min(latencies)
    else:
        avg_lat = 0
        best_lat = 0

    active_users, _per_upstream = conntrack.snapshot(proxies)
    health_metrics = get_health_metrics(len(proxies), len([p for p in proxies if p.get("valid")]))

    return StatsResponse(
        pool_size=len(proxies),
        avg_latency_ms=round(avg_lat, 2),
        best_latency_ms=round(best_lat, 2),
        squid_running=state.squid_running,
        uptime_seconds=round(time.time() - state.start_time, 1),
        last_sync=(
            datetime.fromtimestamp(state.last_sync, tz=timezone.utc).isoformat()
            if state.last_sync is not None
            else None
        ),
        synced=state.last_sync is not None,
        sync_running=state.sync_running,
        sync_stage=state.sync_stage,
        sync_progress=state.sync_progress,
        total_pool_size=len(proxies),
        working_pool_size=len([p for p in proxies if p.get("valid")]),
        active_users=active_users,
        health_check=HealthCheckMetrics(**health_metrics),
    )


@app.get("/api/events", tags="events")
async def get_events(limit: int = 200):
    """Журнал событий (новые первыми)."""
    from app.event_log import get_events as _get
    return {"events": _get(limit)}


@app.get("/api/requests", tags="events")
async def get_requests(limit: int = 200):
    """Журнал пользовательских запросов (http/socks5) с IP клиентов."""
    from app.event_log import get_requests as _get
    return {"requests": _get(limit)}


@app.post("/api/sync", tags="sync")
async def trigger_sync(req: SyncRequest = None):
    """Запустить синхронизацию пула вручную (асинхронно)."""
    from app.settings_store import get_all as settings_all

    logger.info("Ручная синхронизация запущена (асинхронно)")
    add_event("sync", "Manual sync requested")  # noqa: F821
    source_url = req.source_url if req else None

    # Без явного URL — используем все настроенные источники
    asyncio.create_task(run_sync_cycle(source_url))

    return {
        "status": "ok",
        "message": "Sync started in background",
        "source_url": source_url or settings_all().get("sync_sources"),
    }


@app.get("/api/settings", tags="settings")
async def get_settings():
    """Текущие настройки приложения."""
    from app.settings_store import get_all as settings_all, load
    if not settings_all().get("sync_sources"):
        load()
    return {"settings": settings_all()}


@app.post("/api/settings", tags="settings")
async def update_settings(payload: dict):
    """Обновить настройки и применить без рестарта."""
    from app.event_log import add_event
    from app.settings_store import update as settings_update

    try:
        new_settings = settings_update(payload.get("settings", payload))
    except (ValueError, KeyError) as e:
        return {"status": "error", "message": str(e)}

    add_event("settings", "Settings updated")
    if state.on_settings_change:
        try:
            state.on_settings_change()
        except Exception as e:
            logger.warning("Failed to apply settings: %s", e)
    return {"status": "ok", "settings": new_settings}


class CheckProxyRequest(BaseModel):
    ip: str
    port: int


@app.post("/api/check-proxy", tags="pool")
async def check_proxy_now(req: CheckProxyRequest):
    """Принудительная health-check одного прокси из пула."""
    from app.event_log import add_event as _ev
    from app.health_check import check_proxy_health

    key = f"{req.ip}:{req.port}"
    proxy = next(
        (
            p for p in state.pool
            if p.get("ip") == req.ip and int(p.get("port", 0)) == int(req.port)
        ),
        None,
    )
    if proxy is None:
        return {"status": "error", "message": "proxy not in pool"}

    state.checking_keys.add(key)
    try:
        result = await check_proxy_health(proxy)
    finally:
        state.checking_keys.discard(key)

    # check_proxy_health мутирует dict — обновляем запись в пуле
    for i, p in enumerate(state.pool):
        if p.get("ip") == req.ip and int(p.get("port", 0)) == int(req.port):
            state.pool[i] = result
            break
    state.set_proxy_health(key, bool(result.get("valid")))

    latency = result.get("latency_ms", float("inf"))
    _ev(
        "health",
        f"Manual check {key}: {'alive' if result.get('valid') else 'dead'}",
        "info" if result.get("valid") else "warn",
    )
    return {
        "status": "ok",
        "valid": bool(result.get("valid")),
        "latency_ms": None if latency == float("inf") else latency,
    }


@app.post("/api/health-check", tags="health")
async def trigger_health_check():
    """Запустить проверку живости прокси вручную."""
    from app.event_log import add_event

    logger.info("Ручная проверка живости запущена")
    add_event("health", "Manual health check requested")

    try:
        new_pool = await run_health_check()

        return {
            "status": "ok",
            "alive": health_state.alive_count,
            "dead": health_state.dead_count,
            "final_pool_size": len(new_pool),
            "metrics": health_state.to_dict(),
        }
    except Exception as e:
        logger.error("Проверка живости провалилась: %s", e, exc_info=True)
        return {"status": "error", "message": str(e)}
