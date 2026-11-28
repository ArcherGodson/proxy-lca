"""API читает тот же пул, который обновляет планировщик."""

from fastapi.testclient import TestClient

from app import state
from app.api import app


def _proxy(ip: str, port: int = 8080) -> dict:
    return {
        "ip": ip,
        "port": port,
        "protocol": "http",
        "latency_ms": 12.5,
        "rank": 1,
        "country": "US",
        "anonymity": "elite",
        "valid": True,
    }


def test_pool_endpoint_follows_shared_state():
    state.ready = True
    state.squid_running = True
    state.set_pool([_proxy("1.1.1.1")], synced=True)
    try:
        with TestClient(app) as client:
            first = client.get("/api/pool")
            assert first.status_code == 200
            assert first.json()["proxies"][0]["ip"] == "1.1.1.1"

            state.set_pool([_proxy("8.8.8.8", 3128)])
            second = client.get("/api/pool")
            assert second.json()["proxies"][0]["ip"] == "8.8.8.8"
            assert second.json()["total"] == 1

            stats = client.get("/api/stats")
            assert stats.status_code == 200
            assert stats.json()["pool_size"] == 1
            assert stats.json()["last_sync"]
    finally:
        state.set_pool([])
        state.last_sync = None
        state.ready = False
        state.squid_running = False
