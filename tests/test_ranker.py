"""Тесты для ranker."""

from app.ranker import rank_proxies


def test_rank_proxies_sorts_by_latency():
    proxies = [
        {"ip": "1.1.1.1", "port": 80, "latency_ms": 200},
        {"ip": "2.2.2.2", "port": 80, "latency_ms": 50},
        {"ip": "3.3.3.3", "port": 80, "latency_ms": 100},
    ]
    result = rank_proxies(proxies, max_size=10)
    assert result[0]["latency_ms"] == 50
    assert result[1]["latency_ms"] == 100
    assert result[2]["latency_ms"] == 200


def test_rank_proxies_truncates():
    proxies = [
        {"ip": f"{i}.{i}.{i}.{i}", "port": 80, "latency_ms": i * 10}
        for i in range(1, 11)
    ]
    result = rank_proxies(proxies, max_size=3)
    assert len(result) == 3
    assert result[0]["latency_ms"] == 10
    assert result[2]["latency_ms"] == 30


def test_rank_proxies_adds_rank():
    proxies = [
        {"ip": "1.1.1.1", "port": 80, "latency_ms": 100},
        {"ip": "2.2.2.2", "port": 80, "latency_ms": 50},
    ]
    result = rank_proxies(proxies, max_size=10)
    assert result[0]["rank"] == 1
    assert result[1]["rank"] == 2
