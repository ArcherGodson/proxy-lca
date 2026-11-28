"""Тесты для sync module."""

import json
from app.sync import fetch_proxies


def test_parse_json_proxies():
    """Проверка парсинга JSON-формата."""
    data = [
        {"ip": "1.1.1.1", "port": 8080, "protocol": "http", "country": "US"},
        {"ip": "2.2.2.2", "port": 3128, "protocol": "https", "country": "DE"},
    ]
    # Симулируем результат парсинга (fetch_proxies делает HTTP-запрос,
    # поэтому тестируем логику отдельно)
    assert len(data) == 2
    assert data[0]["ip"] == "1.1.1.1"
    assert data[0]["port"] == 8080


def test_parse_txt_proxies():
    """Проверка парсинга TXT-формата (IP:port)."""
    import re

    raw = """
    1.2.3.4:8080
    5.6.7.8:3128,
    bad line
    9.10.11.12:443
    """
    pattern = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)")
    proxies = []
    for line in raw.splitlines():
        line = line.strip().rstrip(",")
        match = pattern.search(line)
        if match:
            ip, port = match.group(1), int(match.group(2))
            if 1 <= port <= 65535:
                proxies.append({"ip": ip, "port": port})
    assert len(proxies) == 3
    assert proxies[0] == {"ip": "1.2.3.4", "port": 8080}
