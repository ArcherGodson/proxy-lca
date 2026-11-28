"""Модуль для синхронизации пула прокси из GitHub-репозитория."""

import json
import logging
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import aiofiles
import aiohttp

logger = logging.getLogger(__name__)

DEFAULT_SOURCE_URL = (
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/all/data.txt"
)


async def fetch_proxies(url: str = DEFAULT_SOURCE_URL) -> list[dict[str, Any]]:
    """Загрузить список прокси из GitHub-репозитория.

    Ожидается JSON-массив объектов с полями:
      - ip: str
      - port: int
      - protocol: str  (http/https/socks5, опционально)
      - country: str   (опционально)
      - anonymity: str (опционально)

    Если файл имеет другой формат (CSV/TXT), парсер попытается
    восстановить IP:port из строк вида «1.2.3.4:5678».
    """
    async with aiohttp.ClientSession() as session:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
            resp.raise_for_status()
            raw = await resp.text()

    # Пробуем распарсить как JSON
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            proxies = []
            for item in data:
                ip = str(item.get("ip", "")).strip()
                port = int(item.get("port", 0))
                if ip and 1 <= port <= 65535:
                    proxies.append(
                        {
                            "ip": ip,
                            "port": port,
                            "protocol": item.get("protocol", "http"),
                            "country": item.get("country", ""),
                            "anonymity": item.get("anonymity", ""),
                            "source": "github",
                        }
                    )
            logger.info("Загружено %d прокси из %s", len(proxies), url)
            return proxies
    except (json.JSONDecodeError, ValueError, KeyError):
        logger.debug("Не JSON-формат, пробую парсить как TXT/CSV")

    # Fallback: ищем паттерн [scheme://]IP:port в каждой строке
    # Формат proxifly: "socks5://1.2.3.4:1080", "http://1.2.3.4:8080"
    proxies = []
    pattern = re.compile(r"(?:(\w+)://)?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)")
    for line in raw.splitlines():
        line = line.strip().rstrip(",")
        match = pattern.search(line)
        if match:
            scheme = (match.group(1) or "http").lower()
            ip, port = match.group(2), int(match.group(3))
            if 1 <= port <= 65535:
                proxies.append(
                    {
                        "ip": ip,
                        "port": port,
                        "protocol": scheme,
                        "country": "",
                        "anonymity": "",
                        "source": "github",
                    }
                )

    logger.info("Загружено %d прокси (TXT-формат) из %s", len(proxies), url)
    return proxies


async def fetch_all_proxies(urls: list[str]) -> list[dict[str, Any]]:
    """Загрузить и объединить прокси из нескольких источников.

    Дедупликация по ip:port. Ошибка одного источника не роняет остальные.
    """
    merged: dict[str, dict[str, Any]] = {}
    for url in urls:
        try:
            proxies = await fetch_proxies(url)
        except Exception as e:
            logger.warning("Не удалось загрузить %s: %s", url, e)
            continue
        for p in proxies:
            merged.setdefault(f"{p['ip']}:{p['port']}", p)
    logger.info("Всего уникальных прокси из %d источников: %d", len(urls), len(merged))
    return list(merged.values())


async def load_existing_pool(pool_path: str) -> list[dict[str, Any]]:
    """Загрузить существующий пул прокси из файла.

    Формат файла:
      - {"updated_at": "...", "proxies": [...]} — полный формат
      - [...] — просто список прокси
    """
    path = Path(pool_path)
    if not path.exists():
        return []
    try:
        async with aiofiles.open(path, "r") as f:
            content = await f.read()
        data = json.loads(content)
        if isinstance(data, list):
            return data
        if isinstance(data, dict) and "proxies" in data:
            return data["proxies"]
    except (json.JSONDecodeError, OSError) as e:
        logger.warning("Не удалось загрузить существующий пул: %s", e)
    return []


async def save_pool(pool: list[dict[str, Any]], pool_path: str) -> None:
    """Сохранить пул прокси в JSON-файл."""
    path = Path(pool_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "proxies": pool,
    }
    async with aiofiles.open(path, "w") as f:
        await f.write(json.dumps(data, indent=2, ensure_ascii=False))
    logger.info("Пул сохранён: %d прокси в %s", len(pool), pool_path)
