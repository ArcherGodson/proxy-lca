"""Конфигурация приложения (environment variables)."""

import os


def _parse_interval(value: str) -> int:
    """Парсить интервал формата '4h', '30m', '1800s' в секунды."""
    if value.endswith("h"):
        return int(value[:-1]) * 3600
    if value.endswith("m"):
        return int(value[:-1]) * 60
    return int(value)


# --- Sync ---
SYNC_SOURCE_URL: str = os.getenv(
    "SYNC_SOURCE_URL",
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/all/data.txt",
)
SYNC_INTERVAL_STR: str = os.getenv("SYNC_INTERVAL", "4h")
SYNC_INTERVAL_SECONDS = _parse_interval(SYNC_INTERVAL_STR)

# Несколько источников через запятую — повышает шанс найти живые прокси.
# Формат каждого: URL, возвращающий прокси в TXT (ip:port) или JSON.
# Источники всех протоколов: форвардер и health-check поддерживают
# http, https, socks4/socks4a, socks5 (Squid использует только http/https).
SYNC_SOURCE_URLS: list[str] = [
    u.strip()
    for u in os.getenv(
        "SYNC_SOURCE_URLS",
        "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/protocols/http/data.txt"
        + ","
        + "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/protocols/https/data.txt"
        + ","
        + "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/protocols/socks4/data.txt"
        + ","
        + "https://raw.githubusercontent.com/proxifly/free-proxy-list/refs/heads/main/proxies/protocols/socks5/data.txt"
        + ","
        + "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=5000&country=all",
    ).split(",")
    if u.strip()
]

# --- Ports ---
SQUID_HTTP_PORT: int = int(os.getenv("SQUID_HTTP_PORT", "3128"))
SQUID_HTTPS_PORT: int = int(os.getenv("SQUID_HTTPS_PORT", "8443"))
SQUID_SOCKS_PORT: int = int(os.getenv("SQUID_SOCKS_PORT", "1080"))

# --- Pool ---
POOL_FILE: str = os.getenv("POOL_FILE", "/app/data/proxy_pool.json")
MAX_POOL_SIZE: int = int(os.getenv("MAX_POOL_SIZE", "100"))
MIN_POOL_SIZE: int = int(os.getenv("MIN_POOL_SIZE", "10"))

# --- Verification ---
TCP_TIMEOUT: float = float(os.getenv("PING_TIMEOUT", "5"))

# --- Health Check ---
HEALTH_CHECK_INTERVAL_STR: str = os.getenv("HEALTH_CHECK_INTERVAL", "1h")
HEALTH_CHECK_INTERVAL_SECONDS = _parse_interval(HEALTH_CHECK_INTERVAL_STR)

# --- MITM ---
MITM_CERT_DIR: str = os.getenv("MITM_CERT_DIR", "/app/certs")

# --- Squid ---
SQUID_CONFIG_PATH: str = os.getenv("SQUID_CONFIG_PATH", "/etc/squid/squid.conf")
