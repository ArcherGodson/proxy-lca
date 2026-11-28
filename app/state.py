"""Единое состояние пула для планировщика и REST API."""

import time
from typing import Any, Optional

pool: list[dict[str, Any]] = []
last_sync: Optional[float] = None
start_time: float = time.time()
squid_running: bool = False
# main() выставляет ready до старта uvicorn, чтобы startup API
# не перечитал файл и не затёр уже загруженный пул.
ready: bool = False

# Кэш проверки живости внешних прокси при запросах:
# "ip:port" -> (alive: bool, checked_at: timestamp)
# Используется для rate-limit: не проверять один прокси чаще раза в минуту.
proxy_health: dict[str, tuple[bool, float]] = {}

# Флаг «нужна синхронизация»: ставится SOCKS5, когда все кандидаты мертвы.
# Главный цикл проверяет его периодически и запускает run_sync_cycle.
needs_sync: bool = False

# Главный event loop — нужен SOCKS5-потоку для run_coroutine_threadsafe.
main_loop = None

# Идёт ли сейчас sync — защита от параллельных запусков.
sync_running: bool = False

# Счётчики попыток sync для журнала: попытка N, подряд идущие неудачи.
sync_attempts: int = 0
sync_failures: int = 0

# Ключи «ip:port» прокси, проверяемых прямо сейчас по запросу из UI.
checking_keys: set = set()

# Планировщик и хук применения новых настроек (выставляет main()).
scheduler = None
on_settings_change = None


def get_proxy_health(key: str) -> Optional[tuple[bool, float]]:
    """Получить кэшированную живость прокси по ключу 'ip:port'."""
    return proxy_health.get(key)


def set_proxy_health(key: str, alive: bool) -> None:
    """Сохранить результат проверки живости прокси."""
    proxy_health[key] = (alive, time.time())


def set_pool(new_pool: list[dict[str, Any]], *, synced: bool = False) -> None:
    """Заменить текущий пул. synced=True отмечает время успешной синхронизации."""
    global pool, last_sync
    # Сохраняем added_at для прокси, которые уже были в пуле
    old_added = {
        f"{p['ip']}:{p['port']}": p.get("added_at")
        for p in pool
        if p.get("ip") and p.get("port")
    }
    now = time.time()
    for p in new_pool:
        key = f"{p.get('ip')}:{p.get('port')}"
        p["added_at"] = old_added.get(key) or now
    pool = list(new_pool)
    if synced:
        last_sync = time.time()
