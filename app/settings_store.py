"""Настройки приложения: дефолты из env + переопределение из settings.json."""

import json
import logging
import os
import time
from pathlib import Path
from typing import Any

from app.config import (
    HEALTH_CHECK_INTERVAL_SECONDS,
    MAX_POOL_SIZE,
    MIN_POOL_SIZE,
    SYNC_INTERVAL_SECONDS,
    SYNC_SOURCE_URLS,
)

logger = logging.getLogger(__name__)

SETTINGS_FILE = os.getenv("SETTINGS_FILE", "/app/data/settings.json")

INT_KEYS = {
    "sync_interval",
    "health_check_interval",
    "health_check_concurrency",
    "health_check_batch_size",
    "ensure_pool_interval",
    "pool_guard_interval",
    "min_pool_size",
    "max_pool_size",
    "low_alive_threshold",
}

DEFAULTS: dict[str, Any] = {
    "sync_sources": list(SYNC_SOURCE_URLS),
    "sync_interval": SYNC_INTERVAL_SECONDS,
    "health_check_interval": HEALTH_CHECK_INTERVAL_SECONDS,
    "health_check_concurrency": 50,
    "health_check_batch_size": 50,
    "ensure_pool_interval": 600,
    "pool_guard_interval": 60,
    "min_pool_size": MIN_POOL_SIZE,
    "max_pool_size": MAX_POOL_SIZE,
    "low_alive_threshold": 3,
}

_settings: dict[str, Any] = {}


def _coerce(key: str, value: Any) -> Any:
    """Привести значение к нужному типу; KeyError/ValueError при мусоре."""
    if key == "sync_sources":
        if isinstance(value, str):
            value = [u.strip() for u in value.replace("\n", ",").split(",") if u.strip()]
        if not isinstance(value, list) or not all(isinstance(u, str) for u in value):
            raise ValueError("sync_sources must be a list of URLs")
        return value
    if key in INT_KEYS:
        v = int(value)
        # max_pool_size = -1 — синхронизация без ограничений по количеству
        if v <= 0 and not (key == "max_pool_size" and v == -1):
            raise ValueError(f"{key} must be > 0")
        return v
    raise KeyError(key)


def load() -> dict[str, Any]:
    """Загрузить настройки из файла поверх дефолтов."""
    global _settings
    _settings = dict(DEFAULTS)
    path = Path(SETTINGS_FILE)
    if path.exists():
        try:
            data = json.loads(path.read_text())
            for k, v in data.items():
                if k in DEFAULTS:
                    try:
                        _settings[k] = _coerce(k, v)
                    except (ValueError, KeyError) as e:
                        logger.warning("Bad setting %s=%r: %s", k, v, e)
        except Exception as e:
            logger.warning("Failed to load settings: %s", e)
    return get_all()


def get(key: str, default: Any = None) -> Any:
    """Получить значение настройки."""
    return _settings.get(key, DEFAULTS.get(key, default))


def get_all() -> dict[str, Any]:
    """Все текущие настройки."""
    return dict(_settings) if _settings else dict(DEFAULTS)


def update(new_values: dict[str, Any]) -> dict[str, Any]:
    """Обновить настройки, провалидировать, сохранить в файл."""
    global _settings
    if not _settings:
        load()
    for k, v in new_values.items():
        if k not in DEFAULTS:
            continue
        _settings[k] = _coerce(k, v)
    try:
        Path(SETTINGS_FILE).parent.mkdir(parents=True, exist_ok=True)
        Path(SETTINGS_FILE).write_text(json.dumps(_settings, indent=2))
    except OSError as e:
        logger.error("Failed to save settings: %s", e)
    return get_all()
