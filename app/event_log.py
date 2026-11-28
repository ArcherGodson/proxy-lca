"""Журнал событий для веб-интерфейса (ring buffer в памяти)."""

import time
from collections import deque
from typing import Any

MAX_EVENTS = 500
_events: deque = deque(maxlen=MAX_EVENTS)


def add_event(kind: str, message: str, level: str = "info", **fields: Any) -> None:
    """Записать событие. level: info | warn | error.

    kind="request" — пользовательский запрос (поля proto, client).
    Остальные kind — системные события.
    """
    _events.appendleft({
        "ts": time.time(),
        "kind": kind,
        "level": level,
        "message": message,
        **fields,
    })


def get_events(limit: int = 200) -> list[dict[str, Any]]:
    """Системные события (без пользовательских запросов), новые первыми."""
    return [e for e in _events if e.get("kind") != "request"][:limit]


def get_requests(limit: int = 200) -> list[dict[str, Any]]:
    """Только пользовательские запросы (kind='request'), новые первыми."""
    return [e for e in _events if e.get("kind") == "request"][:limit]
