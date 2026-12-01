"""Модуль для ранжирования прокси по скорости (задержке)."""

import logging
from typing import Any

logger = logging.getLogger(__name__)


def rank_proxies(
    proxies: list[dict[str, Any]], max_size: int = 100
) -> list[dict[str, Any]]:
    """Сформировать пул сством всех протоколов.

    Внутри каждого протокола сортировка по latency, между протоколами —
    round-robin: http/https/socks не вытесняют друг друга, иначе медленные
    socks-апстримы никогда не попали бы в топ по latency.

    Args:
        proxies: список валидных прокси с полем ``latency_ms``.
        max_size: максимальное количество прокси в пуле.

    Returns:
        Отсортированный список (обрезанный до ``max_size``).
    """
    groups: dict[str, list[dict[str, Any]]] = {}
    for p in proxies:
        groups.setdefault(str(p.get("protocol", "http")).lower(), []).append(p)
    for group in groups.values():
        group.sort(key=lambda p: p.get("latency_ms", float("inf")))

    # max_size <= 0 — без ограничений по размеру пула
    limit = max_size if max_size > 0 else float("inf")

    ranked: list[dict[str, Any]] = []
    iters = [iter(g) for g in groups.values()]
    while len(ranked) < limit:
        progressed = False
        for it in iters:
            try:
                ranked.append(next(it))
                progressed = True
            except StopIteration:
                pass
            if len(ranked) >= limit:
                break
        if not progressed:
            break

    # Добавляем ранг
    for i, proxy in enumerate(ranked):
        proxy["rank"] = i + 1

    if len(proxies) > limit:
        logger.info(
            "Пул обрезан: %d -> %d прокси (max_size=%d)",
            len(proxies),
            limit,
            max_size,
        )
    from collections import Counter
    proto_counts = Counter(str(p.get("protocol", "http")).lower() for p in ranked)
    logger.info(
        "Ранжирование: %d прокси %s, средний ping=%.2fms",
        len(ranked),
        dict(proto_counts),
        sum(p.get("latency_ms", 0) for p in ranked) / max(len(ranked), 1),
    )
    return ranked
