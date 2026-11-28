"""Установка туннеля через upstream-прокси любого протокола.

Поддерживаются: http, https (TLS + CONNECT), socks5, socks4/socks4a.
Используется health-check'ом, verify и SOCKS5-форвардером.

upstream_connect возвращает (conn, reason):
  - conn: (reader, writer) при успехе, иначе None
  - reason: "ok" | "proxy" (вина прокси) | "target" (вина назначения)
"""

import asyncio
import logging
import socket
import ssl
import struct
from typing import Any, Optional

logger = logging.getLogger(__name__)

SUPPORTED = {"http", "https", "socks4", "socks4a", "socks5"}

# Коды отказа, означающие проблему цели, а не прокси
_TARGET_CODES = {3, 4, 5, 6}  # socks5: network unreachable, host unreachable, refused, TTL


def protocol_of(proxy: dict[str, Any]) -> str:
    return str(proxy.get("protocol", "http")).lower()


def is_supported(proxy: dict[str, Any]) -> bool:
    return protocol_of(proxy) in SUPPORTED


async def _read_http_status(reader: asyncio.StreamReader, timeout: float) -> bytes:
    status = await asyncio.wait_for(reader.readline(), timeout)
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout)
        if line in (b"\r\n", b"\n", b""):
            break
    return status


async def _http_tunnel(reader, writer, host: str, port: int, timeout: float) -> int:
    """CONNECT до цели. Возвращает HTTP-код или -1 при отсутствии ответа."""
    writer.write(
        f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()
    )
    await writer.drain()
    status = await _read_http_status(reader, timeout)
    first = status.split(b"\r\n")[0]
    parts = first.split()
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return -1


async def _socks5_tunnel(reader, writer, host: str, port: int, timeout: float) -> int:
    """SOCKS5 CONNECT. Возвращает REP-код (0 = успех) или -1."""
    writer.write(b"\x05\x01\x00")
    await writer.drain()
    resp = await asyncio.wait_for(reader.readexactly(2), timeout)
    if len(resp) < 2 or resp[0] != 0x05 or resp[1] == 0xFF:
        return -1

    try:
        addr = socket.inet_aton(host)
        atyp = 0x01
    except OSError:
        try:
            addr = socket.inet_pton(socket.AF_INET6, host)
            atyp = 0x04
        except OSError:
            atyp = 0x03
            domain = host.encode("idna")
            addr = bytes([len(domain)]) + domain
    writer.write(b"\x05\x01\x00" + bytes([atyp]) + addr + struct.pack("!H", port))
    await writer.drain()

    # Reply: VER REP RSV ATYP BND.ADDR BND.PORT — читаем целиком,
    # иначе хвост ответа уйдёт клиенту как данные.
    head = await asyncio.wait_for(reader.readexactly(4), timeout)
    rep = head[1]
    atyp = head[3]
    if atyp == 0x01:
        await asyncio.wait_for(reader.readexactly(4 + 2), timeout)
    elif atyp == 0x04:
        await asyncio.wait_for(reader.readexactly(16 + 2), timeout)
    elif atyp == 0x03:
        dlen = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
        await asyncio.wait_for(reader.readexactly(dlen + 2), timeout)
    return rep


async def _socks4_tunnel(reader, writer, host: str, port: int, timeout: float) -> int:
    """SOCKS4/4a CONNECT. Возвращает 0x5a при успехе, иначе код ошибки."""
    try:
        addr = socket.inet_aton(host)
        req = struct.pack("!BBH", 0x04, 0x01, port) + addr + b"\x00"
    except OSError:
        # SOCKS4a: IP 0.0.0.x + домен в хвосте
        req = (
            struct.pack("!BBH", 0x04, 0x01, port)
            + b"\x00\x00\x00\x01"
            + b"\x00"
            + host.encode("idna")
            + b"\x00"
        )
    writer.write(req)
    await writer.drain()
    resp = await asyncio.wait_for(reader.readexactly(8), timeout)
    return resp[1] if len(resp) == 8 else -1


def _fail_kind(proto: str, code: int) -> str:
    """По коду отказа определить, кто виноват: прокси или цель."""
    if code == -1:
        return "proxy"  # нет ответа / обрыв — прокси мёртв или не понимает протокол
    if proto in ("http", "https"):
        # 200 — успех; 4xx/5xx от прокси — проблема цели/апстрима цели
        return "target" if 400 <= code < 600 else "proxy"
    if proto == "socks5":
        return "target" if code in _TARGET_CODES else "proxy"
    # socks4: ненулевой код — ошибка на стороне прокси
    return "proxy"


async def upstream_connect(
    proxy: dict[str, Any],
    host: str,
    port: int,
    timeout: float = 5.0,
) -> tuple[Optional[tuple[asyncio.StreamReader, asyncio.StreamWriter]], str]:
    """Установить TCP-соединение к host:port через upstream-прокси.

    Returns:
        ((reader, writer), "ok") при успехе — caller закрывает writer.
        (None, "proxy"|"target") при неудаче.
    """
    proto = protocol_of(proxy)
    if proto not in SUPPORTED:
        return None, "proxy"
    ip, proxy_port = proxy["ip"], int(proxy["port"])

    try:
        if proto == "https":
            ctx = ssl.create_default_context()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    ip, proxy_port, ssl=ctx, server_hostname=ip
                ),
                timeout=timeout,
            )
        else:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, proxy_port), timeout=timeout
            )
    except Exception:
        return None, "proxy"

    try:
        if proto in ("http", "https"):
            code = await _http_tunnel(reader, writer, host, port, timeout)
        elif proto == "socks5":
            code = await _socks5_tunnel(reader, writer, host, port, timeout)
        else:  # socks4 / socks4a
            code = await _socks4_tunnel(reader, writer, host, port, timeout)
    except Exception:
        code = -1

    if proto == "socks5":
        ok = code == 0x00
    elif proto in ("socks4", "socks4a"):
        ok = code == 0x5A
    else:
        ok = code == 200
    if not ok:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        return None, _fail_kind(proto, code)
    return (reader, writer), "ok"
