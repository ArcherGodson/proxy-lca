"""Подсчёт активных TCP-сессий через прокси по /proc/net/tcp{,6}.

Два среза:
- active_users — установленные соединения клиентов к нашим портам
  (Squid http/https + SOCKS5-форвардер);
- per-upstream — установленные соединения к ip:port каждого прокси пула
  (Squid→parent и форвардер→upstream) = активные форварды через него.

Health-check коннекты к апстримам тоже попадают в per-upstream, но живут
секунды — на фоне пользовательских сессий незначительны.
"""

import os
import socket
from typing import Optional

from app.config import SQUID_HTTP_PORT, SQUID_HTTPS_PORT, SQUID_SOCKS_PORT

CLIENT_PORTS = {SQUID_HTTP_PORT, SQUID_HTTPS_PORT, SQUID_SOCKS_PORT}
_PORT_PROTO = {
    SQUID_HTTP_PORT: "http",
    SQUID_HTTPS_PORT: "https",
    SQUID_SOCKS_PORT: "socks5",
}
_TCP_FILES = ("/proc/net/tcp", "/proc/net/tcp6")
_ESTABLISHED = "01"
# Наш python-процесс (api/форвардер/health-check) — его upstream-коннекты
# не считаем тут: форвардер учитывается в state.upstream_sessions,
# health-check/verify — служебный шум.
_PYTHON_COMM_PREFIX = "python"


def _ip_from_hex(hex_ip: str) -> Optional[str]:
    """HEX-адрес из /proc/net/tcp -> строка IP (v4 и v6, включая v4-mapped)."""
    try:
        raw = bytes.fromhex(hex_ip)
    except ValueError:
        return None
    if len(raw) == 4:
        return socket.inet_ntop(socket.AF_INET, raw)
    if len(raw) == 16:
        if raw[:12] == b"\x00" * 10 + b"\xff\xff":
            return socket.inet_ntop(socket.AF_INET, raw[12:])
        return socket.inet_ntop(socket.AF_INET6, raw)
    return None


def _iter_connections():
    """Yield (local_port, remote_ip, remote_port, inode) для ESTABLISHED."""
    for path in _TCP_FILES:
        try:
            with open(path) as f:
                next(f, None)  # заголовок
                for line in f:
                    parts = line.split()
                    if len(parts) < 10 or parts[3] != _ESTABLISHED:
                        continue
                    try:
                        _lip, lport = parts[1].rsplit(":", 1)
                        rip_hex, rport = parts[2].rsplit(":", 1)
                    except ValueError:
                        continue
                    rip = _ip_from_hex(rip_hex)
                    if rip is None:
                        continue
                    yield int(lport, 16), rip, int(rport, 16), parts[9]
        except (FileNotFoundError, PermissionError):
            continue


def _socket_comm_map() -> dict[str, str]:
    """inode -> comm процесса-владельца сокета (через /proc/*/fd)."""
    owners: dict[str, str] = {}
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except FileNotFoundError:
        return owners
    for pid in pids:
        try:
            with open(f"/proc/{pid}/comm") as f:
                comm = f.read().strip()
        except OSError:
            continue
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                tgt = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if tgt.startswith("socket:[") and tgt.endswith("]"):
                owners[tgt[8:-1]] = comm
    return owners


def snapshot(pool: list[dict]) -> tuple[int, dict[str, int]]:
    """Снимок активных сессий.

    Args:
        pool: список прокси (ip/port).

    Returns:
        (active_users, {"ip:port": count}) — клиентов к нашим портам
        и число upstream-соединений, принадлежащих Squid (parent-коннекты).
        SOCKS5-форвардер считается отдельно на уровне приложения
        (state.upstream_sessions) — его короткоживущие туннели к тому же
        upstream не должны дублироваться здесь.
    """
    upstream = {
        (str(p.get("ip")), int(p.get("port", 0))): f"{p.get('ip')}:{p.get('port')}"
        for p in pool
        if p.get("ip") and p.get("port")
    }
    owners = _socket_comm_map()
    users = 0
    per_upstream: dict[str, int] = {}
    for lport, rip, rport, inode in _iter_connections():
        if lport in CLIENT_PORTS:
            users += 1
        # Upstream-коннекты не от python-процесса = Squid cache_peer.
        # fd-таргеты squid (uid 13) нам недоступны, поэтому фильтруем
        # наоборот: python-сокеты читаемы, всё остальное — squid.
        comm = owners.get(inode, "")
        if comm.startswith(_PYTHON_COMM_PREFIX):
            continue
        key = upstream.get((rip, rport))
        if key:
            per_upstream[key] = per_upstream.get(key, 0) + 1
    return users, per_upstream


def client_connections() -> list[dict]:
    """Активные клиентские соединения к нашим портам.

    Returns:
        [{"client": "ip:port", "port": локальный порт, "proto": ...}]
    """
    conns = []
    for lport, rip, rport, _inode in _iter_connections():
        if lport not in CLIENT_PORTS:
            continue
        conns.append({
            "client": f"{rip}:{rport}",
            "port": lport,
            "proto": _PORT_PROTO.get(lport, str(lport)),
        })
    return conns
