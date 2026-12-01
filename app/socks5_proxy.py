"""SOCKS5 proxy server, форвардит трафик через прокси из пула."""

import asyncio
import logging
import struct
import socket
import time
import random
from typing import Any, Optional

from app import state
from app.event_log import add_event
from app.upstream import is_supported, upstream_connect

logger = logging.getLogger(__name__)

# SOCKS5 methods
METHOD_NO_AUTH = 0x00
METHOD_GSSAPI = 0x01
METHOD_PASSWORD = 0x02
NO_ACCEPTABLE_METHODS = 0xFF

# SOCKS5 commands
CMD_CONNECT = 0x01
CMD_BIND = 0x02
CMD_UDP_ASSOCIATE = 0x03

# SOCKS5 address types
ATYP_IPV4 = 0x01
ATYP_DOMAIN = 0x03
ATYP_IPV6 = 0x04

# SOCKS5 reply codes
REP_SUCCESS = 0x00
REP_GENERAL = 0x01
REP_RULES = 0x02
REP_CONN_REFUSED = 0x05
REP_TTL_EXPIRED = 0x06
REP_ADDR_TYPE = 0x08


class SOCKS5Handler:
    """Обработчик SOCKS5-соединений."""

    def __init__(self, proxy_pool_getter):
        """
        Args:
            proxy_pool_getter: функция, возвращающая текущий пул прокси
        """
        self.proxy_pool_getter = proxy_pool_getter

    async def handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Обработать одно SOCKS5-соединение."""
        try:
            # Шаг 1: Methods negotiation
            methods_data = await reader.read(4)
            if len(methods_data) < 2:
                writer.close()
                return

            num_methods = methods_data[1]
            if len(methods_data) < 2 + num_methods:
                methods_data += await reader.read(num_methods)

            # Отвечаем NO AUTH
            writer.write(struct.pack("!BB", 0x05, METHOD_NO_AUTH))
            await writer.drain()

            # Шаг 2: Request
            request = await reader.read(4)
            if len(request) < 4:
                writer.close()
                return

            version, cmd, _, atyp = struct.unpack("!BBBB", request)
            if version != 0x05:
                self._send_reply(writer, REP_ADDR_TYPE)
                writer.close()
                return

            # Читаем адрес
            dest_addr = ""
            dest_port = 0

            if atyp == ATYP_IPV4:
                addr_data = await reader.read(4)
                dest_addr = socket.inet_ntoa(addr_data)
                port_data = await reader.read(2)
                dest_port = struct.unpack("!H", port_data)[0]
            elif atyp == ATYP_DOMAIN:
                domain_len = await reader.read(1)
                if len(domain_len) < 1:
                    writer.close()
                    return
                domain_len = domain_len[0]
                domain = await reader.read(domain_len)
                dest_addr = domain.decode("utf-8", errors="replace")
                port_data = await reader.read(2)
                dest_port = struct.unpack("!H", port_data)[0]
            elif atyp == ATYP_IPV6:
                addr_data = await reader.read(16)
                dest_addr = socket.inet_ntop(socket.AF_INET6, addr_data)
                port_data = await reader.read(2)
                dest_port = struct.unpack("!H", port_data)[0]
            else:
                self._send_reply(writer, REP_ADDR_TYPE)
                writer.close()
                return

            logger.info("SOCKS5 CONNECT %s:%d", dest_addr, dest_port)

            peer = writer.get_extra_info("peername")
            client_ip = peer[0] if peer else "?"

            # Шаг 3: Forward через прокси из пула
            if cmd == CMD_CONNECT:
                await self._forward_through_proxy(
                    writer, reader, dest_addr, dest_port, client_ip
                )
            else:
                self._send_reply(writer, REP_RULES)
                writer.close()

        except Exception as e:
            logger.error("SOCKS5 error: %s", e, exc_info=True)
            try:
                writer.close()
            except Exception:
                pass

    def _send_reply(self, writer: asyncio.StreamWriter, rep: int, atyp: int = ATYP_IPV4, addr: bytes = b"\x00\x00\x00\x00", port: int = 0):
        """Отправить SOCKS5 reply."""
        reply = struct.pack("!BBBB", 0x05, rep, 0x00, atyp)
        if atyp == ATYP_IPV4:
            reply += addr + struct.pack("!H", port)
        writer.write(reply)

    async def _is_proxy_alive(self, proxy: dict[str, Any]) -> bool:
        """Проверить живость прокси с rate-limit 1 минута на прокси.

        Использует кэш в state.proxy_health: если прокси проверялся
        менее 60 секунд назад, возвращает кэшированный результат.
        """
        ip = proxy["ip"]
        port = int(proxy["port"])
        key = f"{ip}:{port}"

        # Проверяем кэш
        cached = state.get_proxy_health(key)
        if cached is not None:
            alive, checked_at = cached
            if time.time() - checked_at < 60:
                return alive

        # Проверяем TCP-соединение
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=3,
            )
            writer.close()
            await writer.wait_closed()
            state.set_proxy_health(key, True)
            return True
        except Exception:
            state.set_proxy_health(key, False)
            return False

    def _get_all_proxies(self) -> list[dict[str, Any]]:
        """Получить все валидные прокси из пула."""
        pool = self.proxy_pool_getter()
        if not pool:
            return []
        valid_proxies = []
        now = time.time()
        for p in pool:
            if not p.get("valid", True):
                continue
            # Форвардим через upstream_connect — поддерживаются
            # http, https, socks4/socks4a, socks5
            if not is_supported(p):
                continue
            # Пропускаем прокси, недавно уличённые в смерти (кэш 60 сек)
            h = state.get_proxy_health(f"{p['ip']}:{p['port']}")
            if h is not None and not h[0] and now - h[1] < 60:
                continue
            valid_proxies.append(p)
        # Сначала прокси, недавно прошедшие health-check (HTTP-верификация),
        # затем остальные — по latency.

        def _sort_key(p: dict) -> tuple:
            last_checked = p.get("last_checked", 0)
            recently_verified = 1 if (last_checked and now - last_checked < 3600) else 0
            return (recently_verified, p.get("latency_ms", float("inf")))

        valid_proxies.sort(key=_sort_key, reverse=True)
        return valid_proxies

    async def _forward_through_proxy(
        self,
        writer_client: asyncio.StreamWriter,
        reader_client: asyncio.StreamReader,
        dest_addr: str,
        dest_port: int,
        client_ip: str = "?",
    ):
        """Перенаправить трафик через прокси из пула с fallback."""
        peer = writer_client.get_extra_info("peername")
        client_ep = f"{peer[0]}:{peer[1]}" if peer else client_ip
        # Пробуем не более MAX_ATTEMPTS прокси за один запрос,
        # чтобы не ждать слишком долго на мёртвых прокси.
        proxies = self._get_all_proxies()[:15]
        # Живых кандидатов меньше порога — просим главный цикл искать новые
        from app.settings_store import get as _setting
        min_alive = int(_setting("low_alive_threshold", 3))
        if len(proxies) < min_alive:
            state.needs_sync = True
            # Если живых ноль — запускаем поиск немедленно в главном цикле
            if not proxies and state.main_loop is not None:
                try:
                    from app.runtime import ensure_min_pool
                    asyncio.run_coroutine_threadsafe(ensure_min_pool(), state.main_loop)
                except Exception:
                    pass
        if not proxies:
            logger.warning("SOCKS5: No valid proxies in pool, failing")
            add_event(
                "request",
                f"{dest_addr}:{dest_port} — нет прокси в пуле",
                "warn",
                proto="socks5",
                client=client_ep,
                dst=f"{dest_addr}:{dest_port}",
            )
            self._send_reply(writer_client, REP_GENERAL)
            writer_client.close()
            return

        last_error = None
        saw_proxy_fail = False
        for proxy in proxies:
            proxy_ip = proxy["ip"]
            proxy_port = proxy["port"]
            health_key = f"{proxy_ip}:{proxy_port}"

            # Если прокси недавно помечен мёртвым — пропускаем без проверки
            cached = state.get_proxy_health(health_key)
            if cached is not None:
                alive, checked_at = cached
                if not alive and time.time() - checked_at < 60:
                    logger.debug("SOCKS5: Proxy %s dead (cached), skipping", health_key)
                    continue

            logger.info("SOCKS5: Trying proxy %s:%d (%s) for %s:%d",
                        proxy_ip, proxy_port, proxy.get("protocol", "http"), dest_addr, dest_port)

            writer_proxy = None
            session_open = False

            try:
                # Устанавливаем туннель до цели через upstream-прокси
                # (http CONNECT / https+CONNECT / socks4 / socks5)
                conn, reason = await upstream_connect(
                    proxy, dest_addr, dest_port, timeout=6
                )
                if conn is None:
                    if reason == "proxy":
                        # Вина прокси — помечаем мёртвым, иначе guard/
                        # ensure_pool видят stale valid=True и не запускают
                        # health-check. Target-ошибки прокси не наказывают.
                        state.set_proxy_health(health_key, False)
                        proxy["valid"] = False
                        proxy["last_checked"] = time.time()
                        saw_proxy_fail = True
                    last_error = f"{reason} fail"
                    continue
                reader_proxy, writer_proxy = conn

                # Туннель установлен — отмечаем прокси живым
                state.set_proxy_health(health_key, True)
                state.upstream_sessions[health_key] = (
                    state.upstream_sessions.get(health_key, 0) + 1
                )
                session_open = True
                state.upstream_clients.setdefault(health_key, set()).add(client_ep)
                state.client_sessions[client_ep] = {
                    "dest": f"{dest_addr}:{dest_port}",
                    "upstream": health_key,
                    "since": time.time(),
                }
                logger.info("SOCKS5 CONNECT OK %s:%d via %s:%d (%s)",
                            dest_addr, dest_port, proxy_ip, proxy_port,
                            proxy.get("protocol", "http"))
                add_event(
                    "request",
                    f"{dest_addr}:{dest_port} via {proxy_ip}:{proxy_port} ({proxy.get('protocol', 'http')})",
                    "info",
                    proto="socks5",
                    client=client_ep,
                    dst=f"{dest_addr}:{dest_port}",
                )
                self._send_reply(writer_client, REP_SUCCESS)
                await writer_client.drain()

                # Форвардим данные в обе стороны
                await asyncio.gather(
                    self._copy(reader_client, writer_proxy),
                    self._copy(reader_proxy, writer_client),
                    return_exceptions=True,
                )
                return  # Успех, выходим из цикла

            except (asyncio.TimeoutError, ConnectionError, OSError) as e:
                logger.error("SOCKS5 forward error via %s:%d: %s", proxy_ip, proxy_port, e)
                state.set_proxy_health(f"{proxy_ip}:{proxy_port}", False)
                proxy["valid"] = False
                proxy["last_checked"] = time.time()
                saw_proxy_fail = True
                last_error = str(e)
            finally:
                try:
                    if writer_proxy:
                        writer_proxy.close()
                except Exception:
                    pass
                if session_open and health_key in state.upstream_sessions:
                    state.upstream_sessions[health_key] -= 1
                    if state.upstream_sessions[health_key] <= 0:
                        del state.upstream_sessions[health_key]
                    clients = state.upstream_clients.get(health_key)
                    if clients is not None:
                        clients.discard(client_ep)
                        if not clients:
                            del state.upstream_clients[health_key]
                    state.client_sessions.pop(client_ep, None)

        # Все прокси не сработали. Синхронизацию запрашиваем только если
        # были сбои на стороне прокси — мёртвая цель sync не лечит.
        if saw_proxy_fail:
            state.needs_sync = True
        add_event(
            "request",
            f"{dest_addr}:{dest_port} — все прокси недоступны ({last_error})",
            "error",
            proto="socks5",
            client=client_ep,
            dst=f"{dest_addr}:{dest_port}",
        )
        logger.error("SOCKS5: All proxies failed for %s:%d, last error: %s", dest_addr, dest_port, last_error)
        self._send_reply(writer_client, REP_CONN_REFUSED)
        writer_client.close()

    async def _copy(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Перенаправить данные от reader к writer."""
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (asyncio.CancelledError, Exception):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


async def start_socks5_proxy(
    host: str = "0.0.0.0",
    port: int = 1080,
    proxy_pool_getter = None,
):
    """Запустить SOCKS5 прокси-сервер."""
    handler = SOCKS5Handler(proxy_pool_getter)

    server = await asyncio.start_server(
        handler.handle_client, host, port
    )

    logger.info("SOCKS5 proxy started on %s:%d", host, port)
    logger.info("Forwards traffic through random proxy from pool")

    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    import sys

    from app import state

    socks_port = int(sys.argv[1]) if len(sys.argv) > 1 else 1080

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    asyncio.run(start_socks5_proxy(port=socks_port, proxy_pool_getter=lambda: state.pool))
