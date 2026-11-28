"""Проверка, что валидация через пул реально выходит на целевой прокси."""

import asyncio

from app.verify import check_http_proxy_via_pool


def _run(coro):
    return asyncio.run(coro)


async def _serve(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


def test_via_pool_fetches_through_target():
    async def scenario():
        seen = []

        async def handle(reader, writer):
            header = await reader.readuntil(b"\r\n\r\n")
            seen.append(header)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            inner = await reader.readuntil(b"\r\n\r\n")
            seen.append(inner)
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n1.2.3.4")
            await writer.drain()
            writer.close()

        server, port = await _serve(handle)
        try:
            latency = await check_http_proxy_via_pool(
                "9.9.9.9",
                8080,
                [{"ip": "127.0.0.1", "port": port, "rank": 1, "protocol": "http"}],
                timeout=2,
            )
        finally:
            server.close()
            await server.wait_closed()

        assert latency < float("inf")
        assert seen[0].startswith(b"CONNECT 9.9.9.9:8080")
        assert b"http://ipv4.icanhazip.com" in seen[1]

    _run(scenario())


def test_gateway_200_without_connect_is_not_success():
    async def scenario():
        async def handle(reader, writer):
            data = await reader.readuntil(b"\r\n\r\n")
            if data.startswith(b"GET "):
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            else:
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()

        server, port = await _serve(handle)
        try:
            latency = await check_http_proxy_via_pool(
                "9.9.9.9",
                8080,
                [{"ip": "127.0.0.1", "port": port, "rank": 1, "protocol": "http"}],
                timeout=2,
            )
        finally:
            server.close()
            await server.wait_closed()
        assert latency == float("inf")

    _run(scenario())


def test_via_pool_does_not_use_target_as_its_own_gateway():
    async def scenario():
        hit = False

        async def handle(reader, writer):
            nonlocal hit
            hit = True
            writer.close()

        server, port = await _serve(handle)
        try:
            latency = await check_http_proxy_via_pool(
                "127.0.0.1",
                port,
                [{"ip": "127.0.0.1", "port": port, "rank": 1, "protocol": "http"}],
                timeout=2,
            )
        finally:
            server.close()
            await server.wait_closed()
        assert latency == float("inf")
        assert hit is False

    _run(scenario())
