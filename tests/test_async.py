"""pygosttls как транспорт httpx.AsyncClient: asyncio и trio."""
import socket
import threading
import unittest
from unittest import mock

import anyio
import httpx

import pygosttls
from common import (PFX_PASSWORD, PIN, PORT_MUTUAL, PORT_ONEWAY, PORT_OPTIONAL, PORT_TLS13, PORT_TLS13_MUTUAL,
                    PORT_UNTRUSTED, read, thumbprint, url)

try:
    import trio  # noqa: F401
    BACKENDS = ("asyncio", "trio")
except ImportError:  # trio необязателен
    BACKENDS = ("asyncio",)


def client(**tls_options) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=pygosttls.AsyncHTTPTransport(**tls_options), timeout=10)


class AsyncCase(unittest.TestCase):
    """Каждый сценарий выполняется под каждым циклом событий."""

    def run_async(self, scenario, *args):
        for backend in BACKENDS:
            with self.subTest(backend=backend):
                anyio.run(scenario, *args, backend=backend)


class OneWayTest(AsyncCase):
    def test_get(self):
        async def scenario():
            async with client() as c:
                r = await c.get(url(PORT_ONEWAY))
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["cipher"], "GOST2012-KUZNYECHIK-KUZNYECHIKOMAC")
            self.assertIsNone(r.json()["client_subject"])

        self.run_async(scenario)

    def test_tls13(self):
        async def scenario():
            async with client() as c:
                first = (await c.get(url(PORT_TLS13))).json()
                second = (await c.get(url(PORT_TLS13))).json()
            self.assertEqual(first["tls"], "TLSv1.3")
            self.assertEqual(first["server_connection"], second["server_connection"])

        self.run_async(scenario)

    def test_connection_is_reused(self):
        async def scenario():
            async with client() as c:
                first = (await c.get(url(PORT_ONEWAY))).json()["server_connection"]
                second = (await c.get(url(PORT_ONEWAY))).json()["server_connection"]
            self.assertEqual(first, second)

        self.run_async(scenario)

    def test_post_and_large_response(self):
        payload = bytes(range(256)) * 4096  # 1 МиБ

        async def scenario():
            async with client() as c:
                self.assertEqual((await c.post(url(PORT_ONEWAY, "/echo"), content=payload)).content, payload)
                self.assertEqual(len((await c.get(url(PORT_ONEWAY, "/bytes/3000000"))).content), 3000000)

        self.run_async(scenario)

    def test_streaming_upload(self):
        async def body():
            for i in range(64):
                yield bytes([i]) * 16384

        async def scenario():
            async with client() as c:
                r = await c.post(url(PORT_ONEWAY, "/echo"), content=body(), headers={"Content-Length": str(64 * 16384)})
            self.assertEqual(r.content, b"".join(bytes([i]) * 16384 for i in range(64)))

        self.run_async(scenario)

    def test_concurrent_requests(self):
        async def scenario():
            results = []

            async def one(c, n):
                r = await c.get(url(PORT_ONEWAY, f"/bytes/{1000 + n}"))
                results.append((n, r.status_code, len(r.content)))

            async with client() as c:
                async with anyio.create_task_group() as group:
                    for n in range(24):
                        group.start_soon(one, c, n)
            self.assertEqual(sorted(results), [(n, 200, 1000 + n) for n in range(24)])

        self.run_async(scenario)

    def test_session_details_from_response(self):
        async def scenario():
            async with client() as c:
                async with c.stream("GET", url(PORT_ONEWAY)) as r:
                    stream = r.extensions["network_stream"]
                    tls = stream.get_extra_info("pygosttls")
                    self.assertEqual(tls.peer_certificate, read("server.der"))
                    self.assertEqual(tls.protocol, "TLSv1.2")
                    ssl_object = stream.get_extra_info("ssl_object")
                    self.assertEqual(ssl_object.getpeercert(binary_form=True), read("server.der"))
                    await r.aread()

        self.run_async(scenario)

    def test_handshake_does_not_run_in_event_loop_thread(self):
        # Шаги рукопожатия (проверка цепочки, доступ к ключу) выполняются в рабочем потоке.
        threads = set()
        original = pygosttls.TLSClient.receive_data

        def spy(self, data):
            if not self.handshake_done:
                threads.add(threading.current_thread())
            return original(self, data)

        async def scenario():
            threads.clear()
            async with client() as c:
                self.assertEqual((await c.get(url(PORT_ONEWAY))).status_code, 200)
            self.assertTrue(threads)
            self.assertNotIn(threading.current_thread(), threads)

        pygosttls.TLSClient.receive_data = spy
        try:
            self.run_async(scenario)
        finally:
            pygosttls.TLSClient.receive_data = original

    def test_plain_http_is_untouched(self):
        import http.server

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "5")
                self.end_headers()
                self.wfile.write(b"plain")

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        async def scenario():
            async with client() as c:
                self.assertEqual((await c.get(f"http://127.0.0.1:{server.server_port}/")).content, b"plain")

        try:
            self.run_async(scenario)
        finally:
            server.shutdown()


class NoOpenSSLTest(AsyncCase):
    def test_no_openssl_context_per_connection(self):
        # См. одноимённый тест в test_httpx.py; здесь лишняя работа шла бы в цикле событий.
        async def scenario():
            async with client() as c:
                with mock.patch("ssl.create_default_context", side_effect=AssertionError("создан контекст OpenSSL")):
                    for _ in range(2):
                        r = await c.get(url(PORT_ONEWAY), headers={"connection": "close"})
                        self.assertEqual(r.status_code, 200)

        self.run_async(scenario)


class MutualTest(AsyncCase):
    async def subject(self, port, **tls_options):
        async with client(**tls_options) as c:
            return (await c.get(url(port))).json()["client_subject"]

    def test_certificate_from_store(self):
        async def scenario():
            self.assertEqual(await self.subject(PORT_MUTUAL, client_cert=thumbprint("client")),
                             "commonName=pygosttls-client")

        self.run_async(scenario)

    def test_certificate_from_store_with_pin(self):
        async def scenario():
            self.assertEqual(
                await self.subject(PORT_MUTUAL, client_cert=thumbprint("client-pin"), client_cert_pin=PIN),
                "commonName=pygosttls-client-pin")

        self.run_async(scenario)

    def test_certificate_from_pfx(self):
        async def scenario():
            self.assertEqual(
                await self.subject(PORT_MUTUAL, client_pfx=read("client.pfx"), client_pfx_password=PFX_PASSWORD),
                "commonName=pygosttls-client")

        self.run_async(scenario)

    def test_tls13_certificate_from_store(self):
        async def scenario():
            self.assertEqual(await self.subject(PORT_TLS13_MUTUAL, client_cert=thumbprint("client")),
                             "commonName=pygosttls-client")

        self.run_async(scenario)

    def test_optional_certificate(self):
        async def scenario():
            self.assertIsNone(await self.subject(PORT_OPTIONAL))
            self.assertEqual(await self.subject(PORT_OPTIONAL, client_cert=thumbprint("client")),
                             "commonName=pygosttls-client")

        self.run_async(scenario)

    def test_wrong_pin(self):
        async def scenario():
            async with client(client_cert=thumbprint("client-pin"), client_cert_pin="wrong") as c:
                with self.assertRaises(httpx.ConnectError) as ctx:
                    await c.get(url(PORT_MUTUAL))
            self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSCertificateError)

        self.run_async(scenario)

    def test_required_certificate_missing(self):
        async def scenario():
            async with client() as c:
                with self.assertRaises(httpx.ConnectError) as ctx:
                    await c.get(url(PORT_MUTUAL))
            self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSHandshakeError)

        self.run_async(scenario)

    def test_concurrent_connections_with_different_certificates(self):
        # Соединения с разными ключами идут одновременно и не подменяют друг другу сертификат.
        async def scenario():
            options = [
                ("commonName=pygosttls-client", dict(client_cert=thumbprint("client"))),
                ("commonName=pygosttls-client-pin", dict(client_cert=thumbprint("client-pin"), client_cert_pin=PIN)),
                ("commonName=pygosttls-client", dict(client_pfx=read("client.pfx"), client_pfx_password=PFX_PASSWORD)),
            ]
            mismatches = []

            async def one(expected, tls_options):
                for _ in range(3):
                    got = await self.subject(PORT_MUTUAL, **tls_options)
                    if got != expected:
                        mismatches.append((expected, got))

            async with anyio.create_task_group() as group:
                for expected, tls_options in options * 3:
                    group.start_soon(one, expected, tls_options)
            self.assertEqual(mismatches, [])

        self.run_async(scenario)


class ErrorTest(AsyncCase):
    def test_untrusted_server(self):
        async def scenario():
            async with client() as c:
                with self.assertRaises(httpx.ConnectError) as ctx:
                    await c.get(url(PORT_UNTRUSTED))
            self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSVerifyError)

        self.run_async(scenario)

    def test_untrusted_server_without_verification(self):
        async def scenario():
            async with client(verify=False) as c:
                self.assertEqual((await c.get(url(PORT_UNTRUSTED))).status_code, 200)

        self.run_async(scenario)

    def test_name_mismatch(self):
        async def scenario():
            async with client() as c:
                with self.assertRaises(httpx.ConnectError) as ctx:
                    await c.get(url(PORT_ONEWAY, host="127.0.0.1"))
            self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSVerifyError)

        self.run_async(scenario)

    def test_truncated_response(self):
        async def scenario():
            async with client() as c:
                with self.assertRaises((httpx.ReadError, httpx.RemoteProtocolError)):
                    await c.get(url(PORT_ONEWAY, "/close-raw"))

        self.run_async(scenario)

    def test_tcp_reset_is_reported_as_tls_truncation(self):
        async def scenario(port):
            async with client() as c:
                with self.assertRaises(httpx.ReadError) as ctx:
                    await c.get(url(port, "/reset"))
            self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSIOError)

        for port in (PORT_ONEWAY, PORT_TLS13):
            self.run_async(scenario, port)

    def test_response_ended_by_close_notify(self):
        async def scenario():
            async with client() as c:
                self.assertEqual((await c.get(url(PORT_ONEWAY, "/close-notify"))).content, b"until-close-notify")

        self.run_async(scenario)

    def test_connection_closed_by_server_is_not_reused(self):
        # См. одноимённый тест синхронного транспорта.
        import httpcore

        from common import SlowReadBackend

        async def scenario(port):
            transport = pygosttls.AsyncHTTPTransport(tcp_backend=SlowReadBackend(httpcore.AnyIOBackend()))
            async with httpx.AsyncClient(transport=transport, timeout=10) as c:
                self.assertEqual((await c.get(url(port, "/bye"))).content, b"bye")
                self.assertEqual((await c.get(url(port))).status_code, 200)

        for port in (PORT_ONEWAY, PORT_TLS13):
            self.run_async(scenario, port)

    def test_handshake_timeout(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)  # соединение принимается ядром, но никто не отвечает

        async def scenario():
            async with httpx.AsyncClient(transport=pygosttls.AsyncHTTPTransport(), timeout=1) as c:
                with self.assertRaises(httpx.ConnectTimeout):
                    await c.get(f"https://localhost:{listener.getsockname()[1]}/")

        try:
            self.run_async(scenario)
        finally:
            listener.close()

    def test_read_timeout_then_client_still_works(self):
        async def scenario():
            async with client() as c:
                with self.assertRaises(httpx.ReadTimeout):
                    await c.get(url(PORT_ONEWAY, "/slow/1500"), timeout=0.3)
                self.assertEqual((await c.get(url(PORT_ONEWAY))).status_code, 200)

        self.run_async(scenario)

    def test_cancelled_request_then_client_still_works(self):
        async def scenario():
            async with client() as c:
                with anyio.move_on_after(0.3) as scope:
                    await c.get(url(PORT_ONEWAY, "/slow/1500"))
                self.assertTrue(scope.cancelled_caught)
                self.assertEqual((await c.get(url(PORT_ONEWAY))).status_code, 200)

        self.run_async(scenario)

    def test_cancelled_during_handshake(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        async def scenario():
            async with client() as c:
                with anyio.move_on_after(0.3) as scope:
                    await c.get(f"https://localhost:{listener.getsockname()[1]}/")
                self.assertTrue(scope.cancelled_caught)
                self.assertEqual((await c.get(url(PORT_ONEWAY))).status_code, 200)

        try:
            self.run_async(scenario)
        finally:
            listener.close()

    def test_connection_refused(self):
        async def scenario():
            async with client() as c:
                with self.assertRaises(httpx.ConnectError):
                    await c.get("https://localhost:1/")

        self.run_async(scenario)


if __name__ == "__main__":
    unittest.main()
