"""HTTP/2 поверх pygosttls: протокол выбирается по ALPN, синхронно и асинхронно."""
import json
import threading
import time
import unittest

import anyio
import httpcore
import httpx

import pygosttls
from common import PORT_MUTUAL, PORT_ONEWAY, PORT_OPTIONAL, PORT_TLS13, PORT_TLS13_MUTUAL, SerializedH2, thumbprint, url
from test_async import AsyncCase

PORTS = {"TLSv1.2": PORT_ONEWAY, "TLSv1.3": PORT_TLS13}


def client(**options) -> httpx.Client:
    return httpx.Client(transport=pygosttls.HTTPTransport(http2=True, **options), timeout=10)


def async_client(**options) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=pygosttls.AsyncHTTPTransport(http2=True, **options), timeout=10)


class SyncTest(unittest.TestCase):
    def test_negotiated_by_alpn(self):
        for version, port in PORTS.items():
            with self.subTest(version=version):
                with client() as c:
                    r = c.get(url(port))
                self.assertEqual(r.http_version, "HTTP/2")
                self.assertEqual(r.json()["alpn"], "h2")
                self.assertEqual(r.json()["tls"], version)

    def test_not_offered_by_default(self):
        with httpx.Client(transport=pygosttls.HTTPTransport(), timeout=10) as c:
            r = c.get(url(PORT_ONEWAY))
        self.assertEqual(r.http_version, "HTTP/1.1")
        self.assertIsNone(r.json()["alpn"])

    def test_fallback_to_http11(self):
        # Сервер не предлагает h2: соединение идёт по HTTP/1.1.
        with client() as c:
            r = c.get(url(PORT_OPTIONAL))
        self.assertEqual(r.http_version, "HTTP/1.1")

    def test_explicit_alpn_is_respected(self):
        with client(alpn=["http/1.1"]) as c:
            r = c.get(url(PORT_ONEWAY))
        self.assertEqual(r.http_version, "HTTP/1.1")
        self.assertEqual(r.json()["alpn"], "http/1.1")

    def test_large_bodies(self):
        payload = bytes(range(256)) * 4096  # 1 МиБ: много окон управления потоком
        for version, port in PORTS.items():
            with self.subTest(version=version):
                with client() as c:
                    r = c.post(url(port, "/echo"), content=payload)
                    self.assertEqual(r.http_version, "HTTP/2")
                    self.assertEqual(r.content, payload)
                    self.assertEqual(len(c.get(url(port, "/bytes/3000000")).content), 3000000)

    def test_mutual(self):
        for port in (PORT_MUTUAL, PORT_TLS13_MUTUAL):
            with self.subTest(port=port):
                with client(client_cert=thumbprint("client")) as c:
                    r = c.get(url(port))
                self.assertEqual(r.http_version, "HTTP/2")
                self.assertEqual(r.json()["client_subject"], "commonName=pygosttls-client")

    def test_threads_share_one_connection(self):
        # Потоки одновременно читают и пишут в одно соединение TLS через синхронный HTTP/2.
        #
        # Сам httpcore (проверено на 1.0.0 и 1.0.9) для этого не годится: состояние HTTP/2
        # он меняет из нескольких потоков без общей блокировки, и кадры теряются или
        # уходят дважды ещё до TLS (README, «Ограничения»). Тест проверяет TLS, поэтому
        # обходит известные гонки httpcore: состояние h2 защищено блокировкой
        # (SerializedH2), запросы начинаются по одному (номер потока HTTP/2 в httpcore
        # выдаётся без блокировки), тела запросов меньше окна отправки (поток, ждущий
        # окно, читает сеть, даже если окно уже получил другой поток).
        for version, port in PORTS.items():
            with self.subTest(version=version), SerializedH2() as h2_state:
                errors, connections = [], set()
                start = threading.Lock()
                with client() as c:
                    connections.add(c.get(url(port)).json()["server_connection"])

                    def request(method, path, **options):
                        with start:
                            response = c.send(c.build_request(method, url(port, path), **options), stream=True)
                        try:
                            return response.read()
                        finally:
                            response.close()

                    def work(n):
                        try:
                            for i in range(5):
                                size = 20000 * (n + 1) + i
                                assert len(request("GET", f"/bytes/{size}")) == size
                                body = bytes([n]) * (3000 + i)
                                assert request("POST", "/echo", content=body) == body
                                connections.add(json.loads(request("GET", "/info"))["server_connection"])
                        except BaseException as exc:  # noqa: BLE001
                            errors.append(exc)

                    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
                    for t in threads:
                        t.start()
                    for t in threads:
                        t.join()
                # Если кадры HTTP/2 дошли до TLS не по одному разу, причина сбоя выше TLS.
                self.assertEqual(h2_state.frame_faults(), "")
                self.assertEqual(errors, [])
                self.assertEqual(len(connections), 1)

    def test_close_from_another_thread(self):
        # Закрытие клиента во время чтения ответа не должно ломать процесс.
        with client() as c:
            c.get(url(PORT_ONEWAY))
            failures = []

            def slow():
                try:
                    c.get(url(PORT_ONEWAY, "/slow/1000"))
                except (httpx.HTTPError, httpcore.ConnectionNotAvailable, RuntimeError) as exc:
                    failures.append(exc)

            t = threading.Thread(target=slow)
            t.start()
            time.sleep(0.3)
            c.close()
            t.join(10)
            self.assertFalse(t.is_alive())


class AsyncTest(AsyncCase):
    def test_negotiated_by_alpn(self):
        async def scenario(version, port):
            async with async_client() as c:
                r = await c.get(url(port))
            self.assertEqual(r.http_version, "HTTP/2")
            self.assertEqual(r.json()["alpn"], "h2")
            self.assertEqual(r.json()["tls"], version)

        for version, port in PORTS.items():
            self.run_async(scenario, version, port)

    def test_fallback_to_http11(self):
        async def scenario():
            async with async_client() as c:
                self.assertEqual((await c.get(url(PORT_OPTIONAL))).http_version, "HTTP/1.1")

        self.run_async(scenario)

    def test_mutual(self):
        async def scenario(port):
            async with async_client(client_cert=thumbprint("client")) as c:
                r = await c.get(url(port))
            self.assertEqual(r.http_version, "HTTP/2")
            self.assertEqual(r.json()["client_subject"], "commonName=pygosttls-client")

        for port in (PORT_MUTUAL, PORT_TLS13_MUTUAL):
            self.run_async(scenario, port)

    def test_concurrent_streams_share_one_connection(self):
        # Задачи одновременно читают и пишут в одно соединение TLS.
        async def scenario(port):
            connections = set()

            async def one(c, n):
                size = 30000 * (n + 1)
                self.assertEqual(len((await c.get(url(port, f"/bytes/{size}"))).content), size)
                body = bytes([n]) * (70000 + n)
                self.assertEqual((await c.post(url(port, "/echo"), content=body)).content, body)
                r = await c.get(url(port))
                self.assertEqual(r.http_version, "HTTP/2")
                connections.add(r.json()["server_connection"])

            async with async_client() as c:
                connections.add((await c.get(url(port))).json()["server_connection"])
                async with anyio.create_task_group() as group:
                    for n in range(16):
                        group.start_soon(one, c, n)
            self.assertEqual(len(connections), 1)

        for port in PORTS.values():
            self.run_async(scenario, port)

    def test_cancelled_stream_does_not_break_connection(self):
        async def scenario():
            async with async_client() as c:
                first = (await c.get(url(PORT_ONEWAY))).json()["server_connection"]
                with anyio.move_on_after(0.3) as scope:
                    await c.get(url(PORT_ONEWAY, "/slow/1500"))
                self.assertTrue(scope.cancelled_caught)
                r = await c.get(url(PORT_ONEWAY))
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.json()["server_connection"], first)

        self.run_async(scenario)


if __name__ == "__main__":
    unittest.main()
