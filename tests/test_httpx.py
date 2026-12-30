"""pygosttls как транспорт httpx: односторонний и двусторонний ГОСТ TLS."""
import socket
import threading
import unittest
from unittest import mock

import httpx

import pygosttls
from common import (PFX_PASSWORD, PIN, PORT_MUTUAL, PORT_ONEWAY, PORT_OPTIONAL, PORT_UNTRUSTED,
                    read, thumbprint, url)


def client(**tls_options) -> httpx.Client:
    return httpx.Client(transport=pygosttls.HTTPTransport(**tls_options), timeout=10)


class OneWayTest(unittest.TestCase):
    def test_get(self):
        with client() as c:
            r = c.get(url(PORT_ONEWAY))
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["cipher"], "GOST2012-KUZNYECHIK-KUZNYECHIKOMAC")
        self.assertIsNone(r.json()["client_subject"])

    def test_connection_is_reused(self):
        with client() as c:
            first = c.get(url(PORT_ONEWAY)).json()["server_connection"]
            second = c.get(url(PORT_ONEWAY)).json()["server_connection"]
        self.assertEqual(first, second)

    def test_post_and_large_response(self):
        payload = bytes(range(256)) * 4096  # 1 МиБ
        with client() as c:
            self.assertEqual(c.post(url(PORT_ONEWAY, "/echo"), content=payload).content, payload)
            self.assertEqual(len(c.get(url(PORT_ONEWAY, "/bytes/3000000")).content), 3000000)

    def test_server_certificate_from_response(self):
        with client() as c:
            with c.stream("GET", url(PORT_ONEWAY)) as r:
                stream = r.extensions["network_stream"]
                tls = stream.get_extra_info("pygosttls")
                self.assertEqual(tls.peer_certificate, read("server.der"))
                self.assertEqual(tls.protocol, "TLSv1.2")
                # тот же способ, что со штатным TLS httpx
                ssl_object = stream.get_extra_info("ssl_object")
                self.assertEqual(ssl_object.getpeercert(binary_form=True), read("server.der"))
                r.read()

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
        try:
            with client() as c:
                self.assertEqual(c.get(f"http://127.0.0.1:{server.server_port}/").content, b"plain")
        finally:
            server.shutdown()

    def test_many_threads(self):
        errors = []

        def work():
            try:
                with client() as c:
                    for _ in range(5):
                        assert c.get(url(PORT_ONEWAY)).status_code == 200
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_shared_client_from_many_threads(self):
        errors = []
        with client() as c:
            def work():
                try:
                    for _ in range(5):
                        assert c.get(url(PORT_ONEWAY)).status_code == 200
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)

            threads = [threading.Thread(target=work) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
        self.assertEqual(errors, [])


class NoOpenSSLTest(unittest.TestCase):
    def test_no_openssl_context_per_connection(self):
        # httpcore без явного ssl_context создаёт на каждое соединение контекст OpenSSL
        # с системными сертификатами; транспорт не должен до этого доводить.
        with httpx.Client(transport=pygosttls.HTTPTransport(), timeout=10) as c:
            with mock.patch("ssl.create_default_context", side_effect=AssertionError("создан контекст OpenSSL")):
                for _ in range(2):
                    r = c.get(url(PORT_ONEWAY), headers={"connection": "close"})
                    self.assertEqual(r.status_code, 200)


class MutualTest(unittest.TestCase):
    def test_certificate_from_store(self):
        with client(client_cert=thumbprint("client")) as c:
            self.assertEqual(c.get(url(PORT_MUTUAL)).json()["client_subject"], "commonName=pygosttls-client")

    def test_certificate_from_store_with_pin(self):
        with client(client_cert=thumbprint("client-pin"), client_cert_pin=PIN) as c:
            self.assertEqual(c.get(url(PORT_MUTUAL)).json()["client_subject"], "commonName=pygosttls-client-pin")

    def test_certificate_from_pfx(self):
        with client(client_pfx=read("client.pfx"), client_pfx_password=PFX_PASSWORD) as c:
            self.assertEqual(c.get(url(PORT_MUTUAL)).json()["client_subject"], "commonName=pygosttls-client")

    def test_optional_certificate(self):
        with client() as c:
            self.assertIsNone(c.get(url(PORT_OPTIONAL)).json()["client_subject"])
        with client(client_cert=thumbprint("client")) as c:
            self.assertEqual(c.get(url(PORT_OPTIONAL)).json()["client_subject"], "commonName=pygosttls-client")

    def test_required_certificate_missing(self):
        with client() as c:
            with self.assertRaises(httpx.ConnectError) as ctx:
                c.get(url(PORT_MUTUAL))
        self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSHandshakeError)


class ErrorTest(unittest.TestCase):
    def test_untrusted_server(self):
        with client() as c:
            with self.assertRaises(httpx.ConnectError) as ctx:
                c.get(url(PORT_UNTRUSTED))
        self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSVerifyError)

    def test_untrusted_server_without_verification(self):
        with client(verify=False) as c:
            self.assertEqual(c.get(url(PORT_UNTRUSTED)).status_code, 200)

    def test_name_mismatch(self):
        # В сертификате сервера только DNS:localhost.
        with client() as c:
            with self.assertRaises(httpx.ConnectError) as ctx:
                c.get(url(PORT_ONEWAY, host="127.0.0.1"))
        self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSVerifyError)

    def test_truncated_response(self):
        with client() as c:
            with self.assertRaises((httpx.ReadError, httpx.RemoteProtocolError)):
                c.get(url(PORT_ONEWAY, "/close-raw"))

    def test_tcp_reset_is_reported_as_tls_truncation(self):
        # Сброс TCP посреди ответа: причину формулирует движок TLS, а не сокет.
        from common import PORT_TLS13

        for port in (PORT_ONEWAY, PORT_TLS13):
            with self.subTest(port=port):
                with client() as c:
                    with self.assertRaises(httpx.ReadError) as ctx:
                        c.get(url(port, "/reset"))
                self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSIOError)

    def test_response_ended_by_close_notify(self):
        with client() as c:
            self.assertEqual(c.get(url(PORT_ONEWAY, "/close-notify")).content, b"until-close-notify")

    def test_connection_closed_by_server_is_not_reused(self):
        # Сервер прислал close_notify сразу за ответом, не закрывая TCP. Клиент мог
        # прочитать его вместе с ответом, и тогда сокет «молчит»: о закрытии сеанса
        # знает только движок TLS. Следующий запрос должен пойти по новому соединению.
        import httpcore

        from common import PORT_TLS13, SlowReadBackend

        for port in (PORT_ONEWAY, PORT_TLS13):
            with self.subTest(port=port):
                transport = pygosttls.HTTPTransport(tcp_backend=SlowReadBackend(httpcore.SyncBackend()))
                with httpx.Client(transport=transport, timeout=10) as c:
                    self.assertEqual(c.get(url(port, "/bye")).content, b"bye")
                    self.assertEqual(c.get(url(port)).status_code, 200)

    def test_handshake_timeout(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)  # соединение принимается ядром, но никто не отвечает
        try:
            with httpx.Client(transport=pygosttls.HTTPTransport(), timeout=1) as c:
                with self.assertRaises(httpx.ConnectTimeout):
                    c.get(f"https://localhost:{listener.getsockname()[1]}/")
        finally:
            listener.close()

    def test_connection_refused(self):
        with client() as c:
            with self.assertRaises(httpx.ConnectError):
                c.get("https://localhost:1/")


if __name__ == "__main__":
    unittest.main()
