"""ГОСТ TLS 1.3 (RFC 9367): движок и транспорт httpx.

Сервер — OpenSSL с патчами gost-engine и провайдером gostprov (см. run.sh):
реализация, независимая от КриптоПро.
"""
import socket
import unittest

import httpx

import pygosttls
from common import (HOST, PFX_PASSWORD, PIN, PORT_ANY_VERSION, PORT_LEGACY, PORT_ONEWAY, PORT_TLS13, PORT_TLS13_MUTUAL,
                    PORT_TLS13_OPTIONAL, PORT_TLS13_UNTRUSTED, PORT_TLS13_UNTRUSTED_MUTUAL,
                    CERT_E_CHAINING, CERT_E_UNTRUSTEDROOT, raw_request, read, thumbprint, url)
from test_async import AsyncCase
from test_engine import GET_INFO, body_json

# Все наборы шифров ГОСТ для TLS 1.3 (RFC 9367).
SUITES = {
    0xC103: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L",
    0xC104: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L",
    0xC105: "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S",
    0xC106: "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S",
}

# Ключ записи в этих наборах выводится из номера записи по дереву из трёх уровней
# (TLSTREE). Здесь — через сколько записей одного направления меняется ключ уровня:
# (уровень 3, уровень 2). Границы уровня 1 (от 2^26 записей) в тесте недостижимы.
KEY_CHANGE = {
    0xC103: (8192, 2 ** 36),
    0xC104: (128, 2 ** 30),
    0xC105: (8, 65536),
    0xC106: (1, 8192),
}


class RecordCounter:
    """Считает записи TLS в потоке байт (заголовок записи: тип, версия, длина)."""

    def __init__(self):
        self.count = 0
        self._need = 0       # сколько байт осталось до конца текущей записи
        self._header = b""

    def feed(self, data: bytes) -> None:
        pos = 0
        while pos < len(data):
            if self._need:
                step = min(self._need, len(data) - pos)
                self._need -= step
                pos += step
                continue
            take = 5 - len(self._header)
            self._header += data[pos:pos + take]
            pos += take
            if len(self._header) == 5:
                self._need = int.from_bytes(self._header[3:5], "big")
                self._header = b""
                self.count += 1


class HandshakeTest(unittest.TestCase):
    def test_provider_supports_tls13(self):
        info = pygosttls.provider_info()
        self.assertIn("TLS 1.3", info)
        self.assertIn("C103", info)

    def test_default_settings_negotiate_tls13(self):
        response, tls = raw_request(PORT_TLS13, GET_INFO)
        info = body_json(response)
        self.assertEqual(tls.protocol, "TLSv1.3")
        self.assertEqual(info["tls"], "TLSv1.3")
        self.assertEqual(tls.cipher_id, 0xC103)
        self.assertEqual(tls.cipher, SUITES[0xC103])
        self.assertEqual(info["cipher"], SUITES[0xC103])
        self.assertEqual(tls.verify_status, 0)
        self.assertEqual(tls.peer_certificate, read("server.der"))
        self.assertFalse(tls.client_cert_sent)

    def test_cipher_selection(self):
        for suite, name in SUITES.items():
            with self.subTest(suite=hex(suite)):
                response, tls = raw_request(PORT_TLS13, GET_INFO, ciphers=[suite])
                self.assertEqual(tls.cipher_id, suite)
                self.assertEqual(tls.cipher, name)
                self.assertEqual(body_json(response)["cipher"], name)

    def test_cipher_selection_mutual(self):
        # Каждый набор — с клиентским сертификатом (подпись клиента в рукопожатии).
        for suite, name in SUITES.items():
            with self.subTest(suite=hex(suite)):
                response, tls = raw_request(PORT_TLS13_MUTUAL, GET_INFO, ciphers=[suite],
                                            client_cert=thumbprint("client"))
                info = body_json(response)
                self.assertEqual(tls.cipher_id, suite)
                self.assertEqual(info["cipher"], name)
                self.assertEqual(info["client_subject"], "commonName=pygosttls-client")
                self.assertTrue(tls.client_cert_sent)

    def test_all_suites_are_offered_by_default(self):
        # Без параметра ciphers клиент предлагает все четыре набора (разбор ClientHello).
        hello = pygosttls.TLSClient(HOST)
        try:
            hello.start_handshake()
            data = hello.data_to_send()
        finally:
            hello.close()
        offered = client_hello_suites(data)
        for suite in SUITES:
            self.assertIn(suite, offered)

    def test_version_is_negotiated(self):
        # Сервер умеет TLS 1.2 и 1.3: выбирается старшая общая версия.
        cases = [
            (dict(), "TLSv1.3"),
            (dict(min_version="1.2", max_version="1.3"), "TLSv1.3"),
            (dict(min_version="1.3"), "TLSv1.3"),
            (dict(max_version="1.2"), "TLSv1.2"),
            (dict(min_version=pygosttls.TLS1_2, max_version=pygosttls.TLS1_2), "TLSv1.2"),
        ]
        for options, expected in cases:
            with self.subTest(options=options):
                response, tls = raw_request(PORT_ANY_VERSION, GET_INFO, **options)
                self.assertEqual(tls.protocol, expected)
                self.assertEqual(body_json(response)["tls"], expected)

    def test_default_settings_still_reach_tls12_server(self):
        response, tls = raw_request(PORT_ONEWAY, GET_INFO)
        self.assertEqual(tls.protocol, "TLSv1.2")
        self.assertEqual(tls.cipher_id, 0xC100)

    def test_legacy_versions_only_on_request(self):
        # По умолчанию версии ниже TLS 1.2 не предлагаются; старому серверу их разрешают явно.
        with self.assertRaises(pygosttls.TLSHandshakeError) as ctx:
            raw_request(PORT_LEGACY, GET_INFO)
        self.assertIn("protocol_version", str(ctx.exception))
        response, tls = raw_request(PORT_LEGACY, GET_INFO, min_version="1.0")
        self.assertEqual(tls.protocol, "TLSv1.1")
        self.assertEqual(body_json(response)["tls"], "TLSv1.1")
        response, tls = raw_request(PORT_LEGACY, GET_INFO, min_version="1.0", max_version="1.1")
        self.assertEqual(tls.protocol, "TLSv1.1")

    def test_max_below_default_min_needs_explicit_min(self):
        with self.assertRaises(ValueError):
            pygosttls.TLSClient(HOST, max_version="1.1")

    def test_no_common_version(self):
        # Сервер принимает только TLS 1.3.
        with self.assertRaises(pygosttls.TLSHandshakeError) as ctx:
            raw_request(PORT_TLS13, GET_INFO, max_version="1.2")
        self.assertIn("protocol_version", str(ctx.exception))

    def test_input_split_into_single_bytes(self):
        response, tls = raw_request(PORT_TLS13, GET_INFO, chunk=1)
        self.assertEqual(body_json(response)["tls"], "TLSv1.3")

    def test_large_data_both_directions(self):
        payload = bytes(range(256)) * 8192  # 2 МиБ: много записей TLS
        request = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(payload)
        response, tls = raw_request(PORT_TLS13, request + payload)
        self.assertEqual(tls.protocol, "TLSv1.3")
        self.assertEqual(response.partition(b"\r\n\r\n")[2], payload)


class MutualTest(unittest.TestCase):
    def test_store_certificate(self):
        response, tls = raw_request(PORT_TLS13_MUTUAL, GET_INFO, client_cert=thumbprint("client"))
        self.assertEqual(tls.protocol, "TLSv1.3")
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client")
        self.assertTrue(tls.client_cert_sent)

    def test_store_certificate_with_pin(self):
        response, _ = raw_request(PORT_TLS13_MUTUAL, GET_INFO, client_cert=thumbprint("client-pin"),
                                  client_cert_pin=PIN)
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client-pin")

    def test_pfx(self):
        response, tls = raw_request(PORT_TLS13_MUTUAL, GET_INFO, client_pfx=read("client.pfx"),
                                    client_pfx_password=PFX_PASSWORD)
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client")
        self.assertTrue(tls.client_cert_sent)

    def test_optional_certificate(self):
        response, tls = raw_request(PORT_TLS13_OPTIONAL, GET_INFO)
        self.assertIsNone(body_json(response)["client_subject"])
        self.assertFalse(tls.client_cert_sent)
        response, tls = raw_request(PORT_TLS13_OPTIONAL, GET_INFO, client_cert=thumbprint("client"))
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client")

    def test_certificate_not_sent_when_not_requested(self):
        response, tls = raw_request(PORT_TLS13, GET_INFO, client_cert=thumbprint("client"))
        self.assertIsNone(body_json(response)["client_subject"])
        self.assertFalse(tls.client_cert_sent)

    def test_repeated_connections(self):
        for _ in range(5):
            response, _ = raw_request(PORT_TLS13_MUTUAL, GET_INFO, client_cert=thumbprint("client"))
            self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client")

    def test_certificate_requested_after_session_without_request(self):
        # Найденный дефект: сеанс TLS 1.3 без запроса сертификата запоминался при
        # общих учётных данных, и следующее соединение, где сервер сертификат
        # запрашивал, падало с SEC_E_UNKNOWN_CREDENTIALS — и так до конца процесса.
        options = dict(client_cert=thumbprint("client"))
        for port, subject in ((PORT_TLS13, None), (PORT_TLS13_MUTUAL, "commonName=pygosttls-client"),
                              (PORT_TLS13, None), (PORT_TLS13, None),
                              (PORT_TLS13_OPTIONAL, "commonName=pygosttls-client"),
                              (PORT_TLS13_MUTUAL, "commonName=pygosttls-client")):
            with self.subTest(port=port):
                response, tls = raw_request(port, GET_INFO, **options)
                self.assertEqual(tls.protocol, "TLSv1.3")
                self.assertEqual(body_json(response)["client_subject"], subject)

    def test_session_without_request_does_not_bypass_pin(self):
        # Смена учётных данных не должна открыть ключ с ПИН-кодом без ПИН-кода.
        good = dict(client_cert=thumbprint("client-pin"), client_cert_pin=PIN)
        raw_request(PORT_TLS13, GET_INFO, **good)
        raw_request(PORT_TLS13_MUTUAL, GET_INFO, **good)
        raw_request(PORT_TLS13, GET_INFO, client_cert=thumbprint("client-pin"))
        for pin in (None, "0000"):
            with self.subTest(pin=pin):
                with self.assertRaises(pygosttls.TLSCertificateError):
                    raw_request(PORT_TLS13_MUTUAL, GET_INFO, client_cert=thumbprint("client-pin"), client_cert_pin=pin)
        response, _ = raw_request(PORT_TLS13_MUTUAL, GET_INFO, **good)
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client-pin")

    def test_wrong_pin(self):
        for pin in (None, "0000"):
            with self.subTest(pin=pin):
                with self.assertRaises(pygosttls.TLSCertificateError):
                    raw_request(PORT_TLS13_MUTUAL, GET_INFO, client_cert=thumbprint("client-pin"), client_cert_pin=pin)

    def test_required_certificate_missing(self):
        # В TLS 1.3 клиент завершает рукопожатие раньше, чем сервер проверит его
        # сертификат: отказ приходит первым чтением, но остаётся ошибкой рукопожатия.
        with self.assertRaises(pygosttls.TLSHandshakeError) as ctx:
            raw_request(PORT_TLS13_MUTUAL, GET_INFO)
        self.assertIn("сертификат клиента", str(ctx.exception))


class VerifyTest(unittest.TestCase):
    def test_untrusted_root_is_rejected(self):
        with self.assertRaises(pygosttls.TLSVerifyError) as ctx:
            raw_request(PORT_TLS13_UNTRUSTED, GET_INFO)
        self.assertIn(ctx.exception.code, (CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING))

    def test_name_mismatch_is_rejected(self):
        with self.assertRaises(pygosttls.TLSVerifyError):
            raw_request(PORT_TLS13, GET_INFO, host="other.example")

    def test_verification_can_be_disabled(self):
        response, tls = raw_request(PORT_TLS13_UNTRUSTED, GET_INFO, verify=False)
        self.assertEqual(body_json(response)["tls"], "TLSv1.3")
        self.assertEqual(tls.peer_certificate, read("evil-server.der"))

    def test_nothing_is_sent_to_unverified_server(self):
        # Ни данных приложения, ни клиентского сертификата. В TLS 1.3 сертификат
        # клиента зашифрован, поэтому проверяется объём отправленного после ClientHello.
        for port in (PORT_TLS13_UNTRUSTED, PORT_TLS13_UNTRUSTED_MUTUAL):
            with self.subTest(port=port):
                sock = socket.create_connection(("127.0.0.1", port), 10)
                tls = pygosttls.TLSClient(HOST, client_cert=thumbprint("client"))
                try:
                    tls.start_handshake()
                    sock.sendall(tls.data_to_send())
                    after_hello = b""
                    with self.assertRaises(pygosttls.TLSVerifyError):
                        while not tls.handshake_done:
                            tls.receive_data(sock.recv(65536))
                            out = tls.data_to_send()
                            after_hello += out
                            sock.sendall(out)
                    after_hello += tls.data_to_send()
                    self.assertFalse(tls.handshake_done)
                    self.assertFalse(tls.client_cert_sent)
                    self.assertLess(len(after_hello), len(read("client.der")))
                    with self.assertRaises((pygosttls.TLSError, ValueError)):
                        tls.write(b"secret")
                    self.assertEqual(tls.data_to_send(), b"")
                finally:
                    sock.close()


class StreamEndTest(unittest.TestCase):
    def test_close_notify_is_clean_end(self):
        response, tls = raw_request(PORT_TLS13, b"GET /close-notify HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertTrue(response.endswith(b"until-close-notify"))
        self.assertTrue(tls.eof)

    def test_tcp_close_without_close_notify_is_error(self):
        with self.assertRaises(pygosttls.TLSIOError):
            raw_request(PORT_TLS13, b"GET /close-raw HTTP/1.1\r\nHost: localhost\r\n\r\n")


def client(**tls_options) -> httpx.Client:
    return httpx.Client(transport=pygosttls.HTTPTransport(**tls_options), timeout=10)


class HttpxTest(unittest.TestCase):
    def test_get(self):
        with client() as c:
            r = c.get(url(PORT_TLS13))
        self.assertEqual(r.json()["tls"], "TLSv1.3")
        self.assertEqual(r.json()["cipher"], SUITES[0xC103])

    def test_connection_is_reused(self):
        # После рукопожатия сервер присылает служебные сообщения (NewSessionTicket):
        # они не должны мешать повторному использованию соединения.
        with client() as c:
            seen = {c.get(url(PORT_TLS13)).json()["server_connection"] for _ in range(5)}
        self.assertEqual(len(seen), 1)

    def test_post_and_large_response(self):
        payload = bytes(range(256)) * 4096  # 1 МиБ
        with client() as c:
            self.assertEqual(c.post(url(PORT_TLS13, "/echo"), content=payload).content, payload)
            self.assertEqual(len(c.get(url(PORT_TLS13, "/bytes/3000000")).content), 3000000)

    def test_mutual(self):
        with client(client_cert=thumbprint("client-pin"), client_cert_pin=PIN) as c:
            self.assertEqual(c.get(url(PORT_TLS13_MUTUAL)).json()["client_subject"], "commonName=pygosttls-client-pin")

    def test_required_certificate_missing(self):
        # Отказ приходит после рукопожатия, поэтому это ошибка чтения, а не подключения.
        with client() as c:
            with self.assertRaises(httpx.ReadError) as ctx:
                c.get(url(PORT_TLS13_MUTUAL))
        self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSHandshakeError)

    def test_untrusted_server(self):
        with client() as c:
            with self.assertRaises(httpx.ConnectError) as ctx:
                c.get(url(PORT_TLS13_UNTRUSTED))
        self.assertIsInstance(ctx.exception.tls_error, pygosttls.TLSVerifyError)

    def test_version_limits(self):
        with client(max_version="1.2") as c:
            self.assertEqual(c.get(url(PORT_ANY_VERSION)).json()["tls"], "TLSv1.2")
        with client(min_version="1.3") as c:
            with self.assertRaises(httpx.ConnectError):
                c.get(url(PORT_ONEWAY))

    def test_truncated_response(self):
        with client() as c:
            with self.assertRaises((httpx.ReadError, httpx.RemoteProtocolError)):
                c.get(url(PORT_TLS13, "/close-raw"))

    def test_response_ended_by_close_notify(self):
        with client() as c:
            self.assertEqual(c.get(url(PORT_TLS13, "/close-notify")).content, b"until-close-notify")



def client_hello_suites(data: bytes) -> list:
    """Наборы шифров из первой записи ClientHello."""
    assert data[0] == 22 and data[5] == 1, "ожидалась запись с ClientHello"
    pos = 5 + 4 + 2 + 32                 # заголовки записи и сообщения, версия, random
    pos += 1 + data[pos]                 # session_id
    size = int.from_bytes(data[pos:pos + 2], "big")
    body = data[pos + 2:pos + 2 + size]
    return [int.from_bytes(body[i:i + 2], "big") for i in range(0, size, 2)]


class KeyTreeTest(unittest.TestCase):
    """Смена ключей записи по ходу сеанса — то, чем наборы TLS 1.3 отличаются друг от друга.

    В каждую сторону передаётся больше записей, чем до самой дальней достижимой
    границы смены ключа. Если клиент и сервер (OpenSSL) выводят ключи по-разному,
    первая же запись после границы не расшифруется.
    """

    SIZE = 16  # байт в записи: важен счёт записей, а не объём

    def exchange(self, suite: int, count: int):
        sent, received = RecordCounter(), RecordCounter()
        sock = socket.create_connection(("127.0.0.1", PORT_TLS13), 10)
        sock.settimeout(120)
        tls = pygosttls.TLSClient(HOST, ciphers=[suite])
        try:
            def flush(counter=None):
                out = tls.data_to_send()
                if out:
                    if counter:
                        counter.feed(out)
                    sock.sendall(out)

            def pump(counter=None):
                data = sock.recv(65536)
                if counter:
                    counter.feed(data)
                tls.receive_data(data)
                flush()
                return data

            def read_response() -> bytes:
                buf = bytearray()
                while True:
                    part = tls.read()
                    if part:
                        buf += part
                        continue
                    head, sep, body = bytes(buf).partition(b"\r\n\r\n")
                    if sep:
                        length = int(head.lower().split(b"content-length:")[1].split(b"\r\n")[0])
                        if len(body) >= length:
                            self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
                            return body
                    self.assertTrue(pump(received), "сервер закрыл соединение")

            tls.start_handshake()
            flush()
            while not tls.handshake_done:
                self.assertTrue(pump())
            self.assertEqual(tls.cipher_id, suite)

            # Клиент -> сервер: каждый write() — отдельная запись TLS.
            chunk = bytes(range(self.SIZE))
            tls.write(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % (count * self.SIZE))
            for i in range(count):
                tls.write(chunk)
                if i % 256 == 255:
                    flush(sent)
            flush(sent)
            self.assertEqual(read_response(), chunk * count)

            # Сервер -> клиент: то же число отдельных записей.
            tls.write(b"GET /records/%d/%d HTTP/1.1\r\nHost: localhost\r\n\r\n" % (count, self.SIZE))
            flush(sent)
            body = read_response()
            pattern = bytes(range(251)) * (count * self.SIZE // 251 + 1)
            self.assertEqual(body, pattern[:count * self.SIZE])
            return sent.count, received.count
        finally:
            tls.close()
            sock.close()

    def test_records_cross_key_change_boundaries(self):
        for suite, (level3, level2) in KEY_CHANGE.items():
            # Дальняя граница, до которой тест дойти может: уровень 2, если он в пределах 2^16 записей.
            boundary = level2 if level2 <= 65536 else level3
            with self.subTest(suite=hex(suite), boundary=boundary):
                sent, received = self.exchange(suite, boundary + 300)
                self.assertGreater(sent, boundary)
                self.assertGreater(received, boundary)


class SuitesThroughHttpxTest(AsyncCase):
    """Каждый набор TLS 1.3 через транспорты httpx: двусторонний TLS, HTTP/2, тело в 300 КБ."""

    PAYLOAD = bytes(range(256)) * 1200

    def check(self, suite, echo, info):
        self.assertEqual(echo.content, self.PAYLOAD)
        self.assertEqual(echo.http_version, "HTTP/2")
        self.assertEqual(info["tls"], "TLSv1.3")
        self.assertEqual(info["cipher"], SUITES[suite])
        self.assertEqual(info["client_subject"], "commonName=pygosttls-client")

    def test_sync(self):
        for suite in SUITES:
            with self.subTest(suite=hex(suite)):
                transport = pygosttls.HTTPTransport(ciphers=[suite], client_cert=thumbprint("client"), http2=True)
                with httpx.Client(transport=transport, timeout=30) as c:
                    echo = c.post(url(PORT_TLS13_MUTUAL, "/echo"), content=self.PAYLOAD)
                    self.check(suite, echo, c.get(url(PORT_TLS13_MUTUAL)).json())

    def test_async(self):
        async def scenario(suite):
            transport = pygosttls.AsyncHTTPTransport(ciphers=[suite], client_cert=thumbprint("client"), http2=True)
            async with httpx.AsyncClient(transport=transport, timeout=30) as c:
                echo = await c.post(url(PORT_TLS13_MUTUAL, "/echo"), content=self.PAYLOAD)
                self.check(suite, echo, (await c.get(url(PORT_TLS13_MUTUAL))).json())

        for suite in SUITES:
            self.run_async(scenario, suite)


if __name__ == "__main__":
    unittest.main()
