"""Журнал: уровни, содержание и отсутствие секретов."""
import logging
import os
import subprocess
import sys
import unittest

import pygosttls
from common import (PFX_PASSWORD, PIN, PORT_MUTUAL, PORT_ONEWAY, PORT_TLS13, PORT_TLS13_MUTUAL, raw_request, read,
                    thumbprint, url)

GET_INFO = b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n"
SECRET_BODY = b"very-secret-application-data"


class Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=0)
        self.records = []

    def emit(self, record):
        self.records.append(record)

    @property
    def text(self) -> str:
        return "\n".join(r.getMessage() for r in self.records)


class LoggingTest(unittest.TestCase):
    def setUp(self):
        self.capture = Capture()
        self.logger = logging.getLogger("pygosttls.test")
        self.logger.setLevel(1)  # 0 означало бы «как у родителя», то есть WARNING
        self.logger.propagate = False
        self.logger.addHandler(self.capture)
        self.previous = pygosttls.get_log_level()
        pygosttls.log_to_logging(self.logger)

    def tearDown(self):
        pygosttls.log_to_stderr()
        pygosttls.set_log_level(self.previous)
        self.logger.removeHandler(self.capture)

    def test_debug_describes_handshake(self):
        pygosttls.set_log_level("debug")
        raw_request(PORT_ONEWAY, GET_INFO)
        text = self.capture.text
        for expected in ("ClientHello", "ServerHello", "набор шифров 0xC100", "рукопожатие завершено",
                         "сертификат сервера проверен", "TLSv1.2", "CN=localhost"):
            self.assertIn(expected, text)
        self.assertNotIn("msspi:", text)  # внутренние вызовы SSPI — только на trace

    def test_debug_describes_tls13_handshake(self):
        pygosttls.set_log_level("debug")
        raw_request(PORT_TLS13, GET_INFO)
        text = self.capture.text
        for expected in ("ClientHello", "ServerHello", "версия TLS 1.3", "набор шифров 0xC103",
                         "рукопожатие завершено", "сертификат сервера проверен", "TLSv1.3"):
            self.assertIn(expected, text)

    def test_tls13_refused_client_is_explained(self):
        pygosttls.set_log_level("warn")
        with self.assertRaises(pygosttls.TLSHandshakeError):
            raw_request(PORT_TLS13_MUTUAL, GET_INFO)
        self.assertIn("запрашивал сертификат клиента", self.capture.text)

    def test_async_transport_logs_from_worker_threads(self):
        # Рукопожатие асинхронного транспорта идёт в рабочем потоке: журнал должен дойти и оттуда.
        import anyio
        import httpx

        async def scenario():
            async with httpx.AsyncClient(transport=pygosttls.AsyncHTTPTransport(), timeout=10) as c:
                await c.get(url(PORT_TLS13))

        pygosttls.set_log_level("debug")
        anyio.run(scenario)
        self.assertIn("рукопожатие завершено: TLSv1.3", self.capture.text)

    def test_no_secrets_with_tls13(self):
        pygosttls.set_log_level("trace")
        request = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(SECRET_BODY)
        raw_request(PORT_TLS13_MUTUAL, request + SECRET_BODY, client_cert=thumbprint("client-pin"),
                    client_cert_pin=PIN)
        raw_request(PORT_TLS13_MUTUAL, GET_INFO, client_pfx=read("client.pfx"), client_pfx_password=PFX_PASSWORD)
        text = self.capture.text
        self.assertIn("ПИН задан", text)
        for secret in (PIN, PFX_PASSWORD, SECRET_BODY.decode(), "POST /echo"):
            self.assertNotIn(secret, text)

    def test_trace_adds_records_and_sspi_calls(self):
        pygosttls.set_log_level("trace")
        raw_request(PORT_ONEWAY, GET_INFO)
        text = self.capture.text
        self.assertIn("запись TLS", text)
        self.assertIn("msspi:", text)
        self.assertIn("InitializeSecurityContext", text)
        self.assertTrue(any(r.levelno < logging.DEBUG for r in self.capture.records))

    def test_off_is_silent(self):
        pygosttls.set_log_level("off")
        raw_request(PORT_ONEWAY, GET_INFO)
        with self.assertRaises(pygosttls.TLSError):
            raw_request(PORT_MUTUAL, GET_INFO)
        self.assertEqual(self.capture.records, [])

    def test_errors_are_reported_at_default_level(self):
        pygosttls.set_log_level("warn")
        with self.assertRaises(pygosttls.TLSError):
            raw_request(PORT_MUTUAL, GET_INFO)
        self.assertTrue(any(r.levelno == logging.ERROR for r in self.capture.records))
        self.assertFalse(any(r.levelno < logging.WARNING for r in self.capture.records))

    def test_no_secrets_at_any_level(self):
        pygosttls.set_log_level("trace")
        request = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(SECRET_BODY)
        raw_request(PORT_MUTUAL, request + SECRET_BODY, client_cert=thumbprint("client-pin"), client_cert_pin=PIN)
        raw_request(PORT_MUTUAL, GET_INFO, client_pfx=read("client.pfx"), client_pfx_password=PFX_PASSWORD)
        text = self.capture.text
        self.assertIn("ПИН задан", text)
        for secret in (PIN, PFX_PASSWORD, SECRET_BODY.decode(), "POST /echo"):
            self.assertNotIn(secret, text)

    def test_level_names(self):
        for name in ("off", "error", "warn", "info", "debug", "trace"):
            pygosttls.set_log_level(name)
            self.assertEqual(pygosttls.get_log_level(), name)
        with self.assertRaises(ValueError):
            pygosttls.set_log_level("loud")


class EnvironmentTest(unittest.TestCase):
    """Уровень из PYGOSTTLS_LOG_LEVEL и вывод в stderr по умолчанию."""

    def run_child(self, level: str) -> str:
        code = (
            "import sys; sys.path.insert(0, %r)\n"
            "from common import raw_request, PORT_ONEWAY\n"
            "raw_request(PORT_ONEWAY, b'GET /info HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n')\n"
        ) % os.path.dirname(os.path.abspath(__file__))
        env = dict(os.environ, PYGOSTTLS_LOG_LEVEL=level)
        result = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stderr

    def test_debug_from_environment(self):
        stderr = self.run_child("debug")
        self.assertIn("DEBUG", stderr)
        self.assertIn("рукопожатие завершено", stderr)

    def test_default_is_quiet_on_success(self):
        self.assertEqual(self.run_child(""), "")


if __name__ == "__main__":
    unittest.main()
