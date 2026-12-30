"""Движок без ввода-вывода: TLSClient поверх обычного сокета."""
import json
import socket
import threading
import unittest

import pygosttls
from common import (HOST, PIN, PORT_MUTUAL, PORT_ONEWAY, PORT_UNTRUSTED, PORT_UNTRUSTED_MUTUAL,
                    CERT_E_CHAINING, CERT_E_UNTRUSTEDROOT, raw_request, read, thumbprint)

GET_INFO = b"GET /info HTTP/1.1\r\nHost: localhost\r\n\r\n"


def body_json(response: bytes) -> dict:
    return json.loads(response.partition(b"\r\n\r\n")[2])


class HandshakeTest(unittest.TestCase):
    def test_one_way_gost(self):
        response, tls = raw_request(PORT_ONEWAY, GET_INFO)
        info = body_json(response)
        self.assertEqual(tls.protocol, "TLSv1.2")
        self.assertEqual(info["tls"], "TLSv1.2")
        self.assertEqual(tls.cipher_id, 0xC100)
        self.assertIn("KUZNYECHIK", tls.cipher)
        self.assertEqual(info["cipher"], "GOST2012-KUZNYECHIK-KUZNYECHIKOMAC")
        self.assertIsNone(info["client_subject"])
        self.assertFalse(tls.client_cert_sent)
        self.assertEqual(tls.verify_status, 0)

    def test_server_certificate_is_available(self):
        _, tls = raw_request(PORT_ONEWAY, GET_INFO)
        self.assertEqual(tls.peer_certificate, read("server.der"))

    def test_input_split_into_single_bytes(self):
        # TCP не сохраняет границы записей TLS: движок обязан принимать любые куски.
        response, tls = raw_request(PORT_ONEWAY, GET_INFO, chunk=1)
        self.assertEqual(body_json(response)["tls"], "TLSv1.2")

    def test_cipher_selection(self):
        expected = {
            0xC100: "GOST2012-KUZNYECHIK-KUZNYECHIKOMAC",
            0xC101: "GOST2012-MAGMA-MAGMAOMAC",
            0xC102: "IANA-GOST2012-GOST8912-GOST8912",
        }
        for suite, server_name in expected.items():
            with self.subTest(suite=hex(suite)):
                response, tls = raw_request(PORT_ONEWAY, GET_INFO, ciphers=[suite])
                self.assertEqual(tls.cipher_id, suite)
                self.assertEqual(body_json(response)["cipher"], server_name)

    def test_no_common_version(self):
        # Сервер принимает только TLS 1.2.
        with self.assertRaises(pygosttls.TLSHandshakeError):
            raw_request(PORT_ONEWAY, GET_INFO, min_version="1.3")

    def test_large_data_both_directions(self):
        payload = bytes(range(256)) * 8192  # 2 МиБ: много записей TLS
        request = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(payload)
        response, _ = raw_request(PORT_ONEWAY, request + payload)
        self.assertEqual(response.partition(b"\r\n\r\n")[2], payload)


class MutualTest(unittest.TestCase):
    def test_store_certificate_by_thumbprint(self):
        response, tls = raw_request(PORT_MUTUAL, GET_INFO, client_cert=thumbprint("client"))
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client")
        self.assertTrue(tls.client_cert_sent)

    def test_store_certificate_by_subject(self):
        response, _ = raw_request(PORT_MUTUAL, GET_INFO, client_cert="pygosttls-client-pin", client_cert_pin=PIN)
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client-pin")

    def test_store_certificate_by_der(self):
        response, _ = raw_request(PORT_MUTUAL, GET_INFO, client_cert=read("client.der"))
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client")

    def test_pfx(self):
        response, tls = raw_request(PORT_MUTUAL, GET_INFO, client_pfx=read("client.pfx"),
                                    client_pfx_password="pfx-secret-1")
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client")
        self.assertTrue(tls.client_cert_sent)

    def test_certificate_not_sent_when_not_requested(self):
        response, tls = raw_request(PORT_ONEWAY, GET_INFO, client_cert=thumbprint("client"))
        self.assertIsNone(body_json(response)["client_subject"])
        self.assertFalse(tls.client_cert_sent)

    def test_required_certificate_missing(self):
        with self.assertRaises(pygosttls.TLSHandshakeError) as ctx:
            raw_request(PORT_MUTUAL, GET_INFO)
        self.assertIn("сертификат клиента", str(ctx.exception))

    def test_unknown_certificate(self):
        with self.assertRaises(pygosttls.TLSCertificateError):
            raw_request(PORT_MUTUAL, GET_INFO, client_cert="00" * 20)

    def test_wrong_pfx_password(self):
        with self.assertRaises(pygosttls.TLSCertificateError):
            raw_request(PORT_MUTUAL, GET_INFO, client_pfx=read("client.pfx"), client_pfx_password="wrong")

    def test_pin_is_required_and_checked(self):
        # Успешное соединение с верным ПИН-кодом не должно открывать доступ
        # соединениям без него: провайдер запоминает ПИН в пределах процесса.
        #
        # Первые запросы воспроизводят условие найденного обхода: в кэше msspi
        # уже лежат учётные данные без сертификата для тех же параметров, и при
        # отказе msspi повторял запрос через запасное имя провайдера.
        for pin in (None, "0000"):
            raw_request(PORT_ONEWAY, GET_INFO, client_cert=thumbprint("client-pin"), client_cert_pin=pin)

        raw_request(PORT_MUTUAL, GET_INFO, client_cert=thumbprint("client-pin"), client_cert_pin=PIN)

        for pin in (None, "0000", PIN + "0"):
            with self.subTest(pin=pin):
                with self.assertRaises(pygosttls.TLSCertificateError):
                    raw_request(PORT_MUTUAL, GET_INFO, client_cert=thumbprint("client-pin"), client_cert_pin=pin)

        # Отказы не мешают следующему соединению с верным ПИН-кодом.
        response, _ = raw_request(PORT_MUTUAL, GET_INFO, client_cert=thumbprint("client-pin"), client_cert_pin=PIN)
        self.assertEqual(body_json(response)["client_subject"], "commonName=pygosttls-client-pin")


class VerifyTest(unittest.TestCase):
    def test_untrusted_root_is_rejected(self):
        with self.assertRaises(pygosttls.TLSVerifyError) as ctx:
            raw_request(PORT_UNTRUSTED, GET_INFO)
        self.assertIn(ctx.exception.code, (CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING))

    def test_name_mismatch_is_rejected(self):
        with self.assertRaises(pygosttls.TLSVerifyError):
            raw_request(PORT_ONEWAY, GET_INFO, host="other.example")

    def test_verification_can_be_disabled(self):
        response, tls = raw_request(PORT_UNTRUSTED, GET_INFO, verify=False)
        self.assertEqual(body_json(response)["tls"], "TLSv1.2")
        self.assertEqual(tls.peer_certificate, read("evil-server.der"))

    def test_no_data_is_sent_to_unverified_server(self):
        sock = socket.create_connection(("127.0.0.1", PORT_UNTRUSTED), 10)
        tls = pygosttls.TLSClient(HOST)
        try:
            tls.start_handshake()
            sock.sendall(tls.data_to_send())
            with self.assertRaises(pygosttls.TLSVerifyError):
                while not tls.handshake_done:
                    tls.receive_data(sock.recv(65536))
                    sock.sendall(tls.data_to_send())
            self.assertFalse(tls.handshake_done)
            with self.assertRaises((pygosttls.TLSError, ValueError)):
                tls.write(b"secret")
            self.assertEqual(tls.data_to_send(), b"")
        finally:
            sock.close()

    def test_client_certificate_is_not_given_to_unverified_server(self):
        sock = socket.create_connection(("127.0.0.1", PORT_UNTRUSTED_MUTUAL), 10)
        tls = pygosttls.TLSClient(HOST, client_cert=thumbprint("client"))
        sent = b""
        try:
            tls.start_handshake()
            with self.assertRaises(pygosttls.TLSVerifyError):
                while not tls.handshake_done:
                    out = tls.data_to_send()
                    sent += out
                    sock.sendall(out)
                    tls.receive_data(sock.recv(65536))
            sent += tls.data_to_send()
            self.assertFalse(tls.client_cert_sent)
            # Сертификат клиента в TLS 1.2 передаётся открыто: его не должно быть в отправленном.
            self.assertNotIn(read("client.der"), sent)
        finally:
            sock.close()


class StreamEndTest(unittest.TestCase):
    def test_close_notify_is_clean_end(self):
        response, tls = raw_request(PORT_ONEWAY, b"GET /close-notify HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertTrue(response.endswith(b"until-close-notify"))
        self.assertTrue(tls.eof)

    def test_tcp_close_without_close_notify_is_error(self):
        # Обрыв без close_notify нельзя принять за конец данных: это возможное усечение.
        with self.assertRaises(pygosttls.TLSIOError):
            raw_request(PORT_ONEWAY, b"GET /close-raw HTTP/1.1\r\nHost: localhost\r\n\r\n")

    def test_garbage_instead_of_tls(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def serve():
            conn, _ = listener.accept()
            conn.recv(65536)
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\nthis is not TLS")
            conn.close()

        threading.Thread(target=serve, daemon=True).start()
        with self.assertRaises(pygosttls.TLSHandshakeError):
            raw_request(listener.getsockname()[1], GET_INFO)
        listener.close()


class ConfigTest(unittest.TestCase):
    def test_conflicting_client_certificates(self):
        with self.assertRaises(ValueError):
            pygosttls.TLSConfig(client_cert="aa", client_pfx=b"bb")

    def test_bad_values(self):
        for options in ({"ciphers": ["KUZNYECHIK"]}, {"min_version": "9.9"},
                        {"min_version": "1.3", "max_version": "1.2"}, {"alpn": [""]}):
            with self.subTest(options=options):
                with self.assertRaises(ValueError):
                    pygosttls.TLSClient(HOST, **options)

    def test_application_data_before_handshake(self):
        with pygosttls.TLSClient(HOST) as tls:
            with self.assertRaises(ValueError):
                tls.write(b"data")


if __name__ == "__main__":
    unittest.main()
