"""Тестовый HTTPS-сервер с ГОСТ TLS: модуль ssl Python поверх OpenSSL.

Это независимая от КриптоПро реализация ГОСТ TLS, поэтому тесты проверяют
совместимость pygosttls, а не «сам с собой». Какой OpenSSL использует модуль
ssl, задаёт окружение (см. run.sh):

* TLS 1.2 — OpenSSL из Debian + gost-engine: OPENSSL_CONF=tests/openssl-gost.cnf;
* TLS 1.3 — OpenSSL с патчами gost-engine + провайдер gostprov из /opt/gost-openssl:
  LD_LIBRARY_PATH=/opt/gost-openssl/lib OPENSSL_CONF=tests/openssl-gost13.cnf.

    python server.py --port 8443 --cert server.crt --key server.key \
        [--client-ca ca.crt --client-auth required|optional] [--tls 1.2|1.3|any] [--h2]

Ответы (HTTP/1.1 с keep-alive; с --h2 и согласованным ALPN h2 — HTTP/2):
    GET  /info   — JSON: версия TLS, набор шифров, субъект клиентского сертификата
    POST /echo   — тело запроса
    GET  /bytes/<n> — n байт
    GET  /slow/<мс> — ответ с задержкой
Только HTTP/1.1:
    GET  /close-raw — закрывает TCP без close_notify посреди ответа (усечение)
    GET  /reset — сбрасывает TCP (RST) посреди ответа
    GET  /close-notify — тело до закрытия сеанса, сеанс закрывается через close_notify
    GET  /bye — полный ответ и сразу close_notify, TCP остаётся открытым
    GET  /records/<число>/<размер> — тело отдельными записями TLS заданного размера
"""
import argparse
import http.server
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time


def respond(connection, method: str, path: str, body: bytes):
    """Общая для HTTP/1.1 и HTTP/2 логика: (статус, тип содержимого, тело)."""
    if method == "GET" and path == "/info":
        cert = connection.getpeercert()
        subject = None
        if cert:
            subject = ", ".join(f"{k}={v}" for rdn in cert["subject"] for k, v in rdn)
        info = {
            "tls": connection.version(),
            "cipher": connection.cipher()[0],
            "alpn": connection.selected_alpn_protocol(),
            "client_subject": subject,
            "server_connection": id(connection),
        }
        return 200, "application/json", json.dumps(info).encode()
    if method == "GET" and path.startswith("/bytes/"):
        return 200, "application/octet-stream", bytes(i % 251 for i in range(int(path.rsplit("/", 1)[1])))
    if method == "GET" and path.startswith("/slow/"):
        time.sleep(int(path.rsplit("/", 1)[1]) / 1000)
        return 200, "text/plain", b"slow"
    if method == "POST" and path == "/echo":
        return 200, "application/octet-stream", body
    return 404, "text/plain", b"not found"


def serve_h2(connection) -> None:
    """Минимальный сервер HTTP/2 на одном соединении (библиотека h2)."""
    import h2.config
    import h2.connection
    import h2.events

    h2c = h2.connection.H2Connection(h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
    h2c.initiate_connection()
    connection.sendall(h2c.data_to_send())

    requests = {}  # поток -> (заголовки, тело запроса)
    outgoing = {}  # поток -> [тело ответа, сколько отправлено]: ждёт окна управления потоком

    def start_response(stream_id: int) -> None:
        headers, body = requests.pop(stream_id)
        status, content_type, payload = respond(connection, headers[":method"], headers[":path"], bytes(body))
        h2c.send_headers(stream_id, [(":status", str(status)), ("content-type", content_type),
                                     ("content-length", str(len(payload)))])
        outgoing[stream_id] = [payload, 0]

    def pump() -> None:
        for stream_id in list(outgoing):
            payload, sent = outgoing[stream_id]
            while sent < len(payload):
                size = min(h2c.local_flow_control_window(stream_id), h2c.max_outbound_frame_size, len(payload) - sent)
                if size <= 0:
                    break
                h2c.send_data(stream_id, payload[sent:sent + size])
                sent += size
            outgoing[stream_id][1] = sent
            if sent == len(payload):
                h2c.end_stream(stream_id)
                del outgoing[stream_id]
        data = h2c.data_to_send()
        if data:
            connection.sendall(data)

    while True:
        raw = connection.recv(65536)
        if not raw:
            return
        for event in h2c.receive_data(raw):
            if isinstance(event, h2.events.RequestReceived):
                requests[event.stream_id] = (dict(event.headers), bytearray())
            elif isinstance(event, h2.events.DataReceived):
                requests[event.stream_id][1].extend(event.data)
                h2c.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.StreamEnded):
                start_response(event.stream_id)
            elif isinstance(event, h2.events.StreamReset):
                requests.pop(event.stream_id, None)
                outgoing.pop(event.stream_id, None)
            elif isinstance(event, h2.events.ConnectionTerminated):
                return
        pump()


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def handle(self):
        try:
            self.connection.do_handshake()
        except ssl.SSLEOFError:
            return  # клиент закрыл TCP, не начав рукопожатие (проверка порта)
        if self.connection.selected_alpn_protocol() == "h2":
            serve_h2(self.connection)
        else:
            super().handle()

    def _send(self, body: bytes, content_type: str = "application/octet-stream", status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/close-raw":
            # Обещаем 1000 байт, отдаём 10 и рвём TCP без close_notify (усечение).
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"0123456789")
            self.wfile.flush()
            self.connection.shutdown(socket.SHUT_RDWR)  # SSLSocket.shutdown не шлёт close_notify
            self.close_connection = True
        elif self.path == "/reset":
            # То же, но TCP сбрасывается (RST), а не закрывается.
            self.send_response(200)
            self.send_header("Content-Length", "1000")
            self.end_headers()
            self.wfile.write(b"0123456789")
            self.wfile.flush()
            time.sleep(0.2)  # дать клиенту прочитать начало ответа
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            os.close(self.connection.detach())
            self.close_connection = True
        elif self.path == "/close-notify":
            # Тело без Content-Length: конец данных обозначает close_notify.
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"until-close-notify")
            self.wfile.flush()
            self.close_connection = True
            try:
                self.connection.unwrap()  # отправляет close_notify и ждёт ответный
            except (OSError, ssl.SSLError):
                pass
        elif self.path == "/bye":
            # Полный ответ с keep-alive, сразу за ним close_notify; TCP не закрывается,
            # пока клиент не ответит. Клиент не должен повторно использовать соединение.
            self._send(b"bye")
            self.wfile.flush()
            self.close_connection = True
            try:
                self.connection.unwrap()
            except (OSError, ssl.SSLError):
                pass
        elif self.path.startswith("/records/"):
            # Тело — <число> записей TLS по <размер> байт: каждый вызов sendall — отдельная запись.
            count, size = (int(x) for x in self.path.split("/")[2:4])
            self.send_response(200)
            self.send_header("Content-Length", str(count * size))
            self.end_headers()
            self.wfile.flush()
            pattern = bytes(range(251)) * (size // 251 + 2)
            for i in range(count):
                start = i * size % 251
                self.connection.sendall(pattern[start:start + size])
        else:
            self._send(*self._respond(b""))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self._send(*self._respond(self.rfile.read(length)))

    def _respond(self, body: bytes):
        status, content_type, payload = respond(self.connection, self.command, self.path, body)
        return payload, content_type, status


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128  # очередь по умолчанию (5) теряет часть одновременных соединений

    def __init__(self, address, context):
        super().__init__(address, Handler)
        self.context = context

    def get_request(self):
        sock, addr = self.socket.accept()
        # Рукопожатие — в потоке обработчика, чтобы отказ одного клиента не мешал другим.
        return self.context.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        print(f"server: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--cert", required=True)
    p.add_argument("--key", required=True)
    p.add_argument("--client-ca")
    p.add_argument("--client-auth", choices=["none", "optional", "required"], default="none")
    p.add_argument("--tls", choices=["legacy", "1.2", "1.3", "any"], default="1.2",
                   help="legacy — только TLS 1.0 и 1.1, как у старых ГОСТ-серверов")
    p.add_argument("--h2", action="store_true", help="предлагать HTTP/2 через ALPN")
    p.add_argument("--ciphers", default="GOST2012-KUZNYECHIK-KUZNYECHIKOMAC:GOST2012-MAGMA-MAGMAOMAC:"
                                         "IANA-GOST2012-GOST8912-GOST8912:LEGACY-GOST2012-GOST8912-GOST8912",
                   help="наборы шифров TLS 1.2; наборы TLS 1.3 задаёт OPENSSL_CONF")
    args = p.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if args.tls == "legacy":
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("LEGACY-GOST2012-GOST8912-GOST8912:@SECLEVEL=0")  # иначе OpenSSL не даст TLS ниже 1.2
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3 if args.tls == "1.3" else ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2 if args.tls == "1.2" else ssl.TLSVersion.TLSv1_3
        if args.tls != "1.3":
            ctx.set_ciphers(args.ciphers)
    if args.h2:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    ctx.load_cert_chain(args.cert, args.key)
    if args.client_auth != "none":
        ctx.load_verify_locations(args.client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED if args.client_auth == "required" else ssl.CERT_OPTIONAL

    server = Server(("127.0.0.1", args.port), ctx)
    print(f"server: порт {args.port}, TLS {args.tls}, {ssl.OPENSSL_VERSION}, клиентский сертификат: "
          f"{args.client_auth}{', HTTP/2' if args.h2 else ''}", file=sys.stderr, flush=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
