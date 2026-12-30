"""Общие сведения тестового стенда (см. run.sh и make-pki.sh)."""
import os
import socket
from pathlib import Path

import pygosttls

PKI = Path(os.environ.get("PYGOSTTLS_TEST_PKI", "/tmp/pygosttls-pki"))
ROOT = Path(__file__).resolve().parents[1]

HOST = "localhost"
PORT_ONEWAY = 8441     # клиентский сертификат не запрашивается
PORT_MUTUAL = 8442     # клиентский сертификат обязателен
PORT_OPTIONAL = 8443   # клиентский сертификат по желанию
PORT_UNTRUSTED = 8444  # сертификат сервера от недоверенного УЦ
PORT_UNTRUSTED_MUTUAL = 8445
PORT_LEGACY = 8446     # только TLS 1.0 и 1.1

# Серверы на OpenSSL с ГОСТ TLS 1.3 (см. run.sh)
PORT_TLS13 = 8451                   # только TLS 1.3, HTTP/2 по ALPN
PORT_TLS13_MUTUAL = 8452            # TLS 1.3, клиентский сертификат обязателен
PORT_TLS13_OPTIONAL = 8453          # TLS 1.3, клиентский сертификат по желанию
PORT_TLS13_UNTRUSTED = 8454         # TLS 1.3, сертификат сервера от недоверенного УЦ
PORT_TLS13_UNTRUSTED_MUTUAL = 8455
PORT_ANY_VERSION = 8456             # TLS 1.2 и 1.3: версию выбирает согласование

PFX_PASSWORD = "pfx-secret-1"
PIN = "9753-pin"  # ПИН контейнера клиента client-pin

# Коды проверки сертификата (third_party/msspi/src/msspi.h)
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_CHAINING = 0x800B010A
CERT_E_CN_NO_MATCH = 0x800B010F


def url(port: int, path: str = "/info", host: str = HOST) -> str:
    return f"https://{host}:{port}{path}"


def read(name: str) -> bytes:
    return (PKI / name).read_bytes()


def thumbprint(name: str) -> str:
    return (PKI / f"{name}.sha1").read_text().strip()


def raw_request(port: int, request: bytes, *, chunk: int = 65536, host: str = HOST, **options):
    """Запрос через TLSClient и обычный сокет. Возвращает (ответ, соединение TLS).

    chunk — какими кусками передавать движку данные из сети.
    """
    sock = socket.create_connection(("127.0.0.1", port), 10)
    tls = pygosttls.TLSClient(host, **options)
    try:
        def pump() -> bool:
            try:
                data = sock.recv(65536)
            except ConnectionResetError:
                data = b""  # сброс TCP: что это значит для сеанса, скажет движок
            for i in range(0, len(data), chunk):
                tls.receive_data(data[i:i + chunk])
                out = tls.data_to_send()
                if out:
                    sock.sendall(out)
            if not data:
                tls.receive_data(b"")
            return bool(data)

        tls.start_handshake()
        sock.sendall(tls.data_to_send())
        while not tls.handshake_done:
            pump()

        tls.write(request)
        try:
            sock.sendall(tls.data_to_send())
        except OSError:
            pass  # сервер уже закрыл соединение (отказ после рукопожатия TLS 1.3): причину даст чтение

        response = b""
        while True:
            part = tls.read()
            if part:
                response += part
                if _complete(response):
                    break
                continue
            if tls.eof or not pump():
                response += tls.read()  # при обрыве без close_notify здесь возникает TLSIOError
                break
        return response, tls
    finally:
        sock.close()


def _complete(response: bytes) -> bool:
    head, sep, body = response.partition(b"\r\n\r\n")
    if not sep:
        return False
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            return len(body) >= int(value)
    return False


class SlowReadBackend:
    """Бэкенд TCP для httpcore, у которого чтение запаздывает.

    За время задержки в сокете накапливается всё, что сервер отправил подряд,
    и движок получает это одним куском — как бывает на медленной сети.
    Подходит и синхронному, и асинхронному транспорту (см. методы потока).
    """

    def __init__(self, inner, delay: float = 0.15):
        self._inner = inner
        self._delay = delay

    def connect_tcp(self, *args, **kwargs):
        import inspect

        result = self._inner.connect_tcp(*args, **kwargs)
        if inspect.isawaitable(result):
            async def wrap():
                return _SlowAsyncStream(await result, self._delay)
            return wrap()
        return _SlowStream(result, self._delay)

    def sleep(self, seconds):
        return self._inner.sleep(seconds)


class _SlowStream:
    def __init__(self, inner, delay):
        self._inner, self._delay = inner, delay

    def read(self, max_bytes, timeout=None):
        import time

        time.sleep(self._delay)
        return self._inner.read(max_bytes, timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _SlowAsyncStream:
    def __init__(self, inner, delay):
        self._inner, self._delay = inner, delay

    async def read(self, max_bytes, timeout=None):
        import anyio

        await anyio.sleep(self._delay)
        return await self._inner.read(max_bytes, timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class GatedBackend:
    """Бэкенд TCP для httpcore, у которого запись в сеть можно придержать.

    Так воспроизводится сокет, в который сейчас нельзя писать (сервер не читает),
    без зависимости от размеров буферов. Поток, созданный последним, — в ``stream``:
    ``close_gate()`` придерживает записи, ``open_gate()`` отпускает, событие
    ``waiting`` говорит, что кто-то уже стоит в записи. Если задано ``fail``, запись
    вместо отправки завершается этой ошибкой; ``failed_writes`` считает такие попытки.
    Подходит и синхронному, и асинхронному транспорту.
    """

    def __init__(self, inner):
        self._inner = inner
        self.stream = None

    def connect_tcp(self, *args, **kwargs):
        import inspect

        result = self._inner.connect_tcp(*args, **kwargs)
        if inspect.isawaitable(result):
            async def wrap():
                self.stream = _GatedAsyncStream(await result)
                return self.stream
            return wrap()
        self.stream = _GatedStream(result)
        return self.stream

    def sleep(self, seconds):
        return self._inner.sleep(seconds)


class _GatedStream:
    def __init__(self, inner):
        import threading

        self._inner = inner
        self._event = threading.Event
        self._gate = None
        self.waiting = threading.Event()
        self.fail = None
        self.failed_writes = 0

    def close_gate(self):
        self._gate = self._event()

    def open_gate(self):
        gate, self._gate = self._gate, None
        if gate is not None:
            gate.set()

    def write(self, buffer, timeout=None):
        gate = self._gate
        if gate is not None:
            self.waiting.set()
            assert gate.wait(120), "запись придержана дольше двух минут"
        if self.fail is not None:
            self.failed_writes += 1
            raise self.fail
        return self._inner.write(buffer, timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class _GatedAsyncStream:
    def __init__(self, inner):
        import anyio

        self._inner = inner
        self._event = anyio.Event
        self._gate = None
        self.waiting = anyio.Event()
        self.fail = None
        self.failed_writes = 0

    def close_gate(self):
        self._gate = self._event()

    def open_gate(self):
        gate, self._gate = self._gate, None
        if gate is not None:
            gate.set()

    async def write(self, buffer, timeout=None):
        gate = self._gate
        if gate is not None:
            self.waiting.set()
            await gate.wait()
        if self.fail is not None:
            self.failed_writes += 1
            raise self.fail
        return await self._inner.write(buffer, timeout)

    def __getattr__(self, name):
        return getattr(self._inner, name)


class SerializedH2:
    """На время теста делает состояние HTTP/2 в httpcore потокобезопасным.

    Синхронный httpcore обращается к объекту соединения библиотеки h2 из нескольких
    потоков без общей блокировки, а h2 на это не рассчитана: кадры, подготовленные
    одним потоком, теряются или отправляются дважды ещё до TLS. Здесь каждый вызов
    объекта h2 выполняется под одной блокировкой, чтобы тест проверял TLS, а не эту
    гонку. Ничего, кроме состояния h2, не меняется; библиотека pygosttls не затронута.

    Заодно ведётся учёт буфера отправки h2 (``frame_faults``): по нему видно, дошли
    ли кадры HTTP/2 до TLS целыми, то есть на чьей стороне причина сбоя.
    """

    _FRAMES = {0: "DATA", 1: "HEADERS", 3: "RST_STREAM", 4: "SETTINGS", 6: "PING", 7: "GOAWAY", 8: "WINDOW_UPDATE"}

    def __init__(self, serialize: bool = True) -> None:
        self._serialize = serialize
        self._retired = []  # (буфер отправки h2, сколько байт из него забрали), по порядку

    def __enter__(self) -> "SerializedH2":
        import threading

        import h2.connection
        from httpcore._sync import http2

        retired = self._retired

        class Audited(h2.connection.H2Connection):
            def data_to_send(self, amount=None):
                buffer = self._data_to_send
                data = super().data_to_send(amount)
                if amount is None:
                    retired.append((buffer, len(data)))
                return data

        class Locked:
            def __init__(self, state) -> None:
                object.__setattr__(self, "_state", state)
                object.__setattr__(self, "_lock", threading.RLock())

            def __getattr__(self, name):
                with self._lock:
                    value = getattr(self._state, name)
                if not callable(value):
                    return value

                def call(*args, **kwargs):
                    with self._lock:
                        return value(*args, **kwargs)

                return call

            def __setattr__(self, name, value) -> None:
                with self._lock:
                    setattr(self._state, name, value)

        self._class = http2.HTTP2Connection
        self._init = original = self._class.__init__
        serialize = self._serialize

        def init(connection, *args, **kwargs) -> None:
            original(connection, *args, **kwargs)
            state = Audited(config=connection.CONFIG)
            connection._h2_state = Locked(state) if serialize else state

        self._class.__init__ = init
        return self

    def __exit__(self, *exc) -> None:
        self._class.__init__ = self._init

    def frame_faults(self) -> str:
        """Пустая строка, если все кадры HTTP/2 ушли в TLS по одному разу.

        Вызывать после работы хотя бы одного соединения HTTP/2.
        """
        if not self._retired:
            # Иначе при смене внутреннего устройства httpcore тест молча остался бы без защиты.
            return "учёт не сработал: httpcore не обращался к подменённому состоянию h2"
        lost, repeated, last = [], [], {}
        for buffer, taken in self._retired:
            if id(buffer) in last:  # буфер уже забирали, а другой поток выставил его снова
                repeated += self._frames(bytes(buffer[: last[id(buffer)][1]]))
            last[id(buffer)] = (buffer, taken)
        for buffer, taken in last.values():
            if len(buffer) > taken:  # дописано после того, как содержимое забрали
                lost += self._frames(bytes(buffer[taken:]))
        return f"потеряны {lost}, отправлены дважды {repeated}" if lost or repeated else ""

    @classmethod
    def _frames(cls, raw: bytes) -> list:
        names, position = [], 0
        if raw.startswith(b"PRI * HTTP/2.0"):
            position = 24
        while position + 9 <= len(raw):
            names.append(cls._FRAMES.get(raw[position + 3], f"тип {raw[position + 3]}"))
            position += 9 + int.from_bytes(raw[position : position + 3], "big")
        return names
