"""Подключение pygosttls к httpx/httpcore, синхронный клиент.

    import httpx, pygosttls
    with httpx.Client(transport=pygosttls.HTTPTransport()) as client:
        client.get("https://example.ru/")

TCP-соединение открывает штатный бэкенд httpcore; pygosttls заменяет только
``start_tls()``: рукопожатие и шифрование выполняет КриптоПро CSP, а не OpenSSL.
Используются только открытые интерфейсы httpx и httpcore.

Асинхронный клиент — :mod:`pygosttls.async_transport`.
Ограничение: без прокси.
"""
from __future__ import annotations

import contextlib
import dataclasses
import ssl
import threading
import typing

import httpcore
import httpx

from .client import TLSClient, TLSConfig, TLSError

_READ_SIZE = 65536
_WRITE_SIZE = 262144  # столько открытых байт шифруется и отправляется за один шаг
_CLOSE_TIMEOUT = 2.0  # секунд на отправку close_notify при закрытии
_HTTP2_ALPN = ("h2", "http/1.1")
_BROKEN = "pygosttls: отправка записи TLS была прервана, писать в соединение больше нельзя"


def _effective_config(config: typing.Optional[TLSConfig], http2: bool) -> TLSConfig:
    """Настройки соединения. HTTP/2 выбирается через ALPN, поэтому при
    ``http2=True`` и незаданном ``alpn`` серверу предлагаются h2 и http/1.1."""
    config = config if config is not None else TLSConfig()
    if http2 and config.alpn is None:
        config = dataclasses.replace(config, alpn=list(_HTTP2_ALPN))
    return config


class _SSLObject:
    """Минимальная замена ``ssl.SSLObject`` для кода, читающего ``ssl_object``.

    httpcore по ``selected_alpn_protocol()`` решает, говорить ли по HTTP/2.
    """

    def __init__(self, tls: TLSClient):
        self._tls = tls

    def getpeercert(self, binary_form: bool = False):
        if not binary_form:
            raise NotImplementedError("pygosttls отдаёт сертификат только в DER: getpeercert(binary_form=True)")
        return self._tls.peer_certificate

    def selected_alpn_protocol(self) -> typing.Optional[str]:
        return self._tls.alpn_protocol

    def version(self) -> str:
        return self._tls.protocol

    def cipher(self) -> tuple:
        return (self._tls.cipher, self._tls.protocol, None)


class TLSStream(httpcore.NetworkStream):
    """Зашифрованный поток поверх любого потока httpcore.

    Читать и писать можно из разных потоков одновременно, хотя соединение
    pygosttls рассчитано на один поток: вызовы движка идут под ``_engine``, а
    отправка записей TLS в сеть — под ``_send`` (записи должны уходить в том
    порядке, в каком созданы).

    Чтение никогда не ждёт ``_send``: поток, занятый записью, может стоять в
    сокете, пока сервер не дождётся, что его ответ прочитают, — и тогда оба ждали
    бы друг друга. Поэтому всё, что движок подготовил к отправке, отправляет тот,
    кто владеет ``_send``; освободив её, он проверяет, не появилось ли новое.
    """

    def __init__(self, inner: httpcore.NetworkStream, tls: TLSClient):
        self._inner = inner
        self._tls = tls
        self._engine = threading.Lock()
        self._send = threading.Lock()
        self._broken = False

    def _flush(self, timeout: typing.Optional[float], wait: bool = True, lock_timeout: float = -1) -> None:
        """Отправляет в сеть всё, что движок подготовил.

        ``wait=False`` — для чтения: если отправкой занят другой поток, не ждать
        его — он отправит и эти данные. ``lock_timeout`` — сколько ждать очереди
        на отправку (по умолчанию — сколько потребуется).
        """
        while True:
            with self._engine:
                # Обычный случай при чтении: отправлять нечего. После сбоя отправки
                # дописывать в сеть нельзя, но принятые данные читать можно.
                if self._broken or not self._tls.send_pending:
                    return
            if not (self._send.acquire(timeout=lock_timeout) if wait else self._send.acquire(blocking=False)):
                return
            try:
                with self._engine:
                    # Пока ждали очереди, отправка могла оборваться у другого потока.
                    data = b"" if self._broken else self._tls.data_to_send()
                if data:
                    try:
                        self._inner.write(data, timeout)
                    except BaseException:
                        self._broken = True  # запись TLS ушла частично: продолжать нельзя
                        raise
            finally:
                self._send.release()
            # Повтор: пока шла отправка, данные мог подготовить поток, который не ждал очереди.

    def read(self, max_bytes: int, timeout: typing.Optional[float] = None) -> bytes:
        try:
            while True:
                with self._engine:
                    data = self._tls.read(max_bytes)
                    eof = self._tls.eof
                if data or eof:
                    return data
                try:
                    raw = self._inner.read(_READ_SIZE, timeout)
                except httpcore.ReadError:
                    # Обрыв TCP (например, сброс после отказа сервера). Что это значит
                    # для сеанса, скажет движок: усечение данных или уже принятый отказ.
                    raw = b""
                with self._engine:
                    self._tls.receive_data(raw)
                self._flush(timeout, wait=False)  # служебные ответы TLS
        except TLSError as exc:
            raise httpcore.ReadError(str(exc)) from exc

    def write(self, buffer: bytes, timeout: typing.Optional[float] = None) -> None:
        if not buffer:
            return
        if self._broken:
            raise httpcore.WriteError(_BROKEN)
        view = memoryview(buffer)
        try:
            for offset in range(0, len(view), _WRITE_SIZE):
                with self._engine:
                    self._tls.write(bytes(view[offset:offset + _WRITE_SIZE]))
                self._flush(timeout)
                if self._broken:  # отправка оборвалась у другого потока: эти данные не ушли
                    raise httpcore.WriteError(_BROKEN)
        except TLSError as exc:
            raise httpcore.WriteError(str(exc)) from exc

    def close(self) -> None:
        try:
            if not self._broken:  # вежливое закрытие — по возможности
                with self._engine:
                    self._tls.shutdown()
                self._flush(_CLOSE_TIMEOUT, lock_timeout=_CLOSE_TIMEOUT)
        except Exception:
            pass
        finally:
            with self._engine:
                self._tls.close()
            self._inner.close()

    def start_tls(self, ssl_context, server_hostname=None, timeout=None) -> httpcore.NetworkStream:
        raise NotImplementedError("TLS внутри TLS не поддерживается")

    def get_extra_info(self, info: str) -> typing.Any:
        if info == "pygosttls":
            return self._tls
        if info == "ssl_object":
            return _SSLObject(self._tls)
        if info == "is_readable":
            with self._engine:
                if self._tls.readable:
                    return True
            return self._inner.get_extra_info("is_readable")
        return self._inner.get_extra_info(info)


class _PlainStream(httpcore.NetworkStream):
    """Поток TCP от штатного бэкенда; ``start_tls()`` передаёт его pygosttls."""

    def __init__(self, inner: httpcore.NetworkStream, config: TLSConfig):
        self._inner = inner
        self._config = config

    def read(self, max_bytes: int, timeout: typing.Optional[float] = None) -> bytes:
        return self._inner.read(max_bytes, timeout)

    def write(self, buffer: bytes, timeout: typing.Optional[float] = None) -> None:
        self._inner.write(buffer, timeout)

    def close(self) -> None:
        self._inner.close()

    def get_extra_info(self, info: str) -> typing.Any:
        return self._inner.get_extra_info(info)

    def start_tls(self, ssl_context, server_hostname=None, timeout=None) -> httpcore.NetworkStream:
        # ssl_context не используется: OpenSSL в соединении не участвует.
        if not server_hostname:
            raise httpcore.ConnectError("pygosttls: не задано имя сервера")

        inner = self._inner
        tls = None
        try:
            tls = TLSClient(server_hostname, self._config)
            tls.start_handshake()
            inner.write(tls.data_to_send(), timeout)
            while not tls.handshake_done:
                try:
                    tls.receive_data(inner.read(_READ_SIZE, timeout))
                except TLSError:
                    # Отказ: по возможности отправить серверу оповещение о причине.
                    with contextlib.suppress(Exception):
                        alert = tls.data_to_send()
                        if alert:
                            inner.write(alert, timeout)
                    raise
                out = tls.data_to_send()
                if out:
                    inner.write(out, timeout)
        except BaseException as exc:
            if tls is not None:
                tls.close()
            inner.close()
            raise _handshake_error(exc) from exc

        return TLSStream(inner, tls)


def _handshake_error(exc: BaseException) -> BaseException:
    """Ошибка рукопожатия в терминах httpcore: отказ TLS — это ошибка подключения."""
    if isinstance(exc, httpcore.TimeoutException):
        return httpcore.ConnectTimeout(str(exc))
    if isinstance(exc, (TLSError, httpcore.NetworkError)):
        return httpcore.ConnectError(str(exc))
    return exc


class Backend(httpcore.NetworkBackend):
    """Сетевой бэкенд httpcore: TCP — штатный, TLS — pygosttls."""

    def __init__(self, config: typing.Optional[TLSConfig] = None,
                 tcp_backend: typing.Optional[httpcore.NetworkBackend] = None):
        self._config = config or TLSConfig()
        self._tcp = tcp_backend or httpcore.SyncBackend()

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None) -> httpcore.NetworkStream:
        stream = self._tcp.connect_tcp(host, port, timeout=timeout, local_address=local_address,
                                       socket_options=socket_options)
        return _PlainStream(stream, self._config)

    def sleep(self, seconds: float) -> None:
        self._tcp.sleep(seconds)


# httpcore -> httpx: то же соответствие, что у штатного httpx.HTTPTransport.
_EXCEPTIONS = [
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.ProxyError, httpx.ProxyError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    (httpcore.ProtocolError, httpx.ProtocolError),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
]


def find_tls_error(exc: typing.Optional[BaseException]) -> typing.Optional[TLSError]:
    """Ищет в цепочке причин исключения ошибку pygosttls.

    httpcore при повторном возбуждении обрывает ``__cause__``, поэтому
    просматривается и ``__context__``.
    """
    seen = set()
    while exc is not None and id(exc) not in seen:
        if isinstance(exc, TLSError):
            return exc
        seen.add(id(exc))
        exc = exc.__cause__ or exc.__context__
    return None


@contextlib.contextmanager
def _map_exceptions() -> typing.Iterator[None]:
    try:
        yield
    except Exception as exc:
        mapped = None
        for source, target in _EXCEPTIONS:
            if isinstance(exc, source) and (mapped is None or issubclass(target, mapped)):
                mapped = target
        if mapped is None:
            raise
        error = mapped(str(exc))
        # Причина отказа TLS (класс, код провайдера) — в атрибуте исключения httpx.
        error.tls_error = find_tls_error(exc)
        raise error from exc


def _core_request(request: httpx.Request) -> httpcore.Request:
    return httpcore.Request(
        method=request.method,
        url=httpcore.URL(
            scheme=request.url.raw_scheme,
            host=request.url.raw_host,
            port=request.url.port,
            target=request.url.raw_path,
        ),
        headers=request.headers.raw,
        content=request.stream,
        extensions=request.extensions,
    )


def _pool_options(limits: typing.Optional[httpx.Limits], http1: bool, http2: bool,
                  retries: int, local_address: typing.Optional[str]) -> dict:
    limits = limits or httpx.Limits(max_connections=100, max_keepalive_connections=20)
    return dict(
        # Без этого httpcore на каждое новое соединение создаёт контекст OpenSSL и
        # загружает в него системные сертификаты (десятки миллисекунд, в асинхронном
        # режиме — прямо в цикле событий), хотя pygosttls его не использует. Пустой
        # контекст создаётся один раз на транспорт и сертификатов не загружает.
        ssl_context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT),
        max_connections=limits.max_connections,
        max_keepalive_connections=limits.max_keepalive_connections,
        keepalive_expiry=limits.keepalive_expiry,
        http1=http1,
        http2=http2,
        retries=retries,
        local_address=local_address,
    )


def _tls_config(config: typing.Optional[TLSConfig], tls_options: dict, http2: bool) -> TLSConfig:
    if config is not None and tls_options:
        raise ValueError("задайте либо config, либо именованные параметры TLS")
    return _effective_config(config if config is not None else TLSConfig(**tls_options), http2)


class _ResponseStream(httpx.SyncByteStream):
    def __init__(self, stream: typing.Iterable[bytes]):
        self._stream = stream

    def __iter__(self) -> typing.Iterator[bytes]:
        with _map_exceptions():
            for part in self._stream:
                yield part

    def close(self) -> None:
        if hasattr(self._stream, "close"):
            self._stream.close()


class HTTPTransport(httpx.BaseTransport):
    """Транспорт httpx с TLS через КриптоПро CSP.

    ``tls_options`` — поля :class:`pygosttls.TLSConfig`, например
    ``client_cert="<отпечаток>"`` для двустороннего TLS.
    ``http2=True`` включает HTTP/2 (нужен пакет ``h2``): протокол выбирается
    по ALPN, с сервером без HTTP/2 соединение идёт по HTTP/1.1.
    ``tcp_backend`` — свой бэкенд httpcore для открытия TCP вместо штатного.
    """

    def __init__(self, config: typing.Optional[TLSConfig] = None, *,
                 http1: bool = True,
                 http2: bool = False,
                 limits: typing.Optional[httpx.Limits] = None,
                 retries: int = 0,
                 local_address: typing.Optional[str] = None,
                 tcp_backend: typing.Optional[httpcore.NetworkBackend] = None,
                 **tls_options):
        self.config = _tls_config(config, tls_options, http2)
        self._pool = httpcore.ConnectionPool(
            network_backend=Backend(self.config, tcp_backend),
            **_pool_options(limits, http1, http2, retries, local_address),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        with _map_exceptions():
            resp = self._pool.handle_request(_core_request(request))

        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_ResponseStream(resp.stream),
            extensions=resp.extensions,
        )

    def close(self) -> None:
        self._pool.close()
