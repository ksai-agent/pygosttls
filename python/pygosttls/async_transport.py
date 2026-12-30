"""Подключение pygosttls к httpx/httpcore, асинхронный клиент.

    import asyncio, httpx, pygosttls

    async def main():
        async with httpx.AsyncClient(transport=pygosttls.AsyncHTTPTransport()) as client:
            await client.get("https://example.ru/")

    asyncio.run(main())

Работает под asyncio и trio (через anyio — зависимость httpx). TCP-соединение
открывает штатный бэкенд httpcore, pygosttls заменяет только ``start_tls()``.

Что где выполняется:

* шаги рукопожатия — в рабочем потоке (``anyio.to_thread``): там провайдер
  проверяет цепочку сертификатов и обращается к ключу клиента, что может
  занять заметное время (носитель ключа, загрузка списков отзыва);
* шифрование и расшифрование данных — в цикле событий, порциями не больше
  256 КиБ: это быстрые вычисления без ожидания.

Ограничение: без прокси.
"""
from __future__ import annotations

import contextlib
import typing

import anyio
import anyio.to_thread
import httpcore
import httpx

from .client import TLSClient, TLSConfig, TLSError
from .transport import (_BROKEN, _CLOSE_TIMEOUT, _READ_SIZE, _WRITE_SIZE, _SSLObject, _core_request,
                        _handshake_error, _map_exceptions, _pool_options, _tls_config)


class AsyncTLSStream(httpcore.AsyncNetworkStream):
    """Зашифрованный поток поверх любого асинхронного потока httpcore.

    Читать и писать можно из разных задач одновременно. Вызовы движка не
    содержат ``await`` и потому не пересекаются; отправка записей TLS в сеть
    идёт под ``_send``, чтобы записи уходили в том порядке, в каком созданы.

    Чтение никогда не ждёт ``_send`` (см. ``TLSStream``): всё, что движок
    подготовил к отправке, отправляет владелец ``_send``; освободив её, он
    проверяет, не появилось ли новое.
    """

    def __init__(self, inner: httpcore.AsyncNetworkStream, tls: TLSClient):
        self._inner = inner
        self._tls = tls
        self._send = anyio.Lock()
        self._broken = False

    async def _flush(self, timeout: typing.Optional[float], wait: bool = True) -> None:
        """Отправляет в сеть всё, что движок подготовил.

        ``wait=False`` — для чтения: если отправкой занята другая задача, не
        ждать её — она отправит и эти данные.
        """
        # Обычный случай при чтении: отправлять нечего. После сбоя отправки
        # дописывать в сеть нельзя, но принятые данные читать можно.
        while not self._broken and self._tls.send_pending:
            if not wait and self._send.locked():
                return
            async with self._send:
                # Пока ждали очереди, отправка могла оборваться у другой задачи.
                data = b"" if self._broken else self._tls.data_to_send()
                if data:
                    try:
                        await self._inner.write(data, timeout)
                    except BaseException:  # включая отмену задачи
                        self._broken = True  # запись TLS ушла частично: продолжать нельзя
                        raise
            # Повтор: пока шла отправка, данные могла подготовить задача, которая не ждала очереди.

    async def read(self, max_bytes: int, timeout: typing.Optional[float] = None) -> bytes:
        try:
            while True:
                data = self._tls.read(max_bytes)
                if data or self._tls.eof:
                    return data
                try:
                    raw = await self._inner.read(_READ_SIZE, timeout)
                except httpcore.ReadError:
                    # Обрыв TCP (например, сброс после отказа сервера). Что это значит
                    # для сеанса, скажет движок: усечение данных или уже принятый отказ.
                    raw = b""
                self._tls.receive_data(raw)
                await self._flush(timeout, wait=False)  # служебные ответы TLS
        except TLSError as exc:
            raise httpcore.ReadError(str(exc)) from exc

    async def write(self, buffer: bytes, timeout: typing.Optional[float] = None) -> None:
        if not buffer:
            return
        if self._broken:
            raise httpcore.WriteError(_BROKEN)
        view = memoryview(buffer)
        try:
            for offset in range(0, len(view), _WRITE_SIZE):
                self._tls.write(bytes(view[offset:offset + _WRITE_SIZE]))
                await self._flush(timeout)
                if self._broken:  # отправка оборвалась у другой задачи: эти данные не ушли
                    raise httpcore.WriteError(_BROKEN)
        except TLSError as exc:
            raise httpcore.WriteError(str(exc)) from exc

    async def aclose(self) -> None:
        try:
            if not self._broken:  # вежливое закрытие — по возможности
                self._tls.shutdown()
                with anyio.move_on_after(_CLOSE_TIMEOUT):
                    await self._flush(_CLOSE_TIMEOUT)
        except Exception:
            pass
        finally:
            self._tls.close()
            await self._inner.aclose()

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None) -> httpcore.AsyncNetworkStream:
        raise NotImplementedError("TLS внутри TLS не поддерживается")

    def get_extra_info(self, info: str) -> typing.Any:
        if info == "pygosttls":
            return self._tls
        if info == "ssl_object":
            return _SSLObject(self._tls)
        if info == "is_readable":
            return self._tls.readable or self._inner.get_extra_info("is_readable")
        return self._inner.get_extra_info(info)


class _AsyncPlainStream(httpcore.AsyncNetworkStream):
    """Поток TCP от штатного бэкенда; ``start_tls()`` передаёт его pygosttls."""

    def __init__(self, inner: httpcore.AsyncNetworkStream, config: TLSConfig):
        self._inner = inner
        self._config = config

    async def read(self, max_bytes: int, timeout: typing.Optional[float] = None) -> bytes:
        return await self._inner.read(max_bytes, timeout)

    async def write(self, buffer: bytes, timeout: typing.Optional[float] = None) -> None:
        await self._inner.write(buffer, timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    def get_extra_info(self, info: str) -> typing.Any:
        return self._inner.get_extra_info(info)

    async def start_tls(self, ssl_context, server_hostname=None, timeout=None) -> httpcore.AsyncNetworkStream:
        # ssl_context не используется: OpenSSL в соединении не участвует.
        if not server_hostname:
            raise httpcore.ConnectError("pygosttls: не задано имя сервера")

        inner = self._inner
        config = self._config
        tls: typing.Optional[TLSClient] = None

        def begin() -> TLSClient:
            client = TLSClient(server_hostname, config)
            try:
                client.start_handshake()
            except BaseException:
                client.close()
                raise
            return client

        # Рабочий поток не бросается при отмене задачи: anyio дожидается его
        # завершения, поэтому соединение не используется из двух потоков сразу.
        try:
            tls = await anyio.to_thread.run_sync(begin)
            await inner.write(tls.data_to_send(), timeout)
            while not tls.handshake_done:
                raw = await inner.read(_READ_SIZE, timeout)
                try:
                    await anyio.to_thread.run_sync(tls.receive_data, raw)
                except TLSError:
                    # Отказ: по возможности отправить серверу оповещение о причине.
                    with contextlib.suppress(Exception):
                        alert = tls.data_to_send()
                        if alert:
                            await inner.write(alert, timeout)
                    raise
                out = tls.data_to_send()
                if out:
                    await inner.write(out, timeout)
        except BaseException as exc:
            if tls is not None:
                tls.close()
            with anyio.CancelScope(shield=True):
                await inner.aclose()
            raise _handshake_error(exc) from exc

        return AsyncTLSStream(inner, tls)


class AsyncBackend(httpcore.AsyncNetworkBackend):
    """Асинхронный сетевой бэкенд httpcore: TCP — штатный, TLS — pygosttls."""

    def __init__(self, config: typing.Optional[TLSConfig] = None,
                 tcp_backend: typing.Optional[httpcore.AsyncNetworkBackend] = None):
        self._config = config or TLSConfig()
        # AnyIOBackend работает и под asyncio, и под trio.
        self._tcp = tcp_backend or httpcore.AnyIOBackend()

    async def connect_tcp(self, host, port, timeout=None, local_address=None,
                          socket_options=None) -> httpcore.AsyncNetworkStream:
        stream = await self._tcp.connect_tcp(host, port, timeout=timeout, local_address=local_address,
                                             socket_options=socket_options)
        return _AsyncPlainStream(stream, self._config)

    async def sleep(self, seconds: float) -> None:
        await self._tcp.sleep(seconds)


class _AsyncResponseStream(httpx.AsyncByteStream):
    def __init__(self, stream: typing.AsyncIterable[bytes]):
        self._stream = stream

    async def __aiter__(self) -> typing.AsyncIterator[bytes]:
        with _map_exceptions():
            async for part in self._stream:
                yield part

    async def aclose(self) -> None:
        if hasattr(self._stream, "aclose"):
            await self._stream.aclose()


class AsyncHTTPTransport(httpx.AsyncBaseTransport):
    """Транспорт ``httpx.AsyncClient`` с TLS через КриптоПро CSP.

    Параметры те же, что у :class:`pygosttls.HTTPTransport`: поля
    :class:`pygosttls.TLSConfig`, ``http2=True`` для HTTP/2 (нужен пакет ``h2``),
    ``tcp_backend`` — свой асинхронный бэкенд httpcore для открытия TCP.
    """

    def __init__(self, config: typing.Optional[TLSConfig] = None, *,
                 http1: bool = True,
                 http2: bool = False,
                 limits: typing.Optional[httpx.Limits] = None,
                 retries: int = 0,
                 local_address: typing.Optional[str] = None,
                 tcp_backend: typing.Optional[httpcore.AsyncNetworkBackend] = None,
                 **tls_options):
        self.config = _tls_config(config, tls_options, http2)
        self._pool = httpcore.AsyncConnectionPool(
            network_backend=AsyncBackend(self.config, tcp_backend),
            **_pool_options(limits, http1, http2, retries, local_address),
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        with _map_exceptions():
            resp = await self._pool.handle_async_request(_core_request(request))

        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_AsyncResponseStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()
