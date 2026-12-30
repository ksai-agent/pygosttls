"""Поток TLS под одновременным чтением и записью: блокировки TLSStream и AsyncTLSStream.

Здесь нет HTTP/2 и пула соединений httpcore: потоки и задачи работают с потоком
TLS напрямую, запросы HTTP/1.1 уходят подряд, не дожидаясь ответов.
"""
import threading
import time
import unittest

import anyio
import httpcore

import pygosttls
from common import PORT_ONEWAY, PORT_TLS13, GatedBackend
from test_async import AsyncCase

PORTS = (PORT_ONEWAY, PORT_TLS13)


def echo_request(body: bytes) -> bytes:
    return b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % len(body) + body


def split_response(buf: bytearray):
    """Вырезает из буфера один ответ HTTP/1.1; None, если он ещё не пришёл целиком."""
    end = buf.find(b"\r\n\r\n")
    if end < 0:
        return None
    head = bytes(buf[:end]).lower()
    assert head.startswith(b"http/1.1 200"), head
    length = int(head.split(b"content-length:")[1].split(b"\r\n")[0])
    if len(buf) < end + 4 + length:
        return None
    body = bytes(buf[end + 4:end + 4 + length])
    del buf[:end + 4 + length]
    return body


class Responses:
    """Читает из потока TLS ответы по одному."""

    def __init__(self, stream, timeout: float = 30):
        self._stream, self._timeout, self._buf = stream, timeout, bytearray()

    def next(self) -> bytes:
        while (body := split_response(self._buf)) is None:
            data = self._stream.read(65536, self._timeout)
            assert data, "сервер закрыл соединение"
            self._buf.extend(data)
        return body


class AsyncResponses:
    def __init__(self, stream, timeout: float = 30):
        self._stream, self._timeout, self._buf = stream, timeout, bytearray()

    async def next(self) -> bytes:
        while (body := split_response(self._buf)) is None:
            data = await self._stream.read(65536, self._timeout)
            assert data, "сервер закрыл соединение"
            self._buf.extend(data)
        return body


def bodies(writers: int, requests: int, size: int):
    """Тела запросов писателя n: по ним ответ однозначно узнаётся."""
    return {n: [bytes([65 + n]) * (size + 1000 * n + i) for i in range(requests)] for n in range(writers)}


class BlockedWriterTest(unittest.TestCase):
    """Чтение не ждёт поток, занятый записью, а подготовленные данные не теряются."""

    def scenario(self, port):
        backend = GatedBackend(httpcore.SyncBackend())
        plain = pygosttls.Backend(tcp_backend=backend).connect_tcp("localhost", port, timeout=10)
        stream = plain.start_tls(None, server_hostname="localhost", timeout=10)
        gate, responses = backend.stream, Responses(stream, 10)
        request = echo_request(b"AB" * 3000)
        first, failures = [], []

        def read_first():
            try:
                first.append(responses.next())
            except BaseException as exc:  # noqa: BLE001
                failures.append(exc)

        try:
            stream.write(b"GET /slow/700 HTTP/1.1\r\nHost: localhost\r\n\r\n", 10)  # ответ придёт позже
            gate.close_gate()
            writer = threading.Thread(target=stream.write, args=(request[:2000], 60))
            writer.start()
            self.assertTrue(gate.waiting.wait(10))  # писатель стоит в записи в сеть

            # Данные в движке, которые сейчас некому отправить: так выглядят служебные
            # ответы TLS, возникшие при чтении. Отправить их должен писатель, когда
            # освободится. Здесь это вторая часть запроса: пока она не уйдёт, сервер молчит.
            with stream._engine:
                stream._tls.write(request[2000:])

            reader = threading.Thread(target=read_first)
            reader.start()
            reader.join(15)
            stuck = reader.is_alive()
            gate.open_gate()
            writer.join(60)
            reader.join(60)

            self.assertFalse(stuck, "чтение ждёт поток, занятый записью")
            self.assertEqual(failures, [])
            self.assertEqual(first, [b"slow"])
            self.assertEqual(responses.next(), b"AB" * 3000)  # вторую часть отправил писатель после своей записи
        finally:
            gate.open_gate()
            stream.close()

    def test_reader_does_not_wait_for_blocked_writer(self):
        for port in PORTS:
            with self.subTest(port=port):
                self.scenario(port)

    def test_failed_write_stops_other_writers(self):
        # Запись TLS ушла в сеть частично: дописывать за ней нельзя никому, включая
        # поток, который в это время ждал очереди на отправку.
        backend = GatedBackend(httpcore.SyncBackend())
        plain = pygosttls.Backend(tcp_backend=backend).connect_tcp("localhost", PORT_ONEWAY, timeout=10)
        stream = plain.start_tls(None, server_hostname="localhost", timeout=10)
        gate, outcome = backend.stream, {}

        def write(name):
            try:
                stream.write(echo_request(name.encode() * 3000), 60)
                outcome[name] = None
            except BaseException as exc:  # noqa: BLE001
                outcome[name] = exc

        try:
            gate.close_gate()
            first = threading.Thread(target=write, args=("A",))
            first.start()
            self.assertTrue(gate.waiting.wait(10))      # A стоит в записи в сеть
            second = threading.Thread(target=write, args=("B",))
            second.start()
            deadline = time.monotonic() + 10
            while not stream._tls.send_pending:         # B зашифровал данные и ждёт очереди
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            gate.fail = httpcore.WriteError("сбой сети")
            gate.open_gate()
            first.join(30)
            second.join(30)
        finally:
            gate.open_gate()
            stream.close()
        self.assertIs(outcome["A"], gate.fail)
        self.assertIsInstance(outcome["B"], httpcore.WriteError)
        self.assertIn("прервана", str(outcome["B"]))
        self.assertEqual(gate.failed_writes, 1)         # после сбоя в сеть не писал никто
        with self.assertRaises(httpcore.WriteError):
            stream.write(b"x", 5)


class PipelineTest(unittest.TestCase):
    """Потоки пишут запросы в одно соединение TLS, ещё один читает ответы — с опозданием.

    К началу чтения сервер перестаёт читать (ему некуда отдавать ответы), один из
    писателей стоит в записи в сокет, остальные ждут очереди. Каждый ответ должен
    прийти целым: записи TLS уходят в сеть в том порядке, в каком созданы.
    """

    WRITERS, REQUESTS, SIZE = 8, 8, 100_000

    def scenario(self, port):
        plain = pygosttls.Backend().connect_tcp("localhost", port, timeout=10)
        stream = plain.start_tls(None, server_hostname="localhost", timeout=10)
        plan = bodies(self.WRITERS, self.REQUESTS, self.SIZE)
        errors, received = [], []

        def writer(n):
            try:
                for body in plan[n]:
                    stream.write(echo_request(body), 60)  # один вызов — один запрос целиком
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        def reader():
            try:
                time.sleep(1.0)
                responses = Responses(stream, 60)
                for _ in range(self.WRITERS * self.REQUESTS):
                    received.append(responses.next())
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=(n,)) for n in plan] + [threading.Thread(target=reader)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(180)
        alive = [t for t in threads if t.is_alive()]
        stream.close()
        self.assertEqual(errors, [])
        self.assertEqual(alive, [])
        self.assertEqual(sorted(received), sorted(body for group in plan.values() for body in group))
        # Запросы одного писателя сервер получил в порядке отправки.
        for n, group in plan.items():
            self.assertEqual([body for body in received if body[0] == 65 + n], group)

    def test_concurrent_writers_and_late_reader(self):
        for port in PORTS:
            with self.subTest(port=port):
                self.scenario(port)


class AsyncBlockedWriterTest(AsyncCase):
    def test_reader_does_not_wait_for_blocked_writer(self):
        async def scenario(port):
            backend = GatedBackend(httpcore.AnyIOBackend())
            plain = await pygosttls.AsyncBackend(tcp_backend=backend).connect_tcp("localhost", port, timeout=10)
            stream = await plain.start_tls(None, server_hostname="localhost", timeout=10)
            gate, responses = backend.stream, AsyncResponses(stream, 10)
            request = echo_request(b"AB" * 3000)
            first = None
            try:
                await stream.write(b"GET /slow/700 HTTP/1.1\r\nHost: localhost\r\n\r\n", 10)
                gate.close_gate()
                async with anyio.create_task_group() as group:
                    group.start_soon(stream.write, request[:2000], 60)
                    with anyio.fail_after(10):
                        await gate.waiting.wait()  # писатель стоит в записи в сеть

                    # См. BlockedWriterTest: данные в движке, которые сейчас некому отправить.
                    stream._tls.write(request[2000:])

                    with anyio.move_on_after(15) as scope:
                        first = await responses.next()
                    stuck = scope.cancelled_caught
                    gate.open_gate()

                self.assertFalse(stuck, "чтение ждёт задачу, занятую записью")
                self.assertEqual(first, b"slow")
                self.assertEqual(await responses.next(), b"AB" * 3000)
            finally:
                gate.open_gate()
                await stream.aclose()

        for port in PORTS:
            self.run_async(scenario, port)

    def test_failed_write_stops_other_writers(self):
        async def scenario():
            backend = GatedBackend(httpcore.AnyIOBackend())
            plain = await pygosttls.AsyncBackend(tcp_backend=backend).connect_tcp("localhost", PORT_ONEWAY, timeout=10)
            stream = await plain.start_tls(None, server_hostname="localhost", timeout=10)
            gate, outcome = backend.stream, {}

            async def write(name):
                try:
                    await stream.write(echo_request(name.encode() * 3000), 60)
                    outcome[name] = None
                except Exception as exc:
                    outcome[name] = exc

            try:
                gate.close_gate()
                with anyio.fail_after(30):
                    async with anyio.create_task_group() as group:
                        group.start_soon(write, "A")
                        await gate.waiting.wait()               # A стоит в записи в сеть
                        group.start_soon(write, "B")
                        while not stream._tls.send_pending:     # B зашифровал данные и ждёт очереди
                            await anyio.sleep(0.01)
                        gate.fail = httpcore.WriteError("сбой сети")
                        gate.open_gate()
            finally:
                gate.open_gate()
                await stream.aclose()
            self.assertIs(outcome["A"], gate.fail)
            self.assertIsInstance(outcome["B"], httpcore.WriteError)
            self.assertIn("прервана", str(outcome["B"]))
            self.assertEqual(gate.failed_writes, 1)             # после сбоя в сеть не писал никто
            with self.assertRaises(httpcore.WriteError):
                await stream.write(b"x", 5)

        self.run_async(scenario)


class AsyncPipelineTest(AsyncCase):
    """То же, что PipelineTest, для задач и асинхронного потока TLS."""

    WRITERS, REQUESTS, SIZE = 8, 8, 100_000

    def test_concurrent_writers_and_late_reader(self):
        async def scenario(port):
            plain = await pygosttls.AsyncBackend().connect_tcp("localhost", port, timeout=10)
            stream = await plain.start_tls(None, server_hostname="localhost", timeout=10)
            plan = bodies(self.WRITERS, self.REQUESTS, self.SIZE)
            received = []

            async def writer(n):
                for body in plan[n]:
                    await stream.write(echo_request(body), 60)

            async def reader():
                await anyio.sleep(1.0)
                responses = AsyncResponses(stream, 60)
                for _ in range(self.WRITERS * self.REQUESTS):
                    received.append(await responses.next())

            try:
                with anyio.fail_after(180):
                    async with anyio.create_task_group() as group:
                        for n in plan:
                            group.start_soon(writer, n)
                        group.start_soon(reader)
            finally:
                await stream.aclose()
            self.assertEqual(sorted(received), sorted(body for group in plan.values() for body in group))
            for n, group in plan.items():
                self.assertEqual([body for body in received if body[0] == 65 + n], group)

        for port in PORTS:
            self.run_async(scenario, port)


if __name__ == "__main__":
    unittest.main()
