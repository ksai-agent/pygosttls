"""Опыт: потоки делят одно соединение HTTP/2 синхронного клиента httpx.

Не тест, а инструмент: показывает, на чьей стороне сбой — в httpcore или в TLS.
Запускается на поднятом стенде (см. README, «Потоки и HTTP/2»):

    sh tests/run.sh --exec python tests/h2_threads.py pygosttls 8451 40 --switch 0.00001
    sh tests/run.sh --exec python tests/h2_threads.py pygosttls 8451 40 --switch 0.00001 --lock

    h2_threads.py <pygosttls|stock> <порт> <повторов> [--lock] [--switch сек] [--threads N] [--iters N]

pygosttls — транспорт pygosttls; stock — обычный httpx.HTTPTransport на модуле ssl Python
без pygosttls. Для stock нужен OpenSSL с ГОСТ и порт TLS 1.3:
    LD_LIBRARY_PATH=/opt/gost-openssl/lib OPENSSL_CONF=tests/openssl-gost13.cnf
--lock   — состояние h2 в httpcore под блокировкой (common.SerializedH2), как в тесте
           test_threads_share_one_connection; без параметра — httpcore как есть.
--switch — интервал переключения потоков интерпретатора: чем меньше, тем чаще гонки.

Нагрузка та же, что в тесте. Для каждого повтора сверяется буфер отправки h2: кадры,
потерянные или отправленные дважды, испорчены до TLS. Сбой при целых кадрах («сбоев
без потери/дубля кадров») — повод искать причину ниже, в том числе в pygosttls.
"""
import argparse
import json
import ssl
import sys
import threading
import time

import httpx

from common import PKI, SerializedH2, url

parser = argparse.ArgumentParser()
parser.add_argument("mode", choices=["pygosttls", "stock"])
parser.add_argument("port", type=int)
parser.add_argument("runs", type=int)
parser.add_argument("--lock", action="store_true")
parser.add_argument("--switch", type=float)
parser.add_argument("--threads", type=int, default=8)
parser.add_argument("--iters", type=int, default=5)
parser.add_argument("--timeout", type=float, default=10)
args = parser.parse_args()
if args.switch:
    sys.setswitchinterval(args.switch)


def transport() -> httpx.BaseTransport:
    if args.mode == "pygosttls":
        import pygosttls

        return pygosttls.HTTPTransport(http2=True)
    return httpx.HTTPTransport(http2=True, verify=ssl.create_default_context(cafile=str(PKI / "ca.crt")))


failed = faulty = unexplained = 0
kinds: dict = {}
started = time.monotonic()
for run in range(1, args.runs + 1):
    errors, connections = [], set()
    start = threading.Lock()
    with SerializedH2(serialize=args.lock) as h2_state, httpx.Client(transport=transport(), timeout=args.timeout) as c:
        first = c.get(url(args.port))
        assert first.http_version == "HTTP/2", first.http_version
        connections.add(first.json()["server_connection"])

        def request(method, path, **options):
            with start:
                response = c.send(c.build_request(method, url(args.port, path), **options), stream=True)
            try:
                return response.read()
            finally:
                response.close()

        def work(n):
            try:
                for i in range(args.iters):
                    size = 20000 * (n + 1) + i
                    assert len(request("GET", f"/bytes/{size}")) == size
                    body = bytes([n % 256]) * (3000 + i)
                    assert request("POST", "/echo", content=body) == body
                    connections.add(json.loads(request("GET", "/info"))["server_connection"])
            except BaseException as exc:  # noqa: BLE001
                errors.append(f"{type(exc).__name__}: {str(exc)[:50]}")

        threads = [threading.Thread(target=work, args=(n,)) for n in range(args.threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    faults = h2_state.frame_faults()
    bad = bool(errors) or len(connections) != 1
    failed += bad
    faulty += bool(faults)
    unexplained += bad and not faults
    for error in errors:
        kinds[error.split(":")[0]] = kinds.get(error.split(":")[0], 0) + 1
    if bad or faults:
        print(f"  повтор {run}: ошибок {len(errors)} {sorted(set(errors))[:3]}; кадры HTTP/2: {faults or 'целы'}; "
              f"соединений {len(connections)}", flush=True)
print(f"ИТОГ {args.mode}, порт {args.port}, потоков {args.threads}×{args.iters}"
      f"{', состояние h2 под блокировкой' if args.lock else ''}{f', переключение {args.switch}' if args.switch else ''}: "
      f"сбоев {failed} из {args.runs}; повторов с потерей/дублем кадров {faulty}; "
      f"сбоев без потери/дубля кадров {unexplained}; ошибки {kinds}; {time.monotonic() - started:.0f} с", flush=True)
