#!/usr/bin/env python3
"""Минимальный асинхронный пример: httpx.AsyncClient с ГОСТ TLS (КриптоПро CSP).

    python examples/async_minimal.py https://example.ru/                      # односторонний TLS
    python examples/async_minimal.py https://example.ru/ --cert <отпечаток>   # двусторонний TLS
    python examples/async_minimal.py https://a.example.ru/ https://b.example.ru/ --http2
    python examples/async_minimal.py https://example.ru/ --log debug          # подробный журнал

Запросы ко всем адресам выполняются одновременно.

Нужны: установленный КриптоПро CSP и пакет PyGOSTtls (pip install <wheel>, см. README.md;
для --http2 — с дополнением [http2]). Без установки пример берёт пакет из дерева проекта,
а библиотеку — из dist/<цель>/.
"""
import argparse
import asyncio
import sys
from pathlib import Path

import httpx

try:
    import pygosttls  # установленный пакет PyGOSTtls
except ImportError:   # не установлен: пакет из дерева проекта
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
    import pygosttls

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("urls", nargs="+", metavar="url")
parser.add_argument("--cert", help="клиентский сертификат в хранилище КриптоПро: отпечаток SHA-1 или часть имени")
parser.add_argument("--pin", help="ПИН/пароль контейнера закрытого ключа")
parser.add_argument("--http2", action="store_true", help="предлагать серверу HTTP/2")
parser.add_argument("--log", default="warn", help="off, error, warn, info, debug, trace")
args = parser.parse_args()

pygosttls.set_log_level(args.log)


async def fetch(client: httpx.AsyncClient, url: str) -> None:
    async with client.stream("GET", url) as response:
        tls = response.extensions["network_stream"].get_extra_info("pygosttls")
        body = await response.aread()
        print(f"{url}: {response.status_code} {response.http_version}, {tls.protocol}, {tls.cipher}, "
              f"клиентский сертификат отправлен: {'да' if tls.client_cert_sent else 'нет'}, {len(body)} байт")


async def main() -> None:
    # Односторонний TLS не требует параметров; для двустороннего задаётся клиентский сертификат.
    transport = pygosttls.AsyncHTTPTransport(client_cert=args.cert, client_cert_pin=args.pin, http2=args.http2)
    async with httpx.AsyncClient(transport=transport) as client:
        await asyncio.gather(*(fetch(client, url) for url in args.urls))


asyncio.run(main())
