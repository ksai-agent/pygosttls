#!/usr/bin/env python3
"""Минимальный пример: HTTPS-запрос через httpx с ГОСТ TLS (КриптоПро CSP).

    python examples/minimal.py https://example.ru/                      # односторонний TLS
    python examples/minimal.py https://example.ru/ --cert <отпечаток>   # двусторонний TLS
    python examples/minimal.py https://example.ru/ --log debug          # подробный журнал

Нужны: установленный КриптоПро CSP и пакет PyGOSTtls (pip install <wheel>, см. README.md).
Без установки пример берёт пакет из дерева проекта, а библиотеку — из dist/<цель>/.
"""
import argparse
import sys
from pathlib import Path

import httpx

try:
    import pygosttls  # установленный пакет PyGOSTtls
except ImportError:   # не установлен: пакет из дерева проекта
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
    import pygosttls

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("url")
parser.add_argument("--cert", help="клиентский сертификат в хранилище КриптоПро: отпечаток SHA-1 или часть имени")
parser.add_argument("--pin", help="ПИН/пароль контейнера закрытого ключа")
parser.add_argument("--pfx", help="клиентский сертификат и ключ: файл PKCS#12")
parser.add_argument("--pfx-password", help="пароль файла PKCS#12")
parser.add_argument("--log", default="warn", help="off, error, warn, info, debug, trace")
args = parser.parse_args()

pygosttls.set_log_level(args.log)

# Односторонний TLS не требует параметров; для двустороннего задаётся клиентский сертификат.
transport = pygosttls.HTTPTransport(
    client_cert=args.cert,
    client_cert_pin=args.pin,
    client_pfx=Path(args.pfx).read_bytes() if args.pfx else None,
    client_pfx_password=args.pfx_password,
)

with httpx.Client(transport=transport) as client:
    with client.stream("GET", args.url) as response:
        tls = response.extensions["network_stream"].get_extra_info("pygosttls")
        print(f"{response.status_code} {response.http_version}")
        print(f"TLS: {tls.protocol}, {tls.cipher}")
        print(f"сертификат сервера: {len(tls.peer_certificate)} байт DER, проверен")
        print(f"клиентский сертификат отправлен: {'да' if tls.client_cert_sent else 'нет'}")
        print(response.read().decode(errors="replace")[:500])
