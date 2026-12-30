"""Привязка ctypes к libpygosttls. Выводится из include/pygosttls.h (канон ABI).

Соответствие заголовку проверяет tests/test_abi.py: каждая функция PYGOSTTLS_API
должна быть описана в FUNCTIONS, а значения констант — совпадать.
"""
from __future__ import annotations

import ctypes
from ctypes import POINTER, c_char_p, c_int, c_long, c_size_t, c_uint8, c_uint32, c_void_p

from . import _loader

ABI_VERSION = 1

# Коды результата
OK = 0
ERROR = -1
WANT_READ = -2
EOF = -3

# Классы ошибок
E_NONE, E_ARGUMENT, E_PROVIDER, E_HANDSHAKE, E_VERIFY, E_CERT, E_IO, E_CLOSED = range(8)

# Уровни журнала
LOG_OFF, LOG_ERROR, LOG_WARN, LOG_INFO, LOG_DEBUG, LOG_TRACE = range(6)

# Флаги проверки сертификата сервера
VERIFY_NONE = 0
VERIFY_PEER = 1
VERIFY_REVOCATION = 2
VERIFY_OFFLINE = 4

LOG_FN = ctypes.CFUNCTYPE(None, c_int, c_char_p, c_void_p)

_conn = c_void_p

# имя: (тип результата, типы аргументов)
FUNCTIONS = {
    "pygosttls_log_set_level": (None, [c_int]),
    "pygosttls_log_get_level": (c_int, []),
    "pygosttls_log_set_sink": (None, [LOG_FN, c_void_p]),
    "pygosttls_abi_version": (c_int, []),
    "pygosttls_version": (c_char_p, []),
    "pygosttls_build_info": (c_char_p, []),
    "pygosttls_provider_check": (c_int, [ctypes.c_char_p, c_size_t]),
    "pygosttls_client_new": (_conn, []),
    "pygosttls_free": (None, [_conn]),
    "pygosttls_set_hostname": (c_int, [_conn, c_char_p]),
    "pygosttls_set_verify": (c_int, [_conn, c_int]),
    "pygosttls_set_versions": (c_int, [_conn, c_int, c_int]),
    "pygosttls_set_ciphers": (c_int, [_conn, c_char_p]),
    "pygosttls_set_alpn": (c_int, [_conn, c_char_p]),
    "pygosttls_set_client_cert": (c_int, [_conn, c_char_p, c_size_t, c_char_p, c_char_p]),
    "pygosttls_set_client_cert_pfx": (c_int, [_conn, c_char_p, c_size_t, c_char_p]),
    "pygosttls_handshake": (c_int, [_conn]),
    "pygosttls_feed": (c_int, [_conn, c_char_p, c_size_t]),
    "pygosttls_feed_eof": (c_int, [_conn]),
    "pygosttls_out_pending": (c_size_t, [_conn]),
    "pygosttls_out_take": (c_size_t, [_conn, c_void_p, c_size_t]),
    "pygosttls_write": (c_long, [_conn, c_char_p, c_size_t]),
    "pygosttls_read": (c_long, [_conn, c_void_p, c_size_t]),
    "pygosttls_pending": (c_size_t, [_conn]),
    "pygosttls_readable": (c_int, [_conn]),
    "pygosttls_shutdown": (c_int, [_conn]),
    "pygosttls_handshake_done": (c_int, [_conn]),
    "pygosttls_get_protocol": (c_char_p, [_conn]),
    "pygosttls_get_cipher": (c_char_p, [_conn]),
    "pygosttls_get_cipher_id": (c_uint32, [_conn]),
    "pygosttls_get_alpn": (c_char_p, [_conn]),
    "pygosttls_get_peer_cert_count": (c_size_t, [_conn]),
    "pygosttls_get_peer_cert": (c_int, [_conn, c_size_t, POINTER(POINTER(c_uint8)), POINTER(c_size_t)]),
    "pygosttls_get_verify_status": (c_uint32, [_conn]),
    "pygosttls_client_cert_sent": (c_int, [_conn]),
    "pygosttls_last_error_kind": (c_int, [_conn]),
    "pygosttls_last_error_code": (c_uint32, [_conn]),
    "pygosttls_last_error_text": (c_char_p, [_conn]),
    "pygosttls_new_error_text": (c_char_p, []),
}


def _bind() -> ctypes.CDLL:
    lib = _loader.load()
    for name, (restype, argtypes) in FUNCTIONS.items():
        try:
            fn = getattr(lib, name)
        except AttributeError as exc:
            raise _loader.LibraryNotFound(f"в {lib._name} нет функции {name}: библиотека устарела?") from exc
        fn.restype = restype
        fn.argtypes = argtypes

    abi = lib.pygosttls_abi_version()
    if abi != ABI_VERSION:
        raise _loader.LibraryNotFound(
            f"{lib._name}: версия ABI {abi}, привязка Python рассчитана на {ABI_VERSION}"
        )
    return lib


lib = _bind()


def text(value: bytes | None) -> str:
    return value.decode("utf-8", "replace") if value else ""
