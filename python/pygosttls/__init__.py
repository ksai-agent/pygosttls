"""pygosttls — TLS (включая ГОСТ) для Python через msspi и КриптоПро CSP.

Библиотека libpygosttls выполняет рукопожатие TLS, шифрование и расшифрование,
но не открывает сокеты. Модуль даёт два уровня:

* :class:`TLSClient` — движок без ввода-вывода (байты на входе, байты на выходе);
* :class:`HTTPTransport` и :class:`AsyncHTTPTransport` — транспорты для
  ``httpx.Client`` и ``httpx.AsyncClient`` (нужны пакеты httpx и httpcore).

Журнал: :func:`set_log_level` или переменная окружения ``PYGOSTTLS_LOG_LEVEL``
(off, error, warn, info, debug, trace).
"""
from __future__ import annotations

import ctypes
import logging
from typing import Optional, Union

from . import _native
from ._loader import LibraryNotFound, target
from ._native import lib
from .client import (
    TLS1_0, TLS1_1, TLS1_2, TLS1_3,
    TLSCertificateError, TLSClient, TLSConfig, TLSError, TLSHandshakeError,
    TLSIOError, TLSProviderError, TLSVerifyError,
)

__all__ = [
    "TLSClient", "TLSConfig", "HTTPTransport", "AsyncHTTPTransport",
    "TLSError", "TLSProviderError", "TLSHandshakeError", "TLSVerifyError",
    "TLSCertificateError", "TLSIOError", "LibraryNotFound",
    "TLS1_0", "TLS1_1", "TLS1_2", "TLS1_3",
    "set_log_level", "get_log_level", "log_to_logging", "log_to_stderr",
    "version", "build_info", "provider_info", "target",
]

_LEVELS = {
    "off": _native.LOG_OFF, "error": _native.LOG_ERROR, "warn": _native.LOG_WARN,
    "warning": _native.LOG_WARN, "info": _native.LOG_INFO, "debug": _native.LOG_DEBUG,
    "trace": _native.LOG_TRACE,
}
_LEVEL_NAMES = ["off", "error", "warn", "info", "debug", "trace"]


def set_log_level(level: Union[str, int]) -> None:
    """Уровень журнала библиотеки: off, error, warn, info, debug, trace (или 0..5)."""
    if isinstance(level, str):
        try:
            level = _LEVELS[level.lower()]
        except KeyError:
            raise ValueError(f"неизвестный уровень журнала {level!r}; ожидается один из {_LEVEL_NAMES}") from None
    lib.pygosttls_log_set_level(int(level))


def get_log_level() -> str:
    return _LEVEL_NAMES[lib.pygosttls_log_get_level()]


_sink = None  # ссылка удерживает обратный вызов, пока библиотека им пользуется

_PY_LEVELS = {
    _native.LOG_ERROR: logging.ERROR, _native.LOG_WARN: logging.WARNING,
    _native.LOG_INFO: logging.INFO, _native.LOG_DEBUG: logging.DEBUG,
    _native.LOG_TRACE: 5,  # ниже DEBUG
}


def log_to_logging(logger: Optional[logging.Logger] = None) -> logging.Logger:
    """Направляет журнал библиотеки в модуль ``logging`` (по умолчанию логгер "pygosttls").

    Какие сообщения библиотека вообще формирует, по-прежнему задаёт :func:`set_log_level`.
    """
    global _sink
    target_logger = logger or logging.getLogger("pygosttls")

    def emit(level, message, _arg):
        try:
            target_logger.log(_PY_LEVELS.get(level, logging.INFO), "%s", message.decode("utf-8", "replace"))
        except Exception:  # исключение не должно уходить в код на C
            pass

    sink = _native.LOG_FN(emit)
    lib.pygosttls_log_set_sink(sink, None)
    _sink = sink
    return target_logger


def log_to_stderr() -> None:
    """Возвращает вывод журнала в stderr (поведение по умолчанию)."""
    global _sink
    lib.pygosttls_log_set_sink(ctypes.cast(None, _native.LOG_FN), None)
    _sink = None


def version() -> str:
    return _native.text(lib.pygosttls_version())


def build_info() -> str:
    """Версия библиотеки, msspi и целевая платформа."""
    return _native.text(lib.pygosttls_build_info())


def provider_info() -> str:
    """Проверяет криптопровайдер и возвращает сведения о нём.

    :raises TLSProviderError: КриптоПро CSP не найден или не поддерживает TLS.
    """
    buf = ctypes.create_string_buffer(1024)
    result = lib.pygosttls_provider_check(buf, len(buf))
    message = buf.value.decode("utf-8", "replace")
    if result != _native.OK:
        raise TLSProviderError(message, _native.E_PROVIDER)
    return message


_LAZY = {
    # httpx нужен только транспортам: сам движок от него не зависит.
    "HTTPTransport": "transport", "Backend": "transport", "TLSStream": "transport",
    "find_tls_error": "transport",
    "AsyncHTTPTransport": "async_transport", "AsyncBackend": "async_transport",
    "AsyncTLSStream": "async_transport",
}


def __getattr__(name: str):
    if name in _LAZY:
        import importlib
        return getattr(importlib.import_module(f".{_LAZY[name]}", __name__), name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
