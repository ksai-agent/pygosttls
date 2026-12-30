"""TLSClient — TLS без ввода-вывода: рукопожатие и шифрование через КриптоПро CSP.

Объект не открывает сокеты. Вызывающий код сам переносит байты:

    tls = TLSClient("example.ru")
    tls.start_handshake()
    sock.sendall(tls.data_to_send())
    while not tls.handshake_done:
        tls.receive_data(sock.recv(65536))
        sock.sendall(tls.data_to_send())

Одно соединение — один поток одновременно.
"""
from __future__ import annotations

import ctypes
from dataclasses import dataclass, field
from typing import Optional, Sequence, Union

from . import _native as n
from ._native import lib

# ---- Ошибки -------------------------------------------------------------------


class TLSError(Exception):
    """Ошибка TLS. ``kind`` — класс (PYGOSTTLS_E_*), ``code`` — код Windows/SSPI."""

    def __init__(self, message: str, kind: int = n.E_NONE, code: int = 0):
        super().__init__(message)
        self.kind = kind
        self.code = code


class TLSProviderError(TLSError):
    """Криптопровайдер (КриптоПро CSP) недоступен или отказал."""


class TLSHandshakeError(TLSError):
    """Рукопожатие отклонено."""


class TLSVerifyError(TLSHandshakeError):
    """Сертификат сервера не прошёл проверку."""


class TLSCertificateError(TLSHandshakeError):
    """Клиентский сертификат или его закрытый ключ не найден."""


class TLSIOError(TLSError):
    """Поток TLS оборван или повреждён."""


_ERROR_CLASSES = {
    n.E_ARGUMENT: ValueError,
    n.E_PROVIDER: TLSProviderError,
    n.E_HANDSHAKE: TLSHandshakeError,
    n.E_VERIFY: TLSVerifyError,
    n.E_CERT: TLSCertificateError,
    n.E_IO: TLSIOError,
    n.E_CLOSED: TLSIOError,
}

# ---- Настройка ----------------------------------------------------------------

TLS1_0, TLS1_1, TLS1_2, TLS1_3 = 0x0301, 0x0302, 0x0303, 0x0304

_VERSIONS = {"1.0": TLS1_0, "1.1": TLS1_1, "1.2": TLS1_2, "1.3": TLS1_3}


def _version(value: Union[None, int, str]) -> int:
    if value is None:
        return 0
    if isinstance(value, int):
        return value
    try:
        return _VERSIONS[str(value).upper().replace("TLSV", "").replace("TLS", "").strip()]
    except KeyError:
        raise ValueError(f"неизвестная версия TLS: {value!r}; ожидается одна из {sorted(_VERSIONS)}") from None


@dataclass
class TLSConfig:
    """Параметры TLS-соединения.

    Односторонний TLS: достаточно значений по умолчанию.
    Двусторонний TLS: задайте ``client_cert`` (сертификат из хранилища
    КриптоПро) либо ``client_pfx`` (PKCS#12).
    """

    #: Проверять сертификат сервера (цепочка, срок, назначение, имя).
    verify: bool = True
    #: Дополнительно проверять отзыв (CRL/OCSP).
    check_revocation: bool = False
    #: Не обращаться в сеть при построении цепочки.
    verify_offline: bool = False

    #: Клиентский сертификат в хранилище: отпечаток SHA-1 (hex), идентификатор
    #: ключа (hex), строка из имени субъекта либо сам сертификат (DER/PEM).
    client_cert: Union[None, str, bytes] = None
    #: Имя хранилища сертификатов; по умолчанию "MY".
    client_cert_store: Optional[str] = None
    #: ПИН/пароль контейнера закрытого ключа.
    client_cert_pin: Optional[str] = field(default=None, repr=False)

    #: Клиентский сертификат и ключ в PKCS#12 (содержимое файла).
    client_pfx: Optional[bytes] = field(default=None, repr=False)
    client_pfx_password: Optional[str] = field(default=None, repr=False)

    #: Границы версий: "1.0".."1.3" или 0x0301..0x0304. None — по умолчанию:
    #: от TLS 1.2 до старшей, которую умеет провайдер (TLS 1.3); сервер выбирает
    #: старшую общую. Старым серверам задают ``min_version="1.0"`` явно.
    min_version: Union[None, int, str] = None
    max_version: Union[None, int, str] = None
    #: Наборы шифров: идентификаторы (0xC100) или hex-строки ("C100").
    ciphers: Optional[Sequence[Union[int, str]]] = None
    #: Протоколы ALPN, например ["http/1.1"]. Транспорты с ``http2=True`` сами
    #: предлагают ["h2", "http/1.1"], если значение не задано.
    alpn: Optional[Sequence[str]] = None

    def __post_init__(self) -> None:
        if self.client_cert is not None and self.client_pfx is not None:
            raise ValueError("задайте либо client_cert, либо client_pfx")


# ---- Соединение ---------------------------------------------------------------


class TLSClient:
    """Клиентское TLS-соединение без ввода-вывода."""

    def __init__(self, server_name: str, config: Optional[TLSConfig] = None, **options):
        """``options`` — те же поля, что у :class:`TLSConfig` (если ``config`` не задан)."""
        if config is not None and options:
            raise ValueError("задайте либо config, либо именованные параметры")
        cfg = config if config is not None else TLSConfig(**options)

        self.server_name = server_name
        self.eof = False  #: сервер корректно закрыл сеанс (close_notify)
        self._started = False
        self._read_buffer = None

        self._c = lib.pygosttls_client_new()
        if not self._c:
            raise TLSProviderError(n.text(lib.pygosttls_new_error_text()), n.E_PROVIDER)

        try:
            self._configure(cfg)
        except BaseException:
            self.close()
            raise

    def _configure(self, cfg: TLSConfig) -> None:
        c = self._c
        self._check(lib.pygosttls_set_hostname(c, self.server_name.encode("idna")))

        flags = n.VERIFY_NONE
        if cfg.verify:
            flags = n.VERIFY_PEER
            if cfg.check_revocation:
                flags |= n.VERIFY_REVOCATION
            if cfg.verify_offline:
                flags |= n.VERIFY_OFFLINE
        self._check(lib.pygosttls_set_verify(c, flags))

        if cfg.min_version is not None or cfg.max_version is not None:
            self._check(lib.pygosttls_set_versions(c, _version(cfg.min_version), _version(cfg.max_version)))

        if cfg.ciphers:
            names = [f"{x:04X}" if isinstance(x, int) else str(x) for x in cfg.ciphers]
            self._check(lib.pygosttls_set_ciphers(c, ":".join(names).encode()))

        if cfg.alpn:
            if any(not name or "," in name for name in cfg.alpn):
                raise ValueError("имя протокола ALPN не может быть пустым или содержать запятую")
            self._check(lib.pygosttls_set_alpn(c, ",".join(cfg.alpn).encode()))

        if cfg.client_cert is not None:
            ident = cfg.client_cert.encode() if isinstance(cfg.client_cert, str) else bytes(cfg.client_cert)
            store = cfg.client_cert_store.encode() if cfg.client_cert_store else None
            pin = cfg.client_cert_pin.encode() if cfg.client_cert_pin else None
            self._check(lib.pygosttls_set_client_cert(c, ident, len(ident), store, pin))
        elif cfg.client_pfx is not None:
            pfx = bytes(cfg.client_pfx)
            password = cfg.client_pfx_password.encode() if cfg.client_pfx_password else None
            self._check(lib.pygosttls_set_client_cert_pfx(c, pfx, len(pfx), password))

    # -- ошибки --

    def _error(self) -> Exception:
        kind = lib.pygosttls_last_error_kind(self._c)
        code = lib.pygosttls_last_error_code(self._c)
        message = n.text(lib.pygosttls_last_error_text(self._c)) or "неизвестная ошибка pygosttls"
        cls = _ERROR_CLASSES.get(kind, TLSError)
        if cls is ValueError:
            return ValueError(message)
        return cls(message, kind, code)

    def _check(self, result: int) -> None:
        if result != n.OK:
            raise self._error()

    def _conn(self):
        if not self._c:
            raise TLSIOError("соединение закрыто", n.E_CLOSED)
        return self._c

    # -- сторона сети: зашифрованные байты --

    def start_handshake(self) -> None:
        """Начинает рукопожатие: после вызова ``data_to_send()`` вернёт ClientHello."""
        if not self._started:
            self._started = True
            self._advance()

    def receive_data(self, data: bytes) -> None:
        """Принимает байты из сети кусками любого размера. ``b""`` — сеть закрыла соединение.

        Во время рукопожатия продвигает его; ошибки рукопожатия возникают здесь.
        """
        c = self._conn()
        if data:
            self._check(lib.pygosttls_feed(c, bytes(data), len(data)))
        else:
            self._check(lib.pygosttls_feed_eof(c))
        if self._started and not self.handshake_done:
            self._advance()

    def data_to_send(self) -> bytes:
        """Возвращает и забирает байты, которые нужно отправить в сеть."""
        c = self._conn()
        size = lib.pygosttls_out_pending(c)
        if not size:
            return b""
        buf = ctypes.create_string_buffer(size)
        taken = lib.pygosttls_out_take(c, buf, size)
        return ctypes.string_at(buf, taken)

    def _advance(self) -> None:
        result = lib.pygosttls_handshake(self._conn())
        if result == n.ERROR:
            raise self._error()

    @property
    def handshake_done(self) -> bool:
        return bool(self._c) and bool(lib.pygosttls_handshake_done(self._c))

    # -- сторона приложения: открытые байты --

    def write(self, plaintext: bytes) -> None:
        """Шифрует данные; результат забирается через ``data_to_send()``."""
        c = self._conn()
        data = plaintext if isinstance(plaintext, bytes) else bytes(plaintext)
        offset = 0
        while offset < len(data):  # библиотека принимает всё сразу; цикл — на случай частичной записи
            chunk = data if offset == 0 else data[offset:]
            written = lib.pygosttls_write(c, chunk, len(chunk))
            if written <= 0:
                raise self._error()
            offset += written

    def read(self, max_bytes: int = 65536) -> bytes:
        """Возвращает расшифрованные данные.

        ``b""`` — данных пока нет (нужен ``receive_data``) либо сеанс закрыт;
        во втором случае ``eof`` равен True.
        """
        c = self._conn()
        if max_bytes <= 0:
            return b""
        buf = self._read_buffer
        if buf is None or len(buf) < max_bytes:  # буфер переиспользуется между вызовами
            buf = self._read_buffer = ctypes.create_string_buffer(max_bytes)
        got = lib.pygosttls_read(c, buf, max_bytes)
        if got > 0:
            return ctypes.string_at(buf, got)
        if got == n.WANT_READ:
            return b""
        if got == n.EOF:
            self.eof = True
            return b""
        raise self._error()

    def pending(self) -> int:
        """Сколько расшифрованных байт уже готово к ``read()``."""
        return lib.pygosttls_pending(self._c) if self._c else 0

    @property
    def readable(self) -> bool:
        """``read()`` уже сейчас вернёт данные, конец сеанса или ошибку.

        Для простаивающего соединения True означает, что отправлять по нему
        новый запрос нельзя: сервер закрыл сеанс либо прислал что-то без запроса.
        """
        return bool(self._c) and bool(lib.pygosttls_readable(self._c))

    @property
    def send_pending(self) -> int:
        """Сколько байт ждут отправки в сеть (их вернёт ``data_to_send()``)."""
        return lib.pygosttls_out_pending(self._c) if self._c else 0

    def shutdown(self) -> None:
        """Формирует close_notify; отправьте ``data_to_send()`` и закройте сокет."""
        if self._c:
            lib.pygosttls_shutdown(self._c)

    def close(self) -> None:
        """Освобождает соединение. Сеть не трогает."""
        c, self._c = getattr(self, "_c", None), None
        if c:
            lib.pygosttls_free(c)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def __enter__(self) -> "TLSClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # -- сведения о сеансе --

    @property
    def protocol(self) -> str:
        """Версия протокола, например ``"TLSv1.2"``."""
        return n.text(lib.pygosttls_get_protocol(self._conn()))

    @property
    def cipher(self) -> str:
        """Имя набора шифров."""
        return n.text(lib.pygosttls_get_cipher(self._conn()))

    @property
    def cipher_id(self) -> int:
        return lib.pygosttls_get_cipher_id(self._conn())

    @property
    def alpn_protocol(self) -> Optional[str]:
        return n.text(lib.pygosttls_get_alpn(self._conn())) or None

    @property
    def peer_certificates(self) -> list[bytes]:
        """Сертификаты сервера в DER; первый — сертификат самого сервера."""
        c = self._conn()
        certs = []
        for i in range(lib.pygosttls_get_peer_cert_count(c)):
            der = ctypes.POINTER(ctypes.c_uint8)()
            size = ctypes.c_size_t()
            self._check(lib.pygosttls_get_peer_cert(c, i, ctypes.byref(der), ctypes.byref(size)))
            certs.append(ctypes.string_at(der, size.value))
        return certs

    @property
    def peer_certificate(self) -> Optional[bytes]:
        """Сертификат сервера в DER."""
        certs = self.peer_certificates
        return certs[0] if certs else None

    @property
    def verify_status(self) -> int:
        """0 — сертификат сервера принят, иначе код CERT_E_… / TRUST_E_…"""
        return lib.pygosttls_get_verify_status(self._conn())

    @property
    def client_cert_sent(self) -> bool:
        """Сервер запросил клиентский сертификат, и он был отправлен."""
        return bool(lib.pygosttls_client_cert_sent(self._conn()))
