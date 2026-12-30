"""Поиск и загрузка libpygosttls для текущей платформы.

Имя цели — ``<ос>-<архитектура>`` — совпадает с cmake/targets.cmake и
каталогами dist/<цель>/. Новая платформа добавляется строкой в таблицах ниже.
"""
from __future__ import annotations

import ctypes
import os
import platform
import sys
from pathlib import Path

# sys.platform -> (имя ОС, имя файла библиотеки)
_OS = {
    "linux": ("linux", "libpygosttls.so"),
    "darwin": ("macos", "libpygosttls.dylib"),
    "win32": ("windows", "pygosttls.dll"),
}

# platform.machine() -> имя архитектуры
_ARCH = {
    "x86_64": "amd64", "amd64": "amd64",
    "aarch64": "arm64", "arm64": "arm64",
    "i386": "x86", "i686": "x86", "x86": "x86",
    "armv7l": "arm",
    "riscv64": "riscv64", "e2k": "e2k", "ppc64le": "ppc64le", "mips64": "mips64",
}

ENV_LIBRARY = "PYGOSTTLS_LIBRARY"


class LibraryNotFound(ImportError):
    """Библиотека libpygosttls для этой платформы не найдена или не загружается."""


def target() -> str:
    """Имя цели текущей платформы, например ``linux-amd64``."""
    os_key = "linux" if sys.platform.startswith("linux") else sys.platform
    machine = platform.machine().lower()
    if os_key not in _OS or machine not in _ARCH:
        raise LibraryNotFound(
            f"платформа {sys.platform}/{platform.machine()} не поддержана pygosttls "
            f"(см. python/pygosttls/_loader.py и cmake/targets.cmake)"
        )
    return f"{_OS[os_key][0]}-{_ARCH[machine]}"


def library_name() -> str:
    os_key = "linux" if sys.platform.startswith("linux") else sys.platform
    return _OS[os_key][1]


def candidates() -> list[Path]:
    """Где ищется библиотека, по порядку."""
    tgt, name = target(), library_name()
    here = Path(__file__).resolve().parent
    paths = []
    if os.environ.get(ENV_LIBRARY):                    # 1. явный путь
        paths.append(Path(os.environ[ENV_LIBRARY]))
    paths.append(here / "lib" / tgt / name)            # 2. внутри установленного пакета
    paths.append(here.parents[1] / "dist" / tgt / name)  # 3. дерево проекта: dist/<цель>/
    return paths


def load() -> ctypes.CDLL:
    tried = candidates()
    explicit = os.environ.get(ENV_LIBRARY)
    for path in tried:
        if path.is_file():
            try:
                # CDLL отпускает GIL на время вызова: соединения в разных потоках не мешают друг другу.
                return ctypes.CDLL(str(path))
            except OSError as exc:
                raise LibraryNotFound(f"не удалось загрузить {path}: {exc}") from exc
        if explicit and path == Path(explicit):
            raise LibraryNotFound(f"{ENV_LIBRARY}={explicit}: файл не найден")
    raise LibraryNotFound(
        f"libpygosttls для {target()} не найдена. Соберите её (см. README.md) или укажите путь "
        f"в переменной {ENV_LIBRARY}. Искали: " + ", ".join(str(p) for p in tried)
    )
