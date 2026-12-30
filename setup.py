"""Сборка wheel PyGOSTtls. Описание пакета — в pyproject.toml.

Пакет на чистом Python, но несёт готовую разделяемую библиотеку
(python/pygosttls/lib/<цель>/), поэтому wheel получает метку платформы, а не
«any». Метку задаёт сборка цели через PYGOSTTLS_WHEEL_PLATFORM: для Linux она
определяется версией glibc и архитектурой сборочной базы (docker/build/linux.Dockerfile),
для macOS — минимальной версией системы и архитектурой библиотеки (macos/build.sh).
"""
import os
from pathlib import Path

from setuptools import Distribution, setup
from setuptools.command.bdist_wheel import bdist_wheel

LIB_DIR = Path(__file__).resolve().parent / "python" / "pygosttls" / "lib"


class PlatformDistribution(Distribution):
    def has_ext_modules(self):
        # Модулей расширения нет, но внутри — библиотека под конкретную платформу:
        # пакет ставится в platlib, и wheel не считается «чистым».
        return True


class PlatformWheel(bdist_wheel):
    def get_tag(self):
        targets = sorted(p.name for p in LIB_DIR.iterdir() if p.is_dir()) if LIB_DIR.is_dir() else []
        platform = os.environ.get("PYGOSTTLS_WHEEL_PLATFORM")
        if len(targets) != 1 or not platform:
            raise SystemExit(
                "PyGOSTtls: wheel собирается вместе с библиотекой сборкой своей цели: "
                "docker build -f docker/build/linux.Dockerfile --target wheel ... для Linux, "
                "sh macos/build.sh для macOS (см. README.md). "
                f"Найдено целей в {LIB_DIR}: {targets or 'нет'}; PYGOSTTLS_WHEEL_PLATFORM={platform!r}"
            )
        # Библиотека загружается через ctypes и не зависит от версии и ABI интерпретатора.
        return "py3", "none", platform


setup(distclass=PlatformDistribution, cmdclass={"bdist_wheel": PlatformWheel})
