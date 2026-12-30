"""Проверка сборки без КриптоПро CSP: пакет установлен из wheel, библиотека загружается.

Запускается сценарием tests/smoke.sh после установки wheel. Проверяет то, для
чего не нужны криптопровайдер и серверы: откуда взяты пакет и библиотека,
версию, цель, привязку к ABI и то, что без КриптоПро CSP библиотека сообщает об
ошибке провайдера, а не падает. Рукопожатие TLS здесь не выполняется: полный
набор — tests/run.sh на стенде с КриптоПро CSP.
"""
import sys
import sysconfig
import unittest
from importlib import metadata
from pathlib import Path

import pygosttls
from pygosttls import _loader

ROOT = Path(__file__).resolve().parents[1]

# Тесты из test_abi.py, которым не нужны криптопровайдер и перечень проверенных целей.
ABI_TESTS = [
    "test_abi.AbiTest.test_every_exported_function_is_bound",
    "test_abi.AbiTest.test_constants_match_header",
    "test_abi.AbiTest.test_library_reports_itself",
]


def check(condition: bool, message: str) -> None:
    if not condition:
        sys.exit(f"ОШИБКА: {message}")


site = Path(sysconfig.get_path("platlib")).resolve()
package = Path(pygosttls.__file__).resolve().parent
library = next((p for p in _loader.candidates() if p.is_file()), None)
check(site in package.parents and ROOT not in package.parents, f"пакет не из site-packages: {package}")
check(library is not None and package in library.parents, f"библиотека не из пакета: {library}")

dist = metadata.distribution("pygosttls")
version = (ROOT / "VERSION").read_text().strip()
check(dist.metadata["Name"] == "PyGOSTtls", f"имя дистрибутива: {dist.metadata['Name']}")
check(dist.version == pygosttls.version() == version,
      f"версии расходятся: пакет {dist.version}, библиотека {pygosttls.version()}, VERSION {version}")
check(pygosttls.target() in pygosttls.build_info(), f"цель {pygosttls.target()} не та: {pygosttls.build_info()}")

print(f"установлен {dist.metadata['Name']} {dist.version}: {package}")
print(f"библиотека: {library}")
print(f"сборка: {pygosttls.build_info()}; python {sys.version.split()[0]}")
for line in dist.read_text("WHEEL").splitlines():
    if line.startswith("Tag:"):
        print(line)

result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromNames(ABI_TESTS))
check(result.wasSuccessful() and result.testsRun == len(ABI_TESTS), "тесты привязки к ABI не пройдены")

# Транспорты импортируются с зависимостями, которые pip поставил по объявлениям wheel.
check(pygosttls.HTTPTransport is not None and pygosttls.AsyncHTTPTransport is not None, "транспорты не импортируются")

# Без КриптоПро CSP ожидается ошибка провайдера. Если провайдер есть, печатаются сведения о нём.
try:
    print(f"провайдер: {pygosttls.provider_info()}")
except pygosttls.TLSProviderError as exc:
    print(f"провайдер: не найден (для этой проверки ожидаемо): {exc}")

print("== ЗАГРУЗКА ПРОВЕРЕНА")
