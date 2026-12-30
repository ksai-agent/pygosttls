"""Привязка Python не расходится с каноном ABI — include/pygosttls.h."""
import re
import unittest

import pygosttls
from pygosttls import _native
from common import ROOT

HEADER = (ROOT / "include" / "pygosttls.h").read_text(encoding="utf-8")


class AbiTest(unittest.TestCase):
    def test_every_exported_function_is_bound(self):
        declared = set(re.findall(r"PYGOSTTLS_API\s+[^;(]*?\b(pygosttls_\w+)\s*\(", HEADER))
        self.assertGreater(len(declared), 30)
        self.assertEqual(declared, set(_native.FUNCTIONS))

    def test_constants_match_header(self):
        defines = {}
        for name, value in re.findall(r"#define\s+(PYGOSTTLS_\w+)\s+\(?(-?\d+)\)?", HEADER):
            defines[name] = int(value)
        self.assertEqual(defines["PYGOSTTLS_ABI_VERSION"], _native.ABI_VERSION)
        for name, value in defines.items():
            short = name[len("PYGOSTTLS_"):]
            if short == "ABI_VERSION" or not hasattr(_native, short):
                continue
            self.assertEqual(getattr(_native, short), value, name)
        for required in ("OK", "ERROR", "WANT_READ", "EOF", "E_VERIFY", "E_CERT", "LOG_DEBUG",
                         "LOG_TRACE", "VERIFY_PEER", "VERIFY_REVOCATION", "VERIFY_OFFLINE"):
            self.assertIn("PYGOSTTLS_" + required, defines)
            self.assertTrue(hasattr(_native, required), required)

    def test_platform_tables_match_cmake(self):
        # Имена целей в загрузчике Python и в сборке должны совпадать.
        from pygosttls import _loader

        cmake = (ROOT / "cmake" / "targets.cmake").read_text(encoding="utf-8")
        cmake_arch = dict(re.findall(r'"(\w+)=(\w+)"', cmake))
        for machine, arch in _loader._ARCH.items():
            self.assertEqual(cmake_arch.get(machine), arch, machine)
        cmake_os = set(re.findall(r'set\(PYGOSTTLS_OS "(\w+)"\)', cmake))
        loader_os = {name for name, _ in _loader._OS.values()}
        self.assertTrue(cmake_os <= loader_os, (cmake_os, loader_os))

        verified = re.search(r"set\(PYGOSTTLS_VERIFIED_TARGETS ([^)]*)\)", cmake).group(1).split()
        self.assertIn(pygosttls.target(), verified)
        for name in verified:
            # Сборочный образ — один на ОС; архитектуру задаёт платформа Docker.
            self.assertTrue((ROOT / "docker" / "build" / f"{name.split('-')[0]}.Dockerfile").is_file(), name)

    def test_library_reports_itself(self):
        self.assertEqual(pygosttls.version(), (ROOT / "VERSION").read_text().strip())
        self.assertIn(pygosttls.target(), pygosttls.build_info())
        self.assertIn("msspi", pygosttls.build_info())

    def test_provider_supports_gost_tls(self):
        info = pygosttls.provider_info()
        self.assertIn("TLS 1.2", info)
        self.assertIn("C100", info)


if __name__ == "__main__":
    unittest.main()
