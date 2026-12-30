"""Проверяет собранный wheel и печатает сведения о нём.

    check-wheel.py <wheel> <цель> <метка платформы> <эталонная библиотека>

Ошибка, если: в wheel не ровно одна библиотека нужной цели, она отличается от
проверенной check-artifact.sh, метка wheel не та, либо метка обещает больше, чем
библиотека умеет: для Linux библиотеке нужна glibc новее, для macOS — другая
архитектура или более новая система.
"""
import hashlib
import re
import subprocess
import sys
import zipfile

wheel, target, platform, reference = sys.argv[1:5]


def fail(message: str) -> None:
    sys.exit(f"ОШИБКА: {message}")


with zipfile.ZipFile(wheel) as z:
    names = z.namelist()
    libs = [n for n in names if n.startswith("pygosttls/lib/")]
    if len(libs) != 1 or not libs[0].startswith(f"pygosttls/lib/{target}/"):
        fail(f"в wheel должна быть одна библиотека цели {target}, найдено: {libs}; состав wheel: {names}")
    lib_hash = hashlib.sha256(z.read(libs[0])).hexdigest()
    wheel_meta = z.read(next(n for n in names if n.endswith(".dist-info/WHEEL"))).decode()
    metadata = z.read(next(n for n in names if n.endswith(".dist-info/METADATA"))).decode()
    licenses = [n for n in names if "/licenses/" in n]

if lib_hash != hashlib.sha256(open(reference, "rb").read()).hexdigest():
    fail("библиотека в wheel отличается от проверенной")
if f"Tag: py3-none-{platform}" not in wheel_meta or "Root-Is-Purelib: false" not in wheel_meta:
    fail(f"неожиданные метки wheel:\n{wheel_meta}")
if not licenses:
    fail("в wheel нет лицензии msspi")


def check_manylinux() -> str:
    # auditwheel по версиям символов определяет самую старую glibc, с которой библиотека совместима.
    audit = subprocess.run(["auditwheel", "show", wheel], capture_output=True, text=True)
    found = re.search(r'platform tag:\s*"?(manylinux_(\d+)_(\d+)_\w+)', audit.stdout)
    claimed = re.fullmatch(r"manylinux_(\d+)_(\d+)_\w+", platform)
    if audit.returncode != 0 or not found or not claimed:
        fail(f"auditwheel не подтвердил метку:\n{audit.stdout}{audit.stderr}")
    if (int(found.group(2)), int(found.group(3))) > (int(claimed.group(1)), int(claimed.group(2))):
        fail(f"библиотеке нужна {found.group(1)}, а wheel помечен {platform}")
    return f"auditwheel: совместимо начиная с {found.group(1)}"


def check_macos() -> str:
    # Архитектура и минимальная версия macOS записаны в самой библиотеке (Mach-O).
    def tool(*command: str) -> str:
        done = subprocess.run(command, capture_output=True, text=True)
        if done.returncode != 0:
            fail(f"{' '.join(command)}:\n{done.stdout}{done.stderr}")
        return done.stdout

    claimed = re.fullmatch(r"macosx_(\d+)_(\d+)_(\w+)", platform)
    archs = tool("lipo", "-archs", reference).split()
    minos = re.search(r"LC_BUILD_VERSION.*?\bminos (\d+)\.(\d+)", tool("otool", "-l", reference), re.S)
    if not claimed or not minos:
        fail(f"не удалось сверить метку {platform} с библиотекой (архитектуры: {archs})")
    if archs != [claimed.group(3)]:
        fail(f"в библиотеке архитектуры {archs}, а wheel помечен {platform}")
    major, minor = int(minos.group(1)), int(minos.group(2))
    # Начиная с macOS 11 метка различает только старший номер версии.
    if (major, 0 if major >= 11 else minor) > (int(claimed.group(1)), int(claimed.group(2))):
        fail(f"библиотеке нужна macOS {major}.{minor}, а wheel помечен {platform}")
    return f"библиотека: {archs[0]}, macOS не ниже {major}.{minor}"


if platform.startswith("manylinux_"):
    compatibility = check_manylinux()
elif platform.startswith("macosx_"):
    compatibility = check_macos()
else:
    fail(f"неизвестная метка платформы {platform}")

name = re.search(r"^Name: (.+)$", metadata, re.M).group(1)
version = re.search(r"^Version: (.+)$", metadata, re.M).group(1)
requires = re.findall(r"^Requires-Dist: (.+)$", metadata, re.M)
print(f"file:      {wheel.rsplit('/', 1)[-1]}")
print(f"sha256:    {hashlib.sha256(open(wheel, 'rb').read()).hexdigest()}")
print(f"name:      {name} {version}")
print(f"tag:       py3-none-{platform} ({compatibility})")
print(f"library:   {libs[0]} sha256 {lib_hash}")
print(f"requires:  {'; '.join(requires)}")
print(f"licenses:  {', '.join(licenses)}")
