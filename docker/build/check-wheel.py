"""Проверяет собранный wheel и печатает сведения о нём.

    check-wheel.py <wheel> <цель> <метка платформы> <эталонная библиотека>

Ошибка, если: в wheel не ровно одна библиотека нужной цели, она отличается от
проверенной check-artifact.sh, метка wheel не та, либо библиотеке нужна glibc
новее, чем обещает метка.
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

# auditwheel по версиям символов определяет самую старую glibc, с которой библиотека совместима.
audit = subprocess.run(["auditwheel", "show", wheel], capture_output=True, text=True)
found = re.search(r'platform tag:\s*"?(manylinux_(\d+)_(\d+)_\w+)', audit.stdout)
claimed = re.fullmatch(r"manylinux_(\d+)_(\d+)_\w+", platform)
if audit.returncode != 0 or not found or not claimed:
    fail(f"auditwheel не подтвердил метку:\n{audit.stdout}{audit.stderr}")
if (int(found.group(2)), int(found.group(3))) > (int(claimed.group(1)), int(claimed.group(2))):
    fail(f"библиотеке нужна {found.group(1)}, а wheel помечен {platform}")

name = re.search(r"^Name: (.+)$", metadata, re.M).group(1)
version = re.search(r"^Version: (.+)$", metadata, re.M).group(1)
requires = re.findall(r"^Requires-Dist: (.+)$", metadata, re.M)
print(f"file:      {wheel.rsplit('/', 1)[-1]}")
print(f"sha256:    {hashlib.sha256(open(wheel, 'rb').read()).hexdigest()}")
print(f"name:      {name} {version}")
print(f"tag:       py3-none-{platform} (auditwheel: совместимо начиная с {found.group(1)})")
print(f"library:   {libs[0]} sha256 {lib_hash}")
print(f"requires:  {'; '.join(requires)}")
print(f"licenses:  {', '.join(licenses)}")
