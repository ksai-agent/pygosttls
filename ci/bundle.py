"""Собирает комплект релиза из результатов сборки всех целей.

    bundle.py --dist <каталог dist> --out <каталог> [--tag vX.Y.Z] [--commit <хеш>]
              [--absent <цель>]... [--external <цель>[=<пояснение>]]...

На входе — dist/ в том виде, в каком его дают сборки целей: dist/<цель>/ с
библиотекой и её .info и dist/wheels/ с wheel и их .info. На выходе:

    <каталог>/assets/pygosttls-<версия>-<цель>.tar.gz   библиотека, .info, заголовок, лицензии
    <каталог>/assets/pygosttls-<версия>-...whl          wheel без изменений
    <каталог>/assets/SHA256SUMS                         суммы всех файлов (sha256sum -c)
    <каталог>/NOTES.md                                  описание релиза

Ошибка, если: метка не равна версии из VERSION, библиотека или wheel расходятся
со своими .info, у цели нет wheel с той же библиотекой либо нет сборки цели,
отмеченной в cmake/targets.cmake как проверенная. Цель, названная в --absent,
в комплект не входит, и описание релиза прямо говорит об этом; проверенную цель
так пропустить нельзя.

--external называет цель, файлы которой собраны не в GitHub Actions, а отдельно
(например, macos-arm64 — на Mac, когда GitHub не выделил раннер) и положены в
dist/ рядом с остальными. Проверки для неё те же, а описание релиза говорит, что
она собрана отдельно; пояснение после «=» попадает в описание дословно.

Нужен только Python; запускается рабочим процессом .github/workflows/build.yml,
а комплект с целью --external собирается той же командой вручную.
"""
import argparse
import gzip
import hashlib
import io
import re
import shutil
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EPOCH = 315532800  # время файлов в архивах — как SOURCE_DATE_EPOCH при сборке wheel


def fail(message: str) -> None:
    sys.exit(f"ОШИБКА: {message}")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def info_field(info: Path, key: str) -> str:
    found = re.search(rf"^{key}:\s+(.+)$", info.read_text(encoding="utf-8"), re.M)
    if not found:
        fail(f"в {info} нет поля {key}")
    return found.group(1).strip()


def archive(path: Path, top: str, members: list) -> None:
    """Архив, зависящий только от содержимого: порядок, время и владельцы файлов постоянны."""
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, source, mode in sorted(members):
            data = source.read_bytes()
            entry = tarfile.TarInfo(f"{top}/{name}")
            entry.size, entry.mode, entry.mtime = len(data), mode, EPOCH
            tar.addfile(entry, io.BytesIO(data))
    with open(path, "wb") as out, gzip.GzipFile(fileobj=out, mode="wb", filename="", mtime=0) as packed:
        packed.write(buffer.getvalue())


parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
parser.add_argument("--dist", type=Path, required=True)
parser.add_argument("--out", type=Path, required=True)
parser.add_argument("--tag", default="")
parser.add_argument("--commit", default="")
parser.add_argument("--absent", action="append", default=[], help="цель, сборки которой в этом комплекте нет")
parser.add_argument("--external", action="append", default=[], metavar="ЦЕЛЬ[=ПОЯСНЕНИЕ]",
                    help="цель, собранная отдельно, не в GitHub Actions")
args = parser.parse_args()

version = (ROOT / "VERSION").read_text().strip()
if args.tag and args.tag != f"v{version}":
    fail(f"метка {args.tag} не соответствует версии {version} из VERSION: ожидается v{version}")

cmake = (ROOT / "cmake" / "targets.cmake").read_text(encoding="utf-8")
verified = re.search(r"set\(PYGOSTTLS_VERIFIED_TARGETS ([^)]*)\)", cmake).group(1).split()

wheels = sorted((args.dist / "wheels").glob("*.whl")) if (args.dist / "wheels").is_dir() else []
for wheel in wheels:
    info = wheel.with_name(wheel.name + ".info")
    if not wheel.name.startswith(f"pygosttls-{version}-"):
        fail(f"{wheel.name}: версия wheel не равна {version}")
    if not info.is_file() or info_field(info, "sha256") != sha256(wheel):
        fail(f"{wheel.name} расходится со своим .info")

assets = args.out / "assets"
if args.out.exists():
    shutil.rmtree(args.out)
assets.mkdir(parents=True)

rows = []
for directory in sorted(p for p in args.dist.iterdir() if p.is_dir() and p.name != "wheels"):
    target = directory.name
    libraries = [p for p in directory.iterdir() if "pygosttls." in p.name and not p.name.endswith(".info")]
    if len(libraries) != 1:
        fail(f"в {directory} должна быть одна библиотека, найдено: {[p.name for p in libraries]}")
    library = libraries[0]
    info = library.with_name(library.name + ".info")
    if not info.is_file() or info_field(info, "target") != target or info_field(info, "sha256") != sha256(library):
        fail(f"{library} расходится со своим .info")

    # Wheel цели — тот, в который вложена эта же библиотека.
    inside = f"pygosttls/lib/{target}/{library.name} sha256 {sha256(library)}"
    matching = [w for w in wheels if info_field(w.with_name(w.name + ".info"), "library") == inside]
    if len(matching) != 1:
        fail(f"для цели {target} нужен один wheel с её библиотекой, найдено: {[w.name for w in matching]}")
    shutil.copy(matching[0], assets / matching[0].name)

    name = f"pygosttls-{version}-{target}"
    archive(assets / f"{name}.tar.gz", name, [
        (library.name, library, 0o755),
        (info.name, info, 0o644),
        ("include/pygosttls.h", ROOT / "include" / "pygosttls.h", 0o644),
        ("LICENSE", ROOT / "LICENSE", 0o644),
        ("third_party/msspi/LICENSE", ROOT / "third_party" / "msspi" / "LICENSE", 0o644),
    ])
    rows.append((target, f"{name}.tar.gz", matching[0].name))

built = [target for target, _, _ in rows]
missing = [target for target in verified if target not in built]
if not rows or missing:
    fail(f"нет сборки целей: {missing or 'ни одной'}; собраны: {built}")
absent = [target for target in args.absent if target]
if set(absent) & set(built):
    fail(f"цели {sorted(set(absent) & set(built))} названы отсутствующими, но их сборка есть")
external = dict(item.partition("=")[::2] for item in args.external if item)
if set(external) - set(built):
    fail(f"цели {sorted(set(external) - set(built))} названы собранными отдельно, но их сборки нет")
if set(external) & set(verified):
    fail(f"цели {sorted(set(external) & set(verified))} проверенные: их сборка должна идти вместе с остальными")
if len(rows) != len(wheels):
    fail(f"лишние wheel в {args.dist / 'wheels'}: целей {len(rows)}, wheel {len(wheels)}")

sums = "".join(f"{sha256(p)}  {p.name}\n" for p in sorted(assets.iterdir()))
(assets / "SHA256SUMS").write_text(sums, encoding="utf-8")

tested = "цель проверена набором `tests/` на стенде с КриптоПро CSP"
untested = "**тестами не проверена**: только сборка, контроль состава и загрузка библиотеки"
lines = [
    f"Сборка GitHub Actions из коммита `{args.commit}`." if args.commit else "Локальная сборка комплекта.",
    "",
    "| Цель | Библиотека | Wheel | Проверка |",
    "| --- | --- | --- | --- |",
]
for target, library, wheel in rows:
    status = tested if target in verified else untested
    if target in external:
        status = "**набором `tests/` не проверена**; собрана отдельно, не в GitHub Actions"
        status += f": {external[target]}" if external[target] else ""
    lines.append(f"| `{target}` | `{library}` | `{wheel}` | {status} |")
lines += [f"| `{t}` | нет | нет | **в комплект не вошла**: её сборка в этом запуске не состоялась |" for t in absent]
lines += [
    "",
    "В GitHub Actions тестов с КриптоПро CSP нет: дистрибутив КриптоПро нельзя хранить в открытом "
    "репозитории. Там проверены состав и зависимости библиотек, метки wheel и загрузка библиотеки "
    "без криптопровайдера. Перечень проверенных целей — `cmake/targets.cmake`.",
    "",
    "Wheel ставится командой `pip install <файл>.whl`; архив `.tar.gz` содержит библиотеку, сведения о ней, "
    "заголовок `include/pygosttls.h` и лицензии. Для работы нужен КриптоПро CSP: он в поставку не входит "
    "и лицензируется отдельно.",
    "",
    "Суммы SHA-256 (файл `SHA256SUMS`, проверка — `sha256sum -c SHA256SUMS`):",
    "",
    "```",
    sums.rstrip("\n"),
    "```",
    "",
]
(args.out / "NOTES.md").write_text("\n".join(lines), encoding="utf-8")

print(f"комплект PyGOSTtls {version}: {assets}")
print(sums, end="")
