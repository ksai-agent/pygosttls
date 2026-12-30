#!/bin/sh
# Сборка libpygosttls.dylib и wheel PyGOSTtls для macOS. Запускается на самой macOS
# из любого каталога:
#
#   brew bundle --file macos/Brewfile     # один раз: cmake и python
#   sh macos/build.sh
#
# Контейнеров macOS не существует, поэтому цели macos-* — исключение из правила
# «сборка только в Docker» (README.md, «Сборка для macOS»). Дистрибутив КриптоПро CSP
# для сборки не нужен (см. src/msspi_unit.cpp).
#
# Результат — как у docker/build/linux.Dockerfile:
#   dist/<цель>/libpygosttls.dylib и .info   — библиотека и сведения о ней;
#   dist/wheels/pygosttls-<версия>-py3-none-macosx_<версия>_<арх>.whl и .info.
#
# Имя цели (macos-<арх>) определяет cmake/targets.cmake, минимальную версию macOS —
# CMakeLists.txt; метка платформы wheel читается из собранной библиотеки.
# Архитектура — та, на которой идёт сборка.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
python="${PYTHON:-python3}"

if [ "$(uname -s)" != Darwin ]; then
    echo "macos/build.sh запускается на macOS; для Linux — docker/build/linux.Dockerfile" >&2
    exit 2
fi
for tool in cmake cc strip codesign otool lipo nm xcrun "$python"; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "нет $tool: нужны Xcode Command Line Tools и brew bundle --file macos/Brewfile" >&2
        exit 2
    fi
done

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

echo "== инструменты"
cmake --version | head -n 1
cc --version | head -n 1
echo "$("$python" --version) ($(command -v "$python"))"

# ---- Библиотека --------------------------------------------------------------
echo "== библиотека"
cmake -S "$root" -B "$work/build" -DCMAKE_BUILD_TYPE=Release
cmake --build "$work/build" -j"$(sysctl -n hw.ncpu)"

target="$(ls "$work/build/out")"
mkdir "$work/out"
lib="$work/out/libpygosttls.dylib"
cp "$work/build/out/$target/libpygosttls.dylib" "$lib"

# Удаление местных символов делает подпись компоновщика недействительной: подписываем заново.
strip -x "$lib"
codesign --force --sign - "$lib"

# Контроль результата: наружу только pygosttls_*, зависимости только системные.
{ echo "target:    $target"; sh "$here/check-artifact.sh" "$lib"; } > "$lib.info"
cat "$lib.info"

# ---- Wheel PyGOSTtls для этой цели -------------------------------------------
echo "== wheel"

# Метка платформы следует из библиотеки: минимальная версия macOS и архитектура.
# Начиная с macOS 11 в метке участвует только старший номер версии.
minos="$(otool -l "$lib" | awk '/LC_BUILD_VERSION/ {f=1} f && $1 == "minos" {print $2; exit}')"
major="${minos%%.*}"
rest="${minos#*.}"
minor="${rest%%.*}"
if [ "$major" -ge 11 ]; then
    minor=0
fi
platform="macosx_${major}_${minor}_$(lipo -archs "$lib")"

"$python" -m venv "$work/venv"
"$work/venv/bin/pip" install --quiet --disable-pip-version-check -r "$root/docker/build/wheel-requirements.txt"

# Копия исходников пакета: библиотека кладётся в неё, а не в дерево проекта.
stage="$work/stage"
mkdir -p "$stage/third_party/msspi"
for f in pyproject.toml setup.py README.md LICENSE VERSION; do
    cp "$root/$f" "$stage/"
done
cp "$root/third_party/msspi/LICENSE" "$stage/third_party/msspi/LICENSE"
cp -R "$root/python" "$stage/python"
rm -rf "$stage/python/pygosttls/lib" "$stage/python"/*.egg-info
find "$stage/python" -name __pycache__ -type d -prune -exec rm -rf {} +
mkdir -p "$stage/python/pygosttls/lib/$target"
cp "$lib" "$stage/python/pygosttls/lib/$target/"
# Права файлов задаются явно: в wheel они не должны зависеть от umask клона.
chmod -R u=rwX,go=rX "$stage"

# SOURCE_DATE_EPOCH: одинаковые исходники дают одинаковый файл.
if ! ( cd "$stage" && SOURCE_DATE_EPOCH=315532800 PYGOSTTLS_WHEEL_PLATFORM="$platform" \
        "$work/venv/bin/python" -m build --wheel --no-isolation --outdir "$work/wheel" . ) > "$work/build.log" 2>&1; then
    cat "$work/build.log" >&2
    exit 1
fi
wheel="$(ls "$work/wheel"/*.whl)"
"$work/venv/bin/python" "$root/docker/build/check-wheel.py" "$wheel" "$target" "$platform" "$lib" > "$wheel.info"
cat "$wheel.info"

# ---- Результат — только после всех проверок ----------------------------------
mkdir -p "$root/dist/$target" "$root/dist/wheels"
cp "$lib" "$lib.info" "$root/dist/$target/"
cp "$wheel" "$wheel.info" "$root/dist/wheels/"
echo "== готово: dist/$target/ и dist/wheels/$(basename "$wheel")"
