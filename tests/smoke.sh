#!/bin/sh
# Проверка сборки без КриптоПро CSP: wheel из dist/wheels/ ставится через pip в
# чистое окружение, библиотека загружается и сообщает о себе (tests/smoke.py).
#
# Linux — в контейнере (из корня проекта):
#   docker run --rm -v "$PWD":/work:ro -w /work python:3.13-slim-bookworm sh tests/smoke.sh
# macOS — на самой машине: sh tests/smoke.sh
#
# Это не замена tests/run.sh: рукопожатие TLS не выполняется, криптопровайдер и
# серверы не нужны. Проверка рассчитана на сборочные машины без КриптоПро CSP.
# Зависимости пакета берутся из индекса пакетов, поэтому нужен доступ к нему.
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
version="$(cat "$root/VERSION")"

if ! ls "$root"/dist/wheels/*.whl >/dev/null 2>&1; then
    echo "нет wheel в $root/dist/wheels: сначала соберите его (README.md)" >&2
    exit 2
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
unset PYTHONPATH PYGOSTTLS_LIBRARY

"${PYTHON:-python3}" -m venv "$work/venv"
. "$work/venv/bin/activate"

# Сам пакет — только из dist/wheels/ (--no-index): pip выбирает wheel своей платформы,
# а одноимённый пакет из индекса подставить нельзя. Зависимости — по объявлениям wheel.
pip install --quiet --no-index --no-deps --find-links "$root/dist/wheels" "PyGOSTtls==$version"
python - > "$work/requirements.txt" <<'PY'
from importlib.metadata import requires
print("\n".join(r for r in requires("PyGOSTtls") or [] if "extra ==" not in r))
PY
pip install --quiet -r "$work/requirements.txt"
pip check
pip list 2>/dev/null | grep -i -E '^(pygosttls|httpx|httpcore|anyio) ' || true

cd "$here"
python smoke.py
