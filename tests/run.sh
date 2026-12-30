#!/bin/sh
# Полный прогон тестов pygosttls. Запускается внутри образа стенда:
#
#   docker run --rm -v "$PWD":/work:ro pygosttls-test sh tests/run.sh [параметры] [аргументы unittest]
#
# Параметры (в любом порядке, перед аргументами unittest):
#   --wheel            проверять установленный пакет: wheel из dist/wheels/ ставится через pip,
#                      дерево проекта в путях поиска не участвует. Без него — дерево проекта:
#                      пакет из python/, библиотека из dist/<цель>/;
#   --servers          только создать тестовые ключи и поднять серверы (и ждать);
#   --client           только клиентская часть: серверы и ключи — в другом контейнере
#                      (общие сеть и каталог ключей, см. README.md, «Другие архитектуры и ОС»);
#   --exec <команда>   вместо тестов выполнить команду при поднятых серверах (отладка).
#
# Шаги: тестовые ключи -> ГОСТ-серверы TLS 1.2 и 1.3 (OpenSSL) -> ключи в КриптоПро CSP ->
# тесты -> примеры. Серверы от архитектуры клиента не зависят, поэтому для неродной
# архитектуры они работают в образе родной (--servers), а под эмуляцией — только клиент (--client).
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
pki=/tmp/pygosttls-pki
logs=/tmp/pygosttls-logs

export PYGOSTTLS_TEST_PKI="$pki"
export PYTHONDONTWRITEBYTECODE=1

mode=all
wheel=no
while :; do
    case "${1:-}" in
        --wheel) wheel=yes ;;
        --servers) mode=servers ;;
        --client) mode=client ;;
        *) break ;;
    esac
    shift
done

# ---- Что проверяется: установленный wheel или дерево проекта ----------------
if [ "$mode" = servers ]; then
    :
elif [ "$wheel" = yes ]; then
    echo "== wheel"
    version="$(cat "$root/VERSION")"
    if ! ls "$root"/dist/wheels/*.whl >/dev/null 2>&1; then
        echo "нет wheel в $root/dist/wheels: сначала соберите его (README.md)" >&2
        exit 2
    fi
    # pip сам выбирает wheel своей платформы. --no-index: зависимости, объявленные
    # в wheel, должны уже быть в образе — так проверяются и сами объявления.
    pip install --no-index --quiet --find-links "$root/dist/wheels" "PyGOSTtls==$version"
    pip check
    unset PYTHONPATH PYGOSTTLS_LIBRARY
    cd /
    python - "$root" <<'PY'
import sys, sysconfig
from importlib import metadata
from pathlib import Path
import pygosttls
from pygosttls import _loader

root, site = Path(sys.argv[1]), Path(sysconfig.get_path("platlib"))
package = Path(pygosttls.__file__).resolve().parent
library = next(p for p in _loader.candidates() if p.is_file())
assert site in package.parents and root not in package.parents, f"пакет не из site-packages: {package}"
assert package in library.parents, f"библиотека не из пакета: {library}"
dist = metadata.distribution("pygosttls")
assert dist.metadata["Name"] == "PyGOSTtls", dist.metadata["Name"]
assert dist.version == pygosttls.version() == (root / "VERSION").read_text().strip(), dist.version
print(f"установлен {dist.metadata['Name']} {dist.version}: {package}")
print(f"библиотека: {library}")
print(f"сборка: {pygosttls.build_info()}; python {sys.version.split()[0]}")
for line in dist.read_text("WHEEL").splitlines():
    if line.startswith("Tag:"):
        print(line)
PY
else
    export PYTHONPATH="$root/python"
    target="$(python -c 'from pygosttls import _loader; print(_loader.target())')"
    lib="$root/dist/$target/libpygosttls.so"
    if [ ! -f "$lib" ]; then
        echo "нет $lib: сначала соберите библиотеку (README.md)" >&2
        exit 2
    fi
    echo "== библиотека"
    cat "$lib.info" 2>/dev/null || true
fi
if [ "$mode" != servers ]; then
    pip list 2>/dev/null | grep -i -E '^(pygosttls|httpx|httpcore|anyio|h2|trio) ' || true
fi

# ---- Тестовые ключи и серверы -------------------------------------------------
if [ "$mode" != client ]; then
echo "== тестовые ключи"
sh "$here/make-pki.sh" "$pki"

echo "== серверы"
mkdir -p "$logs"
gost13=/opt/gost-openssl
cat "$gost13/VERSIONS"

# TLS 1.2: OpenSSL и gost-engine из Debian.
server12() { # server12 <порт> <сертификат> <режим клиентского сертификата> [параметры server.py]
    port="$1"; cert="$2"; auth="$3"; shift 3
    OPENSSL_CONF="$here/openssl-gost.cnf" python -W ignore "$here/server.py" --port "$port" \
        --cert "$pki/$cert.crt" --key "$pki/$cert.key" --client-ca "$pki/ca.crt" --client-auth "$auth" "$@" \
        2> "$logs/server-$port.log" &
}
# TLS 1.3: OpenSSL с патчами gost-engine и провайдер gostprov (docker/test.Dockerfile).
server13() { # server13 <порт> <сертификат> <режим клиентского сертификата> <версии> [параметры server.py]
    port="$1"; cert="$2"; auth="$3"; tls="$4"; shift 4
    LD_LIBRARY_PATH="$gost13/lib" OPENSSL_CONF="$here/openssl-gost13.cnf" \
    python "$here/server.py" --port "$port" --tls "$tls" \
        --cert "$pki/$cert.crt" --key "$pki/$cert.key" --client-ca "$pki/ca.crt" --client-auth "$auth" "$@" \
        2> "$logs/server-$port.log" &
}
server12 8441 server none --h2        # односторонний TLS, HTTP/2 по ALPN
server12 8442 server required --h2    # двусторонний TLS
server12 8443 server optional         # сертификат клиента по желанию
server12 8444 evil-server none        # сертификат от недоверенного УЦ
server12 8445 evil-server required    # недоверенный сервер, запрашивающий сертификат клиента
server12 8446 server none --tls legacy # только TLS 1.0 и 1.1
server13 8451 server none 1.3 --h2
server13 8452 server required 1.3 --h2
server13 8453 server optional 1.3
server13 8454 evil-server none 1.3
server13 8455 evil-server required 1.3
server13 8456 server none any         # TLS 1.2 и 1.3
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

fi

ports="8441 8442 8443 8444 8445 8446 8451 8452 8453 8454 8455 8456"
for port in $ports; do
    i=0
    until python -c "import socket; socket.create_connection(('127.0.0.1', $port), 1).close()" 2>/dev/null; do
        i=$((i + 1))
        if [ "$i" -gt 150 ]; then
            echo "сервер на порту $port не отвечает:" >&2
            cat "$logs/server-$port.log" >&2 2>/dev/null || true
            exit 1
        fi
        sleep 0.2
    done
done
if [ "$mode" != client ]; then
    cat "$logs"/server-*.log
fi

if [ "$mode" = servers ]; then
    echo "== серверы готовы"
    trap 'exit 0' TERM INT
    wait
    exit 0
fi

echo "== ключи в КриптоПро CSP"
sh "$here/install-pki.sh" "$pki"

# Отладка: выполнить произвольную команду при поднятых серверах вместо тестов.
if [ "${1:-}" = "--exec" ]; then
    shift
    "$@"
    exit $?
fi

echo "== тесты"
cd "$here"
python -m unittest "${@:--v}"

cert="$(cat "$pki/client.sha1")"

echo "== пример examples/minimal.py"
python "$root/examples/minimal.py" https://localhost:8441/info                 # TLS 1.2, односторонний
python "$root/examples/minimal.py" https://localhost:8442/info --cert "$cert"  # TLS 1.2, двусторонний
python "$root/examples/minimal.py" https://localhost:8452/info --cert "$cert"  # TLS 1.3, двусторонний

echo "== пример examples/async_minimal.py"
python "$root/examples/async_minimal.py" https://localhost:8441/info https://localhost:8451/info
python "$root/examples/async_minimal.py" https://localhost:8442/info https://localhost:8452/info \
    --cert "$cert" --http2

echo "== ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ"
