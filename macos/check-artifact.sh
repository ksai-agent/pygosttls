#!/bin/sh
# Проверяет собранную библиотеку для macOS и печатает сведения о ней.
# Аналог docker/build/check-artifact.sh для Mach-O. Ошибка, если: в файле не одна
# архитектура, наружу видно что-то кроме pygosttls_*, есть зависимости помимо
# системных libc++ и libSystem или подпись недействительна.
set -eu
lib="$1"

echo "file:      $(basename "$lib")"
echo "sha256:    $(shasum -a 256 "$lib" | cut -d' ' -f1)"
echo "size:      $(stat -f %z "$lib")"

archs="$(lipo -archs "$lib")"
case "$archs" in
    *" "*) echo "ОШИБКА: в библиотеке несколько архитектур: $archs" >&2; exit 1 ;;
esac
echo "arch:      $archs"

# Первая запись otool -L — имя самой библиотеки, остальные — зависимости.
self="$(otool -D "$lib" | tail -n 1)"
needed="$(otool -L "$lib" | tail -n +2 | awk '{print $1}' | grep -v -x -F "$self" | sort | tr '\n' ' ')"
echo "needed:    $needed"
for n in $needed; do
    case "$n" in
        /usr/lib/libc++.1.dylib|/usr/lib/libSystem.B.dylib) ;;
        *) echo "ОШИБКА: лишняя зависимость $n" >&2; exit 1 ;;
    esac
done

exported="$(nm -gU "$lib" | awk '{print $NF}' | sort)"
bad="$(echo "$exported" | grep -v '^_pygosttls_' || true)"
if [ -z "$exported" ] || [ -n "$bad" ]; then
    echo "ОШИБКА: наружу должны быть видны только pygosttls_*, видно:" >&2
    echo "${bad:-ничего}" >&2
    exit 1
fi
echo "exports:   $(echo "$exported" | wc -l | tr -d ' ') (все pygosttls_*)"

minos="$(otool -l "$lib" | awk '/LC_BUILD_VERSION/ {f=1} f && $1 == "minos" {print $2; exit}')"
if [ -z "$minos" ]; then
    echo "ОШИБКА: в библиотеке нет минимальной версии macOS (LC_BUILD_VERSION)" >&2
    exit 1
fi
echo "macos:     требуется не ниже $minos"

# На Apple Silicon система загружает только подписанный код; достаточно подписи ad hoc.
if ! codesign --verify --strict "$lib" 2>/dev/null; then
    echo "ОШИБКА: подпись библиотеки недействительна" >&2
    exit 1
fi
echo "signature: $(codesign -dv "$lib" 2>&1 | awk -F= '/^Signature=/ {print $2}')"

# Побайтно та же библиотека получается только тем же компилятором и SDK.
echo "compiler:  $(cc --version | head -n 1)"
echo "sdk:       macOS $(xcrun --show-sdk-version)"
