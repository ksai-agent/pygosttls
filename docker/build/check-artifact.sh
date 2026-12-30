#!/bin/sh
# Проверяет собранную библиотеку и печатает сведения о ней.
# Ошибка, если наружу видно что-то кроме pygosttls_* или есть зависимости помимо glibc.
set -eu
lib="$1"

echo "file:     $(basename "$lib")"
echo "sha256:   $(sha256sum "$lib" | cut -d' ' -f1)"
echo "size:     $(stat -c %s "$lib")"

needed=$(objdump -p "$lib" | awk '/NEEDED/ {print $2}' | sort | tr '\n' ' ')
echo "needed:   $needed"
for n in $needed; do
    case "$n" in
        libc.so.*|libdl.so.*|libpthread.so.*|libm.so.*|ld-linux*.so.*) ;;
        *) echo "ОШИБКА: лишняя зависимость $n" >&2; exit 1 ;;
    esac
done

exported=$(nm -D --defined-only "$lib" | awk '{print $3}' | sort)
bad=$(echo "$exported" | grep -v '^pygosttls_' || true)
if [ -n "$bad" ]; then
    echo "ОШИБКА: наружу видны посторонние символы:" >&2
    echo "$bad" >&2
    exit 1
fi
echo "exports:  $(echo "$exported" | wc -l) (все pygosttls_*)"

glibc=$(objdump -T "$lib" | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1)
echo "glibc:    требуется не ниже ${glibc#GLIBC_}"
