# Сборка libpygosttls.so и wheel PyGOSTtls для Linux (glibc), любая архитектура.
#
# Цель задаёт платформа Docker (из корня проекта):
#
#   docker build --platform linux/amd64 -f docker/build/linux.Dockerfile --target artifact \
#       --output type=local,dest=dist/linux-amd64 .
#   docker build --platform linux/arm64 -f docker/build/linux.Dockerfile --target artifact \
#       --output type=local,dest=dist/linux-arm64 .
#
# Wheel — та же команда с `--target wheel --output type=local,dest=dist/wheels`.
#
# Сборка идёт на целевой архитектуре: на «своей» — напрямую, на чужой — через
# эмуляцию QEMU (README.md, «Другие архитектуры и ОС»). Имя цели (linux-<арх>)
# определяет cmake/targets.cmake, а не этот файл.
#
# База — AlmaLinux 8 (glibc 2.28, как у manylinux_2_28): библиотека загружается
# в Debian 10+, Ubuntu 18.10+, RHEL 8+, Astra Linux 1.7+ и новее.
# Дистрибутив КриптоПро CSP для сборки не нужен (см. src/msspi_unit.cpp).
FROM almalinux:8.10 AS toolchain
RUN dnf -y --enablerepo=powertools install gcc-c++ make cmake libstdc++-static binutils \
 && dnf clean all

FROM toolchain AS build
WORKDIR /src
COPY VERSION CMakeLists.txt ./
COPY cmake cmake
COPY include include
COPY src src
COPY third_party third_party
# /meta — сведения для стадии wheel: имя цели (его дал CMake) и метка платформы
# wheel, которая следует из glibc и архитектуры этой сборочной базы.
RUN cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release \
 && cmake --build /build -j"$(nproc)" \
 && target="$(ls /build/out)" \
 && test -f "/build/out/$target/libpygosttls.so" \
 && mkdir /out /meta \
 && cp "/build/out/$target/libpygosttls.so" /out/ \
 && strip --strip-unneeded /out/libpygosttls.so \
 && echo "$target" > /meta/target \
 && echo "manylinux_$(getconf GNU_LIBC_VERSION | sed 's/^glibc //; s/\./_/')_$(uname -m)" > /meta/wheel-platform
# Контроль результата: наружу только pygosttls_*, зависимости только от glibc.
COPY docker/build/check-artifact.sh /check-artifact.sh
RUN { echo "target:   $(cat /meta/target)"; sh /check-artifact.sh /out/libpygosttls.so; } > /out/libpygosttls.so.info \
 && cat /out/libpygosttls.so.info

FROM scratch AS artifact
COPY --from=build /out/ /

# ---- Wheel PyGOSTtls для этой цели -------------------------------------------
#
# В wheel попадает та же библиотека, что и в стадии artifact. Упаковка от
# архитектуры не зависит и выполняется на платформе сборочной машины.
FROM --platform=$BUILDPLATFORM python:3.13-slim-bookworm AS wheel-build
# Инструменты упаковки — общие с macos/build.sh; auditwheel нужен только проверке для Linux.
COPY docker/build/wheel-requirements.txt /wheel-requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check --root-user-action=ignore \
        -r /wheel-requirements.txt auditwheel==6.8.2
WORKDIR /src
# Права файлов задаются явно: лицензии попадают в wheel с теми правами, что у исходников,
# а они зависят от umask того, кто клонировал репозиторий.
COPY --chmod=644 pyproject.toml setup.py README.md LICENSE VERSION ./
COPY python python
COPY --chmod=644 third_party/msspi/LICENSE third_party/msspi/LICENSE
COPY --from=build /meta /meta
COPY --from=build /out/libpygosttls.so /reference/libpygosttls.so
# SOURCE_DATE_EPOCH: одинаковые исходники дают одинаковый файл.
RUN mkdir -p "python/pygosttls/lib/$(cat /meta/target)" \
 && cp /reference/libpygosttls.so "python/pygosttls/lib/$(cat /meta/target)/" \
 && { SOURCE_DATE_EPOCH=315532800 PYGOSTTLS_WHEEL_PLATFORM="$(cat /meta/wheel-platform)" \
        python -m build --wheel --no-isolation --outdir /out . > /tmp/build.log 2>&1 \
      || { cat /tmp/build.log; exit 1; }; }
COPY docker/build/check-wheel.py /check-wheel.py
RUN python /check-wheel.py /out/*.whl "$(cat /meta/target)" "$(cat /meta/wheel-platform)" /reference/libpygosttls.so \
        > /out/wheel.info && cat /out/wheel.info \
 && mv /out/wheel.info "$(ls /out/*.whl).info"

FROM scratch AS wheel
COPY --from=wheel-build /out/ /
