# Тестовый стенд: КриптоПро CSP + pygosttls + независимые ГОСТ-серверы на OpenSSL.
#
# Сборка (из корня проекта):
#   docker build -f docker/test.Dockerfile --build-context csp=<каталог с linux-amd64_deb.tgz> -t pygosttls-test .
#
# Дистрибутив КриптоПро CSP в образ и в проект не копируется как файл: он
# монтируется только на время установки из именованного контекста `csp`.
#
# В образе два независимых от КриптоПро сервера ГОСТ TLS:
#   - TLS 1.2: OpenSSL из Debian + gost-engine из Debian (пакет libengine-gost-openssl);
#   - TLS 1.3: OpenSSL с патчами gost-engine + провайдер gostprov, собранные здесь
#     в /opt/gost-openssl (в OpenSSL без патчей наборов ГОСТ для TLS 1.3 нет).
#
# Тот же стенд на нижних границах, объявленных в pyproject.toml (Python и зависимости):
#   docker build -f docker/test.Dockerfile --build-context csp=<каталог> -t pygosttls-test-min \
#       --build-arg BASE_IMAGE=python:3.9-slim-bookworm \
#       --build-arg GOST_OPENSSL_BASE=python:3.13-slim-bookworm \
#       --build-arg PIP_PACKAGES="httpx==0.27.0 httpcore==1.0.0 anyio==4.0.0 h2==4.0.0 trio==0.22.2" .
ARG BASE_IMAGE=python:3.13-slim-bookworm
# Образ, в котором собирается OpenSSL для сервера TLS 1.3. От версии Python сборка
# не зависит: достаточно того же выпуска Debian, что и в BASE_IMAGE.
ARG GOST_OPENSSL_BASE=${BASE_IMAGE}

# ---- OpenSSL с ГОСТ TLS 1.3 (только для тестового сервера) -------------------
FROM ${GOST_OPENSSL_BASE} AS gost-openssl
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates gcc g++ make cmake perl \
 && rm -rf /var/lib/apt/lists/*

# Версии закреплены: метка OpenSSL и коммит gost-engine, для которого есть патчи 3.5.
ARG OPENSSL_TAG=openssl-3.5.10
ARG GOST_ENGINE_COMMIT=4396b1d4372738aed2a19b75b19ed6be8131d956
WORKDIR /src/engine
RUN git init -q . \
 && git remote add origin https://github.com/gost-engine/engine.git \
 && git fetch -q --depth 1 origin ${GOST_ENGINE_COMMIT} \
 && git checkout -q FETCH_HEAD \
 && git clone -q --depth 1 -b ${OPENSSL_TAG} https://github.com/openssl/openssl.git openssl

# Патчи и порядок — как в .github/before_script.sh gost-engine (PATCH_OPENSSL=1).
RUN for p in tls1.3 tls1.3-sigalg-of-key tls1.2 asn1_item_verify_ctx x509_sig_info_init; do \
        git apply patches/openssl-$p-3.5.patch || exit 1; \
    done \
 && git apply patches/pkcs12/openssl-pkcs12-provider-pbe-3.5.patch \
 && cd openssl \
 && ./config shared no-tests no-docs --prefix=/opt/gost-openssl --libdir=lib \
        --openssldir=/opt/gost-openssl/ssl -Wl,-rpath=/opt/gost-openssl/lib \
 && make -s -j"$(nproc)" \
 && make -s install_sw

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=/opt/gost-openssl \
        -DOPENSSL_ENGINES_DIR=/opt/gost-openssl/lib/engines-3 \
        -DGOST_BUILD_ENGINE=OFF -DGOST_BUILD_PROVIDER=ON \
        -DTLS13_PATCHED_OPENSSL=1 -DTLS12_PATCHED_OPENSSL=1 \
 && cmake --build build -j"$(nproc)" --target gost_prov \
 && find build -name 'gostprov.so' -exec cp {} /opt/gost-openssl/lib/ossl-modules/ \; \
 && ls -l /opt/gost-openssl/lib/ossl-modules/ \
 && strip --strip-unneeded /opt/gost-openssl/lib/*.so.3 /opt/gost-openssl/lib/ossl-modules/*.so /opt/gost-openssl/bin/openssl \
 && rm -rf /opt/gost-openssl/include /opt/gost-openssl/lib/*.a /opt/gost-openssl/lib/pkgconfig /opt/gost-openssl/lib/cmake \
 && printf 'openssl %s\ngost-engine %s\n' "${OPENSSL_TAG}" "${GOST_ENGINE_COMMIT}" > /opt/gost-openssl/VERSIONS

# ---- Клиентская часть: КриптоПро CSP и зависимости Python ---------------------
#
# Самостоятельная цель сборки (--target client) — стенд для неродной архитектуры:
# под эмуляцией работает только клиент, серверы остаются в образе родной архитектуры
# (README.md, «Другие архитектуры и ОС»):
#   docker build --platform linux/arm64 -f docker/test.Dockerfile --target client \
#       --build-context csp=<каталог> --build-arg CSP_ARCHIVE=linux-arm64_deb.tgz -t pygosttls-test-arm64 .
FROM ${BASE_IMAGE} AS client

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_ROOT_USER_ACTION=ignore \
    PATH=/opt/cprocsp/bin/amd64:/opt/cprocsp/sbin/amd64:/opt/cprocsp/bin/aarch64:/opt/cprocsp/sbin/aarch64:$PATH

# Каталоги программ КриптоПро зависят от архитектуры: в PATH — для amd64 и arm64.
# openssl + gost-engine нужны только тестовому серверу и генерации сертификатов.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl libengine-gost-openssl lsb-base ca-certificates procps \
 && rm -rf /var/lib/apt/lists/*

ARG CSP_ARCHIVE=linux-amd64_deb.tgz
RUN --mount=type=bind,from=csp,target=/csp \
    mkdir /tmp/csp \
 && tar xzf /csp/${CSP_ARCHIVE} -C /tmp/csp \
 && cd /tmp/csp/* \
 && apt-get update \
 && ./install.sh kc1 --yes \
 && rm -rf /tmp/csp /var/lib/apt/lists/*

# h2 — HTTP/2 в httpx и в тестовом сервере; trio — второй цикл событий для async.
ARG PIP_PACKAGES="httpx==0.29.0 httpcore==1.0.9 anyio==4.16.0 h2==4.4.1 trio==0.35.0"
RUN pip install --no-cache-dir ${PIP_PACKAGES}

WORKDIR /work

# ---- Стенд целиком: клиентская часть и серверы --------------------------------
FROM client
COPY --from=gost-openssl /opt/gost-openssl /opt/gost-openssl
