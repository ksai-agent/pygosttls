# Проверка libpygosttls под AddressSanitizer и UBSan: тот же набор tests/, но с
# библиотекой, собранной с санитайзерами. Ошибка памяти в коде pygosttls или msspi
# завершает процесс с отчётом. Проверочная сборка, не для поставки.
#
#   docker build -f docker/sanitize.Dockerfile -t pygosttls-sanitize .
#   docker run --rm -v "$PWD":/work:ro pygosttls-sanitize
#
# Требуется образ pygosttls-test (docker/test.Dockerfile).
FROM pygosttls-test
RUN apt-get update \
 && apt-get install -y --no-install-recommends g++ cmake make \
 && rm -rf /var/lib/apt/lists/*

COPY VERSION CMakeLists.txt /src/
COPY cmake /src/cmake
COPY include /src/include
COPY src /src/src
COPY third_party /src/third_party
RUN cmake -S /src -B /build -DPYGOSTTLS_SANITIZE=ON -DCMAKE_BUILD_TYPE=RelWithDebInfo \
 && cmake --build /build -j"$(nproc)"

# Python не собран с ASan, поэтому рантайм санитайзера подгружается первым.
# Утечки не проверяются: интерпретатор и провайдер не освобождают память при выходе.
ENV PYGOSTTLS_LIBRARY=/build/out/linux-amd64/libpygosttls.so \
    ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:halt_on_error=1 \
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
CMD ["sh", "-c", "LD_PRELOAD=$(gcc -print-file-name=libasan.so) sh tests/run.sh"]
