# Целевые платформы pygosttls — канонический перечень.
#
# Имя цели: <ос>-<архитектура>, например linux-amd64. От него зависят:
#   - каталог результата: dist/<цель>/
#   - сборочный образ:    docker/build/<ос>.Dockerfile, архитектуру задаёт платформа Docker
#   - поиск библиотеки в Python: python/pygosttls/_loader.py (та же схема имён)
#
# Новая архитектура для уже поддержанной ОС: строка в таблице архитектур,
# сборочный Dockerfile и прогон тестов (tests/) на этой платформе; после
# прогона цель добавляется в PYGOSTTLS_VERIFIED_TARGETS.
# Новая ОС: дополнительно реализация src/platform.h в src/platform/.

# ---- Архитектуры: имя процессора в CMake -> имя в pygosttls --------------------
set(_pygosttls_arch_map
    "x86_64=amd64" "amd64=amd64" "AMD64=amd64"
    "aarch64=arm64" "arm64=arm64" "ARM64=arm64"
    "i386=x86" "i686=x86" "x86=x86"
    "armv7l=arm" "arm=arm"
    "riscv64=riscv64" "e2k=e2k" "ppc64le=ppc64le" "mips64=mips64"
)

set(PYGOSTTLS_ARCH "")
foreach(_pair IN LISTS _pygosttls_arch_map)
    string(REPLACE "=" ";" _kv "${_pair}")
    list(GET _kv 0 _from)
    list(GET _kv 1 _to)
    if(CMAKE_SYSTEM_PROCESSOR STREQUAL _from)
        set(PYGOSTTLS_ARCH "${_to}")
    endif()
endforeach()
if(PYGOSTTLS_ARCH STREQUAL "")
    message(FATAL_ERROR "pygosttls: неизвестная архитектура '${CMAKE_SYSTEM_PROCESSOR}': добавьте её в cmake/targets.cmake")
endif()

# ---- ОС: имя, платформенные исходники, системные библиотеки ---------------
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(PYGOSTTLS_OS "linux")
    set(PYGOSTTLS_PLATFORM_SOURCES src/platform/posix.cpp)
    set(PYGOSTTLS_PLATFORM_LIBS dl pthread)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    set(PYGOSTTLS_OS "macos")
    set(PYGOSTTLS_PLATFORM_SOURCES src/platform/posix.cpp)
    set(PYGOSTTLS_PLATFORM_LIBS "")
else()
    message(FATAL_ERROR
        "pygosttls: ОС '${CMAKE_SYSTEM_NAME}' не поддержана. Нужны реализация src/platform.h "
        "в src/platform/ и ветка в cmake/targets.cmake.")
endif()

set(PYGOSTTLS_TARGET "${PYGOSTTLS_OS}-${PYGOSTTLS_ARCH}")

# Цели, на которых пройден набор tests/.
set(PYGOSTTLS_VERIFIED_TARGETS linux-amd64 linux-arm64)

if(NOT PYGOSTTLS_TARGET IN_LIST PYGOSTTLS_VERIFIED_TARGETS)
    message(WARNING "pygosttls: цель ${PYGOSTTLS_TARGET} не проверена тестами (проверены: ${PYGOSTTLS_VERIFIED_TARGETS})")
endif()
