cmake_minimum_required(VERSION 3.16)

file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" PYGOSTTLS_VERSION LIMIT_COUNT 1)

# Самая старая macOS, на которой загружается библиотека: 11.0 — первая версия для
# Apple Silicon. От неё зависит метка платформы wheel (macos/build.sh читает её из
# собранной библиотеки). Задаётся до project(); вне macOS переменная не действует.
set(CMAKE_OSX_DEPLOYMENT_TARGET "11.0" CACHE STRING "Минимальная версия macOS")

project(pygosttls VERSION ${PYGOSTTLS_VERSION} LANGUAGES CXX)

include(cmake/targets.cmake)
message(STATUS "pygosttls ${PYGOSTTLS_VERSION}, цель ${PYGOSTTLS_TARGET}")

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# msspi — подмодуль git; без него каталог third_party/msspi пуст.
if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/msspi/src/msspi.cpp")
    message(FATAL_ERROR "Нет исходников msspi: выполните git submodule update --init")
endif()

set(CMAKE_CXX_STANDARD 11)          # как у msspi
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)   # наружу видны только функции PYGOSTTLS_API
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

add_library(pygosttls SHARED
    src/pygosttls.cpp
    src/log.cpp
    src/errors.cpp
    src/trace.cpp
    src/msspi_unit.cpp
    ${PYGOSTTLS_PLATFORM_SOURCES}
)

target_include_directories(pygosttls PRIVATE
    include
    third_party/msspi/third_party/cprocsp/include
)

target_compile_definitions(pygosttls PRIVATE
    PYGOSTTLS_BUILD
    PYGOSTTLS_VERSION="${PYGOSTTLS_VERSION}"
    PYGOSTTLS_TARGET="${PYGOSTTLS_TARGET}"
    MSSPI_USE_CAPIX      # КриптоПро CSP подгружается во время выполнения
)

target_compile_options(pygosttls PRIVATE -Wall -Wextra)
# Сторонний код собирается с его собственными допущениями.
set_source_files_properties(src/msspi_unit.cpp PROPERTIES COMPILE_OPTIONS "-Wno-unused-function;-Wno-unused-parameter;-Wno-missing-field-initializers")

target_link_libraries(pygosttls PRIVATE ${PYGOSTTLS_PLATFORM_LIBS})

# Проверочная сборка с AddressSanitizer и UBSan (см. docker/sanitize.Dockerfile). Не для поставки.
option(PYGOSTTLS_SANITIZE "Сборка с санитайзерами памяти" OFF)

if(PYGOSTTLS_SANITIZE)
    target_compile_options(pygosttls PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1)
    target_link_options(pygosttls PRIVATE -fsanitize=address,undefined)
elseif(PYGOSTTLS_OS STREQUAL "linux")
    # Библиотека зависит только от glibc: рантайм C++ вшит и скрыт.
    target_link_options(pygosttls PRIVATE
        -static-libstdc++ -static-libgcc
        -Wl,--exclude-libs,ALL
        -Wl,--no-undefined
        -Wl,-z,relro,-z,now
    )
elseif(PYGOSTTLS_OS STREQUAL "macos")
    # Рантайм C++ (libc++) входит в macOS и не вшивается. Неразрешённые символы
    # компоновщик macOS считает ошибкой и без отдельного параметра.
    target_link_options(pygosttls PRIVATE -Wl,-dead_strip)
endif()

if(PYGOSTTLS_OS STREQUAL "linux")
    # Наружу — только интерфейс include/pygosttls.h.
    target_link_options(pygosttls PRIVATE -Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/exports.map)
elseif(PYGOSTTLS_OS STREQUAL "macos")
    target_link_options(pygosttls PRIVATE
        -Wl,-exported_symbols_list,${CMAKE_CURRENT_SOURCE_DIR}/src/exports.macos)
endif()

set_target_properties(pygosttls PROPERTIES
    OUTPUT_NAME pygosttls
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/out/${PYGOSTTLS_TARGET}"
)
