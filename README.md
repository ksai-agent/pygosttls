# PyGOSTtls

TLS для Python-клиента HTTPS (httpx), выполняемый КриптоПро CSP через [msspi](https://github.com/deemru/msspi), включая ГОСТ TLS.

`libpygosttls` — разделяемая библиотека, которая выполняет рукопожатие TLS, шифрование и расшифрование, но не открывает сокеты. Байты между сетью и библиотекой переносит вызывающий код: в поставке это транспорт для httpx.

```
httpx.Client      ── pygosttls.HTTPTransport      ─┐
httpx.AsyncClient ── pygosttls.AsyncHTTPTransport ─┴─ httpcore ── TCP-сокет (штатный бэкенд httpcore)
                                                        │
                                                start_tls() заменён
                                                        │
                              pygosttls.TLSClient (ctypes) ── libpygosttls.so ── msspi ── КриптоПро CSP
```

OpenSSL в соединении не участвует.

Имена: пакет для pip — `PyGOSTtls` (pip сравнивает имена без учёта регистра), модуль Python — `pygosttls`, библиотека — `libpygosttls`, функции C — `pygosttls_*`.

## Возможности

- ГОСТ TLS 1.2 и TLS 1.3; версию выбирает согласование с сервером. TLS 1.0 и 1.1 — только по явному указанию.
- Односторонний TLS: сертификат сервера проверяется по хранилищам КриптоПро (цепочка, срок, назначение, имя).
- Двусторонний TLS: клиентский сертификат из хранилища КриптоПро (с ПИН-кодом контейнера или без) либо из файла PKCS#12.
- Синхронный и асинхронный клиент httpx (asyncio и trio), HTTP/1.1 и HTTP/2.
- Журнал с уровнями `off`, `error`, `warn`, `info`, `debug`, `trace`.
- Доступ к сертификату сервера, версии протокола и набору шифров.

## Проверенное состояние

Проверенные цели — `linux-amd64` и `linux-arm64`. Проверено с КриптоПро CSP 5.0.13860 (KC1) и msspi 1.0.10 против независимых от КриптоПро серверов на OpenSSL. Цель `linux-arm64` проверена под эмуляцией QEMU на сервере x86-64, а не на оборудовании arm64: набор тестов тот же, серверы при этом работают на родной архитектуре. Цель `macos-arm64` собирается на macOS, и с КриптоПро CSP на ней пройдены проверка загрузки и пример `examples/minimal.py`, но набором тестов она не проверена (см. «Сборка для macOS»).

| Что | Результат |
|---|---|
| ГОСТ TLS 1.2, наборы `C100` («Кузнечик»), `C101` («Магма»), `C102` (ГОСТ 28147-89) | работает с OpenSSL 3.0 + gost-engine из Debian |
| ГОСТ TLS 1.3 (RFC 9367), все четыре набора `C103`–`C106` («Кузнечик» и «Магма» в режиме MGM, варианты L и S): односторонний и двусторонний TLS, транспорты httpx, смена ключей по ходу сеанса | работает с OpenSSL 3.5.10 с патчами gost-engine + провайдер gostprov |
| Согласование версии: сервер с TLS 1.2 и 1.3, только 1.2, только 1.3 | выбирается старшая общая версия |
| Сервер только с TLS 1.0–1.1 | по умолчанию отказ (`protocol_version`); с `min_version="1.0"` соединение устанавливается |
| Двусторонний TLS (1.2 и 1.3): сертификат из хранилища по отпечатку, имени, DER; контейнер с ПИН-кодом; PKCS#12 | работает |
| `httpx.Client` и `httpx.AsyncClient` (asyncio, trio), HTTP/1.1 и HTTP/2, одновременные запросы, отмена и таймауты | работает; об одновременных запросах из потоков по HTTP/2 — см. «Ограничения» |
| Пакет, установленный из wheel: Python 3.13 и 3.9 с наименьшими объявленными версиями зависимостей | тот же набор тестов проходит |
| Отказы: недоверенный корень, чужое имя, нет клиентского сертификата, неверный ПИН, обрыв без `close_notify` | обнаруживаются |

Не проверено: ГОСТ TLS 1.3 с серверами других производителей (стенд ИнфоТеКС из тестов gost-engine был недоступен), проверка отзыва, ключи на токенах, другие дистрибутивы Linux, оборудование arm64 с КриптоПро CSP (только эмуляция; на оборудовании arm64 проверена лишь загрузка библиотеки), работа на macOS сверх проверки загрузки и примера `examples/minimal.py` (набор `tests/` на macOS не выполнялся), другие архитектуры и ОС.

## Сборка и проверка

Всё выполняется в Docker из корня проекта. Исключение — цели `macos-*`: контейнеров macOS не существует, поэтому они собираются на самой macOS (см. «Сборка для macOS»). На машине с Linux вне Docker по-прежнему ничего не собирается и не запускается.

Исходники msspi подключены подмодулем git, поэтому репозиторий клонируют с `--recursive`. В уже сделанном клоне, где каталог `third_party/msspi` пуст, их получают так:

```sh
git submodule update --init
```

1. Собрать библиотеку. Дистрибутив КриптоПро для сборки не нужен.

   ```sh
   docker build --platform linux/amd64 -f docker/build/linux.Dockerfile --target artifact \
       --output type=local,dest=dist/linux-amd64 .
   ```

   Для arm64 — `--platform linux/arm64` и `dest=dist/linux-arm64`; на сервере x86-64 для этого нужна эмуляция, см. «Сборка и проверка для arm64».

   Результат: `dist/linux-amd64/libpygosttls.so` и `libpygosttls.so.info` (хеш, зависимости, требуемая glibc). Сборка сама проверяет, что наружу видны только функции `pygosttls_*`, а зависимости ограничены glibc.

2. Собрать тестовый образ. Нужен дистрибутив КриптоПро CSP `linux-amd64_deb.tgz`; каталог с ним передаётся как контекст `csp`. В проект и в слои образа сам архив не копируется. Для сервера ГОСТ TLS 1.3 образ сам собирает OpenSSL с патчами gost-engine (исходники берутся с GitHub, версии закреплены в `docker/test.Dockerfile`); первая сборка занимает несколько минут.

   ```sh
   docker build -f docker/test.Dockerfile --build-context csp="$HOME/shared" -t pygosttls-test .
   ```

3. Запустить тесты и пример.

   ```sh
   docker run --rm -v "$PWD":/work:ro pygosttls-test sh tests/run.sh
   ```

   Успех — последняя строка `== ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ` и код возврата 0. Сценарий создаёт одноразовые ключи, поднимает ГОСТ-серверы TLS 1.2 и TLS 1.3 на OpenSSL, выполняет `tests/test_*.py` и примеры из `examples/`. Здесь проверяется дерево проекта: пакет из `python/`, библиотека из `dist/linux-amd64/`.

4. Собрать wheel — пакет для pip с библиотекой внутри — и проверить его установленным.

   ```sh
   docker build --platform linux/amd64 -f docker/build/linux.Dockerfile --target wheel \
       --output type=local,dest=dist/wheels .
   docker run --rm -v "$PWD":/work:ro pygosttls-test sh tests/run.sh --wheel
   ```

   Результат: `dist/wheels/pygosttls-<версия>-py3-none-manylinux_2_28_x86_64.whl` и файл `.info` рядом (хеш, метка, зависимости). Сборка проверяет, что в wheel лежит та же библиотека, что и в `dist/linux-amd64/`, и что метка платформы не обещает больше, чем библиотека умеет. С `--wheel` сценарий ставит wheel через pip и выполняет те же тесты и примеры по установленному пакету; дерево проекта в путях поиска не участвует.

   Нижние границы версий Python и зависимостей, объявленные в `pyproject.toml`, проверяются тем же прогоном на втором образе стенда:

   ```sh
   docker build -f docker/test.Dockerfile --build-context csp="$HOME/shared" -t pygosttls-test-min \
       --build-arg BASE_IMAGE=python:3.9-slim-bookworm \
       --build-arg GOST_OPENSSL_BASE=python:3.13-slim-bookworm \
       --build-arg PIP_PACKAGES="httpx==0.27.0 httpcore==1.0.0 anyio==4.0.0 h2==4.0.0 trio==0.22.2" .
   docker run --rm -v "$PWD":/work:ro pygosttls-test-min sh tests/run.sh --wheel
   ```

   Отладка при поднятых серверах: `sh tests/run.sh --exec <команда>`, например `--exec python examples/minimal.py https://localhost:8451/info --log debug`.

5. По желанию — тот же набор под AddressSanitizer и UBSan:

   ```sh
   docker build -f docker/sanitize.Dockerfile -t pygosttls-sanitize .
   docker run --rm -v "$PWD":/work:ro pygosttls-sanitize
   ```

Демонстрационная лицензия КриптоПро CSP действует ограниченное время с момента установки, то есть со сборки образа `pygosttls-test`.

### Проверка загрузки без КриптоПро CSP

Там, где КриптоПро CSP нет (сборочная машина, GitHub Actions), проверяется то, что возможно без него: wheel ставится через pip в чистое окружение, библиотека загружается, сообщает версию и цель, привязка Python соответствует `include/pygosttls.h`, а отсутствие криптопровайдера даёт ошибку провайдера, а не сбой.

```sh
docker run --rm --platform linux/amd64 -v "$PWD":/work:ro -w /work python:3.13-slim-bookworm sh tests/smoke.sh
```

Успех — последняя строка `== ЗАГРУЗКА ПРОВЕРЕНА`. Зависимости пакета берутся из индекса пакетов, сам пакет — только из `dist/wheels/`. Рукопожатие TLS здесь не выполняется: это не замена `tests/run.sh`.

### Обновление msspi

Репозиторий хранит коммит msspi, из которого собирается библиотека; сам по себе он не меняется. Подмодуль следит за веткой `master` исходного проекта и переводится на её вершину командой:

```sh
git submodule update --remote third_party/msspi
```

После этого пересобирают библиотеку и wheel для каждой цели и повторяют проверки из этого раздела. Если они пройдены, новый коммит msspi фиксируют (`git add third_party/msspi`) и повышают версию в `VERSION`. Вернуться к записанному коммиту — `git submodule update third_party/msspi`.

## Использование

Нужны: установленный КриптоПро CSP и пакет PyGOSTtls. Wheel собирается командой из раздела «Сборка и проверка» и ставится через pip вместе с зависимостями (httpx, httpcore, anyio):

```sh
pip install dist/wheels/pygosttls-0.4.2-py3-none-manylinux_2_28_x86_64.whl
pip install "PyGOSTtls[http2] @ file://$PWD/dist/wheels/pygosttls-0.4.2-py3-none-manylinux_2_28_x86_64.whl"   # с HTTP/2 (пакет h2)
pip install --no-index --find-links dist/wheels PyGOSTtls   # pip сам выберет wheel своей архитектуры; зависимости должны быть уже установлены
```

Для arm64 файл называется `pygosttls-0.4.2-py3-none-manylinux_2_28_aarch64.whl`, для macOS на Apple Silicon — `pygosttls-0.4.2-py3-none-macosx_11_0_arm64.whl` (macOS 11 и новее; цель тестами не проверена, см. «Сборка для macOS»).

Имя файла wheel по стандарту пишется строчными буквами; установленный пакет pip показывает как `PyGOSTtls`. Wheel рассчитан на Linux x86-64 или arm64 с glibc 2.28 и новее (по версии glibc это Debian 10+, Ubuntu 18.10+, RHEL 8+, Astra Linux 1.7+; установка проверена только в Debian 12) и на Python 3 не ниже 3.9: библиотека загружается через ctypes и от версии интерпретатора не зависит. В индексе пакетов (PyPI) пакет не опубликован.

Проверено на двух наборах версий: Python 3.13, httpx 0.29.0, httpcore 1.0.9, anyio 4.16.0, h2 4.4.1, trio 0.35.0 и Python 3.9, httpx 0.27.0, httpcore 1.0.0, anyio 4.0.0, h2 4.0.0, trio 0.22.2.

```python
import httpx
import pygosttls

# Односторонний TLS
with httpx.Client(transport=pygosttls.HTTPTransport()) as client:
    print(client.get("https://example.ru/").status_code)

# Двусторонний TLS: сертификат из хранилища КриптоПро
transport = pygosttls.HTTPTransport(
    client_cert="6138c68f2adcdf13b7cea54901918a3513d93807",  # отпечаток SHA-1
    client_cert_pin="1234",                                   # если контейнер защищён
)
with httpx.Client(transport=transport) as client:
    client.get("https://example.ru/")
```

Асинхронный клиент — те же параметры, транспорт `AsyncHTTPTransport`:

```python
import asyncio
import httpx
import pygosttls

async def main():
    transport = pygosttls.AsyncHTTPTransport(client_cert="6138c68f...", http2=True)
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.get("https://example.ru/")
        print(response.status_code, response.http_version)

asyncio.run(main())
```

Готовые примеры с параметрами командной строки: [examples/minimal.py](examples/minimal.py) и [examples/async_minimal.py](examples/async_minimal.py).

### Асинхронный режим

- Работает под asyncio и trio (через anyio — зависимость httpx).
- Шаги рукопожатия выполняются в рабочем потоке: провайдер проверяет цепочку сертификатов и обращается к ключу клиента, что может занять заметное время (носитель ключа, загрузка списков отзыва). Цикл событий на это время не блокируется.
- Шифрование и расшифрование данных выполняются в цикле событий порциями не больше 256 КиБ.
- Отмена задачи и таймаут не портят клиент: прерванное соединение закрывается, остальные продолжают работать.

### HTTP/2

`http2=True` у любого из транспортов: серверу через ALPN предлагаются `h2` и `http/1.1`, и если он выбрал `h2`, запросы идут по HTTP/2 в одном соединении. С сервером без HTTP/2 соединение идёт по HTTP/1.1. Без `http2=True` расширение ALPN не отправляется, как и раньше.

#### Потоки и HTTP/2

Синхронный клиент с `http2=True` ведёт все запросы к серверу в одном соединении. Если такие запросы идут из нескольких потоков одновременно, соединение изредка рвётся или запрос ждёт до таймаута чтения. Причина выше TLS: httpcore (проверено на 1.0.0 и 1.0.9) обращается к объекту соединения библиотеки h2 из нескольких потоков без общей блокировки, а h2 на это не рассчитана — [в её документации](https://github.com/python-hyper/h2/blob/master/docs/source/advanced-usage.rst) прямо сказано, что `H2Connection` не потокобезопасен. Итог — три гонки:

- кадры HTTP/2, подготовленные одним потоком, пока другой забирает буфер отправки, теряются или уходят в сеть дважды. Потерянный `HEADERS` — запрос без ответа до таймаута чтения; повторный `HEADERS` — сброс потока HTTP/2 (`STREAM_CLOSED`) и разрыв соединения сервером;
- два одновременно начатых запроса получают один номер потока HTTP/2;
- поток, ждущий окно отправки (тело запроса больше окна, 64 КиБ), читает сеть, даже если окно уже получил другой поток, и ждёт до таймаута чтения.

Разработчикам httpcore это известно: на 2026-12-30 запрос на исправление [encode/httpcore#1118](https://github.com/encode/httpcore/pull/1118) открыт и не принят. pygosttls внутренности httpcore не меняет.

Проверить, на чьей стороне сбой, можно инструментом `tests/h2_threads.py`: он повторяет нагрузку теста и сверяет буфер отправки h2 — дошли ли кадры до TLS по одному разу.

```sh
docker run --rm -v "$PWD":/work:ro pygosttls-test sh tests/run.sh --exec \
    python tests/h2_threads.py pygosttls 8451 40 --switch 0.00001          # httpcore как есть
docker run --rm -v "$PWD":/work:ro pygosttls-test sh tests/run.sh --exec \
    python tests/h2_threads.py pygosttls 8451 40 --switch 0.00001 --lock   # состояние h2 под блокировкой
```

`--switch` уменьшает интервал переключения потоков интерпретатора, чтобы редкая гонка проявлялась часто. Во всех сбойных повторах кадры были потеряны или продублированы, а с блокировкой сбоев не было. Тест `test_threads_share_one_connection` проверяет именно TLS под такой нагрузкой, поэтому обходит все три гонки на своей стороне (`SerializedH2` в `tests/common.py`, запросы начинаются по одному, малые тела запросов).

### Версии TLS

По умолчанию клиент предлагает TLS 1.2 и TLS 1.3, и сервер выбирает старшую общую. TLS 1.0 и 1.1 по умолчанию выключены: с сервером, который умеет только их, рукопожатие завершается ошибкой `TLSHandshakeError` (оповещение `protocol_version`). Границы задаются параметрами `min_version` и `max_version`:

```python
pygosttls.HTTPTransport(max_version="1.2")   # без TLS 1.3
pygosttls.HTTPTransport(min_version="1.3")   # только TLS 1.3
pygosttls.HTTPTransport(min_version="1.0")   # разрешить TLS 1.0 и 1.1 (старые серверы)
```

Верхняя граница ниже TLS 1.2 требует явной нижней: `max_version="1.1"` без `min_version` — ошибка `ValueError`.

Наборы шифров ГОСТ для TLS 1.3 (RFC 9367) — у TLS 1.2 они другие, `0xC100`–`0xC102`:

| Код | Имя | Шифр |
|---|---|---|
| `0xC103` | `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L` | «Кузнечик», MGM |
| `0xC104` | `TLS_GOSTR341112_256_WITH_MAGMA_MGM_L` | «Магма», MGM |
| `0xC105` | `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S` | «Кузнечик», MGM, ключи меняются чаще |
| `0xC106` | `TLS_GOSTR341112_256_WITH_MAGMA_MGM_S` | «Магма», MGM, ключи меняются чаще |

По умолчанию клиент предлагает все четыре, и набор выбирает сервер. Параметр `ciphers` ограничивает список: `ciphers=[0xC105]` — только этот набор; в нём можно перечислить и наборы TLS 1.2. Согласованный набор — `TLSClient.cipher` и `cipher_id`.

Особенности TLS 1.3:

- Клиент завершает рукопожатие раньше, чем сервер проверит его сертификат. Поэтому отказ сервера («нет клиентского сертификата», «сертификат отклонён») приходит при первом чтении ответа: `httpx.ReadError` вместо `httpx.ConnectError`. В атрибуте `tls_error` по-прежнему `TLSHandshakeError`.
- КриптоПро CSP сам, без явного указания версий, TLS 1.3 не предлагает; pygosttls включает его всегда. Если сервер или промежуточное устройство не переносит приветствие TLS 1.3, задайте `max_version="1.2"`.

### Поиск библиотеки

`python/pygosttls/_loader.py` ищет библиотеку по порядку:

1. путь из переменной окружения `PYGOSTTLS_LIBRARY`;
2. `pygosttls/lib/<цель>/` внутри пакета — так она лежит в wheel;
3. `dist/<цель>/` в дереве проекта.

Без установки пакет подключается из дерева проекта: `PYTHONPATH=<проект>/python`.

### Параметры TLS

Параметры `pygosttls.HTTPTransport(...)`, `pygosttls.AsyncHTTPTransport(...)` и `pygosttls.TLSClient(имя, ...)` — поля `pygosttls.TLSConfig`:

| Параметр | Назначение |
|---|---|
| `verify` | Проверять сертификат сервера. По умолчанию `True`; `False` — только для стендов |
| `check_revocation`, `verify_offline` | Проверять отзыв; не обращаться в сеть при построении цепочки |
| `client_cert` | Клиентский сертификат в хранилище: отпечаток SHA-1, идентификатор ключа, часть имени субъекта либо сам сертификат (DER/PEM) |
| `client_cert_store` | Имя хранилища, по умолчанию `MY` |
| `client_cert_pin` | ПИН-код контейнера. Не задан — используется пустой |
| `client_pfx`, `client_pfx_password` | Клиентский сертификат и ключ из PKCS#12 (содержимое файла) |
| `min_version`, `max_version` | Границы версий: `"1.0"`–`"1.3"`; по умолчанию от TLS 1.2 до старшей, которую умеет провайдер |
| `ciphers` | Наборы шифров: `[0xC100, 0xC101]` для TLS 1.2, `[0xC103]` для TLS 1.3 |
| `alpn` | Протоколы ALPN; с `http2=True` по умолчанию `["h2", "http/1.1"]` |

Параметры самих транспортов: `http1`, `http2`, `limits` (`httpx.Limits`), `retries`, `local_address`, `tcp_backend` (свой бэкенд httpcore для открытия TCP).

Сертификат сервера должен быть доверенным для КриптоПро: корень устанавливается в его хранилище, например `certmgr -install -store mRoot -file ca.crt`.

### Сведения о соединении и ошибки

```python
with client.stream("GET", url) as response:
    tls = response.extensions["network_stream"].get_extra_info("pygosttls")
    tls.protocol, tls.cipher, tls.cipher_id   # "TLSv1.3", имя набора, 0xC103
    tls.peer_certificate                       # сертификат сервера, DER
    tls.client_cert_sent                       # отправлен ли клиентский сертификат
```

Отказ TLS приходит как исключение httpx (`httpx.ConnectError`, `httpx.ReadError`). Причина — в его атрибуте `tls_error`: объект `pygosttls.TLSError` с полями `kind` и `code` (код Windows/SSPI). Подклассы: `TLSVerifyError`, `TLSCertificateError`, `TLSHandshakeError`, `TLSIOError`, `TLSProviderError`.

### Журнал

```python
pygosttls.set_log_level("debug")   # off, error, warn (по умолчанию), info, debug, trace
pygosttls.log_to_logging()         # направить в модуль logging, логгер "pygosttls"
```

Начальный уровень задаёт переменная окружения `PYGOSTTLS_LOG_LEVEL`. По умолчанию журнал пишется в stderr.

- `debug`: шаги рукопожатия, сообщения TLS до шифрования, оповещения сервера, параметры сеанса, проверка сертификата.
- `trace`: дополнительно заголовки записей TLS и внутренние вызовы SSPI из msspi.

Открытые данные приложения, ПИН-коды и пароли в журнал не попадают ни на одном уровне.

### Без httpx

`pygosttls.TLSClient` — сам движок: байты на входе, байты на выходе.

```python
tls = pygosttls.TLSClient("example.ru")
tls.start_handshake()
sock.sendall(tls.data_to_send())
while not tls.handshake_done:
    tls.receive_data(sock.recv(65536))   # b"" — сеть закрыла соединение
    sock.sendall(tls.data_to_send())

tls.write(b"GET / HTTP/1.1\r\nHost: example.ru\r\n\r\n")
sock.sendall(tls.data_to_send())
data = tls.read()                         # b"" — данных пока нет; tls.eof — сеанс закрыт
```

Интерфейс C описан в [include/pygosttls.h](include/pygosttls.h) — это канон двоичного интерфейса, привязка Python выводится из него.

## Ограничения

- Только клиент; без прокси.
- Возобновление сеансов TLS 1.3 для соединений с клиентским сертификатом не используется: каждое такое соединение выполняет полное рукопожатие.
- `TLSClient` используется одним потоком одновременно; разные соединения — из разных потоков. Транспорты httpx это обеспечивают сами. Поток TLS транспорта (`TLSStream`, `AsyncTLSStream`) допускает одновременные чтение и запись из разных потоков или задач.
- Один синхронный `httpx.Client` с `http2=True` нельзя делить между потоками для одновременных запросов. Причина в httpcore, а не в TLS, и с обычным `httpx.HTTPTransport` происходит то же самое; подробности и способ проверки — в разделе «Потоки и HTTP/2». Для одновременных запросов по HTTP/2 подходит `AsyncClient`; синхронному клиенту в потоках — HTTP/1.1 (отдельное соединение на поток) или свой клиент на каждый поток.
- Обрыв TCP без `close_notify` считается ошибкой (`TLSIOError`), а не концом данных.

## Устройство

| Путь | Назначение |
|---|---|
| `include/pygosttls.h` | Канон интерфейса C и ABI |
| `src/pygosttls.cpp` | Движок: рукопожатие, шифрование, проверка сертификатов поверх msspi |
| `src/trace.cpp`, `src/errors.cpp`, `src/log.cpp` | Разбор записей TLS для журнала, расшифровка кодов, журнал |
| `src/msspi_unit.cpp` | Сборка msspi без изменения его исходников; перенаправление его журнала |
| `src/platform.h`, `src/platform/` | Граница ОС |
| `src/exports.map`, `src/exports.macos` | Списки экспортируемых символов для компоновщиков Linux и macOS |
| `third_party/msspi/` | Исходники msspi: подмодуль git на [deemru/msspi](https://github.com/deemru/msspi), ветка `master`; коммит записан в репозитории (`git submodule status`), исходники не изменяются |
| `cmake/targets.cmake` | Канонический перечень целевых платформ |
| `docker/build/linux.Dockerfile` | Сборочное окружение Linux: библиотека (`--target artifact`) и wheel (`--target wheel`); архитектуру задаёт `--platform` |
| `docker/build/check-artifact.sh`, `check-wheel.py` | Проверки собранной библиотеки и wheel |
| `docker/build/wheel-requirements.txt` | Версии инструментов упаковки wheel, общие для всех целей |
| `macos/` | Сборка для macOS: `build.sh` — библиотека и wheel, `check-artifact.sh` — проверка библиотеки, `Brewfile` — инструменты |
| `.github/workflows/build.yml`, `ci/bundle.py` | Сборка всех целей в GitHub Actions и комплект релиза |
| `pyproject.toml`, `setup.py` | Описание пакета PyGOSTtls для pip; `setup.py` ставит на wheel метку платформы |
| `VERSION` | Канон версии библиотеки и пакета |
| `python/pygosttls/` | Привязка ctypes, `TLSClient`, транспорты httpx: `transport.py` (синхронный), `async_transport.py` (асинхронный) |
| `examples/` | Минимальные примеры: синхронный и асинхронный |
| `tests/` | Стенд и тесты: `run.sh` — прогон, `make-pki.sh` — тестовые ключи, `install-pki.sh` — их установка в КриптоПро CSP, `smoke.sh` — проверка загрузки без КриптоПро CSP, `h2_threads.py` — опыт с потоками и HTTP/2, `server.py` — сервер |
| `LICENSE` | Лицензия MIT |
| `docker/test.Dockerfile` | Образ стенда: КриптоПро CSP и два независимых сервера ГОСТ TLS на OpenSSL; параметрами сборки задаются версии Python и зависимостей |

Существенные решения:

- **Транспорты передают httpcore пустой контекст `ssl`.** Иначе httpcore на каждое новое соединение создаёт контекст OpenSSL и загружает системные сертификаты, хотя pygosttls его не использует: новое соединение с запросом занимало на стенде 51 мс вместо 3,5 мс, а в асинхронном режиме эта работа шла в цикле событий. Тест `test_no_openssl_context_per_connection`.
- **Чтение из потока TLS не ждёт запись.** Поток или задача, занятые записью, могут стоять в сокете, пока сервер не дождётся, что его ответ прочитают; если бы чтение ждало очереди на отправку, обе стороны ждали бы друг друга до таймаута. Поэтому всё, что движок подготовил к отправке, отправляет владелец очереди, а освободив её, проверяет, не появилось ли новое. После оборванной отправки в соединение не пишет никто. Тесты — `tests/test_stream.py`.
- **msspi собирается с `MSSPI_USE_CAPIX`**: библиотеки КриптоПро загружаются во время выполнения, поэтому `libpygosttls.so` не связана с ними при сборке и не содержит их кода.
- **Сертификат сервера проверяется всегда явно.** msspi проверку не выполняет сам, её делает pygosttls после рукопожатия; до успешной проверки данные приложения не отправляются.
- **Клиентский сертификат отдаётся только проверенному серверу**: он загружается в обратном вызове msspi после проверки сертификата сервера и только если сервер его запросил.
- **TLS 1.3 включается явно.** Без указания версий КриптоПро CSP предлагает только TLS 1.0–1.2, поэтому pygosttls всегда передаёт провайдеру границы версий; по умолчанию — от TLS 1.2 до старшей поддерживаемой. Нижняя граница по умолчанию — константа `DEFAULT_MIN_VERSION` в `src/pygosttls.cpp`.
- **Учётные данные без сертификата не используются повторно после сеанса TLS 1.3, в котором сервер сертификат не запросил.** Иначе провайдер предлагает возобновить этот сеанс, и если сервер вместо возобновления запрашивает сертификат, рукопожатие падает (`SEC_E_UNKNOWN_CREDENTIALS`) — для каждого следующего соединения. Подробности — в `src/pygosttls.cpp`, раздел «Поколения учётных данных»; тест `test_certificate_requested_after_session_without_request`.
- **Соединение, закрытое сервером, не используется повторно**, даже если `close_notify` был прочитан вместе с предыдущим ответом и сокет «молчит»: транспорты спрашивают об этом движок (`TLSClient.readable`).
- **Обрыв TCP при чтении транспорты передают движку**, а не сообщают как ошибку сокета: движок отличает усечение данных от отказа сервера, уже принятого в зашифрованном виде (тест `test_tcp_reset_is_reported_as_tls_truncation`).
- **ПИН-код проверяется при каждом новом соединении.** КриптоПро запоминает ПИН в пределах процесса, а msspi при отказе повторяет запрос учётных данных, поэтому pygosttls всегда передаёт ПИН явно (пустой, если не задан) и включает самопроверку ключа msspi. Это покрыто тестом `test_pin_is_required_and_checked`.

## Другие архитектуры и ОС

Имя цели — `<ос>-<архитектура>`, например `linux-arm64`. От него зависят каталог `dist/<цель>/`, сборочный образ и поиск библиотеки в Python. Соответствие таблиц сборки и загрузчика проверяет `tests/test_abi.py`.

### Сборка и проверка для arm64

На сервере arm64 всё выполняется так же, как для amd64, с `--platform linux/arm64`. На сервере x86-64 контейнеры arm64 работают через эмуляцию QEMU. Её один раз включают в Docker (действует до перезагрузки сервера; отключается той же командой с `--uninstall qemu-aarch64`):

```sh
docker run --privileged --rm tonistiigi/binfmt --install arm64
```

Библиотека, wheel и клиентская часть стенда. Нужен дистрибутив КриптоПро CSP для arm64, `linux-arm64_deb.tgz`:

```sh
docker build --platform linux/arm64 -f docker/build/linux.Dockerfile --target artifact \
    --output type=local,dest=dist/linux-arm64 .
docker build --platform linux/arm64 -f docker/build/linux.Dockerfile --target wheel \
    --output type=local,dest=dist/wheels .
docker build --platform linux/arm64 -f docker/test.Dockerfile --target client \
    --build-context csp="$HOME/shared" --build-arg CSP_ARCHIVE=linux-arm64_deb.tgz -t pygosttls-test-arm64 .
```

Тесты: серверы от архитектуры клиента не зависят и работают в образе `pygosttls-test` родной архитектуры, а под эмуляцией — только клиент. Контейнеры делят сеть и каталог тестовых ключей:

```sh
docker run -d --rm --name pygosttls-servers -v "$PWD":/work:ro -v /tmp/pygosttls-pki \
    pygosttls-test sh tests/run.sh --servers
docker run --rm --platform linux/arm64 --network container:pygosttls-servers \
    --volumes-from pygosttls-servers:ro pygosttls-test-arm64 sh tests/run.sh --client --wheel
docker stop pygosttls-servers
```

Без `--wheel` проверяется дерево проекта (`dist/linux-arm64/`). Под эмуляцией прогон занимает несколько минут.

### Сборка для macOS

Цель `macos-arm64` — macOS на Apple Silicon. Она собирается на самой macOS: контейнеров macOS не существует, поэтому это исключение из правила «всё в Docker». Нужны Xcode Command Line Tools (`xcode-select --install`) и Homebrew; дистрибутив КриптоПро CSP для сборки не нужен.

```sh
brew bundle --file macos/Brewfile   # один раз: cmake и python
sh macos/build.sh                   # библиотека и wheel
sh tests/smoke.sh                   # загрузка без КриптоПро CSP
```

Результат: `dist/macos-arm64/libpygosttls.dylib` с файлом `.info` и `dist/wheels/pygosttls-<версия>-py3-none-macosx_11_0_arm64.whl` с файлом `.info`. Сборка сама проверяет, что наружу видны только функции `pygosttls_*`, что зависимости ограничены системными `libc++` и `libSystem`, а метка wheel соответствует библиотеке. Отличия от Linux:

- рантайм C++ не вшивается: `libc++` входит в macOS;
- библиотека подписывается подписью ad hoc: без подписи macOS на Apple Silicon код не загружает;
- самая старая поддерживаемая macOS — 11.0, она задана в `CMakeLists.txt`; метку wheel `macosx_11_0_arm64` сборка читает из самой библиотеки;
- побайтно та же библиотека получается только тем же компилятором и SDK — их версии записаны в `.info`.

Состояние цели:

- проверено, что исходники компилируются и компонуются под macOS arm64: кросс-компилятором (clang из zig 0.17.1) в контейнере Linux получается библиотека с теми же 39 функциями `pygosttls_*`, что и для Linux. Эта библиотека не поставляется;
- на macOS с Apple Silicon выполнены сборка (`macos/build.sh` вместе с `macos/check-artifact.sh`) и проверка загрузки (`tests/smoke.sh`), а с установленным КриптоПро CSP — пример `examples/minimal.py`: провайдер доступен, TLS 1.2 и 1.3, наборы шифров ГОСТ на месте. Эта сборка вошла в релиз 0.4.2. В GitHub Actions задание `macos-arm64` пока ни разу не дождалось раннера;
- **тестами цель не проверена**: набор `tests/` на macOS не выполнялся, поэтому её нет в `PYGOSTTLS_VERIFIED_TARGETS` и сборка печатает об этом предупреждение. Для проверки нужен Mac с КриптоПро CSP для macOS, а `tests/run.sh` пока рассчитан на Linux.

### Сборка в GitHub Actions и релиз

Рабочий процесс `.github/workflows/build.yml` запускается при отправке в `main`, для запросов на слияние и по метке версии. Он собирает библиотеку и wheel для `linux-amd64`, `linux-arm64` (тем же `docker/build/linux.Dockerfile`, arm64 — на раннере arm64 без эмуляции) и `macos-arm64` (`macos/build.sh`), для каждой цели выполняет `tests/smoke.sh` и складывает комплект релиза.

Тестов с КриптоПро CSP в GitHub Actions нет: дистрибутив нельзя хранить в открытом репозитории. Поэтому сборка там подтверждает состав библиотек и wheel и их загрузку, а работу TLS — только прогон `tests/run.sh` на стенде. Библиотеки и wheel для Linux в GitHub Actions получаются побайтно теми же, что и локально, то есть теми же, что проходят тесты на стенде.

Релиз создаётся по метке, равной `v` и версии из `VERSION`:

```sh
git tag "v$(cat VERSION)"
git push origin "v$(cat VERSION)"
```

Рабочий процесс собирает все цели и создаёт **черновик** релиза: его видит только владелец репозитория и публикует сам после просмотра. В релиз входят wheel каждой цели, архивы `pygosttls-<версия>-<цель>.tar.gz` (библиотека, её `.info`, `include/pygosttls.h`, лицензии) и `SHA256SUMS`; в описании для каждой цели сказано, проверена ли она тестами. Если метка не равна версии или сборка любой цели завершилась ошибкой, релиз не создаётся.

Раннеров macOS у GitHub бывает мало: задание `macos-arm64` может четверть часа ждать машину и быть отменено, так и не начавшись. Сборку Linux это не останавливает: комплект и черновик релиза тогда получаются без `macos-arm64`, и в описании релиза это сказано прямо. Чтобы цель вошла в релиз, в запуске перезапускают неудавшиеся задания (Re-run failed jobs) до создания черновика либо добавляют её файлы в черновик вручную: цель собирают на Mac из коммита метки, её `dist/macos-arm64/` и wheel кладут в `dist/` рядом с файлами Linux из запуска и собирают комплект заново с параметром `--external macos-arm64` — описание релиза тогда говорит, что цель собрана отдельно.

Комплект релиза собирается и локально, из готового `dist/`:

```sh
docker run --rm -v "$PWD":/work -w /work python:3.13-slim-bookworm \
    python ci/bundle.py --dist dist --out release
```

### Новая архитектура или ОС

Новая архитектура для Linux:

1. убедиться, что архитектура есть в таблицах `cmake/targets.cmake` и `python/pygosttls/_loader.py`;
2. собрать библиотеку и wheel тем же `docker/build/linux.Dockerfile` с нужным `--platform`: имя цели даёт CMake, метку платформы wheel сборка выводит из glibc и архитектуры сборочной базы. Если для архитектуры нет образа AlmaLinux 8, нужен свой сборочный файл;
3. собрать клиентскую часть стенда с дистрибутивом КриптоПро для этой архитектуры и выполнить `tests/run.sh` и `tests/run.sh --wheel` (как для arm64);
4. после успешного прогона добавить цель в `PYGOSTTLS_VERIFIED_TARGETS` в `cmake/targets.cmake`.

На каждую цель собирается свой wheel с одной библиотекой внутри; pip сам выбирает подходящий по метке платформы. Описание пакета (`pyproject.toml`, `setup.py`) от цели не зависит.

Новая ОС дополнительно требует:

1. реализации функций `src/platform.h` в `src/platform/` и ветки в `cmake/targets.cmake`;
2. способа ограничить экспорт символов (аналог `src/exports.map` и `src/exports.macos`);
3. своей сборки и проверки результата (по образцу `macos/`), если ОС нельзя собрать в Docker;
4. для Windows — перенаправления журнала msspi в `src/msspi_unit.cpp` (сейчас оно сделано только для POSIX).

msspi сам выбирает реализацию SSPI и пути к библиотекам КриптоПро по платформе (Windows, Linux, macOS; amd64, arm64, e2k и другие).

## Лицензия

MIT, см. [LICENSE](LICENSE). В библиотеку вшит msspi (тоже MIT, `third_party/msspi/LICENSE`); обе лицензии входят в wheel. КриптоПро CSP в поставку не входит и лицензируется отдельно.
