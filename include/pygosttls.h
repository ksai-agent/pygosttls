/*
 * pygosttls — TLS-движок без ввода-вывода (sans-I/O) поверх msspi и КриптоПро CSP.
 *
 * Библиотека выполняет рукопожатие TLS, шифрование и расшифрование, но не
 * открывает сокеты: вызывающий код сам передаёт байты между сетью и движком.
 *
 *   сеть  --pygosttls_feed()-->       [ движок ]  --pygosttls_read()-->   приложение
 *   сеть  <--pygosttls_out_take()--   [ движок ]  <--pygosttls_write()--  приложение
 *
 * Этот заголовок — канонический источник двоичного интерфейса (ABI).
 * Привязка Python (python/pygosttls) выводится из него.
 *
 * Потоки: одно соединение используется одним потоком одновременно; разные
 * соединения можно использовать из разных потоков.
 */
#ifndef PYGOSTTLS_H_INCLUDED
#define PYGOSTTLS_H_INCLUDED

#include <stddef.h>
#include <stdint.h>

#if defined( _WIN32 )
#  if defined( PYGOSTTLS_BUILD )
#    define PYGOSTTLS_API __declspec( dllexport )
#  else
#    define PYGOSTTLS_API __declspec( dllimport )
#  endif
#else
#  define PYGOSTTLS_API __attribute__(( visibility( "default" ) ))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Версия ABI. Меняется при несовместимом изменении этого заголовка. */
#define PYGOSTTLS_ABI_VERSION 1

/* ---- Коды результата ---------------------------------------------------- */

#define PYGOSTTLS_OK          0   /* операция завершена */
#define PYGOSTTLS_ERROR      (-1) /* ошибка, подробности: pygosttls_last_error*() */
#define PYGOSTTLS_WANT_READ  (-2) /* нужны данные из сети: pygosttls_feed() и повтор */
#define PYGOSTTLS_EOF        (-3) /* сторона корректно закрыла TLS (close_notify) */

/* ---- Классы ошибок (pygosttls_last_error_kind) ------------------------------ */

#define PYGOSTTLS_E_NONE      0
#define PYGOSTTLS_E_ARGUMENT  1   /* неверный аргумент или порядок вызовов */
#define PYGOSTTLS_E_PROVIDER  2   /* криптопровайдер недоступен или отказал */
#define PYGOSTTLS_E_HANDSHAKE 3   /* рукопожатие отклонено */
#define PYGOSTTLS_E_VERIFY    4   /* сертификат сервера не прошёл проверку */
#define PYGOSTTLS_E_CERT      5   /* клиентский сертификат или ключ не найден */
#define PYGOSTTLS_E_IO        6   /* поток оборван или повреждён */
#define PYGOSTTLS_E_CLOSED    7   /* соединение уже закрыто */

/* ---- Журналирование ----------------------------------------------------- */

#define PYGOSTTLS_LOG_OFF     0
#define PYGOSTTLS_LOG_ERROR   1
#define PYGOSTTLS_LOG_WARN    2
#define PYGOSTTLS_LOG_INFO    3
#define PYGOSTTLS_LOG_DEBUG   4   /* шаги рукопожатия, размеры записей, параметры сеанса */
#define PYGOSTTLS_LOG_TRACE   5   /* + внутренние вызовы SSPI из msspi, заголовки записей TLS */

/*
 * Уровень общий для процесса. Начальное значение берётся из переменной
 * окружения PYGOSTTLS_LOG_LEVEL (off|error|warn|info|debug|trace или 0..5),
 * по умолчанию — warn.
 * Открытые данные приложения, ПИН-коды и пароли в журнал не выводятся
 * ни на одном уровне.
 */
PYGOSTTLS_API void pygosttls_log_set_level( int level );
PYGOSTTLS_API int  pygosttls_log_get_level( void );

/*
 * Приёмник журнала. NULL — вывод в stderr (по умолчанию).
 * Функция может вызываться из любого потока, использующего библиотеку.
 */
typedef void ( *pygosttls_log_fn )( int level, const char * message, void * arg );
PYGOSTTLS_API void pygosttls_log_set_sink( pygosttls_log_fn fn, void * arg );

/* ---- Сведения о библиотеке ---------------------------------------------- */

PYGOSTTLS_API int          pygosttls_abi_version( void );
PYGOSTTLS_API const char * pygosttls_version( void );     /* "0.4.2" */
PYGOSTTLS_API const char * pygosttls_build_info( void );  /* версия, msspi, целевая платформа */

/*
 * Проверяет, что криптопровайдер загружается и поддерживает TLS.
 * PYGOSTTLS_OK или PYGOSTTLS_ERROR; text (может быть NULL) получает пояснение.
 */
PYGOSTTLS_API int pygosttls_provider_check( char * text, size_t text_cap );

/* ---- Соединение --------------------------------------------------------- */

typedef struct pygosttls_conn pygosttls_conn;

/* Создаёт клиентское соединение. NULL при ошибке (нет провайдера, нет памяти). */
PYGOSTTLS_API pygosttls_conn * pygosttls_client_new( void );
PYGOSTTLS_API void         pygosttls_free( pygosttls_conn * c );

/* ---- Настройка (до первого pygosttls_handshake) ----------------------------- */

/* Имя сервера: SNI и проверка имени в сертификате. */
PYGOSTTLS_API int pygosttls_set_hostname( pygosttls_conn * c, const char * hostname );

/* Флаги проверки сертификата сервера. */
#define PYGOSTTLS_VERIFY_NONE        0  /* не проверять (только для стендов) */
#define PYGOSTTLS_VERIFY_PEER        1  /* цепочка, срок, назначение, имя — по умолчанию */
#define PYGOSTTLS_VERIFY_REVOCATION  2  /* дополнительно проверять отзыв (CRL/OCSP) */
#define PYGOSTTLS_VERIFY_OFFLINE     4  /* не обращаться в сеть при построении цепочки */
PYGOSTTLS_API int pygosttls_set_verify( pygosttls_conn * c, int flags );

/*
 * Версии протокола: 0x0301 (TLS 1.0) .. 0x0304 (TLS 1.3); 0 — значение по умолчанию.
 * По умолчанию минимальная версия — TLS 1.2, максимальная — старшая, которую
 * поддерживает провайдер (TLS 1.3); сервер выбирает старшую общую.
 * Версии ниже TLS 1.2 предлагаются, только если минимальная задана явно.
 */
PYGOSTTLS_API int pygosttls_set_versions( pygosttls_conn * c, int min_version, int max_version );

/* Наборы шифров: шестнадцатеричные идентификаторы через ':' — "C100:C101:C102". */
PYGOSTTLS_API int pygosttls_set_ciphers( pygosttls_conn * c, const char * ciphers );

/* ALPN: имена протоколов через ',' — "h2,http/1.1". */
PYGOSTTLS_API int pygosttls_set_alpn( pygosttls_conn * c, const char * protocols );

/*
 * Двусторонний TLS: клиентский сертификат из хранилища КриптоПро.
 *   ident — отпечаток SHA-1 (hex), идентификатор ключа (hex), строка из
 *           имени субъекта либо сам сертификат в DER/PEM;
 *   store — имя хранилища, NULL означает "MY";
 *   pin   — ПИН/пароль контейнера, NULL если не задан.
 * Сертификат отправляется, только если сервер его запросил, и только после
 * успешной проверки сертификата сервера (если проверка не отключена).
 */
PYGOSTTLS_API int pygosttls_set_client_cert( pygosttls_conn * c, const void * ident, size_t ident_len,
                                     const char * store, const char * pin );

/* Двусторонний TLS: сертификат и ключ из PFX (PKCS#12); ключ не сохраняется в контейнер. */
PYGOSTTLS_API int pygosttls_set_client_cert_pfx( pygosttls_conn * c, const void * pfx, size_t pfx_len,
                                         const char * password );

/* ---- Движок ------------------------------------------------------------- */

/*
 * Продвигает рукопожатие. PYGOSTTLS_OK — завершено и сертификат сервера проверен;
 * PYGOSTTLS_WANT_READ — отправьте pygosttls_out_take(), передайте ответ в pygosttls_feed()
 * и вызовите снова; PYGOSTTLS_ERROR — отказ.
 * После любого вызова движка нужно отправить в сеть всё из pygosttls_out_take().
 */
PYGOSTTLS_API int pygosttls_handshake( pygosttls_conn * c );

/* Зашифрованные байты из сети, кусками любого размера. */
PYGOSTTLS_API int pygosttls_feed( pygosttls_conn * c, const void * data, size_t len );
/* Сеть закрыла соединение (recv вернул 0). */
PYGOSTTLS_API int pygosttls_feed_eof( pygosttls_conn * c );

/* Зашифрованные байты для отправки в сеть. */
PYGOSTTLS_API size_t pygosttls_out_pending( pygosttls_conn * c );
PYGOSTTLS_API size_t pygosttls_out_take( pygosttls_conn * c, void * buf, size_t cap );

/*
 * Открытые данные приложения. Возвращает число зашифрованных байт или PYGOSTTLS_ERROR.
 * Данные шифруются целиком; результат меньше len возможен, только если len не
 * помещается в long, — тогда вызов повторяют для остатка.
 */
PYGOSTTLS_API long pygosttls_write( pygosttls_conn * c, const void * data, size_t len );
/* Возвращает число байт (> 0), PYGOSTTLS_WANT_READ, PYGOSTTLS_EOF или PYGOSTTLS_ERROR. */
PYGOSTTLS_API long pygosttls_read( pygosttls_conn * c, void * buf, size_t cap );
/* Число уже расшифрованных байт, доступных pygosttls_read() без новых данных сети. */
PYGOSTTLS_API size_t pygosttls_pending( pygosttls_conn * c );
/*
 * 1, если pygosttls_read() уже сейчас вернёт не PYGOSTTLS_WANT_READ: есть
 * расшифрованные или ещё не разобранные данные, сервер закрыл сеанс или поток,
 * либо соединение в состоянии ошибки. Для простаивающего соединения это значит,
 * что новый запрос по нему отправлять нельзя (как «сокет читается» у обычного TLS).
 */
PYGOSTTLS_API int pygosttls_readable( pygosttls_conn * c );

/* Формирует close_notify (забрать через pygosttls_out_take). */
PYGOSTTLS_API int pygosttls_shutdown( pygosttls_conn * c );

/* ---- Сведения о сеансе (после рукопожатия) ------------------------------ */

PYGOSTTLS_API int pygosttls_handshake_done( pygosttls_conn * c );

/* Указатели действительны до следующего вызова для того же соединения. */
PYGOSTTLS_API const char * pygosttls_get_protocol( pygosttls_conn * c );   /* "TLSv1.2" */
PYGOSTTLS_API const char * pygosttls_get_cipher( pygosttls_conn * c );     /* имя набора шифров */
PYGOSTTLS_API uint32_t     pygosttls_get_cipher_id( pygosttls_conn * c );  /* 0xC100 */
PYGOSTTLS_API const char * pygosttls_get_alpn( pygosttls_conn * c );       /* "" если не согласован */

/* Сертификаты сервера в DER, как прислал сервер: 0 — конечный. */
PYGOSTTLS_API size_t pygosttls_get_peer_cert_count( pygosttls_conn * c );
PYGOSTTLS_API int    pygosttls_get_peer_cert( pygosttls_conn * c, size_t index,
                                      const uint8_t ** der, size_t * der_len );

/* Результат проверки сертификата сервера: 0 — успех, иначе код CERT_E_... / TRUST_E_... */
PYGOSTTLS_API uint32_t pygosttls_get_verify_status( pygosttls_conn * c );

/* 1, если клиентский сертификат был отправлен серверу. */
PYGOSTTLS_API int pygosttls_client_cert_sent( pygosttls_conn * c );

/* ---- Ошибки ------------------------------------------------------------- */

PYGOSTTLS_API int          pygosttls_last_error_kind( pygosttls_conn * c );  /* PYGOSTTLS_E_* */
PYGOSTTLS_API uint32_t     pygosttls_last_error_code( pygosttls_conn * c );  /* код Windows/SSPI */
PYGOSTTLS_API const char * pygosttls_last_error_text( pygosttls_conn * c );

/* Ошибка последнего неудачного pygosttls_client_new() в текущем потоке. */
PYGOSTTLS_API const char * pygosttls_new_error_text( void );

#ifdef __cplusplus
}
#endif

#endif /* PYGOSTTLS_H_INCLUDED */
