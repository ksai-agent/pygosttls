// Единица трансляции msspi.
//
// Исходник third_party/msspi не изменяется. Здесь задаются только параметры
// его сборки и перенаправляется его журнал: msspi пишет в syslog, а pygosttls
// направляет эти сообщения в собственный журнал (уровень TRACE).
//
// MSSPI_USE_CAPIX: библиотеки КриптоПро CSP загружаются во время выполнения
// (dlopen), поэтому для сборки pygosttls дистрибутив КриптоПро не нужен.

#if !defined( _WIN32 )

#include <syslog.h> // подключить до подмены имён: настоящие объявления остаются нетронутыми

extern "C" void pygosttls_msspi_log( int priority, const char * format, ... );

#define syslog pygosttls_msspi_log
#define openlog( ident, option, facility ) ( (void)0 )
#define closelog() ( (void)0 )
#define MSSPI_LOGGER

#endif // !_WIN32 — в Windows msspi пишет в журнал событий, перенаправление не реализовано

#include "../third_party/msspi/src/msspi.cpp"
