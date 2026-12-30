// Реализация границы платформы для POSIX (Linux, macOS, BSD).
#include "../platform.h"

#include <cstdio>
#include <ctime>
#include <strings.h>
#include <sys/time.h>
#include <unistd.h>

#if defined( __linux__ )
#include <sys/syscall.h>
#else
#include <pthread.h>
#endif

namespace pygosttls {
namespace platform {

bool strcaseeq( const char * a, const char * b )
{
    return strcasecmp( a, b ) == 0;
}

void format_time( char * buf, size_t cap )
{
    struct timeval tv;
    gettimeofday( &tv, nullptr );

    struct tm tm;
    localtime_r( &tv.tv_sec, &tm );

    char date[24];
    strftime( date, sizeof( date ), "%Y-%m-%d %H:%M:%S", &tm );
    snprintf( buf, cap, "%s.%03d", date, (int)( tv.tv_usec / 1000 ) );
}

unsigned long thread_id()
{
#if defined( __linux__ )
    return (unsigned long)syscall( SYS_gettid );
#else
    return (unsigned long)(size_t)pthread_self();
#endif
}

} // namespace platform
} // namespace pygosttls
