#include "log.h"

#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include "platform.h"

namespace pygosttls {

static int level_from_env()
{
    const char * v = std::getenv( "PYGOSTTLS_LOG_LEVEL" );
    if( !v || !*v )
        return PYGOSTTLS_LOG_WARN;

    static const struct { const char * name; int level; } names[] = {
        { "off", PYGOSTTLS_LOG_OFF },     { "none", PYGOSTTLS_LOG_OFF },
        { "error", PYGOSTTLS_LOG_ERROR }, { "warn", PYGOSTTLS_LOG_WARN },
        { "warning", PYGOSTTLS_LOG_WARN },{ "info", PYGOSTTLS_LOG_INFO },
        { "debug", PYGOSTTLS_LOG_DEBUG }, { "trace", PYGOSTTLS_LOG_TRACE },
    };
    for( const auto & n : names )
        if( platform::strcaseeq( v, n.name ) )
            return n.level;

    if( v[0] >= '0' && v[0] <= '5' && v[1] == 0 )
        return v[0] - '0';

    return PYGOSTTLS_LOG_WARN;
}

std::atomic<int> g_log_level( level_from_env() );

static std::mutex g_sink_mutex;
static pygosttls_log_fn g_sink = nullptr;
static void * g_sink_arg = nullptr;

static const char * level_name( int level )
{
    switch( level )
    {
        case PYGOSTTLS_LOG_ERROR: return "ERROR";
        case PYGOSTTLS_LOG_WARN:  return "WARN";
        case PYGOSTTLS_LOG_INFO:  return "INFO";
        case PYGOSTTLS_LOG_DEBUG: return "DEBUG";
        case PYGOSTTLS_LOG_TRACE: return "TRACE";
        default:              return "?";
    }
}

void log_write( int level, const char * format, ... )
{
    char message[2048];

    va_list ap;
    va_start( ap, format );
    int n = std::vsnprintf( message, sizeof( message ), format, ap );
    va_end( ap );

    if( n < 0 )
        return;
    if( (size_t)n >= sizeof( message ) ) // обрезано: пометить
        std::memcpy( message + sizeof( message ) - 4, "...", 4 );

    pygosttls_log_fn sink;
    void * sink_arg;
    {
        std::lock_guard<std::mutex> lock( g_sink_mutex );
        sink = g_sink;
        sink_arg = g_sink_arg;
    }

    // Приёмник вызывается без блокировки: он может обращаться к библиотеке.
    if( sink )
    {
        sink( level, message, sink_arg );
        return;
    }

    char stamp[32];
    platform::format_time( stamp, sizeof( stamp ) );

    char line[2200];
    int len = std::snprintf( line, sizeof( line ), "%s pygosttls[%lu] %-5s %s\n",
                             stamp, platform::thread_id(), level_name( level ), message );
    if( len > 0 )
        std::fwrite( line, 1, (size_t)len < sizeof( line ) ? (size_t)len : sizeof( line ) - 1, stderr ); // одна запись на строку
}

} // namespace pygosttls

extern "C" {

void pygosttls_log_set_level( int level )
{
    if( level < PYGOSTTLS_LOG_OFF )
        level = PYGOSTTLS_LOG_OFF;
    if( level > PYGOSTTLS_LOG_TRACE )
        level = PYGOSTTLS_LOG_TRACE;
    pygosttls::g_log_level.store( level );
}

int pygosttls_log_get_level( void )
{
    return pygosttls::g_log_level.load();
}

void pygosttls_log_set_sink( pygosttls_log_fn fn, void * arg )
{
    std::lock_guard<std::mutex> lock( pygosttls::g_sink_mutex );
    pygosttls::g_sink = fn;
    pygosttls::g_sink_arg = arg;
}

} // extern "C"
