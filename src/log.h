// Журнал pygosttls: общий для процесса уровень и приёмник.
#ifndef PYGOSTTLS_LOG_H_INCLUDED
#define PYGOSTTLS_LOG_H_INCLUDED

#include <atomic>

#include "pygosttls.h"

namespace pygosttls {

extern std::atomic<int> g_log_level;

inline bool log_enabled( int level ) { return level <= g_log_level.load( std::memory_order_relaxed ); }

#if defined( __GNUC__ )
void log_write( int level, const char * format, ... ) __attribute__(( format( printf, 2, 3 ) ));
#else
void log_write( int level, const char * format, ... );
#endif

} // namespace pygosttls

// Аргументы не вычисляются, если уровень выключен.
#define PYGOSTTLS_LOG( level, ... ) \
    do { if( ::pygosttls::log_enabled( level ) ) ::pygosttls::log_write( level, __VA_ARGS__ ); } while( 0 )

#define LOG_ERROR( ... ) PYGOSTTLS_LOG( PYGOSTTLS_LOG_ERROR, __VA_ARGS__ )
#define LOG_WARN( ... )  PYGOSTTLS_LOG( PYGOSTTLS_LOG_WARN, __VA_ARGS__ )
#define LOG_INFO( ... )  PYGOSTTLS_LOG( PYGOSTTLS_LOG_INFO, __VA_ARGS__ )
#define LOG_DEBUG( ... ) PYGOSTTLS_LOG( PYGOSTTLS_LOG_DEBUG, __VA_ARGS__ )
#define LOG_TRACE( ... ) PYGOSTTLS_LOG( PYGOSTTLS_LOG_TRACE, __VA_ARGS__ )

#endif // PYGOSTTLS_LOG_H_INCLUDED
