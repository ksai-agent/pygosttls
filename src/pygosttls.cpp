// pygosttls: TLS-движок без ввода-вывода поверх msspi (КриптоПро CSP).
//
// Этот файл платформенно-независим. Всё зависящее от ОС — в src/platform/
// и в msspi (third_party/msspi), который сам выбирает SSPI по платформе.

#include "pygosttls.h"

#include <atomic>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#include "errors.h"
#include "log.h"
#include "trace.h"

#include "../third_party/msspi/src/msspi.h"

#ifndef PYGOSTTLS_VERSION
#define PYGOSTTLS_VERSION "0.0.0-dev"
#endif
#ifndef PYGOSTTLS_TARGET
#define PYGOSTTLS_TARGET "unknown"
#endif

#define PYGOSTTLS_STR2( x ) #x
#define PYGOSTTLS_STR( x ) PYGOSTTLS_STR2( x )

using namespace pygosttls;

namespace {

const uint32_t CONN_MAGIC = 0x70544C53; // "pTLS"

const uint32_t ERR_SUCCESS = 0;
const uint32_t ERR_READ_FAULT = 0x1E;
const uint32_t ERR_BAD_ARGUMENTS = 0xA0;
const uint32_t ERR_MOD_NOT_FOUND = 0x7E;
const uint32_t ERR_PROC_NOT_FOUND = 0x7F;
const uint32_t ERR_GRACEFUL_DISCONNECT = 0x4CA;
const uint32_t ERR_INTERNAL = 0x54F;

std::atomic<unsigned> g_next_id( 1 );

thread_local std::string t_new_error;

enum class CertSource { None, Store, Pfx };

// Версии ниже TLS 1.2 по умолчанию не предлагаются; старым серверам их
// разрешают явно: pygosttls_set_versions( c, 0x0301, 0 ).
const int DEFAULT_MIN_VERSION = TLS1_2_VERSION;

// ---- Поколения учётных данных ---------------------------------------------
//
// Соединение с клиентским сертификатом начинает рукопожатие с учётными данными
// без сертификата: он подгружается, только когда сервер его запросил и прошёл
// проверку. Учётные данные msspi общие для соединений с одинаковыми параметрами,
// и провайдер хранит при них сеансы TLS 1.3 для возобновления.
//
// Если сервер сертификат не запросил, сеанс запоминается при учётных данных без
// сертификата. Следующее соединение предложит его возобновить, и если сервер
// вместо возобновления запросит сертификат, провайдер уже не может сменить
// учётные данные (SEC_E_UNKNOWN_CREDENTIALS) — так для каждого соединения, пока
// сеанс не устареет.
//
// Поэтому после такого рукопожатия номер поколения увеличивается: следующие
// соединения получают новые учётные данные, без запомненных сеансов. Когда
// сервер сертификат запрашивает (обычный двусторонний TLS), поколение не
// меняется и учётные данные используются повторно.

std::mutex g_generation_mutex;
std::map<std::string, unsigned long long> g_generations;

unsigned long long credentials_generation( const std::string & key )
{
    std::lock_guard<std::mutex> lock( g_generation_mutex );
    return g_generations[key];
}

void credentials_retire( const std::string & key, unsigned long long used )
{
    std::lock_guard<std::mutex> lock( g_generation_mutex );
    unsigned long long & current = g_generations[key];
    if( current == used ) // одновременные соединения не увеличивают номер дважды
        current++;
}

} // namespace

struct pygosttls_conn
{
    uint32_t magic = CONN_MAGIC;
    unsigned id = 0;
    MSSPI_HANDLE h = nullptr;

    // Зашифрованные байты: из сети (in) и в сеть (out).
    std::vector<uint8_t> in;
    size_t in_pos = 0;
    bool in_eof = false;
    std::vector<uint8_t> out;
    size_t out_pos = 0;

    // Настройка.
    std::string hostname;
    int verify = PYGOSTTLS_VERIFY_PEER;
    int min_version = 0;        // 0 — по умолчанию: DEFAULT_MIN_VERSION
    int max_version = 0;        // 0 — старшая, которую умеет провайдер
    std::string ciphers;
    std::string alpn_wire;
    CertSource cert_source = CertSource::None;
    std::string cert_data;      // идентификатор сертификата или PFX
    std::string cert_store;
    std::string cert_secret;    // ПИН или пароль PFX; в журнал не выводится
    std::string cred_key;       // ключ поколения учётных данных (см. выше)
    unsigned long long cred_generation = 0;

    // Состояние.
    bool started = false;
    bool done = false;
    bool failed = false;
    bool shutdown_sent = false;
    bool peer_closed = false;
    bool cert_requested = false;
    bool cert_loaded = false;
    bool verified = false;
    uint32_t verify_status = 0;

    // Последняя ошибка.
    int err_kind = PYGOSTTLS_E_NONE;
    uint32_t err_code = 0;
    std::string err_text;

    // Сведения о сеансе.
    std::string protocol;
    std::string cipher;
    uint32_t cipher_id = 0;
    uint32_t version = 0;       // 0x0303, 0x0304
    std::string alpn;
    std::vector<std::vector<uint8_t>> peer_certs;

    uint64_t bytes_in = 0;
    uint64_t bytes_out = 0;
    uint64_t plain_in = 0;
    uint64_t plain_out = 0;

    RecordTracer trace_in{ "<-" };
    RecordTracer trace_out{ "->" };

    ~pygosttls_conn()
    {
        if( h )
            msspi_close( h );

        // Не оставлять секрет в освобождённой памяти.
        for( char & ch : cert_secret )
            ch = 0;
        if( cert_source == CertSource::Pfx )
            for( char & ch : cert_data )
                ch = 0;

        magic = 0;
    }
};

namespace {

bool valid( const pygosttls_conn * c )
{
    return c && c->magic == CONN_MAGIC;
}

std::string format( const char * fmt, ... )
{
    char buf[1024];
    va_list ap;
    va_start( ap, fmt );
    std::vsnprintf( buf, sizeof( buf ), fmt, ap );
    va_end( ap );
    return buf;
}

std::string state_text( int state )
{
    static const struct { int flag; const char * name; } flags[] = {
        { MSSPI_ERROR, "ERROR" },
        { MSSPI_READING, "READING" },
        { MSSPI_WRITING, "WRITING" },
        { MSSPI_X509_LOOKUP, "X509_LOOKUP" },
        { MSSPI_SHUTDOWN_PROC, "SHUTDOWN_PROC" },
        { MSSPI_SENT_SHUTDOWN, "SENT_SHUTDOWN" },
        { MSSPI_RECEIVED_SHUTDOWN, "RECEIVED_SHUTDOWN" },
        { MSSPI_LAST_PROC_WRITE, "LAST_PROC_WRITE" },
    };

    std::string text;
    for( const auto & f : flags )
        if( state & f.flag )
        {
            if( !text.empty() )
                text += "|";
            text += f.name;
        }
    return text.empty() ? "EMPTY" : text;
}

const char * kind_name( int kind )
{
    switch( kind )
    {
        case PYGOSTTLS_E_NONE:      return "нет";
        case PYGOSTTLS_E_ARGUMENT:  return "аргумент";
        case PYGOSTTLS_E_PROVIDER:  return "провайдер";
        case PYGOSTTLS_E_HANDSHAKE: return "рукопожатие";
        case PYGOSTTLS_E_VERIFY:    return "проверка сертификата";
        case PYGOSTTLS_E_CERT:      return "клиентский сертификат";
        case PYGOSTTLS_E_IO:        return "ввод-вывод";
        case PYGOSTTLS_E_CLOSED:    return "закрыто";
        default:                return "?";
    }
}

// Запоминает ошибку. fatal: соединение дальше использовать нельзя.
int fail( pygosttls_conn * c, int kind, uint32_t code, const std::string & what, bool fatal = true )
{
    c->err_kind = kind;
    c->err_code = code;
    c->err_text = what;

    if( code )
    {
        c->err_text += ": ";
        c->err_text += code_text( code );
    }

    if( fatal )
        c->failed = true;

    PYGOSTTLS_LOG( fatal ? PYGOSTTLS_LOG_ERROR : PYGOSTTLS_LOG_WARN, "[%u] ошибка (%s): %s",
               c->id, kind_name( kind ), c->err_text.c_str() );

    return PYGOSTTLS_ERROR;
}

int bad_argument( pygosttls_conn * c, const char * what )
{
    return fail( c, PYGOSTTLS_E_ARGUMENT, 0, what, false );
}

void clear_error( pygosttls_conn * c )
{
    if( c->failed )
        return; // фатальная ошибка остаётся видимой
    c->err_kind = PYGOSTTLS_E_NONE;
    c->err_code = 0;
    c->err_text.clear();
}

// Некриптографический отпечаток: только различает записи кэша в памяти процесса.
uint64_t fnv1a( const std::string & data )
{
    uint64_t hash = 0xCBF29CE484222325ULL;
    for( unsigned char ch : data )
    {
        hash ^= ch;
        hash *= 0x100000001B3ULL;
    }
    return hash;
}

// Широкая строка SSPI (только ASCII) в обычную.
std::string narrow( const WCHAR * w, size_t cap )
{
    std::string s;
    for( size_t i = 0; i < cap && w[i]; i++ )
        s += ( w[i] > 0 && w[i] < 0x7F ) ? (char)w[i] : '?';
    return s;
}

// ---- Обратные вызовы msspi: вместо сокета — буферы соединения ------------

int cb_read( void * arg, void * buf, int len )
{
    pygosttls_conn * c = (pygosttls_conn *)arg;
    size_t avail = c->in.size() - c->in_pos;

    if( avail == 0 )
        return c->in_eof ? 0 : -1; // 0 — поток закрыт, -1 — данных пока нет

    size_t n = avail < (size_t)len ? avail : (size_t)len;
    std::memcpy( buf, c->in.data() + c->in_pos, n );
    c->in_pos += n;

    if( c->in_pos == c->in.size() )
    {
        c->in.clear();
        c->in_pos = 0;
    }

    return (int)n;
}

int cb_write( void * arg, const void * buf, int len )
{
    pygosttls_conn * c = (pygosttls_conn *)arg;

    if( len <= 0 )
        return len;

    const uint8_t * p = (const uint8_t *)buf;
    c->out.insert( c->out.end(), p, p + len );
    c->bytes_out += (uint64_t)len;
    c->trace_out.feed( c->id, p, (size_t)len );

    return len;
}

// ---- Проверка сертификата сервера ----------------------------------------

void log_peer_names( pygosttls_conn * c )
{
    if( !log_enabled( PYGOSTTLS_LOG_DEBUG ) )
        return;

    const uint8_t * subject = nullptr;
    const uint8_t * issuer = nullptr;
    size_t subject_len = 0, issuer_len = 0;

    if( msspi_get_peernames( c->h, &subject, &subject_len, &issuer, &issuer_len ) )
        LOG_DEBUG( "[%u] сертификат сервера: субъект \"%.*s\", издатель \"%.*s\"", c->id,
                   (int)subject_len, (const char *)subject, (int)issuer_len, (const char *)issuer );
}

// Возвращает true, если сертификат сервера принят (или проверка отключена).
bool verify_peer( pygosttls_conn * c )
{
    if( c->verified )
        return c->verify_status == 0;

    log_peer_names( c );

    if( !( c->verify & PYGOSTTLS_VERIFY_PEER ) )
    {
        LOG_WARN( "[%u] проверка сертификата сервера отключена (PYGOSTTLS_VERIFY_NONE)", c->id );
        c->verified = true;
        c->verify_status = 0;
        return true;
    }

    uint32_t status = ERR_INTERNAL;

    if( !msspi_get_verify_status( c->h, &status ) )
    {
        uint32_t code = msspi_last_error();
        c->verify_status = code ? code : ERR_INTERNAL;
        fail( c, PYGOSTTLS_E_VERIFY, c->verify_status, "не удалось проверить сертификат сервера" );
        return false;
    }

    c->verified = true;
    c->verify_status = status;

    if( status != 0 )
    {
        fail( c, PYGOSTTLS_E_VERIFY, status,
              format( "сертификат сервера \"%s\" не прошёл проверку", c->hostname.c_str() ) );
        return false;
    }

    LOG_DEBUG( "[%u] сертификат сервера проверен: цепочка, срок, назначение, имя \"%s\"%s", c->id,
               c->hostname.c_str(), ( c->verify & PYGOSTTLS_VERIFY_REVOCATION ) ? ", отзыв" : "" );
    return true;
}

// ---- Клиентский сертификат -----------------------------------------------

bool load_client_cert( pygosttls_conn * c )
{
    int ok;

    if( c->cert_source == CertSource::Pfx )
    {
        LOG_DEBUG( "[%u] клиентский сертификат: PFX, %zu байт", c->id, c->cert_data.size() );
        ok = msspi_set_mycert_pfx( c->h, (const uint8_t *)c->cert_data.data(), c->cert_data.size(),
                                   (const uint8_t *)c->cert_secret.data(), c->cert_secret.size() );
        if( !ok )
        {
            fail( c, PYGOSTTLS_E_CERT, msspi_last_error(),
                  "не удалось загрузить клиентский сертификат из PFX (проверьте пароль и формат)" );
            return false;
        }
    }
    else
    {
        // Сам сертификат (DER/PEM) в журнал не выводим, только короткие идентификаторы.
        bool printable = c->cert_data.size() <= 128;
        for( char ch : c->cert_data )
            if( (unsigned char)ch < 0x20 )
                printable = false;

        if( printable )
            LOG_DEBUG( "[%u] клиентский сертификат: хранилище \"%s\", поиск по \"%s\"", c->id,
                       c->cert_store.c_str(), c->cert_data.c_str() );
        else
            LOG_DEBUG( "[%u] клиентский сертификат: хранилище \"%s\", задан сертификатом (%zu байт)", c->id,
                       c->cert_store.c_str(), c->cert_data.size() );

        ok = msspi_set_mycert( c->h, (const uint8_t *)c->cert_data.data(), c->cert_data.size() );
        if( !ok )
        {
            fail( c, PYGOSTTLS_E_CERT, msspi_last_error(),
                  format( "клиентский сертификат с закрытым ключом не найден в хранилище \"%s\"",
                          c->cert_store.c_str() ) );
            return false;
        }
    }

    const bool has_pin = c->cert_source == CertSource::Store && !c->cert_secret.empty();

    if( c->cert_source == CertSource::Store )
    {
        // Ключ из PFX живёт в памяти, настраивать нечего; здесь — ключ в контейнере.
        //
        // silent = 1: провайдер не должен запрашивать ПИН-код в окне или консоли.
        //
        // ПИН передаётся всегда. Если он не задан, передаётся пустой: строка из
        // одного нулевого байта, которую msspi превращает в пустой ПИН. Иначе
        // провайдер молча взял бы ПИН, запомненный в этом процессе от прошлого
        // соединения, и «без ПИН-кода» означало бы «с чужим ПИН-кодом».
        //
        // selftest = 1: msspi сразу пробует подписать этим ключом с переданным
        // ПИН-кодом. Без этого неверный ПИН мог остаться незамеченным: при отказе
        // msspi повторяет запрос учётных данных через запасное имя провайдера,
        // и тот снова берёт запомненный ПИН.
        static const uint8_t empty_pin[1] = { 0 };
        const uint8_t * pin = has_pin ? (const uint8_t *)c->cert_secret.data() : empty_pin;
        const size_t pin_len = has_pin ? c->cert_secret.size() : sizeof( empty_pin );

        if( !msspi_set_mycert_options( c->h, 1, pin, pin_len, 1 ) )
        {
            fail( c, PYGOSTTLS_E_CERT, msspi_last_error(),
                  has_pin ? "нет доступа к закрытому ключу клиента: неверный ПИН-код, либо сертификат не предназначен "
                            "для аутентификации клиента, либо нет лицензии КриптоПро CSP"
                          : "нет доступа к закрытому ключу клиента: контейнер защищён ПИН-кодом (задайте его), либо "
                            "сертификат не предназначен для аутентификации клиента, либо нет лицензии КриптоПро CSP" );
            return false;
        }
    }

    c->cert_loaded = true;

    if( log_enabled( PYGOSTTLS_LOG_DEBUG ) )
    {
        const uint8_t * der = nullptr;
        size_t der_len = 0;
        if( msspi_get_mycert( c->h, &der, &der_len ) )
            LOG_DEBUG( "[%u] клиентский сертификат загружен, %zu байт DER%s", c->id, der_len,
                       has_pin ? ", ПИН задан" : "" );
    }

    return true;
}

// msspi вызывает это, когда сервер запросил сертификат клиента.
// 1 — продолжить рукопожатие, 0 — прервать.
int cb_cert( void * arg )
{
    pygosttls_conn * c = (pygosttls_conn *)arg;

    c->cert_requested = true;
    LOG_DEBUG( "[%u] сервер запросил сертификат клиента", c->id );

    if( c->cert_source == CertSource::None )
    {
        LOG_DEBUG( "[%u] клиентский сертификат не задан: продолжаем без него", c->id );
        return 1;
    }

    if( c->cert_loaded )
        return 1;

    // Свой сертификат отдаём только проверенному серверу.
    if( !verify_peer( c ) )
        return 0;

    return load_client_cert( c ) ? 1 : 0;
}

// ---- Запуск и завершение рукопожатия -------------------------------------

// Порядок вызовов задан msspi: параметры, влияющие на учётные данные,
// выставляются до сертификата (см. third_party/msspi/MSSPI.md).
bool start( pygosttls_conn * c )
{
    MSSPI_HANDLE h = c->h;

    LOG_DEBUG( "[%u] начало рукопожатия: сервер \"%s\", проверка %s, версии %04X..%04X, шифры \"%s\", клиентский сертификат: %s",
               c->id, c->hostname.c_str(),
               ( c->verify & PYGOSTTLS_VERIFY_PEER ) ? "включена" : "ОТКЛЮЧЕНА",
               (unsigned)( c->min_version ? c->min_version : DEFAULT_MIN_VERSION ),
               (unsigned)( c->max_version ? c->max_version : TLS1_3_VERSION ),
               c->ciphers.empty() ? "по умолчанию" : c->ciphers.c_str(),
               c->cert_source == CertSource::None ? "нет" :
               c->cert_source == CertSource::Pfx ? "PFX" : "хранилище" );

    int ok = msspi_set_client( h, 1 );

    // Версии задаются всегда: без явного указания провайдер предлагает TLS 1.0–1.2,
    // то есть и устаревшие версии, и не предлагает TLS 1.3.
    if( ok )
        ok = msspi_set_version( h, c->min_version ? c->min_version : DEFAULT_MIN_VERSION, c->max_version );
    if( ok && !c->ciphers.empty() )
        ok = msspi_set_cipherlist( h, (const uint8_t *)c->ciphers.data(), c->ciphers.size() );
    if( ok && !c->hostname.empty() )
        ok = msspi_set_hostname( h, (const uint8_t *)c->hostname.data(), c->hostname.size() );
    if( ok && c->cert_source != CertSource::None )
    {
        // msspi кэширует учётные данные по строке, в которую не входят ни хранилище,
        // ни ПИН. Добавляем их отпечаток, чтобы соединение с другим ПИН-кодом
        // не получило уже открытый ключ из кэша.
        // Плюс номер поколения: см. «Поколения учётных данных».
        c->cred_key = format( "%s|%s|%016llx", c->hostname.c_str(), c->cert_store.c_str(),
                              (unsigned long long)fnv1a( c->cert_secret ) );
        c->cred_generation = credentials_generation( c->cred_key );

        const std::string key = format( "%s|%016llx|%llu", c->cert_store.c_str(),
                                        (unsigned long long)fnv1a( c->cert_secret ), c->cred_generation );
        ok = msspi_set_cachestring( h, (const uint8_t *)key.data(), key.size() );
    }
    if( ok && !c->alpn_wire.empty() )
        ok = msspi_set_alpn( h, (const uint8_t *)c->alpn_wire.data(), c->alpn_wire.size() );
    if( ok && c->cert_source == CertSource::Store )
        ok = msspi_set_certstore( h, (const uint8_t *)c->cert_store.data(), c->cert_store.size() );
    if( ok )
        ok = msspi_set_verify_offline( h, ( c->verify & PYGOSTTLS_VERIFY_OFFLINE ) ? 1 : 0 );
    if( ok )
        ok = msspi_set_verify_revocation( h, ( c->verify & PYGOSTTLS_VERIFY_REVOCATION ) ? 1 : 0 );
    if( ok )
        ok = msspi_set_cert_cb( h, cb_cert );

    if( !ok )
    {
        fail( c, PYGOSTTLS_E_PROVIDER, msspi_last_error(), "не удалось применить настройки соединения" );
        return false;
    }

    c->started = true;
    return true;
}

void collect_session_info( pygosttls_conn * c )
{
    const uint8_t * str = nullptr;
    size_t len = 0;
    uint32_t num = 0;

    if( msspi_get_version( c->h, &num, &str, &len ) && str )
    {
        c->protocol.assign( (const char *)str, len );
        c->version = num;
    }

    const SecPkgContext_CipherInfo * info = nullptr;
    if( msspi_get_cipherinfo( c->h, &info ) && info )
    {
        c->cipher = narrow( info->szCipherSuite, SZ_ALG_MAX_SIZE );
        c->cipher_id = info->dwCipherSuite;
    }

    str = nullptr;
    len = 0;
    if( msspi_get_alpn( c->h, &str, &len ) && str )
        c->alpn.assign( (const char *)str, len );

    size_t count = 0;
    if( msspi_get_peercerts( c->h, nullptr, nullptr, &count ) && count )
    {
        std::vector<const uint8_t *> ptrs( count );
        std::vector<size_t> lens( count );
        if( msspi_get_peercerts( c->h, ptrs.data(), lens.data(), &count ) )
        {
            c->peer_certs.clear();
            for( size_t i = 0; i < count; i++ )
                c->peer_certs.emplace_back( ptrs[i], ptrs[i] + lens[i] );
        }
    }
}

int finish_handshake( pygosttls_conn * c )
{
    collect_session_info( c );

    LOG_DEBUG( "[%u] рукопожатие завершено: %s, %s (0x%04X), ALPN \"%s\", сертификатов сервера: %zu",
               c->id, c->protocol.c_str(), c->cipher.c_str(), (unsigned)c->cipher_id,
               c->alpn.c_str(), c->peer_certs.size() );

    // Сеанс TLS 1.3 без запроса сертификата останется при учётных данных без
    // сертификата: следующим соединениям с сертификатом нужны новые.
    if( c->cert_source != CertSource::None && !c->cert_requested && c->version >= TLS1_3_VERSION )
    {
        credentials_retire( c->cred_key, c->cred_generation );
        LOG_DEBUG( "[%u] сервер не запросил сертификат клиента: учётные данные без сертификата больше не используются повторно", c->id );
    }

    if( !verify_peer( c ) )
        return PYGOSTTLS_ERROR;

    c->done = true;

    LOG_INFO( "[%u] TLS установлен с \"%s\": %s, %s, клиентский сертификат %s",
              c->id, c->hostname.c_str(), c->protocol.c_str(), c->cipher.c_str(),
              c->cert_loaded && c->cert_requested ? "отправлен" :
              c->cert_requested ? "запрошен, но не задан" : "не запрашивался" );

    return PYGOSTTLS_OK;
}

// Причина отказа рукопожатия: оповещение сервера понятнее кода SSPI.
std::string handshake_failure_text( pygosttls_conn * c, uint32_t code )
{
    std::string text = "рукопожатие TLS не выполнено";

    if( c->trace_in.alert_description >= 0 )
        text += format( "; сервер прислал оповещение %s(%d)",
                        alert_name( c->trace_in.alert_description ), c->trace_in.alert_description );
    else if( code == ERR_READ_FAULT || c->in_eof )
        text += "; сервер закрыл соединение";

    if( c->trace_out.alert_description >= 0 )
        text += format( "; клиент отправил оповещение %s(%d)",
                        alert_name( c->trace_out.alert_description ), c->trace_out.alert_description );

    if( c->cert_requested && !c->cert_loaded )
        text += "; сервер запрашивал сертификат клиента, но он не задан";

    return text;
}

// Исключение C++ (нехватка памяти) не должно выйти за границу интерфейса C.
int internal_failure( pygosttls_conn * c ) noexcept
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;

    c->failed = true;
    c->err_kind = PYGOSTTLS_E_PROVIDER;
    c->err_code = ERR_INTERNAL;

    try
    {
        c->err_text = "внутренняя ошибка pygosttls (нехватка памяти?)";
        LOG_ERROR( "[%u] %s", c->id, c->err_text.c_str() );
    }
    catch( ... )
    {
    }

    return PYGOSTTLS_ERROR;
}

#define API_GUARD( c ) catch( ... ) { return internal_failure( c ); }

int check_ready( pygosttls_conn * c )
{
    if( c->failed )
        return PYGOSTTLS_ERROR;
    if( !c->done )
        return bad_argument( c, "рукопожатие ещё не завершено" );
    return PYGOSTTLS_OK;
}

} // namespace

// ---- Журнал msspi → журнал pygosttls (см. src/msspi_unit.cpp) -----------------

extern "C" void pygosttls_msspi_log( int priority, const char * fmt, ... )
{
    // priority — уровни syslog: 2 CRIT, 3 ERR, 6 INFO.
    // Сообщения msspi описывают внутренние вызовы SSPI, поэтому идут на TRACE;
    // об ошибках pygosttls сообщает сам, с расшифровкой кода.
    (void)priority;

    if( !log_enabled( PYGOSTTLS_LOG_TRACE ) )
        return;

    char message[1100];
    va_list ap;
    va_start( ap, fmt );
    std::vsnprintf( message, sizeof( message ), fmt, ap );
    va_end( ap );

    log_write( PYGOSTTLS_LOG_TRACE, "msspi: %s", message );
}

// ---- Открытый интерфейс ----------------------------------------------------

extern "C" {

int pygosttls_abi_version( void )
{
    return PYGOSTTLS_ABI_VERSION;
}

const char * pygosttls_version( void )
{
    return PYGOSTTLS_VERSION;
}

const char * pygosttls_build_info( void )
{
    return "pygosttls " PYGOSTTLS_VERSION " (abi " PYGOSTTLS_STR( PYGOSTTLS_ABI_VERSION ) "; msspi "
           PYGOSTTLS_STR( MSSPI_VERSION_MAJOR ) "." PYGOSTTLS_STR( MSSPI_VERSION_MINOR ) "." PYGOSTTLS_STR( MSSPI_VERSION_PATCH )
           "; " PYGOSTTLS_TARGET ")";
}

int pygosttls_provider_check( char * text, size_t text_cap )
{
    std::string message;
    int result = PYGOSTTLS_OK;

    const bool tls12 = msspi_is_version_supported( TLS1_2_VERSION ) != 0;
    const uint32_t code = tls12 ? 0 : msspi_last_error();
    const bool tls13 = tls12 && msspi_is_version_supported( TLS1_3_VERSION ) != 0;

    if( tls12 )
    {
        message = "криптопровайдер доступен: TLS 1.2";
        if( tls13 )
            message += ", TLS 1.3";

        static const struct { int id; const char * name; } suites[] = {
            { 0xC100, "KUZNYECHIK_CTR_OMAC" },
            { 0xC101, "MAGMA_CTR_OMAC" },
            { 0xC102, "28147_CNT_IMIT" },
            { 0xC103, "KUZNYECHIK_MGM_L" },
            { 0xC104, "MAGMA_MGM_L" },
            { 0xC105, "KUZNYECHIK_MGM_S" },
            { 0xC106, "MAGMA_MGM_S" },
        };

        message += "; наборы шифров ГОСТ:";
        bool any = false;
        for( const auto & s : suites )
            if( msspi_is_cipher_supported( s.id, 0 ) )
            {
                message += format( " %04X(%s)", (unsigned)s.id, s.name );
                any = true;
            }
        if( !any )
            message += " не найдены";
    }
    else
    {
        result = PYGOSTTLS_ERROR;
        if( code == ERR_MOD_NOT_FOUND || code == ERR_PROC_NOT_FOUND )
            message = "криптопровайдер не найден: установите КриптоПро CSP (нужна библиотека libssp): " + code_text( code );
        else
            message = "криптопровайдер не поддерживает TLS 1.2: " + code_text( code );
    }

    PYGOSTTLS_LOG( result == PYGOSTTLS_OK ? PYGOSTTLS_LOG_DEBUG : PYGOSTTLS_LOG_ERROR, "%s", message.c_str() );

    if( text && text_cap )
    {
        std::strncpy( text, message.c_str(), text_cap - 1 );
        text[text_cap - 1] = 0;
    }

    return result;
}

pygosttls_conn * pygosttls_client_new( void )
{
    t_new_error.clear();

    pygosttls_conn * c = nullptr;

    try
    {
        c = new pygosttls_conn();
    }
    catch( ... )
    {
        t_new_error = "недостаточно памяти";
        return nullptr;
    }

    c->id = g_next_id.fetch_add( 1 );
    c->h = msspi_open( c, cb_read, cb_write );

    if( !c->h )
    {
        uint32_t code = msspi_last_error();
        t_new_error = "не удалось инициализировать криптопровайдер (установлен ли КриптоПро CSP?): " + code_text( code );
        LOG_ERROR( "%s", t_new_error.c_str() );
        delete c;
        return nullptr;
    }

    LOG_DEBUG( "[%u] соединение создано (%s)", c->id, pygosttls_build_info() );
    return c;
}

void pygosttls_free( pygosttls_conn * c )
{
    if( !valid( c ) )
        return;

    LOG_DEBUG( "[%u] соединение освобождено: из сети %llu байт, в сеть %llu байт, расшифровано %llu, зашифровано %llu",
               c->id, (unsigned long long)c->bytes_in, (unsigned long long)c->bytes_out,
               (unsigned long long)c->plain_in, (unsigned long long)c->plain_out );
    delete c;
}

const char * pygosttls_new_error_text( void )
{
    return t_new_error.c_str();
}

// ---- Настройка -------------------------------------------------------------

#define CONFIG_GUARD( c ) \
    if( !valid( c ) ) return PYGOSTTLS_ERROR; \
    if( ( c )->started ) return bad_argument( c, "настройка возможна только до начала рукопожатия" ); \
    clear_error( c )

int pygosttls_set_hostname( pygosttls_conn * c, const char * hostname ) try
{
    CONFIG_GUARD( c );
    c->hostname = hostname ? hostname : "";
    return PYGOSTTLS_OK;
}
API_GUARD( c )

int pygosttls_set_verify( pygosttls_conn * c, int flags ) try
{
    CONFIG_GUARD( c );

    const int known = PYGOSTTLS_VERIFY_PEER | PYGOSTTLS_VERIFY_REVOCATION | PYGOSTTLS_VERIFY_OFFLINE;
    if( flags & ~known )
        return bad_argument( c, "неизвестные флаги проверки" );
    if( flags != PYGOSTTLS_VERIFY_NONE && !( flags & PYGOSTTLS_VERIFY_PEER ) )
        return bad_argument( c, "флаги REVOCATION и OFFLINE действуют только вместе с PYGOSTTLS_VERIFY_PEER" );

    c->verify = flags;
    return PYGOSTTLS_OK;
}
API_GUARD( c )

int pygosttls_set_versions( pygosttls_conn * c, int min_version, int max_version ) try
{
    CONFIG_GUARD( c );

    for( int v : { min_version, max_version } )
        if( v != 0 && ( v < TLS1_VERSION || v > TLS1_3_VERSION ) )
            return bad_argument( c, "версия протокола должна быть 0 или 0x0301..0x0304" );
    if( min_version && max_version && min_version > max_version )
        return bad_argument( c, "минимальная версия больше максимальной" );
    if( !min_version && max_version && max_version < DEFAULT_MIN_VERSION )
        return bad_argument( c, "максимальная версия ниже минимальной по умолчанию (TLS 1.2): задайте минимальную явно" );

    c->min_version = min_version;
    c->max_version = max_version;
    return PYGOSTTLS_OK;
}
API_GUARD( c )

int pygosttls_set_ciphers( pygosttls_conn * c, const char * ciphers ) try
{
    CONFIG_GUARD( c );

    std::string list = ciphers ? ciphers : "";
    for( char ch : list )
    {
        const bool hex = ( ch >= '0' && ch <= '9' ) || ( ch >= 'a' && ch <= 'f' ) || ( ch >= 'A' && ch <= 'F' );
        if( !hex && ch != ':' && ch != ' ' )
            return bad_argument( c, "наборы шифров задаются шестнадцатеричными идентификаторами через ':', например \"C100:C101\"" );
    }

    c->ciphers = list;
    return PYGOSTTLS_OK;
}
API_GUARD( c )

int pygosttls_set_alpn( pygosttls_conn * c, const char * protocols ) try
{
    CONFIG_GUARD( c );

    // "h2,http/1.1" → список с однобайтовыми длинами (RFC 7301).
    std::string wire;
    std::string list = protocols ? protocols : "";
    size_t pos = 0;

    while( pos <= list.size() && !list.empty() )
    {
        size_t comma = list.find( ',', pos );
        if( comma == std::string::npos )
            comma = list.size();

        std::string name = list.substr( pos, comma - pos );
        if( name.empty() || name.size() > 255 )
            return bad_argument( c, "имя протокола ALPN должно быть длиной 1..255 байт" );

        wire += (char)name.size();
        wire += name;
        pos = comma + 1;
    }

    c->alpn_wire = wire;
    return PYGOSTTLS_OK;
}
API_GUARD( c )

int pygosttls_set_client_cert( pygosttls_conn * c, const void * ident, size_t ident_len,
                           const char * store, const char * pin ) try
{
    CONFIG_GUARD( c );

    if( !ident || ident_len == 0 )
        return bad_argument( c, "не задан идентификатор клиентского сертификата" );

    c->cert_source = CertSource::Store;
    c->cert_data.assign( (const char *)ident, ident_len );
    c->cert_store = ( store && *store ) ? store : "MY";
    c->cert_secret = pin ? pin : "";
    return PYGOSTTLS_OK;
}
API_GUARD( c )

int pygosttls_set_client_cert_pfx( pygosttls_conn * c, const void * pfx, size_t pfx_len, const char * password ) try
{
    CONFIG_GUARD( c );

    if( !pfx || pfx_len == 0 )
        return bad_argument( c, "пустой PFX" );

    c->cert_source = CertSource::Pfx;
    c->cert_data.assign( (const char *)pfx, pfx_len );
    c->cert_store.clear();
    c->cert_secret = password ? password : "";
    return PYGOSTTLS_OK;
}
API_GUARD( c )

// ---- Движок ----------------------------------------------------------------

int pygosttls_handshake( pygosttls_conn * c ) try
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;
    if( c->failed )
        return PYGOSTTLS_ERROR;
    if( c->done )
        return PYGOSTTLS_OK;

    clear_error( c );

    if( !c->started && !start( c ) )
        return PYGOSTTLS_ERROR;

    const size_t out_before = c->out.size();
    const int r = msspi_connect( c->h );
    const uint32_t code = msspi_last_error();
    const int state = msspi_state( c->h );

    LOG_DEBUG( "[%u] шаг рукопожатия: результат %d, состояние %s, во входном буфере %zu байт, к отправке +%zu байт",
               c->id, r, state_text( state ).c_str(), c->in.size() - c->in_pos, c->out.size() - out_before );

    if( r == 1 )
        return finish_handshake( c );

    if( c->failed ) // отказ из cb_cert: ошибка уже записана
        return PYGOSTTLS_ERROR;

    if( r < 0 )
        return PYGOSTTLS_WANT_READ;

    return fail( c, PYGOSTTLS_E_HANDSHAKE, code, handshake_failure_text( c, code ) );
}
API_GUARD( c )

int pygosttls_feed( pygosttls_conn * c, const void * data, size_t len ) try
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;
    if( len == 0 )
        return PYGOSTTLS_OK;
    if( !data )
        return bad_argument( c, "pygosttls_feed: пустой указатель" );
    if( c->in_eof )
        return bad_argument( c, "pygosttls_feed: поток уже закрыт (pygosttls_feed_eof)" );

    const uint8_t * p = (const uint8_t *)data;

    // Сжать буфер, если прочитанная часть велика.
    if( c->in_pos > 0x10000 && c->in_pos > c->in.size() / 2 )
    {
        c->in.erase( c->in.begin(), c->in.begin() + (std::ptrdiff_t)c->in_pos );
        c->in_pos = 0;
    }

    c->in.insert( c->in.end(), p, p + len );
    c->bytes_in += len;

    LOG_TRACE( "[%u] <- из сети %zu байт", c->id, len );
    c->trace_in.feed( c->id, p, len );

    return PYGOSTTLS_OK;
}
API_GUARD( c )

int pygosttls_feed_eof( pygosttls_conn * c )
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;

    if( !c->in_eof )
        LOG_DEBUG( "[%u] <- сеть закрыла соединение", c->id );

    c->in_eof = true;
    return PYGOSTTLS_OK;
}

size_t pygosttls_out_pending( pygosttls_conn * c )
{
    return valid( c ) ? c->out.size() - c->out_pos : 0;
}

size_t pygosttls_out_take( pygosttls_conn * c, void * buf, size_t cap )
{
    if( !valid( c ) || !buf )
        return 0;

    size_t avail = c->out.size() - c->out_pos;
    size_t n = avail < cap ? avail : cap;

    if( n == 0 )
        return 0;

    std::memcpy( buf, c->out.data() + c->out_pos, n );
    c->out_pos += n;

    if( c->out_pos == c->out.size() )
    {
        c->out.clear();
        c->out_pos = 0;
    }

    LOG_TRACE( "[%u] -> в сеть %zu байт", c->id, n );
    return n;
}

long pygosttls_write( pygosttls_conn * c, const void * data, size_t len ) try
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;
    if( check_ready( c ) != PYGOSTTLS_OK )
        return PYGOSTTLS_ERROR;
    if( c->shutdown_sent )
        return fail( c, PYGOSTTLS_E_CLOSED, 0, "запись после pygosttls_shutdown", false );
    if( len == 0 )
        return 0;
    if( !data )
        return bad_argument( c, "pygosttls_write: пустой указатель" );

    clear_error( c );

    // Ограничение результата типом long (в Windows он 32-битный).
    if( len > (size_t)LONG_MAX )
        len = (size_t)LONG_MAX;

    // msspi шифрует за вызов одну запись TLS (до 16 КиБ), поэтому цикл здесь,
    // а не в вызывающем коде.
    const uint8_t * p = (const uint8_t *)data;
    size_t done = 0;

    while( done < len )
    {
        const size_t rest = len - done;
        const int r = msspi_write( c->h, p + done, rest > (size_t)INT_MAX ? INT_MAX : (int)rest );

        // Обратный вызов записи не блокируется, поэтому r < 0 здесь не ожидается.
        if( r <= 0 )
            return fail( c, PYGOSTTLS_E_IO, msspi_last_error(), "не удалось зашифровать данные" );

        // Провайдер мог завершить сеанс (исчерпан контекст) вместо шифрования.
        if( msspi_state( c->h ) & MSSPI_SENT_SHUTDOWN )
        {
            c->shutdown_sent = true;
            return fail( c, PYGOSTTLS_E_CLOSED, 0, "сеанс TLS завершён провайдером, запись невозможна" );
        }

        done += (size_t)r;
    }

    c->plain_out += (uint64_t)done;
    LOG_DEBUG( "[%u] зашифровано %zu байт данных приложения, к отправке %zu байт",
               c->id, done, c->out.size() - c->out_pos );
    return (long)done;
}
API_GUARD( c )

long pygosttls_read( pygosttls_conn * c, void * buf, size_t cap ) try
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;
    if( check_ready( c ) != PYGOSTTLS_OK )
        return PYGOSTTLS_ERROR;
    if( !buf || cap == 0 )
        return bad_argument( c, "pygosttls_read: пустой буфер" );
    if( c->peer_closed )
        return PYGOSTTLS_EOF;

    clear_error( c );

    const int chunk = cap > (size_t)INT_MAX ? INT_MAX : (int)cap;
    const int r = msspi_read( c->h, buf, chunk );

    if( r > 0 )
    {
        c->plain_in += (uint64_t)r;
        LOG_DEBUG( "[%u] расшифровано %d байт данных приложения", c->id, r );
        return r;
    }

    if( c->failed ) // отказ из cb_cert при пересогласовании
        return PYGOSTTLS_ERROR;

    if( r < 0 )
        return PYGOSTTLS_WANT_READ;

    const uint32_t code = msspi_last_error();
    const int state = msspi_state( c->h );

    if( code == ERR_GRACEFUL_DISCONNECT && ( state & MSSPI_RECEIVED_SHUTDOWN ) )
    {
        c->peer_closed = true;
        LOG_DEBUG( "[%u] сервер закрыл сеанс TLS (close_notify)", c->id );
        return PYGOSTTLS_EOF;
    }

    // TLS 1.3: клиент завершает рукопожатие раньше, чем сервер проверит его
    // сертификат, поэтому отказ сервера приходит уже здесь, первым же чтением.
    if( c->plain_in == 0 && c->cert_requested && c->version >= TLS1_3_VERSION )
    {
        if( !c->cert_loaded )
            return fail( c, PYGOSTTLS_E_HANDSHAKE, code,
                         "сервер разорвал сеанс сразу после рукопожатия TLS 1.3: он запрашивал сертификат клиента, но тот не задан" );
        if( code != ERR_READ_FAULT )
            return fail( c, PYGOSTTLS_E_HANDSHAKE, code,
                         "сервер разорвал сеанс сразу после рукопожатия TLS 1.3: вероятно, он отклонил клиентский сертификат" );
    }

    if( code == ERR_READ_FAULT )
        return fail( c, PYGOSTTLS_E_IO, code, "соединение оборвано без close_notify: данные могли быть усечены" );

    return fail( c, PYGOSTTLS_E_IO, code, format( "не удалось расшифровать данные (состояние %s)", state_text( state ).c_str() ) );
}
API_GUARD( c )

size_t pygosttls_pending( pygosttls_conn * c )
{
    if( !valid( c ) || !c->done || c->failed )
        return 0;

    int n = msspi_pending( c->h );
    return n > 0 ? (size_t)n : 0;
}

int pygosttls_readable( pygosttls_conn * c )
{
    if( !valid( c ) )
        return 0;
    if( c->failed || c->peer_closed || c->in_eof )
        return 1;
    if( !c->done )
        return 0;
    if( c->in.size() > c->in_pos || msspi_pending( c->h ) > 0 )
        return 1;

    // close_notify мог быть разобран вместе с предыдущими данными.
    return ( msspi_state( c->h ) & ( MSSPI_RECEIVED_SHUTDOWN | MSSPI_ERROR ) ) ? 1 : 0;
}

int pygosttls_shutdown( pygosttls_conn * c ) try
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;
    if( c->shutdown_sent || c->failed || !c->started )
        return PYGOSTTLS_OK;

    c->shutdown_sent = true;

    const int r = msspi_shutdown( c->h );
    LOG_DEBUG( "[%u] завершение сеанса: результат %d, к отправке %zu байт", c->id, r, c->out.size() - c->out_pos );

    // Ответный close_notify ждать не обязательно (RFC 5246, 7.2.1).
    return PYGOSTTLS_OK;
}
API_GUARD( c )

// ---- Сведения о сеансе -----------------------------------------------------

int pygosttls_handshake_done( pygosttls_conn * c )
{
    return valid( c ) && c->done ? 1 : 0;
}

const char * pygosttls_get_protocol( pygosttls_conn * c )
{
    return valid( c ) ? c->protocol.c_str() : "";
}

const char * pygosttls_get_cipher( pygosttls_conn * c )
{
    return valid( c ) ? c->cipher.c_str() : "";
}

uint32_t pygosttls_get_cipher_id( pygosttls_conn * c )
{
    return valid( c ) ? c->cipher_id : 0;
}

const char * pygosttls_get_alpn( pygosttls_conn * c )
{
    return valid( c ) ? c->alpn.c_str() : "";
}

size_t pygosttls_get_peer_cert_count( pygosttls_conn * c )
{
    return valid( c ) ? c->peer_certs.size() : 0;
}

int pygosttls_get_peer_cert( pygosttls_conn * c, size_t index, const uint8_t ** der, size_t * der_len )
{
    if( !valid( c ) )
        return PYGOSTTLS_ERROR;
    if( !der || !der_len || index >= c->peer_certs.size() )
        return bad_argument( c, "pygosttls_get_peer_cert: нет сертификата с таким номером" );

    *der = c->peer_certs[index].data();
    *der_len = c->peer_certs[index].size();
    return PYGOSTTLS_OK;
}

uint32_t pygosttls_get_verify_status( pygosttls_conn * c )
{
    return valid( c ) ? c->verify_status : ERR_BAD_ARGUMENTS;
}

int pygosttls_client_cert_sent( pygosttls_conn * c )
{
    return valid( c ) && c->cert_requested && c->cert_loaded ? 1 : 0;
}

// ---- Ошибки ----------------------------------------------------------------

int pygosttls_last_error_kind( pygosttls_conn * c )
{
    return valid( c ) ? c->err_kind : PYGOSTTLS_E_ARGUMENT;
}

uint32_t pygosttls_last_error_code( pygosttls_conn * c )
{
    return valid( c ) ? c->err_code : ERR_BAD_ARGUMENTS;
}

const char * pygosttls_last_error_text( pygosttls_conn * c )
{
    return valid( c ) ? c->err_text.c_str() : "недействительный указатель соединения";
}

} // extern "C"
