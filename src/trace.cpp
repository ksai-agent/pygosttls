#include "trace.h"

#include <algorithm>

#include "errors.h"
#include "log.h"

namespace pygosttls {

namespace {

const size_t RECORD_HEADER = 5;
const size_t RECORD_MAX = 0x4000 + 2048;   // RFC 5246: открытый текст 2^14 + накладные расходы
const size_t HANDSHAKE_MAX = 0x20000;      // защита накопителя сообщений рукопожатия

const char * record_type_name( int type )
{
    switch( type )
    {
        case 20: return "change_cipher_spec";
        case 21: return "alert";
        case 22: return "handshake";
        case 23: return "application_data";
        case 24: return "heartbeat";
        default: return "?";
    }
}

const char * handshake_type_name( int type )
{
    switch( type )
    {
        case 0:  return "HelloRequest";
        case 1:  return "ClientHello";
        case 2:  return "ServerHello";
        case 4:  return "NewSessionTicket";
        case 8:  return "EncryptedExtensions";
        case 11: return "Certificate";
        case 12: return "ServerKeyExchange";
        case 13: return "CertificateRequest";
        case 14: return "ServerHelloDone";
        case 15: return "CertificateVerify";
        case 16: return "ClientKeyExchange";
        case 20: return "Finished";
        case 22: return "CertificateStatus";
        default: return "?";
    }
}

} // namespace

RecordTracer::RecordTracer( const char * direction )
    : dir( direction )
{
}

void RecordTracer::feed( unsigned conn_id, const uint8_t * data, size_t len )
{
    while( len && !lost )
    {
        if( !in_record )
        {
            size_t take = std::min( RECORD_HEADER - header_len, len );
            std::copy( data, data + take, header + header_len );
            header_len += take;
            data += take;
            len -= take;

            if( header_len < RECORD_HEADER )
                break;

            header_len = 0;
            type = header[0];
            remaining = ( (size_t)header[3] << 8 ) | header[4];

            if( type < 20 || type > 24 || header[1] != 3 || remaining > RECORD_MAX )
            {
                // Не TLS или рассинхронизация: дальше не разбираем, работе движка это не мешает.
                lost = true;
                LOG_DEBUG( "[%u] %s поток не похож на записи TLS (%02X %02X %02X %02X %02X), разбор отключён",
                           conn_id, dir, header[0], header[1], header[2], header[3], header[4] );
                break;
            }

            records++;
            in_record = true;
            payload.clear();
            capture = !encrypted && ( type == 21 || type == 22 );

            LOG_TRACE( "[%u] %s запись TLS: %s(%d), версия %d.%d, %zu байт",
                       conn_id, dir, record_type_name( type ), type, header[1], header[2], remaining );
        }

        size_t take = std::min( remaining, len );

        if( capture )
            payload.insert( payload.end(), data, data + take );

        remaining -= take;
        data += take;
        len -= take;

        if( remaining == 0 )
        {
            in_record = false;
            on_record( conn_id );
        }
    }
}

void RecordTracer::on_record( unsigned conn_id )
{
    if( type == 20 )
    {
        // После ChangeCipherSpec записи этого направления зашифрованы. В TLS 1.3 эта
        // запись служебная (совместимость), но шифрование начинается тогда же.
        encrypted = true;
        LOG_DEBUG( "[%u] %s ChangeCipherSpec: дальше записи зашифрованы", conn_id, dir );
        return;
    }

    if( !capture )
        return;

    if( type == 21 )
    {
        if( payload.size() != 2 )
            return;

        alert_level = payload[0];
        alert_description = payload[1];

        LOG_DEBUG( "[%u] %s оповещение TLS: %s %s(%d)", conn_id, dir,
                   alert_level == 2 ? "fatal" : "warning",
                   alert_name( alert_description ), alert_description );
        return;
    }

    // type == 22: сообщения рукопожатия могут занимать несколько записей и наоборот.
    handshake.insert( handshake.end(), payload.begin(), payload.end() );

    size_t pos = 0;
    while( handshake.size() - pos >= 4 )
    {
        const uint8_t * m = handshake.data() + pos;
        size_t mlen = ( (size_t)m[1] << 16 ) | ( (size_t)m[2] << 8 ) | m[3];

        if( handshake.size() - pos - 4 < mlen )
            break;

        on_handshake( conn_id, m[0], m + 4, mlen );
        pos += 4 + mlen;
    }

    handshake.erase( handshake.begin(), handshake.begin() + (std::ptrdiff_t)pos );

    if( handshake.size() > HANDSHAKE_MAX )
    {
        lost = true;
        handshake.clear();
    }
}

void RecordTracer::on_handshake( unsigned conn_id, int msg_type, const uint8_t * body, size_t len )
{
    if( msg_type == 2 && len >= 2 + 32 + 1 )
    {
        // ServerHello: legacy_version(2) random(32) session_id<0..32> cipher_suite(2)
        size_t sid = body[34];
        if( len >= 2 + 32 + 1 + sid + 2 )
        {
            unsigned suite = ( (unsigned)body[35 + sid] << 8 ) | body[36 + sid];
            unsigned version = ( (unsigned)body[0] << 8 ) | body[1];

            // TLS 1.3 сообщает настоящую версию в расширении supported_versions(43),
            // а в поле версии оставляет 3.3. Дальше: compression(1) extensions<0..2^16-1>.
            size_t pos = 37 + sid + 1;
            if( len >= pos + 2 )
            {
                size_t end = pos + 2 + ( ( (size_t)body[pos] << 8 ) | body[pos + 1] );
                pos += 2;
                if( end > len )
                    end = len;
                while( end - pos >= 4 )
                {
                    unsigned ext = ( (unsigned)body[pos] << 8 ) | body[pos + 1];
                    size_t ext_len = ( (size_t)body[pos + 2] << 8 ) | body[pos + 3];
                    pos += 4;
                    if( end - pos < ext_len )
                        break;
                    if( ext == 43 && ext_len == 2 )
                        version = ( (unsigned)body[pos] << 8 ) | body[pos + 1];
                    pos += ext_len;
                }
            }

            LOG_DEBUG( "[%u] %s рукопожатие: ServerHello, %zu байт, версия TLS 1.%u, набор шифров 0x%04X",
                       conn_id, dir, len, ( version & 0xFF ) ? ( version & 0xFF ) - 1 : 0, suite );
            return;
        }
    }

    if( msg_type == 13 )
        certificate_requested = true;

    LOG_DEBUG( "[%u] %s рукопожатие: %s(%d), %zu байт",
               conn_id, dir, handshake_type_name( msg_type ), msg_type, len );
}

} // namespace pygosttls
