// Пассивный разбор потока записей TLS для журнала и диагностики.
//
// Разбираются только заголовки записей и незашифрованные сообщения
// (рукопожатие до ChangeCipherSpec, оповещения). На работу движка разбор
// не влияет: при любых сомнениях он отключается сам.
#ifndef PYGOSTTLS_TRACE_H_INCLUDED
#define PYGOSTTLS_TRACE_H_INCLUDED

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pygosttls {

struct RecordTracer
{
    explicit RecordTracer( const char * direction );

    // Очередной кусок потока; границы кусков произвольны.
    void feed( unsigned conn_id, const uint8_t * data, size_t len );

    const char * dir;
    uint64_t records = 0;
    int alert_level = -1;        // последнее незашифрованное оповещение
    int alert_description = -1;
    bool certificate_requested = false;   // виден незашифрованный CertificateRequest (TLS 1.2)

private:
    void on_record( unsigned conn_id );
    void on_handshake( unsigned conn_id, int msg_type, const uint8_t * body, size_t len );

    uint8_t header[5];
    size_t header_len = 0;
    bool in_record = false;
    int type = 0;
    size_t remaining = 0;
    bool capture = false;
    bool encrypted = false;
    bool lost = false;
    std::vector<uint8_t> payload;
    std::vector<uint8_t> handshake;
};

} // namespace pygosttls

#endif // PYGOSTTLS_TRACE_H_INCLUDED
