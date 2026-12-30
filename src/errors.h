// Расшифровка кодов ошибок Windows/SSPI и оповещений TLS для сообщений и журнала.
#ifndef PYGOSTTLS_ERRORS_H_INCLUDED
#define PYGOSTTLS_ERRORS_H_INCLUDED

#include <cstdint>
#include <string>

namespace pygosttls {

const char * code_name( uint32_t code );   // nullptr, если код неизвестен
const char * code_hint( uint32_t code );   // пояснение или nullptr
std::string  code_text( uint32_t code );   // "ИМЯ (0x........): пояснение"
const char * alert_name( int description );

} // namespace pygosttls

#endif // PYGOSTTLS_ERRORS_H_INCLUDED
