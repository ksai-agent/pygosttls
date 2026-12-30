// Граница платформы: всё, что зависит от ОС, объявлено здесь и реализовано
// в src/platform/<семейство>.cpp. Остальной код pygosttls платформенно-независим.
//
// Новая ОС: добавить реализацию этих функций и строку в cmake/targets.cmake.
#ifndef PYGOSTTLS_PLATFORM_H_INCLUDED
#define PYGOSTTLS_PLATFORM_H_INCLUDED

#include <cstddef>

namespace pygosttls {
namespace platform {

// Сравнение строк ASCII без учёта регистра.
bool strcaseeq( const char * a, const char * b );

// Местное время "ГГГГ-ММ-ДД чч:мм:сс.ммм" в buf.
void format_time( char * buf, size_t cap );

// Идентификатор потока для журнала.
unsigned long thread_id();

} // namespace platform
} // namespace pygosttls

#endif // PYGOSTTLS_PLATFORM_H_INCLUDED
