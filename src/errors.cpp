#include "errors.h"

#include <cstdio>

namespace pygosttls {

namespace {

struct CodeName { uint32_t code; const char * name; const char * hint; };

// Коды Windows/SSPI/CryptoAPI, которые возвращают msspi и КриптоПро CSP.
const CodeName g_codes[] = {
    // Общие
    { 0x00000006, "ERROR_INVALID_HANDLE", nullptr },
    { 0x0000001D, "ERROR_WRITE_FAULT", nullptr },
    { 0x0000001E, "ERROR_READ_FAULT", "соединение закрыто удалённой стороной" },
    { 0x00000032, "ERROR_NOT_SUPPORTED", nullptr },
    { 0x0000006F, "ERROR_BUFFER_OVERFLOW", nullptr },
    { 0x0000007E, "ERROR_MOD_NOT_FOUND", "не найдена библиотека КриптоПро CSP (libssp)" },
    { 0x0000007F, "ERROR_PROC_NOT_FOUND", nullptr },
    { 0x000000A0, "ERROR_BAD_ARGUMENTS", nullptr },
    { 0x000000EA, "ERROR_MORE_DATA", nullptr },
    { 0x0000000D, "ERROR_INVALID_DATA", nullptr },
    { 0x00000456, "ERROR_MEDIA_CHANGED", "параметры сеанса изменились при пересогласовании" },
    { 0x00000490, "ERROR_NOT_FOUND", nullptr },
    { 0x000004CA, "ERROR_GRACEFUL_DISCONNECT", nullptr },
    { 0x0000054F, "ERROR_INTERNAL_ERROR", nullptr },
    // SSPI
    { 0x80090300, "SEC_E_INSUFFICIENT_MEMORY", nullptr },
    { 0x80090301, "SEC_E_INVALID_HANDLE", nullptr },
    { 0x80090302, "SEC_E_UNSUPPORTED_FUNCTION", nullptr },
    { 0x80090303, "SEC_E_TARGET_UNKNOWN", nullptr },
    { 0x80090304, "SEC_E_INTERNAL_ERROR", nullptr },
    { 0x80090305, "SEC_E_SECPKG_NOT_FOUND", nullptr },
    { 0x80090308, "SEC_E_INVALID_TOKEN", "получены некорректные данные TLS" },
    { 0x8009030C, "SEC_E_LOGON_DENIED", nullptr },
    { 0x8009030D, "SEC_E_UNKNOWN_CREDENTIALS", nullptr },
    { 0x8009030E, "SEC_E_NO_CREDENTIALS", "нет доступа к закрытому ключу клиентского сертификата" },
    { 0x8009030F, "SEC_E_MESSAGE_ALTERED", "нарушена целостность записи TLS" },
    { 0x80090310, "SEC_E_OUT_OF_SEQUENCE", nullptr },
    { 0x80090317, "SEC_E_CONTEXT_EXPIRED", nullptr },
    { 0x80090318, "SEC_E_INCOMPLETE_MESSAGE", nullptr },
    { 0x80090320, "SEC_E_INCOMPLETE_CREDENTIALS", nullptr },
    { 0x80090321, "SEC_E_BUFFER_TOO_SMALL", nullptr },
    { 0x80090322, "SEC_E_WRONG_PRINCIPAL", "имя сервера не соответствует сертификату" },
    { 0x80090325, "SEC_E_UNTRUSTED_ROOT", "корневой сертификат не является доверенным" },
    { 0x80090326, "SEC_E_ILLEGAL_MESSAGE", "сервер отклонил рукопожатие или прислал недопустимое сообщение" },
    { 0x80090327, "SEC_E_CERT_UNKNOWN", nullptr },
    { 0x80090328, "SEC_E_CERT_EXPIRED", nullptr },
    { 0x80090329, "SEC_E_ENCRYPT_FAILURE", nullptr },
    { 0x80090330, "SEC_E_DECRYPT_FAILURE", nullptr },
    { 0x80090331, "SEC_E_ALGORITHM_MISMATCH", "нет общих с сервером версий протокола или наборов шифров" },
    // CryptoAPI / провайдер
    { 0x80090008, "NTE_BAD_ALGID", nullptr },
    { 0x8009000D, "NTE_NO_KEY", nullptr },
    { 0x80090010, "NTE_PERM", nullptr },
    { 0x80090016, "NTE_BAD_KEYSET", "контейнер закрытого ключа не найден" },
    { 0x80090019, "NTE_KEYSET_NOT_DEF", nullptr },
    { 0x8009001D, "NTE_PROVIDER_DLL_FAIL", nullptr },
    { 0x80090020, "NTE_FAIL", nullptr },
    { 0x80090022, "NTE_SILENT_CONTEXT", "провайдеру нужен ввод (ПИН), но интерфейс отключён" },
    { 0x8009002A, "NTE_INVALID_PARAMETER", nullptr },
    { 0x8010006B, "SCARD_W_WRONG_CHV", "неверный ПИН/пароль контейнера" },
    { 0x8010006E, "SCARD_W_CANCELLED_BY_USER", nullptr },
    { 0x80092004, "CRYPT_E_NOT_FOUND", nullptr },
    { 0x8009200B, "CRYPT_E_NO_KEY_PROPERTY", "у сертификата нет ссылки на закрытый ключ" },
    // Проверка сертификата
    { 0x80096004, "TRUST_E_CERT_SIGNATURE", "неверная подпись сертификата" },
    { 0x80096019, "TRUST_E_BASIC_CONSTRAINTS", nullptr },
    { 0x80092010, "CRYPT_E_REVOKED", "сертификат отозван" },
    { 0x80092012, "CRYPT_E_NO_REVOCATION_CHECK", "не удалось проверить отзыв сертификата" },
    { 0x80092013, "CRYPT_E_REVOCATION_OFFLINE", "сервер отзыва недоступен" },
    { 0x800B0101, "CERT_E_EXPIRED", "срок действия сертификата истёк или ещё не наступил" },
    { 0x800B0102, "CERT_E_VALIDITYPERIODNESTING", nullptr },
    { 0x800B0103, "CERT_E_ROLE", nullptr },
    { 0x800B0105, "CERT_E_CRITICAL", nullptr },
    { 0x800B0109, "CERT_E_UNTRUSTEDROOT", "корневой сертификат не является доверенным" },
    { 0x800B010A, "CERT_E_CHAINING", "не удалось построить цепочку до доверенного корня" },
    { 0x800B010D, "CERT_E_UNTRUSTEDTESTROOT", nullptr },
    { 0x800B010E, "CERT_E_REVOCATION_FAILURE", nullptr },
    { 0x800B010F, "CERT_E_CN_NO_MATCH", "имя сервера не соответствует сертификату" },
    { 0x800B0110, "CERT_E_WRONG_USAGE", "сертификат не предназначен для этой цели" },
    { 0x800B0113, "CERT_E_INVALID_POLICY", nullptr },
    { 0x800B0114, "CERT_E_INVALID_NAME", nullptr },
};

struct AlertName { int code; const char * name; };

const AlertName g_alerts[] = {
    { 0, "close_notify" },            { 10, "unexpected_message" },
    { 20, "bad_record_mac" },         { 21, "decryption_failed" },
    { 22, "record_overflow" },        { 30, "decompression_failure" },
    { 40, "handshake_failure" },      { 41, "no_certificate" },
    { 42, "bad_certificate" },        { 43, "unsupported_certificate" },
    { 44, "certificate_revoked" },    { 45, "certificate_expired" },
    { 46, "certificate_unknown" },    { 47, "illegal_parameter" },
    { 48, "unknown_ca" },             { 49, "access_denied" },
    { 50, "decode_error" },           { 51, "decrypt_error" },
    { 60, "export_restriction" },     { 70, "protocol_version" },
    { 71, "insufficient_security" },  { 80, "internal_error" },
    { 86, "inappropriate_fallback" }, { 90, "user_canceled" },
    { 100, "no_renegotiation" },      { 109, "missing_extension" },
    { 110, "unsupported_extension" }, { 112, "unrecognized_name" },
    { 113, "bad_certificate_status_response" },
    { 115, "unknown_psk_identity" },  { 116, "certificate_required" },
    { 120, "no_application_protocol" },
};

} // namespace

const char * code_name( uint32_t code )
{
    for( const auto & c : g_codes )
        if( c.code == code )
            return c.name;
    return nullptr;
}

const char * code_hint( uint32_t code )
{
    for( const auto & c : g_codes )
        if( c.code == code )
            return c.hint;
    return nullptr;
}

std::string code_text( uint32_t code )
{
    char hex[16];
    std::snprintf( hex, sizeof( hex ), "0x%08X", (unsigned)code );

    std::string text;
    const char * name = code_name( code );
    const char * hint = code_hint( code );

    if( name )
    {
        text += name;
        text += " (";
        text += hex;
        text += ")";
    }
    else
        text += hex;

    if( hint )
    {
        text += ": ";
        text += hint;
    }

    return text;
}

const char * alert_name( int description )
{
    for( const auto & a : g_alerts )
        if( a.code == description )
            return a.name;
    return "unknown";
}

} // namespace pygosttls
