#!/bin/sh
# Одноразовая тестовая инфраструктура ключей (ГОСТ Р 34.10-2012, 256 бит).
#
#   make-pki.sh <каталог>
#
# Ключи и сертификаты создаёт OpenSSL + gost-engine. КриптоПро CSP здесь не нужен:
# в его хранилища их устанавливает install-pki.sh — в контейнере, где идут тесты.
# Пароли здесь тестовые и вне стенда не используются.
set -eu

dir="$1"
here="$(cd "$(dirname "$0")" && pwd)"
export OPENSSL_CONF="$here/openssl-gost.cnf"

mkdir -p "$dir"
cd "$dir"

newkey="-newkey gost2012_256 -pkeyopt paramset:A -nodes"

ca() { # ca <имя> <CN>
    openssl req -x509 $newkey -keyout "$1.key" -out "$1.crt" -days 30 -subj "/CN=$2" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
}

leaf() { # leaf <имя> <CN> <УЦ> <файл расширений>
    openssl req $newkey -keyout "$1.key" -out "$1.csr" -subj "/CN=$2" 2>/dev/null
    openssl x509 -req -in "$1.csr" -CA "$3.crt" -CAkey "$3.key" -CAcreateserial \
        -out "$1.crt" -days 30 -extfile "$4" 2>/dev/null
    openssl x509 -in "$1.crt" -outform DER -out "$1.der"
}

pfx() { # pfx <имя> <пароль>
    openssl pkcs12 -export -inkey "$1.key" -in "$1.crt" -out "$1.pfx" -name "$1" \
        -keypbe gost89 -certpbe gost89 -macalg md_gost12_512 -passout "pass:$2"
}

cat > server.ext <<X
subjectAltName=DNS:localhost
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment,keyAgreement
basicConstraints=CA:FALSE
X
cat > client.ext <<X
extendedKeyUsage=clientAuth
keyUsage=critical,digitalSignature,keyAgreement
basicConstraints=CA:FALSE
X

ca ca "pygosttls test CA"
ca evil-ca "pygosttls untrusted CA"

leaf server localhost ca server.ext
leaf evil-server localhost evil-ca server.ext
leaf client pygosttls-client ca client.ext
leaf client-pin pygosttls-client-pin ca client.ext

pfx client pfx-secret-1
pfx client-pin pfx-secret-2

thumb() { openssl x509 -in "$1.crt" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g' | tr 'A-F' 'a-f'; }
thumb client > client.sha1
thumb client-pin > client-pin.sha1

echo "pki: создано в $dir"
