#!/bin/sh
# Устанавливает тестовые ключи (make-pki.sh) в КриптоПро CSP этого контейнера:
# доверенный корень и два клиентских ключа.
#
#   install-pki.sh <каталог>
set -eu

cd "$1"

certmgr -install -store mRoot -file ca.crt >/dev/null

# Контейнер без пароля и контейнер с ПИН-кодом.
certmgr -install -pfx -file client.pfx -pin pfx-secret-1 -newpin "" -silent >/dev/null
certmgr -install -pfx -file client-pin.pfx -pin pfx-secret-2 -newpin 9753-pin -silent >/dev/null

echo "pki: установлено в КриптоПро CSP"
certmgr -list -store uMy | grep -E 'Subject|Thumbprint|PrivateKey|Container' || true
