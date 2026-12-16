#!/bin/sh
# Gera uma CA propria e certificados de servidor e cliente (mTLS). Uso academico.
set -e
OUT="${1:-./certs}"
mkdir -p "$OUT"
cd "$OUT"

if [ -f ca.crt ] && [ -f server.crt ] && [ -f client.crt ]; then
  echo "Certificados ja existem em $OUT; nada a fazer."
  exit 0
fi

# Autoridade certificadora
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 365 -subj "/CN=LabRemoto-CA" -out ca.crt

# Servidor (SAN precisa conter o nome DNS usado pelo cliente: lab-server)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out server.key
openssl req -new -key server.key -subj "/CN=lab-server" -out server.csr
printf "subjectAltName=DNS:lab-server,DNS:localhost\nextendedKeyUsage=serverAuth\n" > server.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 365 -sha256 -extfile server.ext

# Cliente (autenticacao mutua)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out client.key
openssl req -new -key client.key -subj "/CN=lab-client" -out client.csr
printf "extendedKeyUsage=clientAuth\n" > client.ext
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out client.crt -days 365 -sha256 -extfile client.ext

# A chave da CA nao e mais necessaria depois de assinar. Chaves legiveis p/ o usuario nao-root do contêiner (demo).
rm -f ca.key *.csr *.ext *.srl
chmod 644 *.key *.crt
echo "Certificados gerados em $OUT"
