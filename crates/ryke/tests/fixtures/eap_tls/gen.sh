#!/usr/bin/env bash
# Throwaway EAP-TLS fixtures (tests / local strongSwan interop only).
# Typical strongSwan EAP-TLS PKI: RSA CA, RSA-2048 server cert
# (serverAuth, SAN DNS), RSA-2048 per-user client cert (clientAuth, CN = UPN).
set -euo pipefail
cd "$(dirname "$0")"
SERVER_DNS="${SERVER_DNS:-vpn.test.local}"
UPN="${UPN:-alice@test.local}"

openssl genrsa -out ca.key 2048 2>/dev/null
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=Test EAP-TLS CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -out ca.crt

openssl genrsa -out server.key 2048 2>/dev/null
openssl req -new -key server.key -subj "/CN=${SERVER_DNS}" -out server.csr
cat > server.ext <<EOF
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:${SERVER_DNS}
EOF
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -sha256 \
    -extfile server.ext -out server.crt 2>/dev/null

openssl genrsa -out client.key 2048 2>/dev/null
openssl req -new -key client.key -subj "/CN=${UPN}" -out client.csr
cat > client.ext <<EOF
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
subjectAltName = email:${UPN}
EOF
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -sha256 \
    -extfile client.ext -out client.crt 2>/dev/null

# PKCS#8 copies for rustls.
openssl pkcs8 -topk8 -nocrypt -in client.key -out client.pk8.pem
openssl pkcs8 -topk8 -nocrypt -in server.key -out server.pk8.pem

# P-256 client (the shape of a Secure Enclave key), same subject.
openssl ecparam -name prime256v1 -genkey -noout -out client_ec.key
openssl req -new -key client_ec.key -subj "/CN=${UPN}" -out client_ec.csr
cat > client_ec.ext <<EOF
basicConstraints=CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = clientAuth
subjectAltName = email:${UPN}
EOF
openssl x509 -req -in client_ec.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3650 -sha256 \
    -extfile client_ec.ext -out client_ec.crt 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in client_ec.key -out client_ec.pk8.pem

for f in ca server client client_ec; do openssl x509 -in $f.crt -outform DER -out $f.der; done
# Keep the leaf keys only as PKCS#8; drop the CA key so no new certs can be minted.
rm -f ./*.csr ./*.ext ./*.srl ./*.key
