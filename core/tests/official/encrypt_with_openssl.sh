#!/bin/sh
# Encrypts a JSON like the official app, with nothing but OpenSSL 3.2 or later, to check our format
# with something other than our own code.
# usage: encrypt_with_openssl.sh input.json password pbkdf2|argon2id > output.json
set -e
plain=$1 password=$2 kdf=$3
salt=$(openssl rand -base64 16)
hex() { od -An -v -tx1 | tr -d ' \n'; }
if [ "$kdf" = argon2id ]; then
  # Bitwarden hashes the salt with SHA-256 before Argon2.
  s=$(printf %s "$salt" | openssl dgst -sha256 -binary | hex)
  k=$(openssl kdf -keylen 32 -binary -kdfopt hexpass:"$(printf %s "$password" | hex)" -kdfopt hexsalt:"$s" \
    -kdfopt iter:3 -kdfopt memcost:65536 -kdfopt lanes:4 -kdfopt threads:1 ARGON2ID | hex)
  extra='"kdfType": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4'
else
  k=$(openssl kdf -keylen 32 -binary -kdfopt digest:SHA256 -kdfopt hexpass:"$(printf %s "$password" | hex)" \
    -kdfopt hexsalt:"$(printf %s "$salt" | hex)" -kdfopt iter:600000 PBKDF2 | hex)
  extra='"kdfType": 0, "kdfIterations": 600000'
fi
expand() {
  openssl kdf -keylen 32 -binary -kdfopt mode:EXPAND_ONLY -kdfopt digest:SHA256 -kdfopt hexkey:"$k" \
    -kdfopt info:"$1" HKDF | hex
}
enc=$(expand enc) mac=$(expand mac)
encrypt() { # text on stdin
  iv=$(openssl rand -hex 16)
  c=$(openssl enc -aes-256-cbc -K "$enc" -iv "$iv" | hex)
  m=$(printf %s "$iv$c" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$mac" -binary | base64 -w0)
  printf '2.%s|%s|%s' "$(printf %s "$iv" | xxd -r -p | base64 -w0)" "$(printf %s "$c" | xxd -r -p | base64 -w0)" "$m"
}
check=$(printf %s 11111111-2222-3333-4444-555555555555 | encrypt)
data=$(encrypt < "$plain")
printf '{"encrypted": true, "passwordProtected": true, "salt": "%s", %s, "encKeyValidation_DO_NOT_EDIT": "%s", "data": "%s"}\n' \
  "$salt" "$extra" "$check" "$data"
