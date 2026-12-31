#!/bin/sh
# Opens a password-protected export with nothing but OpenSSL 3.2 or later, to check that what we
# export can be read without our code. Only with made-up files: the password is visible in the
# process list.
# usage: open_with_openssl.sh export.json password > plain.json
set -e
hex() { od -An -v -tx1 | tr -d ' \n'; }
field() { sed -n "s/.*\"$1\": *\"\{0,1\}\([^\",}]*\).*/\1/p" "$file" | head -1; }
file=$1
password=$(printf %s "$2" | hex) salt=$(field salt) rounds=$(field kdfIterations)
if [ "$(field kdfType)" = 1 ]; then
  s=$(printf %s "$salt" | openssl dgst -sha256 -binary | hex)
  k=$(openssl kdf -keylen 32 -binary -kdfopt hexpass:"$password" -kdfopt hexsalt:"$s" -kdfopt iter:"$rounds" \
    -kdfopt memcost:"$(($(field kdfMemory) * 1024))" -kdfopt lanes:"$(field kdfParallelism)" -kdfopt threads:1 ARGON2ID | hex)
else
  k=$(openssl kdf -keylen 32 -binary -kdfopt digest:SHA256 -kdfopt hexpass:"$password" \
    -kdfopt hexsalt:"$(printf %s "$salt" | hex)" -kdfopt iter:"$rounds" PBKDF2 | hex)
fi
expand() {
  openssl kdf -keylen 32 -binary -kdfopt mode:EXPAND_ONLY -kdfopt digest:SHA256 -kdfopt hexkey:"$k" \
    -kdfopt info:"$1" HKDF | hex
}
enc=$(expand enc) mac=$(expand mac)
open_part() {
  rest=${1#2.}
  iv=${rest%%|*} rest=${rest#*|}
  data=${rest%%|*} tag=${rest#*|}
  good=$({ printf %s "$iv" | base64 -d; printf %s "$data" | base64 -d; } |
    openssl dgst -sha256 -mac HMAC -macopt hexkey:"$mac" -binary | base64 -w0)
  [ "$good" = "$tag" ] || { echo "the signature does not match" >&2; exit 1; }
  printf %s "$data" | base64 -d | openssl enc -d -aes-256-cbc -K "$enc" -iv "$(printf %s "$iv" | base64 -d | hex)"
}
open_part "$(field encKeyValidation_DO_NOT_EDIT)" > /dev/null
open_part "$(field data)"
