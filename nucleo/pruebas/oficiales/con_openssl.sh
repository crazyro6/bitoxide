#!/bin/sh
# Cifra un JSON como la app oficial, solo con OpenSSL 3.2 o posterior, para comprobar nuestro
# formato con algo que no sea nuestro codigo.
# uso: con_openssl.sh entrada.json contrasena pbkdf2|argon2id > salida.json
set -e
claro=$1 clave=$2 kdf=$3
sal=$(openssl rand -base64 16)
hex() { od -An -v -tx1 | tr -d ' \n'; }
if [ "$kdf" = argon2id ]; then
  # Bitwarden pasa la sal por SHA-256 antes de Argon2.
  s=$(printf %s "$sal" | openssl dgst -sha256 -binary | hex)
  k=$(openssl kdf -keylen 32 -binary -kdfopt hexpass:"$(printf %s "$clave" | hex)" -kdfopt hexsalt:"$s" \
    -kdfopt iter:3 -kdfopt memcost:65536 -kdfopt lanes:4 -kdfopt threads:1 ARGON2ID | hex)
  extra='"kdfType": 1, "kdfIterations": 3, "kdfMemory": 64, "kdfParallelism": 4'
else
  k=$(openssl kdf -keylen 32 -binary -kdfopt digest:SHA256 -kdfopt hexpass:"$(printf %s "$clave" | hex)" \
    -kdfopt hexsalt:"$(printf %s "$sal" | hex)" -kdfopt iter:600000 PBKDF2 | hex)
  extra='"kdfType": 0, "kdfIterations": 600000'
fi
estirar() {
  openssl kdf -keylen 32 -binary -kdfopt mode:EXPAND_ONLY -kdfopt digest:SHA256 -kdfopt hexkey:"$k" \
    -kdfopt info:"$1" HKDF | hex
}
enc=$(estirar enc) mac=$(estirar mac)
cifrar() { # texto por la entrada
  iv=$(openssl rand -hex 16)
  c=$(openssl enc -aes-256-cbc -K "$enc" -iv "$iv" | hex)
  m=$(printf %s "$iv$c" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$mac" -binary | base64 -w0)
  printf '2.%s|%s|%s' "$(printf %s "$iv" | xxd -r -p | base64 -w0)" "$(printf %s "$c" | xxd -r -p | base64 -w0)" "$m"
}
prueba=$(printf %s 11111111-2222-3333-4444-555555555555 | cifrar)
datos=$(cifrar < "$claro")
printf '{"encrypted": true, "passwordProtected": true, "salt": "%s", %s, "encKeyValidation_DO_NOT_EDIT": "%s", "data": "%s"}\n' \
  "$sal" "$extra" "$prueba" "$datos"
