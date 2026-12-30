#!/bin/sh
# Abre una copia protegida por contrasena solo con OpenSSL 3.2 o posterior, para comprobar que lo
# que exportamos se puede leer sin nuestro codigo. Solo con archivos inventados: la contrasena
# queda a la vista en la lista de procesos.
# uso: abrir_con_openssl.sh copia.json contrasena > claro.json
set -e
hex() { od -An -v -tx1 | tr -d ' \n'; }
campo() { sed -n "s/.*\"$1\": *\"\{0,1\}\([^\",}]*\).*/\1/p" "$archivo" | head -1; }
archivo=$1
clave=$(printf %s "$2" | hex) sal=$(campo salt) vueltas=$(campo kdfIterations)
if [ "$(campo kdfType)" = 1 ]; then
  s=$(printf %s "$sal" | openssl dgst -sha256 -binary | hex)
  k=$(openssl kdf -keylen 32 -binary -kdfopt hexpass:"$clave" -kdfopt hexsalt:"$s" -kdfopt iter:"$vueltas" \
    -kdfopt memcost:"$(($(campo kdfMemory) * 1024))" -kdfopt lanes:"$(campo kdfParallelism)" -kdfopt threads:1 ARGON2ID | hex)
else
  k=$(openssl kdf -keylen 32 -binary -kdfopt digest:SHA256 -kdfopt hexpass:"$clave" \
    -kdfopt hexsalt:"$(printf %s "$sal" | hex)" -kdfopt iter:"$vueltas" PBKDF2 | hex)
fi
estirar() {
  openssl kdf -keylen 32 -binary -kdfopt mode:EXPAND_ONLY -kdfopt digest:SHA256 -kdfopt hexkey:"$k" \
    -kdfopt info:"$1" HKDF | hex
}
enc=$(estirar enc) mac=$(estirar mac)
abrir() {
  resto=${1#2.}
  iv=${resto%%|*} resto=${resto#*|}
  datos=${resto%%|*} firma=${resto#*|}
  bien=$({ printf %s "$iv" | base64 -d; printf %s "$datos" | base64 -d; } |
    openssl dgst -sha256 -mac HMAC -macopt hexkey:"$mac" -binary | base64 -w0)
  [ "$bien" = "$firma" ] || { echo "la firma no coincide" >&2; exit 1; }
  printf %s "$datos" | base64 -d | openssl enc -d -aes-256-cbc -K "$enc" -iv "$(printf %s "$iv" | base64 -d | hex)"
}
abrir "$(campo encKeyValidation_DO_NOT_EDIT)" > /dev/null
abrir "$(campo data)"
