# Pruebas del núcleo

Solo con cuentas inventadas y servidores locales, salvo `internet_`, que envía datos inventados a bitwarden.com y bitwarden.eu.

1. En Ubuntu (WSL), como root: `sh pruebas/servidores.sh`. Arranca tres Vaultwarden, un buzón de mentira y una empresa inventada para el SSO.
2. `cargo test -- --include-ignored --skip oficial_`

## Con la app oficial

Los pasos `oficial_` van en orden. `NUCLEO_OFICIAL` es la carpeta de intercambio; con `NUCLEO_ANTIGUO=1` se usa el cifrado antiguo.

1. `oficial_1` crea la cuenta y 8 entradas. Los datos de acceso quedan en `cuenta.json`.
2. Entrar en la extensión oficial, exportar en JSON sin cifrar a `exportado.json` y ejecutar `oficial_2`.
3. Importar en la extensión `importar.json` y ejecutar `oficial_3`.
4. En la extensión: restaurar "en la papelera", tirar "nuestra nota", renombrar la carpeta "Suya" como "Renombrada por la oficial" y borrar "Nuestra". Ejecutar `oficial_4`.

## Con la cuenta de prueba de bitwarden.com

`cargo run --example comprobar_cuenta` pide la clave API y la contraseña, y borra lo que crea.

## Archivos de `oficiales`

- `cuenta-v1.json` y `cuenta-v2.json`: sacados de `libs/importer/src/importers/spec-data/bitwarden-json/account-encrypted-v*.json.ts`, en github.com/bitwarden/clients (GPL-3.0). La cuenta y las claves privadas que contienen son sus ejemplos públicos, no de nadie.
- `openssl-*.json`: hechos con `con_openssl.sh`, sin nuestro código.
- `abrir_con_openssl.sh copia.json contraseña`: abre una copia nuestra solo con OpenSSL.
