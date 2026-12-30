# Pruebas del núcleo

Solo con cuentas inventadas y servidores locales, salvo `internet_`, que envía datos inventados a bitwarden.com y bitwarden.eu.

1. En Ubuntu (WSL), como root: `sh pruebas/servidores.sh`. Arranca dos Vaultwarden y un buzón de mentira.
2. `cargo test -- --include-ignored --skip oficial_`

## Con la app oficial

Los pasos `oficial_` van en orden. `NUCLEO_OFICIAL` es la carpeta de intercambio; con `NUCLEO_ANTIGUO=1` se usa el cifrado antiguo.

1. `oficial_1` crea la cuenta y 8 entradas. Los datos de acceso quedan en `cuenta.json`.
2. Entrar en la extensión oficial, exportar en JSON sin cifrar a `exportado.json` y ejecutar `oficial_2`.
3. Importar en la extensión `importar.json` y ejecutar `oficial_3`.
4. En la extensión: restaurar "en la papelera", tirar "nuestra nota", renombrar la carpeta "Suya" como "Renombrada por la oficial" y borrar "Nuestra". Ejecutar `oficial_4`.

## Con la cuenta de prueba de bitwarden.com

`cargo run --example comprobar_cuenta` pide la clave API y la contraseña, y borra lo que crea.
