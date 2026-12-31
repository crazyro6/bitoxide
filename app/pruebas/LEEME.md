# Pruebas de la app

Solo con cuentas inventadas y el servidor de pruebas de este equipo (ver `../nucleo/pruebas/LEEME.md`). No abren ninguna ventana ni tocan el portapapeles de verdad.

- `cargo test`: las que no necesitan servidor.
- Las demás, de una en una, porque la interfaz solo admite un bucle por proceso: `cargo test un_dia_entero -- --ignored`, y lo mismo con `dialogos_y_tipos`, `dos_equipos`, `otras_formas_de_entrar`, `copias`, `archivar_adjuntar_y_enviar`, `varias_cuentas`, `muchas_entradas`, `organizaciones_en_pantalla`, `cerrar_por_inactividad`, `cuenta_de_empresa`, `iconos_e_idiomas`, `abrir_con_pin_y_hello`, `con_otros_programas` e `importar_alias_y_teclado`. Las de Windows Hello usan uno de mentira.
- `cargo test teclea_en_la_ventana -- --ignored`: esta sí pone una ventana delante un momento y escribe en ella.
- Con `FOTOS=<carpeta>` guardan cada pantalla en un archivo `.ppm`.

## A mano, sin usar una cuenta real

1. En `nucleo`: `cargo run --features pruebas --example cuenta_inventada -- cuenta.json` crea una cuenta con 40 entradas en el servidor de pruebas.
2. Abrir la app con `--datos <carpeta vacía>` y entrar en `http://127.0.0.1:8087` con los datos de ese archivo.

`inventado.kdbx` lo escribe la prueba `keepass_alias_y_copia_con_adjuntos` del núcleo si se le da `GUARDAR_KDBX=<archivo>`. Su contraseña es `abre`.
