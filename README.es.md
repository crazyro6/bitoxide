<p align="center"><img src="assets/bitoxide-icon.svg" width="112" alt=""></p>
<h1 align="center">Bitoxide</h1>
<p align="center">Un programa de escritorio nativo para Windows, Linux y macOS y cuentas de Bitwarden, escrito en Rust.<br>Sin Electron, sin navegador dentro, un solo archivo.</p>
<p align="center"><a href="https://roypara.com/bitoxide/es">Web</a> · <a href="README.md">English</a> · <b>Español</b></p>

![La caja fuerte en Bitoxide, tema claro](website/screenshot-light.png)

> [!IMPORTANT]
> Bitoxide **no es oficial**. No lo hace, respalda ni atiende Bitwarden Inc.
>
> Es una versión temprana y **nadie externo ha revisado todavía su seguridad**. Hasta entonces, no dependas solo de él para entrar en tu caja fuerte: ten a mano la app oficial o la web, y una copia cifrada.

## Qué es

Bitoxide lee y escribe tu caja fuerte de Bitwarden desde una ventana nativa y pequeña. Funciona con bitwarden.com, bitwarden.eu y servidores propios, también [Vaultwarden](https://github.com/dani-garcia/vaultwarden), y todo el cifrado de la caja lo hace el [SDK de código abierto](https://github.com/bitwarden/sdk-internal) de Bitwarden. La meta es servir de reemplazo de la app oficial de escritorio: misma cuenta, mismos menús y atajos, y la extensión oficial del navegador conectada a él.

| | Bitoxide 0.1.0 | App oficial de escritorio |
|---|---|---|
| Espacio en disco | unos 50 MB, un solo `.exe` | 659 MB |
| Tiempo en abrir | de 0,14 a 0,56 s | de 1,3 a 2,6 s |

Medido en un solo PC con Windows 11, con la versión 2026.5.0 de la app oficial para el arranque. Cada una se midió de una manera, así que es orientativo.

## Sistemas

| Sistema | Estado |
|---|---|
| Windows 11 de 64 bits | Funciona |
| Windows 10 de 64 bits | Debería funcionar, sin probar |
| Linux de 64 bits, Intel o AMD | Funciona desde glibc 2.35 (Ubuntu 22.04, Debian 12, Fedora 36). Probado en Ubuntu y Debian con X11, y lo básico con Wayland (Sway). GNOME y KDE, sin probar |
| macOS 11 o posterior | Experimental: se compila, pasa las pruebas que no piden servidor y se abre en macOS 15, pero nadie ha entrado aún en una cuenta con él en un Mac |

Lo que cambia de un sistema a otro:

| | Windows | Linux | macOS |
|---|---|---|---|
| Desbloquear con el sistema | Windows Hello | Tu contraseña del sistema o la huella (polkit) | Touch ID o tu contraseña |
| Autoescritura en otros programas | Sí | No, y la app oficial tampoco | No, y la app oficial tampoco |
| Impedir las capturas de pantalla | Sí | No es posible | Sí |
| Actualizarse desde el programa | Sí | Abre la página de descarga | Abre la página de descarga |

## Funciones

**Caja fuerte**
- Entradas, tarjetas, identidades, notas seguras, claves SSH, cuentas bancarias, carnets de conducir y pasaportes: crear, editar, clonar, archivar, borrar y restaurar.
- Carpetas, favoritos, campos personalizados, historial de contraseñas y códigos TOTP.
- Un menú en cada elemento con el botón derecho, para copiar cualquiera de sus datos, abrir su web o cambiarlo sin abrirlo. Se pueden mover, archivar o borrar varios a la vez.
- Comprueba si una contraseña ha salido en una filtración conocida, cuando se lo pides.
- Adjuntos, de hasta 500 MB cada uno.
- Organizaciones y carpetas compartidas, con sus permisos y normas.
- Sincronización al momento. Si algo ha cambiado en otro equipo mientras lo editabas, Bitoxide avisa y no lo pisa.
- Sin conexión se puede leer.
- Hasta cinco cuentas.

**Send:** textos y archivos, con caducidad, contraseña y límite de visualizaciones.

**Generador:** contraseñas, frases, nombres de usuario y alias de correo de seis servicios.

**Entrar**
- Con contraseña maestra, clave API personal, permiso desde otro equipo o inicio de sesión único (SSO).
- Segundo paso con app de códigos, correo, llave de seguridad, Duo o código de recuperación.
- Desbloqueo con la contraseña maestra, un PIN o el sistema (Windows Hello, Touch ID o polkit).

**Importar y exportar**
- Importa de Bitwarden, Chrome, Edge, Brave, Opera, Vivaldi, Firefox, Safari, LastPass, KeePass, KeePassXC, 1Password (CSV), Dashlane y Proton Pass (CSV).
- Exporta a JSON, CSV, JSON cifrado o ZIP con adjuntos.

**En tu equipo**
- Desbloquea la extensión oficial del navegador con el sistema, en Chrome, Edge, Firefox, Brave y otros.
- Agente SSH que pregunta en cada uso, o solo una vez hasta que se bloquee la caja fuerte.
- Autoescritura en otros programas con un atajo (Windows).
- Icono junto al reloj, inicio con la sesión y bloqueo al bloquear o suspender el equipo.
- Impedir las capturas de pantalla, si quieres.
- Temas claro y oscuro, 62 idiomas y compatible con lectores de pantalla.

![Bitoxide, tema oscuro](website/screenshot-dark.png)

## Instalar

**Windows**

- **`bitoxide-setup.exe`** lo instala solo para tu usuario, sin permisos de administrador. Se quita desde *Configuración > Aplicaciones* de Windows.
- **`bitoxide-portable.zip`** funciona desde cualquier carpeta. Lo guarda todo en la carpeta `data`, junto al programa.

El programa no está firmado con un certificado de pago, así que Windows SmartScreen puede avisar la primera vez. Compara el archivo con el SHA-256 publicado con la versión:

```powershell
Get-FileHash .\bitoxide-setup.exe
```

**Linux**

- **`bitoxide_0.1.0_amd64.deb`** para Debian, Ubuntu, Mint y parecidos: `sudo apt install ./bitoxide_0.1.0_amd64.deb`.
- **`bitoxide-x86_64.AppImage`** para los demás: dale permiso para abrirse (`chmod +x`) y ábrelo. Para guardar los datos a su lado, crea junto a él una carpeta llamada `data`.

Necesita un llavero, que GNOME, KDE y casi todos los escritorios ya traen. En GNOME el icono junto al reloj solo sale con la extensión *AppIndicator*; sin ella, abrir Bitoxide otra vez trae su ventana.

**macOS**

- **`bitoxide-macos.zip`** sirve para los chips de Apple y de Intel. Descomprímelo y mueve Bitoxide a *Aplicaciones*. No está firmado con una cuenta de desarrollador de Apple, así que macOS lo bloquea la primera vez: abre *Ajustes del Sistema > Privacidad y seguridad* y elige *Abrir igualmente*. Al actualizarlo, macOS puede volver a pedir permiso para usar su llavero.

Los archivos están en [Releases](https://github.com/crazyro6/bitoxide/releases). También puedes [compilarlo tú](#compilar).

## La primera vez en bitwarden.com

Elige el servidor de tu cuenta: **bitwarden.com y bitwarden.eu no comparten cuentas**. Después entra con tu correo y tu contraseña maestra.

Si bitwarden.com los rechaza aunque estén bien, usa tu **clave API personal**. Pasa con las cuentas que usan Argon2id, lo normal en las más nuevas: bitwarden.com no le dice a Bitoxide cómo va cifrada cada cuenta y contesta siempre con los ajustes antiguos. En bitwarden.eu sí lo dice.

1. Abre la caja fuerte web de tu servidor y ve a *Ajustes > Seguridad > Claves > Ver clave API*.
2. En Bitoxide elige *Entrar con la clave API* y escribe el `client_id`, el `client_secret` y tu contraseña maestra.

Solo se hace una vez por equipo. Los servidores propios tienen que usar `https`.

## Usarlo en lugar de la app oficial

Nada cambia en tu equipo hasta que lo pides. En *Ajustes* está el botón **Usar en lugar de Bitwarden**: la extensión del navegador y los enlaces `bitwarden://` pasan a llegar a Bitoxide. Guarda lo que había antes, y otro botón lo deja como estaba.

Para desbloquear la extensión, activa antes el desbloqueo del sistema (Windows Hello, Touch ID o polkit) para esa cuenta en Bitoxide. Ten la extensión al día: se ha probado con la versión 2026.11.3, y las más viejas pueden no conectar.

En Linux, los navegadores instalados como Flatpak no llegan a Bitoxide.

### Agente SSH en Linux y macOS

Actívalo en *Ajustes* y añade esta línea a la configuración de tu terminal (`~/.bashrc`, `~/.zshrc`):

```sh
export SSH_AUTH_SOCK=$HOME/.bitoxide-ssh-agent.sock
```

## Atajos

En Mac, `Cmd` en lugar de `Ctrl`.

| Teclas | Qué hacen |
|---|---|
| `Ctrl+N` | Entrada nueva |
| `Ctrl+Mayús+L` / `C` / `I` / `S` / `K` | Entrada, tarjeta, identidad, nota o clave SSH nueva |
| `Ctrl+F` | Buscar |
| `Ctrl+U` / `Ctrl+P` / `Ctrl+T` | Copiar usuario, contraseña o código TOTP |
| `Ctrl+G` | Generador |
| `Ctrl+L` | Bloquear |
| `Ctrl+,` | Ajustes |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom |
| `Ctrl+Mayús+T` | Siempre por encima |
| `F11` | Pantalla completa |
| `Ctrl+Shift+M` | Esconder junto al reloj |

## Seguridad

- **Nada de criptografía propia.** El cifrado pasa por el SDK de Bitwarden, fijado a una versión exacta.
- **Lo que no entiende, no lo toca.** Una entrada con datos desconocidos o dañados queda en solo lectura.
- **En el disco** la caja fuerte sigue cifrada, y además los archivos van cerrados con una clave que solo tiene tu usuario: DPAPI en Windows y el llavero en Linux y macOS. Al cerrar sesión se borran.
- **En Linux, los programas que abras tú pueden leer el llavero.** Por eso, aunque uses el desbloqueo del sistema, al abrir el programa se pide la contraseña maestra, salvo que lo quites.
- **Portapapeles:** lo copiado se borra al minuto, salvo que lo cambies, y no entra en el historial del portapapeles, si tu programa de historial respeta esa marca. La excepción es `Ctrl+C` sobre un texto a la vista, que puede llegar al historial un instante.
- **Sin telemetría.** Se conecta al servidor de tu cuenta, a su servicio de iconos si los tienes puestos, y a un servicio de alias solo cuando lo usas. Comprobar si una contraseña se ha filtrado pregunta a [Have I Been Pwned](https://haveibeenpwned.com/Passwords) con los cinco primeros caracteres de su resumen: ni la contraseña ni el resumen entero salen de tu equipo.
- **Se identifica como lo que es** ante el servidor, sin hacerse pasar por la app oficial.
- **Las actualizaciones** solo se aceptan si son más nuevas y van firmadas con la clave del proyecto. Sin esa clave están apagadas.

Para avisar de un fallo de seguridad, mira [SECURITY.md](SECURITY.md).

Tus datos están en `%LOCALAPPDATA%\Bitoxide` en Windows, `~/.local/share/Bitoxide` en Linux y `~/Library/Application Support/Bitoxide` en macOS, o en `data` en la versión portátil.

## Lo que falta

- No abre cuentas de empresa sin contraseña maestra (dispositivos de confianza o Key Connector).
- No se puede entrar con una llave de acceso, igual que en la app de escritorio oficial. Tampoco sirve de proveedor de llaves de acceso de Windows, que exige un certificado de pago.
- No importa el `.1pux` de 1Password, NordPass ni los programas menos comunes. Las copias ZIP de Bitwarden se exportan, pero no se importan.
- Faltan el árabe, el persa y el hebreo, porque la ventana aún no se puede colocar de derecha a izquierda.
- Cerca de un tercio de los textos solo está en español e inglés. En los demás idiomas salen en inglés.
- En Linux y macOS las llaves de seguridad funcionan sin su PIN, y las que solo admiten el antiguo U2F no funcionan.
- En Linux se bloquea por falta de uso en GNOME, KDE y cualquier escritorio con X11. En otros escritorios con Wayland solo cuenta el tiempo desde que tocaste su ventana.
- Sin probar con lo de verdad: Duo, una llave de seguridad física, los servicios de alias y abrir la extensión en Edge y en el propio Firefox (funciona en Zen, que está hecho a partir de él). Muchas funciones solo se han probado con Vaultwarden.

La lista completa, con el motivo de cada ausencia, está en [docs/design.md](docs/design.md) (en inglés).

## Compilar

Hace falta [Rust](https://rustup.rs), que elige solo la versión correcta, y además:

- **Windows:** la opción *Desarrollo para el escritorio con C++* de Visual Studio Build Tools.
- **Linux:** `sudo apt install build-essential libfontconfig1-dev libudev-dev libxkbcommon-dev`, o lo mismo en tu distribución.
- **macOS:** `xcode-select --install`.

```sh
cd app
cargo build --release
```

El programa queda en `app/target/release/bitoxide` (`bitoxide.exe` en Windows). Para preparar las descargas, que quedan en `dist/`:

| Sistema | Orden |
|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1` |
| Linux | `packaging/linux/build.sh` (necesita también `squashfs-tools`) |
| macOS | `packaging/macos/build.sh` |

## Pruebas

```powershell
cd app
cargo test
```

Así se pasan las que no necesitan servidor. Las demás usan servidores Vaultwarden locales en Linux o WSL y cuentas inventadas: ver [core/tests/README.md](core/tests/README.md) y [app/tests/README.md](app/tests/README.md).

## Cómo está organizado

| Carpeta | Qué hay |
|---|---|
| `core/` | El núcleo: cuenta, caja cifrada, sincronización, conexión con el navegador y agente SSH. Es lo único que toca secretos |
| `app/` | La ventana, hecha con [Slint](https://slint.dev), y lo propio de cada sistema |
| `packaging/` | Cómo se hacen las descargas de cada sistema |
| `assets/` | Logo |
| `docs/` | [Cómo está pensado](docs/design.md): reglas, decisiones y lo que falta |
| `website/` | La web y las capturas. La copia de roypara.com/bitoxide está en el repositorio [roypara.com](https://github.com/crazyro6/roypara.com) |

## Contribuir

Los avisos y las propuestas de cambios pueden ser en español o en inglés. El código, los comentarios y los mensajes de commit van en inglés. Lee antes las [reglas de seguridad](docs/design.md#security-rules) y, antes de proponer un cambio, pasa `cargo fmt`, `cargo clippy --all-targets` y `cargo test` en la carpeta que hayas tocado. Usa siempre datos inventados y no pegues nunca una contraseña, una clave o una copia de verdad.

## Licencia

Bitoxide es software libre con licencia [GNU GPL v3.0](LICENSE).

Incluye el SDK de Bitwarden y traducciones de [bitwarden/clients](https://github.com/bitwarden/clients), ambos con GPL v3.0, y otras bibliotecas que están en [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt). No usa código con la Bitwarden License.

Bitwarden es una marca de Bitwarden Inc. Rust es una marca de la Rust Foundation. Bitoxide no está afiliado a ninguna de las dos.
