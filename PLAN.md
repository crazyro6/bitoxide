# Plan: reemplazo de Bitwarden Desktop en Rust

Fecha: 30-12-2026. Referencia: Bitwarden Desktop 2026.12.0 y `sdk-internal` de ese mismo día.
Nombre del proyecto: **Bitoxide**. No puede usar el nombre ni el logo de Bitwarden como propios.
Repositorio: https://github.com/crazyro6/rustwarden.git (se le cambiará el nombre). Mensajes de commit en inglés. Nada de secretos ni datos personales en los commits, porque más adelante será público.

## 1. Objetivo

Una app nativa para Windows que puedas instalar en lugar de Bitwarden Desktop y seguir trabajando igual: misma cuenta, mismas funciones, mismos menús y atajos, y la extensión oficial del navegador conectada a ella.

**Cuenta como reemplazo cuando:**

- Lee y escribe todo lo que lee y escribe la app oficial, sin perder ningún dato.
- Funciona con cuentas de bitwarden.com, bitwarden.eu y servidores propios.
- La extensión oficial se desbloquea a través de ella.
- Se puede volver a la app oficial con un clic, sin dejar restos.

**Fuera de la primera versión:** una extensión propia, la consola de administración de organizaciones y todo lo que Bitwarden publica en `bitwarden_license` (no es GPL).

## 2. Lo que he comprobado

| Punto | Resultado | Consecuencia |
|---|---|---|
| Licencia del SDK y del código nativo de escritorio | GPL v3 | Se pueden usar si la app también es GPL v3 |
| Bóveda en el SDK | Crear, editar, borrar, restaurar, compartir y adjuntos | No hay que reescribirla |
| Sincronización, Send, generador, cambio de claves | Hay código para ello en el SDK | Falta probarlo desde una app |
| **Login con 2FA** | El login nuevo del SDK no lo admite. El antiguo admite app de códigos y correo | Duo, YubiKey y llaves de seguridad hay que hacerlos |
| **Importadores** | El SDK trae KeePass (KDBX) y 1Password. La app oficial tiene unos 70 archivos de importadores en TypeScript | Es el mejor uso para rust-anything |
| **Avisos en tiempo real** | No los he encontrado en el SDK | Hay que hacerlos |
| Windows Hello, agente SSH, autoescritura, proxy del navegador | Ya están en Rust en la app oficial | Se reutilizan |
| Interfaz | Angular, con 2.148 textos y 67 idiomas | Se rehace; los textos se aprovechan |
| Tu PC | Ubuntu en WSL y 16 GB de RAM. Rust, Build Tools y podman ya instalados | Listo para compilar |

## 3. Arquitectura

```
interfaz (Slint)  ->  núcleo  ->  SDK oficial  ->  servidor
                        |
                        +-> sistema: Windows Hello, bandeja, portapapeles, agente SSH
                        +-> proxy del navegador  <-  extensión oficial
```

- **Núcleo:** sesión, bloqueo, sincronización y almacenamiento. Es el único que toca secretos. La interfaz pide un dato concreto cuando lo necesita.
- **SDK:** fijado a una versión exacta y aislado tras una capa propia, porque cambia sin aviso. Actualizarlo debe afectar solo a esa capa.
- **Interfaz: Slint.** Confirmada en la fase 0, con el motor por software. Es nativa, admite GPL y permite imitar la distribución original. Vaultkeeper también la usa, pero el diseño y el código serán propios.
- **100 % Rust en nuestro código.** Sin Tauri, Electron, WebView2, HTML ni JavaScript. Las pantallas se describen en archivos `.slint`, que se compilan a Rust dentro del ejecutable, y se dibujan con un motor escrito en Rust, no con Skia (C++).
- **Excepción heredada del SDK:** dos dependencias incluyen C o ensamblador, SQLite (almacenamiento) y `ring` (conexiones cifradas). Van dentro del ejecutable. No las sustituiremos por código propio.

## 4. Reglas de seguridad

1. Nada de criptografía propia. Todo pasa por el SDK.
2. Si llega un campo o un cifrado que la app no entiende, ese elemento queda en solo lectura. Nunca se guarda a medias.
3. Antes de editar se comprueba que el elemento no haya cambiado en otro dispositivo.
4. Las pruebas usan cuentas y contraseñas inventadas. rust-anything guarda en archivos lo que graba, así que nunca verá datos reales.
5. Ningún secreto en registros, informes de error ni argumentos de programas.
6. Durante el desarrollo no se toca tu instalación de Bitwarden: carpeta de datos aparte y sin registrar `com.8bit.bitwarden` ni `bitwarden://`.
7. La app se identifica ante el servidor como lo que es, sin hacerse pasar por la oficial.
8. No se recomendará a otras personas hasta que alguien externo revise la seguridad.

## 5. Fases

### Fase 0. Comprobar lo dudoso
Prototipos pequeños, para descubrir pronto si algo lo impide.

- Compilar el SDK en Windows y usarlo desde un programa propio.
- Entrar con 2FA, sincronizar, crear, editar y borrar. Primero en un Vaultwarden local en WSL y después en bitwarden.com con una cuenta de prueba.
- Repetirlo con el cifrado antiguo y con el nuevo.
- Lista de 5.000 elementos en Slint: fluidez, lector de pantalla y memoria.
- Conectar la extensión oficial en un navegador separado. Un perfil aparte de Chrome no basta: en Windows la conexión se registra para todo el navegador. Chrome for Testing para Windows tampoco: lee la misma clave del registro que Chrome. En Linux la conexión va dentro del perfil, así que la prueba se hará con Chrome for Testing en Ubuntu (WSL), con el servidor local y una cuenta inventada. Quedan para la fase 4 el registro en Windows y Windows Hello.
- Medir la app oficial: arranque, memoria y tamaño.

**Resultados (30-12-2026), contra Vaultwarden 1.38.0 en local y con datos inventados:**

| Prueba | Resultado |
|---|---|
| El SDK compila en Windows y se usa desde un programa propio | Bien |
| Login, sincronizar, crear, leer desde otra sesión, editar, papelera, restaurar y borrar | Bien, con el cifrado antiguo y con el nuevo |
| 2FA por app | Bien, con un login propio porque el nuevo del SDK no lo admite |
| Editar una copia antigua | El servidor la rechaza; no se pierde el cambio del otro dispositivo |
| 2FA por correo y código de dispositivo nuevo | Escrito, sin probar contra un servidor |
| Login con correo y contraseña en bitwarden.com | **No funciona.** Todo apunta a que nos toma por un bot: da siempre los mismos ajustes de cifrado genéricos y rechaza una contraseña correcta |
| Login con la clave API personal | Bien en local con los dos cifrados y en bitwarden.com con una cuenta de prueba |
| Escribir en bitwarden.com y leerlo con la web oficial | Bien, incluidos ñ, € y emojis |
| Lista de 5.000 elementos en Slint | Bien: 60 fotogramas por segundo y búsqueda en unos 2 ms |
| Accesibilidad | Bien con la interfaz que usan los lectores de pantalla: lee las filas, elige una y busca. Falta probar con Narrador |
| Leer con nuestro programa algo editado en la web | Bien. En bitwarden.com, con la cuenta de prueba, el usuario confirma que coincide (`fase0 leer`). En el servidor local, contraseña, usuario, notas e historial llegan exactos |
| Leer algo editado en la app oficial de escritorio | Pendiente |
| Arranque de la app oficial (2026.5.0) | Entre 1,3 y 2,6 s hasta que su interfaz está en marcha, en 3 arranques. Es aproximado: sale de su propio registro, porque el medidor de ventanas falló, y dos de ellos coincidieron con su actualizador |
| Extensión oficial | Bien: la 2026.11.3 sin modificar, en Chrome para pruebas 159 (Ubuntu), se conecta a nuestro programa y se desbloquea con la clave que este le entrega; repetido tras bloquear |
| Extensión con otra cuenta o sin nuestro programa | Bien: el botón de desbloqueo se apaga y la bóveda sigue cerrada; se recupera sola cuando el programa vuelve |
| Extensión: lo que no cubre la prueba | Registro en Windows, Windows Hello (el prototipo entrega la clave sin preguntar), Edge, Firefox y la extensión de la tienda. Todo ello es de la fase 4 |
| Extensión: desbloqueo compartido con la app | Sin probar: bitwarden.com lo tiene apagado hoy. El SDK ya trae la pieza |

- bitwarden.com no nos envía `kdfSettings` en el primer paso del login, aunque su código público siempre lo incluye. Vaultwarden no hace esto, así que probar solo en local no basta. No nos haremos pasar por la app oficial para evitarlo: se entra con la clave API, y hay que pedir a Bitwarden un identificador propio.
- **Consecuencia para el reemplazo:** mientras no haya identificador, cada usuario de bitwarden.com tendrá que copiar su clave API la primera vez. Los servidores propios no lo necesitan.
- El resumen de la contraseña coincide con el calculado con Python y OpenSSL, con PBKDF2 y con Argon2id.
- Las operaciones del SDK necesitan más pila que la que Windows da al hilo principal: hay que ejecutarlas en hilos de 8 MB.
- La app se identifica con un nombre propio en `User-Agent`, pero usa `client_id=desktop` y el tipo de dispositivo "Windows", porque el servidor solo acepta identificadores conocidos. El SDK añade además `Bitwarden-Client-Name: desktop`. Para tener uno propio hay que pedírselo a Bitwarden.

**Motor de dibujo de Slint** (ventana de prueba con 5.000 elementos, no la app completa):

| | Por software | OpenGL (femtovg) |
|---|---|---|
| Memoria privada | 9 MB | 54 MB |
| Ventana visible, mediana de 7 | 234 ms | 471 ms |
| Desplazamiento | 60 por segundo | 60 por segundo |

Slint queda confirmado, con el motor por software de entrada. No hay C++ ni motor web entre sus dependencias, y el ejecutable ocupa 16 MB.

**Seguimos si** se puede escribir en ambos servidores y la app oficial lee bien el resultado.
**Paramos o replanteamos si** bitwarden.com rechaza el cliente o el SDK no se puede usar fuera de sus apps.
**Si solo falla la extensión**, sigue siendo un buen cliente, pero no un reemplazo completo, y lo decides tú.

### Fase 1. Núcleo
- Login (contraseña, clave API, otro dispositivo), 2FA, bloqueo y desbloqueo.
- Sincronización, caché cifrada, modo sin conexión y avisos en tiempo real.
- Lectura y escritura de todos los tipos de elemento, carpetas y papelera.

**Terminada cuando** cada operación escrita por nosotros se lee igual en la app oficial, y al revés.

**Resultados (30-12-2026).** El código está en `nucleo/` y cómo repetir las pruebas, en `nucleo/pruebas/LEEME.md`. Salvo que se diga otra cosa, contra Vaultwarden en local y con cuentas inventadas. La escritura y lectura de los 8 tipos, el bloqueo y el permiso de otro dispositivo se han probado con el cifrado antiguo y con el nuevo; el resto, con uno de los dos.

| Prueba | Resultado |
|---|---|
| Lo que escribimos, leído por la extensión oficial 2026.11.3 | Igual, dato a dato, en los 8 tipos. Su exportación no incluye dos datos del login (fecha de la contraseña y autorrelleno al cargar), así que esos no se han comparado |
| Lo que escribe la extensión oficial, leído por nosotros | Igual en los 8 tipos, creados con su importador |
| Restaurar, papelera, renombrar y borrar carpetas en la extensión oficial | Lo vemos igual. Solo con el cifrado antiguo |
| Entrar con contraseña, clave API o permiso de otro dispositivo | Bien |
| 2FA por app y por correo, y recordar el equipo | Bien |
| Código de dispositivo nuevo | Bien contra un intermediario que imita al servidor oficial; falta con el de verdad |
| Bloquear, desbloquear, sin conexión y cerrar sesión | Bien. En el disco no aparece ningún dato legible y al cerrar sesión no queda nada. Si se pide bloquear mientras se desbloquea, gana bloquear |
| Avisos en tiempo real | Bien: el cambio de otro dispositivo se ve en unos 30 ms |
| Cambio hecho antes en otro dispositivo | No se pisa: se avisa del conflicto |
| Dato dañado o desconocido | El elemento queda en solo lectura |
| bitwarden.com y bitwarden.eu con datos inventados | Rechazan la clave API falsa con el error esperado, y los avisos responden |

**Tiempos con 1.000 entradas** (versión optimizada, servidor local, 4 medidas):

| Operación | Tiempo |
|---|---|
| Entrar, con la cuenta vacía | Unos 0,3 s |
| Desbloquear | Unos 80 ms |
| Leer y descifrar las 1.000 | Entre 16 y 27 ms |
| Preguntar si hay cambios | Entre 5 y 9 ms |
| Bloquear | Menos de 0,1 ms |

**Fase cerrada.** `comprobar_cuenta` con la cuenta de prueba de bitwarden.com: el usuario confirma que la segunda vez sale todo bien. La primera destapó dos fallos que en local no salían:

- **Editar daba un conflicto falso.** Ahora se admite hasta un segundo de diferencia en la fecha, igual que el servidor, pero solo si el contenido es idéntico. La causa probable es que bitwarden.com guarda la fecha redondeada; no está medida.
- **Los avisos no conectaban.** El SDK ofrece siempre HTTP/2 y el WebSocket necesita HTTP/1.1.

**Sin comprobar todavía:**

- Editar una entrada desde la pantalla de la app oficial (en local se ha hecho con su importador) y la app oficial de escritorio. En la fase 0 sí se leyó una edición hecha en la web.
- YubiKey, y el paso del cifrado antiguo al nuevo con la app abierta.
- Las entradas de organizaciones se ven, pero en solo lectura hasta la fase 3.

### Fase 2. App de uso diario
- Pantallas de login, bloqueo, bóveda, detalle y edición.
- Búsqueda, códigos 2FA, generador, historial y portapapeles con borrado automático.
- Mismos menús y atajos: `Ctrl+L`, `Ctrl+F`, `Ctrl+G`, `Ctrl+U`, `Ctrl+P`, `Ctrl+T` y el resto.
- Español e inglés.

**Terminada cuando** puedas usarla un día entero con la cuenta de prueba sin abrir la oficial. A partir de aquí puedes probar tu cuenta real, si quieres y con una copia cifrada hecha antes.

**Hecha y probada en local. Falta tu día de uso** con la cuenta de prueba, que es lo que la cierra. El programa está en `app/`.

| Qué | Cómo se ha comprobado |
|---|---|
| Entrar con contraseña, clave API, código de app y permiso de otro equipo | Prueba automática contra el servidor local |
| Crear los 8 tipos de entrada. Editar, papelera y borrado definitivo | Igual |
| Cambios hechos en otro equipo mientras se edita | Avisa y no pisa nada |
| Bloqueo manual y por inactividad, cierre de sesión que borra los archivos | Igual |
| Menús de Windows, `Ctrl+P`, `Ctrl+L`, portapapeles y cierre | Con el programa real en este Windows |
| 5.000 entradas | Filtrar tarda unos 20 ms sin optimizar |

La prueba con el programa real destapó cuatro fallos que las automáticas no veían, ya corregidos: campos invisibles con Windows en modo oscuro, ventana que se abría con el pie fuera del monitor, ventana que encogía en cada arranque y una segunda copia que podía pisar los ajustes.

**Decidido:**

- Se bloquea a los 15 minutos sin tocar el equipo y el portapapeles se vacía al minuto. Se cambia en Ajustes.
- Lo copiado no entra en el historial de Windows (Win+V) ni se sincroniza.
- La versión final solo admite servidores `https://`. Lo impone el núcleo oficial. Los servidores de prueba solo sirven con la compilación de pruebas.

**Falta a propósito:**

- Nada pendiente de otras fases: lo que faltaba aquí se hizo en las fases 3 y 4.

**Sin comprobar o por pulir:**

- El código por correo y el de equipo nuevo están probados en el núcleo, no desde la pantalla.
- `Ctrl+C` sobre un texto a la vista se vacía solo, como el botón de copiar, pero durante una décima de segundo pasa por el portapapeles normal: el historial de Windows (Win+V) puede quedárselo.

### Fase 3. Igualar funciones
- Adjuntos, Send, archivo, varias cuentas, organizaciones y colecciones.
- SSO y los métodos 2FA restantes.
- Exportar e importar. Hechos los de Bitwarden, Chrome (y Edge, Brave, Opera y Vivaldi), Firefox, Safari, LastPass, KeePass, KeePassXC, 1Password (CSV), Dashlane y Proton Pass (CSV).
- Todos los ajustes y el resto de idiomas.

#### Hecho: exportar e importar (30-12-2026)

- **Exportar** a JSON, CSV y JSON cifrado, con contraseña propia o solo para esta cuenta. Pide la contraseña maestra, vuelve a abrir la copia cifrada antes de darla por buena y dice qué no va en el archivo.
- **Importar** reconoce el programa solo. Enseña qué hay y qué no se puede leer antes de tocar la cuenta. Va todo en un envío: o entra entero o no entra nada.
- **Comprobado con algo que no es nuestro:** se abren los archivos de prueba de la app oficial, y los cifrados con OpenSSL se abren aquí y al revés. Falta importar una de nuestras copias en la app oficial.
- **Importadores hechos a mano**, sin rust-anything: son cortos y no compensaba. Queda como opción para los largos.

Distinto de la oficial, o pendiente:

- No se elige el programa de origen en una lista.
- Una entrada con un dato que no se entiende se deja fuera y se avisa.
- KeePass (`.kdbx`) lo abre el SDK y se importa al dar la contraseña, sin enseñar antes qué hay. No admite archivo de llave.
- 1Password, solo en CSV, no en `.1pux`. De Proton Pass no entran las tarjetas ni las identidades, y se avisa. Los de NordPass se rechazan, para no perder las tarjetas.
- Los demás programas de la lista oficial no están: hay que pasar por un CSV conocido.
- El ZIP con adjuntos se exporta, sin cifrar. No se importa.
- No se busca si lo importado ya existía; la oficial tampoco.

#### Hecho: adjuntos, Send, archivar y varias cuentas (30-12-2026)

- **Adjuntos:** añadir, guardar en el equipo, borrar y corregir los antiguos que no llevan clave propia. Hasta 500 MB. Si la subida falla, no queda nada a medias. Los nombres que vienen de fuera se limpian antes de proponerlos a Windows.
- **Send:** de texto y de archivo, con fecha de borrado, contraseña, límite de visualizaciones y nota privada. Si otro equipo lo ha cambiado mientras se edita, avisa y no lo pisa.
- **Archivar** y desarchivar.
- **Varias cuentas:** hasta cinco, como la oficial. Las desbloqueadas siguen al día aunque no se vean. El bloqueo por inactividad las bloquea todas.
- Archivar, añadir adjuntos y los Send de archivo piden una cuenta Premium, como en la oficial.
- **Comprobado** contra el servidor local, con pruebas automáticas y con el programa real y las ventanas de Windows. Los Send se abren con la parte de Bitwarden que usa quien los recibe.

Distinto de la oficial, o pendiente:

- Los Send para personas concretas (piden un código por correo) están hechos, pero sin probar: el servidor local no los admite.
- Nada de esto se ha probado todavía con bitwarden.com ni leído con la app oficial.
- Un Send que comparte una entrada entera se puede copiar y borrar, no modificar.
- No se pueden arrastrar archivos a la ventana.

#### Hecho: organizaciones, SSO, segundo paso, ajustes e idiomas (30-12-2026)

- **Organizaciones y carpetas compartidas:** ver, crear, editar, mover una entrada propia a una organización y elegir en qué carpetas está. Se respetan los permisos: solo ver, contraseñas ocultas y quién puede borrar. En lo que solo se puede ver, la carpeta y el favorito siguen siendo de cada uno.
- **Normas de la empresa:** nada personal, sin Send, sin exportar, tipos prohibidos, mínimos del generador y plazo de bloqueo. Se cumple la más estricta.
- **Clonar** entradas.
- **SSO:** se entra en el navegador y la respuesta vuelve por `http://localhost`, una de las dos vías de la app oficial. No toca los enlaces `bitwarden://` de este equipo. La caja la sigue abriendo la contraseña maestra.
- **Segundo paso:** llaves de seguridad, con la ventana de Windows, y código de recuperación. Antes de firmar se comprueba que la petición es para el sitio del servidor de la cuenta.
- **Ajustes:** plazo de bloqueo a medida, cerrar la sesión en vez de bloquear e iconos de los sitios. Los iconos se piden al mismo servidor que la oficial, sin la ficha de la cuenta. No se piden los de la red de casa ni se guardan en el disco.
- **Idiomas:** 62, con las traducciones de la app oficial.
- **Comprobado** contra el servidor local, con una empresa y una llave inventadas.

Distinto de la oficial, o pendiente:

- **Sin probar:** nada de esto con bitwarden.com, ni las llaves con una de verdad. Tampoco el SSO de punta a punta en un navegador: la página del servidor de pruebas se abre bien con nuestro enlace, pero no sigue sin `https`; el resto del camino se probó con un programa que hace de navegador.
- **Duo:** hecho en la fase 4.
- **Cuentas de empresa sin contraseña maestra** (dispositivos de confianza o servidor de claves): no se pueden abrir. El programa lo dice.
- Entrar con una llave de acceso en vez de la contraseña no está.
- Las frases que son nuestras, un tercio, solo están en español y en inglés; en los demás idiomas salen en inglés. Faltan el árabe, el persa y el hebreo, que se escriben de derecha a izquierda.
- **Bloquear "nunca"** no está a propósito: obliga a guardar la clave en el disco. Bloquear al suspender o al bloquear Windows ya está, con la fase 4.
- No se importa ni se exporta la caja de una organización, ni se administra: eso se hace en la web.
- **Alias de correo:** hechos después, con los seis servicios del SDK. La dirección se crea solo al pulsar el botón y la clave del servicio se guarda cifrada con la de la cuenta. Probado contra un servicio de mentira, no con uno de verdad.

**Terminada cuando** la lista de funciones de la app oficial esté completa o cada ausencia esté anotada.

**Terminada el 30-12-2026**, con las ausencias de arriba anotadas.

### Fase 4. Integración con Windows
- Windows Hello, PIN, bandeja, inicio con el sistema y bloqueo de capturas.
- Extensión oficial, agente SSH, autoescritura y enlaces `bitwarden://` (con ellos, Duo).

**Terminada cuando** la extensión se desbloquee con Windows Hello a través de nuestra app en Chrome, Edge y Firefox.

#### Hecho: lo que no toca tu instalación de Bitwarden (30-12-2026)

- **Junto al reloj:** al cerrar la ventana el programa sigue ahí, como la oficial, con lo que se estuviera escribiendo. Se quita en Ajustes. Abrirlo otra vez trae la ventana que ya hay.
- **Inicio con Windows:** arranca escondido. Viene apagado; en la oficial viene encendido.
- **Capturas de pantalla:** se pueden impedir. De fábrica se permiten, como en la oficial.
- **Bloqueo** al suspender, al bloquear Windows o tras 5 minutos sin tocar el equipo, y cuando lo exige una organización.
- **PIN**, de 4 caracteres o más. De fábrica pide la contraseña maestra al abrir el programa, y entonces lo que abre la caja está solo en memoria. Si se elige que valga siempre, se guarda en el disco: quien copie esos archivos en tu sesión de Windows puede intentar adivinarlo. Al quinto fallo se cierra la sesión, y los fallos se cuentan aunque se cierre el programa; la oficial los olvida. Si la organización lo prohíbe, se quita.
- **Windows Hello**, con las mismas dos formas. Mientras el programa está abierto, la clave de una cuenta bloqueada se queda en memoria cifrada por Windows. Si vale al abrir, el sobre se cierra con una firma que solo da Windows tras reconocerte.
- Los sobres del PIN y de Windows Hello son los del SDK: no hay cifrado propio.

| Comprobado | Cómo |
|---|---|
| PIN y Windows Hello: bien, mal, cancelar, cerrar y abrir, quitar | Pruebas automáticas con los dos cifrados. Windows Hello, con uno de mentira que contesta sí o no |
| Icono, segunda copia, capturas, inicio y salir | Con el programa real |
| Bloqueo con Windows y al suspender | Con el programa real, imitando el mensaje de Windows |

Sin comprobar: la ventana verdadera de Windows Hello, bloquear y suspender de verdad, y arrancar al iniciar sesión.

Distinto de la oficial: Windows Hello no se pide solo al bloquear, hay que pulsar el botón (o Intro). El PIN no se prueba solo al llegar a su largo.

#### Hecho: otros programas (31-12-2026)

- **Extensión oficial del navegador:** se conecta a nuestro programa y le pide la clave cada vez. Hace falta tener puesto Windows Hello en esa cuenta: sin él no se entrega nada.
- **Enlaces `bitwarden://`**, y con ellos **Duo**.
- **Agente SSH:** `ssh`, `git` y los demás usan las claves guardadas. Pregunta en cada uso y dice qué programa la pide.
- **Autoescritura:** un atajo con Ctrl+Alt escribe usuario y contraseña en la ventana que estaba delante, si la entrada es de esa ventana. Pide Premium, como la oficial.
- Todo viene apagado. La extensión y los enlaces solo se conectan al pulsar "Usar en lugar de Bitwarden".

| Comprobado | Cómo |
|---|---|
| Extensión 2026.11.3 sin modificar, en Chrome | Con nuestro puente en un Chrome aparte: si se dice que no, sigue cerrada; si se dice que sí, se abre |
| Agente SSH | Con el `ssh-add` y el `ssh-keygen` de Windows, claves RSA y Ed25519 |
| Autoescritura | Escribiendo de verdad en una ventana propia |
| Duo | Las pantallas y la vuelta del enlace. El servidor local no tiene Duo |

**No está cerrada:** falta desbloquear la extensión con el Windows Hello de verdad en Chrome, Edge y Firefox. Pide pulsar el botón de sustituir en tu Windows, y eso lo decides tú. Tampoco se ha probado Duo de verdad.

### Fase 5. Reemplazo
- Botón "Usar en lugar de Bitwarden" que guarda la configuración anterior, y otro para restaurarla.
- Instalador, actualizaciones firmadas y versión portátil.
- Proveedor de passkeys de Windows, si se puede sin un certificado de pago.
- Revisión externa de seguridad y alta en rustyard.

#### Hecho (31-12-2026)

- **"Usar en lugar de Bitwarden"** y volver atrás: guarda lo que había antes en Windows y lo repone igual. Está en Ajustes. Nunca se ha pulsado en este equipo.
- **Instalador:** es el mismo programa con otro nombre. Se instala solo para tu usuario, sin pedir permisos, y se quita desde la lista de aplicaciones de Windows.
- **Portátil:** el programa con una carpeta `datos` al lado. Lo guardado va cifrado con tu usuario de Windows: en otro equipo hay que volver a entrar.
- **Actualizaciones firmadas:** solo acepta una versión más nueva, firmada con nuestra clave y que llegue entera. **Apagadas hasta que exista la clave de firma**, que tienes que crear tú.
- `publicar.ps1` prepara los archivos de una versión. No sube nada.
- **Nombre, icono y colores de Bitoxide** en la ventana, el instalador y el propio `.exe`. Los datos guardados con el nombre anterior se mueven solos la primera vez.
- **Repositorio:** README en inglés y español, licencia, licencias de terceros (`licencias.py` las rehace), cómo avisar de fallos de seguridad y comprobación automática en GitHub.
- **Comprobado con el programa final** en carpetas temporales: instalar, abrir, no quitarse mientras está abierto, desinstalar sin dejar restos y la versión portátil. Ocupa 49,5 MB.

#### No hecho, y por qué

- **Proveedor de llaves de acceso de Windows:** Windows lo exige empaquetado y firmado con un certificado de confianza. Sin pagarlo no se puede ofrecer a nadie. Queda fuera.
- **Cuentas de empresa sin contraseña maestra y entrar con una llave de acceso:** el servidor de pruebas no los admite. Escribirlos sin poder comprobarlos es un riesgo en algo así, y quedan fuera. El programa dice por qué no puede.
- **Árabe, persa y hebreo:** la biblioteca de pantallas no sabe colocar la ventana de derecha a izquierda.
- **Revisión externa, alta en rustyard, certificado y publicar versiones:** dependen de ti. Hasta la revisión sigue en pie la regla 8.

### Fase 6. Linux y Mac

La app oficial está en los tres sistemas. Pedido el 31-12-2026.

#### Hecho (31-12-2026)

- **Linux:** todo lo de Windows menos lo que se dice abajo. Se reparte como `.deb` y como AppImage.
- **Mac:** hecho, con un `.zip` para chips de Apple e Intel. Se ha probado en un Mac de GitHub con macOS 15: pasan las 57 pruebas que no piden servidor, se abre con su menú y sus iconos, guarda la clave en el llavero, la segunda copia se va y contesta al navegador. **Nadie ha entrado aún en una cuenta.** Solo se puede fabricar en un Mac: `paquetes/mac/hacer.sh`, o GitHub.
- **Lo guardado** va cerrado con una clave del llavero del sistema, donde Windows usa DPAPI.
- **Desbloqueo del sistema:** polkit en Linux, como la oficial; Touch ID o la contraseña en Mac.
- **Memoria:** ningún otro programa del usuario puede leer la de este. En Linux, por eso, la ventana de elegir archivos la abre otra copia sin secretos: el escritorio se la niega a un programa cerrado así.

| Comprobado en Linux | Cómo |
|---|---|
| Las pruebas del núcleo y de la app | En Ubuntu 26.04, con servidores locales |
| El programa de verdad | Entrar, copiar, abrir dos veces, bloquear con la pantalla, arranque automático, adjuntar y bajar archivos, y firmar por SSH con OpenSSH |
| El `.deb` | Instalar, entrar, desbloquear con el sistema, que se niegue y quitarlo, en Debian 12 y Ubuntu 24.04 limpios. El permiso de polkit se simuló: no había nadie que escribiera la contraseña |
| La extensión 2026.11.3 en Chrome | Se abre a través del programa, y si el sistema dice que no, sigue cerrada |
| Wayland, con Sway | Entrar, copiar, segunda copia, bloquear y abrir |
| El AppImage | Abrir, segunda copia y datos en la carpeta de al lado |

#### No hecho, y por qué

- **Autoescritura en Linux y Mac:** la oficial tampoco la tiene.
- **Impedir las capturas en Linux:** el sistema no lo permite.
- **Actualizarse solo:** en Linux y Mac abre la página de descarga.
- **`.rpm`, Snap y Flatpak:** el AppImage sirve para esos sistemas. Los navegadores instalados como Flatpak no llegan al programa.
- **Firma de Apple:** cuesta 99 dólares al año. Sin ella, macOS avisa al abrirlo la primera vez.
- **Sin probar:** los escritorios GNOME y KDE enteros, el icono junto al reloj en GNOME y KDE, un equipo que se suspende, las llaves de seguridad y, en Mac, entrar en una cuenta, Touch ID, la extensión de verdad, los enlaces `bitwarden://`, el bloqueo y los chips Intel.

## 6. Pruebas

- **Ida y vuelta:** escribir con nuestra app, leer con la oficial, y al revés, para cada tipo de elemento.
- **Datos raros:** campos desconocidos, elementos dañados, textos enormes, emojis y conflictos entre dos dispositivos.
- **Cortes:** cerrar la app o perder la red a mitad de una escritura.
- **Comparación con el original:** rust-anything para importadores y otra lógica portada. Solo la versión gratuita y con datos inventados. Su aislamiento no funciona en Windows; si hace falta, se usará en Ubuntu (WSL), donde sus autores aún no lo han probado. Antes de la fase 3 se hará un ensayo con un importador sencillo.
- **Cada actualización del SDK** repite todas las pruebas antes de aceptarse.

## 7. Objetivos de rendimiento

Son metas, no resultados. Se ajustarán con las medidas de la fase 0.

| | App oficial | Meta |
|---|---|---|
| Espacio en disco | 659 MB en tu PC | Menos de 50 MB |
| Memoria privada en la bandeja | Unos 380 MB en 4 procesos (versión 2026.5.0) | Menos de 80 MB |
| Arranque hasta poder escribir | Entre 1,3 y 2,6 s, aproximado | Menos de medio segundo |

## 8. Riesgos

| Riesgo | Qué haremos |
|---|---|
| El SDK cambia sin aviso | Versión fija, capa propia y pruebas en cada actualización |
| Bitwarden exige registrar los clientes | Pedir un identificador antes de publicar |
| El servidor nos toma por un bot | Comprobarlo en la fase 0; la clave API es la alternativa |
| Un fallo daña la bóveda | Reglas 2 y 3, copias previas y cuentas de prueba |
| El mantenimiento crece | Primero solo Windows, y solo la app de escritorio |

## 9. Lo que necesito de ti

**Para la fase 0:**

- Permiso para instalar Rust, las herramientas de C++ de Microsoft y Vaultwarden en WSL. Te diré qué es y cuánto ocupa antes de descargar nada.
- Una cuenta de prueba en bitwarden.com creada por ti, sin contraseñas reales. La contraseña la escribes tú en la app; no me la pases por el chat.

**Antes de publicar:**

- Si quieres pagar un certificado para firmar la app.
