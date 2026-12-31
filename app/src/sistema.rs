//! Lo que se le pide a Windows: portapapeles, inactividad, idioma y abrir el navegador.

use std::time::Duration;

use zeroize::Zeroizing;

use crate::ajustes::Hueco;

/// Lo que le pasa a Windows y puede bloquear las cuentas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Momento {
    /// Cinco minutos sin que nadie toque el equipo, como en la app oficial.
    Inactivo,
    Suspendido,
    Bloqueado,
}

#[cfg(windows)]
fn ancho(texto: &str) -> Vec<u16> {
    texto.encode_utf16().chain([0]).collect()
}

/// Una ventana que no se ve, en su propio hilo: Windows le cuenta cuando se suspende o se bloquea, y
/// otra copia del programa le pide que ensene la nuestra.
#[cfg(windows)]
mod vigia {
    use std::{path::Path, ptr::null, rc::Rc, sync::mpsc, time::Duration};

    use windows_sys::Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification},
        },
        UI::WindowsAndMessaging::*,
    };

    use super::{Momento, ancho};
    use crate::app::App;

    const CLASE: &str = "cliente-no-oficial-vigia";
    const ENSENAR: u32 = WM_APP + 1;

    /// Cada carpeta de datos es un programa distinto.
    fn titulo(carpeta: &Path) -> Vec<u16> {
        let carpeta = carpeta.canonicalize().unwrap_or(carpeta.to_path_buf());
        ancho(&carpeta.to_string_lossy())
    }

    pub fn vigilar_windows(carpeta: &Path) {
        let titulo = titulo(carpeta);
        std::thread::spawn(move || {
            let clase = ancho(CLASE);
            // SAFETY: los textos terminan en cero y viven mas que la ventana, que es de este hilo.
            unsafe {
                let programa = GetModuleHandleW(null());
                RegisterClassW(&WNDCLASSW {
                    lpfnWndProc: Some(al_avisar),
                    hInstance: programa,
                    lpszClassName: clase.as_ptr(),
                    ..Default::default()
                });
                // No puede ser solo de mensajes: a esas no les llega la suspension.
                let ventana = CreateWindowExW(
                    0,
                    clase.as_ptr(),
                    titulo.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    programa,
                    null(),
                );
                if ventana.is_null() {
                    return eprintln!("no se puede vigilar cuando se bloquea Windows");
                }
                SetTimer(ventana, 1, 500, None);
                let mut m = MSG::default();
                while GetMessageW(&mut m, std::ptr::null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&m);
                }
            }
        });
    }

    unsafe extern "system" fn al_avisar(v: HWND, que: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        match que {
            // Al iniciar sesion, Windows puede tardar en admitirlo: se repite hasta que diga que si.
            WM_TIMER => {
                // SAFETY: `v` es la ventana que recibe el mensaje.
                unsafe {
                    if WTSRegisterSessionNotification(v, NOTIFY_FOR_THIS_SESSION) != 0 {
                        KillTimer(v, 1);
                    }
                }
                0
            }
            WM_WTSSESSION_CHANGE if w as u32 == WTS_SESSION_LOCK => {
                en_la_app(|app| app.con_windows(Momento::Bloqueado));
                0
            }
            // Al volver se repite, por si no dio tiempo al suspender.
            WM_POWERBROADCAST if [PBT_APMSUSPEND, PBT_APMRESUMEAUTOMATIC].contains(&(w as u32)) => {
                en_la_app(|app| app.con_windows(Momento::Suspendido));
                1
            }
            ENSENAR => {
                en_la_app(|app| app.traer());
                1
            }
            // SAFETY: son los datos que ha dado Windows, sin tocar.
            _ => unsafe { DefWindowProcW(v, que, w, l) },
        }
    }

    /// Lo hace el hilo de la interfaz. Se espera un poco, para que de tiempo antes de suspenderse.
    fn en_la_app(f: impl FnOnce(&Rc<App>) + Send + 'static) {
        let (hecho, espera) = mpsc::channel::<()>();
        let encargo = move || {
            App::actual(f);
            drop(hecho);
        };
        if slint::invoke_from_event_loop(encargo).is_ok() {
            let _ = espera.recv_timeout(Duration::from_secs(1));
        }
    }

    /// Si hay una copia en marcha con esta carpeta.
    pub fn esta_abierta(carpeta: &Path) -> bool {
        // SAFETY: textos terminados en cero que viven durante la llamada.
        unsafe { !FindWindowW(ancho(CLASE).as_ptr(), titulo(carpeta).as_ptr()).is_null() }
    }

    /// Si ya hay otra copia con esta carpeta, le pide que ensene su ventana. Devuelve si lo hace.
    pub fn despertar_a_la_otra(carpeta: &Path) -> bool {
        let (clase, titulo) = (ancho(CLASE), titulo(carpeta));
        let mut r = 0;
        // SAFETY: textos terminados en cero y punteros a variables que viven durante las llamadas.
        unsafe {
            let otra = FindWindowW(clase.as_ptr(), titulo.as_ptr());
            if otra.is_null() {
                return false;
            }
            let mut proceso = 0;
            GetWindowThreadProcessId(otra, &mut proceso);
            // Windows solo deja ponerse delante a quien ha abierto la persona, y esa es esta.
            AllowSetForegroundWindow(proceso);
            SendMessageTimeoutW(otra, ENSENAR, 0, 0, SMTO_ABORTIFHUNG, 3000, &mut r);
        }
        r == 1
    }
}

/// El atajo que escribe en otros programas, en un hilo que solo lo espera.
#[cfg(windows)]
mod atajo {
    use std::{
        ptr::null_mut,
        sync::{Mutex, mpsc},
        thread::JoinHandle,
    };

    use windows_sys::Win32::{
        System::Threading::GetCurrentThreadId,
        UI::{
            Input::KeyboardAndMouse::{
                INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
                MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, SendInput, VK_CONTROL, VK_MENU,
                VK_TAB,
            },
            WindowsAndMessaging::*,
        },
    };

    use crate::app::App;

    static HILO: Mutex<Option<(u32, JoinHandle<()>)>> = Mutex::new(None);

    /// Ctrl, Alt y esa letra, o ninguno. Devuelve si Windows ha hecho caso.
    pub fn poner_atajo(letra: Option<u8>) -> bool {
        let mut hilo = HILO.lock().expect("nadie falla con el atajo");
        if let Some((id, antes)) = hilo.take() {
            // SAFETY: el hilo sigue vivo hasta que le llega esto. Al acabar, Windows quita su atajo.
            unsafe { PostThreadMessageW(id, WM_QUIT, 0, 0) };
            let _ = antes.join();
        }
        let Some(letra) = letra else { return true };
        let (dice, espera) = mpsc::channel();
        let nuevo = std::thread::spawn(move || {
            let mut m = MSG::default();
            // SAFETY: punteros a variables vivas; el atajo y los mensajes son de este hilo.
            unsafe {
                // Con esto ya puede recibir mensajes cuando se sepa su numero.
                PeekMessageW(&mut m, null_mut(), WM_USER, WM_USER, PM_NOREMOVE);
                let teclas = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
                let puesto = RegisterHotKey(null_mut(), 1, teclas, letra.into()) != 0;
                let _ = dice.send((GetCurrentThreadId(), puesto));
                while puesto && GetMessageW(&mut m, null_mut(), 0, 0) > 0 {
                    if m.message != WM_HOTKEY {
                        continue;
                    }
                    let (ventana, titulo) = delante();
                    let _ = slint::invoke_from_event_loop(move || {
                        App::actual(|app| app.autoescribir(ventana, titulo));
                    });
                }
            }
        });
        match espera.recv() {
            Ok((id, true)) => {
                *hilo = Some((id, nuevo));
                true
            }
            _ => false,
        }
    }

    /// La ventana que tiene la persona delante, y su titulo.
    fn delante() -> (isize, String) {
        let mut titulo = [0u16; 512];
        // SAFETY: el hueco es del tamano que se dice.
        unsafe {
            let v = GetForegroundWindow();
            let n = GetWindowTextW(v, titulo.as_mut_ptr(), titulo.len() as i32);
            (v as isize, String::from_utf16_lossy(&titulo[..n as usize]))
        }
    }

    /// Como si se tecleara, pero solo si esa ventana sigue delante.
    pub fn escribir_en(ventana: isize, texto: &str) {
        let tecla = |vk: u16, letra: u16, mas: u32| INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: letra,
                    dwFlags: mas,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        // La persona aun tiene pulsadas las del atajo.
        let mut teclas = vec![
            tecla(VK_MENU, 0, KEYEVENTF_KEYUP),
            tecla(VK_CONTROL, 0, KEYEVENTF_KEYUP),
        ];
        for u in texto.encode_utf16() {
            let (vk, letra, mas) = match u {
                9 => (VK_TAB, 0, 0),
                _ => (0, u, KEYEVENTF_UNICODE),
            };
            teclas.push(tecla(vk, letra, mas));
            teclas.push(tecla(vk, letra, mas | KEYEVENTF_KEYUP));
        }
        // SAFETY: la lista vive durante la llamada y se dice su tamano.
        unsafe {
            if GetForegroundWindow() as isize == ventana {
                SendInput(
                    teclas.len() as u32,
                    teclas.as_ptr(),
                    size_of::<INPUT>() as i32,
                );
            }
        }
        // Que la contrasena no se quede en la memoria.
        for t in &mut teclas {
            // SAFETY: escribe un valor valido en su sitio, y el compilador no lo puede quitar.
            unsafe { std::ptr::write_volatile(t, INPUT::default()) };
        }
    }
}

#[cfg(windows)]
pub use atajo::{escribir_en, poner_atajo};

#[cfg(not(windows))]
pub fn poner_atajo(letra: Option<u8>) -> bool {
    letra.is_none()
}

#[cfg(not(windows))]
pub fn escribir_en(_: isize, _: &str) {}

/// Un mensaje de Windows, para cuando no hay ventana nuestra.
#[cfg(windows)]
pub fn decir(titulo: &str, texto: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::*;
    // SAFETY: los textos terminan en cero y viven durante la llamada.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            ancho(texto).as_ptr(),
            ancho(titulo).as_ptr(),
            MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND,
        )
    };
}

/// Lo que se ha preguntado en las pruebas, y lo que se contesta.
#[cfg(test)]
pub static PREGUNTAS: std::sync::Mutex<(Vec<String>, bool)> =
    std::sync::Mutex::new((Vec::new(), false));

/// Si o no, delante de cualquier ventana y con el no elegido. Espera a que contesten.
pub fn preguntar_encima(titulo: &str, texto: &str) -> bool {
    // De una en una: varias a la vez se taparian.
    static UNA: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _una = UNA.lock();
    #[cfg(test)]
    {
        let mut p = PREGUNTAS.lock().unwrap();
        p.0.push(format!("{titulo}\n{texto}"));
        p.1
    }
    #[cfg(all(windows, not(test)))]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let como = MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND;
        // SAFETY: los textos terminan en cero y viven durante la llamada.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                ancho(texto).as_ptr(),
                ancho(titulo).as_ptr(),
                como,
            ) == IDYES
        }
    }
    #[cfg(all(not(windows), not(test)))]
    {
        let _ = (titulo, texto);
        false
    }
}

#[cfg(windows)]
pub use vigia::{despertar_a_la_otra, esta_abierta, vigilar_windows};

#[cfg(not(windows))]
pub fn vigilar_windows(_: &std::path::Path) {}

#[cfg(not(windows))]
pub fn despertar_a_la_otra(_: &std::path::Path) -> bool {
    false
}

#[cfg(windows)]
pub fn poner_delante(ventana: isize) {
    // SAFETY: si la ventana ya no existe, Windows no hace nada.
    unsafe { windows_sys::Win32::UI::WindowsAndMessaging::SetForegroundWindow(ventana as _) };
}

#[cfg(not(windows))]
pub fn poner_delante(_: isize) {}

/// Devuelve si Windows ha hecho caso.
#[cfg(windows)]
pub fn permitir_capturas(ventana: isize, si: bool) -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE,
    };
    let que = if si { WDA_NONE } else { WDA_EXCLUDEFROMCAPTURE };
    // SAFETY: si la ventana ya no existe, Windows no hace nada.
    unsafe { SetWindowDisplayAffinity(ventana as _, que) != 0 }
}

#[cfg(not(windows))]
pub fn permitir_capturas(_: isize, _: bool) -> bool {
    true
}

/// Lo que se anade al programa cuando lo abre Windows al iniciar sesion.
pub const ESCONDIDO: &str = "--segundo-plano";

/// Textos del registro de Windows, siempre en la parte de esta persona.
#[cfg(windows)]
pub mod registro {
    use std::{io, ptr::null_mut};

    use windows_sys::Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS},
        System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_READ, REG_SZ, RRF_RT_REG_SZ, RegCloseKey,
            RegDeleteKeyValueW, RegDeleteKeyW, RegGetValueW, RegOpenKeyExW, RegQueryInfoKeyW,
            RegSetKeyValueW,
        },
    };

    use super::ancho;

    fn bien(r: u32) -> io::Result<()> {
        match r {
            ERROR_SUCCESS => Ok(()),
            r => Err(io::Error::from_raw_os_error(r as i32)),
        }
    }

    /// `None` si no esta. Si no es un texto, falla.
    pub fn leer(clave: &str, nombre: &str) -> io::Result<Option<String>> {
        let (clave, nombre) = (ancho(clave), ancho(nombre));
        let mut hueco = vec![0u16; 1024];
        loop {
            let mut bytes = (hueco.len() * 2) as u32;
            // SAFETY: textos terminados en cero, y el tamano que se da es el del hueco.
            let r = unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    clave.as_ptr(),
                    nombre.as_ptr(),
                    RRF_RT_REG_SZ,
                    null_mut(),
                    hueco.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            match r {
                ERROR_FILE_NOT_FOUND => return Ok(None),
                ERROR_MORE_DATA => hueco.resize(hueco.len() * 2, 0),
                r => {
                    bien(r)?;
                    let largo = hueco.iter().position(|l| *l == 0).unwrap_or(hueco.len());
                    return Ok(Some(String::from_utf16_lossy(&hueco[..largo])));
                }
            }
        }
    }

    pub fn escribir(clave: &str, nombre: &str, valor: &str) -> io::Result<()> {
        let (clave, nombre, valor) = (ancho(clave), ancho(nombre), ancho(valor));
        // SAFETY: textos terminados en cero, y el tamano que se da es el de `valor`.
        bien(unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                clave.as_ptr(),
                nombre.as_ptr(),
                REG_SZ,
                valor.as_ptr().cast(),
                (valor.len() * 2) as u32,
            )
        })
    }

    /// No falla si no estaba.
    pub fn borrar(clave: &str, nombre: &str) -> io::Result<()> {
        let (clave, nombre) = (ancho(clave), ancho(nombre));
        // SAFETY: textos terminados en cero.
        match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, clave.as_ptr(), nombre.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            r => bien(r),
        }
    }

    /// Cuantas claves y cuantos valores tiene dentro.
    fn dentro(clave: &str) -> Option<(u32, u32)> {
        let (mut abierta, mut claves, mut valores): (HKEY, u32, u32) = (null_mut(), 0, 0);
        // SAFETY: textos terminados en cero y punteros a variables que viven durante las llamadas.
        unsafe {
            bien(RegOpenKeyExW(
                HKEY_CURRENT_USER,
                ancho(clave).as_ptr(),
                0,
                KEY_READ,
                &mut abierta,
            ))
            .ok()?;
            let r = RegQueryInfoKeyW(
                abierta,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut claves,
                null_mut(),
                null_mut(),
                &mut valores,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            RegCloseKey(abierta);
            bien(r).ok()?;
        }
        Some((claves, valores))
    }

    pub fn borrar_si_vacia(clave: &str) {
        if dentro(clave) == Some((0, 0)) {
            // SAFETY: el texto termina en cero. Si falla solo queda una clave vacia.
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, ancho(clave).as_ptr()) };
        }
    }

    #[cfg(test)]
    pub fn existe(clave: &str) -> bool {
        dentro(clave).is_some()
    }

    #[cfg(test)]
    pub fn borrar_todo(clave: &str) {
        use windows_sys::Win32::System::Registry::RegDeleteTreeW;
        // SAFETY: el texto termina en cero.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, ancho(clave).as_ptr()) };
    }
}

#[cfg(windows)]
mod inicio {
    use super::registro;

    const DONDE: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    const NOMBRE: &str = "cliente-no-oficial";

    fn orden() -> std::io::Result<String> {
        let programa = std::env::current_exe()?;
        let programa = programa.to_string_lossy();
        Ok(format!("\"{programa}\" {}", super::ESCONDIDO))
    }

    /// Si apunta a otro sitio, porque el programa se ha movido, cuenta como que no.
    pub fn empieza_con_windows() -> bool {
        orden().is_ok_and(|o| registro::leer(DONDE, NOMBRE).is_ok_and(|hay| hay == Some(o)))
    }

    pub fn empezar_con_windows(si: bool) -> std::io::Result<()> {
        if si {
            registro::escribir(DONDE, NOMBRE, &orden()?)
        } else {
            registro::borrar(DONDE, NOMBRE)
        }
    }
}

#[cfg(windows)]
pub use inicio::{empezar_con_windows, empieza_con_windows};

#[cfg(not(windows))]
pub fn empieza_con_windows() -> bool {
    false
}

#[cfg(not(windows))]
pub fn empezar_con_windows(_: bool) -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Portapapeles que recuerda lo ultimo que ha puesto, para poder vaciarlo.
pub struct Portapapeles {
    puesto: Option<Zeroizing<String>>,
    /// En las pruebas no se toca el portapapeles de verdad.
    falso: Option<String>,
}

impl Portapapeles {
    pub fn nuevo(falso: bool) -> Self {
        Self {
            puesto: None,
            falso: falso.then(String::new),
        }
    }

    /// Copia sin que Windows lo guarde en su historial (Win+V), lo mande a otros equipos ni lo
    /// ofrezca a los programas que vigilan el portapapeles.
    pub fn copiar(&mut self, texto: &str) -> Result<(), String> {
        if let Some(f) = &mut self.falso {
            *f = texto.to_owned();
        } else {
            let mut p = arboard::Clipboard::new().map_err(|e| e.to_string())?;
            let orden = p.set();
            #[cfg(windows)]
            let orden = {
                use arboard::SetExtWindows;
                orden
                    .exclude_from_cloud()
                    .exclude_from_history()
                    .exclude_from_monitoring()
            };
            orden.text(texto).map_err(|e| e.to_string())?;
        }
        self.puesto = Some(Zeroizing::new(texto.to_owned()));
        Ok(())
    }

    pub fn leer(&self) -> Option<Zeroizing<String>> {
        if let Some(f) = &self.falso {
            return Some(Zeroizing::new(f.clone()));
        }
        let texto = arboard::Clipboard::new().ok()?.get_text().ok()?;
        Some(Zeroizing::new(texto))
    }

    /// Lo vacia solo si sigue teniendo lo que puso este programa.
    pub fn vaciar(&mut self) {
        let Some(nuestro) = self.puesto.take() else {
            return;
        };
        if self.leer().is_none_or(|ahora| *ahora != *nuestro) {
            return;
        }
        if let Some(f) = &mut self.falso {
            f.clear();
        } else if let Err(e) = arboard::Clipboard::new().and_then(|mut p| p.clear()) {
            // Otro programa lo tiene ocupado: se vuelve a intentar.
            eprintln!("no se puede vaciar el portapapeles: {e}");
            self.puesto = Some(nuestro);
        }
    }

    pub fn pendiente(&self) -> bool {
        self.puesto.is_some()
    }
}

/// Que se le pide a la ventana de Windows de elegir archivos.
pub enum Elegir {
    /// Uno para importar.
    Abrir,
    Cualquiera,
    Guardar {
        nombre: String,
        extension: String,
    },
}

/// El nombre de un archivo que viene de fuera, sin nada que lo lleve a otra carpeta ni que haga
/// que parezca de otro tipo.
pub fn nombre_seguro(nombre: &str) -> String {
    let limpio: String = nombre
        .chars()
        // Las marcas de direccion del texto dan la vuelta a lo que se lee.
        .filter(|c| !matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    let limpio = limpio.trim_matches([' ', '.']);
    let sobra = limpio.chars().count().saturating_sub(150);
    let limpio: String = limpio.chars().skip(sobra).collect();
    let base = limpio.split('.').next().unwrap_or_default().trim();
    let base = base.to_ascii_uppercase();
    let reservado = matches!(&*base, "" | "CON" | "PRN" | "AUX" | "NUL")
        || (base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && base.ends_with(|c: char| c.is_ascii_digit()));
    if reservado {
        format!("_{limpio}")
    } else {
        limpio
    }
}

#[cfg(test)]
#[test]
fn un_nombre_de_fuera_no_sale_de_la_carpeta() {
    for (nombre, bien) in [
        ("informe ñ.pdf", "informe ñ.pdf"),
        ("..\\..\\inicio\\x.exe", "_.._inicio_x.exe"),
        ("/etc/passwd", "_etc_passwd"),
        ("C:\\a.txt", "C__a.txt"),
        ("factura\u{202e}fdp.exe", "facturafdp.exe"),
        ("nul.txt", "_nul.txt"),
        ("COM1", "_COM1"),
        ("", "_"),
        ("..", "_"),
        ("a\0b\n.txt ", "a_b_.txt"),
    ] {
        assert_eq!(nombre_seguro(nombre), bien);
    }
    assert!(nombre_seguro(&format!("{}.pdf", "x".repeat(900))).ends_with(".pdf"));
}

/// Nuestra ventana, si es la que se esta usando. Hay que llamarla desde el hilo de la interfaz.
#[cfg(windows)]
pub fn ventana_activa() -> isize {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetActiveWindow;
    // SAFETY: no recibe nada.
    (unsafe { GetActiveWindow() }) as isize
}

#[cfg(not(windows))]
pub fn ventana_activa() -> isize {
    0
}

/// Espera a que se elija un archivo. Mientras tanto `ventana` no admite clics.
#[cfg(windows)]
pub fn elegir_archivo(ventana: isize, que: &Elegir) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, GetSaveFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST,
        OFN_HIDEREADONLY, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    let mut ruta = vec![0u16; 32 * 1024];
    let (filtro, extension, mas) = match que {
        Elegir::Abrir => (
            "*.json;*.csv\0*.json;*.csv\0*.*\0*.*\0".to_owned(),
            "",
            OFN_FILEMUSTEXIST,
        ),
        Elegir::Cualquiera => ("*.*\0*.*\0".to_owned(), "", OFN_FILEMUSTEXIST),
        Elegir::Guardar { nombre, extension } => {
            for (d, l) in ruta.iter_mut().zip(nombre.encode_utf16()) {
                *d = l;
            }
            let mut filtro = "*.*\0*.*\0".to_owned();
            if !extension.is_empty() {
                filtro = format!("*.{extension}\0*.{extension}\0{filtro}");
            }
            (filtro, extension.as_str(), OFN_OVERWRITEPROMPT)
        }
    };
    let (filtro, extension) = (ancho(&filtro), ancho(extension));
    let mut o = OPENFILENAMEW {
        lStructSize: u32::try_from(size_of::<OPENFILENAMEW>()).ok()?,
        hwndOwner: ventana as _,
        lpstrFilter: filtro.as_ptr(),
        lpstrFile: ruta.as_mut_ptr(),
        nMaxFile: u32::try_from(ruta.len()).ok()?,
        lpstrDefExt: extension.as_ptr(),
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT
            | OFN_HIDEREADONLY
            | OFN_PATHMUSTEXIST
            | mas,
        ..Default::default()
    };
    // SAFETY: todos los punteros son de textos terminados en cero que viven hasta el final.
    let bien = unsafe {
        match que {
            Elegir::Abrir | Elegir::Cualquiera => GetOpenFileNameW(&mut o),
            Elegir::Guardar { .. } => GetSaveFileNameW(&mut o),
        }
    };
    if bien == 0 {
        return None;
    }
    let largo = ruta.iter().position(|l| *l == 0)?;
    Some(std::ffi::OsString::from_wide(&ruta[..largo]).into())
}

#[cfg(not(windows))]
pub fn elegir_archivo(_: isize, _: &Elegir) -> Option<std::path::PathBuf> {
    None
}

/// Pide a Windows que firme con una llave de seguridad, y espera a que la persona la toque. `None`
/// si se cancela, se acaba el tiempo o la llave no es de la cuenta.
#[cfg(windows)]
pub fn firmar_con_llave(ventana: isize, p: &nucleo::PeticionLlave) -> Option<nucleo::FirmaLlave> {
    use windows_sys::Win32::Networking::WindowsWebServices::*;
    let sitio = ancho(&p.sitio);
    let mut datos = p.datos.clone().into_bytes();
    let cliente = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: u32::try_from(datos.len()).ok()?,
        pbClientDataJSON: datos.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut ids = p.llaves.clone();
    let mut llaves = Vec::with_capacity(ids.len());
    for id in &mut ids {
        llaves.push(WEBAUTHN_CREDENTIAL_EX {
            dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
            cbId: u32::try_from(id.len()).ok()?,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            // Cero: por cualquier via (USB, NFC, telefono...).
            dwTransports: 0,
        });
    }
    let mut punteros: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
        llaves.iter_mut().map(std::ptr::from_mut).collect();
    let mut lista = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: u32::try_from(punteros.len()).ok()?,
        ppCredentials: punteros.as_mut_ptr(),
    };
    let opciones = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
        dwTimeoutMilliseconds: p.espera_ms,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
        dwUserVerificationRequirement: match p.persona {
            nucleo::Persona::Siempre => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            nucleo::Persona::SiSePuede => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_PREFERRED,
            nucleo::Persona::Nunca => WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
        },
        pAllowCredentialList: &mut lista,
        ..Default::default()
    };
    let mut r: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
    // SAFETY: todo lo que se apunta vive hasta el final de la funcion, y los tamanos son los suyos.
    let error = unsafe {
        WebAuthNAuthenticatorGetAssertion(ventana as _, sitio.as_ptr(), &cliente, &opciones, &mut r)
    };
    if error < 0 || r.is_null() {
        return None;
    }
    let copia = |d: *const u8, n: u32| {
        if d.is_null() || n == 0 {
            return Vec::new();
        }
        // SAFETY: Windows da cada puntero con su tamano, y valen hasta que se libera `r`.
        unsafe { std::slice::from_raw_parts(d, n as usize) }.to_vec()
    };
    // SAFETY: Windows ha dicho que bien, asi que `r` apunta a una respuesta completa. Se libera
    // una vez, despues de copiarla.
    unsafe {
        let a = &*r;
        let firma = nucleo::FirmaLlave {
            llave: copia(a.Credential.pbId, a.Credential.cbId),
            autenticador: copia(a.pbAuthenticatorData, a.cbAuthenticatorData),
            firma: copia(a.pbSignature, a.cbSignature),
        };
        WebAuthNFreeAssertion(r);
        Some(firma)
    }
}

#[cfg(not(windows))]
pub fn firmar_con_llave(_: isize, _: &nucleo::PeticionLlave) -> Option<nucleo::FirmaLlave> {
    None
}

/// Tiempo desde la ultima tecla o movimiento de raton, si nuestra ventana esta delante.
#[cfg(windows)]
pub fn sin_tocar() -> Option<Duration> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };
    let mut proceso = 0;
    // SAFETY: el puntero es a una variable que vive durante la llamada.
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), &mut proceso) };
    (proceso == std::process::id()).then(windows_quieto)
}

/// Tiempo desde la ultima tecla o movimiento de raton, en cualquier programa.
#[cfg(windows)]
pub fn windows_quieto() -> Duration {
    use windows_sys::Win32::{
        System::SystemInformation::GetTickCount,
        UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
    };
    let mut dato = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: funciones sin mas requisitos que punteros a variables validas.
    let ahora = unsafe {
        if GetLastInputInfo(&mut dato) == 0 {
            return Duration::ZERO;
        }
        GetTickCount()
    };
    Duration::from_millis(ahora.wrapping_sub(dato.dwTime).into())
}

#[cfg(not(windows))]
pub fn windows_quieto() -> Duration {
    Duration::ZERO
}

#[cfg(not(windows))]
pub fn sin_tocar() -> Option<Duration> {
    Some(Duration::ZERO)
}

/// Donde abrir la ventana para que se vea entera: donde estaba, o en el centro.
#[cfg(windows)]
pub fn hueco_visible(antes: Option<Hueco>) -> Option<Hueco> {
    use windows_sys::Win32::{Foundation::RECT, Graphics::Gdi, UI::HiDpi::GetDpiForSystem};
    let cerca = antes.unwrap_or(Hueco {
        x: 0,
        y: 0,
        ancho: 1,
        alto: 1,
    });
    let caja = RECT {
        left: cerca.x,
        top: cerca.y,
        right: cerca.x.saturating_add(cerca.ancho),
        bottom: cerca.y.saturating_add(cerca.alto),
    };
    // SAFETY: todo es numeros; `cbSize` lleva el tamano de la estructura que se rellena.
    let (datos, puntos) = unsafe {
        let mut datos: Gdi::MONITORINFO = std::mem::zeroed();
        datos.cbSize = size_of::<Gdi::MONITORINFO>() as u32;
        let monitor = Gdi::MonitorFromRect(&caja, Gdi::MONITOR_DEFAULTTONEAREST);
        if Gdi::GetMonitorInfoW(monitor, &mut datos) == 0 {
            return None;
        }
        (datos.rcWork, GetDpiForSystem() as i32)
    };
    let escala = |n: i32| n * puntos / 96;
    let libre = Hueco {
        x: datos.left,
        y: datos.top,
        ancho: datos.right - datos.left,
        alto: datos.bottom - datos.top,
    };
    let marco = (escala(16), escala(40) + alto_del_menu());
    let hueco = antes.unwrap_or_else(|| {
        let (ancho, alto) = (escala(1100), escala(720));
        Hueco {
            x: libre.x + (libre.ancho - ancho - marco.0) / 2,
            y: libre.y + (libre.alto - alto - marco.1) / 2,
            ancho,
            alto,
        }
    });
    Some(hueco.dentro_de(libre, marco))
}

#[cfg(windows)]
pub fn alto_del_menu() -> i32 {
    use windows_sys::Win32::UI::{HiDpi, WindowsAndMessaging::SM_CYMENU};
    // SAFETY: solo recibe numeros.
    unsafe { HiDpi::GetSystemMetricsForDpi(SM_CYMENU, HiDpi::GetDpiForSystem()) }
}

#[cfg(not(windows))]
pub fn alto_del_menu() -> i32 {
    0
}

#[cfg(not(windows))]
pub fn hueco_visible(antes: Option<Hueco>) -> Option<Hueco> {
    antes
}

/// Milisegundos desde que se encendio el equipo. Cuenta tambien el tiempo suspendido.
#[cfg(windows)]
pub fn reloj() -> Duration {
    // SAFETY: no recibe nada.
    Duration::from_millis(unsafe {
        windows_sys::Win32::System::SystemInformation::GetTickCount64()
    })
}

#[cfg(not(windows))]
pub fn reloj() -> Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
}

/// El idioma de Windows, como `es-ES`.
#[cfg(windows)]
pub fn idioma() -> String {
    use windows_sys::Win32::Globalization::{GetUserDefaultUILanguage, LCIDToLocaleName};
    let mut nombre = [0u16; 85];
    // SAFETY: el tamano que se da es el del hueco, que vive durante la llamada.
    let n = unsafe {
        let numero = GetUserDefaultUILanguage();
        LCIDToLocaleName(numero.into(), nombre.as_mut_ptr(), 85, 0)
    };
    let n = usize::try_from(n).unwrap_or(0).saturating_sub(1);
    String::from_utf16_lossy(&nombre[..n])
}

#[cfg(not(windows))]
pub fn idioma() -> String {
    let l = std::env::var("LANG").unwrap_or_default();
    l.split('.').next().unwrap_or_default().replace('_', "-")
}

/// Abre una pagina en el navegador. `web` ya ha pasado por `direccion_web`.
#[cfg(windows)]
pub fn abrir_web(web: &str) {
    debug_assert!(web.starts_with("https://") || web.starts_with("http://"));
    let (orden, web) = (ancho("open"), ancho(web));
    // SAFETY: textos terminados en cero que viven durante la llamada.
    unsafe {
        windows_sys::Win32::UI::Shell::ShellExecuteW(
            std::ptr::null_mut(),
            orden.as_ptr(),
            web.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
        );
    }
}

#[cfg(not(windows))]
pub fn abrir_web(web: &str) {
    let _ = std::process::Command::new("xdg-open").arg(web).spawn();
}

/// La biblioteca de las llaves esta y responde. Sin sitio, dice que no antes de ensenar nada.
#[cfg(all(test, windows))]
#[test]
fn windows_rechaza_una_peticion_sin_sitio() {
    let p = nucleo::PeticionLlave {
        sitio: String::new(),
        datos: "{}".into(),
        llaves: vec![vec![1; 16]],
        persona: nucleo::Persona::Nunca,
        espera_ms: 15_000,
    };
    assert!(firmar_con_llave(0, &p).is_none());
}

/// Escribe de verdad, pero solo en una ventana de la propia prueba. Se la salta si Windows no deja
/// ponerla delante, que es lo normal mientras alguien usa el equipo.
#[cfg(all(test, windows))]
#[test]
#[ignore = "pone una ventana delante un momento"]
fn teclea_en_la_ventana_que_era() {
    use windows_sys::Win32::UI::{Input::KeyboardAndMouse::SetFocus, WindowsAndMessaging::*};
    // Ponerlo, cambiarlo y quitarlo.
    assert!(poner_atajo(Some(b'Y')) && poner_atajo(Some(b'U')) && poner_atajo(None));
    let mirar = |v, ms: u64| {
        let fin = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < fin {
            let mut m = MSG::default();
            // SAFETY: es la ventana de este hilo.
            unsafe {
                while PeekMessageW(&mut m, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut t = [0u16; 128];
        // SAFETY: el hueco es del tamano que se dice.
        let n = unsafe { GetWindowTextW(v, t.as_mut_ptr(), 128) };
        String::from_utf16_lossy(&t[..n as usize])
    };
    // SAFETY: textos terminados en cero; la ventana es de este hilo y se destruye aqui.
    unsafe {
        let v = CreateWindowExW(
            WS_EX_TOPMOST,
            ancho("EDIT").as_ptr(),
            ancho("").as_ptr(),
            WS_POPUP | WS_VISIBLE | WS_BORDER,
            0,
            0,
            300,
            30,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        assert!(!v.is_null());
        SetForegroundWindow(v);
        SetFocus(v);
        mirar(v, 200);
        if GetForegroundWindow() != v {
            DestroyWindow(v);
            return println!("SALTADA: Windows no deja ponerla delante");
        }
        escribir_en(v as isize, "ana@x.test ñ€😀 Ab1!");
        let escrito = mirar(v, 300);
        // Si la que habia ya no esta delante, nada.
        escribir_en(1, "no");
        let igual = mirar(v, 200);
        DestroyWindow(v);
        assert_eq!(escrito, "ana@x.test ñ€😀 Ab1!");
        assert_eq!(igual, escrito);
    }
}
