//! Lo que se le pide a Windows: portapapeles, inactividad, idioma y abrir el navegador.

use std::time::Duration;

use zeroize::Zeroizing;

use crate::ajustes::Hueco;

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

/// Tiempo desde la ultima tecla o movimiento de raton, si nuestra ventana esta delante.
#[cfg(windows)]
pub fn sin_tocar() -> Option<Duration> {
    use windows_sys::Win32::{
        System::SystemInformation::GetTickCount,
        UI::{
            Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO},
            WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
        },
    };
    let mut proceso = 0;
    let mut dato = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: funciones sin mas requisitos que punteros a variables validas.
    let ahora = unsafe {
        GetWindowThreadProcessId(GetForegroundWindow(), &mut proceso);
        if proceso != std::process::id() || GetLastInputInfo(&mut dato) == 0 {
            return None;
        }
        GetTickCount()
    };
    Some(Duration::from_millis(
        ahora.wrapping_sub(dato.dwTime).into(),
    ))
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

#[cfg(windows)]
pub fn en_espanol() -> bool {
    // SAFETY: no recibe nada. El idioma principal son los 10 bits bajos; 0x0a es espanol.
    unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() & 0x3ff == 0x0a }
}

#[cfg(not(windows))]
pub fn en_espanol() -> bool {
    std::env::var("LANG").is_ok_and(|l| l.starts_with("es"))
}

/// Abre una pagina en el navegador. `web` ya ha pasado por `direccion_web`.
#[cfg(windows)]
pub fn abrir_web(web: &str) {
    debug_assert!(web.starts_with("https://") || web.starts_with("http://"));
    let ancho = |t: &str| t.encode_utf16().chain([0]).collect::<Vec<u16>>();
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
