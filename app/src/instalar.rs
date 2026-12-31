//! Instalar, quitar y poner al dia. No hay otro programa para ello: el instalador es este mismo
//! archivo con «instalar» en el nombre, y la version portatil, con una carpeta `datos` al lado.

use std::{
    fs, io,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
};

use nucleo::Novedad;

use crate::{
    app::App,
    reemplazo::Reemplazo,
    sistema::{self, registro},
    textos::t,
};

/// Lo que se le dice al que se acaba de poner, para que espere a que se vaya el anterior.
pub const TRAS_OTRA: &str = "--tras-otra";
pub const QUITAR: &str = "--desinstalar";
/// Donde se publican las versiones.
const SITIO: &str = "https://github.com/crazyro6/rustwarden/releases/latest/download/";
/// Clave publica de quien firma las versiones. Mientras este vacia, no se buscan.
const FIRMA: &str = include_str!("../firma.pub");
const PROGRAMA: &str = "cliente-no-oficial.exe";
const EN_WINDOWS: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\cliente-no-oficial";

pub struct Instalacion {
    carpeta: PathBuf,
    acceso: PathBuf,
    /// Lo que va delante de la clave del registro. Vacio salvo en las pruebas.
    base: String,
}

impl Instalacion {
    fn nueva() -> io::Result<Self> {
        let sitio = |v| std::env::var_os(v).map(PathBuf::from).ok_or_else(falta);
        Ok(Self {
            carpeta: sitio("LOCALAPPDATA")?.join(r"Programs\cliente-no-oficial"),
            acceso: sitio("APPDATA")?
                .join(r"Microsoft\Windows\Start Menu\Programs")
                .join(format!("{}.lnk", t("nombreApp"))),
            base: String::new(),
        })
    }

    fn programa(&self) -> PathBuf {
        self.carpeta.join(PROGRAMA)
    }

    fn clave(&self) -> String {
        format!("{}{EN_WINDOWS}", self.base)
    }

    /// Lo que ensena Windows en su lista de aplicaciones.
    fn ficha(&self) -> Vec<(&'static str, String)> {
        let programa = self.programa().to_string_lossy().into_owned();
        vec![
            ("DisplayName", t("nombreApp")),
            ("DisplayVersion", env!("CARGO_PKG_VERSION").into()),
            ("DisplayIcon", programa.clone()),
            (
                "InstallLocation",
                self.carpeta.to_string_lossy().into_owned(),
            ),
            ("UninstallString", format!("\"{programa}\" {QUITAR}")),
        ]
    }

    fn instalar(&self, desde: &Path) -> io::Result<()> {
        fs::create_dir_all(&self.carpeta)?;
        poner_programa(&self.programa(), &fs::read(desde)?)?;
        crear_acceso(&self.acceso, &self.programa())?;
        self.apuntar()
    }

    fn apuntar(&self) -> io::Result<()> {
        for (nombre, valor) in self.ficha() {
            registro::escribir(&self.clave(), nombre, &valor)?;
        }
        Ok(())
    }

    /// Quita lo que puso `instalar`, menos el programa, que esta en marcha.
    fn quitar(&self) -> io::Result<()> {
        match fs::remove_file(&self.acceso) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        for (nombre, _) in self.ficha() {
            registro::borrar(&self.clave(), nombre)?;
        }
        registro::borrar_si_vacia(&self.clave());
        Ok(())
    }
}

fn falta() -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, "no se sabe donde se instala")
}

fn con(programa: &Path, final_: &str) -> PathBuf {
    let mut r = programa.as_os_str().to_owned();
    r.push(final_);
    r.into()
}

/// Lo cambia aunque este en marcha: Windows deja cambiarle el nombre. Si algo falla, vuelve el de antes.
fn poner_programa(donde: &Path, nuevo: &[u8]) -> io::Result<()> {
    let (viejo, provisional) = (con(donde, ".viejo"), con(donde, ".nuevo"));
    fs::write(&provisional, nuevo)?;
    if donde.exists() {
        // Puede quedar uno de otra vez.
        let _ = fs::remove_file(&viejo);
        fs::rename(donde, &viejo)?;
    }
    fs::rename(&provisional, donde).inspect_err(|_| {
        let _ = fs::rename(&viejo, donde);
    })?;
    // Si esta en marcha no se deja: lo borra el nuevo al empezar.
    let _ = fs::remove_file(&viejo);
    Ok(())
}

fn crear_acceso(acceso: &Path, programa: &Path) -> io::Result<()> {
    use windows::{
        Win32::{
            System::Com::{
                CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
                IPersistFile,
            },
            UI::Shell::{IShellLinkW, ShellLink},
        },
        core::{HSTRING, Interface},
    };
    if let Some(p) = acceso.parent() {
        fs::create_dir_all(p)?;
    }
    let hacer = || -> windows::core::Result<()> {
        // SAFETY: llamadas normales a la pieza de Windows que hace accesos directos; los textos viven
        // durante cada una.
        unsafe {
            // Si ya estaba, no pasa nada.
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            let enlace: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
            enlace.SetPath(&HSTRING::from(programa))?;
            enlace
                .cast::<IPersistFile>()?
                .Save(&HSTRING::from(acceso), true)
        }
    };
    hacer().map_err(io::Error::other)
}

/// Si este archivo se llama como el instalador.
pub fn es_instalador() -> bool {
    std::env::current_exe().is_ok_and(|p| {
        let nombre = p.file_stem().unwrap_or_default().to_string_lossy();
        nombre.to_lowercase().contains("instalar")
    })
}

/// La carpeta `datos` que hay junto al programa, si es la version portatil.
pub fn datos_al_lado() -> Option<PathBuf> {
    let datos = std::env::current_exe().ok()?.parent()?.join("datos");
    datos.is_dir().then_some(datos)
}

/// Lo que hace el archivo del instalador.
pub fn instalar(datos: &Path) -> anyhow::Result<()> {
    let titulo = t("instalarTitulo");
    let texto = format!("{} {}\n\n{}", t("version"), VERSION, t("instalarExplica"));
    if !sistema::preguntar_encima(&titulo, &texto) {
        return Ok(());
    }
    if sistema::esta_abierta(datos) {
        sistema::decir(&titulo, &t("instalarCierra"));
        return Ok(());
    }
    let i = Instalacion::nueva()?;
    let r = std::env::current_exe().and_then(|yo| i.instalar(&yo));
    match r.and_then(|()| Command::new(i.programa()).spawn()) {
        Ok(_) => {}
        Err(e) => sistema::decir(&titulo, &format!("{} {e}", t("instalarFallo"))),
    }
    Ok(())
}

/// Lo pide Windows desde su lista de aplicaciones.
pub fn desinstalar(datos: &Path) -> anyhow::Result<()> {
    let titulo = t("quitarTitulo");
    if !sistema::preguntar_encima(&titulo, &t("quitarExplica")) {
        return Ok(());
    }
    if sistema::esta_abierta(datos) {
        sistema::decir(&titulo, &t("instalarCierra"));
        return Ok(());
    }
    let i = Instalacion::nueva()?;
    let r = (|| {
        // Primero lo que depende de los datos: la extension vuelve a la app oficial.
        if datos.exists() {
            let r = Reemplazo::nuevo(datos)?;
            if r.se_puede_deshacer() {
                r.deshacer()?;
            }
        }
        sistema::empezar_con_windows(false)?;
        i.quitar()
    })();
    if let Err(e) = r {
        sistema::decir(&titulo, &format!("{} {e}", t("instalarFallo")));
        return Ok(());
    }
    if datos.exists()
        && sistema::preguntar_encima(&titulo, &t("quitarDatos"))
        && let Err(e) = fs::remove_dir_all(datos)
    {
        sistema::decir(&titulo, &format!("{} {e}", t("instalarFallo")));
    }
    borrarse(&i)?;
    Ok(())
}

/// Un programa en marcha no puede borrarse: lo hace Windows un momento despues. Solo se borran
/// nuestros archivos, y la carpeta si se queda vacia.
fn borrarse(i: &Instalacion) -> io::Result<()> {
    use std::os::windows::process::CommandExt;
    const SIN_VENTANA: u32 = 0x0800_0000;
    let (programa, carpeta) = (i.programa(), &i.carpeta);
    let orden = format!(
        "/d /s /c \"ping -n 3 127.0.0.1 >nul & del \"{0}\" \"{0}.viejo\" & rd \"{1}\"\"",
        programa.display(),
        carpeta.display()
    );
    let sistema = std::env::var_os("SystemRoot").ok_or_else(falta)?;
    let sistema = Path::new(&sistema).join("System32");
    Command::new(sistema.join("cmd.exe"))
        .raw_arg(orden)
        .current_dir(&sistema)
        .creation_flags(SIN_VENTANA)
        .spawn()?;
    Ok(())
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Al empezar: lo que queda de la version anterior.
pub fn recoger() {
    if let Ok(yo) = std::env::current_exe() {
        let _ = fs::remove_file(con(&yo, ".viejo"));
        if let Ok(i) = Instalacion::nueva()
            && i.programa() == yo
            && let Err(e) = i.apuntar()
        {
            eprintln!("no se puede apuntar la version: {e}");
        }
    }
}

pub fn se_puede_actualizar() -> bool {
    !FIRMA.trim().is_empty()
}

impl App {
    /// `a_mano` si lo ha pedido la persona: entonces se le dice tambien que no hay nada.
    pub fn buscar_version(&self, a_mano: bool) {
        if !se_puede_actualizar() || (!a_mano && !self.ajustes.borrow().actualizaciones) {
            return;
        }
        self.tarea(
            nucleo::buscar_novedad(SITIO, FIRMA, VERSION),
            move |app, r| match r {
                Ok(Some(n)) => app.hay_novedad(n),
                Ok(None) if a_mano => app.avisar(&t("actualizarAlDia")),
                Err(e) if a_mano => app.problema(&e),
                // shortcut: solo se mira al abrir el programa y a mano; cada dia si la gente lo deja semanas abierto.
                _ => {}
            },
        );
    }

    fn hay_novedad(&self, n: Novedad) {
        let texto = format!("{} {}", t("actualizarHay"), n.version);
        self.ver(|e| e.set_version_nueva(texto.into()));
        *self.novedad.borrow_mut() = Some(n);
    }

    /// Baja la version nueva, la pone y vuelve a empezar.
    pub fn actualizar(&self) {
        self.si_no_hay_cambios(|app: &Rc<App>| {
            let Some(n) = app.novedad.take() else { return };
            app.ver(|e| {
                e.set_ocupado(true);
                e.set_problema("".into());
            });
            let trabajo = async move {
                let programa = n.bajar().await;
                (n, programa)
            };
            app.tarea(trabajo, |app, (n, programa)| {
                app.ver(|e| e.set_ocupado(false));
                *app.novedad.borrow_mut() = Some(n);
                let puesto = programa.and_then(|p| {
                    let yo = std::env::current_exe();
                    yo.and_then(|yo| poner_programa(&yo, &p))
                        .map_err(|e| nucleo::Fallo::Otro(e.into()))
                });
                match puesto {
                    Ok(()) => {
                        app.volver_a_empezar.set(true);
                        let _ = slint::quit_event_loop();
                    }
                    Err(e) => app.problema(&e),
                }
            });
        });
    }
}

/// Abre el programa que se acaba de poner. Lo hace el viejo cuando ya ha terminado con todo.
pub fn abrir_el_nuevo(datos: &Path) -> io::Result<()> {
    let mut nuevo = Command::new(std::env::current_exe()?);
    nuevo.arg(TRAS_OTRA);
    if std::env::args_os().any(|a| a == "--datos") {
        nuevo.arg("--datos").arg(datos);
    }
    nuevo.spawn().map(drop)
}

#[cfg(test)]
#[test]
fn se_instala_se_pone_al_dia_y_se_quita() {
    let id = uuid::Uuid::new_v4();
    let carpeta = std::env::temp_dir().join(format!("app-instalar-{id}"));
    let i = Instalacion {
        carpeta: carpeta.join("programa"),
        acceso: carpeta.join(r"menu\El programa.lnk"),
        base: format!(r"Software\cliente-no-oficial-pruebas\{id}\"),
    };
    fs::create_dir_all(&carpeta).unwrap();
    let origen = carpeta.join("instalar.exe");
    fs::write(&origen, "uno").unwrap();
    i.instalar(&origen).unwrap();
    // El segundo pisa al primero.
    fs::write(&origen, "dos").unwrap();
    i.instalar(&origen).unwrap();
    assert_eq!(fs::read(i.programa()).unwrap(), b"dos");
    assert!(i.acceso.exists());
    let orden = registro::leer(&i.clave(), "UninstallString").unwrap();
    assert!(
        orden
            .unwrap()
            .ends_with("cliente-no-oficial.exe\" --desinstalar")
    );

    // Uno en marcha tambien se cambia, y sigue funcionando.
    let largo = Path::new(&std::env::var_os("SystemRoot").unwrap()).join(r"System32\PING.EXE");
    fs::copy(largo, i.programa()).unwrap();
    let mut marcha = Command::new(i.programa())
        .args(["-n", "30", "127.0.0.1"])
        .stdout(std::process::Stdio::null())
        .spawn()
        .unwrap();
    poner_programa(&i.programa(), b"tres").unwrap();
    assert_eq!(fs::read(i.programa()).unwrap(), b"tres");
    assert!(con(&i.programa(), ".viejo").exists());
    assert!(marcha.try_wait().unwrap().is_none());
    marcha.kill().unwrap();
    marcha.wait().unwrap();

    i.quitar().unwrap();
    assert!(!i.acceso.exists() && !registro::existe(&i.clave()));
    // Dos veces no falla.
    i.quitar().unwrap();
    borrarse(&i).unwrap();
    let fin = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while i.carpeta.exists() && std::time::Instant::now() < fin {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(!i.carpeta.exists());
    registro::borrar_todo(&format!(r"Software\cliente-no-oficial-pruebas\{id}"));
    fs::remove_dir_all(&carpeta).unwrap();
}
