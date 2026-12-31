//! Donde lo buscan los navegadores y los enlaces en Linux y en Mac: archivos en la carpeta del usuario.
//! En Mac, los enlaces se le piden al sistema.

use std::{fs, io, path::Path};

use super::Reemplazo;
pub use crate::sistema::programa;
use crate::sistema::{NOMBRE, borrar_archivo, casa, escribir_archivo};

/// La carpeta de cada navegador que admite la app oficial, y la de dentro donde mira. Firefox lee
/// otro archivo.
#[cfg(target_os = "linux")]
const NAVEGADORES: [(&str, &str); 7] = [
    (".mozilla", "native-messaging-hosts"),
    (".config/google-chrome", "NativeMessagingHosts"),
    (".config/microsoft-edge", "NativeMessagingHosts"),
    (
        ".config/BraveSoftware/Brave-Browser",
        "NativeMessagingHosts",
    ),
    (".config/chromium", "NativeMessagingHosts"),
    (".config/vivaldi", "NativeMessagingHosts"),
    (".config/net.imput.helium", "NativeMessagingHosts"),
];
#[cfg(target_os = "macos")]
const NAVEGADORES: [(&str, &str); 9] = [
    (
        "Library/Application Support/Mozilla",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Google/Chrome",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Google/Chrome Beta",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Microsoft Edge",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/BraveSoftware/Brave-Browser",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Chromium",
        "NativeMessagingHosts",
    ),
    (
        "Library/Application Support/Vivaldi",
        "NativeMessagingHosts",
    ),
    ("Library/Application Support/Zen", "NativeMessagingHosts"),
    (
        "Library/Application Support/net.imput.helium",
        "NativeMessagingHosts",
    ),
];
/// Firefox puede no haber creado aun la suya, y se nota por estas otras.
const HAY_FIREFOX: [&str; 2] = [".config/mozilla", "Library/Application Support/Firefox"];
const FICHA: &str = "com.8bit.bitwarden.json";
/// No es un archivo: quien abre los enlaces.
const ENLACES: &str = "x-scheme-handler/bitwarden";

#[cfg_attr(all(test, target_os = "macos"), allow(dead_code))]
pub fn base() -> io::Result<String> {
    Ok(casa()?.to_string_lossy().into_owned())
}

pub fn valores(r: &Reemplazo) -> Vec<(String, &'static str, String)> {
    let casa = Path::new(&r.base);
    let mut todos = Vec::new();
    for (navegador, dentro) in NAVEGADORES {
        let mozilla = navegador.to_lowercase().ends_with("mozilla");
        let firefox = mozilla || navegador.ends_with("Zen");
        let hay = casa.join(navegador).is_dir()
            || (mozilla && HAY_FIREFOX.iter().any(|c| casa.join(c).is_dir()));
        if hay {
            let sitio = casa.join(navegador).join(dentro).join(FICHA);
            let texto = format!("{:#}\n", r.ficha(firefox));
            todos.push((sitio.to_string_lossy().into_owned(), "", texto));
        }
    }
    todos.extend(enlaces(r));
    todos
}

/// Un acceso que no sale en el menu, y el que hace que los enlaces lleguen a el.
#[cfg(target_os = "linux")]
fn enlaces(r: &Reemplazo) -> Vec<(String, &'static str, String)> {
    let acceso = format!("{}/.local/share/applications/{}", r.base, acceso());
    let orden = crate::sistema::para_escritorio(&r.programa);
    let texto = format!(
        "[Desktop Entry]\nType=Application\nName=Bitoxide\nExec={orden} %u\nIcon={NOMBRE}\nNoDisplay=true\nMimeType={ENLACES};\n"
    );
    vec![
        (acceso, "", texto),
        (format!("{}#{ENLACES}", lista(&r.base)), "", self::acceso()),
    ]
}

#[cfg(target_os = "linux")]
fn acceso() -> String {
    format!("{NOMBRE}.enlaces.desktop")
}

/// Que programa abre cada cosa.
#[cfg(target_os = "linux")]
fn lista(casa: &str) -> String {
    format!("{casa}/.config/mimeapps.list")
}

#[cfg(target_os = "macos")]
fn enlaces(_: &Reemplazo) -> Vec<(String, &'static str, String)> {
    vec![(ENLACES.to_owned(), "", NOMBRE.to_owned())]
}

pub fn leer(clave: &str, _: &str) -> io::Result<Option<String>> {
    if clave.ends_with(ENLACES) {
        return quien::leer(clave);
    }
    match fs::read_to_string(clave) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        r => r.map(Some),
    }
}

pub fn escribir(clave: &str, _: &str, valor: &str) -> io::Result<()> {
    if clave.ends_with(ENLACES) {
        return quien::poner(clave, Some(valor));
    }
    escribir_archivo(Path::new(clave), valor)
}

pub fn borrar(clave: &str, _: &str) -> io::Result<()> {
    if clave.ends_with(ENLACES) {
        return quien::poner(clave, None);
    }
    borrar_archivo(Path::new(clave))
}

/// Las carpetas que se han quedado sin nada dentro.
pub fn recoger(r: &Reemplazo) {
    for (clave, ..) in valores(r) {
        if clave.ends_with(FICHA)
            && let Some(c) = Path::new(&clave).parent()
        {
            // Si tiene algo, no se borra.
            let _ = fs::remove_dir(c);
        }
    }
}

/// Una linea de `mimeapps.list`. La clave es el archivo, `#` y lo que se abre.
#[cfg(target_os = "linux")]
mod quien {
    use super::*;

    const GRUPO: &str = "[Default Applications]";

    fn partes(clave: &str) -> (&Path, &str) {
        let (archivo, que) = clave.rsplit_once('#').unwrap_or((clave, ENLACES));
        (Path::new(archivo), que)
    }

    pub fn leer(clave: &str) -> io::Result<Option<String>> {
        let (archivo, que) = partes(clave);
        let todo = super::leer(&archivo.to_string_lossy(), "")?.unwrap_or_default();
        let grupo = todo.lines().map(str::trim).skip_while(|l| *l != GRUPO);
        let mut grupo = grupo.skip(1).take_while(|l| !l.starts_with('['));
        let linea = grupo.find_map(|l| l.strip_prefix(que)?.trim_start().strip_prefix('='));
        Ok(linea.map(|v| v.trim().trim_end_matches(';').to_owned()))
    }

    /// Cambia, anade o quita solo esa linea.
    pub fn poner(clave: &str, valor: Option<&str>) -> io::Result<()> {
        let (archivo, que) = partes(clave);
        let todo = super::leer(&archivo.to_string_lossy(), "")?.unwrap_or_default();
        let nueva = valor.map(|v| format!("{que}={v}"));
        let (mut dentro, mut puesta, mut lineas) = (false, false, Vec::new());
        for l in todo.lines() {
            if l.trim().starts_with('[') {
                dentro = l.trim() == GRUPO;
            }
            let es = dentro
                && l.trim()
                    .strip_prefix(que)
                    .is_some_and(|r| r.trim_start().starts_with('='));
            if !es {
                lineas.push(l.to_owned());
            }
            if l.trim() == GRUPO && !puesta {
                lineas.extend(nueva.clone());
                puesta = true;
            }
        }
        if !puesta && let Some(n) = nueva {
            lineas.extend([GRUPO.to_owned(), n]);
        }
        // Si solo quedaba lo nuestro, el archivo no estaba antes.
        if lineas
            .iter()
            .all(|l| l.trim().is_empty() || l.trim() == GRUPO)
        {
            return borrar_archivo(archivo);
        }
        // Entero o nada: dentro esta con que se abre todo lo demas.
        let provisional = archivo.with_extension("bitoxide");
        escribir_archivo(&provisional, &(lineas.join("\n") + "\n"))?;
        fs::rename(provisional, archivo)
    }
}

/// Se le pide al sistema.
#[cfg(target_os = "macos")]
mod quien {
    use objc2::rc::Retained;
    use objc2_foundation::{NSString, ns_string};

    use super::*;

    // `NSString` y `CFString` son lo mismo.
    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn LSCopyDefaultHandlerForURLScheme(que: &NSString) -> *mut NSString;
        fn LSSetDefaultHandlerForURLScheme(que: &NSString, quien: &NSString) -> i32;
    }

    pub fn leer(_: &str) -> io::Result<Option<String>> {
        // SAFETY: el texto es fijo, y lo que devuelve es nuestro o nada.
        let quien = unsafe {
            Retained::from_raw(LSCopyDefaultHandlerForURLScheme(ns_string!("bitwarden")))
        };
        // El sistema lo devuelve a veces en minusculas.
        Ok(quien.map(|q| q.to_string()).map(|q| {
            if q.eq_ignore_ascii_case(NOMBRE) {
                NOMBRE.to_owned()
            } else {
                q
            }
        }))
    }

    /// No se puede dejar sin nadie: si no habia, se queda este programa hasta que se borre.
    pub fn poner(_: &str, valor: Option<&str>) -> io::Result<()> {
        let Some(valor) = valor else { return Ok(()) };
        // SAFETY: los dos textos viven durante la llamada.
        let r = unsafe {
            LSSetDefaultHandlerForURLScheme(ns_string!("bitwarden"), &NSString::from_str(valor))
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!("macOS no lo permite ({r})")))
        }
    }
}

/// En una carpeta de usuario inventada.
#[cfg(all(test, target_os = "linux"))]
#[test]
fn se_pone_y_se_quita_sin_perder_lo_que_habia() {
    let casa = std::env::temp_dir().join(format!("bitoxide-prueba-{}", uuid::Uuid::new_v4()));
    let carpeta = casa.join("datos");
    for c in [
        "datos",
        ".config/google-chrome/NativeMessagingHosts",
        ".config/chromium",
        ".config/mozilla",
    ] {
        fs::create_dir_all(casa.join(c)).unwrap();
    }
    let mut r = Reemplazo::nuevo(&carpeta).unwrap();
    r.base = casa.to_string_lossy().into_owned();
    let chrome = casa
        .join(".config/google-chrome/NativeMessagingHosts")
        .join(FICHA);
    let chromium = casa
        .join(".config/chromium/NativeMessagingHosts")
        .join(FICHA);
    let firefox = casa.join(".mozilla/native-messaging-hosts").join(FICHA);
    let lista = casa.join(".config/mimeapps.list");
    // Asi lo deja la app oficial en Chrome y en los enlaces, con cosas de otros alrededor.
    let suya = "[Added Associations]\nx-scheme-handler/bitwarden=otro.desktop;\n\n[Default Applications]\ntext/html=firefox.desktop\nx-scheme-handler/bitwarden=bitwarden.desktop\n";
    fs::write(&chrome, "la oficial").unwrap();
    fs::write(&lista, suya).unwrap();
    let como_estaba = || {
        assert_eq!(fs::read_to_string(&chrome).unwrap(), "la oficial");
        let l = fs::read_to_string(&lista).unwrap();
        let ordenada = |t: &str| {
            let mut l: Vec<_> = t.lines().map(str::to_owned).collect();
            l.sort();
            l
        };
        assert_eq!(ordenada(&l), ordenada(suya));
        assert!(!chromium.exists() && !firefox.exists());
        assert!(!r.se_puede_deshacer() && !r.puesto());
        assert_eq!(fs::read_dir(&carpeta).unwrap().count(), 0);
    };

    r.poner().unwrap();
    assert!(r.puesto() && r.se_puede_deshacer());
    let leida =
        |a: &Path| -> serde_json::Value { serde_json::from_slice(&fs::read(a).unwrap()).unwrap() };
    assert_eq!(leida(&chrome)["path"], r.programa.as_str());
    assert!(leida(&chromium)["allowed_origins"].is_array());
    assert!(leida(&firefox)["allowed_extensions"].is_array());
    let l = fs::read_to_string(&lista).unwrap();
    assert!(l.contains("=otro.desktop;") && l.contains("text/html=firefox.desktop"));
    // Ponerlo dos veces no apunta lo nuestro como lo que habia.
    r.poner().unwrap();
    r.deshacer().unwrap();
    como_estaba();

    // Si la oficial lo recupera, no se toca lo suyo.
    r.poner().unwrap();
    fs::write(&chrome, "la oficial").unwrap();
    assert!(!r.puesto());
    r.deshacer().unwrap();
    como_estaba();

    // Sin archivo de enlaces, no queda ninguno.
    fs::remove_file(&lista).unwrap();
    r.poner().unwrap();
    assert!(r.puesto());
    r.deshacer().unwrap();
    assert!(!lista.exists());
    fs::remove_dir_all(&casa).unwrap();
}
