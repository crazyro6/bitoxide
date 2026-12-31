//! Donde lo buscan los navegadores y los enlaces en Windows: el registro.

use std::{io, path::PathBuf};

use super::Reemplazo;
use crate::sistema::registro;
pub use crate::sistema::registro::{borrar, escribir, leer};

/// Los navegadores que admite la app oficial. El tercero, de Mozilla, lee otro archivo.
const NAVEGADORES: [&str; 6] = [
    r"SOFTWARE\Microsoft\Edge",
    r"SOFTWARE\Google\Chrome",
    r"SOFTWARE\Mozilla",
    r"SOFTWARE\BraveSoftware\Brave-Browser",
    r"SOFTWARE\Chromium",
    r"SOFTWARE\Vivaldi",
];
const ENLACES: &str = r"SOFTWARE\Classes\bitwarden";

pub fn base() -> io::Result<String> {
    Ok(String::new())
}

pub fn programa() -> io::Result<PathBuf> {
    std::env::current_exe()
}

pub fn valores(r: &Reemplazo) -> Vec<(String, &'static str, String)> {
    // Los navegadores no entienden el `\\?\` que pone Windows a las rutas completas.
    let ruta = |n| {
        let ruta = r.archivo(n).to_string_lossy().into_owned();
        ruta.strip_prefix(r"\\?\").unwrap_or(&ruta).to_owned()
    };
    let mut todos: Vec<_> = NAVEGADORES
        .iter()
        .map(|n| {
            let clave = format!(r"{}{n}\NativeMessagingHosts\com.8bit.bitwarden", r.base);
            let archivo = if n.ends_with("Mozilla") {
                "firefox.json"
            } else {
                "chrome.json"
            };
            (clave, "", ruta(archivo))
        })
        .collect();
    let enlaces = format!("{}{ENLACES}", r.base);
    let orden = format!("\"{}\" \"%1\"", r.programa);
    todos.push((format!(r"{enlaces}\shell\open\command"), "", orden));
    todos.push((enlaces.clone(), "URL Protocol", String::new()));
    todos.push((enlaces, "", "URL:bitwarden".into()));
    todos
}

/// Las claves que se han quedado sin nada dentro.
pub fn recoger(r: &Reemplazo) {
    let enlaces = format!("{}{ENLACES}", r.base);
    let suyas = [r"\shell\open\command", r"\shell\open", r"\shell", ""];
    let suyas = suyas.iter().map(|c| format!("{enlaces}{c}"));
    let otras = valores(r).into_iter().map(|(c, ..)| c);
    for clave in suyas.chain(otras) {
        registro::borrar_si_vacia(&clave);
    }
}

/// En una rama inventada del registro, que se borra al acabar.
#[cfg(test)]
#[test]
fn se_pone_y_se_quita_sin_perder_lo_que_habia() {
    let nombre = format!("bitoxide-prueba-{}", uuid::Uuid::new_v4());
    let carpeta = std::env::temp_dir().join(&nombre);
    std::fs::create_dir_all(&carpeta).unwrap();
    let mut r = Reemplazo::nuevo(&carpeta).unwrap();
    r.base = format!(r"SOFTWARE\{nombre}\");
    let clave = |c: &str| format!("{}{c}", r.base);
    let chrome = clave(r"SOFTWARE\Google\Chrome\NativeMessagingHosts\com.8bit.bitwarden");
    let edge = clave(r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.8bit.bitwarden");
    let orden = clave(r"SOFTWARE\Classes\bitwarden\shell\open\command");
    let icono = clave(r"SOFTWARE\Classes\bitwarden\DefaultIcon");
    let lee = |c: &str| registro::leer(c, "").unwrap();
    // Asi lo deja la app oficial, solo en Chrome y con algo mas en sus enlaces.
    registro::escribir(&chrome, "", r"C:\oficial\chrome.json").unwrap();
    registro::escribir(&orden, "", r#""C:\oficial ñ\Bitwarden.exe" "%1""#).unwrap();
    registro::escribir(&icono, "", "Bitwarden.exe,1").unwrap();
    let como_estaba = || {
        assert_eq!(lee(&chrome).unwrap(), r"C:\oficial\chrome.json");
        assert_eq!(lee(&orden).unwrap(), r#""C:\oficial ñ\Bitwarden.exe" "%1""#);
        assert_eq!(lee(&icono).unwrap(), "Bitwarden.exe,1");
        assert!(!registro::existe(&edge));
        assert!(!r.se_puede_deshacer() && !r.puesto());
        assert_eq!(std::fs::read_dir(&carpeta).unwrap().count(), 0);
    };

    assert!(!r.puesto() && !r.se_puede_deshacer());
    r.poner().unwrap();
    assert!(r.puesto() && r.se_puede_deshacer());
    let ficha = std::fs::read(lee(&chrome).unwrap()).unwrap();
    let ficha: serde_json::Value = serde_json::from_slice(&ficha).unwrap();
    assert_eq!(ficha["path"], r.programa.as_str());
    // Ponerlo dos veces no apunta lo nuestro como lo que habia.
    r.poner().unwrap();
    r.deshacer().unwrap();
    como_estaba();

    // La oficial lo recupera por su cuenta: se le vuelve a quitar, y se le puede devolver.
    r.poner().unwrap();
    registro::escribir(&chrome, "", r"C:\oficial\chrome.json").unwrap();
    assert!(!r.puesto());
    r.poner().unwrap();
    assert!(r.puesto());
    // O se queda con lo suyo, que no se toca.
    registro::escribir(&edge, "", "de otro").unwrap();
    r.deshacer().unwrap();
    assert_eq!(lee(&edge).unwrap(), "de otro");
    registro::borrar(&edge, "").unwrap();
    registro::borrar_si_vacia(&edge);
    como_estaba();

    registro::borrar_todo(&format!(r"SOFTWARE\{nombre}"));
    assert!(!registro::existe(&format!(r"SOFTWARE\{nombre}")));
    std::fs::remove_dir_all(&carpeta).unwrap();
}
