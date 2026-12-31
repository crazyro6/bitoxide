//! "Usar en lugar de Bitwarden": que la extension del navegador y los enlaces `bitwarden://` lleguen
//! a este programa. Se apunta lo que habia, para poder dejarlo como estaba.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::sistema::registro;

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
/// La extension oficial en Chrome, su beta, Edge y Opera.
const EXTENSIONES: [&str; 4] = [
    "chrome-extension://nngceckbapebfimnlniiiahkandclblb/",
    "chrome-extension://hccnnhgbibccigepcmlgppchkpfdophk/",
    "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/",
    "chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn/",
];
const EN_FIREFOX: &str = "{446900e4-71c2-419f-a6a7-df9c091e268b}";

/// Un valor del registro antes de tocarlo.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Antes {
    clave: String,
    nombre: String,
    /// `None` si no estaba.
    valor: Option<String>,
}

pub struct Reemplazo {
    /// Lo que va delante de cada clave. Vacio salvo en las pruebas.
    base: String,
    carpeta: PathBuf,
    programa: String,
}

impl Reemplazo {
    pub fn nuevo(carpeta: &Path) -> io::Result<Self> {
        Ok(Self {
            base: String::new(),
            carpeta: carpeta.canonicalize()?,
            programa: std::env::current_exe()?.to_string_lossy().into_owned(),
        })
    }

    fn archivo(&self, nombre: &str) -> PathBuf {
        self.carpeta.join(nombre)
    }

    /// Clave, nombre y valor de todo lo que se cambia.
    fn valores(&self) -> Vec<(String, &'static str, String)> {
        // Los navegadores no entienden el `\\?\` que pone Windows a las rutas completas.
        let ruta = |n| {
            let r = self.archivo(n).to_string_lossy().into_owned();
            r.strip_prefix(r"\\?\").unwrap_or(&r).to_owned()
        };
        let mut todos: Vec<_> = NAVEGADORES
            .iter()
            .map(|n| {
                let clave = format!(r"{}{n}\NativeMessagingHosts\com.8bit.bitwarden", self.base);
                let archivo = if n.ends_with("Mozilla") {
                    "firefox.json"
                } else {
                    "chrome.json"
                };
                (clave, "", ruta(archivo))
            })
            .collect();
        let enlaces = format!("{}{ENLACES}", self.base);
        let orden = format!("\"{}\" \"%1\"", self.programa);
        todos.push((format!(r"{enlaces}\shell\open\command"), "", orden));
        todos.push((enlaces.clone(), "URL Protocol", String::new()));
        todos.push((enlaces, "", "URL:bitwarden".into()));
        todos
    }

    /// Si todo llega a este programa. La app oficial lo recupera al abrirla.
    pub fn puesto(&self) -> bool {
        self.valores()
            .iter()
            .all(|(c, n, v)| registro::leer(c, n).is_ok_and(|hay| hay.as_ref() == Some(v)))
    }

    /// Si hay algo que devolver.
    pub fn se_puede_deshacer(&self) -> bool {
        self.archivo("anterior.json").exists()
    }

    pub fn poner(&self) -> io::Result<()> {
        let mut antes = self.antes()?;
        for (clave, nombre, nuestro) in self.valores() {
            let valor = registro::leer(&clave, nombre)?;
            let apuntado = antes
                .iter()
                .position(|a| a.clave == clave && a.nombre == nombre);
            match apuntado {
                // Lo nuestro de una vez anterior no es lo que habia.
                _ if valor.as_ref() == Some(&nuestro) && apuntado.is_some() => {}
                Some(i) => antes[i].valor = valor,
                None => antes.push(Antes {
                    clave,
                    nombre: nombre.to_owned(),
                    valor,
                }),
            }
        }
        // Primero lo que permite volver atras.
        self.escribir("anterior.json", &json!(antes))?;
        let ficha = |quien: &str, de: serde_json::Value| {
            let mut f = json!({
                "name": "com.8bit.bitwarden",
                "description": "Unofficial client <-> browser bridge",
                "path": self.programa,
                "type": "stdio",
            });
            f[quien] = de;
            f
        };
        self.escribir("chrome.json", &ficha("allowed_origins", json!(EXTENSIONES)))?;
        let de = json!([EN_FIREFOX]);
        self.escribir("firefox.json", &ficha("allowed_extensions", de))?;
        for (clave, nombre, valor) in self.valores() {
            registro::escribir(&clave, nombre, &valor)?;
        }
        Ok(())
    }

    /// Lo deja como estaba. Lo que otro programa haya cambiado despues no se toca.
    pub fn deshacer(&self) -> io::Result<()> {
        let antes = self.antes()?;
        for (clave, nombre, nuestro) in self.valores() {
            if registro::leer(&clave, nombre)? != Some(nuestro) {
                continue;
            }
            let habia = antes
                .iter()
                .find(|a| a.clave == clave && a.nombre == nombre);
            match habia.and_then(|a| a.valor.as_ref()) {
                Some(v) => registro::escribir(&clave, nombre, v)?,
                None => registro::borrar(&clave, nombre)?,
            }
        }
        // Las claves que se han quedado sin nada dentro.
        let enlaces = format!("{}{ENLACES}", self.base);
        let suyas = [r"\shell\open\command", r"\shell\open", r"\shell", ""];
        let suyas = suyas.iter().map(|c| format!("{enlaces}{c}"));
        let otras = self.valores().into_iter().map(|(c, ..)| c);
        for clave in suyas.chain(otras) {
            registro::borrar_si_vacia(&clave);
        }
        for a in ["chrome.json", "firefox.json", "anterior.json"] {
            match fs::remove_file(self.archivo(a)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    fn antes(&self) -> io::Result<Vec<Antes>> {
        match fs::read(self.archivo("anterior.json")) {
            Ok(t) => Ok(serde_json::from_slice(&t)?),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    fn escribir(&self, nombre: &str, que: &serde_json::Value) -> io::Result<()> {
        // Entero o nada: sin lo que habia no se podria volver atras.
        let nuevo = self.archivo(&format!("{nombre}.nuevo"));
        fs::write(&nuevo, serde_json::to_vec_pretty(que)?)?;
        fs::rename(nuevo, self.archivo(nombre))
    }
}

/// En una rama inventada del registro, que se borra al acabar.
#[cfg(all(test, windows))]
#[test]
fn se_pone_y_se_quita_sin_perder_lo_que_habia() {
    let nombre = format!("cliente-no-oficial-prueba-{}", uuid::Uuid::new_v4());
    let carpeta = std::env::temp_dir().join(&nombre);
    fs::create_dir_all(&carpeta).unwrap();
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
        assert_eq!(fs::read_dir(&carpeta).unwrap().count(), 0);
    };

    assert!(!r.puesto() && !r.se_puede_deshacer());
    r.poner().unwrap();
    assert!(r.puesto() && r.se_puede_deshacer());
    let ficha = fs::read(lee(&chrome).unwrap()).unwrap();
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
    fs::remove_dir_all(&carpeta).unwrap();
}
