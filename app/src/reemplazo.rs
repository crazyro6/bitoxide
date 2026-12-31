//! "Usar en lugar de Bitwarden": que la extension del navegador y los enlaces `bitwarden://` lleguen
//! a este programa. Se apunta lo que habia, para poder dejarlo como estaba.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::json;

#[cfg(unix)]
#[path = "reemplazo/en_unix.rs"]
mod sitios;
#[cfg(windows)]
#[path = "reemplazo/en_windows.rs"]
mod sitios;

/// La extension oficial en Chrome, su beta, Edge y Opera.
const EXTENSIONES: [&str; 4] = [
    "chrome-extension://nngceckbapebfimnlniiiahkandclblb/",
    "chrome-extension://hccnnhgbibccigepcmlgppchkpfdophk/",
    "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/",
    "chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn/",
];
const EN_FIREFOX: &str = "{446900e4-71c2-419f-a6a7-df9c091e268b}";

/// Un sitio antes de tocarlo: un valor del registro en Windows, un archivo en los demas.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Antes {
    clave: String,
    nombre: String,
    /// `None` si no estaba.
    valor: Option<String>,
}

pub struct Reemplazo {
    /// Lo que va delante de cada sitio: nada en el registro, y en los demas la carpeta del usuario.
    base: String,
    carpeta: PathBuf,
    programa: String,
}

impl Reemplazo {
    #[cfg_attr(all(test, target_os = "macos"), allow(dead_code))]
    pub fn nuevo(carpeta: &Path) -> io::Result<Self> {
        Ok(Self {
            base: sitios::base()?,
            carpeta: carpeta.canonicalize()?,
            programa: sitios::programa()?.to_string_lossy().into_owned(),
        })
    }

    fn archivo(&self, nombre: &str) -> PathBuf {
        self.carpeta.join(nombre)
    }

    /// Clave, nombre y valor de todo lo que se cambia.
    fn valores(&self) -> Vec<(String, &'static str, String)> {
        sitios::valores(self)
    }

    /// Lo que lee el navegador para saber que programa abrir.
    fn ficha(&self, firefox: bool) -> serde_json::Value {
        let mut f = json!({
            "name": "com.8bit.bitwarden",
            "description": "Unofficial client <-> browser bridge",
            "path": self.programa,
            "type": "stdio",
        });
        if firefox {
            f["allowed_extensions"] = json!([EN_FIREFOX]);
        } else {
            f["allowed_origins"] = json!(EXTENSIONES);
        }
        f
    }

    /// Si todo llega a este programa. La app oficial lo recupera al abrirla.
    pub fn puesto(&self) -> bool {
        self.valores()
            .iter()
            .all(|(c, n, v)| sitios::leer(c, n).is_ok_and(|hay| hay.as_ref() == Some(v)))
    }

    /// Si hay algo que devolver.
    pub fn se_puede_deshacer(&self) -> bool {
        self.archivo("anterior.json").exists()
    }

    pub fn poner(&self) -> io::Result<()> {
        let mut antes = self.antes()?;
        for (clave, nombre, nuestro) in self.valores() {
            let valor = sitios::leer(&clave, nombre)?;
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
        #[cfg(windows)]
        for (nombre, firefox) in [("chrome.json", false), ("firefox.json", true)] {
            self.escribir(nombre, &self.ficha(firefox))?;
        }
        for (clave, nombre, valor) in self.valores() {
            sitios::escribir(&clave, nombre, &valor)?;
        }
        Ok(())
    }

    /// Lo deja como estaba. Lo que otro programa haya cambiado despues no se toca.
    pub fn deshacer(&self) -> io::Result<()> {
        let antes = self.antes()?;
        for (clave, nombre, nuestro) in self.valores() {
            if sitios::leer(&clave, nombre)? != Some(nuestro) {
                continue;
            }
            let habia = antes
                .iter()
                .find(|a| a.clave == clave && a.nombre == nombre);
            match habia.and_then(|a| a.valor.as_ref()) {
                Some(v) => sitios::escribir(&clave, nombre, v)?,
                None => sitios::borrar(&clave, nombre)?,
            }
        }
        sitios::recoger(self);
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
