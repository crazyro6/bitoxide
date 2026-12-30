//! Muestra lo que cambia en la boveda cuando se edita desde otro sitio. Solo lee.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use bitwarden_vault::{CipherId, CipherView};
use serde_json::Value;

use crate::sesion::Sesion;

/// La cuenta de prueba tiene muy pocas. Con mas, probablemente sea la cuenta real.
const MAXIMO: usize = 10;

/// Datos internos que no se editan a mano.
const INTERNOS: &[&str] = &[
    "key",
    "revisionDate",
    "creationDate",
    "passwordRevisionDate",
    "lastUsedDate",
    "uriChecksum",
    "localData",
    "permissions",
    "edit",
    "viewPassword",
    "organizationUseTotp",
    "partial",
];

type Datos = BTreeMap<String, String>;

pub struct Foto(BTreeMap<CipherId, Datos>);

impl Foto {
    pub async fn hacer(sesion: &Sesion) -> Result<Self> {
        sesion.sincronizar().await?;
        let entradas = sesion.pm.vault().ciphers();
        let lista = entradas.get_all().await?;
        ensure!(
            lista.failures.is_empty(),
            "hay {} entradas que no se pueden descifrar",
            lista.failures.len()
        );
        ensure!(
            lista.successes.len() <= MAXIMO,
            "hay mas de {MAXIMO} entradas: no parece la cuenta de prueba, asi que no sigo"
        );
        let mut foto = BTreeMap::new();
        for id in lista.successes.iter().filter_map(|e| e.id) {
            foto.insert(id, datos(entradas.get(id).await?)?);
        }
        Ok(Self(foto))
    }

    pub fn nombres(&self) -> Vec<&str> {
        self.0.values().map(nombre).collect()
    }

    /// Una linea por cada dato distinto.
    pub fn cambios(&self, nueva: &Self) -> Vec<String> {
        let vacio = Datos::new();
        let mut lineas = Vec::new();
        for (id, ahora) in &nueva.0 {
            let antes = self.0.get(id);
            if antes.is_none() {
                lineas.push(format!("ENTRADA NUEVA: {}", nombre(ahora)));
            }
            let de_esta = comparar(antes.unwrap_or(&vacio), ahora);
            if antes.is_some() && !de_esta.is_empty() {
                lineas.push(format!("ENTRADA CAMBIADA: {}", nombre(ahora)));
            }
            lineas.extend(de_esta);
        }
        for (id, antes) in &self.0 {
            if !nueva.0.contains_key(id) {
                lineas.push(format!("ENTRADA BORRADA: {}", nombre(antes)));
            }
        }
        lineas
    }
}

fn nombre(d: &Datos) -> &str {
    d.get("name").map_or("(sin nombre)", String::as_str)
}

fn datos(mut entrada: CipherView) -> Result<Datos> {
    // La clave de cifrado de la entrada no debe llegar nunca a la pantalla.
    entrada.key = None;
    let mut d = Datos::new();
    aplanar("", &serde_json::to_value(entrada)?, &mut d);
    Ok(d)
}

fn aplanar(ruta: &str, valor: &Value, d: &mut Datos) {
    let unir = |parte: &str| {
        if ruta.is_empty() {
            parte.to_owned()
        } else {
            format!("{ruta}.{parte}")
        }
    };
    match valor {
        Value::Null => {}
        Value::Object(o) => {
            for (k, v) in o.iter().filter(|(k, _)| !INTERNOS.contains(&k.as_str())) {
                aplanar(&unir(k), v, d);
            }
        }
        Value::Array(a) => {
            for (i, v) in a.iter().enumerate() {
                aplanar(&unir(&(i + 1).to_string()), v, d);
            }
        }
        // Un texto vacio y un dato ausente son lo mismo para quien edita.
        Value::String(s) if s.is_empty() => {}
        Value::String(s) => {
            d.insert(ruta.to_owned(), s.clone());
        }
        otro => {
            d.insert(ruta.to_owned(), otro.to_string());
        }
    }
}

fn comparar(antes: &Datos, ahora: &Datos) -> Vec<String> {
    let rutas: std::collections::BTreeSet<_> = antes.keys().chain(ahora.keys()).collect();
    rutas
        .into_iter()
        .filter(|r| antes.get(*r) != ahora.get(*r))
        .map(|r| {
            format!(
                "  {}: {}  ->  {}",
                etiqueta(r),
                visible(antes.get(r)),
                visible(ahora.get(r))
            )
        })
        .collect()
}

fn etiqueta(ruta: &str) -> String {
    let traducidas: Vec<_> = ruta
        .split('.')
        .filter(|p| *p != "login")
        .map(|p| match p {
            "name" => "nombre",
            "notes" => "notas",
            "username" => "usuario",
            "password" => "contrasena",
            "totp" => "clave 2FA",
            "uris" => "sitio web",
            "uri" => "direccion",
            "fields" => "campo",
            "value" => "valor",
            "type" => "tipo",
            "favorite" => "favorita",
            "folderId" => "carpeta",
            "passwordHistory" => "historial",
            "deletedDate" => "en la papelera desde",
            otro => otro,
        })
        .collect();
    traducidas.join(" ")
}

/// Los saltos de linea se marcan y los demas caracteres de control no llegan a la terminal.
fn visible(valor: Option<&String>) -> String {
    let Some(v) = valor else {
        return "(nada)".into();
    };
    let limpio: String = v
        .replace("\r\n", "\n")
        .replace('\n', " | ")
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    format!("[{limpio}]")
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn de(v: Value) -> Datos {
        let mut d = Datos::new();
        aplanar("", &v, &mut d);
        d
    }

    #[test]
    fn solo_salen_los_datos_distintos() {
        let a =
            de(serde_json::json!({ "name": "A", "notes": null, "login": { "password": "uno" } }));
        let b = de(
            serde_json::json!({ "name": "A", "notes": "x\ny\u{1b}[2J", "login": { "password": "ñ€🔐" } }),
        );
        assert_eq!(
            comparar(&a, &b),
            [
                "  contrasena: [uno]  ->  [ñ€🔐]",
                "  notas: (nada)  ->  [x | y?[2J]"
            ]
        );
        assert!(comparar(&b, &b).is_empty());
    }

    #[test]
    fn la_clave_de_la_entrada_y_lo_interno_no_salen() {
        let d = de(serde_json::json!({ "key": "secreto", "revisionDate": "hoy", "notes": "" }));
        assert!(d.is_empty());
    }
}
