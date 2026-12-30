//! Textos en espanol y en ingles.

use std::{
    collections::HashMap,
    sync::{
        LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use nucleo::{ArchivoMalo, Fallo};

type Tabla = HashMap<&'static str, &'static str>;

static ESPANOL: AtomicBool = AtomicBool::new(true);
static ES: LazyLock<Tabla> = LazyLock::new(|| leer(include_str!("../textos/es.json")));
static EN: LazyLock<Tabla> = LazyLock::new(|| leer(include_str!("../textos/en.json")));

fn leer(json: &'static str) -> Tabla {
    let mapa: HashMap<String, String> = serde_json::from_str(json).expect("textos mal escritos");
    // Viven lo mismo que el programa.
    mapa.into_iter()
        .map(|(k, v)| (&*k.leak(), &*v.leak()))
        .collect()
}

pub fn poner_espanol(si: bool) {
    ESPANOL.store(si, Ordering::Relaxed);
}

/// El texto en el idioma elegido. Una clave que no existe se devuelve tal cual.
pub fn t(clave: &str) -> String {
    let (este, otro) = if ESPANOL.load(Ordering::Relaxed) {
        (&*ES, &*EN)
    } else {
        (&*EN, &*ES)
    };
    let texto = este.get(clave).or_else(|| otro.get(clave));
    texto.map_or_else(|| clave.to_owned(), |t| (*t).to_owned())
}

pub fn fallo(f: &Fallo) -> String {
    match f {
        Fallo::ClaveIncorrecta => t("falloClave"),
        Fallo::Bloqueada => t("falloBloqueada"),
        Fallo::SinConexion => t("falloConexion"),
        Fallo::Certificado(m) => format!("{} {m}", t("falloCertificado")),
        Fallo::SesionCaducada => t("falloCaducada"),
        Fallo::Conflicto => t("falloConflicto"),
        Fallo::SoloLectura(m) => format!("{} {m}", t("falloSoloLectura")),
        Fallo::NoExiste => t("falloNoExiste"),
        Fallo::EnUso => t("falloEnUso"),
        Fallo::Rechazado(m) if m.contains("invalid_client") => t("claveApiMal").to_owned(),
        Fallo::Rechazado(m) => format!("{} {m}", t("falloRechazado")),
        Fallo::Archivo(m) => match m {
            ArchivoMalo::Desconocido => t("archivoDesconocido"),
            ArchivoMalo::Codificacion => t("archivoCodificacion"),
            ArchivoMalo::Linea(l) => t("archivoLinea").replace("$N$", &l.to_string()),
            ArchivoMalo::Clave => t("invalidFilePassword"),
            ArchivoMalo::Cifrado => t("importUnsupportedKdfSettings"),
            ArchivoMalo::OtraCuenta => t("archivoOtraCuenta"),
            ArchivoMalo::Danado => t("archivoDanado"),
            ArchivoMalo::Grande => t("maxFileSize"),
            ArchivoMalo::Repetido => t("duplicateAttachmentNameError"),
        },
        Fallo::Incierto => t("importarIncierto"),
        Fallo::Otro(e) => format!("{} {e:#}", t("falloOtro")),
    }
}

/// Por que no se puede modificar una entrada. El nucleo lo da en una frase fija.
pub fn motivo(m: &str) -> String {
    t(if m.contains("organizacion") {
        "soloLecturaOrganizacion"
    } else if m.contains("permiso") {
        "soloLecturaPermiso"
    } else if m.contains("oculta") {
        "soloLecturaProtegida"
    } else {
        "soloLecturaDanada"
    })
}

#[cfg(test)]
mod pruebas {
    use super::*;

    /// Toda clave que usa la interfaz o el codigo tiene texto en los dos idiomas.
    #[test]
    fn no_falta_ningun_texto() {
        let raiz = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut usadas = Vec::new();
        for carpeta in ["ui", "src"] {
            for a in std::fs::read_dir(raiz.join(carpeta)).unwrap() {
                let ruta = a.unwrap().path();
                let Ok(texto) = std::fs::read_to_string(&ruta) else {
                    continue;
                };
                for marca in [" t(\"", "(t(\"", ".t(\"", "!t(\"", "titulo: \"", "&t(\""] {
                    for trozo in texto.split(marca).skip(1) {
                        usadas.push(trozo.split('"').next().unwrap().to_owned());
                    }
                }
            }
        }
        assert!(usadas.len() > 150, "{}", usadas.len());
        let faltan: Vec<_> = usadas
            .iter()
            .filter(|c| c.len() > 1 && (!ES.contains_key(&***c) || !EN.contains_key(&***c)))
            .collect();
        assert!(faltan.is_empty(), "{faltan:?}");
        for v in ES.values().chain(EN.values()) {
            // Estos los rellenan `copias.rs` y este archivo.
            let v = v.replace("$N$", "").replace("$FILENAME$", "");
            assert!(!v.contains('$'), "queda un hueco sin rellenar: {v}");
        }
    }
}
