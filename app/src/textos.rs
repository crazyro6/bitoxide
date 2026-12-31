//! Los textos de la app. En espanol y en ingles estan todos; en los demas idiomas, los que tiene la
//! app oficial.

use std::{
    collections::HashMap,
    sync::{LazyLock, RwLock},
};

use nucleo::{ArchivoMalo, Fallo};

use crate::idiomas::OTROS;

type Tabla = HashMap<&'static str, &'static str>;

/// Con lo que falta sale en ingles.
static ELEGIDO: LazyLock<RwLock<&Tabla>> = LazyLock::new(|| RwLock::new(&*ES));
static ES: LazyLock<Tabla> = LazyLock::new(|| leer(include_str!("../textos/es.json")));
static EN: LazyLock<Tabla> = LazyLock::new(|| leer(include_str!("../textos/en.json")));

fn leer(json: &'static str) -> Tabla {
    let mapa: HashMap<String, String> = serde_json::from_str(json).expect("textos mal escritos");
    // Viven lo mismo que el programa.
    mapa.into_iter()
        .map(|(k, v)| (&*k.leak(), &*v.leak()))
        .collect()
}

/// Con el puesto que guardan los ajustes: 0 es el del sistema.
pub fn poner_idioma(puesto: i32) {
    let puesto = usize::try_from(puesto).unwrap_or(0);
    let tabla = match if puesto == 0 {
        el_del_sistema()
    } else {
        puesto
    } {
        1 => &*ES,
        2 => &*EN,
        // Se queda en la memoria: son pocos KB, y nadie cambia de idioma muchas veces.
        n => OTROS
            .get(n - 3)
            .map_or(&*EN, |o| &*Box::leak(Box::new(leer(o.2)))),
    };
    *ELEGIDO.write().expect("nadie falla con el idioma") = tabla;
}

/// "Como el sistema" y cada idioma con su nombre.
pub fn idiomas() -> Vec<String> {
    let propios = [t("comoElSistema"), "Español".into(), "English".into()];
    let otros = OTROS.iter().map(|o| o.1.to_owned());
    propios.into_iter().chain(otros).collect()
}

fn el_del_sistema() -> usize {
    puesto_de(&crate::sistema::idioma())
}

/// El puesto del idioma que mas se parece a uno de Windows, como `pt-BR` o `de-AT`.
fn puesto_de(nombre: &str) -> usize {
    let nombre = match nombre {
        n if n.starts_with("zh-Hant") || n == "zh-HK" || n == "zh-MO" => "zh-TW",
        n if n.starts_with("zh") && n != "zh-TW" => "zh-CN",
        n if n.starts_with("pt") && n != "pt-BR" => "pt-PT",
        n if n == "no" || n.starts_with("no-") => "nb",
        n => n,
    };
    let raiz = nombre.split('-').next().unwrap_or_default();
    let buscar = |n: &str| OTROS.iter().position(|o| o.0.eq_ignore_ascii_case(n));
    match raiz {
        "es" => 1,
        "en" => buscar(nombre).map_or(2, |p| p + 3),
        _ => buscar(nombre).or_else(|| buscar(raiz)).map_or(2, |p| p + 3),
    }
}

/// Lo que lleva detras la clave de un texto que cambia en este sistema.
const AQUI: &str = if cfg!(windows) {
    "EnWindows"
} else if cfg!(target_os = "macos") {
    "EnMac"
} else {
    "EnLinux"
};

/// El texto en el idioma elegido. Una clave que no existe se devuelve tal cual.
pub fn t(clave: &str) -> String {
    let elegido = *ELEGIDO.read().expect("nadie falla con el idioma");
    let buscar = |c: &str| elegido.get(c).or_else(|| EN.get(c));
    let texto = buscar(&format!("{clave}{AQUI}")).or_else(|| buscar(clave));
    texto.map_or_else(|| clave.to_owned(), |t| (*t).to_owned())
}

pub fn fallo(f: &Fallo) -> String {
    match f {
        Fallo::ClaveIncorrecta => t("falloClave"),
        Fallo::PinIncorrecto => t("invalidPin"),
        Fallo::PinAgotado => t("tooManyInvalidPinEntryAttemptsLoggingOut"),
        Fallo::ClaveAlias => t("aliasClaveMal"),
        Fallo::LlaveConClave => t("enterSshKeyPasswordDesc"),
        Fallo::Cancelado => t("falloHello"),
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
        Fallo::AdjuntoAntiguo => t("falloAdjuntoAntiguo"),
        Fallo::SinClaveMaestra => t("falloSinClaveMaestra"),
        Fallo::Tarde => t("falloTarde"),
        Fallo::SinPuerto => t("ssoError"),
        Fallo::Incierto => t("importarIncierto"),
        Fallo::Otro(e) => format!("{} {e:#}", t("falloOtro")),
    }
}

/// Por que no se puede modificar una entrada. El nucleo lo da en una frase fija.
pub fn motivo(m: &str) -> String {
    t(if m.contains("permiso") {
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

    #[test]
    fn cada_idioma_oficial_se_lee_y_encaja() {
        for (nombre, _, json) in OTROS {
            let tabla = leer(json);
            assert!(tabla.len() > 10, "{nombre}");
            for (clave, texto) in tabla {
                let huecos = |t: &str| t.matches('$').count();
                assert_eq!(huecos(texto), huecos(EN[clave]), "{nombre} {clave}");
                assert!(!texto.is_empty() && !texto.contains("itwarden"));
            }
        }
    }

    #[test]
    fn el_idioma_de_windows() {
        let nombre = |w: &str| match puesto_de(w) {
            1 => "es",
            2 => "en",
            n => OTROS[n - 3].0,
        };
        for (windows, bien) in [
            ("es-ES", "es"),
            ("es-419", "es"),
            ("en-US", "en"),
            ("en-GB", "en-GB"),
            ("de-AT", "de"),
            ("pt-BR", "pt-BR"),
            ("pt-AO", "pt-PT"),
            ("zh-Hans-CN", "zh-CN"),
            ("zh-HK", "zh-TW"),
            ("nb-NO", "nb"),
            ("ar-SA", "en"),
            ("xx", "en"),
            ("", "en"),
        ] {
            assert_eq!(nombre(windows), bien, "{windows}");
        }
    }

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
            // Este es para la terminal.
            let v = v.replace("$HOME", "");
            assert!(!v.contains('$'), "queda un hueco sin rellenar: {v}");
        }
    }
}
