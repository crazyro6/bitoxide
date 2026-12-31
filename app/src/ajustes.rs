//! Preferencias de este equipo. Aqui no se guarda nada secreto.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::sistema::Momento;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ajustes {
    /// 0 el del sistema, 1 espanol, 2 ingles, y despues los de [`crate::idiomas::OTROS`]
    pub idioma: i32,
    /// 0 el del sistema, 1 claro, 2 oscuro
    pub tema: i32,
    /// Puesto en [`MINUTOS`]
    pub bloqueo: i32,
    /// Los que ha escrito el usuario, si `bloqueo` es [`A_MEDIDA`]
    pub minutos: u32,
    /// 0 bloquear, 1 cerrar la sesion
    pub al_bloquear: i32,
    /// Puesto en [`SEGUNDOS`]
    pub portapapeles: i32,
    pub minimizar_al_copiar: bool,
    /// Pedir los iconos de los sitios, como la app oficial.
    pub iconos: bool,
    pub encima: bool,
    /// Al cerrar la ventana sigue junto al reloj, como la app oficial.
    pub en_segundo_plano: bool,
    /// Si la ventana puede salir en capturas y al compartir la pantalla.
    pub capturas: bool,
    /// Que otros programas usen las claves SSH, pidiendo permiso.
    pub ssh: bool,
    /// 0 no, y despues el puesto del atajo que escribe el usuario y la contrasena.
    pub autoescritura: i32,
    /// Mirar al abrir si hay una version nueva.
    pub actualizaciones: bool,
    /// En tantos por ciento.
    pub zoom: u32,
    /// Direccion del ultimo servidor propio.
    pub direccion: String,
    pub donde: i32,
    /// La cuenta en la que se estaba.
    pub ultima: String,
    /// Donde estaba la ventana la ultima vez.
    pub hueco: Option<Hueco>,
    pub maximizada: bool,
    pub generador: Generador,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Generador {
    pub que: i32,
    pub largo: i32,
    pub mayusculas: bool,
    pub minusculas: bool,
    pub cifras: bool,
    pub signos: bool,
    pub min_cifras: i32,
    pub min_signos: i32,
    pub sin_ambiguos: bool,
    pub palabras: i32,
    pub separador: String,
    pub frase_mayuscula: bool,
    pub frase_numero: bool,
    pub usuario_tipo: i32,
    pub usuario_mayuscula: bool,
    pub usuario_numero: bool,
}

/// Puesto que sigue a los de [`MINUTOS`].
pub const A_MEDIDA: i32 = MINUTOS.len() as i32;
/// Puestos que siguen al de a medida: no dependen del tiempo, sino de lo que le pasa a Windows.
const CON_WINDOWS: [Momento; 3] = [Momento::Inactivo, Momento::Suspendido, Momento::Bloqueado];
/// Una semana.
pub const MAXIMO_MINUTOS: u32 = 7 * 24 * 60;

/// Minutos sin actividad hasta el bloqueo. El ultimo es "al cerrar el programa".
pub const MINUTOS: [Option<u64>; 7] = [
    Some(1),
    Some(5),
    Some(15),
    Some(30),
    Some(60),
    Some(240),
    None,
];
/// Segundos hasta vaciar el portapapeles.
pub const SEGUNDOS: [Option<u64>; 7] = [
    None,
    Some(10),
    Some(20),
    Some(30),
    Some(60),
    Some(120),
    Some(300),
];

/// Sitio de la ventana en la pantalla, en pixeles. El tamano es el de dentro.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Hueco {
    pub x: i32,
    pub y: i32,
    pub ancho: i32,
    pub alto: i32,
}

/// En los demas sistemas, de esto se ocupa el escritorio.
#[cfg(any(windows, test))]
impl Hueco {
    /// Lo encaja entero en `libre`, contando con que el marco y el menu ocupan `marco` de mas.
    pub fn dentro_de(self, libre: Self, marco: (i32, i32)) -> Self {
        let ancho = self.ancho.min(libre.ancho - marco.0).max(1);
        let alto = self.alto.min(libre.alto - marco.1).max(1);
        let tope = |desde: i32, hueco: i32, mio: i32| (desde + hueco - mio).max(desde);
        Self {
            x: self
                .x
                .clamp(libre.x, tope(libre.x, libre.ancho, ancho + marco.0)),
            y: self
                .y
                .clamp(libre.y, tope(libre.y, libre.alto, alto + marco.1)),
            ancho,
            alto,
        }
    }
}

impl Default for Ajustes {
    fn default() -> Self {
        Self {
            idioma: 0,
            tema: 0,
            bloqueo: 2,
            minutos: 15,
            al_bloquear: 0,
            portapapeles: 4,
            minimizar_al_copiar: false,
            iconos: true,
            encima: false,
            en_segundo_plano: true,
            capturas: true,
            ssh: false,
            autoescritura: 0,
            actualizaciones: true,
            zoom: 100,
            direccion: String::new(),
            donde: 0,
            ultima: String::new(),
            hueco: None,
            maximizada: false,
            generador: Generador::default(),
        }
    }
}

impl Default for Generador {
    fn default() -> Self {
        Self {
            que: 0,
            largo: 14,
            mayusculas: true,
            minusculas: true,
            cifras: true,
            signos: false,
            min_cifras: 1,
            min_signos: 1,
            sin_ambiguos: false,
            palabras: 6,
            separador: "-".into(),
            frase_mayuscula: false,
            frase_numero: false,
            usuario_tipo: 0,
            usuario_mayuscula: false,
            usuario_numero: false,
        }
    }
}

impl Ajustes {
    /// Si no se pueden leer se empieza con los de fabrica: ninguno es imprescindible.
    pub fn leer(carpeta: &Path) -> Self {
        std::fs::read(carpeta.join("ajustes.json"))
            .ok()
            .and_then(|t| serde_json::from_slice(&t).ok())
            .unwrap_or_default()
    }

    pub fn guardar(&self, carpeta: &Path) -> std::io::Result<()> {
        let nuevo = carpeta.join("ajustes.json.nuevo");
        std::fs::write(&nuevo, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(nuevo, carpeta.join("ajustes.json"))
    }

    pub fn minutos(&self) -> Option<u64> {
        if self.bloqueo == A_MEDIDA {
            return Some(self.minutos.clamp(1, MAXIMO_MINUTOS).into());
        }
        if self.momento().is_some() {
            return None;
        }
        elegir(&MINUTOS, self.bloqueo, 2)
    }

    /// Lo que le tiene que pasar a Windows para bloquear, si se ha elegido eso.
    pub fn momento(&self) -> Option<Momento> {
        let puesto = usize::try_from(self.bloqueo.checked_sub(A_MEDIDA + 1)?).ok()?;
        CON_WINDOWS.get(puesto).copied()
    }

    pub fn segundos(&self) -> Option<u64> {
        elegir(&SEGUNDOS, self.portapapeles, 4)
    }
}

/// Un valor fuera de la lista (archivo tocado a mano) vuelve al de fabrica, nunca a "sin limite".
fn elegir(lista: &[Option<u64>], puesto: i32, fabrica: usize) -> Option<u64> {
    let puesto = usize::try_from(puesto).unwrap_or(fabrica);
    lista.get(puesto).copied().unwrap_or(lista[fabrica])
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn el_plazo_nunca_queda_sin_limite_por_error() {
        let con = |bloqueo, minutos| {
            let a = Ajustes {
                bloqueo,
                minutos,
                ..Ajustes::default()
            };
            a.minutos()
        };
        assert_eq!(con(1, 90), Some(5));
        assert_eq!(con(6, 90), None);
        assert_eq!(con(A_MEDIDA, 90), Some(90));
        assert_eq!(con(A_MEDIDA, 0), Some(1));
        assert_eq!(con(A_MEDIDA, u32::MAX), Some(MAXIMO_MINUTOS.into()));
        assert_eq!(con(A_MEDIDA + 3, 90), None);
        assert_eq!(con(A_MEDIDA + 4, 90), Some(15));
        assert_eq!(con(99, 90), Some(15));
        assert_eq!(con(i32::MIN, 90), Some(15));
        assert_eq!(con(-1, 90), Some(15));
    }

    #[test]
    fn la_ventana_siempre_cabe() {
        let h = |x, y, ancho, alto| Hueco { x, y, ancho, alto };
        let libre = h(0, 0, 1920, 1020);
        let marco = (20, 75);
        // Donde estaba, si cabe.
        let bien = h(100, 100, 1375, 800);
        assert_eq!(bien.dentro_de(libre, marco), bien);
        // Se salia por abajo.
        assert_eq!(
            h(224, 224, 1375, 900).dentro_de(libre, marco),
            h(224, 45, 1375, 900)
        );
        // Mas grande que la pantalla, o en un monitor que ya no esta.
        assert_eq!(
            h(-50, 5000, 4000, 3000).dentro_de(libre, marco),
            h(0, 0, 1900, 945)
        );
        // Monitor a la izquierda del principal.
        assert_eq!(
            h(-3000, 0, 800, 600).dentro_de(h(-1280, 0, 1280, 720), marco),
            h(-1280, 0, 800, 600)
        );
        // Datos sin sentido en el archivo: no debe fallar.
        let _ = h(i32::MIN, i32::MAX, -5, 0).dentro_de(h(0, 0, 10, 10), marco);
    }
}
