//! Exportar la boveda a un archivo e importar los de otros programas.

mod csv;
mod exportar;
mod ficha;
mod importar;
mod programas;
#[cfg(test)]
mod pruebas;

pub use exportar::{Exportacion, Formato, Fuera, guardar_archivo};
pub use importar::{Importacion, Importado, Lectura, Origen, es_de_keepass, leer_texto};

/// Una entrada del archivo que no se va a importar, y por que.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Omitida {
    pub nombre: String,
    pub motivo: Motivo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Motivo {
    /// Un tipo de entrada que esta version no conoce.
    Tipo,
    LlaveSsh,
    /// No se puede descifrar.
    Ilegible,
    /// Este dato no se entiende.
    Dato(String),
    /// La linea tiene mas datos que columnas.
    Linea(usize),
}
