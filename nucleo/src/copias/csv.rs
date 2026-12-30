//! CSV sin sorpresas: ante una comilla mal puesta se dice la linea, no se adivina.

use std::collections::HashMap;

use crate::fallo::{ArchivoMalo, Fallo, Resultado};

/// Una fila, por nombre de columna en minusculas.
pub(super) struct Fila(HashMap<String, String>);

impl Fila {
    /// Lo que pone en la columna, si pone algo.
    pub fn dato(&self, columna: &str) -> Option<String> {
        let v = self.0.get(columna)?;
        (!v.trim().is_empty()).then(|| v.clone())
    }

    /// El primero que tenga algo.
    pub fn alguno(&self, columnas: &[&str]) -> Option<String> {
        columnas.iter().find_map(|c| self.dato(c))
    }
}

pub(super) struct Tabla {
    pub columnas: Vec<String>,
    pub filas: Vec<Fila>,
    /// Lineas con mas datos que columnas: no se sabe que es cada uno.
    pub sobran: Vec<usize>,
}

impl Tabla {
    pub fn tiene(&self, columnas: &[&str]) -> bool {
        columnas
            .iter()
            .all(|c| self.columnas.iter().any(|d| d == c))
    }
}

pub(super) fn leer(texto: &str) -> Resultado<Tabla> {
    let mut lineas = registros(texto)?.into_iter();
    let (_, cabecera) = lineas
        .next()
        .ok_or(Fallo::Archivo(ArchivoMalo::Desconocido))?;
    let columnas: Vec<String> = cabecera.iter().map(|c| c.trim().to_lowercase()).collect();
    let mut filas = Vec::new();
    let mut sobran = Vec::new();
    for (linea, r) in lineas {
        if r.iter().skip(columnas.len()).any(|v| !v.is_empty()) {
            sobran.push(linea);
            continue;
        }
        filas.push(Fila(columnas.iter().cloned().zip(r).collect()));
    }
    Ok(Tabla {
        columnas,
        filas,
        sobran,
    })
}

/// Las filas que no estan vacias, con la linea en que empieza cada una. Los saltos de linea de
/// dentro de un dato quedan como `\n`.
pub(super) fn registros(texto: &str) -> Resultado<Vec<(usize, Vec<String>)>> {
    #[derive(PartialEq)]
    enum En {
        Inicio,
        Suelto,
        Comillas,
        TrasComillas,
    }
    let mut todos = Vec::new();
    let (mut fila, mut dato, mut en) = (Vec::new(), String::new(), En::Inicio);
    let (mut linea, mut empieza) = (1, 1);
    let mut letras = texto.chars().peekable();
    loop {
        let c = match letras.next() {
            Some('\r') => {
                letras.next_if_eq(&'\n');
                Some('\n')
            }
            c => c,
        };
        if en == En::Comillas {
            match c {
                None => return Err(Fallo::Archivo(ArchivoMalo::Linea(empieza))),
                Some('"') if letras.next_if_eq(&'"').is_some() => dato.push('"'),
                Some('"') => en = En::TrasComillas,
                Some(c) => {
                    linea += usize::from(c == '\n');
                    dato.push(c);
                }
            }
            continue;
        }
        match c {
            Some(',') => {
                fila.push(std::mem::take(&mut dato));
                en = En::Inicio;
            }
            None | Some('\n') => {
                fila.push(std::mem::take(&mut dato));
                if fila.iter().any(|d| !d.trim().is_empty()) {
                    todos.push((empieza, std::mem::take(&mut fila)));
                }
                fila.clear();
                en = En::Inicio;
                linea += 1;
                empieza = linea;
                if c.is_none() {
                    return Ok(todos);
                }
            }
            Some('"') if en == En::Inicio => en = En::Comillas,
            Some(_) if en == En::TrasComillas => {
                return Err(Fallo::Archivo(ArchivoMalo::Linea(empieza)));
            }
            Some(c) => {
                en = En::Suelto;
                dato.push(c);
            }
        }
    }
}

pub(super) fn escribir<'a>(datos: impl IntoIterator<Item = &'a str>) -> String {
    let datos: Vec<String> = datos.into_iter().map(entre_comillas).collect();
    datos.join(",")
}

fn entre_comillas(d: &str) -> String {
    let raro = d.contains([',', '"', '\n', '\r']) || d.trim() != d;
    if raro {
        format!("\"{}\"", d.replace('"', "\"\""))
    } else {
        d.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ida_y_vuelta() {
        let datos = [
            "a,b",
            "",
            " con espacios ",
            "\"",
            "uno\ndos",
            "ñ€😀",
            "\"\"\"",
            "=1+1",
        ];
        let texto = format!("x\r\n{}\r\n\r\n", escribir(datos));
        let r = registros(&texto).unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[1], (2, datos.map(str::to_owned).to_vec()));
    }

    #[test]
    fn una_comilla_mal_puesta_no_se_come_filas() {
        for (texto, linea) in [
            ("a,b\n1,2\n\"3,4\n5,6\n", 3),
            ("a,b\n\"1\"x,2\n", 2),
            ("a\n\"uno\ndos\"\n\"tres", 4),
        ] {
            assert!(
                matches!(registros(texto), Err(Fallo::Archivo(ArchivoMalo::Linea(l))) if l == linea)
            );
        }
        // En medio de un dato suelto es un caracter mas.
        assert_eq!(registros("a\"b,c").unwrap()[0].1, ["a\"b", "c"]);
    }

    #[test]
    fn filas_de_otro_largo() {
        let t = leer("A,B\n1\n1,2,\n1,2,3\n").unwrap();
        assert_eq!((t.filas.len(), t.sobran), (2, vec![4]));
        assert!(t.filas[0].dato("b").is_none());
        assert_eq!(t.filas[1].dato("b").as_deref(), Some("2"));
    }
}
