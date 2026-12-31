//! Errores que la interfaz tiene que distinguir. El resto llega como `Otro`.

use bitwarden_api_base::ApiError;

const CADUCADA: &str = "la sesion ha caducado: hay que entrar otra vez";

#[derive(Debug, thiserror::Error)]
pub enum Fallo {
    /// Tiene un adjunto sin clave propia, y asi no se puede compartir.
    #[error("antes hay que renovar sus adjuntos antiguos")]
    AdjuntoAntiguo,
    #[error("la contrasena maestra no es correcta")]
    ClaveIncorrecta,
    #[error("el PIN no es correcto")]
    PinIncorrecto,
    /// Demasiados PIN malos: ya no se admite y hay que cerrar la sesion.
    #[error("demasiados intentos con el PIN")]
    PinAgotado,
    /// El servicio de alias de correo no admite la clave.
    #[error("la clave del servicio de alias no vale")]
    ClaveAlias,
    /// La clave SSH esta protegida con una contrasena que no se ha dado.
    #[error("la clave SSH tiene contrasena")]
    LlaveConClave,
    /// La persona ha dicho que no, o Windows no la ha reconocido.
    #[error("Windows no ha confirmado quien eres")]
    Cancelado,
    /// La cuenta se abre con otro dispositivo o con un servidor de claves de la empresa.
    #[error("la cuenta no tiene contrasena maestra")]
    SinClaveMaestra,
    #[error("nadie ha contestado a tiempo")]
    Tarde,
    #[error("no queda ningun puerto libre para la respuesta del navegador")]
    SinPuerto,
    #[error("la boveda esta bloqueada")]
    Bloqueada,
    #[error("no hay conexion con el servidor")]
    SinConexion,
    #[error("el certificado del servidor no es valido: {0}")]
    Certificado(String),
    #[error("{CADUCADA}")]
    SesionCaducada,
    #[error("ha cambiado en otro dispositivo: hay que revisarlo antes de guardar")]
    Conflicto,
    #[error("no se puede modificar sin riesgo de perder datos: {0}")]
    SoloLectura(String),
    #[error("ya no existe")]
    NoExiste,
    #[error("los datos ya estan abiertos en otra ventana del programa")]
    EnUso,
    #[error("el servidor lo rechaza: {0}")]
    Rechazado(String),
    #[error("el archivo no sirve: {0:?}")]
    Archivo(ArchivoMalo),
    /// Se corto la conexion al importar y no se ha podido comprobar que ha pasado.
    #[error("no se sabe si se ha importado: hay que mirarlo antes de repetir")]
    Incierto,
    #[error("{0:#}")]
    Otro(anyhow::Error),
}

/// Que le pasa a un archivo que se quiere importar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchivoMalo {
    /// No es de ningun programa que sepamos leer.
    Desconocido,
    /// No es texto, o usa una codificacion antigua.
    Codificacion,
    /// Una linea del CSV esta mal.
    Linea(usize),
    Clave,
    /// Los ajustes de cifrado se salen de lo que usa Bitwarden.
    Cifrado,
    /// Esta cifrado con la clave de otra cuenta.
    OtraCuenta,
    Danado,
    /// Pasa de lo que admite Bitwarden.
    Grande,
    /// La entrada ya tiene un adjunto con ese nombre.
    Repetido,
}

impl Fallo {
    /// Traduce un error del SDK o de la red.
    pub(crate) fn de(e: impl Into<anyhow::Error>) -> Self {
        let e = match e.into().downcast::<Self>() {
            Ok(propio) => return propio,
            Err(e) => e,
        };
        let respuesta = e.chain().find_map(|c| match c.downcast_ref::<ApiError>()? {
            ApiError::Response(r) => Some((r.status.as_u16(), r.message.clone())),
            _ => None,
        });
        // Algunos errores del SDK ocultan el original, asi que tambien se mira el texto.
        let texto = format!("{e:#}");
        match respuesta {
            Some((401, _)) => return Self::SesionCaducada,
            Some((404, _)) => return Self::NoExiste,
            Some((_, m)) => return Self::Rechazado(crate::acceso::motivo_en_texto(&m)),
            None => {}
        }
        if texto.contains(CADUCADA) {
            Self::SesionCaducada
        } else if texto.contains("invalid peer certificate") {
            Self::Certificado(texto)
        } else if texto.contains("error sending request") {
            Self::SinConexion
        } else {
            Self::Otro(e)
        }
    }
}

impl From<anyhow::Error> for Fallo {
    fn from(e: anyhow::Error) -> Self {
        Self::de(e)
    }
}

pub type Resultado<T> = Result<T, Fallo>;
