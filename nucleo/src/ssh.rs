//! Agente SSH: otros programas de este equipo usan las claves SSH de las cuentas abiertas sin verlas.
//! Firma aqui, con la misma pieza que la app oficial, y solo si la persona dice que si cada vez.
//!
//! El protocolo es el de OpenSSH (draft-ietf-sshm-ssh-agent). Se atiende lo justo: ensenar las claves
//! y firmar. Lo demas se rechaza, y los programas saben seguir sin ello.

use std::sync::Arc;

use bitwarden_vault::{CipherView, SshKeyView};
use signature::Signer;
use ssh_key::{HashAlg, PrivateKey, PublicKey, Signature};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::windows::named_pipe::NamedPipeServer,
};
use zeroize::Zeroizing;

use crate::{
    Sesion,
    tuberia::{Tuberia, programa_del_otro_lado},
};

/// Donde buscan el agente `ssh`, `git` y los demas en Windows.
pub const CANAL_SSH: &str = r"\\.\pipe\openssh-ssh-agent";
/// Como la app oficial.
const MAXIMO: usize = 256 * 1024;

const FALLO: u8 = 5;
const PEDIR_CLAVES: u8 = 11;
const CLAVES: u8 = 12;
const PEDIR_FIRMA: u8 = 13;
const FIRMA: u8 = 14;
const CON_SHA256: u32 = 2;
const CON_SHA512: u32 = 4;

/// Quien quiere firmar y con que.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeticionSsh {
    pub clave: String,
    /// Como se llama el programa, si Windows lo dice.
    pub programa: Option<String>,
    /// Firma algo de git, y no una conexion.
    pub de_git: bool,
}

/// Lo que se le pide a la interfaz.
#[async_trait::async_trait]
pub trait GuardaSsh: Send + Sync + 'static {
    /// Las cuentas abiertas. Si no hay ninguna, puede esperar a que la persona abra una.
    async fn abiertas(&self) -> Vec<Arc<Sesion>>;
    async fn permitir(&self, p: PeticionSsh) -> bool;
}

pub struct AgenteSsh(Tuberia);

impl AgenteSsh {
    /// Falla si otro agente ya tiene el sitio: el de Windows o el de la app oficial.
    pub fn abrir(canal: &str) -> std::io::Result<Self> {
        Tuberia::abrir(canal).map(Self)
    }

    /// Atiende hasta que se cancele la tarea.
    pub async fn atender(mut self, app: Arc<dyn GuardaSsh>) -> std::io::Result<()> {
        // Al cancelar esta tarea se cancelan tambien las conversaciones.
        let mut todas = tokio::task::JoinSet::new();
        loop {
            let una: NamedPipeServer = self.0.aceptar().await?;
            while todas.try_join_next().is_some() {}
            let programa = programa_del_otro_lado(&una);
            todas.spawn(conversar(una, programa, app.clone()));
        }
    }
}

async fn conversar(
    mut canal: impl AsyncRead + AsyncWrite + Unpin,
    programa: Option<String>,
    app: Arc<dyn GuardaSsh>,
) -> std::io::Result<()> {
    loop {
        let n = canal.read_u32().await? as usize;
        if n > MAXIMO {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        let mut peticion = vec![0; n];
        canal.read_exact(&mut peticion).await?;
        let r = contestar(&peticion, &programa, &*app).await;
        let r = r.unwrap_or_else(|| vec![FALLO]);
        let mut todo = Vec::with_capacity(r.len() + 4);
        poner(&mut todo, &r);
        canal.write_all(&todo).await?;
    }
}

/// `None` si no se puede o no se quiere.
async fn contestar(
    peticion: &[u8],
    programa: &Option<String>,
    app: &dyn GuardaSsh,
) -> Option<Vec<u8>> {
    let (que, mut resto) = peticion.split_first()?;
    match *que {
        PEDIR_CLAVES => {
            let claves = claves(app).await;
            let mut r = vec![CLAVES];
            r.extend(u32::try_from(claves.len()).ok()?.to_be_bytes());
            for (publica, nombre, _) in claves {
                poner(&mut r, &publica);
                poner(&mut r, nombre.as_bytes());
            }
            Some(r)
        }
        PEDIR_FIRMA => {
            let pedida = quitar(&mut resto)?;
            let datos = quitar(&mut resto)?;
            let como = u32::from_be_bytes(resto.try_into().ok()?);
            let claves = claves(app).await;
            let (_, clave, privada) = claves.into_iter().find(|(p, ..)| p == pedida)?;
            let p = PeticionSsh {
                clave,
                programa: programa.clone(),
                de_git: es_de_git(datos),
            };
            if !app.permitir(p).await {
                return None;
            }
            let mut r = vec![FIRMA];
            poner(&mut r, &firmar(&privada, datos, como)?);
            Some(r)
        }
        _ => None,
    }
}

type Clave = (Vec<u8>, String, Zeroizing<String>);

async fn claves(app: &dyn GuardaSsh) -> Vec<Clave> {
    let mut todas = Vec::new();
    for s in app.abiertas().await {
        // Se ha podido bloquear entre medias: entonces no tiene ninguna.
        let Ok(l) = s.entradas().await else { continue };
        todas.extend(l.entradas.into_iter().filter_map(|e| la_clave(e.vista)));
    }
    todas
}

fn la_clave(v: CipherView) -> Option<Clave> {
    let SshKeyView {
        private_key,
        public_key,
        ..
    } = v.ssh_key.filter(|_| v.deleted_date.is_none())?;
    let publica = PublicKey::from_openssh(&public_key).ok()?;
    Some((publica.to_bytes().ok()?, v.name, private_key.into()))
}

fn firmar(privada: &str, datos: &[u8], como: u32) -> Option<Vec<u8>> {
    let privada = PrivateKey::from_openssh(privada).ok()?;
    let firma: Signature = match privada.key_data().rsa() {
        Some(rsa) => {
            // Sin decir con que, seria con SHA-1, que ya no vale.
            let resumen = match como {
                c if c & CON_SHA512 != 0 => HashAlg::Sha512,
                c if c & CON_SHA256 != 0 => HashAlg::Sha256,
                _ => return None,
            };
            (rsa, Some(resumen)).try_sign(datos).ok()?
        }
        None => privada.try_sign(datos).ok()?,
    };
    firma.try_into().ok()
}

/// Lo que se firma para git empieza asi (PROTOCOL.sshsig).
fn es_de_git(datos: &[u8]) -> bool {
    datos
        .strip_prefix(b"SSHSIG")
        .is_some_and(|mut resto| quitar(&mut resto) == Some(b"git"))
}

/// Un trozo va precedido de su tamano.
fn quitar<'a>(de: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (n, resto) = de.split_first_chunk()?;
    let (trozo, resto) = resto.split_at_checked(u32::from_be_bytes(*n) as usize)?;
    *de = resto;
    Some(trozo)
}

fn poner(a: &mut Vec<u8>, trozo: &[u8]) {
    // Todo lo que se manda cabe: lo recibido no pasa de `MAXIMO`, y las claves son pequenas.
    a.extend((trozo.len() as u32).to_be_bytes());
    a.extend(trozo);
}

#[cfg(test)]
#[test]
fn solo_firma_lo_que_entiende() {
    use signature::Verifier;
    let k = crate::crear_llave_ssh().unwrap();
    let publica = PublicKey::from_openssh(&k.public_key).unwrap();
    let firma = Signature::try_from(&*firmar(&k.private_key, b"hola", 0).unwrap()).unwrap();
    publica.key_data().verify(b"hola", &firma).unwrap();
    assert!(publica.key_data().verify(b"otra cosa", &firma).is_err());
    assert_eq!(firmar("no es una clave", b"hola", 0), None);

    let mut datos = b"SSHSIG".to_vec();
    poner(&mut datos, b"git");
    assert!(es_de_git(&datos));
    assert!(!es_de_git(b"SSHSIG\0\0\0\x09git"));
    assert!(!es_de_git(b""));
    let mut malo: &[u8] = &[0xff, 0xff, 0xff, 0xff, 1];
    assert_eq!(quitar(&mut malo), None);
}
