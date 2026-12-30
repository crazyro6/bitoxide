//! Codigo de recuperacion, llaves de seguridad y SSO.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};

use super::*;
use crate::{FirmaLlave, PeticionLlave, PorAbrir};

/// El mismo servidor que `LOCAL`: las llaves se registran para un nombre, no para un numero.
const CON_NOMBRE: &str = "http://localhost:8087";
const CON_SSO: &str = "http://127.0.0.1:8089";

fn b(d: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(d)
}

/// Pone un segundo paso con app y devuelve la semilla.
async fn con_app(s: &Sesion, c: &CuentaInventada) -> String {
    let r = json!({ "masterPasswordHash": resumen_de(s, c).await });
    let d = directo(s, "POST", "/two-factor/get-authenticator", r).await;
    let semilla = d["authenticator"]["key"].as_str().unwrap().to_owned();
    let codigo = generate_totp(semilla.clone(), None).unwrap().code;
    let r = json!({ "key": semilla, "token": codigo, "userVerificationToken": d["userVerificationToken"] });
    directo(s, "POST", "/two-factor/authenticator", r).await;
    semilla
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn el_codigo_de_recuperacion_quita_el_segundo_paso() {
    en_motor(async {
        let c = registrar(false).await;
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let a = entrar(&uno.abrir(), &local(), &c).await;
        con_app(&a, &c).await;
        let r = json!({ "masterPasswordHash": resumen_de(&a, &c).await });
        let r = directo(&a, "POST", "/two-factor/get-recover", r).await;
        let codigo = r["code"].as_str().unwrap().to_lowercase();

        let n = dos.abrir();
        let r = n.entrar(&local(), &c.correo, &c.clave).await.unwrap();
        let Paso::FaltaCodigo(mut p) = r else {
            panic!("debia pedir un codigo")
        };
        let mal = p.responder(Metodo::Recuperacion, "abcd", false).await;
        falla!(mal, Fallo::Rechazado(_));
        // Se escribe en grupos de cuatro.
        let grupos: Vec<_> = codigo
            .as_bytes()
            .chunks(4)
            .map(|g| str::from_utf8(g).unwrap())
            .collect();
        let codigo = grupos.join(" ");
        let r = p.responder(Metodo::Recuperacion, &codigo, false);
        let s = ya_dentro(r.await.unwrap());
        s.sincronizar(true).await.unwrap();
        // Ya no hay segundo paso.
        entrar(&Datos::nueva().abrir(), &local(), &c).await;
    });
}

/// Una llave de seguridad de mentira.
struct Llave {
    secreta: SigningKey,
    id: Vec<u8>,
}

impl Llave {
    fn nueva() -> Self {
        let azar =
            |n: u8| Sha256::digest([uuid::Uuid::new_v4().as_bytes().as_slice(), &[n]].concat());
        Self {
            secreta: SigningKey::from_slice(&azar(0)).unwrap(),
            id: azar(1).to_vec(),
        }
    }

    /// Sitio, "hay alguien" y contador.
    fn estado(sitio: &str, marcas: u8, cuenta: u32) -> Vec<u8> {
        let mut d = Sha256::digest(sitio).to_vec();
        d.push(marcas);
        d.extend(cuenta.to_be_bytes());
        d
    }

    /// La parte publica, escrita a mano en CBOR como manda el estandar.
    fn registro(&self, sitio: &str) -> Vec<u8> {
        let mut d = Self::estado(sitio, 0x45, 0);
        d.extend([0; 16]);
        d.extend(u16::try_from(self.id.len()).unwrap().to_be_bytes());
        d.extend(&self.id);
        let punto = self.secreta.verifying_key().to_sec1_point(false);
        d.extend([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32]);
        d.extend(punto.x().unwrap());
        d.extend([0x22, 0x58, 32]);
        d.extend(punto.y().unwrap());
        let mut r = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        r.push(u8::try_from(d.len()).unwrap());
        r.extend(d);
        r
    }

    fn firmar(&self, p: &PeticionLlave, cuenta: u32) -> FirmaLlave {
        assert!(p.llaves.contains(&self.id));
        let autenticador = Self::estado(&p.sitio, 0x05, cuenta);
        let firmado = [&autenticador[..], &Sha256::digest(&p.datos)].concat();
        let firma: Signature = self.secreta.sign(&firmado);
        FirmaLlave {
            llave: self.id.clone(),
            autenticador,
            firma: firma.to_der().as_bytes().to_vec(),
        }
    }
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn segundo_paso_con_llave_de_seguridad() {
    en_motor(async {
        let servidor = Servidor::propio(CON_NOMBRE).unwrap();
        let c = registrar(false).await;
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let a = entrar(&uno.abrir(), &servidor, &c).await;
        let llave = Llave::nueva();
        let r = json!({ "masterPasswordHash": resumen_de(&a, &c).await });
        let r = directo(&a, "POST", "/two-factor/get-webauthn", r).await;
        let permiso = r["userVerificationToken"].clone();
        let r = json!({ "userVerificationToken": permiso });
        let r = directo(&a, "POST", "/two-factor/get-webauthn-challenge", r).await;
        let reto = r["options"]["challenge"].as_str().unwrap();
        let datos = json!({ "type": "webauthn.create", "challenge": reto, "origin": CON_NOMBRE,
            "crossOrigin": false });
        let r = json!({
            "id": 1, "name": "de mentira", "userVerificationToken": permiso,
            "deviceResponse": { "id": b(&llave.id), "rawId": b(&llave.id), "type": "public-key",
                "response": { "attestationObject": b(&llave.registro("localhost")),
                    "clientDataJson": b(datos.to_string().as_bytes()) } },
        });
        directo(&a, "POST", "/two-factor/webauthn", r).await;

        let n = dos.abrir();
        let r = n.entrar(&servidor, &c.correo, &c.clave).await.unwrap();
        let Paso::FaltaCodigo(mut p) = r else {
            panic!("debia pedir la llave")
        };
        assert_eq!(p.metodos(), [Metodo::Llave, Metodo::Recuperacion]);
        // La firma de otra llave no vale, y se puede volver a intentar con otro reto.
        let primera = p.pedir_llave().await.unwrap();
        let mut otra = Llave::nueva();
        otra.id = llave.id.clone();
        let firma = otra.firmar(&primera, 1);
        let mal = p.responder_llave(&primera, &firma, false);
        falla!(mal.await, Fallo::Rechazado(_));
        let segunda = p.pedir_llave().await.unwrap();
        assert_ne!(primera.datos, segunda.datos);
        let firma = llave.firmar(&segunda, 2);
        let r = p.responder_llave(&segunda, &firma, true);
        let s = ya_dentro(r.await.unwrap());
        s.sincronizar(true).await.unwrap();
        s.cerrar_sesion().await.unwrap();
        drop(s);
        // Recordado en este equipo.
        entrar(&n, &servidor, &c).await;
    });
}

async fn entrar_por_sso(n: &Nucleo, correo: &str) -> Resultado<Paso> {
    let servidor = Servidor::propio(CON_SSO).unwrap();
    let e = n.entrar_con_sso(&servidor, correo).await?;
    let direccion = e.direccion.clone();
    let vuelta = direccion.split("localhost%3A").nth(1).unwrap();
    let vuelta = format!("127.0.0.1:{}", &vuelta[..4]);
    let navegador = async {
        // Ni una conexion callada ni otra pagina interrumpen la espera.
        let _callada = tokio::net::TcpStream::connect(&vuelta).await.unwrap();
        let ajena = format!("http://{vuelta}/?code=x&state=otro");
        assert_eq!(reqwest::get(ajena).await.unwrap().status(), 404);
        alta::identificarse(&direccion, correo).await;
    };
    tokio::join!(e.esperar(), navegador).0
}

#[track_caller]
fn por_abrir(p: Paso) -> PorAbrir {
    let Paso::FaltaClave(p) = p else {
        panic!("debia pedir la contrasena")
    };
    *p
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn entrar_con_la_cuenta_de_la_empresa() {
    en_motor(async {
        let c = registrar_en(CON_SSO, false).await;
        let datos = Datos::nueva();
        let n = datos.abrir();
        let p = por_abrir(entrar_por_sso(&n, &c.correo).await.unwrap());
        // Aun no hay nada en el disco, y la contrasena se puede corregir.
        assert!(n.cuentas().unwrap().is_empty());
        falla!(p.abrir("no es esta").await, Fallo::ClaveIncorrecta);
        assert!(n.cuentas().unwrap().is_empty());
        let s = p.abrir(&c.clave).await.unwrap();
        s.sincronizar(true).await.unwrap();
        s.bloquear().await;
        s.desbloquear(&c.clave).await.unwrap();

        // Con segundo paso, despues de volver del navegador.
        let semilla = con_app(&s, &c).await;
        let otro = Datos::nueva();
        let otro = otro.abrir();
        let Paso::FaltaCodigo(mut p) = entrar_por_sso(&otro, &c.correo).await.unwrap() else {
            panic!("debia pedir un codigo")
        };
        let cuando = chrono::Utc::now() + chrono::Duration::seconds(30);
        let codigo = generate_totp(semilla, Some(cuando)).unwrap().code;
        let r = p.responder(Metodo::App, &codigo, false).await.unwrap();
        let s = por_abrir(r.unwrap()).abrir(&c.clave).await.unwrap();
        s.sincronizar(true).await.unwrap();

        // Alguien sin cuenta: la empresa lo conoce, pero no hay contrasena maestra.
        let nuevo = format!("nuevo-{}@example.test", uuid::Uuid::new_v4().simple());
        let vacio = Datos::nueva();
        let r = entrar_por_sso(&vacio.abrir(), &nuevo).await;
        falla!(r, Fallo::SinClaveMaestra);
    });
}
