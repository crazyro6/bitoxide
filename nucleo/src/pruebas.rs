//! Pruebas contra un servidor compatible en este equipo, siempre con cuentas inventadas:
//! `cargo test -- --ignored`.

use std::{
    future::Future,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bitwarden_api_api::models::SyncResponseModel;
use bitwarden_auth::{AuthClientExt, registration::UserMasterPasswordRegistrationRequest};
use bitwarden_core::key_management::MasterPasswordAuthenticationData;
use bitwarden_crypto::Kdf;
use bitwarden_vault::*;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};

use crate::{guardado::Credencial, *};

const LOCAL: &str = "http://127.0.0.1:8087";

fn aleatorio() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// Cada prueba tiene su carpeta y la borra al terminar.
struct Datos(PathBuf);

impl Datos {
    fn nueva() -> Self {
        Self(std::env::temp_dir().join(format!("nucleo-prueba-{}", aleatorio())))
    }

    fn abrir(&self) -> Nucleo {
        Nucleo::abrir(&self.0).unwrap()
    }

    fn archivos(&self) -> Vec<PathBuf> {
        let dentro = |c: PathBuf| std::fs::read_dir(c).unwrap().map(|a| a.unwrap().path());
        dentro(self.0.clone())
            .chain(dentro(self.0.join("cuentas")))
            .filter(|r| r.is_file())
            .collect()
    }
}

impl Drop for Datos {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Como lo hara la interfaz: cada tarea en los hilos del motor.
fn en_motor(f: impl Future<Output = ()> + Send + 'static) {
    let m = motor().unwrap();
    m.block_on(m.spawn(f)).unwrap();
}

struct CuentaInventada {
    correo: String,
    clave: String,
}

async fn registrar(cifrado_nuevo: bool) -> CuentaInventada {
    registrar_en(LOCAL, cifrado_nuevo).await
}

async fn registrar_en(raiz: &str, cifrado_nuevo: bool) -> CuentaInventada {
    let c = CuentaInventada {
        correo: format!("prueba-{}@example.test", aleatorio()),
        clave: format!("ñ€ {}", aleatorio()),
    };
    let sdk = bitwarden_core::Client::new(Some(bitwarden_core::ClientSettings {
        identity_url: format!("{raiz}/identity"),
        api_url: format!("{raiz}/api"),
        ..Default::default()
    }));
    let permiso = alta::permiso(raiz, &c.correo).await;
    if cifrado_nuevo {
        sdk.auth_new()
            .registration()
            .post_keys_for_user_password_registration(UserMasterPasswordRegistrationRequest {
                email: c.correo.clone(),
                salt: c.correo.clone(),
                master_password: c.clave.clone(),
                master_password_hint: None,
                email_verification_token: Some(permiso),
                sales_assisted_token: None,
                organization_user_id: None,
                org_invite_token: None,
                org_sponsored_free_family_plan_token: None,
                accept_emergency_access_invite_token: None,
                accept_emergency_access_id: None,
                provider_invite_token: None,
                provider_user_id: None,
                open_org_invite: None,
            })
            .await
            .unwrap();
        return c;
    }
    alta::registrar(raiz, &c.correo, &c.clave, &permiso).await;
    c
}

/// La sesion que da el ultimo codigo.
fn ya_dentro(p: Option<Paso>) -> Sesion {
    let Some(Paso::Dentro(s)) = p else {
        panic!("no ha entrado")
    };
    *s
}

async fn entrar(n: &Nucleo, s: &Servidor, c: &CuentaInventada) -> Sesion {
    match n.entrar(s, &c.correo, &c.clave).await.unwrap() {
        Paso::Dentro(s) => *s,
        Paso::FaltaCodigo(p) => panic!("no se esperaba un codigo: {:?}", p.metodos()),
        Paso::FaltaClave(_) => panic!("no se esperaba SSO"),
    }
}

fn local() -> Servidor {
    Servidor::propio(LOCAL).unwrap()
}

/// Peticion directa al servidor, para lo que el nucleo no hace.
async fn directo(s: &Sesion, metodo: &str, ruta: &str, cuerpo: Value) -> Value {
    let api = s.cuenta_de_prueba().ver().await.servidor.api.clone();
    let r = reqwest::Client::new()
        .request(metodo.parse().unwrap(), format!("{api}{ruta}"))
        .bearer_auth(s.fichas.dar(None).await.unwrap().as_str())
        .json(&cuerpo)
        .send()
        .await
        .unwrap();
    let estado = r.status();
    let texto = r.text().await.unwrap();
    assert!(estado.is_success(), "{ruta} {estado} {texto}");
    serde_json::from_str(&texto).unwrap_or(Value::Null)
}

fn resumen(c: &CuentaInventada, kdf: &Kdf) -> String {
    MasterPasswordAuthenticationData::derive(&c.clave, kdf, &c.correo)
        .unwrap()
        .master_password_authentication_hash
        .to_string()
}

async fn resumen_de(s: &Sesion, c: &CuentaInventada) -> String {
    let kdf = s.pm.0.auth().prelogin(c.correo.clone()).await.unwrap();
    resumen(c, &kdf)
}

fn nueva(nombre: &str, tipo: CipherViewType) -> CipherCreateRequest {
    CipherCreateRequest {
        organization_id: None,
        collection_ids: vec![],
        folder_id: None,
        name: nombre.into(),
        notes: Some("línea 1\nlínea 2 🔐".into()),
        favorite: false,
        reprompt: CipherRepromptType::None,
        r#type: tipo,
        fields: vec![],
        archived_date: None,
    }
}

fn login(clave: &str) -> CipherViewType {
    CipherViewType::Login(LoginView {
        username: Some("usuario.inventado".into()),
        password: Some(clave.into()),
        password_revision_date: None,
        uris: Some(vec![LoginUriView {
            uri: Some("https://example.test/entrar?a=1&b=ñ".into()),
            r#match: Some(UriMatchType::Host),
            uri_checksum: None,
        }]),
        totp: Some("JBSWY3DPEHPK3PXP".into()),
        autofill_on_page_load: Some(true),
        http_authentication_enabled: None,
        fido2_credentials: None,
    })
}

/// Intermediario que se puede cortar, para simular que no hay red.
struct Corte(Arc<AtomicBool>, String);

impl Corte {
    async fn nuevo() -> Self {
        let oido = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direccion = format!("http://{}", oido.local_addr().unwrap());
        let cortado = Arc::new(AtomicBool::new(false));
        let c = cortado.clone();
        tokio::spawn(async move {
            loop {
                let (mut a, _) = oido.accept().await.unwrap();
                let c = c.clone();
                tokio::spawn(async move {
                    if c.load(Ordering::Relaxed) {
                        return;
                    }
                    let mut b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                    let vigilar = async {
                        while !c.load(Ordering::Relaxed) {
                            tokio::time::sleep(Duration::from_millis(20)).await;
                        }
                    };
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut a, &mut b) => {}
                        () = vigilar => {}
                    }
                });
            }
        });
        Self(cortado, direccion)
    }

    async fn cortar(&self, si: bool) {
        self.0.store(si, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

macro_rules! falla {
    ($r:expr, $p:pat) => {
        match $r {
            Err($p) => {}
            Err(e) => panic!("otro error: {e:?}"),
            Ok(_) => panic!("debia fallar"),
        }
    };
}

async fn bloqueo_y_sin_conexion(cifrado_nuevo: bool) {
    let c = registrar(cifrado_nuevo).await;
    let carpeta = Datos::nueva();
    let red = Corte::nuevo().await;
    let servidor = Servidor::propio(&red.1).unwrap();
    let n = carpeta.abrir();
    falla!(Nucleo::abrir(&carpeta.0), Fallo::EnUso);

    let mala = n.entrar(&servidor, &c.correo, "incorrecta").await;
    falla!(mala, Fallo::Rechazado(_));
    assert!(n.cuentas().unwrap().is_empty());

    let s = entrar(&n, &servidor, &c).await;
    let usuario = s.usuario();
    falla!(n.reabrir(usuario).await, Fallo::EnUso);
    let (secreto, nombre) = (aleatorio(), aleatorio());
    let creada = s.crear(nueva(&nombre, login(&secreto))).await.unwrap();
    let id = creada.id.unwrap();
    assert_eq!(
        s.sincronizar(false).await.unwrap(),
        Sincronizacion::Actualizada
    );
    assert_eq!(
        s.sincronizar(false).await.unwrap(),
        Sincronizacion::SinCambios
    );

    s.comprobar_clave(&c.clave).await.unwrap();
    falla!(
        s.comprobar_clave("incorrecta").await,
        Fallo::ClaveIncorrecta
    );
    s.bloquear().await;
    assert!(s.bloqueada());
    falla!(s.entradas().await, Fallo::Bloqueada);
    falla!(s.entrada(id).await, Fallo::Bloqueada);
    falla!(s.carpetas().await, Fallo::Bloqueada);
    falla!(s.crear(nueva("x", login("y"))).await, Fallo::Bloqueada);
    falla!(s.editar(&creada, creada.clone()).await, Fallo::Bloqueada);
    falla!(s.desbloquear("incorrecta").await, Fallo::ClaveIncorrecta);
    falla!(s.desbloquear("").await, Fallo::ClaveIncorrecta);
    assert!(s.bloqueada());
    // Bloqueada tambien recibe cambios: solo se guardan cifrados.
    assert_eq!(
        s.sincronizar(true).await.unwrap(),
        Sincronizacion::Actualizada
    );
    s.desbloquear(&c.clave).await.unwrap();
    assert_eq!(s.entrada(id).await.unwrap().vista.name, nombre);

    // Se cierra el programa y se abre sin red.
    let ficha = s.fichas.dar(None).await.unwrap();
    drop(s);
    drop(n);
    red.cortar(true).await;
    for a in carpeta.archivos().iter().filter(|a| !a.ends_with("en-uso")) {
        let disco = std::fs::read(a).unwrap();
        for texto in [
            secreto.as_str(),
            nombre.as_str(),
            c.clave.as_str(),
            ficha.as_str(),
            "usuario.inventado",
        ] {
            let hay = disco.windows(texto.len()).any(|v| v == texto.as_bytes());
            assert!(!hay, "hay datos sin cifrar en {}", a.display());
        }
    }
    let n = carpeta.abrir();
    let guardada = n.cuentas().unwrap().remove(0).unwrap();
    assert_eq!(
        (guardada.usuario, guardada.correo),
        (usuario, c.correo.clone())
    );
    let s = n.reabrir(usuario).await.unwrap();
    assert!(s.bloqueada());
    falla!(s.desbloquear("incorrecta").await, Fallo::ClaveIncorrecta);
    s.desbloquear(&c.clave).await.unwrap();
    let e = s.entrada(id).await.unwrap().vista;
    assert_eq!(e.login.as_ref().unwrap().password.as_ref(), Some(&secreto));
    falla!(s.sincronizar(false).await, Fallo::SinConexion);
    falla!(s.crear(nueva("x", login("y"))).await, Fallo::SinConexion);
    falla!(s.editar(&e, e.clone()).await, Fallo::SinConexion);
    falla!(s.a_la_papelera(vec![id]).await, Fallo::SinConexion);
    assert_eq!(s.entradas().await.unwrap().entradas.len(), 1);

    // Vuelve la red sin tener que hacer nada.
    red.cortar(false).await;
    s.sincronizar(false).await.unwrap();
    s.cerrar_sesion().await.unwrap();
    drop(s);
    assert!(n.cuentas().unwrap().is_empty());
    let quedan = carpeta.archivos();
    assert_eq!(quedan.len(), 2, "{quedan:?}");
    falla!(n.reabrir(usuario).await, Fallo::NoExiste);
}

#[test]
#[ignore = "necesita el servidor local"]
fn bloqueo_y_sin_conexion_antiguo() {
    en_motor(bloqueo_y_sin_conexion(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn bloqueo_y_sin_conexion_nuevo() {
    en_motor(bloqueo_y_sin_conexion(true));
}

#[test]
#[ignore = "necesita el servidor local"]
fn la_sesion_se_renueva_sola() {
    en_motor(async {
        let c = registrar(true).await;
        let carpeta = Datos::nueva();
        let n = carpeta.abrir();
        let s = Arc::new(entrar(&n, &local(), &c).await);

        // Caducada segun el reloj, con varias peticiones a la vez.
        let archivo = s.cuenta_de_prueba();
        archivo.cambiar(|c| c.ficha.caduca = 0).await.unwrap();
        let tareas: Vec<_> = (0..5)
            .map(|_| {
                let s = s.clone();
                tokio::spawn(async move { s.sincronizar(true).await.unwrap() })
            })
            .collect();
        for t in tareas {
            t.await.unwrap();
        }
        assert!(archivo.ver().await.ficha.caduca > chrono::Utc::now().timestamp());

        // Anulada por el servidor antes de tiempo.
        archivo
            .cambiar(|c| c.ficha.acceso = "a.b.c".to_owned().into())
            .await
            .unwrap();
        s.sincronizar(true).await.unwrap();

        // La renovacion ya no vale.
        archivo
            .cambiar(|c| {
                c.ficha.caduca = 0;
                c.ficha.credencial = Credencial::Renovacion("inventada".to_owned().into());
            })
            .await
            .unwrap();
        falla!(s.sincronizar(true).await, Fallo::SesionCaducada);
        falla!(s.crear(nueva("x", login("y"))).await, Fallo::SesionCaducada);
        // Lo que habia se sigue pudiendo leer.
        s.entradas().await.unwrap();
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn entra_con_clave_api() {
    en_motor(async {
        let c = registrar(true).await;
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let a = entrar(&uno.abrir(), &local(), &c).await;
        let r = json!({ "masterPasswordHash": resumen_de(&a, &c).await });
        let api = directo(&a, "POST", "/accounts/api-key", r).await;
        let (id, secreto) = (
            format!("user.{}", a.usuario()),
            api["apiKey"].as_str().unwrap(),
        );
        let n = dos.abrir();
        let s = local();
        falla!(
            n.entrar_con_clave_api(&s, &id, "falsa", &c.clave).await,
            Fallo::Rechazado(_)
        );
        let mala = n.entrar_con_clave_api(&s, &id, secreto, "incorrecta").await;
        falla!(mala, Fallo::ClaveIncorrecta);
        assert!(n.cuentas().unwrap().is_empty());
        let b = n
            .entrar_con_clave_api(&s, &id, secreto, &c.clave)
            .await
            .unwrap();
        a.crear(nueva("desde A", login("x"))).await.unwrap();
        b.cuenta_de_prueba()
            .cambiar(|c| c.ficha.caduca = 0)
            .await
            .unwrap();
        b.sincronizar(false).await.unwrap();
        assert_eq!(
            b.entradas().await.unwrap().entradas[0].vista.name,
            "desde A"
        );
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn segundo_paso_con_app_y_recordar_equipo() {
    en_motor(async {
        let c = registrar(false).await;
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let a = entrar(&uno.abrir(), &local(), &c).await;
        let r = json!({ "masterPasswordHash": resumen_de(&a, &c).await });
        let d = directo(&a, "POST", "/two-factor/get-authenticator", r).await;
        let semilla = d["authenticator"]["key"].as_str().unwrap().to_owned();
        let codigo = |mas: i64| {
            let cuando = chrono::Utc::now() + chrono::Duration::seconds(mas);
            generate_totp(semilla.clone(), Some(cuando)).unwrap().code
        };
        let r = json!({ "key": semilla, "token": codigo(0), "userVerificationToken": d["userVerificationToken"] });
        directo(&a, "POST", "/two-factor/authenticator", r).await;

        let n = dos.abrir();
        let Paso::FaltaCodigo(mut p) = n.entrar(&local(), &c.correo, &c.clave).await.unwrap()
        else {
            panic!("debia pedir un codigo")
        };
        assert_eq!(p.metodos(), [Metodo::App, Metodo::Recuperacion]);
        falla!(
            p.responder(Metodo::App, "000000", false).await,
            Fallo::Rechazado(_)
        );
        assert!(n.cuentas().unwrap().is_empty());
        // El servidor no acepta dos veces el mismo codigo: se usa el del tramo siguiente.
        let bueno = codigo(30);
        let con_espacio = format!(" {} {} ", &bueno[..3], &bueno[3..]);
        let s = ya_dentro(p.responder(Metodo::App, &con_espacio, true).await.unwrap());
        s.cerrar_sesion().await.unwrap();
        drop(s);
        // Recordado: ya no lo pide en este equipo, y en otro si.
        let s = entrar(&n, &local(), &c).await;
        drop(s);
        let otro = Datos::nueva();
        let r = otro
            .abrir()
            .entrar(&local(), &c.correo, &c.clave)
            .await
            .unwrap();
        assert!(matches!(r, Paso::FaltaCodigo(_)));
        // Un permiso que ya no vale se olvida y se vuelve a pedir el codigo.
        n.0.equipo
            .cambiar(|e| {
                e.recordados
                    .values_mut()
                    .for_each(|v| *v = "x".to_owned().into())
            })
            .await
            .unwrap();
        let r = n.entrar(&local(), &c.correo, &c.clave).await.unwrap();
        assert!(matches!(r, Paso::FaltaCodigo(_)));
        assert!(n.0.equipo.ver().await.recordados.is_empty());
    });
}

/// El codigo de seis cifras del ultimo correo.
async fn codigo_del_correo() -> String {
    let mut antes = String::new();
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let texto = reqwest::get("http://127.0.0.1:2526")
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        let codigo = texto
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|p| p.len() == 6 && p.bytes().all(|b| b.is_ascii_digit()));
        // Dos lecturas iguales: ya no esta llegando nada.
        match codigo {
            Some(c) if c == antes => return antes,
            Some(c) => antes = c.to_owned(),
            None => {}
        }
    }
    panic!("no llega el correo")
}

#[test]
#[ignore = "necesita el servidor local con correo"]
fn segundo_paso_por_correo() {
    en_motor(async {
        let raiz = "http://127.0.0.1:8088";
        let servidor = Servidor::propio(raiz).unwrap();
        let c = registrar_en(raiz, true).await;
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let a = entrar(&uno.abrir(), &servidor, &c).await;
        let r = json!({ "masterPasswordHash": resumen_de(&a, &c).await });
        let d = directo(&a, "POST", "/two-factor/get-email", r).await;
        let mut r =
            json!({ "email": c.correo, "userVerificationToken": d["userVerificationToken"] });
        directo(&a, "POST", "/two-factor/send-email", r.clone()).await;
        r["token"] = codigo_del_correo().await.into();
        directo(&a, "PUT", "/two-factor/email", r).await;

        let n = dos.abrir();
        let Paso::FaltaCodigo(mut p) = n.entrar(&servidor, &c.correo, &c.clave).await.unwrap()
        else {
            panic!("debia pedir un codigo")
        };
        assert_eq!(p.metodos(), [Metodo::Correo, Metodo::Recuperacion]);
        tokio::time::sleep(Duration::from_secs(1)).await;
        p.enviar_correo().await.unwrap();
        falla!(
            p.responder(Metodo::Correo, "000000", false).await,
            Fallo::Rechazado(_)
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
        let codigo = codigo_del_correo().await;
        let s = ya_dentro(p.responder(Metodo::Correo, &codigo, false).await.unwrap());
        s.sincronizar(true).await.unwrap();
    });
}

/// El servidor local no hace esta comprobacion, asi que un intermediario la imita con las
/// respuestas del oficial.
#[test]
#[ignore = "necesita el servidor local"]
fn codigo_de_dispositivo_nuevo() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    en_motor(async {
        let c = registrar(false).await;
        let oido = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let servidor = Servidor::propio(&format!("http://{}", oido.local_addr().unwrap())).unwrap();
        tokio::spawn(async move {
            loop {
                let (mut a, _) = oido.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut leido = Vec::new();
                    // Una peticion por conexion: basta para el login.
                    while a.read_buf(&mut leido).await.unwrap() > 0 {
                        let texto = String::from_utf8_lossy(&leido).to_lowercase();
                        let Some((cabeza, cuerpo)) = texto.split_once("\r\n\r\n") else {
                            continue;
                        };
                        let largo = cabeza
                            .split("content-length: ")
                            .nth(1)
                            .map_or(0, |l| l.split("\r\n").next().unwrap().parse().unwrap());
                        if cuerpo.len() >= largo {
                            break;
                        }
                    }
                    let texto = String::from_utf8_lossy(&leido);
                    let falta = |motivo: &str| {
                        let r = json!({"error": "device_error", "error_description": "x",
                            "ErrorModel": {"Message": motivo, "Object": "error"}});
                        let r = r.to_string();
                        format!(
                            "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{r}",
                            r.len()
                        )
                    };
                    if texto.contains("/connect/token") && !texto.contains("newDeviceOtp=123456") {
                        let motivo = if texto.contains("newDeviceOtp=") {
                            "invalid new device otp"
                        } else {
                            "new device verification required"
                        };
                        a.write_all(falta(motivo).as_bytes()).await.unwrap();
                        return;
                    }
                    let mut b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                    // Que no se reutilice la conexion, o no veriamos la siguiente peticion.
                    let texto = texto.replacen("\r\n", "\r\nconnection: close\r\n", 1);
                    b.write_all(texto.as_bytes()).await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
                });
            }
        });
        let datos = Datos::nueva();
        let n = datos.abrir();
        let Paso::FaltaCodigo(mut p) = n.entrar(&servidor, &c.correo, &c.clave).await.unwrap()
        else {
            panic!("debia pedir un codigo")
        };
        assert_eq!(p.metodos(), [Metodo::DispositivoNuevo]);
        let mal = p.responder(Metodo::DispositivoNuevo, "000000", false).await;
        falla!(mal, Fallo::Rechazado(_));
        let bien = p
            .responder(Metodo::DispositivoNuevo, "123456", false)
            .await
            .unwrap();
        assert!(!ya_dentro(bien).bloqueada());
    });
}

async fn otro_dispositivo(cifrado_nuevo: bool) {
    let c = registrar(cifrado_nuevo).await;
    let (uno, dos) = (Datos::nueva(), Datos::nueva());
    let a = entrar(&uno.abrir(), &local(), &c).await;
    a.crear(nueva("secreta", login("x"))).await.unwrap();
    let n = dos.abrir();
    falla!(
        n.pedir_a_otro_dispositivo(&local(), &c.correo).await,
        Fallo::Rechazado(_)
    );
    entrar(&n, &local(), &c)
        .await
        .cerrar_sesion()
        .await
        .unwrap();

    let p = n
        .pedir_a_otro_dispositivo(&local(), &c.correo)
        .await
        .unwrap();
    assert!(p.comprobar().await.unwrap().is_none());
    let s = a.solicitudes().await.unwrap();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].huella, p.huella);
    assert_eq!(p.huella.split('-').count(), 5);
    a.contestar(&s[0], false).await.unwrap();
    // Este servidor borra la peticion rechazada; el oficial contesta que no.
    falla!(p.comprobar().await, Fallo::Rechazado(_) | Fallo::NoExiste);

    let p = n
        .pedir_a_otro_dispositivo(&local(), &c.correo)
        .await
        .unwrap();
    let s = a.solicitudes().await.unwrap();
    a.contestar(&s[0], true).await.unwrap();
    let Some(Paso::Dentro(b)) = p.comprobar().await.unwrap() else {
        panic!("debia entrar")
    };
    b.sincronizar(false).await.unwrap();
    assert_eq!(
        b.entradas().await.unwrap().entradas[0].vista.name,
        "secreta"
    );
    // Despues se desbloquea con la contrasena, como siempre.
    b.bloquear().await;
    falla!(b.desbloquear("incorrecta").await, Fallo::ClaveIncorrecta);
    b.desbloquear(&c.clave).await.unwrap();
}

#[test]
#[ignore = "necesita el servidor local"]
fn entra_con_permiso_de_otro_dispositivo() {
    en_motor(async {
        otro_dispositivo(false).await;
        otro_dispositivo(true).await;
    });
}

async fn esperar(e: &mut Escucha) -> Aviso {
    tokio::time::timeout(Duration::from_secs(10), e.siguiente())
        .await
        .expect("no llega el aviso")
        .unwrap()
}

#[test]
#[ignore = "necesita el servidor local"]
fn los_avisos_llegan_al_momento() {
    en_motor(async {
        let c = registrar(true).await;
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let red = Corte::nuevo().await;
        let a = entrar(&uno.abrir(), &local(), &c).await;
        let n = dos.abrir();
        let b = entrar(&n, &Servidor::propio(&red.1).unwrap(), &c).await;
        let (mut ea, mut eb) = (a.escuchar().await, b.escuchar().await);
        assert_eq!(esperar(&mut ea).await, Aviso::Conectado);
        assert_eq!(esperar(&mut eb).await, Aviso::Conectado);
        b.sincronizar(true).await.unwrap();

        let antes = std::time::Instant::now();
        let e = a.crear(nueva("nueva", login("x"))).await.unwrap();
        assert_eq!(esperar(&mut eb).await, Aviso::Cambios);
        b.sincronizar(true).await.unwrap();
        assert_eq!(b.entradas().await.unwrap().entradas.len(), 1);
        println!("de guardar en A a verlo en B: {:?}", antes.elapsed());

        // Lo que hace uno mismo no le vuelve como aviso.
        let propio = tokio::time::timeout(Duration::from_millis(500), ea.siguiente()).await;
        assert!(propio.is_err(), "{propio:?}");

        // Si se corta, vuelve solo.
        red.cortar(true).await;
        assert_eq!(esperar(&mut eb).await, Aviso::Desconectado);
        red.cortar(false).await;
        assert_eq!(esperar(&mut eb).await, Aviso::Conectado);
        a.a_la_papelera(vec![e.id.unwrap()]).await.unwrap();
        assert_eq!(esperar(&mut eb).await, Aviso::Cambios);
        // Este servidor no dice quien ha hecho una operacion sobre varias entradas.
        assert_eq!(esperar(&mut ea).await, Aviso::Cambios);

        let _p = n
            .pedir_a_otro_dispositivo(&local(), &c.correo)
            .await
            .unwrap();
        assert_eq!(esperar(&mut ea).await, Aviso::PideEntrar);

        // Cerrar todas las sesiones desde otro sitio.
        while tokio::time::timeout(Duration::from_millis(500), eb.siguiente())
            .await
            .is_ok()
        {}
        let r = json!({ "masterPasswordHash": resumen_de(&a, &c).await });
        directo(&a, "POST", "/accounts/security-stamp", r).await;
        assert_eq!(esperar(&mut eb).await, Aviso::CerrarSesion);
        falla!(b.sincronizar(true).await, Fallo::SesionCaducada);
    });
}

fn fecha(t: &str) -> Option<chrono::NaiveDate> {
    Some(t.parse().unwrap())
}

fn todos_los_tipos() -> Vec<(&'static str, CipherViewType)> {
    let t = |t: &str| Some(format!("{t} ñ€🔐"));
    // Clave de prueba generada para esto, no abre nada.
    let ssh = bitwarden_ssh();
    vec![
        ("login", login("clave ñ€🔐\"\\")),
        (
            "nota",
            CipherViewType::SecureNote(SecureNoteView {
                r#type: SecureNoteType::Generic,
            }),
        ),
        (
            "tarjeta",
            CipherViewType::Card(CardView {
                cardholder_name: t("Titular"),
                exp_month: Some("9".into()),
                exp_year: Some("2031".into()),
                code: Some("000".into()),
                brand: Some("Visa".into()),
                number: Some("4000000000000000".into()),
            }),
        ),
        (
            "identidad",
            CipherViewType::Identity(IdentityView {
                title: Some("Mx".into()),
                first_name: t("Nombre"),
                middle_name: t("Segundo"),
                last_name: t("Apellido"),
                address1: t("Calle"),
                address2: t("Piso"),
                address3: t("Puerta"),
                city: t("Ciudad"),
                state: t("Provincia"),
                postal_code: Some("00000".into()),
                country: Some("ES".into()),
                company: t("Empresa"),
                email: Some("identidad@example.test".into()),
                phone: Some("000".into()),
                ssn: Some("000".into()),
                username: t("usuario"),
                passport_number: Some("X0".into()),
                license_number: Some("L0".into()),
            }),
        ),
        ("ssh", CipherViewType::SshKey(ssh)),
        (
            "banco",
            CipherViewType::BankAccount(BankAccountView {
                bank_name: t("Banco"),
                name_on_account: t("Titular"),
                account_type: Some("checking".into()),
                account_number: Some("0001".into()),
                routing_number: Some("0002".into()),
                branch_number: Some("0003".into()),
                pin: Some("0000".into()),
                swift_code: Some("XXXXXXXX".into()),
                iban: Some("ES00".into()),
                bank_contact_phone: Some("000".into()),
            }),
        ),
        (
            "carnet",
            CipherViewType::DriversLicense(DriversLicenseView {
                first_name: t("Nombre"),
                middle_name: t("Segundo"),
                last_name: t("Apellido"),
                date_of_birth: fecha("1990-02-28"),
                license_number: Some("L0".into()),
                issuing_country: Some("ES".into()),
                issuing_state: t("Provincia"),
                issue_date: fecha("2020-01-01"),
                expiration_date: fecha("2030-12-31"),
                issuing_authority: t("Autoridad"),
                license_class: Some("B".into()),
            }),
        ),
        (
            "pasaporte",
            CipherViewType::Passport(PassportView {
                surname: t("Apellido"),
                given_name: t("Nombre"),
                date_of_birth: fecha("1990-02-28"),
                sex: Some("X".into()),
                birth_place: t("Ciudad"),
                nationality: Some("ES".into()),
                issuing_country: Some("ES".into()),
                passport_number: Some("X0".into()),
                passport_type: Some("P".into()),
                national_identification_number: Some("000".into()),
                issuing_authority: t("Autoridad"),
                issue_date: fecha("2020-01-01"),
                expiration_date: fecha("2030-12-31"),
            }),
        ),
    ]
}

fn bitwarden_ssh() -> SshKeyView {
    SshKeyView {
        private_key: "clave privada inventada\nsegunda línea\n".into(),
        public_key: "ssh-ed25519 AAAA inventada".into(),
        fingerprint: "SHA256:inventada".into(),
    }
}

/// Lo que ve una persona, sin las fechas ni la clave propia de la entrada.
fn contenido(v: &CipherView) -> Value {
    let mut v = serde_json::to_value(v).unwrap();
    for quitar in [
        "revisionDate",
        "creationDate",
        "key",
        "localData",
        "permissions",
        "deletedDate",
    ] {
        v.as_object_mut().unwrap().remove(quitar);
    }
    // Segun el cifrado, lo vacio llega como lista vacia, como nulo o no llega.
    v.as_object_mut()
        .unwrap()
        .retain(|_, v| !v.is_null() && *v != json!([]));
    v
}

fn iguales(a: &CipherView, b: &CipherView, nombre: &str) {
    let (a, b) = (contenido(a), contenido(b));
    for campo in a
        .as_object()
        .unwrap()
        .keys()
        .chain(b.as_object().unwrap().keys())
    {
        assert_eq!(a[campo], b[campo], "{nombre}: {campo}");
    }
}

async fn todo_va_y_vuelve(cifrado_nuevo: bool) {
    let c = registrar(cifrado_nuevo).await;
    let (uno, dos) = (Datos::nueva(), Datos::nueva());
    let a = entrar(&uno.abrir(), &local(), &c).await;
    let b = entrar(&dos.abrir(), &local(), &c).await;
    let carpeta = a.crear_carpeta("Bancos ñ€🔐/Dentro").await.unwrap();
    for (nombre, tipo) in todos_los_tipos() {
        let mut p = nueva(&format!("{nombre} ñ€🔐"), tipo);
        p.folder_id = carpeta.id;
        p.favorite = true;
        p.reprompt = CipherRepromptType::Password;
        p.fields = [FieldType::Text, FieldType::Hidden, FieldType::Boolean]
            .into_iter()
            .map(|t| FieldView {
                name: Some(format!("campo {t:?}")),
                value: Some(
                    if t == FieldType::Boolean {
                        "true"
                    } else {
                        "valor ñ€🔐"
                    }
                    .into(),
                ),
                r#type: t,
                linked_id: None,
            })
            .collect();
        let creada = match a.crear(p).await {
            Ok(v) => v,
            Err(e) => {
                println!("{nombre}: este servidor no lo admite ({e})");
                continue;
            }
        };
        let id = creada.id.unwrap();
        b.sincronizar(true).await.unwrap();
        let leida = b.entrada(id).await.unwrap();
        assert_eq!(leida.solo_lectura, None, "{nombre}");
        iguales(&leida.vista, &creada, nombre);
        assert_eq!(leida.vista.folder_id, carpeta.id);

        // B la cambia y A lee lo mismo.
        let mut cambio = leida.vista.clone();
        cambio.name = format!("{nombre} cambiada");
        cambio.notes = None;
        cambio.favorite = false;
        cambio.fields.as_mut().unwrap().remove(0);
        cambio.folder_id = None;
        b.editar(&leida.vista, cambio.clone()).await.unwrap();
        a.sincronizar(true).await.unwrap();
        let vuelta = a.entrada(id).await.unwrap().vista;
        iguales(&vuelta, &cambio, nombre);
        println!("{nombre}: bien");
    }

    // Historial de contrasenas.
    let lista = a.entradas().await.unwrap();
    assert_eq!(lista.no_entendidas, 0);
    let v = lista
        .entradas
        .into_iter()
        .find(|e| e.vista.login.is_some())
        .unwrap()
        .vista;
    let anterior = v.login.as_ref().unwrap().password.clone().unwrap();
    let mut cambio = v.clone();
    cambio.login.as_mut().unwrap().password = Some("otra".into());
    let guardada = a.editar(&v, cambio).await.unwrap();
    assert_eq!(guardada.password_history.unwrap()[0].password, anterior);

    // Carpetas.
    let id = v.id.unwrap();
    let otra = a.crear_carpeta("Otra").await.unwrap();
    a.mover(vec![id], otra.id).await.unwrap();
    b.sincronizar(true).await.unwrap();
    assert_eq!(b.entrada(id).await.unwrap().vista.folder_id, otra.id);
    b.renombrar_carpeta(&otra, "Con otro nombre").await.unwrap();
    a.sincronizar(true).await.unwrap();
    let nombres: Vec<_> = a
        .carpetas()
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.vista.name)
        .collect();
    assert!(
        nombres.contains(&"Con otro nombre".to_owned()),
        "{nombres:?}"
    );
    a.borrar_carpeta(otra.id.unwrap()).await.unwrap();
    b.sincronizar(true).await.unwrap();
    assert_eq!(b.carpetas().await.unwrap().len(), 1);
    assert_eq!(b.entrada(id).await.unwrap().vista.folder_id, None);

    // Papelera. Despues de cada paso se tiene que poder seguir editando.
    assert!(a.borrar_para_siempre(vec![id]).await.is_err());
    a.a_la_papelera(vec![id]).await.unwrap();
    b.sincronizar(true).await.unwrap();
    assert!(b.entrada(id).await.unwrap().vista.deleted_date.is_some());
    b.restaurar(vec![id]).await.unwrap();
    let v = b.entrada(id).await.unwrap().vista;
    assert!(v.deleted_date.is_none());
    let mut cambio = v.clone();
    cambio.name = "despues de restaurar".into();
    b.editar(&v, cambio).await.unwrap();
    b.a_la_papelera(vec![id]).await.unwrap();
    b.borrar_para_siempre(vec![id]).await.unwrap();
    a.sincronizar(true).await.unwrap();
    falla!(a.entrada(id).await, Fallo::NoExiste);
    falla!(a.editar(&v, v.clone()).await, Fallo::NoExiste);
}

#[test]
#[ignore = "necesita el servidor local"]
fn todo_va_y_vuelve_antiguo() {
    en_motor(todo_va_y_vuelve(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn todo_va_y_vuelve_nuevo() {
    en_motor(todo_va_y_vuelve(true));
}

#[test]
#[ignore = "necesita el servidor local"]
fn no_se_pisa_un_cambio_de_otro_dispositivo() {
    en_motor(async {
        let c = registrar(true).await;
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let a = entrar(&uno.abrir(), &local(), &c).await;
        let b = entrar(&dos.abrir(), &local(), &c).await;
        let v = a.crear(nueva("original", login("x"))).await.unwrap();
        let id = v.id.unwrap();
        b.sincronizar(true).await.unwrap();
        let en_b = b.entrada(id).await.unwrap().vista;
        let mut cambio = en_b.clone();
        cambio.name = "de B".into();
        // Enseguida: el servidor da un segundo de margen, nosotros ninguno.
        b.editar(&en_b, cambio).await.unwrap();
        let mut viejo = v.clone();
        viejo.name = "de A".into();
        falla!(a.editar(&v, viejo.clone()).await, Fallo::Conflicto);
        // Ni sincronizando despues de abrir la pantalla de edicion.
        a.sincronizar(true).await.unwrap();
        falla!(a.editar(&v, viejo).await, Fallo::Conflicto);
        // A ya tiene la version de B y puede partir de ella.
        let v = a.entrada(id).await.unwrap().vista;
        assert_eq!(v.name, "de B");
        let mut cambio = v.clone();
        cambio.name = "de A sobre B".into();
        a.editar(&v, cambio).await.unwrap();

        let f = a.crear_carpeta("una").await.unwrap();
        b.sincronizar(true).await.unwrap();
        b.renombrar_carpeta(&f, "de B").await.unwrap();
        falla!(a.renombrar_carpeta(&f, "de A").await, Fallo::Conflicto);
        a.renombrar_carpeta(&a.carpetas().await.unwrap()[0].vista, "de A")
            .await
            .unwrap();
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn lo_danado_o_desconocido_no_se_modifica() {
    en_motor(async {
        let c = registrar(false).await;
        let uno = Datos::nueva();
        let a = entrar(&uno.abrir(), &local(), &c).await;
        let sana = a
            .crear(nueva("sana", login("x")))
            .await
            .unwrap()
            .id
            .unwrap();
        let rota = a
            .crear(nueva("rota", login("importante")))
            .await
            .unwrap()
            .id
            .unwrap();
        // Un campo cifrado con otra clave: se cambia el usuario por el de otra cuenta.
        let otra = registrar(false).await;
        let dos = Datos::nueva();
        let o = entrar(&dos.abrir(), &local(), &otra).await;
        let ajena = o
            .crear(nueva("ajena", login("x")))
            .await
            .unwrap()
            .id
            .unwrap();
        let ajena = directo(&o, "GET", &format!("/ciphers/{ajena}"), Value::Null).await;
        let ruta = format!("/ciphers/{rota}");
        let mut cruda = directo(&a, "GET", &ruta, Value::Null).await;
        cruda["login"]["username"] = ajena["login"]["username"].clone();
        directo(&a, "PUT", &ruta, cruda).await;

        a.sincronizar(true).await.unwrap();
        let lista = a.entradas().await.unwrap();
        assert_eq!(lista.entradas.len(), 2);
        let e = a.entrada(rota).await.unwrap();
        // Se ve lo que se puede leer.
        assert_eq!(e.vista.name, "rota");
        assert!(e.solo_lectura.is_some());
        falla!(
            a.editar(&e.vista, e.vista.clone()).await,
            Fallo::SoloLectura(_)
        );
        let intacta = directo(&a, "GET", &ruta, Value::Null).await;
        assert_eq!(intacta["login"]["username"], ajena["login"]["username"]);
        assert_eq!(a.entrada(sana).await.unwrap().solo_lectura, None);

        // Una entrada de un tipo que aun no existe no esconde las demas, y se avisa.
        let mut r = directo(&a, "GET", "/sync?excludeDomains=true", Value::Null).await;
        r["ciphers"][0]["type"] = 99.into();
        let r: SyncResponseModel = serde_json::from_value(r).unwrap();
        a.guardar_boveda(r, 1).await.unwrap();
        let lista = a.entradas().await.unwrap();
        assert_eq!((lista.entradas.len(), lista.no_entendidas), (1, 1));
        // Y una respuesta sin entradas no vacia la copia.
        let vacia: SyncResponseModel = serde_json::from_value(json!({"folders": []})).unwrap();
        assert!(a.guardar_boveda(vacia, 1).await.is_err());
        assert_eq!(a.entradas().await.unwrap().entradas.len(), 1);
    });
}

/// Tiempos con 1.000 entradas. Los de verdad salen con `--release` y HTTPS; sin optimizar solo
/// sirven para comparar.
#[test]
#[ignore = "necesita el servidor local"]
fn tiempos_con_mil_entradas() {
    en_motor(async {
        let c = registrar(true).await;
        let datos = Datos::nueva();
        let n = datos.abrir();
        let mide = |que: &str, t: std::time::Instant| println!("{que}: {:?}", t.elapsed());
        let t = std::time::Instant::now();
        let s = entrar(&n, &local(), &c).await;
        mide("entrar", t);
        s.crear(nueva("una", login("x"))).await.unwrap();
        s.sincronizar(true).await.unwrap();
        let una = s
            .almacen::<Cipher>()
            .unwrap()
            .list()
            .await
            .unwrap()
            .remove(0);
        let mil = (0..1000)
            .map(|_| {
                let mut e = una.clone();
                let id = CipherId::new(uuid::Uuid::new_v4());
                e.id = Some(id);
                (id, e)
            })
            .collect();
        let t = std::time::Instant::now();
        s.almacen::<Cipher>()
            .unwrap()
            .replace_all(mil)
            .await
            .unwrap();
        mide("guardar 1.000", t);
        let t = std::time::Instant::now();
        s.bloquear().await;
        mide("bloquear", t);
        let t = std::time::Instant::now();
        s.desbloquear(&c.clave).await.unwrap();
        mide("desbloquear", t);
        let t = std::time::Instant::now();
        assert_eq!(s.entradas().await.unwrap().entradas.len(), 1000);
        mide("leer y descifrar 1.000", t);
        let t = std::time::Instant::now();
        s.sincronizar(false).await.unwrap();
        mide("preguntar si hay cambios", t);
    });
}

/// Carpeta que se comparte con quien maneja la app oficial. Ver `pruebas/LEEME.md`.
fn mesa() -> PathBuf {
    std::env::var_os("NUCLEO_OFICIAL")
        .expect("falta NUCLEO_OFICIAL")
        .into()
}

fn leer_json(nombre: &str) -> Value {
    serde_json::from_slice(&std::fs::read(mesa().join(nombre)).unwrap()).unwrap()
}

fn escribir_json(nombre: &str, v: &Value) {
    std::fs::write(mesa().join(nombre), serde_json::to_vec_pretty(v).unwrap()).unwrap();
}

/// Deja una entrada nuestra con la forma en la que exporta la app oficial.
fn como_la_oficial(v: &CipherView) -> Value {
    let mut v = contenido(v);
    let o = v.as_object_mut().unwrap();
    for solo_nuestro in [
        "id",
        "edit",
        "viewPassword",
        "organizationUseTotp",
        "partial",
        "folderId",
        "collectionIds",
        "archivedDate",
    ] {
        o.remove(solo_nuestro);
    }
    if let Some(l) = o.get_mut("login").and_then(Value::as_object_mut) {
        // La exportacion oficial no los trae.
        l.remove("passwordRevisionDate");
        l.remove("autofillOnPageLoad");
    }
    for h in o
        .get_mut("passwordHistory")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        // Ella guarda milesimas.
        let fecha: chrono::DateTime<chrono::Utc> =
            h["lastUsedDate"].as_str().unwrap().parse().unwrap();
        h["lastUsedDate"] = fecha
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            .into();
    }
    for u in o
        .get_mut("login")
        .and_then(|l| l["uris"].as_array_mut())
        .into_iter()
        .flatten()
    {
        u.as_object_mut().unwrap().remove("uriChecksum");
    }
    if let Some(s) = o.get_mut("sshKey").and_then(Value::as_object_mut) {
        let huella = s.remove("fingerprint").unwrap();
        s.insert("keyFingerprint".into(), huella);
    }
    sin_vacios(&mut v);
    v
}

fn sin_vacios(v: &mut Value) {
    match v {
        Value::Object(o) => {
            o.values_mut().for_each(sin_vacios);
            o.retain(|_, v| !v.is_null() && *v != json!([]) && *v != json!({}));
        }
        Value::Array(a) => a.iter_mut().for_each(sin_vacios),
        _ => {}
    }
}

/// Compara, por nombre, un archivo de la app oficial con lo que vemos nosotros.
async fn comparar_con(archivo: &str, cuantas: usize) {
    let c = leer_json("cuenta.json");
    let c = CuentaInventada {
        correo: c["correo"].as_str().unwrap().into(),
        clave: c["clave"].as_str().unwrap().into(),
    };
    let datos = Datos::nueva();
    let s = entrar(&datos.abrir(), &local(), &c).await;
    s.sincronizar(true).await.unwrap();
    let lista = s.entradas().await.unwrap();
    assert_eq!(lista.no_entendidas, 0);
    let carpetas = s.carpetas().await.unwrap();
    let suyo = leer_json(archivo);
    let items = suyo["items"].as_array().unwrap();
    assert_eq!(items.len(), cuantas);
    for item in items {
        let nombre = item["name"].as_str().unwrap();
        let e = lista
            .entradas
            .iter()
            .find(|e| e.vista.name == nombre)
            .unwrap_or_else(|| panic!("falta {nombre}"));
        assert_eq!(e.solo_lectura, None, "{nombre}");
        let carpeta = |id: &Value| {
            suyo["folders"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["id"] == *id)
                .map(|f| &f["name"])
        };
        let nuestra = carpetas
            .iter()
            .find(|c| c.vista.id.is_some() && c.vista.id == e.vista.folder_id)
            .map(|c| json!(c.vista.name));
        assert_eq!(
            carpeta(&item["folderId"]),
            nuestra.as_ref(),
            "{nombre}: carpeta"
        );
        let mut oficial = item.clone();
        for quitar in [
            "id",
            "folderId",
            "organizationId",
            "collectionIds",
            "revisionDate",
            "creationDate",
            "deletedDate",
            "archivedDate",
            "key",
        ] {
            oficial.as_object_mut().unwrap().remove(quitar);
        }
        sin_vacios(&mut oficial);
        assert_eq!(como_la_oficial(&e.vista), oficial, "{nombre}");
        println!("{nombre}: igual");
    }
}

#[test]
#[ignore = "paso 1 de la prueba con la app oficial"]
fn oficial_1_preparar() {
    en_motor(async {
        let c = registrar(std::env::var_os("NUCLEO_ANTIGUO").is_none()).await;
        escribir_json(
            "cuenta.json",
            &json!({ "correo": c.correo, "clave": c.clave }),
        );
        let datos = Datos::nueva();
        let s = entrar(&datos.abrir(), &local(), &c).await;
        let carpeta = s.crear_carpeta("Nuestra ñ€🔐").await.unwrap();
        for (nombre, tipo) in todos_los_tipos() {
            let mut p = nueva(&format!("nuestra {nombre} ñ€🔐"), tipo);
            p.folder_id = carpeta.id;
            p.favorite = nombre != "nota";
            p.fields = vec![FieldView {
                name: Some("campo ñ".into()),
                value: Some("valor ñ€🔐".into()),
                r#type: FieldType::Hidden,
                linked_id: None,
            }];
            let v = s.crear(p).await.unwrap();
            // Tambien lo que resulta de editar.
            let mut cambio = v.clone();
            cambio.notes = Some("editada ñ€🔐".into());
            if let Some(l) = cambio.login.as_mut() {
                l.password = Some("segunda ñ€🔐".into());
            }
            s.editar(&v, cambio).await.unwrap();
        }
        let borrada = s.crear(nueva("en la papelera", login("x"))).await.unwrap();
        s.a_la_papelera(vec![borrada.id.unwrap()]).await.unwrap();
    });
}

#[test]
#[ignore = "paso 2 de la prueba con la app oficial"]
fn oficial_2_lee_lo_nuestro() {
    en_motor(async {
        comparar_con("exportado.json", 8).await;
        // Para el paso siguiente: los mismos tipos, con otros datos, y que los escriba ella.
        let mut v = leer_json("exportado.json");
        for i in v["items"].as_array_mut().unwrap() {
            i["name"] = i["name"]
                .as_str()
                .unwrap()
                .replace("nuestra", "suya")
                .into();
            i["notes"] = "escrita por la oficial ñ€🔐".into();
            i["favorite"] = false.into();
        }
        v["folders"][0]["name"] = "Suya ñ€🔐".into();
        // Otra carpeta, no la misma con otro nombre.
        let id = v["folders"][0]["id"].as_str().unwrap().to_owned();
        let otra = uuid::Uuid::new_v4().to_string();
        let v = serde_json::from_str(&v.to_string().replace(&id, &otra)).unwrap();
        escribir_json("importar.json", &v);
    });
}

#[test]
#[ignore = "paso 3 de la prueba con la app oficial"]
fn oficial_3_leemos_lo_suyo() {
    en_motor(async {
        comparar_con("importar.json", 8).await;
    });
}

#[test]
#[ignore = "paso 4 de la prueba con la app oficial"]
fn oficial_4_vemos_lo_que_hace() {
    en_motor(async {
        let c = leer_json("cuenta.json");
        let c = CuentaInventada {
            correo: c["correo"].as_str().unwrap().into(),
            clave: c["clave"].as_str().unwrap().into(),
        };
        let datos = Datos::nueva();
        let s = entrar(&datos.abrir(), &local(), &c).await;
        s.sincronizar(true).await.unwrap();
        let carpetas = s.carpetas().await.unwrap();
        let nombres: Vec<_> = carpetas.iter().map(|c| c.vista.name.as_str()).collect();
        assert_eq!(nombres, ["Renombrada por la oficial"]);
        let lista = s.entradas().await.unwrap().entradas;
        assert_eq!(lista.len(), 17);
        for e in &lista {
            let nombre = &e.vista.name;
            let en_papelera = nombre == "nuestra nota ñ€🔐";
            assert_eq!(e.vista.deleted_date.is_some(), en_papelera, "{nombre}");
            let suya = nombre.starts_with("suya");
            assert_eq!(
                e.vista.folder_id,
                carpetas[0].vista.id.filter(|_| suya),
                "{nombre}"
            );
        }
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn bloquear_gana_a_desbloquear() {
    en_motor(async {
        let c = registrar(true).await;
        let datos = Datos::nueva();
        let s = Arc::new(entrar(&datos.abrir(), &local(), &c).await);
        s.bloquear().await;
        let (otra, clave) = (s.clone(), c.clave.clone());
        let t = tokio::spawn(async move { otra.desbloquear(&clave).await });
        // Le da tiempo a empezar, no a terminar.
        tokio::time::sleep(Duration::from_millis(50)).await;
        s.bloquear().await;
        falla!(t.await.unwrap(), Fallo::Bloqueada);
        assert!(s.bloqueada());
    });
}

async fn atajos_con_pin(cifrado_nuevo: bool) {
    const PIN: &str = "48ñ1-inventado";
    let c = registrar(cifrado_nuevo).await;
    let carpeta = Datos::nueva();
    let n = carpeta.abrir();
    let s = entrar(&n, &local(), &c).await;
    let usuario = s.usuario();
    let forma = |al_abrir, lista| Some(Forma { al_abrir, lista });
    assert_eq!(s.formas().await, Formas::default());
    assert!(s.poner_pin("123", false).await.is_err());
    falla!(s.desbloquear_con_pin(PIN).await, Fallo::NoExiste);

    // Solo mientras siga abierto.
    s.poner_pin(PIN, false).await.unwrap();
    assert_eq!(s.formas().await.pin, forma(false, true));
    s.bloquear().await;
    falla!(s.poner_pin(PIN, true).await, Fallo::Bloqueada);
    falla!(s.desbloquear_con_pin("otro").await, Fallo::PinIncorrecto);
    assert!(s.bloqueada());
    s.desbloquear_con_pin(PIN).await.unwrap();
    s.entradas().await.unwrap();
    drop(s);
    let s = n.reabrir(usuario).await.unwrap();
    assert_eq!(s.formas().await.pin, forma(false, false));
    falla!(s.desbloquear_con_pin(PIN).await, Fallo::NoExiste);
    s.desbloquear(&c.clave).await.unwrap();
    assert_eq!(s.formas().await.pin, forma(false, true));
    s.bloquear().await;
    s.desbloquear_con_pin(PIN).await.unwrap();

    // Tambien al abrir. Los fallos se cuentan aunque se cierre, y acertar los borra.
    s.poner_pin(PIN, true).await.unwrap();
    drop(s);
    for a in carpeta.archivos().iter().filter(|a| !a.ends_with("en-uso")) {
        let disco = std::fs::read(a).unwrap();
        assert!(!disco.windows(PIN.len()).any(|v| v == PIN.as_bytes()));
    }
    for tanda in [4, 5] {
        let mut s = n.reabrir(usuario).await.unwrap();
        assert_eq!(s.formas().await.pin, forma(true, true));
        for i in 1..=tanda {
            if i == 3 {
                drop(s);
                s = n.reabrir(usuario).await.unwrap();
            }
            match s.desbloquear_con_pin("malo").await {
                Err(Fallo::PinIncorrecto) if i < 5 => {}
                Err(Fallo::PinAgotado) if i == 5 => {}
                r => panic!("intento {i}: {:?}", r.err()),
            }
        }
        if tanda == 4 {
            s.desbloquear_con_pin(PIN).await.unwrap();
        } else {
            assert!(s.bloqueada());
            falla!(s.desbloquear_con_pin(PIN).await, Fallo::NoExiste);
            assert_eq!(s.formas().await, Formas::default());
        }
        drop(s);
    }

    // Quitarlo lo quita de verdad.
    let s = n.reabrir(usuario).await.unwrap();
    s.desbloquear(&c.clave).await.unwrap();
    s.poner_pin(PIN, true).await.unwrap();
    s.quitar_pin().await.unwrap();
    s.bloquear().await;
    falla!(s.desbloquear_con_pin(PIN).await, Fallo::NoExiste);
}

#[test]
#[ignore = "necesita el servidor local"]
fn atajos_con_pin_antiguo() {
    en_motor(atajos_con_pin(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn atajos_con_pin_nuevo() {
    en_motor(atajos_con_pin(true));
}

async fn atajos_con_hello(cifrado_nuevo: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let c = registrar(cifrado_nuevo).await;
    let carpeta = Datos::nueva();
    let n = carpeta.abrir();
    let s = entrar(&n, &local(), &c).await;
    let usuario = s.usuario();
    let h = Arc::new(HelloDePrueba::default());
    let di = |si| {
        h.si.store(si, SeqCst);
        h.clone()
    };
    let t = || "prueba".to_owned();
    let forma = |al_abrir, lista| Some(Forma { al_abrir, lista });
    for al_abrir in [false, true] {
        falla!(
            s.poner_hello(di(false), t(), al_abrir).await,
            Fallo::Cancelado
        );
        assert_eq!(s.formas().await, Formas::default());
    }

    s.poner_hello(di(true), t(), false).await.unwrap();
    s.bloquear().await;
    falla!(
        s.desbloquear_con_hello(di(false), t()).await,
        Fallo::Cancelado
    );
    assert!(s.bloqueada());
    s.desbloquear_con_hello(di(true), t()).await.unwrap();
    s.entradas().await.unwrap();
    drop(s);
    let s = n.reabrir(usuario).await.unwrap();
    assert_eq!(s.formas().await.hello, forma(false, false));
    let veces = h.veces.load(SeqCst);
    falla!(
        s.desbloquear_con_hello(di(true), t()).await,
        Fallo::NoExiste
    );
    assert_eq!(h.veces.load(SeqCst), veces, "ha preguntado para nada");
    s.desbloquear(&c.clave).await.unwrap();
    assert_eq!(s.formas().await.hello, forma(false, true));

    s.poner_hello(di(true), t(), true).await.unwrap();
    drop(s);
    let s = n.reabrir(usuario).await.unwrap();
    assert_eq!(s.formas().await.hello, forma(true, true));
    falla!(
        s.desbloquear_con_hello(di(false), t()).await,
        Fallo::Cancelado
    );
    s.desbloquear_con_hello(di(true), t()).await.unwrap();
    s.entradas().await.unwrap();
    // Desde aqui ya vale la de la memoria.
    s.bloquear().await;
    s.desbloquear_con_hello(di(true), t()).await.unwrap();
    s.quitar_hello().await.unwrap();
    s.bloquear().await;
    falla!(
        s.desbloquear_con_hello(di(true), t()).await,
        Fallo::NoExiste
    );
    s.desbloquear(&c.clave).await.unwrap();
}

#[test]
#[ignore = "necesita el servidor local"]
fn atajos_con_hello_antiguo() {
    en_motor(atajos_con_hello(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn atajos_con_hello_nuevo() {
    en_motor(atajos_con_hello(true));
}

/// Sin ninguna cuenta: solo se envian datos inventados.
#[test]
#[ignore = "usa bitwarden.com"]
fn internet_rechaza_lo_inventado() {
    en_motor(async {
        let datos = Datos::nueva();
        let n = datos.abrir();
        for s in [Servidor::bitwarden_com(), Servidor::bitwarden_eu()] {
            let id = format!("user.{}", uuid::Uuid::new_v4());
            let r = n
                .entrar_con_clave_api(&s, &id, "inventada", "inventada")
                .await;
            match r {
                Err(Fallo::Rechazado(m)) => assert_eq!(m, "invalid_client"),
                Err(e) => panic!("{e:?}"),
                Ok(_) => panic!("ha entrado"),
            }
            let e = crate::avisos::conectar(&format!("{}/hub", s.avisos), "a.b.c").await;
            let e = e.err().unwrap().to_string();
            assert!(e.contains("401"), "{e}");
        }
    });
}

/// El canal publico, el de "entrar con otro dispositivo", usa la misma conexion y no pide cuenta.
#[test]
#[ignore = "usa bitwarden.com"]
fn internet_los_avisos_conectan() {
    en_motor(async {
        for s in [Servidor::bitwarden_com(), Servidor::bitwarden_eu()] {
            let d = format!("{}/anonymous-hub?Token={}", s.avisos, uuid::Uuid::new_v4());
            let r = tokio::time::timeout(
                Duration::from_secs(20),
                crate::avisos::conectar(&d, "a.b.c"),
            )
            .await;
            match r {
                Ok(Ok(_)) => println!("conecta"),
                Ok(Err(e)) => panic!("{e:?}"),
                Err(_) => panic!("no contesta"),
            }
        }
    });
}

/// bitwarden.com contesta al guardar con una fecha y luego ensena otra casi igual.
#[test]
#[ignore = "necesita el servidor local"]
fn una_fecha_casi_igual_no_es_un_conflicto() {
    en_motor(async {
        let c = registrar(true).await;
        let datos = Datos::nueva();
        let s = entrar(&datos.abrir(), &local(), &c).await;
        let casi = chrono::TimeDelta::microseconds(1_700);
        for (nombre, tipo) in todos_los_tipos() {
            let mut v = s.crear(nueva(nombre, tipo)).await.unwrap();
            v.revision_date += casi;
            // Lo que se veia no es lo que hay: aunque la fecha cuadre, no se guarda.
            let mut otra = v.clone();
            otra.notes = Some("nunca estuvo".into());
            falla!(s.editar(&otra, otra.clone()).await, Fallo::Conflicto);
            let mut cambio = v.clone();
            cambio.name = format!("{nombre} 2");
            let v = s.editar(&v, cambio).await.unwrap();
            assert_eq!(v.name, format!("{nombre} 2"));
            // Con mas de un segundo no hay duda.
            let mut lejos = v.clone();
            lejos.revision_date -= chrono::TimeDelta::milliseconds(1_100);
            falla!(s.editar(&lejos, lejos.clone()).await, Fallo::Conflicto);
        }
        let mut f = s.crear_carpeta("una").await.unwrap();
        f.revision_date += casi;
        let otra = FolderView {
            id: f.id,
            name: "nunca estuvo".into(),
            revision_date: f.revision_date,
        };
        falla!(s.renombrar_carpeta(&otra, "x").await, Fallo::Conflicto);
        s.renombrar_carpeta(&f, "dos").await.unwrap();
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn generador_y_codigos() {
    en_motor(async {
        for nuevo in [true, false] {
            let c = registrar(nuevo).await;
            let datos = Datos::nueva();
            let n = datos.abrir();
            let s = entrar(&n, &local(), &c).await;
            let receta = || crate::PasswordGeneratorRequest {
                length: 20,
                special: true,
                ..Default::default()
            };
            let uno = s.generar_clave(receta()).unwrap();
            assert_eq!(uno.len(), 20);
            assert_ne!(uno, s.generar_clave(receta()).unwrap());
            use crate::RecetaUsuario::*;
            let palabra = Palabra {
                mayuscula: true,
                numero: true,
            };
            assert!(!s.generar_usuario(palabra).await.unwrap().is_empty());
            let correo = "yo@example.test".into();
            let u = s
                .generar_usuario(CorreoConAnadido { correo })
                .await
                .unwrap();
            assert!(u.starts_with("yo+") && u.ends_with("@example.test"), "{u}");
            let dominio = "example.test".into();
            let u = s.generar_usuario(Dominio { dominio }).await.unwrap();
            assert!(u.ends_with("@example.test"), "{u}");
            for i in 0..3 {
                s.recordar_generada(&format!("{uno}{i}")).await.unwrap();
            }
            assert_eq!(s.huella().unwrap().split('-').count(), 5);
            // Sobrevive al reinicio y no se ve con la boveda bloqueada.
            let usuario = s.usuario();
            drop(s);
            let s = n.reabrir(usuario).await.unwrap();
            falla!(s.generadas().await, Fallo::Bloqueada);
            s.desbloquear(&c.clave).await.unwrap();
            let g = s.generadas().await.unwrap();
            assert_eq!(g.len(), 3);
            assert_eq!(g[0].password, format!("{uno}2"));
            s.olvidar_generadas().await.unwrap();
            assert!(s.generadas().await.unwrap().is_empty());
        }
        let c = crate::codigo("JBSWY3DPEHPK3PXP").unwrap();
        assert!(c.codigo.len() == 6 && c.periodo == 30);
        let k = crate::crear_llave_ssh().unwrap();
        let otra = crate::leer_llave_ssh(&k.private_key, None).unwrap();
        assert_eq!(k.fingerprint, otra.fingerprint);
        assert_eq!(Servidor::bitwarden_eu().web(), "https://vault.bitwarden.eu");
        assert_eq!(local().web(), "http://127.0.0.1:8087");
        assert_eq!(local().nombre(), "127.0.0.1:8087");
    });
}

/// Lo exportado, ordenado y sin lo que depende de la cuenta. Las carpetas, por su nombre.
fn exportado(texto: &str) -> Vec<Value> {
    let doc: Value = serde_json::from_str(texto).unwrap();
    let carpetas = doc["folders"].as_array().unwrap();
    let mut items = doc["items"].as_array().unwrap().clone();
    for i in &mut items {
        let c = carpetas.iter().find(|c| c["id"] == i["folderId"]);
        i["folderId"] = c.map_or(Value::Null, |c| c["name"].clone());
        for no in ["id", "creationDate", "revisionDate"] {
            i.as_object_mut().unwrap().remove(no);
        }
        // El cifrado nuevo guarda un no donde el antiguo no guarda nada.
        if i["login"]["httpAuthenticationEnabled"] == false {
            i["login"]["httpAuthenticationEnabled"] = Value::Null;
        }
        sin_vacios(i);
    }
    items.sort_by_key(|i| i["name"].to_string());
    items
}

async fn leer(s: &Sesion, texto: &str, clave: Option<&str>) -> Importacion {
    match s.leer_importacion(texto, clave).await.unwrap() {
        Lectura::Lista(i) => i,
        Lectura::FaltaClave => panic!("pide la contrasena"),
    }
}

/// Las ocho clases de entrada de las pruebas de la app oficial, como archivo sin cifrar.
fn archivo_oficial() -> String {
    let datos = include_str!("../pruebas/oficiales/cuenta-v1.json");
    let datos: Value = serde_json::from_str(datos).unwrap();
    let mut items = datos["expected"]["ciphers"].clone();
    for i in items.as_array_mut().unwrap() {
        if let Some(k) = i["sshKey"].as_object_mut() {
            let huella = k.remove("fingerprint").unwrap();
            k.insert("keyFingerprint".into(), huella);
        }
    }
    json!({ "encrypted": false, "folders": datos["expected"]["folders"], "items": items })
        .to_string()
}

async fn las_copias_van_y_vuelven(cifrado_nuevo: bool) {
    let (d, e) = (Datos::nueva(), Datos::nueva());
    let (a, b) = (
        registrar(cifrado_nuevo).await,
        registrar(!cifrado_nuevo).await,
    );
    let s = entrar(&d.abrir(), &local(), &a).await;
    let i = leer(&s, &archivo_oficial(), None).await;
    assert_eq!(
        (i.entradas(), i.carpetas(), i.de_tipo(CipherType::Login)),
        (8, 1, 1)
    );
    let r = s.importar(i, None).await.unwrap();
    assert_eq!(
        r,
        Importado {
            entradas: 8,
            faltan: 0
        }
    );
    let basura = s.crear(nueva("a la basura", login("x"))).await.unwrap();
    s.a_la_papelera(vec![basura.id.unwrap()]).await.unwrap();

    let json = s.exportar(Formato::Json).await.unwrap();
    assert_eq!((json.entradas, json.carpetas, json.al_dia), (8, 1, true));
    let papelera = Fuera {
        papelera: 1,
        ..Fuera::default()
    };
    assert_eq!(json.fuera, papelera);
    let todo = exportado(&json.texto);
    // Lo mismo que habia en el archivo, dato por dato.
    let esperado = exportado(&archivo_oficial());
    for (x, y) in todo.iter().zip(&esperado) {
        let mut y = y.clone();
        // La app oficial no exporta estos.
        for no in [
            "edit",
            "viewPassword",
            "organizationUseTotp",
            "key",
            "partial",
            "collectionIds",
        ] {
            y.as_object_mut().unwrap().remove(no);
        }
        for f in ["creationDate", "lastUsedDate"] {
            assert_eq!(y["passwordHistory"][0][f], x["passwordHistory"][0][f]);
        }
        assert_eq!(*x, y, "{}", x["name"]);
    }

    // La copia con contrasena se abre en otra cuenta, y con otro tipo de cifrado.
    let copia = s.exportar(Formato::ConClave("ñ del archivo".to_owned().into()));
    let copia = copia.await.unwrap();
    assert!(!copia.texto.contains("Bitwarden\"") && copia.texto.contains("passwordProtected"));
    let t = entrar(&e.abrir(), &local(), &b).await;
    let r = t.leer_importacion(&copia.texto, None).await.unwrap();
    assert!(matches!(r, Lectura::FaltaClave));
    let r = t.leer_importacion(&copia.texto, Some("otra")).await;
    falla!(r, Fallo::Archivo(ArchivoMalo::Clave));
    // `Importante` ya existe: no se repite.
    t.crear_carpeta("Important").await.unwrap();
    let i = leer(&t, &copia.texto, Some("ñ del archivo")).await;
    t.importar(i, None).await.unwrap();
    assert_eq!(t.carpetas().await.unwrap().len(), 1);
    let otra = t.exportar(Formato::Json).await.unwrap();
    assert_eq!(exportado(&otra.texto), todo);

    // La restringida solo se abre en la suya.
    let suya = s.exportar(Formato::DeLaCuenta).await.unwrap();
    assert_eq!((suya.entradas, suya.fuera), (8, papelera));
    let r = t.leer_importacion(&suya.texto, None).await;
    falla!(r, Fallo::Archivo(ArchivoMalo::OtraCuenta));
    let i = leer(&s, &suya.texto, None).await;
    assert_eq!((i.entradas(), i.omitidas.len()), (8, 0));
    // Dentro de una carpeta que se elige.
    let casa = s.crear_carpeta("Casa").await.unwrap().id;
    s.importar(i, casa).await.unwrap();
    let doble = exportado(&s.exportar(Formato::Json).await.unwrap().texto);
    assert_eq!(doble.len(), 16);
    let en = |n: &str| doble.iter().filter(|i| i["folderId"] == n).count();
    let con_carpeta = en("Important");
    assert_eq!(
        (en("Casa/Important"), en("Casa")),
        (con_carpeta, 8 - con_carpeta)
    );

    let csv = t.exportar(Formato::Csv).await.unwrap();
    assert_eq!((csv.entradas, csv.fuera.otros_tipos), (2, 6));
    assert_eq!(leer(&t, &csv.texto, None).await.entradas(), 2);

    // Lo que el servidor no quiere: ni una entrada, y dice cual es la mala.
    // Solo las cuentas con el cifrado antiguo tienen este limite.
    let (v, habia) = if cifrado_nuevo { (&t, 8) } else { (&s, 17) };
    let larga = json!({ "items": [
        { "type": 1, "name": "buena" },
        { "type": 2, "name": "demasiado larga", "notes": "x".repeat(20_000) },
    ]});
    let i = leer(v, &larga.to_string(), None).await;
    match v.importar(i, None).await {
        Err(Fallo::Rechazado(m)) => assert!(m.contains("demasiado larga"), "{m}"),
        r => panic!("debia rechazarlo: {r:?}"),
    }
    assert_eq!(v.entradas().await.unwrap().entradas.len(), habia);
}

#[test]
#[ignore = "necesita el servidor local"]
fn las_copias_van_y_vuelven_antiguo() {
    en_motor(las_copias_van_y_vuelven(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn las_copias_van_y_vuelven_nuevo() {
    en_motor(las_copias_van_y_vuelven(true));
}

#[test]
#[ignore = "necesita el servidor local"]
fn copias_sin_conexion() {
    en_motor(async {
        let d = Datos::nueva();
        let c = registrar(false).await;
        let corte = Corte::nuevo().await;
        let s = entrar(&d.abrir(), &Servidor::propio(&corte.1).unwrap(), &c).await;
        s.crear(nueva("una", login("x"))).await.unwrap();
        corte.cortar(true).await;
        let e = s.exportar(Formato::Json).await.unwrap();
        assert_eq!((e.entradas, e.al_dia), (1, false));
        let i = leer(&s, &e.texto, None).await;
        falla!(s.importar(i, None).await, Fallo::SinConexion);
        s.bloquear().await;
        falla!(s.exportar(Formato::Json).await, Fallo::Bloqueada);
        falla!(s.leer_importacion(&e.texto, None).await, Fallo::Bloqueada);
    });
}

/// El servidor la guarda pero la respuesta se pierde. Repetirla duplicaria todo.
#[test]
#[ignore = "necesita el servidor local"]
fn importar_y_perder_la_respuesta() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    en_motor(async {
        let d = Datos::nueva();
        let c = registrar(false).await;
        let oido = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let servidor = format!("http://{}", oido.local_addr().unwrap());
        let sin_red = Arc::new(AtomicBool::new(false));
        let luego = sin_red.clone();
        tokio::spawn(async move {
            loop {
                let (a, _) = oido.accept().await.unwrap();
                let luego = luego.clone();
                tokio::spawn(async move {
                    let b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                    let (mut ar, mut aw) = a.into_split();
                    let (mut br, mut bw) = b.into_split();
                    let perder = Arc::new(AtomicBool::new(false));
                    let p = perder.clone();
                    tokio::spawn(async move {
                        let mut trozo = [0; 65536];
                        while let Ok(n @ 1..) = br.read(&mut trozo).await {
                            if p.load(Ordering::Relaxed) || aw.write_all(&trozo[..n]).await.is_err()
                            {
                                break;
                            }
                        }
                    });
                    let mut trozo = [0; 65536];
                    while let Ok(n @ 1..) = ar.read(&mut trozo).await {
                        let t = String::from_utf8_lossy(&trozo[..n]);
                        if t.contains("/ciphers/import") {
                            perder.store(true, Ordering::Relaxed);
                        } else if luego.load(Ordering::Relaxed) {
                            return;
                        }
                        if bw.write_all(&trozo[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let s = entrar(&d.abrir(), &Servidor::propio(&servidor).unwrap(), &c).await;
        let archivo = json!({ "items": [{ "type": 1, "name": "una" }] }).to_string();
        let i = leer(&s, &archivo, None).await;
        let r = s.importar(i, None).await.unwrap();
        assert_eq!(
            r,
            Importado {
                entradas: 1,
                faltan: 0
            }
        );
        assert_eq!(s.entradas().await.unwrap().entradas.len(), 1);
    });
}

#[test]
fn el_archivo_se_escribe_entero() {
    let d = Datos::nueva();
    std::fs::create_dir_all(&d.0).unwrap();
    let ruta = d.0.join("copia ñ.json");
    for t in ["uno", "otro ñ€"] {
        guardar_archivo(&ruta, t).unwrap();
        assert_eq!(std::fs::read_to_string(&ruta).unwrap(), t);
    }
    assert!(guardar_archivo(&d.0.join("no/existe.json"), "x").is_err());
    // Si no se puede, no queda nada a medias.
    std::fs::create_dir(d.0.join("carpeta")).unwrap();
    assert!(guardar_archivo(&d.0.join("carpeta"), "secreto").is_err());
    assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 2);
}

#[path = "pruebas_accesos.rs"]
mod accesos;
#[path = "pruebas_compartir.rs"]
mod compartir;
#[path = "pruebas_organizaciones.rs"]
mod organizaciones;

/// La extension del navegador, contra una cuenta de verdad del servidor local.
#[test]
#[ignore = "necesita el servidor local"]
fn la_extension_pide_la_llave() {
    en_motor(async {
        let (d, c) = (Datos::nueva(), registrar(true).await);
        let s = Arc::new(entrar(&d.abrir(), &local(), &c).await);
        let mesa = Arc::new(extension::MesaDePrueba {
            sesion: Some(s),
            hello: Arc::default(),
            enlaces: Default::default(),
        });
        let canal = nombre_de_canal(&d.0);
        let (suyo, app) = (canal.clone(), mesa.clone());
        let servidor = tokio::spawn(async move { atender_navegadores(&suyo, app).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        extension::comprobar(mesa, &canal, async |s| s.bloquear().await).await;
        servidor.abort();
    });
}

/// Los programas de OpenSSH que trae el sistema.
fn openssh(programa: &str) -> String {
    if cfg!(windows) {
        format!(r"C:\Windows\System32\OpenSSH\{programa}.exe")
    } else {
        format!("/usr/bin/{programa}")
    }
}

/// Con los programas de verdad, y otro nombre de canal para no tocar el del sistema.
#[test]
#[ignore = "necesita el servidor local"]
fn ssh_de_verdad_usa_nuestras_claves() {
    use std::sync::Mutex;

    struct Guarda {
        sesion: Arc<Sesion>,
        dice: AtomicBool,
        pedidas: Mutex<Vec<PeticionSsh>>,
    }
    #[async_trait::async_trait]
    impl GuardaSsh for Guarda {
        async fn abiertas(&self) -> Vec<Arc<Sesion>> {
            vec![self.sesion.clone()]
        }
        async fn permitir(&self, p: PeticionSsh) -> bool {
            self.pedidas.lock().unwrap().push(p);
            self.dice.load(Ordering::SeqCst)
        }
    }

    en_motor(async {
        let (d, c) = (Datos::nueva(), registrar(true).await);
        let s = Arc::new(entrar(&d.abrir(), &local(), &c).await);
        let ruta = |n: &str| d.0.join(n).to_string_lossy().into_owned();
        // Una RSA hecha por OpenSSH y otra nuestra.
        let hecha = std::process::Command::new(openssh("ssh-keygen"))
            .args([
                "-q",
                "-t",
                "rsa",
                "-b",
                "3072",
                "-N",
                "",
                "-f",
                &ruta("rsa"),
            ])
            .status();
        assert!(hecha.unwrap().success());
        let rsa = std::fs::read_to_string(ruta("rsa")).unwrap();
        let mut publicas = Vec::new();
        for (nombre, k) in [
            ("la rsa", leer_llave_ssh(&rsa, None).unwrap()),
            ("la ed25519", crear_llave_ssh().unwrap()),
        ] {
            publicas.push(k.public_key.clone());
            s.crear(nueva(nombre, CipherViewType::SshKey(k)))
                .await
                .unwrap();
        }
        // Lo que firma tiene que ser el agente.
        std::fs::remove_file(ruta("rsa")).unwrap();

        let canal = format!("{}-ssh", nombre_de_canal(&d.0));
        let guarda = Arc::new(Guarda {
            sesion: s.clone(),
            dice: AtomicBool::new(true),
            pedidas: Mutex::default(),
        });
        let agente = AgenteSsh::abrir(&canal).unwrap();
        assert!(AgenteSsh::abrir(&canal).is_err());
        let atendiendo = tokio::spawn(agente.atender(guarda.clone()));
        let pasar = async |programa: &str, datos: &[&str]| {
            let mut o = std::process::Command::new(openssh(programa));
            o.args(datos).env("SSH_AUTH_SOCK", &canal);
            let r = tokio::task::spawn_blocking(move || o.output().unwrap())
                .await
                .unwrap();
            let texto = [r.stdout, r.stderr].concat();
            (
                r.status.success(),
                String::from_utf8_lossy(&texto).into_owned(),
            )
        };

        let (bien, lista) = pasar("ssh-add", &["-L"]).await;
        assert!(bien, "{lista}");
        assert!(
            lista.contains("la rsa") && lista.contains("la ed25519"),
            "{lista}"
        );
        std::fs::write(ruta("texto"), "hola").unwrap();
        for (i, (publica, para)) in publicas.iter().zip(["git", "file"]).enumerate() {
            std::fs::write(ruta("clave.pub"), publica).unwrap();
            let datos = [
                "-Y",
                "sign",
                "-n",
                para,
                "-f",
                &ruta("clave.pub"),
                &ruta("texto"),
            ];
            let _ = std::fs::remove_file(ruta("texto.sig"));
            let (bien, r) = pasar("ssh-keygen", &datos).await;
            assert!(bien, "{r}");
            // La comprueba OpenSSH.
            let firma = ruta("texto.sig");
            let quien = format!("yo {publica}\n");
            std::fs::write(ruta("quienes"), quien).unwrap();
            let quienes = ruta("quienes");
            let datos = [
                "-Y", "verify", "-f", &quienes, "-I", "yo", "-n", para, "-s", &firma,
            ];
            let mut o = std::process::Command::new(openssh("ssh-keygen"));
            o.args(datos)
                .stdin(std::fs::File::open(ruta("texto")).unwrap());
            let r = o.output().unwrap();
            assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
            let p = guarda.pedidas.lock().unwrap()[i].clone();
            let programa = p.programa.unwrap();
            assert!(programa.starts_with("ssh-keygen"), "{programa}");
            assert_eq!(p.de_git, para == "git");
        }

        // Si dice que no, o la cuenta esta cerrada, no hay firma.
        let datos = [
            "-Y",
            "sign",
            "-n",
            "file",
            "-f",
            &ruta("clave.pub"),
            &ruta("texto"),
        ];
        std::fs::remove_file(ruta("texto.sig")).unwrap();
        guarda.dice.store(false, Ordering::SeqCst);
        assert!(!pasar("ssh-keygen", &datos).await.0);
        guarda.dice.store(true, Ordering::SeqCst);
        s.bloquear().await;
        let (_, lista) = pasar("ssh-add", &["-L"]).await;
        assert!(!lista.contains("ssh-"), "{lista}");
        assert!(!pasar("ssh-keygen", &datos).await.0);
        assert_eq!(guarda.pedidas.lock().unwrap().len(), 3);
        atendiendo.abort();
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn keepass_alias_y_copia_con_adjuntos() {
    use keepass::{Database, DatabaseKey, db::fields};
    use std::io::Read;

    en_motor(async {
        let (d, c) = (Datos::nueva(), registrar(true).await);
        let s = entrar(&d.abrir(), &local(), &c).await;
        s.crear(nueva("ya estaba", login("x"))).await.unwrap();

        let mut db = Database::new();
        {
            let mut raiz = db.root_mut();
            let mut grupo = raiz.add_group();
            grupo.name = "Casa".into();
            let mut e = grupo.add_entry();
            e.set_unprotected(fields::TITLE, "Compañía");
            e.set_unprotected(fields::USERNAME, "ana");
            e.set_protected(fields::PASSWORD, "s3creta");
        }
        let mut datos = Vec::new();
        db.save(&mut datos, DatabaseKey::new().with_password("abre"))
            .unwrap();
        if let Some(sitio) = std::env::var_os("GUARDAR_KDBX") {
            std::fs::write(sitio, &datos).unwrap();
        }
        assert!(es_de_keepass(&datos) && !es_de_keepass(b"PK"));
        falla!(
            s.importar_keepass(datos.clone().into(), "otra").await,
            Fallo::Archivo(ArchivoMalo::Clave)
        );
        let cortado = datos[..datos.len() / 2].to_vec();
        falla!(
            s.importar_keepass(cortado.into(), "abre").await,
            Fallo::Archivo(_)
        );
        assert_eq!(s.entradas().await.unwrap().entradas.len(), 1);
        let r = s.importar_keepass(datos.into(), "abre").await.unwrap();
        assert_eq!((r.entradas, r.faltan), (1, 0));
        let todas = s.entradas().await.unwrap().entradas;
        let e = &todas
            .iter()
            .find(|e| e.vista.name == "Compañía")
            .unwrap()
            .vista;
        let l = e.login.as_ref().unwrap();
        assert_eq!(l.password.as_deref(), Some("s3creta"));
        assert_eq!(s.carpetas().await.unwrap()[0].vista.name, "Casa");

        // La copia con adjuntos lleva todo, tambien un nombre raro.
        let id = e.id.unwrap();
        s.adjuntar(id, "foto ñ.png", b"\x89PNG datos")
            .await
            .unwrap();
        s.adjuntar(id, "nota.txt", b"hola").await.unwrap();
        let (hecha, zip) = s.exportar_con_adjuntos().await.unwrap();
        assert_eq!((hecha.entradas, hecha.fuera.con_adjuntos), (2, 0));
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(&*zip)).unwrap();
        let mut abrir = |n: &str| {
            let mut b = Vec::new();
            zip.by_name(n).unwrap().read_to_end(&mut b).unwrap();
            b
        };
        assert_eq!(
            abrir(&format!("attachments/{id}/foto ñ.png")),
            b"\x89PNG datos"
        );
        assert_eq!(abrir(&format!("attachments/{id}/nota.txt")), b"hola");
        let json = String::from_utf8(abrir("data.json")).unwrap();
        assert_eq!(leer(&s, &json, None).await.entradas(), 2);

        // Los datos del alias se guardan cifrados y no se ven bloqueada.
        assert!(s.alias().await.unwrap() == Alias::default());
        let a = Alias {
            servicio: ServicioAlias::SimpleLogin,
            clave: String::from("clave-del-alias").into(),
            dominio: String::new(),
            direccion: "https://alias.test".into(),
        };
        s.recordar_alias(&a).await.unwrap();
        assert!(s.alias().await.unwrap() == a);
        assert!(!format!("{a:?}").contains("clave-del-alias"));
        s.bloquear().await;
        falla!(s.alias().await, Fallo::Bloqueada);
        falla!(
            s.importar_keepass(vec![].into(), "").await,
            Fallo::Bloqueada
        );
    });
}

/// Contra un servicio de mentira: que llega lo que tiene que llegar.
#[test]
#[ignore = "necesita el servidor local"]
fn alias_de_correo() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    en_motor(async {
        let (d, c) = (Datos::nueva(), registrar(true).await);
        let s = entrar(&d.abrir(), &local(), &c).await;
        for (estado, sale) in [("201 Created", true), ("401 No", false)] {
            let oido = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let direccion = format!("http://{}/", oido.local_addr().unwrap());
            let servicio = tokio::spawn(async move {
                let (mut c, _) = oido.accept().await.unwrap();
                let mut b = vec![0; 8192];
                let n = c.read(&mut b).await.unwrap();
                let cuerpo = r#"{"alias":"nuevo@alias.test"}"#;
                let r = format!(
                    "HTTP/1.1 {estado}\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{cuerpo}",
                    cuerpo.len()
                );
                c.write_all(r.as_bytes()).await.unwrap();
                String::from_utf8_lossy(&b[..n]).to_lowercase()
            });
            let a = Alias {
                servicio: ServicioAlias::SimpleLogin,
                clave: String::from("la-clave").into(),
                direccion,
                ..Default::default()
            };
            let r = s.generar_usuario(RecetaUsuario::Alias(a)).await;
            let pedido = servicio.await.unwrap();
            assert!(
                pedido.starts_with("post /api/alias/random/new "),
                "{pedido}"
            );
            assert!(pedido.contains("la-clave"));
            if sale {
                assert_eq!(r.unwrap(), "nuevo@alias.test");
            } else {
                falla!(r, Fallo::ClaveAlias);
            }
        }
    });
}

#[test]
fn cada_servicio_de_alias_y_la_clave_ssh_con_contrasena() {
    for servicio in [
        ServicioAlias::AddyIo,
        ServicioAlias::DuckDuckGo,
        ServicioAlias::Fastmail,
        ServicioAlias::Firefox,
        ServicioAlias::ForwardEmail,
        ServicioAlias::SimpleLogin,
    ] {
        let a = Alias {
            servicio,
            ..Default::default()
        };
        // Que el SDK entienda la peticion.
        crate::utiles::peticion_de_alias(&a).unwrap();
    }
    let d = Datos::nueva();
    std::fs::create_dir_all(&d.0).unwrap();
    let ruta = d.0.join("clave").to_string_lossy().into_owned();
    let mut o = std::process::Command::new(openssh("ssh-keygen"));
    o.args(["-q", "-t", "ed25519", "-N", "abre", "-f", &ruta]);
    assert!(o.status().unwrap().success());
    let texto = std::fs::read_to_string(&ruta).unwrap();
    falla!(leer_llave_ssh(&texto, None), Fallo::LlaveConClave);
    falla!(
        leer_llave_ssh(&texto, Some("otra".into())),
        Fallo::Archivo(ArchivoMalo::Clave)
    );
    let k = leer_llave_ssh(&texto, Some("abre".into())).unwrap();
    let publica = std::fs::read_to_string(format!("{ruta}.pub")).unwrap();
    assert!(publica.starts_with(k.public_key.trim()));
}
