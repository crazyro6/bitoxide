//! Pruebas de archivar, adjuntos, envios y varias cuentas a la vez.

use bitwarden_auth::send_access::{
    SendAccessCredentials, SendAccessTokenRequest, SendPasswordCredentials,
};
use bitwarden_core::key_management::SymmetricKeySlotId;
use bitwarden_crypto::{OctetStreamBytes, PrimitiveEncryptable};
use bitwarden_send::*;
use chrono::Utc;

use super::*;

/// Datos que no son texto y no se repiten.
fn bytes(cuantos: usize) -> Vec<u8> {
    let mut n = 0x9e37_79b9_u32;
    let siguiente = |_| {
        n ^= n << 13;
        n ^= n >> 17;
        n ^= n << 5;
        n as u8
    };
    (0..cuantos).map(siguiente).collect()
}

async fn vista(s: &Sesion, id: CipherId) -> CipherView {
    s.entrada(id).await.unwrap().vista
}

async fn adjuntos(s: &Sesion, id: CipherId) -> Vec<(String, String)> {
    let v = vista(s, id).await.attachments.unwrap_or_default();
    let datos = |a: AttachmentView| (a.id.unwrap(), a.file_name.unwrap());
    v.into_iter().map(datos).collect()
}

async fn archivar_y_adjuntar(cifrado_nuevo: bool) {
    let c = registrar(cifrado_nuevo).await;
    let (uno, dos) = (Datos::nueva(), Datos::nueva());
    let a = entrar(&uno.abrir(), &local(), &c).await;
    let b = entrar(&dos.abrir(), &local(), &c).await;
    a.sincronizar(false).await.unwrap();
    assert!(a.premium().await);
    let id = a.crear(nueva("uno", login("x"))).await.unwrap().id.unwrap();
    let otra = a.crear(nueva("dos", login("x"))).await.unwrap().id.unwrap();

    // Archivar.
    a.archivar(vec![id, otra]).await.unwrap();
    b.sincronizar(false).await.unwrap();
    assert!(vista(&b, id).await.archived_date.is_some());
    // Editar una entrada archivada no la saca del archivo.
    let antes = vista(&b, id).await;
    let mut despues = antes.clone();
    despues.name = "cambiada".into();
    b.editar(&antes, despues).await.unwrap();
    a.sincronizar(false).await.unwrap();
    let v = vista(&a, id).await;
    assert!(v.archived_date.is_some() && v.name == "cambiada");
    b.desarchivar(vec![id]).await.unwrap();
    a.sincronizar(false).await.unwrap();
    assert!(vista(&a, id).await.archived_date.is_none());
    assert!(vista(&a, otra).await.archived_date.is_some());

    // Adjuntos: vacio, pequeno y de varios megas, con nombres raros.
    let casos = [
        ("vacío.txt", vec![]),
        ("ñandú 🔐.bin", bytes(33)),
        ("grande.dat", bytes(5_000_001)),
    ];
    for (nombre, datos) in &casos {
        a.adjuntar(id, nombre, datos).await.unwrap();
    }
    let repetido = a.adjuntar(id, "vacío.txt", b"x").await;
    falla!(repetido, Fallo::Archivo(ArchivoMalo::Repetido));
    b.sincronizar(false).await.unwrap();
    let vistos = adjuntos(&b, id).await;
    assert_eq!(vistos.len(), 3);
    for (nombre, datos) in &casos {
        let (adjunto, _) = vistos.iter().find(|v| v.1 == *nombre).unwrap();
        assert_eq!(*b.bajar_adjunto(id, adjunto).await.unwrap(), *datos);
    }
    // Lo que tiene el servidor va cifrado.
    let ruta = format!("/ciphers/{id}/attachment/{}", vistos[0].0);
    let url = directo(&b, "GET", &ruta, Value::Null).await["url"].clone();
    let crudo = reqwest::get(url.as_str().unwrap()).await.unwrap();
    let crudo = crudo.bytes().await.unwrap();
    let suyo = casos.iter().find(|c| c.0 == vistos[0].1).unwrap();
    assert!(crudo.len() > suyo.1.len() && !crudo.windows(16).any(|v| suyo.1.starts_with(v)));

    // Editar la entrada no toca sus adjuntos, y tras cambiarlos se puede seguir editando.
    let antes = vista(&a, id).await;
    let mut despues = antes.clone();
    despues.name = "otra vez".into();
    a.editar(&antes, despues).await.unwrap();
    assert_eq!(adjuntos(&a, id).await.len(), 3);
    // El otro equipo tiene una version vieja: primero se pone al dia.
    b.adjuntar(id, "tarde.txt", b"x").await.unwrap();
    assert_eq!(vista(&b, id).await.name, "otra vez");
    for (adjunto, _) in &vistos {
        b.borrar_adjunto(id, adjunto).await.unwrap();
    }
    falla!(b.bajar_adjunto(id, &vistos[0].0).await, Fallo::NoExiste);
    a.sincronizar(false).await.unwrap();
    let quedan = adjuntos(&a, id).await;
    assert_eq!(quedan.len(), 1);
    assert_eq!(quedan[0].1, "tarde.txt");

    // En la papelera no se cambian, pero se pueden bajar.
    a.a_la_papelera(vec![id]).await.unwrap();
    falla!(a.adjuntar(id, "n", b"x").await, Fallo::SoloLectura(_));
    let r = a.borrar_adjunto(id, &quedan[0].0).await;
    falla!(r, Fallo::SoloLectura(_));
    assert_eq!(*a.bajar_adjunto(id, &quedan[0].0).await.unwrap(), b"x");

    let grande = vec![0; MAXIMO_ARCHIVO as usize + 1];
    let r = a.adjuntar(otra, "enorme", &grande).await;
    falla!(r, Fallo::Archivo(ArchivoMalo::Grande));
    a.bloquear().await;
    falla!(a.adjuntar(otra, "n", b"x").await, Fallo::Bloqueada);
    falla!(a.bajar_adjunto(id, &quedan[0].0).await, Fallo::Bloqueada);
}

#[test]
#[ignore = "necesita el servidor local"]
fn archivar_y_adjuntar_antiguo() {
    en_motor(archivar_y_adjuntar(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn archivar_y_adjuntar_nuevo() {
    en_motor(archivar_y_adjuntar(true));
}

/// Los adjuntos de hace anos no tienen clave propia.
#[test]
#[ignore = "necesita el servidor local"]
fn un_adjunto_muy_antiguo_se_lee_y_se_renueva() {
    en_motor(async {
        let c = registrar(false).await;
        let d = Datos::nueva();
        let s = entrar(&d.abrir(), &local(), &c).await;
        let datos = bytes(70_000);
        let (nombre, cifrado) = {
            let mut llaves = s.pm.0.internal.get_key_store().context();
            let clave = SymmetricKeySlotId::User;
            let nombre = "viejo.bin".encrypt(&mut llaves, clave).unwrap();
            let cifrado = OctetStreamBytes::from(datos.clone())
                .encrypt(&mut llaves, clave)
                .unwrap();
            (nombre.to_string(), cifrado.to_buffer().unwrap())
        };
        // La entrada tampoco tiene clave propia.
        let r = json!({ "type": 1, "name": nombre, "login": {} });
        let r = directo(&s, "POST", "/ciphers", r).await;
        let id: CipherId = r["id"].as_str().unwrap().parse().unwrap();
        let parte = reqwest::multipart::Part::bytes(cifrado).file_name(nombre.clone());
        let r = reqwest::Client::new()
            .post(format!("{LOCAL}/api/ciphers/{id}/attachment"))
            .bearer_auth(s.fichas.dar(None).await.unwrap().as_str())
            .multipart(
                reqwest::multipart::Form::new()
                    // Este servidor exige una clave. Luego se quita de la copia local.
                    .text("key", nombre)
                    .part("data", parte),
            )
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{:?}", r.text().await);
        s.sincronizar(true).await.unwrap();
        let almacen = s.almacen::<Cipher>().unwrap();
        let mut sin_clave = almacen.get(id).await.unwrap().unwrap();
        sin_clave.attachments.as_mut().unwrap()[0].key = None;
        almacen.set(id, sin_clave).await.unwrap();
        let antes = vista(&s, id).await.attachments.unwrap().remove(0);
        assert!(antes.key.is_none());
        let viejo = antes.id.unwrap();
        assert_eq!(*s.bajar_adjunto(id, &viejo).await.unwrap(), datos);

        s.recifrar(id, &viejo).await.unwrap();
        let ahora = vista(&s, id).await.attachments.unwrap();
        assert_eq!(ahora.len(), 1);
        assert!(ahora[0].key.is_some());
        assert_eq!(ahora[0].file_name.as_deref(), Some("viejo.bin"));
        let nuevo = ahora[0].id.clone().unwrap();
        assert_eq!(*s.bajar_adjunto(id, &nuevo).await.unwrap(), datos);
    });
}

fn envio(nombre: &str, que: SendViewType, auth: SendAuthType) -> SendAddRequest {
    SendAddRequest {
        name: nombre.into(),
        notes: Some("nota privada".into()),
        view_type: que,
        max_access_count: Some(5),
        disabled: false,
        hide_email: true,
        deletion_date: Utc::now() + chrono::TimeDelta::days(7),
        expiration_date: None,
        auth,
    }
}

fn texto(t: &str) -> SendViewType {
    SendViewType::Text(SendTextView {
        text: Some(t.into()),
        hidden: true,
    })
}

fn archivo(nombre: &str) -> SendViewType {
    SendViewType::File(SendFileView {
        id: None,
        file_name: nombre.into(),
        size: None,
        size_name: None,
    })
}

/// Como quien recibe el enlace: solo sabe el enlace y, si la hay, la contrasena.
async fn recibir(enlace: &str, clave: Option<&str>) -> Result<(SendAccessView, Vec<u8>), String> {
    let (raiz, resto) = enlace.split_once("/#/send/").unwrap();
    let (quien, llave) = resto.split_once('/').unwrap();
    let c = SendReceiveClient::new(Some(bitwarden_core::ClientSettings {
        identity_url: format!("{raiz}/identity"),
        api_url: format!("{raiz}/api"),
        ..Default::default()
    }));
    let permiso = clave.map(|p| {
        SendAccessCredentials::Password(SendPasswordCredentials {
            password_hash_b64: c.hash_send_password(llave.into(), p.into()).unwrap(),
        })
    });
    let peticion = SendAccessTokenRequest {
        send_id: quien.into(),
        send_access_credentials: permiso,
    };
    let ficha = c.request_send_access_token(peticion).await;
    let ficha = ficha.map_err(|e| format!("{e:?}"))?.token;
    let r = c.access_send(ficha.clone()).await;
    let r = r.map_err(|e| format!("{e:?}"))?;
    let v = c.decrypt_send_access(llave.into(), r).unwrap();
    let mut datos = vec![];
    if let Some(f) = &v.file {
        let f = f.id.clone().unwrap();
        let r = c.get_file_download_data(ficha, f).await.unwrap();
        let cifrado = reqwest::get(r.url.unwrap()).await.unwrap();
        let cifrado = cifrado.bytes().await.unwrap();
        datos = c.decrypt_send_access_file(llave.into(), &cifrado).unwrap();
    }
    Ok((v, datos))
}

async fn los_envios_van_y_vuelven(cifrado_nuevo: bool) {
    let c = registrar(cifrado_nuevo).await;
    let (uno, dos) = (Datos::nueva(), Datos::nueva());
    let a = entrar(&uno.abrir(), &local(), &c).await;
    let b = entrar(&dos.abrir(), &local(), &c).await;
    b.sincronizar(false).await.unwrap();

    let t = "secreto ñ€ 🔐\nlínea 2";
    let abierto = a
        .crear_envio(envio("texto", texto(t), SendAuthType::None), None)
        .await
        .unwrap();
    let con_clave = SendAuthType::Password {
        password: "clave ñ".into(),
    };
    let datos = bytes(3_000_001);
    let cerrado = a
        .crear_envio(
            envio("archivo", archivo("mío.bin"), con_clave),
            Some(datos.clone()),
        )
        .await
        .unwrap();
    assert!(cerrado.vista.has_password && !abierto.vista.has_password);
    let (v, _) = recibir(&abierto.enlace, None).await.unwrap();
    assert_eq!(v.name.as_deref(), Some("texto"));
    assert_eq!(v.text.unwrap().text.as_deref(), Some(t));
    recibir(&cerrado.enlace, None).await.unwrap_err();
    recibir(&cerrado.enlace, Some("otra")).await.unwrap_err();
    let (_, bajado) = recibir(&cerrado.enlace, Some("clave ñ")).await.unwrap();
    assert_eq!(bajado, datos);

    // El otro equipo los ve igual.
    b.sincronizar(false).await.unwrap();
    let vistos = b.envios().await.unwrap();
    assert_eq!((vistos.envios.len(), vistos.no_entendidos), (2, 0));
    for e in [&abierto, &cerrado] {
        let suyo = vistos.envios.iter().find(|v| v.vista.id == e.vista.id);
        let suyo = suyo.unwrap();
        assert_eq!(suyo.enlace, e.enlace);
        assert_eq!(suyo.vista.notes.as_deref(), Some("nota privada"));
        assert!(suyo.solo_lectura.is_none());
    }

    // Modificar sin tocar la contrasena.
    let cambio = |v: &SendView, nombre: &str, auth| SendEditRequest {
        name: nombre.into(),
        notes: v.notes.clone(),
        view_type: match &v.file {
            Some(f) => SendViewType::File(f.clone()),
            None => SendViewType::Text(v.text.clone().unwrap()),
        },
        max_access_count: v.max_access_count,
        disabled: v.disabled,
        hide_email: v.hide_email,
        deletion_date: v.deletion_date,
        expiration_date: v.expiration_date,
        auth,
    };
    let visto = |id| vistos.envios.iter().find(|e| e.vista.id == id).unwrap();
    // Que alguien abra el enlace no es un cambio que se pueda pisar.
    recibir(&abierto.enlace, None).await.unwrap();
    let suyo = &visto(cerrado.vista.id).vista;
    let nuevo = b
        .editar_envio(suyo, cambio(suyo, "renombrado", AuthEdit::Preserve))
        .await
        .unwrap();
    assert_eq!(nuevo.enlace, cerrado.enlace);
    let (v, bajado) = recibir(&nuevo.enlace, Some("clave ñ")).await.unwrap();
    assert_eq!(v.name.as_deref(), Some("renombrado"));
    assert_eq!(bajado, datos);
    // El primero aun tiene la version vieja.
    let viejo = &cerrado.vista;
    let r = a.editar_envio(viejo, cambio(viejo, "pisado", AuthEdit::Preserve));
    falla!(r.await, Fallo::Conflicto);

    // Poner contrasena a uno abierto y quitarsela al otro.
    let suyo = &visto(abierto.vista.id).vista;
    let auth = AuthEdit::Set {
        auth: SendAuthType::Password {
            password: "nueva".into(),
        },
    };
    let r = b.editar_envio(suyo, cambio(suyo, "texto", auth)).await;
    assert!(r.unwrap().vista.has_password);
    recibir(&abierto.enlace, None).await.unwrap_err();
    recibir(&abierto.enlace, Some("nueva")).await.unwrap();
    let r = b.abrir_envio_a_todos(&nuevo.vista).await.unwrap();
    assert!(!r.vista.has_password);
    recibir(&nuevo.enlace, None).await.unwrap();

    b.borrar_envio(abierto.vista.id.unwrap()).await.unwrap();
    recibir(&abierto.enlace, Some("nueva")).await.unwrap_err();
    // Borrado en un equipo y en el otro no: no es un error.
    a.borrar_envio(abierto.vista.id.unwrap()).await.unwrap();
    a.sincronizar(false).await.unwrap();
    assert_eq!(a.envios().await.unwrap().envios.len(), 1);

    // En el disco no queda nada legible, y al cerrar la sesion no queda nada.
    for f in uno.archivos().iter().filter(|a| !a.ends_with("en-uso")) {
        let disco = std::fs::read(f).unwrap();
        let clave = nuevo.vista.key.clone().unwrap();
        for t in ["renombrado", "nota privada", clave.as_str()] {
            let hay = disco.windows(t.len()).any(|v| v == t.as_bytes());
            assert!(!hay, "{t} sin cifrar en {}", f.display());
        }
    }
    a.bloquear().await;
    falla!(a.envios().await, Fallo::Bloqueada);
    a.cerrar_sesion().await.unwrap();
    assert!(
        a.almacen::<Send>()
            .unwrap()
            .list()
            .await
            .unwrap()
            .is_empty()
    );
}

#[test]
#[ignore = "necesita el servidor local"]
fn los_envios_van_y_vuelven_antiguo() {
    en_motor(los_envios_van_y_vuelven(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn los_envios_van_y_vuelven_nuevo() {
    en_motor(los_envios_van_y_vuelven(true));
}

/// Un intermediario que contesta mal solo a las subidas de archivos.
async fn sin_subidas() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let oido = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direccion = format!("http://{}", oido.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut a, _) = oido.accept().await.unwrap();
            tokio::spawn(async move {
                // Una peticion por conexion: se anade la cabecera que lo pide.
                let mut cabeza = Vec::new();
                while !cabeza.ends_with(b"\r\n\r\n") {
                    let Ok(b) = a.read_u8().await else { return };
                    cabeza.push(b);
                }
                let texto = String::from_utf8_lossy(&cabeza).into_owned();
                let (primera, resto) = texto.split_once("\r\n").unwrap();
                let subida = resto.to_lowercase().contains("multipart/form-data");
                if primera.starts_with("POST") && subida {
                    let largo = resto
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length: ")?
                                .parse()
                                .ok()
                        })
                        .unwrap_or(0);
                    let mut cuerpo = vec![0; largo];
                    let _ = a.read_exact(&mut cuerpo).await;
                    let r = "HTTP/1.1 500 x\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    let _ = a.write_all(r.as_bytes()).await;
                    return;
                }
                let mut b = TcpStream::connect("127.0.0.1:8087").await.unwrap();
                let nueva = format!("{primera}\r\nConnection: close\r\n{resto}");
                b.write_all(nueva.as_bytes()).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
            });
        }
    });
    direccion
}

#[test]
#[ignore = "necesita el servidor local"]
fn si_no_se_puede_subir_no_queda_nada_a_medias() {
    en_motor(async {
        let c = registrar(true).await;
        let d = Datos::nueva();
        let servidor = Servidor::propio(&sin_subidas().await).unwrap();
        let s = entrar(&d.abrir(), &servidor, &c).await;
        let id = s.crear(nueva("x", login("y"))).await.unwrap().id.unwrap();
        assert!(s.adjuntar(id, "a.bin", &bytes(9000)).await.is_err());
        let nuevo = envio("x", archivo("a.bin"), SendAuthType::None);
        assert!(s.crear_envio(nuevo, Some(bytes(9000))).await.is_err());
        s.sincronizar(true).await.unwrap();
        assert!(adjuntos(&s, id).await.is_empty());
        assert!(s.envios().await.unwrap().envios.is_empty());
        // Se puede repetir por el camino bueno, y editar la entrada sin conflicto.
        let antes = vista(&s, id).await;
        s.editar(&antes, antes.clone()).await.unwrap();
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn compartir_sin_conexion() {
    en_motor(async {
        let c = registrar(true).await;
        let d = Datos::nueva();
        let red = Corte::nuevo().await;
        let servidor = Servidor::propio(&red.1).unwrap();
        let s = entrar(&d.abrir(), &servidor, &c).await;
        let id = s.crear(nueva("x", login("y"))).await.unwrap().id.unwrap();
        let e = s.crear_envio(envio("e", texto("t"), SendAuthType::None), None);
        let e = e.await.unwrap();
        s.adjuntar(id, "a.txt", b"hola").await.unwrap();
        let adjunto = adjuntos(&s, id).await.remove(0).0;
        red.cortar(true).await;
        falla!(s.archivar(vec![id]).await, Fallo::SinConexion);
        falla!(s.desarchivar(vec![id]).await, Fallo::SinConexion);
        falla!(s.adjuntar(id, "b", b"x").await, Fallo::SinConexion);
        falla!(s.bajar_adjunto(id, &adjunto).await, Fallo::SinConexion);
        falla!(s.borrar_adjunto(id, &adjunto).await, Fallo::SinConexion);
        let otro = envio("f", texto("t"), SendAuthType::None);
        falla!(s.crear_envio(otro, None).await, Fallo::SinConexion);
        let borrar = s.borrar_envio(e.vista.id.unwrap()).await;
        falla!(borrar, Fallo::SinConexion);
        // Todo sigue como estaba.
        red.cortar(false).await;
        s.sincronizar(true).await.unwrap();
        assert_eq!(s.envios().await.unwrap().envios.len(), 1);
        assert_eq!(adjuntos(&s, id).await.len(), 1);
        assert_eq!(*s.bajar_adjunto(id, &adjunto).await.unwrap(), b"hola");
    });
}

/// Quien ya usaba el programa no tiene los envios en su copia, y el servidor no ha cambiado.
#[test]
#[ignore = "necesita el servidor local"]
fn al_actualizar_el_programa_llegan_los_envios() {
    en_motor(async {
        let c = registrar(true).await;
        let d = Datos::nueva();
        let s = entrar(&d.abrir(), &local(), &c).await;
        let e = envio("e", texto("t"), SendAuthType::None);
        s.crear_envio(e, None).await.unwrap();
        s.sincronizar(false).await.unwrap();
        let sin = s.sincronizar(false).await.unwrap();
        assert_eq!(sin, Sincronizacion::SinCambios);
        s.almacen::<Send>().unwrap().remove_all().await.unwrap();
        let antigua = |c: &mut crate::guardado::Cuenta| {
            c.partes = 0;
            c.premium = false;
        };
        s.cuenta_de_prueba().cambiar(antigua).await.unwrap();
        let r = s.sincronizar(false).await.unwrap();
        assert_eq!(r, Sincronizacion::Actualizada);
        assert_eq!(s.envios().await.unwrap().envios.len(), 1);
        assert!(s.premium().await);
    });
}

#[test]
#[ignore = "necesita el servidor local"]
fn dos_cuentas_a_la_vez_no_se_mezclan() {
    en_motor(async {
        let (uno, dos) = (registrar(true).await, registrar(false).await);
        let d = Datos::nueva();
        let n = d.abrir();
        let a = entrar(&n, &local(), &uno).await;
        let b = entrar(&n, &local(), &dos).await;
        a.crear(nueva("de A", login("x"))).await.unwrap();
        b.crear(nueva("de B", login("x"))).await.unwrap();
        let (x, y) = tokio::join!(a.sincronizar(true), b.sincronizar(true));
        x.unwrap();
        y.unwrap();
        a.bloquear().await;
        falla!(a.entradas().await, Fallo::Bloqueada);
        let suyas = b.entradas().await.unwrap().entradas;
        assert_eq!(suyas.len(), 1);
        assert_eq!(suyas[0].vista.name, "de B");
        falla!(a.desbloquear(&dos.clave).await, Fallo::ClaveIncorrecta);
        a.desbloquear(&uno.clave).await.unwrap();
        assert_eq!(a.entradas().await.unwrap().entradas[0].vista.name, "de A");
        // Cerrar una deja la otra entera.
        a.cerrar_sesion().await.unwrap();
        drop(a);
        let quedan = n.cuentas().unwrap();
        assert_eq!(quedan.len(), 1);
        assert_eq!(quedan[0].as_ref().unwrap().correo, dos.correo);
        assert_eq!(b.entradas().await.unwrap().entradas.len(), 1);
        b.sincronizar(true).await.unwrap();
    });
}

#[test]
fn el_enlace_depende_del_servidor() {
    let casos = [
        (Servidor::bitwarden_com(), "https://send.bitwarden.com/#"),
        (
            Servidor::bitwarden_eu(),
            "https://vault.bitwarden.eu/#/send/",
        ),
        (
            Servidor::propio("https://b.example.test/bw/").unwrap(),
            "https://b.example.test/bw/#/send/",
        ),
    ];
    for (s, base) in casos {
        assert_eq!(s.web_envios(), base);
    }
}
