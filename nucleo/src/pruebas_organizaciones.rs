//! Pruebas de organizaciones: compartir, permisos, colecciones y normas.

use super::*;
use crate::alta::Permisos;

async fn vista(s: &Sesion, id: CipherId) -> CipherView {
    s.entrada(id).await.unwrap().vista
}

fn clave_de(v: &CipherView) -> Option<String> {
    v.login.as_ref().unwrap().password.clone()
}

async fn compartir(cifrado_nuevo: bool) {
    let (ca, cb) = (registrar(cifrado_nuevo).await, registrar(false).await);
    let (uno, dos) = (Datos::nueva(), Datos::nueva());
    let a = entrar(&uno.abrir(), &local(), &ca).await;
    let b = entrar(&dos.abrir(), &local(), &cb).await;
    a.sincronizar(true).await.unwrap();
    b.sincronizar(true).await.unwrap();
    assert!(a.organizaciones().await.is_empty());

    let o = alta::organizacion(&a, "Empresa inventada").await;
    let lectura = Permisos {
        solo_lectura: true,
        ..Permisos::default()
    };
    o.anadir(&a, &b, &[(0, Permisos::default()), (1, lectura)])
        .await;
    b.sincronizar(true).await.unwrap();
    let orgs = b.organizaciones().await;
    assert_eq!(orgs.len(), 1);
    assert!(orgs[0].nombre == "Empresa inventada" && orgs[0].activa);
    let nombres = |c: Vec<Coleccion>| {
        let mut n: Vec<_> = c
            .into_iter()
            .map(|c| (c.vista.name, c.vista.read_only, c.danada))
            .collect();
        n.sort();
        n
    };
    assert_eq!(
        nombres(b.colecciones().await.unwrap()),
        [
            ("Equipo/Servidores".to_owned(), true, false),
            ("Principal".to_owned(), false, false)
        ]
    );

    // Crear directamente en la organizacion.
    let mut n = nueva("de todos", login("compartida"));
    n.organization_id = Some(o.id);
    n.collection_ids = vec![o.colecciones[0]];
    let id = a.crear(n).await.unwrap().id.unwrap();
    b.sincronizar(true).await.unwrap();
    let v = vista(&b, id).await;
    assert_eq!(clave_de(&v).as_deref(), Some("compartida"));
    assert_eq!(v.collection_ids, [o.colecciones[0]]);

    // Lo que cambia un miembro lo ve el otro, y dos cambios a la vez no se pisan.
    let de_a = vista(&a, id).await;
    let mut d = v.clone();
    d.login.as_mut().unwrap().password = Some("cambiada".into());
    b.editar(&v, d).await.unwrap();
    let mut d = de_a.clone();
    d.name = "otro nombre".into();
    assert!(matches!(a.editar(&de_a, d).await, Err(Fallo::Conflicto)));
    let v = vista(&a, id).await;
    assert_eq!(clave_de(&v).as_deref(), Some("cambiada"));
    let mut d = v.clone();
    d.name = "otro nombre".into();
    a.editar(&v, d).await.unwrap();

    // Compartir una propia, con un adjunto y con historial de claves.
    let id2 = a.crear(nueva("mía", login("vieja"))).await.unwrap();
    let mut d = id2.clone();
    d.login.as_mut().unwrap().password = Some("nueva".into());
    let v = a.editar(&id2, d).await.unwrap();
    let id2 = v.id.unwrap();
    a.adjuntar(id2, "papel ñ.txt", b"contenido").await.unwrap();
    let v = vista(&a, id2).await;
    assert!(a.compartir(&v, o.id, vec![]).await.is_err());
    a.compartir(&v, o.id, vec![o.colecciones[1]]).await.unwrap();
    a.sincronizar(true).await.unwrap();
    b.sincronizar(true).await.unwrap();
    for s in [&a, &b] {
        let v = vista(s, id2).await;
        assert_eq!(v.organization_id, Some(o.id));
        assert_eq!(clave_de(&v).as_deref(), Some("nueva"));
        assert_eq!(v.password_history.as_ref().unwrap()[0].password, "vieja");
        let adjunto = v.attachments.as_ref().unwrap()[0].id.clone().unwrap();
        assert_eq!(
            **s.bajar_adjunto(id2, &adjunto).await.unwrap(),
            *b"contenido"
        );
    }
    let v = vista(&a, id2).await;
    assert!(a.compartir(&v, o.id, vec![o.colecciones[0]]).await.is_err());

    // En la segunda coleccion el miembro solo puede leer.
    let e = b.entrada(id2).await.unwrap();
    assert!(e.solo_lectura.is_some());
    let mut d = e.vista.clone();
    d.name = "no".into();
    assert!(matches!(
        b.editar(&e.vista, d).await,
        Err(Fallo::SoloLectura(_))
    ));
    // Pero la estrella y la carpeta son suyas.
    let carpeta = b.crear_carpeta("lo mío").await.unwrap().id;
    b.cambiar_lo_propio(id2, carpeta, true).await.unwrap();
    b.sincronizar(true).await.unwrap();
    a.sincronizar(true).await.unwrap();
    let v = vista(&b, id2).await;
    assert!(v.favorite && v.folder_id == carpeta);
    let v = vista(&a, id2).await;
    assert!(!v.favorite && v.folder_id.is_none());

    // Cambiar de colecciones. El miembro no puede quitarla de donde solo lee.
    let v = a
        .poner_en_colecciones(&v, o.colecciones.clone())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.collection_ids.len(), 2);
    b.sincronizar(true).await.unwrap();
    let v = vista(&b, id2).await;
    assert!(b.entrada(id2).await.unwrap().solo_lectura.is_none());
    let v = b.poner_en_colecciones(&v, vec![]).await.unwrap().unwrap();
    assert_eq!(v.collection_ids, [o.colecciones[1]]);
    a.sincronizar(true).await.unwrap();
    assert_eq!(vista(&a, id2).await.collection_ids, [o.colecciones[1]]);

    // Bloquear y desbloquear sin red: las claves de la organizacion vuelven.
    b.bloquear().await;
    b.desbloquear(&cb.clave).await.unwrap();
    assert_eq!(clave_de(&vista(&b, id).await).as_deref(), Some("cambiada"));

    // Papelera.
    a.a_la_papelera(vec![id]).await.unwrap();
    b.sincronizar(true).await.unwrap();
    assert!(vista(&b, id).await.deleted_date.is_some());
    a.restaurar(vec![id]).await.unwrap();
    assert!(vista(&a, id).await.deleted_date.is_none());

    // Una clave estropeada solo cierra lo de su organizacion.
    let otra = alta::organizacion(&a, "Otra").await;
    let mut n = nueva("de la otra", login("x"));
    n.organization_id = Some(otra.id);
    n.collection_ids = vec![otra.colecciones[0]];
    let id3 = a.crear(n).await.unwrap().id.unwrap();
    a.sincronizar(true).await.unwrap();
    a.cuenta_de_prueba()
        .cambiar(|c| c.organizaciones.estropear(otra.id))
        .await
        .unwrap();
    a.bloquear().await;
    a.desbloquear(&ca.clave).await.unwrap();
    assert_eq!(clave_de(&vista(&a, id).await).as_deref(), Some("cambiada"));
    assert!(a.entrada(id3).await.is_err());
    let lista = a.entradas().await.unwrap();
    assert_eq!((lista.entradas.len(), lista.no_entendidas), (2, 1));
    // Al sincronizar llega la buena y se vuelve a abrir.
    a.sincronizar(true).await.unwrap();
    assert!(a.entrada(id3).await.is_ok());
}

#[test]
#[ignore = "necesita el servidor local"]
fn compartir_en_una_organizacion() {
    en_motor(compartir(false));
}

#[test]
#[ignore = "necesita el servidor local"]
fn compartir_en_una_organizacion_con_cifrado_nuevo() {
    en_motor(compartir(true));
}

#[test]
#[ignore = "necesita el servidor local"]
fn claves_ocultas_y_normas() {
    en_motor(async {
        let (ca, cb) = (registrar(false).await, registrar(false).await);
        let (uno, dos) = (Datos::nueva(), Datos::nueva());
        let a = entrar(&uno.abrir(), &local(), &ca).await;
        let b = entrar(&dos.abrir(), &local(), &cb).await;
        a.sincronizar(true).await.unwrap();
        let o = alta::organizacion(&a, "Con normas").await;
        let sin_claves = Permisos {
            sin_claves: true,
            ..Permisos::default()
        };
        o.anadir(&a, &b, &[(0, sin_claves)]).await;
        let mut n = nueva("oculta", login("secreta"));
        n.organization_id = Some(o.id);
        n.collection_ids = vec![o.colecciones[0]];
        let id = a.crear(n).await.unwrap().id.unwrap();
        b.sincronizar(true).await.unwrap();
        let v = vista(&b, id).await;
        assert!(!v.view_password && v.edit);
        // Al editar otra cosa, la clave que no se ve no se pierde.
        let mut d = v.clone();
        d.name = "con otro nombre".into();
        b.editar(&v, d).await.unwrap();
        a.sincronizar(true).await.unwrap();
        let v = vista(&a, id).await;
        assert_eq!(v.name, "con otro nombre");
        assert_eq!(clave_de(&v).as_deref(), Some("secreta"));

        assert_eq!(b.normas().await, Normas::default());
        o.norma(&a, 3, json!(null)).await;
        o.norma(&a, 5, json!(null)).await;
        o.norma(&a, 6, json!(null)).await;
        b.poner_pin("4821", true).await.unwrap();
        o.norma(&a, 14, json!(null)).await;
        o.norma(&a, 7, json!({ "disableHideEmail": true })).await;
        o.norma(&a, 2, json!({ "minLength": 20, "useSpecial": true }))
            .await;
        a.sincronizar(true).await.unwrap();
        b.sincronizar(true).await.unwrap();
        let n = b.normas().await;
        assert_eq!(n.nada_personal, Some(o.id));
        // El PIN que habia se quita, y no se puede poner otro.
        assert_eq!(b.formas().await.pin, None);
        assert!(b.poner_pin("4821", false).await.is_err());
        b.bloquear().await;
        assert!(b.desbloquear_con_pin("4821").await.is_err() && b.bloqueada());
        b.desbloquear(&cb.clave).await.unwrap();
        assert!(n.sin_envios && n.envios_con_correo);
        let g = n.generador.unwrap();
        assert!(g.min_length == Some(20) && g.use_special == Some(true));
        // Quien manda en la organizacion no tiene esos limites, salvo los del generador.
        let n = a.normas().await;
        assert!(n.nada_personal.is_none() && !n.sin_envios && n.bloqueo.is_none());
        assert!(n.generador.is_some());
    });
}
