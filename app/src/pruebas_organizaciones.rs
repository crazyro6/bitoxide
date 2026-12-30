//! Organizaciones, manejando la app: dueno, carpetas compartidas, permisos y normas.

use nucleo::alta::{self, Permisos};

use super::*;

impl Mesa {
    /// Hace algo con el nucleo fuera de la ventana, como si fuera otro equipo.
    fn fuera<T: Send + 'static>(&self, f: impl Future<Output = T> + Send + 'static) -> T {
        self.motor.block_on(self.motor.spawn(f)).unwrap()
    }

    fn otro_equipo(&self, carpeta: &str, correo: &str, clave: &str) -> Arc<nucleo::Sesion> {
        let datos = self.carpeta.join(carpeta);
        let (correo, clave) = (correo.to_owned(), clave.to_owned());
        self.fuera(async move {
            let n = nucleo::Nucleo::abrir(&datos).unwrap();
            let servidor = nucleo::Servidor::propio(LOCAL).unwrap();
            let r = n.entrar(&servidor, &correo, &clave).await.unwrap();
            let nucleo::Paso::Dentro(s) = r else {
                panic!("no entra")
            };
            s.sincronizar(true).await.unwrap();
            Arc::new(*s)
        })
    }

    fn duenos(&self) -> Vec<String> {
        let todos = self.e().get_duenos();
        todos.iter().map(|d| d.trim().to_owned()).collect()
    }

    /// Elige en el filtro de cajas fuertes.
    fn mirar(&self, nombre: &str) {
        let puesto = self.duenos().iter().position(|d| d == nombre).unwrap();
        self.e().set_dueno(puesto as i32);
        Acciones::get(&self.v).invoke_filtrar();
    }

    /// Cambia un campo del formulario por su clave.
    fn poner(&self, clave: &str, cambio: impl FnOnce(&mut crate::Campo)) {
        for s in self.e().get_formulario().iter() {
            for (i, mut c) in s.campos.iter().enumerate() {
                if c.clave.starts_with(clave) {
                    cambio(&mut c);
                    s.campos.set_row_data(i, c);
                    return self.quieto(30);
                }
            }
        }
        panic!("no esta {clave}");
    }

    fn claves_del_formulario(&self) -> Vec<String> {
        let secciones = self.e().get_formulario();
        let campos = secciones.iter().flat_map(|s| {
            let c: Vec<_> = s.campos.iter().collect();
            c
        });
        campos.map(|c| c.clave.into()).collect()
    }

    fn abrir_entrada(&self, nombre: &str) {
        let filas = self.e().get_filas();
        let f = filas.iter().find(|f| f.nombre == nombre).unwrap();
        Acciones::get(&self.v).invoke_ver(f.id);
        self.esperar("abierta", |m| {
            m.e().get_panel() == "ver" && m.e().get_nombre() == nombre
        });
    }
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn organizaciones_en_pantalla() {
    let m = Mesa::nueva("organizaciones");
    let a = Acciones::get(&m.v);
    let (correo, clave) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    // Sin organizaciones no hay nada de esto en la pantalla.
    assert!(m.duenos().is_empty() && !m.e().get_compartible());
    m.crear("Mía");

    // Esta cuenta es de una organizacion de otra persona: edita en una carpeta, mira en la otra y
    // en la tercera organizacion manda ella.
    let (correo_jefe, clave_jefe) = m.cuenta();
    let jefe = m.otro_equipo("jefe", &correo_jefe, &clave_jefe);
    let yo = m.otro_equipo("yo", &correo, &clave);
    let (j, y) = (jefe.clone(), yo.clone());
    let empresa = m.fuera(async move {
        let o = alta::organizacion(&j, "Empresa").await;
        let lectura = Permisos {
            solo_lectura: true,
            sin_claves: true,
            ..Permisos::default()
        };
        o.anadir(&j, &y, &[(0, Permisos::default()), (1, lectura)])
            .await;
        o
    });
    a.invoke_sincronizar();
    m.esperar("llega la organizacion", |m| {
        m.duenos()
            == [
                "Todas las cajas fuertes",
                "Mi caja fuerte",
                "Empresa",
                "Equipo/Servidores",
                "Principal",
            ]
    });

    // Crear en la carpeta compartida que se esta mirando.
    m.mirar("Principal");
    assert!(m.nombres().is_empty());
    a.invoke_nueva(1);
    m.quieto(50);
    m.escribir("Nombre", "Wifi oficina");
    m.escribir("Contraseña", "clave-wifi");
    m.foto_de("nueva-compartida", PhysicalSize::new(1180, 1000));
    m.pulsar("Guardar");
    m.esperar("guardada", |m| m.nombres() == ["Wifi oficina"]);
    m.esperar("de quien", |m| {
        m.e().get_de_quien() == "Empresa · Principal"
    });
    m.foto("compartida");
    m.mirar("Mi caja fuerte");
    assert_eq!(m.nombres(), ["Mía"]);

    // Cambiar de dueno en el formulario cambia lo que se puede elegir.
    m.mirar("Todas las cajas fuertes");
    a.invoke_nueva(1);
    m.quieto(50);
    m.escribir("Nombre", "Otra");
    let con_carpeta = |m: &Mesa| {
        let c = m.claves_del_formulario();
        c.iter().any(|c| c.starts_with("coleccion."))
    };
    assert!(!con_carpeta(&m));
    m.poner("dueno", |c| c.elegida = 1);
    a.invoke_dueno_cambiado();
    m.quieto(30);
    assert!(con_carpeta(&m));
    m.poner("coleccion.", |c| c.marcado = false);
    m.pulsar("Guardar");
    assert!(m.e().get_problema().contains("al menos una carpeta"));
    m.poner("dueno", |c| c.elegida = 0);
    a.invoke_dueno_cambiado();
    m.quieto(30);
    assert!(!con_carpeta(&m));
    m.pulsar("Guardar");
    m.esperar("guardada", |m| m.nombres().contains(&"Otra".to_owned()));
    m.esperar("propia", |m| m.e().get_panel() == "ver");
    assert_eq!(m.e().get_de_quien(), "");

    // Mover una propia a la organizacion.
    m.abrir_entrada("Mía");
    m.pulsar("Mover a una organización");
    m.quieto(50);
    m.foto("mover");
    m.pulsar("Mover");
    m.aviso("Movido a la organización");
    m.esperar("ya es suya", |m| {
        m.e().get_de_quien() == "Empresa · Principal"
    });
    // Ahora el jefe la ve, y la mete tambien donde esta cuenta solo mira.
    let (j, donde) = (jefe.clone(), empresa.colecciones.clone());
    m.fuera(async move {
        j.sincronizar(true).await.unwrap();
        let todas = j.entradas().await.unwrap().entradas;
        let e = todas.into_iter().find(|e| e.vista.name == "Mía").unwrap();
        j.poner_en_colecciones(&e.vista, donde).await.unwrap();
    });
    m.esperar("en las dos", |m| {
        m.e().get_de_quien().contains("Servidores")
    });
    m.pulsar("Añadir a la carpeta compartida");
    m.quieto(50);
    assert_eq!(m.e().get_compartir_fijas(), "Equipo/Servidores");
    m.foto("carpetas-compartidas");
    m.tecla(Key::Escape);

    // Una que solo se puede mirar, y sin ver la clave.
    let (j, org, donde) = (jefe.clone(), empresa.id, empresa.colecciones[1]);
    m.fuera(async move {
        let v = serde_json::json!({
            "organizationId": org, "collectionIds": [donde], "folderId": null, "name": "Servidor",
            "notes": null, "favorite": false, "reprompt": 0,
            "type": { "login": { "username": "root", "password": "no-se-ve", "uris": null,
                "passwordRevisionDate": null, "totp": "JBSWY3DPEHPK3PXP",
                "autofillOnPageLoad": null, "fido2Credentials": null } },
            "fields": [{ "name": "oculto", "value": "tampoco", "type": 1, "linkedId": null }],
        });
        j.crear(serde_json::from_value(v).unwrap()).await.unwrap();
    });
    m.esperar("llega", |m| m.nombres().contains(&"Servidor".to_owned()));
    m.abrir_entrada("Servidor");
    assert!(m.e().get_solo_lectura().contains("Solo puedes verlo"));
    assert!(m.dato("Contraseña").is_none() && m.dato("oculto").is_none());
    assert!(m.dato("Usuario").is_some());
    assert!(!m.hay("Eliminar") && !m.hay("Clonar"));
    m.foto("solo-lectura");
    a.invoke_a_la_papelera();
    assert_eq!(m.e().get_dialogo(), "");
    let id = m.e().get_elegida();
    m.quitar_avisos();
    a.invoke_copiar_de(id, "clave".into());
    m.quieto(50);
    assert_ne!(m.copiado(), "no-se-ve");
    // La estrella y la carpeta si.
    m.pulsar("Editar");
    m.quieto(50);
    assert_eq!(m.claves_del_formulario(), ["carpeta", "favorita"]);
    m.foto("lo-propio");
    m.poner("favorita", |c| c.marcado = true);
    m.pulsar("Guardar");
    m.esperar("con estrella", |m| {
        m.e().get_panel() == "ver" && m.e().get_favorita()
    });
    assert!(m.e().get_solo_lectura().contains("Solo puedes verlo"));

    // Clonar una de la organizacion la deja en la organizacion.
    m.abrir_entrada("Wifi oficina");
    m.pulsar("Clonar");
    m.quieto(50);
    assert_eq!(m.claves_del_formulario()[0], "nombre");
    m.pulsar("Guardar");
    m.esperar("clonada", |m| {
        m.nombres().contains(&"Wifi oficina - Clonar".to_owned())
    });
    m.esperar("con lo mismo", |m| {
        m.e().get_de_quien() == "Empresa · Principal"
    });
    a.invoke_copiar("clave".into());
    assert_eq!(m.copiado(), "clave-wifi");

    // Normas: nada personal, sin Send y claves de 20.
    let j = jefe.clone();
    m.fuera(async move {
        for (tipo, datos) in [
            (3, serde_json::Value::Null),
            (5, serde_json::Value::Null),
            (6, serde_json::Value::Null),
            (
                2,
                serde_json::json!({ "minLength": 20, "useSpecial": true }),
            ),
        ] {
            empresa.norma(&j, tipo, datos).await;
        }
    });
    a.invoke_sincronizar();
    m.esperar("normas", |m| {
        m.e().get_sin_envios() && m.e().get_norma_generador()
    });
    a.invoke_envio_nuevo(false);
    m.quieto(50);
    assert_ne!(m.e().get_panel(), "envio");
    a.invoke_importar_abrir();
    assert_eq!(m.e().get_dialogo(), "");
    a.invoke_nueva(1);
    m.quieto(50);
    m.poner("dueno", |c| {
        assert_eq!(c.opciones.row_count(), 1);
        assert_eq!(c.opciones.row_data(0).unwrap(), "Empresa");
    });
    a.invoke_cerrar_panel();
    a.invoke_generador("".into(), "".into());
    m.e().set_largo(8);
    a.invoke_generar();
    m.esperar("larga", |m| m.e().get_generado().chars().count() == 20);
    assert!(m.e().get_signos());
    m.foto("norma-generador");
    m.tecla(Key::Escape);

    // Bloquear lo borra todo de la pantalla.
    a.invoke_bloquear();
    m.quieto(50);
    assert!(m.duenos().is_empty() && m.nombres().is_empty() && m.e().get_de_quien() == "");
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn cerrar_por_inactividad() {
    let m = Mesa::nueva("inactividad");
    let a = Acciones::get(&m.v);
    let (uno, _) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    a.invoke_cuenta_anadir();
    m.quieto(50);
    let (dos, clave_dos) = m.dentro();
    m.esperar("apuntada", |m| m.activa() == dos);
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");

    // Un plazo a medida.
    a.invoke_ver_ajustes();
    m.quieto(50);
    m.e().set_ajuste_bloqueo(crate::ajustes::A_MEDIDA);
    m.e().set_ajuste_minutos(7);
    a.invoke_guardar_ajustes();
    m.quieto(50);
    m.foto("ajustes");
    m.tecla(Key::Escape);
    let pasados = |minutos: u64| sistema::reloj() + Duration::from_secs(minutos * 60);
    m.app.vigilar_inactividad(pasados(6), None);
    assert_eq!(m.abiertas(), 2);
    // La organizacion de la que no se ve pide menos: solo se bloquea esa.
    let usuario = m.app.cuentas.borrow().iter().find_map(|c| {
        let s = c.sesion.as_ref()?;
        (Some(s.usuario()) != m.app.sesion().map(|s| s.usuario())).then(|| s.usuario())
    });
    let corto = nucleo::Bloqueo {
        minutos: Some(5),
        cerrar_sesion: false,
        con_windows: false,
    };
    m.app.limitar_cuenta(usuario.unwrap(), Some(corto));
    m.app.vigilar_inactividad(pasados(6), None);
    m.esperar("una", |m| m.abiertas() == 1);
    assert_eq!(m.e().get_pantalla(), "boveda");

    // Al bloquear Windows, y no por tiempo. Suspender es otra opcion.
    let desbloquear = || {
        a.invoke_desbloquear(clave_dos.as_str().into());
        m.esperar("abierta", |m| m.e().get_pantalla() == "boveda");
    };
    m.e().set_ajuste_bloqueo(crate::ajustes::A_MEDIDA + 3);
    a.invoke_guardar_ajustes();
    m.app.vigilar_inactividad(pasados(600), None);
    m.app.con_windows(sistema::Momento::Suspendido);
    m.app.con_windows(sistema::Momento::Inactivo);
    m.quieto(50);
    assert_eq!(m.e().get_pantalla(), "boveda");
    m.app.con_windows(sistema::Momento::Bloqueado);
    m.esperar("bloqueada", |m| m.abiertas() == 0);
    assert_eq!(m.e().get_pantalla(), "bloqueo");
    desbloquear();
    // Si lo pide la organizacion, da igual lo elegido.
    m.e().set_ajuste_bloqueo(crate::ajustes::A_MEDIDA);
    a.invoke_guardar_ajustes();
    m.app.con_windows(sistema::Momento::Bloqueado);
    m.quieto(50);
    assert_eq!(m.e().get_pantalla(), "boveda");
    let activa = m.app.sesion().unwrap().usuario();
    let con_windows = nucleo::Bloqueo {
        minutos: None,
        cerrar_sesion: false,
        con_windows: true,
    };
    m.app.limitar_cuenta(activa, Some(con_windows));
    m.app.con_windows(sistema::Momento::Bloqueado);
    m.esperar("bloqueada", |m| m.abiertas() == 0);
    m.app.limitar_cuenta(activa, None);
    desbloquear();

    // Cerrar la sesion en vez de bloquear: la bloqueada se queda como esta.
    m.e().set_ajuste_al_bloquear(1);
    a.invoke_guardar_ajustes();
    m.app.vigilar_inactividad(pasados(8), None);
    m.esperar("queda la otra", |m| {
        m.e().get_cuentas().iter().count() == 1 && m.activa() == uno
    });
    assert_eq!(m.e().get_pantalla(), "bloqueo");
}
