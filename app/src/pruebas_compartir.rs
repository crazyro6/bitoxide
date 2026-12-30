//! Archivar, adjuntos, envios y varias cuentas, manejando la app.

use super::*;

impl Mesa {
    fn elige(&self, ruta: &Path) {
        *self.app.archivo_de_prueba.borrow_mut() = Some(ruta.to_owned());
    }

    fn adjuntos(&self) -> Vec<String> {
        let todos = self.e().get_adjuntos();
        todos.iter().map(|a| a.nombre.into()).collect()
    }

    fn envios(&self) -> Vec<String> {
        let todos = self.e().get_envios();
        todos.iter().map(|a| a.nombre.into()).collect()
    }

    /// Crea una entrada desde el formulario.
    pub(super) fn crear(&self, nombre: &str) {
        Acciones::get(&self.v).invoke_nueva(1);
        self.quieto(50);
        self.escribir("Nombre", nombre);
        self.pulsar("Guardar");
        self.esperar("guardada", |m| {
            m.e().get_panel() == "ver" && !m.e().get_ocupado()
        });
        self.esperar("en la lista", |m| m.nombres().contains(&nombre.to_owned()));
    }

    pub(super) fn activa(&self) -> String {
        let todas = self.e().get_cuentas();
        let c = todas.iter().find(|c| c.activa);
        c.map(|c| c.correo.into()).unwrap_or_default()
    }

    pub(super) fn abiertas(&self) -> usize {
        let todas = self.e().get_cuentas();
        todas.iter().filter(|c| c.abierta).count()
    }

    fn ir_a_cuenta(&self, correo: &str) {
        let todas = self.e().get_cuentas();
        let c = todas.iter().find(|c| c.correo == correo).unwrap();
        Acciones::get(&self.v).invoke_cuenta_cambiar(c.id);
        self.esperar("la otra cuenta", |m| {
            m.activa() == correo && m.e().get_pantalla() != "cargando"
        });
    }
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn archivar_adjuntar_y_enviar() {
    let m = Mesa::nueva("enviar");
    let (correo, clave) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    let a = Acciones::get(&m.v);
    m.crear("Banco");
    m.esperar("premium", |m| m.e().get_premium());

    // Un adjunto, con un nombre que Windows no admite entero.
    let papel = m.carpeta.join("factura ñ.pdf");
    let datos: Vec<u8> = (0..200_000u32).map(|n| (n * 7 % 251) as u8).collect();
    std::fs::write(&papel, &datos).unwrap();
    m.pulsar("Añadir adjunto");
    m.quieto(100);
    assert!(m.adjuntos().is_empty() && !m.e().get_ocupado());
    m.elige(&papel);
    m.pulsar("Añadir adjunto");
    m.esperar("adjunto", |m| m.adjuntos() == ["factura ñ.pdf"]);
    m.aviso("El adjunto se ha guardado.");
    assert_eq!(m.e().get_dialogo(), "");
    m.foto("adjunto");
    m.elige(&papel);
    m.pulsar("Añadir adjunto");
    m.esperar("repetido", |m| {
        m.e().get_problema().contains("ya tiene un adjunto")
    });
    m.foto("adjunto-repetido");
    let bajado = m.carpeta.join("bajado.pdf");
    m.elige(&bajado);
    m.pulsar("Descargar factura ñ.pdf");
    m.aviso("Archivo guardado");
    assert_eq!(std::fs::read(&bajado).unwrap(), datos);
    assert_eq!(m.e().get_problema(), "");
    assert!(m.e().get_filas().iter().all(|f| f.adjuntos));
    // Con adjuntos, la entrada se sigue pudiendo editar y los conserva.
    m.quitar_avisos();
    m.pulsar("Editar");
    m.escribir("Nombre", "Banco nuevo");
    m.pulsar("Guardar");
    m.aviso("Guardado");
    m.esperar("sigue", |m| m.adjuntos().len() == 1);
    m.pulsar("Eliminar archivo adjunto factura ñ.pdf");
    m.foto("adjunto-borrar");
    a.invoke_confirmar();
    m.esperar("sin adjuntos", |m| m.adjuntos().is_empty());
    m.aviso("Adjunto eliminado");

    // Archivar y volver.
    m.pulsar("Archivar");
    assert_eq!(m.e().get_dialogo(), "pregunta");
    m.foto("archivar");
    m.pulsar("Cancelar");
    assert_eq!(m.nombres(), ["Banco nuevo"]);
    m.pulsar("Archivar");
    a.invoke_confirmar();
    m.aviso("Elemento archivado");
    m.esperar("fuera de la lista", |m| m.nombres().is_empty());
    a.invoke_ir_a("archivo".into());
    m.esperar("en el archivo", |m| m.nombres() == ["Banco nuevo"]);
    a.invoke_ver(m.e().get_filas().row_data(0).unwrap().id);
    m.esperar("abierta", |m| m.e().get_panel() == "ver");
    m.foto("archivada");
    m.pulsar("Desarchivar");
    m.aviso("Elemento desarchivado");
    m.esperar("vacio", |m| m.nombres().is_empty());

    // Envio de texto. Primero, lo que no deja seguir.
    a.invoke_ir_a("envios".into());
    m.foto("send-vacio");
    a.invoke_envio_nuevo(false);
    m.quieto(50);
    m.pulsar("Guardar");
    assert_eq!(m.e().get_problema(), "Falta el nombre.");
    m.escribir("Nombre", "Clave del wifi");
    m.pulsar("Guardar");
    assert!(m.e().get_problema().contains("Falta el texto"));
    m.e().set_envio_texto("wifi ñ 🔐".into());
    m.e().set_envio_quien(2);
    m.quieto(50);
    m.pulsar("Guardar");
    assert_eq!(m.e().get_problema(), "Falta la contraseña del Send.");
    m.escribir("Contraseña", "abre");
    m.escribir("Limitar visualizaciones", "0");
    m.pulsar("Guardar");
    assert!(m.e().get_problema().contains("mayor que cero"));
    m.escribir("Limitar visualizaciones", "3");
    m.foto_de("send-nuevo", PhysicalSize::new(1180, 1250));
    // Salir sin guardar pregunta antes.
    m.pulsar("Cancelar");
    assert_eq!(m.e().get_dialogo(), "pregunta");
    a.invoke_cancelar();
    m.pulsar("Guardar");
    m.aviso("Send creado");
    let enlace = m.e().get_envio_enlace();
    assert!(
        enlace.starts_with("http://127.0.0.1:8087/#/send/"),
        "{enlace}"
    );
    assert_eq!(m.e().get_envio_clave(), "");
    m.esperar("en la lista", |m| m.envios() == ["Clave del wifi"]);
    m.pulsar("Copiar enlace");
    assert_eq!(m.copiado(), enlace.as_str());
    m.foto_de("send-creado", PhysicalSize::new(1180, 1350));

    // Modificar, y quitar la contrasena.
    m.escribir("Nombre", "Wifi de casa");
    m.e().set_envio_plazo(1);
    m.pulsar("Guardar");
    m.aviso("Send editado");
    m.esperar("cambiado", |m| m.envios() == ["Wifi de casa"]);
    let detalle = m.e().get_envios().row_data(0).unwrap().detalle;
    assert!(detalle.contains("Con contraseña"), "{detalle}");
    assert_eq!(m.e().get_envio_enlace(), enlace);
    m.quitar_avisos();
    m.pulsar("Eliminar contraseña");
    a.invoke_confirmar();
    m.aviso("Send editado");
    assert_eq!(m.e().get_envio_protegido(), 0);
    m.esperar("sin clave", |m| {
        !m.e()
            .get_envios()
            .row_data(0)
            .unwrap()
            .detalle
            .contains("Con contraseña")
    });

    // Otro equipo lo cambia mientras se esta escribiendo: se avisa y no se pisa.
    m.quitar_avisos();
    m.escribir("Nombre", "lo mio");
    let otro = m.carpeta.join("otro-equipo");
    let cambiar = async move {
        let n = nucleo::Nucleo::abrir(&otro).unwrap();
        let servidor = nucleo::Servidor::propio(LOCAL).unwrap();
        let nucleo::Paso::Dentro(s) = n.entrar(&servidor, &correo, &clave).await.unwrap() else {
            panic!("no entra")
        };
        s.sincronizar(true).await.unwrap();
        let v = s.envios().await.unwrap().envios.remove(0).vista;
        let cambio = nucleo::envio::SendEditRequest {
            name: "lo del otro".into(),
            notes: None,
            view_type: nucleo::envio::SendViewType::Text(v.text.clone().unwrap()),
            max_access_count: None,
            disabled: false,
            hide_email: false,
            deletion_date: v.deletion_date,
            expiration_date: v.expiration_date,
            auth: nucleo::envio::AuthEdit::Preserve,
        };
        s.editar_envio(&v, cambio).await.unwrap();
    };
    m.motor.block_on(m.motor.spawn(cambiar)).unwrap();
    m.esperar("llega a la lista", |m| m.envios() == ["lo del otro"]);
    assert_eq!(m.e().get_envio_nombre(), "lo mio");
    m.pulsar("Guardar");
    m.esperar("conflicto", |m| m.e().get_conflicto());
    m.foto("send-conflicto");
    a.invoke_ver_nueva();
    a.invoke_confirmar();
    m.esperar("lo suyo", |m| {
        !m.e().get_conflicto() && m.e().get_envio_nombre() == "lo del otro"
    });
    assert_eq!(m.e().get_problema(), "");
    m.escribir("Nombre", "Wifi de casa");
    m.pulsar("Guardar");
    m.aviso("Send editado");

    // De archivo.
    a.invoke_envio_nuevo(true);
    m.quieto(50);
    m.escribir("Nombre", "Factura");
    m.pulsar("Guardar");
    assert!(m.e().get_problema().contains("Elige el archivo"));
    m.elige(&papel);
    m.pulsar("Elegir archivo");
    m.esperar("elegido", |m| {
        m.e().get_envio_archivo() == "factura ñ.pdf (195.3 KB)"
    });
    m.pulsar("Guardar");
    m.esperar("subido", |m| m.envios() == ["Factura", "Wifi de casa"]);
    assert_eq!(m.e().get_dialogo(), "");
    m.lienzo.set_size(PhysicalSize::new(1180, 760));
    m.quieto(50);
    m.pulsar("Nuevo Send");
    m.foto("send-lista");
    m.tecla(Key::Escape);
    m.e().set_texto_envios("fact".into());
    a.invoke_filtrar_envios();
    assert_eq!(m.envios(), ["Factura"]);
    m.e().set_texto_envios("".into());
    a.invoke_filtrar_envios();

    // El generador escribe en el envio.
    a.invoke_envio_nuevo(false);
    m.quieto(50);
    m.e().set_envio_quien(2);
    m.quieto(50);
    m.pulsar("Generar contraseña");
    m.esperar("generada", |m| m.e().get_generado() != "");
    let g = m.e().get_generado();
    a.invoke_usar_generado();
    assert_eq!(m.e().get_envio_clave(), g);
    // Bloquear lo borra todo de la pantalla.
    a.invoke_bloquear();
    m.quieto(50);
    assert_eq!(m.e().get_envio_clave(), "");
    assert!(m.envios().is_empty() && m.e().get_envio_enlace() == "");
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn varias_cuentas() {
    let m = Mesa::nueva("cuentas");
    let a = Acciones::get(&m.v);
    let (uno, clave_uno) = m.dentro();
    m.crear("de la primera");
    m.esperar("apuntada", |m| m.activa() == uno);

    // Anadir otra. Cancelar vuelve a la que habia, sin volver a pedir la contrasena.
    a.invoke_cuenta_anadir();
    m.quieto(50);
    assert_eq!(m.e().get_pantalla(), "entrar");
    assert!(m.nombres().is_empty() && m.e().get_correo() == "");
    m.foto("anadir");
    m.pulsar("Cancelar");
    m.esperar("de vuelta", |m| m.nombres() == ["de la primera"]);
    a.invoke_cuenta_anadir();
    m.quieto(50);
    // La misma no se puede anadir dos veces.
    m.e().set_donde(2);
    m.e().set_con_que(0);
    m.quieto(50);
    m.escribir("Correo electrónico", &uno.to_uppercase());
    m.escribir("Contraseña maestra", &clave_uno);
    m.pulsar("Entrar");
    m.esperar("repetida", |m| {
        m.e().get_problema().contains("ya está en este equipo")
    });
    let (dos, clave_dos) = m.dentro();
    m.esperar("apuntada", |m| m.activa() == dos);
    m.quieto(300);
    assert!(m.nombres().is_empty());
    m.crear("de la segunda");
    assert_eq!(m.abiertas(), 2);

    // Ir y volver: cada una lo suyo.
    m.ir_a_cuenta(&uno);
    assert_eq!(m.e().get_pantalla(), "boveda");
    m.esperar("lo suyo", |m| m.nombres() == ["de la primera"]);
    m.lienzo.set_size(PhysicalSize::new(1180, 760));
    m.quieto(50);
    m.pulsar("Cambiar cuenta");
    m.foto("lista-de-cuentas");
    m.tecla(Key::Escape);
    // Con algo a medio escribir, pregunta.
    a.invoke_nueva(1);
    m.quieto(50);
    m.escribir("Nombre", "a medias");
    let otra = m.e().get_cuentas().iter().find(|c| !c.activa).unwrap().id;
    a.invoke_cuenta_cambiar(otra);
    assert_eq!(
        (m.e().get_dialogo(), m.activa()),
        ("pregunta".into(), uno.clone())
    );
    a.invoke_confirmar();
    m.esperar("cambiada", |m| m.nombres() == ["de la segunda"]);
    assert_eq!(m.e().get_panel(), "");

    // Un cambio desde otro equipo llega tambien a la que no se ve.
    let otro = m.carpeta.join("otro-equipo");
    let (correo, clave) = (uno.clone(), clave_uno.clone());
    let tarea = m.motor.spawn(async move {
        let n = nucleo::Nucleo::abrir(&otro).unwrap();
        let servidor = nucleo::Servidor::propio(LOCAL).unwrap();
        let nucleo::Paso::Dentro(s) = n.entrar(&servidor, &correo, &clave).await.unwrap() else {
            panic!("no entra")
        };
        s.crear_carpeta("desde fuera").await.unwrap();
        Arc::new(*s)
    });
    let s = m.motor.block_on(tarea).unwrap();
    let suya = |m: &Mesa| {
        let cuentas = m.app.cuentas.borrow();
        let c = cuentas.iter().find(|c| c.usuario == s.usuario()).unwrap();
        c.sesion.clone().unwrap()
    };
    m.esperar("llega sola", |m| {
        let s = suya(m);
        let leer = m
            .motor
            .spawn(async move { s.carpetas().await.unwrap().len() });
        m.motor.block_on(leer).unwrap() == 1
    });

    // Bloquear una no bloquea la otra. Por no tocar el equipo, si.
    a.invoke_bloquear();
    m.esperar("bloqueada", |m| m.abiertas() == 1);
    m.lienzo.set_size(PhysicalSize::new(1180, 760));
    m.quieto(50);
    m.pulsar("Cambiar cuenta");
    m.foto("bloqueo");
    m.tecla(Key::Escape);
    m.ir_a_cuenta(&uno);
    assert_eq!(m.e().get_pantalla(), "boveda");
    let mucho = sistema::reloj() + Duration::from_secs(5 * 3600);
    m.app.vigilar_inactividad(mucho, None);
    m.esperar("todas", |m| m.abiertas() == 0);
    assert_eq!(m.e().get_pantalla(), "bloqueo");
    m.ir_a_cuenta(&dos);
    assert_eq!(m.e().get_pantalla(), "bloqueo");
    m.escribir("Contraseña maestra", &clave_uno);
    m.pulsar("Desbloquear");
    m.esperar("no es la suya", |m| m.e().get_problema() != "");
    m.escribir("Contraseña maestra", &clave_dos);
    m.pulsar("Desbloquear");
    m.esperar("abierta", |m| m.nombres() == ["de la segunda"]);

    // Cierran la sesion de la que no se ve desde otro equipo.
    m.ir_a_cuenta(&uno);
    m.escribir("Contraseña maestra", &clave_uno);
    m.pulsar("Desbloquear");
    m.esperar("abierta", |m| m.nombres() == ["de la primera"]);
    m.ir_a_cuenta(&dos);
    let (s, clave) = (s.clone(), clave_uno.clone());
    let echar = async move { nucleo::alta::echar_a_todos(&s, &clave).await };
    m.motor.block_on(m.motor.spawn(echar)).unwrap();
    m.esperar("ya no esta", |m| m.e().get_cuentas().iter().count() == 1);
    assert_eq!(
        (m.activa(), m.nombres()),
        (dos.clone(), vec!["de la segunda".to_owned()])
    );
    assert!(m.e().get_aviso().starts_with(&*uno));

    // Hasta cinco. Al cerrar la sesion de una se pasa a otra.
    for _ in 0..4 {
        a.invoke_cuenta_anadir();
        m.quieto(30);
        m.dentro();
        m.quieto(200);
    }
    a.invoke_cuenta_anadir();
    assert!(m.e().get_aviso().contains("cinco cuentas") && !m.e().get_caben_mas());
    assert_eq!(m.e().get_pantalla(), "boveda");
    let ultima = m.activa();
    m.lienzo.set_size(PhysicalSize::new(1180, 760));
    m.quieto(50);
    m.pulsar("Cambiar cuenta");
    m.foto("cinco");
    m.tecla(Key::Escape);
    a.invoke_cerrar_sesion();
    a.invoke_confirmar();
    m.esperar("cuatro", |m| m.e().get_cuentas().iter().count() == 4);
    m.esperar("en otra", |m| {
        m.activa() != "" && m.e().get_pantalla() == "boveda"
    });
    assert_ne!(m.activa(), ultima);
}
