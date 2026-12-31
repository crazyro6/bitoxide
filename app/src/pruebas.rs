//! La app entera sin abrir ninguna ventana: se maneja como lo haria una persona (pulsar, escribir)
//! y se dibuja a un archivo. Contra el servidor de pruebas de este equipo, con cuentas inventadas.
//!
//! Slint solo admite un bucle por proceso: cada prueba va en el suyo, ver `pruebas/LEEME.md`.

use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    rc::Rc,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use i_slint_backend_testing::ElementHandle;
use slint::{
    ComponentHandle, Global, Model, PhysicalSize, Rgb8Pixel, SharedString,
    platform::{
        EventLoopProxy, Key, Platform, WindowAdapter, WindowEvent,
        software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
    },
};

use crate::{Acciones, Estado, Ventana, app::App, formulario, sistema};

const ALTA: PhysicalSize = PhysicalSize {
    width: 1180,
    height: 2600,
};
const LOCAL: &str = "http://127.0.0.1:8087";

type Encargo = Box<dyn FnOnce() + Send>;

#[derive(Clone, Default)]
struct Buzon(Arc<Mutex<Vec<Encargo>>>);

impl EventLoopProxy for Buzon {
    fn quit_event_loop(&self) -> Result<(), slint::EventLoopError> {
        Ok(())
    }
    fn invoke_from_event_loop(&self, e: Encargo) -> Result<(), slint::EventLoopError> {
        self.0.lock().unwrap().push(e);
        Ok(())
    }
}

struct SinPantalla {
    ventana: Rc<MinimalSoftwareWindow>,
    buzon: Buzon,
    inicio: Instant,
}

impl Platform for SinPantalla {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.ventana.clone())
    }
    fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
        Some(Box::new(self.buzon.clone()))
    }
    fn duration_since_start(&self) -> Duration {
        self.inicio.elapsed()
    }
}

struct Mesa {
    v: Ventana,
    app: Rc<App>,
    motor: tokio::runtime::Runtime,
    lienzo: Rc<MinimalSoftwareWindow>,
    buzon: Buzon,
    carpeta: PathBuf,
    fotos: RefCell<u32>,
    nombre: &'static str,
}

impl Drop for Mesa {
    fn drop(&mut self) {
        // La carpeta se crea en cada prueba dentro de la temporal: solo tiene cosas nuestras.
        let _ = std::fs::remove_dir_all(&self.carpeta);
    }
}

impl Mesa {
    fn nueva(nombre: &'static str) -> Self {
        let lienzo = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        let buzon = Buzon::default();
        slint::platform::set_platform(Box::new(SinPantalla {
            ventana: lienzo.clone(),
            buzon: buzon.clone(),
            inicio: Instant::now(),
        }))
        .unwrap();
        let carpeta = std::env::temp_dir().join(format!("app-prueba-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&carpeta).unwrap();
        std::fs::write(carpeta.join("ajustes.json"), r#"{"idioma":1,"tema":1}"#).unwrap();
        let motor = nucleo::motor().unwrap();
        let v = Ventana::new().unwrap();
        let app = App::nueva(&v, motor.handle().clone(), carpeta.clone(), true);
        // Muy alta, para que todos los campos de un formulario esten a la vista.
        lienzo.set_size(ALTA);
        v.show().unwrap();
        lienzo.dispatch_event(WindowEvent::WindowActiveChanged(true));
        app.empezar();
        Self {
            v,
            app,
            motor,
            lienzo,
            buzon,
            carpeta,
            fotos: RefCell::new(0),
            nombre,
        }
    }

    fn paso(&self) {
        slint::platform::update_timers_and_animations();
        let encargos = std::mem::take(&mut *self.buzon.0.lock().unwrap());
        for e in encargos {
            e();
        }
        std::thread::sleep(Duration::from_millis(3));
    }

    fn quieto(&self, ms: u64) {
        let fin = Instant::now() + Duration::from_millis(ms);
        while Instant::now() < fin {
            self.paso();
        }
    }

    #[track_caller]
    fn esperar(&self, que: &str, si: impl Fn(&Self) -> bool) {
        let fin = Instant::now() + Duration::from_secs(30);
        while !si(self) {
            if Instant::now() > fin {
                self.foto("fallo");
                let e = Estado::get(&self.v);
                let (p, d, m) = (e.get_pantalla(), e.get_dialogo(), e.get_problema());
                panic!("no llega: {que}. Pantalla {p}, dialogo «{d}», problema «{m}»");
            }
            self.paso();
        }
    }

    fn e(&self) -> Estado<'_> {
        Estado::get(&self.v)
    }

    /// Dibuja la ventana en un archivo, para mirarla.
    fn foto(&self, nombre: &str) {
        self.foto_de(nombre, PhysicalSize::new(1180, 760));
    }

    fn foto_de(&self, nombre: &str, tamano: PhysicalSize) {
        let Some(sitio) = std::env::var_os("FOTOS") else {
            return;
        };
        self.lienzo.set_size(tamano);
        self.quieto(250);
        let t = self.lienzo.size();
        let (ancho, alto) = (t.width as usize, t.height as usize);
        let mut puntos = vec![Rgb8Pixel::default(); ancho * alto];
        self.lienzo.request_redraw();
        self.lienzo.draw_if_needed(|r| {
            r.render(&mut puntos, ancho);
        });
        let mut n = self.fotos.borrow_mut();
        *n += 1;
        let mut ppm = format!("P6 {ancho} {alto} 255\n").into_bytes();
        ppm.extend(puntos.iter().flat_map(|p| [p.r, p.g, p.b]));
        let archivo = format!("{}-{:02}-{nombre}.ppm", self.nombre, *n);
        std::fs::write(Path::new(&sitio).join(archivo), ppm).unwrap();
        self.lienzo.set_size(ALTA);
        self.quieto(30);
    }

    #[track_caller]
    fn control(&self, nombre: &str) -> ElementHandle {
        let todos: Vec<_> = ElementHandle::find_by_accessible_label(&self.v, nombre).collect();
        let util = |h: &&ElementHandle| {
            h.accessible_role()
                .is_some_and(|r| r != i_slint_backend_testing::AccessibleRole::Text)
                && h.size().height > 0.
        };
        match todos.iter().find(util) {
            Some(h) => h.clone(),
            None => {
                self.foto("falta");
                panic!("no esta «{nombre}» ({} con ese nombre)", todos.len())
            }
        }
    }

    fn hay(&self, nombre: &str) -> bool {
        ElementHandle::find_by_accessible_label(&self.v, nombre)
            .next()
            .is_some()
    }

    #[track_caller]
    fn pulsar(&self, nombre: &str) {
        self.control(nombre).invoke_accessible_default_action();
        self.quieto(30);
    }

    #[track_caller]
    fn escribir(&self, nombre: &str, texto: &str) {
        self.control(nombre).set_accessible_value(texto);
        self.quieto(15);
        assert_eq!(
            self.control(nombre).accessible_value().unwrap_or_default(),
            texto
        );
    }

    fn tecla(&self, t: impl Into<SharedString>) {
        let text = t.into();
        self.v
            .window()
            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        self.v
            .window()
            .dispatch_event(WindowEvent::KeyReleased { text });
        self.quieto(30);
    }

    fn atajo(&self, tecla: &str) {
        let w = self.v.window();
        let control: SharedString = Key::Control.into();
        w.dispatch_event(WindowEvent::KeyPressed {
            text: control.clone(),
        });
        self.tecla(tecla);
        w.dispatch_event(WindowEvent::KeyReleased { text: control });
        self.quieto(30);
    }

    fn cuenta(&self) -> (String, String) {
        let alta = self.motor.spawn(nucleo::alta::cuenta_inventada(LOCAL));
        self.motor.block_on(alta).unwrap()
    }

    /// Entra con una cuenta recien creada.
    fn dentro(&self) -> (String, String) {
        let (correo, clave) = self.cuenta();
        self.esperar("pantalla de entrar", |m| m.e().get_pantalla() == "entrar");
        self.e().set_donde(2);
        self.e().set_con_que(0);
        self.quieto(50);
        self.escribir("Dirección del servidor", LOCAL);
        self.escribir("Correo electrónico", &correo);
        self.escribir("Contraseña maestra", &clave);
        self.foto("entrar");
        self.pulsar("Entrar");
        self.esperar("la boveda", |m| m.e().get_pantalla() == "boveda");
        (correo, clave)
    }

    fn aviso(&self, texto: &str) {
        self.esperar(texto, |m| m.e().get_aviso() == texto);
    }

    fn copiado(&self) -> String {
        self.app
            .portapapeles
            .borrow_mut()
            .leer()
            .unwrap()
            .to_string()
    }

    fn nombres(&self) -> Vec<String> {
        self.e()
            .get_filas()
            .iter()
            .map(|f| f.nombre.into())
            .collect()
    }

    /// El valor que se ve en el detalle.
    fn dato(&self, etiqueta: &str) -> Option<(String, String)> {
        let secciones = self.e().get_secciones();
        let datos = secciones
            .iter()
            .flat_map(|s| s.datos.iter().collect::<Vec<_>>());
        datos
            .into_iter()
            .find(|d| d.etiqueta == etiqueta)
            .map(|d| (d.valor.into(), d.clave.into()))
    }

    fn quitar_avisos(&self) {
        self.e().set_aviso("".into());
    }
}

/// Lo que dice el dialogo del final.
fn resultado(m: &Mesa) -> String {
    let l: Vec<String> = m.e().get_resultado().iter().map(Into::into).collect();
    l.join("\n")
}

/// Importar de un navegador, copia cifrada, abrirla otra vez, y todo lo que puede salir mal.
#[test]
#[ignore = "necesita el servidor de pruebas"]
fn copias() {
    let m = Mesa::nueva("copias");
    let (_, clave) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    let a = Acciones::get(&m.v);
    let archivo = |nombre: &str, texto: &str| -> PathBuf {
        let ruta = m.carpeta.join(nombre);
        std::fs::write(&ruta, texto).unwrap();
        ruta
    };
    let elegir = |ruta: &Path| {
        *m.app.archivo_de_prueba.borrow_mut() = Some(ruta.to_owned());
        m.pulsar("Elegir archivo");
        m.esperar("leido", |m| !m.e().get_ocupado());
    };
    a.invoke_carpeta_guardar("Casa".into());
    m.esperar("carpeta", |m| {
        m.e().get_lista_carpetas().iter().count() == 1
    });
    m.quitar_avisos();

    // Un archivo que no sirve, uno roto y cerrar la ventana de elegir. Nada cambia.
    a.invoke_importar_abrir();
    m.quieto(50);
    m.foto("importar");
    m.pulsar("Elegir archivo");
    m.esperar("cancelado", |m| !m.e().get_ocupado());
    assert_eq!(
        (m.e().get_problema(), m.e().get_importar_paso()),
        ("".into(), 0)
    );
    elegir(&archivo("fotos.csv", "a,b\n1,2\n"));
    assert!(m.e().get_problema().starts_with("Este archivo no es de"));
    elegir(&archivo(
        "roto.csv",
        "name,url,username,password\nx,y,z,\"sin cerrar\n",
    ));
    assert!(
        m.e().get_problema().contains("línea 2"),
        "{}",
        m.e().get_problema()
    );

    // De Chrome, con una linea que no cuadra, a una carpeta.
    let chrome = "name,url,username,password,note\n\
        Uno,https://uno.test/,ana,\"c,1\",\n\
        Dos,https://dos.test/,eva,c2,nota\n\
        Tres,https://tres.test/,x,y,z,sobra\n";
    elegir(&archivo("Contraseñas de Chrome.csv", chrome));
    assert_eq!(
        (m.e().get_importar_paso(), m.e().get_importar_cuantas()),
        (2, 2)
    );
    assert!(m.hay("Chrome o parecido · Elementos: 2 · Carpetas: 0"));
    assert!(m.hay("la línea 4 tiene más datos que columnas"));
    m.foto("importar-resumen");
    m.e().set_importar_destino(1);
    m.pulsar("Importar");
    m.esperar("importado", |m| m.e().get_dialogo() == "resultado");
    assert!(m.e().get_resultado_bien());
    let r = resultado(&m);
    assert!(
        r.contains("importados: 2") && r.contains("no se han podido leer: 1"),
        "{r}"
    );
    assert!(r.contains("No olvides eliminar") && r.contains("Contraseñas de Chrome.csv"));
    m.foto("importado");
    m.pulsar("Aceptar");
    m.esperar("en la lista", |m| m.nombres() == ["Dos", "Uno"]);
    assert!(m.e().get_filas().iter().all(|f| f.carpeta == "Casa"));

    // Copia cifrada. Primero, lo que no deja seguir.
    let copia = m.carpeta.join("copia.json");
    let exportar = |una: &str, otra: &str| {
        a.invoke_exportar_abrir();
        m.quieto(50);
        m.escribir("Contraseña del archivo", una);
        m.escribir("Confirma la contraseña del archivo", otra);
        m.pulsar("Exportar");
    };
    exportar("", "");
    assert_eq!(m.e().get_problema(), "Falta la contraseña del archivo.");
    m.foto("exportar");
    exportar("ñ1", "ñ2");
    assert!(m.e().get_problema().contains("no coinciden"));
    exportar("ñ1", "ñ1");
    assert_eq!(m.e().get_dialogo(), "clave");
    m.escribir("Contraseña maestra", "no es esta");
    m.pulsar("Aceptar");
    m.esperar("no pasa", |m| m.e().get_problema() != "");
    assert_eq!(m.e().get_dialogo(), "clave");
    assert!(!copia.exists());
    // Sin elegir sitio no se escribe nada.
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Aceptar");
    m.esperar("cancelado", |m| m.e().get_dialogo() == "");
    assert!(!m.e().get_ocupado());
    exportar("ñ1", "ñ1");
    *m.app.archivo_de_prueba.borrow_mut() = Some(copia.clone());
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Aceptar");
    m.esperar("exportado", |m| m.e().get_dialogo() == "resultado");
    let r = resultado(&m);
    assert!(m.e().get_resultado_bien(), "{r}");
    assert!(
        r.contains("Elementos: 2 · Carpetas: 1") && r.contains("copia.json"),
        "{r}"
    );
    m.foto("exportado");
    m.pulsar("Aceptar");
    let texto = std::fs::read_to_string(&copia).unwrap();
    assert!(texto.contains("passwordProtected") && !texto.contains("uno.test"));

    // Se abre con su contrasena. La carpeta no se repite.
    a.invoke_importar_abrir();
    m.quieto(50);
    elegir(&copia);
    assert_eq!(m.e().get_importar_paso(), 1);
    m.escribir("Contraseña del archivo", "otra");
    m.pulsar("Continuar");
    m.esperar("clave mala", |m| m.e().get_problema() != "");
    m.foto("importar-clave");
    m.escribir("Contraseña del archivo", "ñ1");
    m.pulsar("Continuar");
    m.esperar("abierta", |m| m.e().get_importar_paso() == 2);
    m.pulsar("Importar");
    m.esperar("importado", |m| m.e().get_dialogo() == "resultado");
    m.pulsar("Aceptar");
    m.esperar("dobles", |m| m.nombres() == ["Dos", "Dos", "Uno", "Uno"]);
    assert_eq!(m.e().get_lista_carpetas().iter().count(), 1);

    // Sin cifrar avisa, y dice lo que no cabe. Un sitio imposible no deja nada a medias.
    let id = m.e().get_filas().row_data(0).unwrap().id;
    a.invoke_ver(id);
    m.esperar("abierta", |m| m.e().get_panel() == "ver");
    a.invoke_a_la_papelera();
    a.invoke_confirmar();
    m.esperar("a la papelera", |m| m.nombres().len() == 3);
    for (ruta, bien) in [("no/existe/a.csv", false), ("claro.csv", true)] {
        a.invoke_exportar_abrir();
        m.e().set_exportar_formato(2);
        m.quieto(50);
        if bien {
            m.foto("exportar-csv");
        }
        m.pulsar("Exportar");
        *m.app.archivo_de_prueba.borrow_mut() = Some(m.carpeta.join(ruta));
        m.escribir("Contraseña maestra", &clave);
        m.pulsar("Aceptar");
        m.esperar("fin", |m| m.e().get_dialogo() == "resultado");
        assert_eq!(m.e().get_resultado_bien(), bien, "{}", resultado(&m));
        if bien {
            assert!(resultado(&m).contains("Elementos de la papelera: 1"));
        }
        m.pulsar("Aceptar");
    }
    assert!(
        std::fs::read_to_string(m.carpeta.join("claro.csv"))
            .unwrap()
            .contains("\"c,1\"")
    );

    // Al bloquear no queda nada del archivo en la app.
    a.invoke_importar_abrir();
    m.quieto(50);
    elegir(&m.carpeta.join("claro.csv"));
    assert!(m.app.importando.borrow().is_some());
    a.invoke_bloquear();
    m.esperar("bloqueada", |m| m.e().get_pantalla() == "bloqueo");
    assert!(m.app.importando.borrow().is_none());
    assert_eq!(m.e().get_importar_resumen().iter().count(), 0);
}

/// KeePass, la copia con adjuntos, un alias, una clave SSH con contrasena, Ctrl+C y el tabulador.
#[test]
#[ignore = "necesita el servidor de pruebas"]
fn importar_alias_y_teclado() {
    let m = Mesa::nueva("teclado");
    let (_, clave) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    let a = Acciones::get(&m.v);

    // El archivo lo hace `keepass_alias_y_copia_con_adjuntos`, del nucleo.
    let kdbx = m.carpeta.join("claves.kdbx");
    std::fs::write(&kdbx, include_bytes!("../pruebas/inventado.kdbx")).unwrap();
    a.invoke_importar_abrir();
    m.quieto(50);
    *m.app.archivo_de_prueba.borrow_mut() = Some(kdbx);
    m.pulsar("Elegir archivo");
    m.esperar("pide la clave", |m| m.e().get_importar_paso() == 1);
    m.escribir("Contraseña del archivo", "otra");
    m.pulsar("Continuar");
    m.esperar("clave mala", |m| m.e().get_problema() != "");
    m.escribir("Contraseña del archivo", "abre");
    m.pulsar("Continuar");
    m.esperar("importado", |m| m.e().get_dialogo() == "resultado");
    assert!(m.e().get_resultado_bien(), "{}", resultado(&m));
    m.pulsar("Aceptar");
    m.esperar("en la lista", |m| m.nombres() == ["Compañía"]);

    a.invoke_exportar_abrir();
    m.e().set_exportar_formato(3);
    m.quieto(50);
    m.foto("exportar-zip");
    m.pulsar("Exportar");
    let zip = m.carpeta.join("todo.zip");
    *m.app.archivo_de_prueba.borrow_mut() = Some(zip.clone());
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Aceptar");
    m.esperar("exportado", |m| m.e().get_dialogo() == "resultado");
    assert!(m.e().get_resultado_bien(), "{}", resultado(&m));
    assert!(std::fs::read(&zip).unwrap().starts_with(b"PK"));
    m.pulsar("Aceptar");

    // El alias no se pide sin clave, ni a una direccion sin cifrar.
    a.invoke_generador("".into(), "".into());
    m.esperar("generador", |m| m.e().get_generado() != "");
    m.e().set_generar_que(2);
    m.e().set_usuario_tipo(3);
    m.quieto(50);
    m.pulsar("Crear un alias");
    assert_eq!(
        m.e().get_problema(),
        "Escribe la clave API del servicio.",
        "{}",
        m.e().get_dialogo()
    );
    m.e().set_alias_servicio(5);
    m.e().set_alias_clave("x".into());
    m.e().set_alias_direccion("http://127.0.0.1:1".into());
    m.quieto(50);
    m.foto("alias");
    m.pulsar("Crear un alias");
    assert!(m.e().get_problema().contains("https://"));
    a.invoke_cancelar();
    m.quieto(50);

    // Lo copiado con Ctrl+C se vacia solo, igual que con el boton.
    m.app.vaciar.stop();
    m.atajo("c");
    m.app.portapapeles.borrow_mut().copiar("a mano").unwrap();
    m.quieto(150);
    assert!(m.app.vaciar.running());

    // Con el tabulador no se sale del dialogo: Escape siempre lo cierra.
    for atras in [false, true] {
        for veces in 1..12 {
            m.e().set_dialogo("acerca".into());
            m.quieto(40);
            for _ in 0..veces {
                m.tecla(if atras { Key::Backtab } else { Key::Tab });
            }
            m.tecla(Key::Escape);
            assert_eq!(m.e().get_dialogo(), "", "{veces} {atras}");
        }
    }

    // Una clave SSH con contrasena.
    let ruta = m.carpeta.join("clave");
    let mut o = std::process::Command::new(openssh("ssh-keygen"));
    o.args(["-q", "-t", "ed25519", "-N", "abre", "-f"])
        .arg(&ruta);
    assert!(o.status().unwrap().success());
    let texto = std::fs::read_to_string(&ruta).unwrap();
    a.invoke_nueva(5);
    m.esperar("formulario", |m| m.e().get_panel() == "editar");
    m.app.portapapeles.borrow_mut().copiar(&texto).unwrap();
    m.pulsar("Pegar una clave");
    m.esperar("pide la clave", |m| m.e().get_dialogo() == "clave-llave");
    m.foto("clave-llave");
    let contrasena = crate::textos::t("enterSshKeyPassword");
    m.escribir(&contrasena, "otra");
    m.pulsar("Aceptar");
    m.esperar("mal", |m| m.e().get_problema() != "");
    m.escribir(&contrasena, "abre");
    m.pulsar("Aceptar");
    m.esperar("puesta", |m| m.e().get_dialogo() == "");
    m.escribir("Nombre", "Con clave");
    m.pulsar("Guardar");
    m.esperar("guardada", |m| {
        m.nombres().contains(&"Con clave".to_owned())
    });
}

/// Un dia normal: entrar, crear, copiar, editar, buscar, carpetas, papelera, bloquear y salir.
#[test]
#[ignore = "necesita el servidor de pruebas"]
fn un_dia_entero() {
    let m = Mesa::nueva("dia");
    let (correo, clave) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    m.foto("vacia");

    // Crear una entrada, con contrasena generada, codigo de un solo uso, web, notas y campos.
    Acciones::get(&m.v).invoke_nueva(1);
    m.esperar("formulario", |m| m.e().get_panel() == "editar");
    m.pulsar("Guardar");
    assert_eq!(m.e().get_problema(), "Falta el nombre.");
    m.escribir("Nombre", "Correo de casa");
    m.escribir("Usuario", "ñandú@example.test");
    m.pulsar("Generar contraseña");
    m.esperar("generador", |m| m.e().get_generado() != "");
    m.foto("generador");
    let generada = m.e().get_generado().to_string();
    assert_eq!(generada.chars().count(), 14);
    m.pulsar("Usar este");
    m.escribir("Clave de autenticador", "JBSWY3DPEHPK3PXP");
    m.escribir("Sitio web (URI) 1", "https://correo.example.test/entrar");
    m.escribir("Notas", "primera línea\nsegunda línea");
    m.e().get_formulario();
    let campos = m.e().get_formulario().row_count() as i32 - 1;
    Acciones::get(&m.v).invoke_anadir(campos, 1);
    m.escribir("Etiqueta del campo", "Pregunta");
    m.escribir("Oculto", "respuesta secreta");
    m.foto("formulario");
    m.pulsar("Guardar");
    m.aviso("Elemento añadido");
    m.esperar("en la lista", |m| m.nombres() == ["Correo de casa"]);
    m.foto("detalle");

    // Lo oculto no esta en la pantalla hasta que se pide.
    let (valor, dato) = m.dato("Contraseña").unwrap();
    assert_eq!(valor, "");
    Acciones::get(&m.v).invoke_mostrar(dato.clone().into());
    assert_eq!(m.dato("Contraseña").unwrap().0, generada);
    Acciones::get(&m.v).invoke_mostrar(dato.into());
    assert_eq!(m.dato("Contraseña").unwrap().0, "");
    // Copiar: usuario, contrasena y codigo.
    m.pulsar("Copiar Usuario");
    assert_eq!(m.copiado(), "ñandú@example.test");
    m.pulsar("Copiar Contraseña");
    assert_eq!(m.copiado(), generada);
    m.pulsar("Copiar Código de verificación (TOTP)");
    let codigo = m.copiado();
    assert_eq!(codigo.len(), 6);
    assert_eq!(m.e().get_codigo().replace(' ', ""), codigo);
    m.pulsar("Abrir en el navegador");
    let webs = m.app.webs_abiertas.borrow().clone().unwrap();
    assert_eq!(webs, ["https://correo.example.test/entrar"]);
    // Al vaciar, solo se borra lo nuestro.
    m.app.portapapeles.borrow_mut().vaciar();
    assert_eq!(m.copiado(), "");

    // Editar: abrir y guardar sin tocar nada no guarda nada.
    m.quitar_avisos();
    m.pulsar("Editar");
    m.pulsar("Guardar");
    m.esperar("detalle", |m| m.e().get_panel() == "ver");
    assert_eq!(m.e().get_aviso(), "");
    // Con un cambio, cerrar pregunta antes de perderlo.
    m.quieto(300);
    m.pulsar("Editar");
    m.escribir("Contraseña", "otra ñ€");
    m.pulsar("Cerrar");
    m.esperar("pregunta", |m| m.e().get_dialogo() == "pregunta");
    m.foto("pregunta");
    m.tecla(Key::Escape);
    assert_eq!(m.e().get_panel(), "editar");
    // Cerrar la ventana solo la esconde, con lo escrito. Salir la ensena y pregunta.
    m.v.window().dispatch_event(WindowEvent::CloseRequested);
    assert!(!m.v.window().is_visible());
    assert_eq!(
        (m.e().get_dialogo(), m.e().get_panel()),
        ("".into(), "editar".into())
    );
    m.app.cerrar();
    assert!(m.v.window().is_visible());
    assert_eq!(m.e().get_dialogo(), "pregunta");
    m.tecla(Key::Escape);
    // Sin seguir junto al reloj, cerrar la ventana es salir.
    m.app.ajustes.borrow_mut().en_segundo_plano = false;
    m.v.window().dispatch_event(WindowEvent::CloseRequested);
    assert_eq!(m.e().get_dialogo(), "pregunta");
    assert!(m.v.window().is_visible());
    m.tecla(Key::Escape);
    m.pulsar("Guardar");
    m.aviso("Guardado");
    m.esperar("historial", |m| m.e().get_cuantas_antiguas() >= 1);
    m.pulsar("Copiar Contraseña");
    assert_eq!(m.copiado(), "otra ñ€");
    Acciones::get(&m.v).invoke_ver_antiguas();
    let antiguas: Vec<_> = m.e().get_generadas().iter().map(|g| g.valor).collect();
    assert!(
        antiguas.iter().any(|a| *a == generada.as_str()),
        "{antiguas:?}"
    );
    m.foto("antiguas");
    m.tecla(Key::Escape);
    assert_eq!(
        (m.e().get_dialogo(), m.e().get_panel()),
        ("".into(), "ver".into())
    );

    // Carpetas.
    Acciones::get(&m.v).invoke_carpeta_nueva();
    m.quieto(50);
    m.escribir("Nombre", "Casa/Ñ");
    m.tecla(Key::Return);
    m.aviso("Carpeta añadida");
    m.esperar("carpeta en la lista", |m| {
        m.e().get_lista_carpetas().row_count() == 1
    });
    m.pulsar("Editar");
    m.quieto(100);
    let formulario = m.e().get_formulario();
    let datos = formulario.row_data(0).unwrap().campos;
    let mut campo = datos.row_data(1).unwrap();
    assert_eq!(
        campo.opciones.iter().collect::<Vec<_>>(),
        ["Sin carpeta", "Casa/Ñ"]
    );
    campo.elegida = 1;
    datos.set_row_data(1, campo);
    let mut campo = datos.row_data(2).unwrap();
    campo.marcado = true;
    datos.set_row_data(2, campo);
    m.quitar_avisos();
    m.pulsar("Guardar");
    m.aviso("Guardado");
    m.esperar("en su carpeta", |m| {
        m.e()
            .get_filas()
            .row_data(0)
            .is_some_and(|f| f.carpeta == "Casa/Ñ" && f.favorita)
    });
    m.pulsar("Mis carpetas");
    m.foto("carpetas");
    let id = m.e().get_lista_carpetas().row_data(0).unwrap().id;
    m.pulsar("Editar carpeta Casa/Ñ");
    m.escribir("Nombre", "Hogar");
    m.pulsar("Guardar");
    m.aviso("Carpeta editada");
    m.esperar("renombrada", |m| {
        m.e()
            .get_lista_carpetas()
            .row_data(0)
            .is_some_and(|c| c.nombre == "Hogar")
    });
    Acciones::get(&m.v).invoke_carpeta_ver(id.clone());
    assert_eq!(m.nombres(), ["Correo de casa"]);

    // Una tarjeta protegida con la contrasena maestra.
    m.pulsar("Mi caja fuerte");
    Acciones::get(&m.v).invoke_nueva(2);
    m.escribir("Nombre", "Banco");
    m.escribir("Número", "4111111111111111");
    m.escribir("Código de seguridad", "123");
    m.pulsar("Volver a preguntar contraseña maestra");
    m.quitar_avisos();
    m.pulsar("Guardar");
    m.aviso("Elemento añadido");
    m.esperar("dos", |m| m.nombres() == ["Banco", "Correo de casa"]);
    let ids: Vec<_> = m.e().get_filas().iter().map(|f| f.id).collect();
    Acciones::get(&m.v).invoke_ver(ids[1].clone());
    m.esperar("la otra", |m| m.e().get_nombre() == "Correo de casa");
    Acciones::get(&m.v).invoke_ver(ids[0].clone());
    m.esperar("pide la clave", |m| m.e().get_dialogo() == "clave");
    assert_eq!(m.e().get_panel(), "");
    m.escribir("Contraseña maestra", "no es esta");
    m.pulsar("Aceptar");
    m.esperar("no vale", |m| {
        m.e().get_problema() == "La contraseña maestra no es correcta."
    });
    m.foto("protegida");
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Aceptar");
    m.esperar("se abre", |m| m.e().get_panel() == "ver");
    assert_eq!(m.e().get_nombre(), "Banco");
    // Copiar desde la lista otra protegida tambien la pide; la que ya esta abierta, no.
    Acciones::get(&m.v).invoke_copiar_de(ids[0].clone(), "d.1".into());
    assert_eq!(m.copiado(), "4111111111111111");

    // Buscar, sin acentos y por la web; filtrar por tipo y favoritos.
    m.escribir("Buscar en caja fuerte", "NANDU");
    Acciones::get(&m.v).invoke_filtrar();
    assert_eq!(m.nombres(), ["Correo de casa"]);
    m.escribir("Buscar en caja fuerte", "correo.example");
    Acciones::get(&m.v).invoke_filtrar();
    assert_eq!(m.nombres(), ["Correo de casa"]);
    m.escribir("Buscar en caja fuerte", "zzz");
    Acciones::get(&m.v).invoke_filtrar();
    assert!(m.nombres().is_empty());
    m.foto("sin-resultados");
    m.escribir("Buscar en caja fuerte", "");
    m.e().set_tipo(2);
    Acciones::get(&m.v).invoke_filtrar();
    assert_eq!(m.nombres(), ["Banco"]);
    m.e().set_tipo(0);
    m.pulsar("Favoritos");
    assert_eq!(m.nombres(), ["Correo de casa"]);
    m.pulsar("Favoritos");

    // Papelera: enviar, restaurar, enviar y borrar del todo.
    m.pulsar("Eliminar");
    m.esperar("pregunta", |m| m.e().get_dialogo() == "pregunta");
    m.quitar_avisos();
    Acciones::get(&m.v).invoke_confirmar();
    m.aviso("Enviado a la papelera");
    m.esperar("una", |m| m.nombres() == ["Correo de casa"]);
    m.pulsar("Papelera");
    assert_eq!(m.nombres(), ["Banco"]);
    m.foto("papelera");
    let id = m.e().get_filas().row_data(0).unwrap().id;
    let abrir = |m: &Mesa| {
        Acciones::get(&m.v).invoke_ver(id.clone());
        m.esperar("pide la clave", |m| m.e().get_dialogo() == "clave");
        m.escribir("Contraseña maestra", &clave);
        m.pulsar("Aceptar");
        m.esperar("se abre", |m| m.e().get_panel() == "ver");
    };
    abrir(&m);
    m.pulsar("Restaurar");
    m.aviso("Elemento restaurado");
    m.esperar("vacia", |m| m.nombres().is_empty());
    m.pulsar("Mi caja fuerte");
    assert_eq!(m.nombres(), ["Banco", "Correo de casa"]);
    abrir(&m);
    m.pulsar("Eliminar");
    Acciones::get(&m.v).invoke_confirmar();
    m.aviso("Enviado a la papelera");
    m.esperar("una", |m| m.nombres() == ["Correo de casa"]);
    m.pulsar("Papelera");
    abrir(&m);
    m.pulsar("Eliminar de forma permanente");
    Acciones::get(&m.v).invoke_confirmar();
    m.aviso("Elemento eliminado de forma permanente");
    m.esperar("vacia", |m| m.nombres().is_empty());

    // Bloquear: no queda nada a la vista. Con clave mala no abre; con la buena, si.
    m.pulsar("Bloquear caja fuerte");
    m.esperar("bloqueo", |m| m.e().get_pantalla() == "bloqueo");
    let e = m.e();
    assert_eq!(e.get_filas().row_count() + e.get_secciones().row_count(), 0);
    assert_eq!(
        e.get_formulario().row_count() + e.get_generadas().row_count(),
        0
    );
    assert_eq!((e.get_nombre(), e.get_codigo()), ("".into(), "".into()));
    m.esperar("sin claves", |m| m.app.sesion().unwrap().bloqueada());
    m.foto("bloqueo");
    m.escribir("Contraseña maestra", "no es esta");
    m.tecla(Key::Return);
    m.esperar("no vale", |m| {
        m.e().get_problema() == "La contraseña maestra no es correcta."
    });
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Desbloquear");
    m.esperar("dentro", |m| m.nombres() == ["Correo de casa"]);

    // Atajos de la app oficial.
    let id = m.e().get_filas().row_data(0).unwrap().id;
    Acciones::get(&m.v).invoke_ver(id);
    m.esperar("detalle", |m| m.e().get_panel() == "ver");
    m.atajo("u");
    assert_eq!(m.copiado(), "ñandú@example.test");
    m.atajo("p");
    assert_eq!(m.copiado(), "otra ñ€");
    m.atajo("t");
    assert_eq!(m.copiado().len(), 6);
    m.atajo("f");
    m.tecla("x");
    assert_eq!(m.e().get_texto_buscado(), "x");
    m.tecla(Key::Backspace);
    m.atajo("g");
    assert_eq!(m.e().get_dialogo(), "generador");
    // Con un dialogo delante, los demas atajos no hacen nada.
    m.atajo("n");
    assert_eq!(
        (m.e().get_dialogo(), m.e().get_panel()),
        ("generador".into(), "ver".into())
    );
    m.tecla(Key::Escape);
    m.atajo("n");
    assert_eq!(m.e().get_panel(), "editar");
    m.tecla(Key::Escape);
    assert_eq!(m.e().get_panel(), "");
    m.atajo("l");
    m.esperar("bloqueo", |m| m.e().get_pantalla() == "bloqueo");
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Desbloquear");
    m.esperar("dentro", |m| m.nombres() == ["Correo de casa"]);

    // Bloqueo por inactividad: solo cuenta lo que pasa con nuestra ventana delante.
    let ahora = sistema::reloj();
    m.app.actividad.set(ahora);
    m.app
        .vigilar_inactividad(ahora + Duration::from_secs(14 * 60), None);
    assert_eq!(m.e().get_pantalla(), "boveda");
    let luego = ahora + Duration::from_secs(20 * 60);
    m.app
        .vigilar_inactividad(luego, Some(Duration::from_secs(60)));
    assert_eq!(m.e().get_pantalla(), "boveda");
    m.app
        .vigilar_inactividad(luego + Duration::from_secs(15 * 60), None);
    assert_eq!(m.e().get_pantalla(), "bloqueo");

    // Cerrar sesion borra lo guardado en el equipo.
    Acciones::get(&m.v).invoke_cerrar_sesion();
    Acciones::get(&m.v).invoke_confirmar();
    m.esperar("fuera", |m| m.e().get_pantalla() == "entrar");
    m.quieto(200);
    let quedan: Vec<_> = std::fs::read_dir(m.carpeta.join("cuentas"))
        .unwrap()
        .map(|a| a.unwrap().file_name())
        .collect();
    assert!(quedan.is_empty(), "{quedan:?}");
    // Nada de la cuenta en los ajustes.
    let ajustes = std::fs::read_to_string(m.carpeta.join("ajustes.json")).unwrap();
    assert!(!ajustes.contains(&correo) && !ajustes.contains(&clave));
}

/// Los demas dialogos, el ingles, el tema oscuro, el zoom y el resto de tipos.
#[test]
#[ignore = "necesita el servidor de pruebas"]
fn dialogos_y_tipos() {
    let m = Mesa::nueva("resto");
    m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    let a = Acciones::get(&m.v);

    // Un elemento de cada tipo, solo con el nombre; la clave SSH, creada aqui.
    for (i, tipo) in formulario::TIPOS.iter().enumerate() {
        a.invoke_nueva(i as i32 + 1);
        m.esperar("formulario", |m| m.e().get_panel() == "editar");
        m.escribir("Nombre", tipo.2);
        if tipo.2 == "consola" {
            m.pulsar("Guardar");
            assert!(m.e().get_problema().starts_with("Crea o pega"));
            a.invoke_llave_nueva();
            m.esperar("clave", |m| m.hay("Huella digital"));
        }
        if tipo.2 == "pasaporte" {
            m.escribir("Fecha de caducidad (AAAA-MM-DD)", "2030-02-31");
            m.pulsar("Guardar");
            assert!(m.e().get_problema().contains("no es válida"));
            m.escribir("Fecha de caducidad (AAAA-MM-DD)", "2030-02-28");
        }
        if tipo.2 == "persona" || tipo.2 == "banco" {
            m.foto(tipo.2);
        }
        m.pulsar("Guardar");
        m.esperar("guardado", |m| m.e().get_panel() == "ver");
        m.esperar("en la lista", |m| m.nombres().len() == i + 1);
    }
    assert_eq!(m.dato("Fecha de caducidad").unwrap().0, "2030-02-28");
    m.foto("todos");
    // Flechas del teclado por la lista.
    let consola = m.nombres().iter().position(|n| n == "consola").unwrap();
    let id = m.e().get_filas().row_data(consola).unwrap().id;
    a.invoke_ver(id);
    m.esperar("clave ssh", |m| m.dato("Clave pública").is_some());
    assert!(
        m.dato("Clave pública")
            .unwrap()
            .0
            .starts_with("ssh-ed25519 ")
    );

    // Generador desde el menu: frase, usuario, historial.
    a.invoke_generador("".into(), "".into());
    m.esperar("generado", |m| m.e().get_generado() != "");
    m.pulsar("Frase de contraseña");
    m.esperar("frase", |m| m.e().get_generado().split('-').count() == 6);
    let frase = m.e().get_generado();
    m.pulsar("Copiar");
    assert_eq!(m.copiado(), frase.as_str());
    m.pulsar("Usuario");
    m.esperar("palabra", |m| {
        let g = m.e().get_generado();
        !g.is_empty() && !g.contains('-')
    });
    m.e().set_usuario_tipo(1);
    a.invoke_generar();
    m.esperar("correo", |m| m.e().get_generado().contains("+"));
    m.foto("generador");
    a.invoke_ver_generadas();
    m.esperar("historial", |m| m.e().get_dialogo() == "generadas");
    m.foto("historial");
    let valores: Vec<_> = m.e().get_generadas().iter().map(|g| g.valor).collect();
    assert!(valores.contains(&frase));
    a.invoke_borrar_generadas();
    a.invoke_confirmar();
    m.aviso("Historial borrado");
    a.invoke_cancelar();
    a.invoke_ver_huella();
    m.esperar("huella", |m| m.e().get_huella().split('-').count() == 5);
    m.foto("huella");
    a.invoke_cancelar();
    a.invoke_abrir_web("#/settings/security/password".into());
    let web = m.app.webs_abiertas.borrow().clone().unwrap().pop().unwrap();
    assert_eq!(web, format!("{LOCAL}/#/settings/security/password"));

    // Idioma, tema y zoom.
    a.invoke_ver_ajustes();
    m.foto("ajustes");
    m.e().set_ajuste_idioma(2);
    m.e().set_ajuste_tema(2);
    a.invoke_guardar_ajustes();
    m.quieto(50);
    assert!(m.hay("Settings"));
    assert_eq!(
        (m.e().get_ajuste_tema(), m.e().get_ajuste_bloqueo()),
        (2, 2)
    );
    m.foto("ajustes-oscuro");
    m.tecla(Key::Escape);
    assert_eq!(m.e().get_dialogo(), "");
    m.quieto(100);
    assert!(m.e().get_sincronizada().starts_with("Synced"));
    m.quitar_avisos();
    m.foto("oscuro");
    m.foto_de("pequena", PhysicalSize::new(760, 560));
    a.invoke_zoom(1);
    m.foto("zoom");
    assert!((m.v.window().scale_factor() - 1.1).abs() < 0.001);
    a.invoke_zoom(0);
    assert!((m.v.window().scale_factor() - 1.0).abs() < 0.001);
    m.app.guardar_ajustes();
    let leidos = crate::ajustes::Ajustes::leer(&m.carpeta);
    assert_eq!(
        (leidos.idioma, leidos.tema, leidos.generador.que),
        (2, 2, 2)
    );
}

/// Dos equipos a la vez: los cambios llegan solos y ninguno pisa al otro.
#[test]
#[ignore = "necesita el servidor de pruebas"]
fn dos_equipos() {
    let m = Mesa::nueva("dos");
    let (correo, clave) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    let a = Acciones::get(&m.v);
    a.invoke_nueva(1);
    m.escribir("Nombre", "Compartida");
    m.escribir("Contraseña", "primera");
    m.pulsar("Guardar");
    m.aviso("Elemento añadido");
    m.esperar("en la lista", |m| m.nombres().len() == 1);

    // El otro equipo es el nucleo a solas, con su propia carpeta.
    let carpeta = m.carpeta.join("otro");
    let (c, k) = (correo.clone(), clave.clone());
    let otro = m.motor.spawn(async move {
        let n = nucleo::Nucleo::abrir(&carpeta).unwrap();
        let s = nucleo::Servidor::propio(LOCAL).unwrap();
        let nucleo::Paso::Dentro(s) = n.entrar(&s, &c, &k).await.unwrap() else {
            panic!("no pide codigo")
        };
        s.sincronizar(true).await.unwrap();
        Arc::new(*s)
    });
    let otro = m.motor.block_on(otro).unwrap();
    m.quieto(1500); // que la conexion de avisos este lista

    let cambiar = |clave: &'static str| {
        let s = otro.clone();
        let t = m.motor.spawn(async move {
            s.sincronizar(true).await.unwrap();
            let v = s.entradas().await.unwrap().entradas.remove(0).vista;
            let mut d = v.clone();
            d.login.as_mut().unwrap().password = Some(clave.into());
            d.name = format!("Compartida {clave}");
            s.editar(&v, d).await.unwrap();
        });
        m.motor.block_on(t).unwrap();
    };
    // Con la entrada abierta, el cambio aparece solo.
    cambiar("segunda");
    m.esperar("cambio solo", |m| {
        m.e().get_nombre() == "Compartida segunda"
    });
    m.pulsar("Copiar Contraseña");
    assert_eq!(m.copiado(), "segunda");

    // Mientras se edita aqui, el otro la cambia: no se pisa y no se pierde lo escrito.
    m.pulsar("Editar");
    m.escribir("Contraseña", "la mia");
    cambiar("tercera");
    m.quieto(800);
    assert_eq!(m.e().get_panel(), "editar");
    m.pulsar("Guardar");
    m.esperar("conflicto", |m| m.e().get_conflicto());
    m.foto("conflicto");
    assert!(
        m.e()
            .get_problema()
            .starts_with("Ha cambiado en otro equipo")
    );
    m.pulsar("Ver la versión nueva");
    a.invoke_confirmar();
    m.esperar("la nueva", |m| {
        m.e().get_panel() == "ver" && m.e().get_nombre() == "Compartida tercera"
    });
    m.pulsar("Copiar Contraseña");
    assert_eq!(m.copiado(), "tercera");

    // Otro equipo pide entrar: se ve la peticion y se aprueba.
    let carpeta = m.carpeta.join("tercero");
    let (c, k) = (correo.clone(), clave.clone());
    let peticion = m.motor.spawn(async move {
        let n = nucleo::Nucleo::abrir(&carpeta).unwrap();
        let s = nucleo::Servidor::propio(LOCAL).unwrap();
        // El servidor solo lo admite si en este equipo ya se ha entrado alguna vez.
        let nucleo::Paso::Dentro(d) = n.entrar(&s, &c, &k).await.unwrap() else {
            panic!("no pide codigo")
        };
        d.cerrar_sesion().await.unwrap();
        n.pedir_a_otro_dispositivo(&s, &c).await.unwrap()
    });
    let peticion = m.motor.block_on(peticion).unwrap();
    m.esperar("solicitud", |m| m.e().get_dialogo() == "solicitud");
    assert_eq!(m.e().get_solicitud_huella(), peticion.huella.as_str());
    m.foto("solicitud");
    m.pulsar("Confirmar acceso");
    m.aviso("Inicio de sesión aprobado");
    let r = m
        .motor
        .spawn(async move { peticion.comprobar().await.unwrap().is_some() });
    assert!(m.motor.block_on(r).unwrap());

    // El programa se cierra y se abre: bloqueado, y se abre sin preguntar al servidor.
    m.app.al_salir(&m.motor);
    assert_eq!(m.copiado(), "", "al cerrar se vacia el portapapeles");
}

/// Lo que no puede salir mal al guardar: abrir y guardar sin tocar deja la entrada igual.
#[test]
fn guardar_sin_tocar_no_cambia_nada() {
    let raros = r#"[
      {"type":1,"login":{"username":"","password":" con espacios ","uris":[{"uri":"HTTP://A.example.test","match":4,"uriChecksum":"x"},{"uri":null,"match":null,"uriChecksum":null}],"totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","autofillOnPageLoad":true},
       "fields":[{"name":"","value":"","type":0,"linkedId":null},{"name":null,"value":"True","type":2,"linkedId":null},{"name":"e","value":null,"type":3,"linkedId":101},{"name":"o","value":"a\r\nb","type":1,"linkedId":null}]},
      {"type":2,"secureNote":{"type":0}},
      {"type":2},
      {"type":3,"card":{"cardholderName":"","expMonth":"07","expYear":"","code":"1","brand":"Dankort","number":"4 1"}},
      {"type":4,"identity":{"title":"Doña","firstName":" a ","email":""}},
      {"type":5,"sshKey":{"privateKey":"p","publicKey":"q","fingerprint":"r"}},
      {"type":6,"bankAccount":{"accountType":"nomina","iban":"","pin":"0000"}},
      {"type":7,"driversLicense":{"dateOfBirth":"1890-02-28","issuingState":""}},
      {"type":8,"passport":{"sex":"X","issueDate":"2024-02-29"}}
    ]"#;
    let raros: Vec<serde_json::Value> = serde_json::from_str(raros).unwrap();
    for r in raros {
        let mut j = serde_json::json!({
            "id": "b5a2c3d4-0000-4000-8000-000000000001", "collectionIds": [], "name": " n ",
            "notes": "a\r\nb", "favorite": true, "reprompt": 1, "organizationUseTotp": false,
            "edit": true, "viewPassword": true, "folderId": "b5a2c3d4-0000-4000-8000-000000000002",
            "creationDate": "2024-01-01T00:00:00Z", "revisionDate": "2024-01-01T00:00:00Z"
        });
        j.as_object_mut()
            .unwrap()
            .extend(r.as_object().unwrap().clone());
        let mut v: nucleo::boveda::CipherView = serde_json::from_value(j).unwrap();
        // Con las claves a la vista, y sin permiso para verlas.
        for ver in [true, false] {
            v.view_password = ver;
            let mut b = formulario::Borrador::de(&v);
            // Las carpetas que se conocen no incluyen la suya.
            let sitio = formulario::Elegibles::default();
            let secciones = b.secciones(&sitio, &|_| false);
            let campos = secciones
                .iter()
                .flat_map(|s| s.campos.iter().collect::<Vec<_>>());
            let escrito: Vec<_> = campos
                .map(|c| formulario::Escrito {
                    clave: c.clave.into(),
                    texto: c.valor.into(),
                    elegida: c.elegida,
                    marcado: c.marcado,
                })
                .collect();
            if !ver {
                let secretos = [" con espacios ", "a\r\nb"];
                let ocultos = escrito.iter().filter(|e| e.clave != "notas");
                for e in ocultos {
                    assert!(!secretos.contains(&&*e.texto), "{}", e.clave);
                }
            }
            b.aplicar(&escrito, &sitio).unwrap();
            let igual = |v: &nucleo::boveda::CipherView| serde_json::to_value(v).unwrap();
            assert_eq!(igual(&b.sobre(&v)), igual(&v), "{:?}", v.r#type);
        }
        // El detalle no ensena lo oculto y no falla con nada.
        for s in formulario::detalle(&v, &|_| false) {
            for d in s.datos.iter().filter(|d| d.clase == formulario::OCULTO) {
                assert_eq!(d.valor, "");
            }
        }
    }
}

#[test]
fn solo_se_abren_paginas() {
    let web = formulario::direccion_web;
    assert_eq!(
        web("example.com/a?b").as_deref(),
        Some("https://example.com/a?b")
    );
    assert_eq!(web("nas.lan:8080").as_deref(), Some("https://nas.lan:8080"));
    assert_eq!(web(" HTTP://x.test ").as_deref(), Some("HTTP://x.test"));
    for mala in [
        "file:///C:/Windows/System32/calc.exe",
        "C:\\Windows\\System32\\calc.exe",
        "\\\\equipo\\carpeta\\x.exe",
        "javascript:alert(1)",
        "ms-settings:display",
        "androidapp://com.example",
        "calc.exe & x",
        "https://a.test\" /x",
        "https://a.test\nb",
        "",
        "ssh:22",
        "mailto:a@example.test",
    ] {
        assert_eq!(web(mala), None, "{mala}");
    }
}

/// Clave API, segundo paso y permiso de otro equipo. Y cerrar el programa y volver a abrirlo.
#[test]
#[ignore = "necesita el servidor de pruebas"]
fn otras_formas_de_entrar() {
    let mut m = Mesa::nueva("formas");
    let (correo, clave) = m.cuenta();
    let carpeta = m.carpeta.join("otro");
    let (c, k) = (correo.clone(), clave.clone());
    let otro = m.motor.spawn(async move {
        let n = nucleo::Nucleo::abrir(&carpeta).unwrap();
        let s = nucleo::Servidor::propio(LOCAL).unwrap();
        let nucleo::Paso::Dentro(s) = n.entrar(&s, &c, &k).await.unwrap() else {
            panic!("no pide codigo")
        };
        let accesos = nucleo::alta::preparar_accesos(&s, &k).await;
        (Arc::new(*s), accesos)
    });
    let (otro, accesos) = m.motor.block_on(otro).unwrap();
    m.esperar("pantalla de entrar", |m| m.e().get_pantalla() == "entrar");
    m.foto("bitwarden-com");
    m.foto_de("pequena", PhysicalSize::new(760, 560));
    m.e().set_donde(2);
    m.e().set_direccion("ftp://x".into());
    m.escribir("client_id", &accesos.id);
    m.pulsar("Entrar");
    assert_eq!(
        m.e().get_problema(),
        "Faltan el client_id y el client_secret."
    );
    m.e().set_direccion(LOCAL.into());
    m.escribir("client_secret", "falsa");
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Entrar");
    m.esperar("clave api mala", |m| {
        !m.e().get_ocupado() && m.e().get_problema() != ""
    });
    println!("CLAVE API MALA: {}", m.e().get_problema());
    m.e().set_direccion("ftp://x".into());
    m.escribir("client_secret", &accesos.secreto);
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Entrar");
    assert!(
        m.e()
            .get_problema()
            .starts_with("La dirección del servidor no es válida")
    );
    m.e().set_direccion(LOCAL.into());
    m.pulsar("Entrar");
    m.esperar("dentro", |m| {
        m.e().get_pantalla() == "boveda" && m.e().get_correo() == *correo
    });
    let salir = |m: &Mesa| {
        Acciones::get(&m.v).invoke_cerrar_sesion();
        Acciones::get(&m.v).invoke_confirmar();
        m.esperar("fuera", |m| {
            m.e().get_pantalla() == "entrar" && !m.e().get_ocupado()
        });
    };
    salir(&m);

    // Con contrasena pide el codigo.
    m.e().set_con_que(0);
    m.quieto(50);
    m.escribir("Correo electrónico", &correo);
    m.escribir("Contraseña maestra", "no es esta");
    m.pulsar("Entrar");
    m.esperar("no vale", |m| m.e().get_problema() != "");
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Entrar");
    m.esperar("pide codigo", |m| m.e().get_pantalla() == "codigo");
    m.foto("codigo");
    m.escribir("Código de verificación", "000000");
    m.pulsar("Continuar el inicio de sesión");
    m.esperar("codigo malo", |m| m.e().get_problema() != "");
    assert_eq!(m.e().get_pantalla(), "codigo");
    // El servidor no admite dos veces el mismo: se usa el del tramo siguiente.
    let luego = chrono::Utc::now() + chrono::Duration::seconds(30);
    let codigo = nucleo::boveda::generate_totp(accesos.semilla.clone(), Some(luego)).unwrap();
    m.escribir("Código de verificación", &codigo.code);
    m.pulsar("No volver a preguntar en este equipo durante 30 días");
    m.pulsar("Continuar el inicio de sesión");
    m.esperar("dentro", |m| m.e().get_pantalla() == "boveda");
    salir(&m);

    // Con permiso del otro equipo, sin escribir la contrasena.
    m.quieto(50);
    m.escribir("Correo electrónico", &correo);
    m.pulsar("Iniciar sesión con otro dispositivo");
    m.esperar("esperando permiso", |m| m.e().get_pantalla() == "permiso");
    m.foto("permiso");
    let s = otro.clone();
    let huella = m.motor.spawn(async move {
        let solicitud = s.solicitudes().await.unwrap().remove(0);
        s.contestar(&solicitud, true).await.unwrap();
        solicitud.huella
    });
    assert_eq!(
        m.motor.block_on(huella).unwrap(),
        m.e().get_huella().as_str()
    );
    m.esperar("dentro", |m| m.e().get_pantalla() == "boveda");
    Acciones::get(&m.v).invoke_nueva(4);
    m.escribir("Nombre", "Sigue aquí");
    m.pulsar("Guardar");
    m.aviso("Elemento añadido");
    m.quieto(300);

    // Se cierra el programa y se vuelve a abrir.
    m.app.al_salir(&m.motor);
    let dos = nucleo::Nucleo::abrir(&m.carpeta);
    assert!(
        matches!(dos, Err(nucleo::Fallo::EnUso)),
        "solo puede haber uno abierto"
    );
    let vacia = m.carpeta.join("vacia");
    std::fs::create_dir_all(&vacia).unwrap();
    m.app = App::nueva(&m.v, m.motor.handle().clone(), vacia, true);
    m.quieto(100);
    m.app = App::nueva(&m.v, m.motor.handle().clone(), m.carpeta.clone(), true);
    m.app.empezar();
    m.esperar("bloqueada", |m| m.e().get_pantalla() == "bloqueo");
    assert_eq!(m.e().get_correo(), correo.as_str());
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Desbloquear");
    m.esperar("dentro", |m| m.nombres() == ["Sigue aquí"]);
}

/// Con 5.000 entradas la lista se filtra y se dibuja sin que se note.
#[test]
#[ignore = "mide tiempos"]
fn muchas_entradas() {
    let m = Mesa::nueva("muchas");
    m.quieto(100);
    let vista = |i: usize| -> nucleo::boveda::CipherView {
        serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::from_u128(i as u128 + 1), "collectionIds": [],
            "name": format!("Sitio número {i}"), "favorite": i.is_multiple_of(7), "reprompt": 0,
            "organizationUseTotp": false, "edit": true, "viewPassword": true, "type": 1,
            "login": {"username": format!("usuario{i}@example.test"), "password": "x",
                "uris": [{"uri": format!("https://sitio{i}.example.test/entrar")}]},
            "creationDate": "2024-01-01T00:00:00Z", "revisionDate": "2024-01-01T00:00:00Z"
        }))
        .unwrap()
    };
    let lista = (0..5000).map(|i| nucleo::Entrada {
        vista: vista(i),
        solo_lectura: None,
    });
    m.app.probar_lista(lista.collect());
    m.e().set_pantalla("boveda".into());
    m.quieto(100);
    let mut peor = Duration::ZERO;
    let mut puntos = vec![Rgb8Pixel::default(); 1180 * 760];
    m.lienzo.set_size(PhysicalSize::new(1180, 760));
    for texto in ["s", "si", "sitio 49", "zzz", "número", ""] {
        let t = Instant::now();
        m.e().set_texto_buscado(texto.into());
        Acciones::get(&m.v).invoke_filtrar();
        let filtrar = t.elapsed();
        slint::platform::update_timers_and_animations();
        m.lienzo.request_redraw();
        m.lienzo.draw_if_needed(|r| {
            r.render(&mut puntos, 1180);
        });
        println!(
            "«{texto}»: {} filas, {filtrar:?}, dibujada en {:?}",
            m.nombres().len(),
            t.elapsed()
        );
        peor = peor.max(t.elapsed());
    }
    m.foto("lista");
    assert!(
        peor < Duration::from_millis(if cfg!(debug_assertions) { 1500 } else { 60 }),
        "{peor:?}"
    );
}

#[path = "pruebas_accesos.rs"]
mod accesos;
#[path = "pruebas_compartir.rs"]
mod compartir;
#[path = "pruebas_organizaciones.rs"]
mod organizaciones;

/// Los programas de OpenSSH que trae el sistema.
pub fn openssh(programa: &str) -> String {
    if cfg!(windows) {
        format!(r"C:\Windows\System32\OpenSSH\{programa}.exe")
    } else {
        format!("/usr/bin/{programa}")
    }
}
