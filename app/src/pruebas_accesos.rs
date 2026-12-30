//! Entrar con la cuenta de la empresa, los iconos de los sitios y los idiomas.

use nucleo::alta;
use slint::{ModelRc, VecModel};

use super::*;
use crate::textos::t;

const CON_SSO: &str = "http://127.0.0.1:8089";

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn cuenta_de_empresa() {
    let m = Mesa::nueva("empresa");
    let a = Acciones::get(&m.v);
    let alta = m.motor.spawn(alta::cuenta_inventada(CON_SSO));
    let (correo, clave) = m.motor.block_on(alta).unwrap();
    m.esperar("pantalla de entrar", |m| m.e().get_pantalla() == "entrar");
    m.e().set_donde(2);
    m.e().set_con_que(0);
    m.quieto(50);
    m.escribir("Dirección del servidor", CON_SSO);
    m.pulsar("Usar inicio de sesión único");
    assert_ne!(m.e().get_problema(), "");
    m.escribir("Correo electrónico", &correo);
    m.foto("entrar");
    let web = |m: &Mesa| {
        let abiertas = m.app.webs_abiertas.borrow();
        abiertas.as_ref().unwrap().last().cloned()
    };
    // Cancelar deja el puerto libre, y se puede volver a empezar.
    m.pulsar("Usar inicio de sesión único");
    m.esperar("navegador", |m| m.e().get_pantalla() == "navegador");
    let primera = web(&m).unwrap();
    m.foto("navegador");
    m.pulsar("Cancelar");
    assert_eq!(m.e().get_pantalla(), "entrar");
    assert_eq!(m.e().get_web_navegador(), "");
    m.quieto(100);
    m.pulsar("Usar inicio de sesión único");
    m.esperar("navegador", |m| m.e().get_pantalla() == "navegador");
    let segunda = web(&m).unwrap();
    assert_ne!(primera, segunda);
    m.pulsar("Abrir otra vez la página");
    assert_eq!(web(&m).unwrap(), segunda);

    let persona = correo.clone();
    m.motor
        .spawn(async move { alta::identificarse(&segunda, &persona).await });
    m.esperar("contrasena", |m| m.e().get_pantalla() == "clave");
    m.foto("clave");
    m.escribir("Contraseña maestra", "no es esta");
    m.pulsar("Desbloquear");
    m.esperar("mal", |m| m.e().get_problema() != "");
    assert_eq!(m.e().get_pantalla(), "clave");
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Desbloquear");
    m.esperar("dentro", |m| m.e().get_pantalla() == "boveda");
    assert!(m.app.por_abrir.borrow().is_none());
    m.esperar("quien", |m| m.e().get_usuario_correo() == correo);

    // Las dos formas nuevas del segundo paso, solo para verlas.
    a.invoke_bloquear();
    m.app.pantalla("codigo");
    let metodos = [
        "Clave de seguridad (WebAuthn)".into(),
        "Código de recuperación".into(),
    ];
    m.e()
        .set_metodos(ModelRc::new(VecModel::from(metodos.to_vec())));
    m.e().set_metodo_llave(true);
    m.quieto(30);
    m.foto("llave");
    m.e().set_metodo_llave(false);
    m.e().set_metodo(1);
    m.e().set_metodo_recuperacion(true);
    m.quieto(30);
    m.foto("recuperacion");
}

#[test]
#[ignore = "necesita el servidor de pruebas"]
fn iconos_e_idiomas() {
    let m = Mesa::nueva("idiomas");
    let a = Acciones::get(&m.v);
    m.dentro();
    // Un cuadro verde de 2x2, hecho aqui.
    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbaImage::from_pixel(2, 2, image::Rgba([0, 160, 60, 255]))
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    *m.app.icono_de_prueba.borrow_mut() = Some(png.into_inner());
    for (nombre, web) in [
        ("Tienda", "https://www.example.com/entrar"),
        ("Router", "http://192.168.1.1"),
    ] {
        a.invoke_nueva(1);
        m.quieto(50);
        m.escribir("Nombre", nombre);
        m.escribir("Sitio web (URI) 1", web);
        m.pulsar("Guardar");
        m.esperar("guardada", |m| m.nombres().contains(&nombre.to_owned()));
    }
    m.esperar("icono", |m| {
        let i = m.app.iconos.borrow();
        i.len() == 1 && i["www.example.com"].size().width > 0
    });
    m.foto("iconos");
    // Lo que no es una imagen se deja estar.
    *m.app.icono_de_prueba.borrow_mut() = Some(b"<html>".to_vec());
    assert_eq!(m.app.icono_de("otro.example.com").size().width, 0);
    m.quieto(100);
    assert_eq!(m.app.icono_de("otro.example.com").size().width, 0);
    m.e().set_ajuste_iconos(false);
    a.invoke_guardar_ajustes();
    assert_eq!(m.app.icono_de("www.example.com").size().width, 0);
    m.e().set_ajuste_iconos(true);

    let nombres: Vec<_> = m.e().get_idiomas().iter().collect();
    assert_eq!(nombres[..3], ["Como Windows", "Español", "English"]);
    for (i, nombre) in nombres.iter().enumerate().skip(1) {
        m.e().set_ajuste_idioma(i as i32);
        a.invoke_guardar_ajustes();
        assert_eq!(m.e().get_ajuste_idioma(), i as i32, "{nombre}");
        if ["Deutsch", "日本語", "हिन्दी", "русский", "ไทย", "한국어"].contains(&nombre.as_str())
        {
            a.invoke_ver_ajustes();
            m.foto(&format!("idioma-{i}"));
            m.tecla(Key::Escape);
        }
    }
    a.invoke_bloquear();
    m.quieto(50);
    assert!(m.app.iconos.borrow().is_empty());
}

/// Se ponen desde los ajustes y se usan en la pantalla de bloqueo.
#[test]
#[ignore = "necesita el servidor local"]
fn abrir_con_pin_y_hello() {
    use std::sync::atomic::Ordering::SeqCst;
    let m = Mesa::nueva("atajos");
    let a = Acciones::get(&m.v);
    let (_, clave) = m.dentro();
    m.esperar("lista leida", |m| m.e().get_sincronizada() != "");
    let windows_dice = |si| m.app.hello_de_prueba.si.store(si, SeqCst);
    let bloquear = |con: &str| {
        a.invoke_bloquear();
        m.esperar("cerrada", |m| m.abiertas() == 0);
        m.esperar(con, |m| m.e().get_bloqueo_con() == con);
    };
    let abierta = || m.esperar("abierta", |m| m.e().get_pantalla() == "boveda");
    let ajustes = || {
        a.invoke_ver_ajustes();
        m.esperar("ajustes", |m| m.e().get_hay_hello());
        m.quieto(50);
    };
    bloquear("clave");
    assert!(!m.hay("Desbloquear con PIN"));
    m.escribir("Contraseña maestra", &clave);
    m.pulsar("Desbloquear");
    abierta();

    // Un PIN.
    ajustes();
    m.pulsar("Desbloquear con PIN");
    m.escribir("PIN", "123");
    m.pulsar(&t("ok"));
    assert_eq!(m.e().get_problema(), t("pinCorto"));
    m.tecla(Key::Escape);
    m.esperar("sin PIN", |m| !m.e().get_ajuste_pin());
    assert_eq!(m.e().get_dialogo(), "ajustes");
    m.pulsar("Desbloquear con PIN");
    m.escribir("PIN", "4821");
    m.foto("pin");
    m.pulsar(&t("ok"));
    m.esperar("con PIN", |m| {
        m.e().get_dialogo() == "ajustes" && m.e().get_ajuste_pin()
    });
    m.tecla(Key::Escape);
    bloquear("pin");
    m.escribir("PIN", "0000");
    m.pulsar("Desbloquear");
    m.esperar("PIN malo", |m| m.e().get_problema() == t("invalidPin"));
    m.foto("bloqueo-pin");
    m.escribir("PIN", "4821");
    m.pulsar("Desbloquear");
    abierta();

    // Windows Hello: si la persona dice que no, no se pone.
    ajustes();
    windows_dice(false);
    m.pulsar("Desbloquear con Windows Hello");
    m.esperar("dice que no", |m| m.e().get_problema() == t("falloHello"));
    m.esperar("sin poner", |m| !m.e().get_ajuste_hello());
    windows_dice(true);
    m.pulsar("Desbloquear con Windows Hello");
    m.esperar("puesto", |m| {
        m.e().get_ajuste_hello() && !m.e().get_ocupado()
    });
    m.quieto(50);
    assert!(m.e().get_ajuste_hello_reinicio());
    m.pulsar(&t("claveAlAbrir"));
    m.quieto(200);
    m.esperar("al abrir", |m| {
        !m.e().get_ocupado() && !m.e().get_ajuste_hello_reinicio()
    });
    m.foto("ajustes");
    m.tecla(Key::Escape);
    let formas = || {
        let s = m.app.sesion().unwrap();
        m.motor.block_on(async move { s.formas().await })
    };
    assert!(formas().hello.unwrap().al_abrir && !formas().pin.unwrap().al_abrir);
    bloquear("hello");
    m.quieto(50);
    m.foto("bloqueo-hello");
    windows_dice(false);
    // El boton ya tiene el teclado.
    m.tecla(Key::Return);
    m.esperar("dice que no", |m| m.e().get_problema() == t("falloHello"));
    assert_eq!(m.abiertas(), 0);
    windows_dice(true);
    m.tecla(Key::Return);
    abierta();

    // Al quinto PIN malo se cierra la sesion.
    bloquear("hello");
    m.pulsar("Desbloquear con contraseña maestra");
    m.pulsar("Desbloquear con PIN");
    for i in 1..=5 {
        m.escribir("PIN", "0000");
        m.pulsar("Desbloquear");
        m.esperar("contesta", |m| !m.e().get_ocupado());
        if i < 5 {
            assert_eq!(m.e().get_problema(), t("invalidPin"));
        }
    }
    m.esperar("fuera", |m| m.e().get_pantalla() == "entrar");
    assert_eq!(
        m.e().get_problema(),
        t("tooManyInvalidPinEntryAttemptsLoggingOut")
    );
}
