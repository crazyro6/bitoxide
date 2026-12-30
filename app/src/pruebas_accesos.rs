//! Entrar con la cuenta de la empresa, los iconos de los sitios y los idiomas.

use nucleo::alta;
use slint::{ModelRc, VecModel};

use super::*;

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
