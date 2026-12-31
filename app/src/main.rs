//! Programa de escritorio para cuentas de Bitwarden. No oficial.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ajustes;
mod app;
mod atajos;
mod boveda;
mod compartir;
mod copias;
mod cuentas;
mod editar;
mod entrar;
mod formulario;
mod idiomas;
mod instalar;
mod navegador;
mod organizaciones;
mod otros;
mod programas;
#[cfg(test)]
mod pruebas;
mod reemplazo;
mod sistema;
mod textos;

use std::path::PathBuf;

use anyhow::Context;
use slint::ComponentHandle;

slint::include_modules!();

fn main() -> anyhow::Result<()> {
    let mut escondido = false;
    let mut carpeta = None;
    // Asi lo arrancan los navegadores: con quien llama o, Firefox, con el archivo que le dimos.
    let mut del_navegador = false;
    let mut enlace = None;
    #[cfg(windows)]
    let (mut tras_otra, mut quitar) = (false, false);
    #[cfg(all(target_os = "linux", not(test)))]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == sistema::ELEGIR)
    {
        return Ok(sistema::elegir_aparte(std::env::args_os().skip(2))?);
    }
    #[cfg(unix)]
    if let Err(e) = nucleo::blindar() {
        eprintln!("no se puede proteger la memoria del programa: {e}");
    }
    let mut argumentos = std::env::args_os().skip(1);
    while let Some(a) = argumentos.next() {
        #[cfg(windows)]
        match &a {
            a if a == instalar::TRAS_OTRA => tras_otra = true,
            a if a == instalar::QUITAR => quitar = true,
            _ => {}
        }
        if a == sistema::ESCONDIDO {
            escondido = true;
        } else if a == "--datos" {
            // Para las pruebas.
            carpeta = Some(argumentos.next().context("falta la carpeta")?.into());
        } else if let Some(a) = a.to_str() {
            if a.starts_with("chrome-extension://") || a.ends_with(".json") {
                del_navegador = true;
            } else if a.starts_with("bitwarden://") {
                enlace = Some(a.to_owned());
            }
        }
    }
    let carpeta: PathBuf = carpeta.map_or_else(carpeta_de_datos, Ok)?;
    if del_navegador {
        // La extension lo vuelve a intentar cada poco: si el programa no esta abierto, no pasa nada.
        let motor = nucleo::motor()?;
        let r = motor.block_on(nucleo::hacer_de_puente(&nucleo::nombre_de_canal(&carpeta)));
        // Un hilo se queda leyendo del navegador: no se le espera.
        std::process::exit(r.is_err().into());
    }
    #[cfg(windows)]
    if quitar || instalar::es_instalador() {
        // Aun no hay ajustes que leer: en el idioma de Windows.
        textos::poner_idioma(0);
        return if quitar {
            instalar::desinstalar(&carpeta)
        } else {
            instalar::instalar(&carpeta)
        };
    }
    std::fs::create_dir_all(&carpeta).context("no se puede crear la carpeta de datos")?;
    #[cfg(windows)]
    if tras_otra {
        let fin = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while sistema::esta_abierta(&carpeta) && std::time::Instant::now() < fin {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    if sistema::despertar_a_la_otra(&carpeta) {
        if let Some(enlace) = enlace {
            let canal = nucleo::nombre_de_canal(&carpeta);
            nucleo::motor()?.block_on(nucleo::mandar_enlace(&canal, &enlace))?;
        }
        return Ok(());
    }
    #[cfg(windows)]
    instalar::recoger();
    #[cfg(windows)]
    sistema::vigilar_el_equipo(&carpeta);
    let motor = nucleo::motor().context("no se pueden crear los hilos")?;
    let ventana = Ventana::new()?;
    // El escritorio junta asi la ventana con su icono.
    #[cfg(target_os = "linux")]
    slint::set_xdg_app_id(sistema::NOMBRE)?;
    #[cfg(unix)]
    sistema::atender_a(&ventana);
    // En Mac hace falta que la ventana este hecha.
    #[cfg(unix)]
    sistema::vigilar_el_equipo(&carpeta);
    let app = app::App::nueva(&ventana, motor.handle().clone(), carpeta, false);
    app.colocar_ventana();
    app.estrenar_bandeja(Bandeja::new()?);
    app.empezar();
    // Sin icono junto al reloj no habria como abrirla.
    if !(escondido && app.ajustes.borrow().en_segundo_plano) {
        ventana.show()?;
    }
    let r = slint::run_event_loop_until_quit();
    app.al_salir(&motor);
    motor.shutdown_timeout(std::time::Duration::from_secs(2));
    #[cfg(windows)]
    if app.volver_a_empezar.get() {
        instalar::abrir_el_nuevo(&app.carpeta)?;
    }
    Ok(r?)
}

/// La carpeta del usuario, distinta de la oficial.
fn carpeta_de_datos() -> anyhow::Result<PathBuf> {
    if let Some(datos) = instalar::datos_al_lado() {
        return Ok(datos);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA");
        let base = PathBuf::from(base.context("no se sabe donde guardar los datos")?);
        let (antes, ahora) = (base.join("cliente-no-oficial"), base.join("Bitoxide"));
        // Asi se llamaba antes de tener nombre. Si Windows no deja, porque esta abierto, se sigue con la vieja.
        if antes.is_dir() && !ahora.exists() && std::fs::rename(&antes, &ahora).is_err() {
            return Ok(antes);
        }
        Ok(ahora)
    }
    #[cfg(target_os = "macos")]
    return Ok(sistema::casa()?.join("Library/Application Support/Bitoxide"));
    #[cfg(target_os = "linux")]
    {
        let datos = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
        let datos = datos.filter(|d| d.is_absolute());
        Ok(match datos {
            Some(d) => d,
            None => sistema::casa()?.join(".local/share"),
        }
        .join("Bitoxide"))
    }
}
