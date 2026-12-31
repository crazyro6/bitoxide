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
    let mut argumentos = std::env::args_os().skip(1);
    while let Some(a) = argumentos.next() {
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
    std::fs::create_dir_all(&carpeta).context("no se puede crear la carpeta de datos")?;
    if sistema::despertar_a_la_otra(&carpeta) {
        if let Some(enlace) = enlace {
            let canal = nucleo::nombre_de_canal(&carpeta);
            nucleo::motor()?.block_on(nucleo::mandar_enlace(&canal, &enlace))?;
        }
        return Ok(());
    }
    sistema::vigilar_windows(&carpeta);
    let motor = nucleo::motor().context("no se pueden crear los hilos")?;
    let ventana = Ventana::new()?;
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
    Ok(r?)
}

/// La carpeta del usuario, distinta de la oficial.
fn carpeta_de_datos() -> anyhow::Result<PathBuf> {
    let base = std::env::var_os(if cfg!(windows) {
        "LOCALAPPDATA"
    } else {
        "HOME"
    });
    Ok(
        PathBuf::from(base.context("no se sabe donde guardar los datos")?)
            .join("cliente-no-oficial"),
    )
}
