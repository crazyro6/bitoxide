//! Programa de escritorio para cuentas de Bitwarden. No oficial.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod ajustes;
mod app;
mod boveda;
mod compartir;
mod copias;
mod cuentas;
mod editar;
mod entrar;
mod formulario;
mod idiomas;
mod organizaciones;
mod otros;
#[cfg(test)]
mod pruebas;
mod sistema;
mod textos;

use std::path::PathBuf;

use anyhow::Context;

slint::include_modules!();

fn main() -> anyhow::Result<()> {
    let carpeta = carpeta_de_datos()?;
    std::fs::create_dir_all(&carpeta).context("no se puede crear la carpeta de datos")?;
    let motor = nucleo::motor().context("no se pueden crear los hilos")?;
    let ventana = Ventana::new()?;
    let app = app::App::nueva(&ventana, motor.handle().clone(), carpeta, false);
    app.colocar_ventana();
    app.empezar();
    let r = slint::ComponentHandle::run(&ventana);
    app.al_salir(&motor);
    motor.shutdown_timeout(std::time::Duration::from_secs(2));
    Ok(r?)
}

/// `--datos <carpeta>` para las pruebas. Si no, la carpeta del usuario, distinta de la oficial.
fn carpeta_de_datos() -> anyhow::Result<PathBuf> {
    let mut argumentos = std::env::args_os().skip(1);
    if argumentos.next().is_some_and(|a| a == "--datos") {
        return argumentos
            .next()
            .map(PathBuf::from)
            .context("falta la carpeta");
    }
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
