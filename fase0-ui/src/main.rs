//! Lista de 5.000 elementos inventados. Con `--medir`, se desplaza sola, mide y termina.

use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use slint::{ComponentHandle, ModelRc, RenderingState, Timer, TimerMode, VecModel};

slint::include_modules!();

const TOTAL: usize = 5000;
const DURACION: Duration = Duration::from_secs(10);

fn inventar() -> Vec<Entrada> {
    let sitios = [
        "Correo",
        "Banco",
        "Tienda",
        "Foro ñ",
        "Música 🎵",
        "Trabajo",
        "日本語",
    ];
    (0..TOTAL)
        .map(|i| Entrada {
            nombre: format!("{} inventado {i:04}", sitios[i % sitios.len()]).into(),
            usuario: format!("usuario{i}@example.test").into(),
            favorita: i % 9 == 0,
        })
        .collect()
}

fn filtrar(todas: &[Entrada], texto: &str) -> Vec<Entrada> {
    let texto = texto.to_lowercase();
    todas
        .iter()
        .filter(|e| {
            e.nombre.to_lowercase().contains(&texto) || e.usuario.to_lowercase().contains(&texto)
        })
        .cloned()
        .collect()
}

/// Tiempo desde que Windows creo el proceso.
#[cfg(windows)]
fn desde_el_arranque() -> Option<Duration> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };
    let cero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut inicio, mut a, mut b, mut c) = (cero, cero, cero, cero);
    // SAFETY: los cuatro punteros apuntan a variables locales validas.
    if unsafe { GetProcessTimes(GetCurrentProcess(), &mut inicio, &mut a, &mut b, &mut c) } == 0 {
        return None;
    }
    // FILETIME cuenta tramos de 100 ns desde 1601.
    let inicio = ((inicio.dwHighDateTime as u64) << 32 | inicio.dwLowDateTime as u64)
        .checked_sub(116_444_736_000_000_000)?;
    let ahora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    ahora.checked_sub(Duration::from_nanos(inicio * 100))
}

#[cfg(not(windows))]
fn desde_el_arranque() -> Option<Duration> {
    None
}

#[derive(Default)]
struct Medidas {
    primer_dibujo: Option<Duration>,
    anotar: bool,
    antes: Option<Instant>,
    anterior: Option<Instant>,
    entre_dibujos: Vec<f64>,
    por_dibujo: Vec<f64>,
}

fn resumen(nombre: &str, datos: &mut [f64]) {
    if datos.is_empty() {
        println!("{nombre}: sin datos");
        return;
    }
    datos.sort_by(f64::total_cmp);
    let p = |q: f64| datos[((datos.len() - 1) as f64 * q) as usize];
    println!(
        "{nombre}: mediana {:.1} ms, p95 {:.1} ms, p99 {:.1} ms, peor {:.1} ms ({} muestras)",
        p(0.5),
        p(0.95),
        p(0.99),
        p(1.0),
        datos.len()
    );
}

fn main() -> Result<()> {
    let medir = std::env::args().any(|a| a == "--medir");
    let todas = Rc::new(inventar());
    let ventana = Ventana::new()?;
    let poner = {
        let debil = ventana.as_weak();
        move |lista: Vec<Entrada>| {
            if let Some(v) = debil.upgrade() {
                v.set_total(lista.len() as i32);
                v.set_entradas(ModelRc::new(VecModel::from(lista)));
            }
        }
    };
    poner(todas.to_vec());
    ventana.on_buscar({
        let (todas, poner) = (todas.clone(), poner.clone());
        move |t| poner(filtrar(&todas, &t))
    });

    let medidas = Rc::new(RefCell::new(Medidas::default()));
    let aviso = ventana.window().set_rendering_notifier({
        let medidas = medidas.clone();
        move |estado, _| {
            let mut m = medidas.borrow_mut();
            let ahora = Instant::now();
            match estado {
                RenderingState::BeforeRendering => m.antes = Some(ahora),
                RenderingState::AfterRendering => {
                    if m.primer_dibujo.is_none() {
                        m.primer_dibujo = desde_el_arranque();
                    }
                    if m.anotar {
                        if let Some(a) = m.antes {
                            m.por_dibujo.push((ahora - a).as_secs_f64() * 1000.0);
                        }
                        if let Some(a) = m.anterior {
                            m.entre_dibujos.push((ahora - a).as_secs_f64() * 1000.0);
                        }
                    }
                    m.anterior = Some(ahora);
                }
                _ => {}
            }
        }
    });
    if medir && aviso.is_err() {
        println!("Este motor de dibujo no permite medir los fotogramas.");
    }

    let reloj = Timer::default();
    if medir {
        let (debil, medidas) = (ventana.as_weak(), medidas.clone());
        let nacido = Instant::now();
        let mut inicio: Option<Instant> = None;
        let mut paso = -60.0_f32;
        reloj.start(TimerMode::Repeated, Duration::from_millis(2), move || {
            let Some(v) = debil.upgrade() else { return };
            if nacido.elapsed() < Duration::from_secs(1) {
                return;
            }
            let desde = *inicio.get_or_insert_with(|| {
                let mut m = medidas.borrow_mut();
                // La espera previa no cuenta como fotograma lento.
                m.anterior = None;
                m.anotar = true;
                Instant::now()
            });
            if desde.elapsed() > DURACION {
                medidas.borrow_mut().anotar = false;
                let _ = slint::quit_event_loop();
                return;
            }
            let fondo = -(v.get_alto_contenido() - v.get_alto_visible());
            let y = v.get_desplazamiento() + paso;
            if y <= fondo || y >= 0.0 {
                paso = -paso;
            }
            v.set_desplazamiento(y.clamp(fondo, 0.0));
            v.window().request_redraw();
        });
    }
    ventana.run()?;

    if medir {
        let mut m = medidas.borrow_mut();
        if let Some(t) = m.primer_dibujo {
            println!("arranque hasta el primer dibujo: {} ms", t.as_millis());
        }
        resumen("tiempo entre fotogramas", &mut m.entre_dibujos);
        resumen("tiempo de dibujar uno", &mut m.por_dibujo);
        let mut busquedas: Vec<f64> = ["", "c", "banco", "usuario49", "nada de esto"]
            .iter()
            .cycle()
            .take(50)
            .map(|t| {
                let i = Instant::now();
                std::hint::black_box(filtrar(&todas, t));
                i.elapsed().as_secs_f64() * 1000.0
            })
            .collect();
        resumen("buscar entre 5.000", &mut busquedas);
        let ultimo = todas.last().context("lista vacia")?;
        anyhow::ensure!(filtrar(&todas, "4999").len() == 1 && ultimo.usuario.contains("4999"));
    }
    Ok(())
}
