//! Dialogos, generador, ajustes, solicitudes de otros dispositivos y ventana.

use std::rc::Rc;

use nucleo::{
    Alias, PassphraseGeneratorRequest, PasswordGeneratorRequest, RecetaUsuario, ServicioAlias,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::{Generada, ajustes::Generador, app::App, sistema, textos::t};

/// En el orden de la lista del dialogo.
const SERVICIOS: [ServicioAlias; 6] = [
    ServicioAlias::AddyIo,
    ServicioAlias::DuckDuckGo,
    ServicioAlias::Fastmail,
    ServicioAlias::Firefox,
    ServicioAlias::ForwardEmail,
    ServicioAlias::SimpleLogin,
];

fn corto(n: i32, minimo: u8, maximo: u8) -> u8 {
    u8::try_from(n.clamp(minimo.into(), maximo.into())).unwrap_or(minimo)
}

impl App {
    /// Borra de la pantalla y de aqui todo lo de la cuenta abierta.
    pub fn limpiar(&self) {
        self.epoca.set(self.epoca.get() + 1);
        if let Some(tarea) = self.espera.take() {
            tarea.abort();
        }
        self.pendiente.take();
        self.por_abrir.take();
        // Con sus nombres se sabria que sitios tiene la cuenta.
        self.iconos.borrow_mut().clear();
        self.pregunta.take();
        self.tras_clave.take();
        self.solicitud.take();
        self.importando.take();
        self.llave_por_abrir.take();
        self.ultima_generada.take();
        self.generador_para.take();
        self.lista.borrow_mut().clear();
        self.carpetas.borrow_mut().clear();
        self.envios.borrow_mut().clear();
        self.compartido.take();
        self.soltar_panel();
        self.ver(|e| {
            e.set_dialogo("".into());
            e.set_ocupado(false);
            e.set_aviso("".into());
            e.set_filas(ModelRc::default());
            e.set_total(0);
            e.set_lista_carpetas(ModelRc::default());
            e.set_texto_buscado("".into());
            e.set_seccion("todo".into());
            e.set_tipo(0);
            e.set_carpeta(0);
            e.set_dueno(0);
            e.set_compartir_colecciones(ModelRc::default());
            e.set_compartir_organizaciones(ModelRc::default());
            e.set_compartir_fijas("".into());
            e.set_de_quien("".into());
            e.set_solo_favoritas(false);
            e.set_generado("".into());
            e.set_resultado(ModelRc::default());
            e.set_importar_resumen(ModelRc::default());
            e.set_importar_omitidas(ModelRc::default());
            e.set_generadas(ModelRc::default());
            e.set_huella("".into());
            e.set_web_navegador("".into());
            e.set_texto_carpeta("".into());
            e.set_generador_para("".into());
            e.set_sincronizada("".into());
            e.set_no_entendidas(0);
            e.set_premium(false);
            e.set_alias_clave("".into());
            e.set_alias_dominio("".into());
            e.set_alias_direccion("".into());
            e.set_envios(ModelRc::default());
            e.set_envios_no_entendidos(0);
            e.set_texto_envios("".into());
            e.set_sin_conexion(false);
        });
        self.poner_opciones();
    }

    fn cerrar_dialogo(&self) {
        self.ver(|e| {
            e.set_dialogo("".into());
            // El de conflicto sigue: explica por que no se puede guardar.
            if !e.get_conflicto() {
                e.set_problema("".into());
            }
        });
        if self.solicitud.borrow().is_some() {
            self.ver(|e| e.set_dialogo("solicitud".into()));
        }
    }

    pub fn confirmar(&self) {
        let pregunta = self.pregunta.take();
        self.cerrar_dialogo();
        if let Some(si) = pregunta {
            si(&self.yo());
        }
    }

    pub fn cancelar(&self) {
        let dialogo = self.ver(|e| e.get_dialogo());
        match &*dialogo {
            // Ya esta en marcha: no se puede parar a medias.
            "trabajando" if self.ver(|e| e.get_ocupado()) => return,
            "importar" => {
                self.importando.take();
                self.ver(|e| e.set_ocupado(false));
            }
            "generador" => {
                // Queda en el historial lo ultimo que se vio, por si se copio a mano.
                self.recordar_generado();
                self.generador_para.take();
                self.ver(|e| {
                    e.set_generado("".into());
                    e.set_generador_para("".into());
                });
            }
            "generadas" | "antiguas" => {
                self.ver(|e| e.set_generadas(ModelRc::default()));
                if !self.ver(|e| e.get_generado()).is_empty() {
                    return self.ver(|e| e.set_dialogo("generador".into()));
                }
            }
            "solicitud" => {
                self.solicitud.take();
            }
            "ajustes" => self.guardar_ajustes(),
            "clave-llave" => {
                self.llave_por_abrir.take();
            }
            "pin" => return self.ver_ajustes(),
            "clave" => {
                // No se ha dado la contrasena: la entrada no se abre.
                self.tras_clave.take();
                if self.abierta.borrow().is_none() {
                    self.ver(|e| e.set_elegida("".into()));
                }
            }
            _ => {}
        }
        self.pregunta.take();
        self.cerrar_dialogo();
    }

    pub fn dar_clave(&self, clave: SharedString) {
        if clave.is_empty() {
            return self.ver(|e| e.set_problema(t("masterPasswordRequired").into()));
        }
        self.con_sesion(
            |s| async move { s.comprobar_clave(&clave).await },
            |app, ()| {
                // Puede haberse cancelado mientras se comprobaba.
                if let Some(luego) = app.tras_clave.take() {
                    app.cerrar_dialogo();
                    luego(app);
                }
            },
        );
    }

    // -----------------------------------------------------------------------------------------
    // Generador

    pub fn poner_generador(&self) {
        let g = self.ajustes.borrow().generador.clone();
        self.ver(|e| {
            e.set_generar_que(g.que);
            e.set_largo(g.largo);
            e.set_mayusculas(g.mayusculas);
            e.set_minusculas(g.minusculas);
            e.set_cifras(g.cifras);
            e.set_signos(g.signos);
            e.set_min_cifras(g.min_cifras);
            e.set_min_signos(g.min_signos);
            e.set_sin_ambiguos(g.sin_ambiguos);
            e.set_palabras(g.palabras);
            e.set_separador(g.separador.into());
            e.set_frase_mayuscula(g.frase_mayuscula);
            e.set_frase_numero(g.frase_numero);
            e.set_usuario_tipo(g.usuario_tipo);
            e.set_usuario_mayuscula(g.usuario_mayuscula);
            e.set_usuario_numero(g.usuario_numero);
        });
    }

    pub fn leer_generador(&self) {
        let g = self.ver(|e| Generador {
            que: e.get_generar_que(),
            largo: e.get_largo(),
            mayusculas: e.get_mayusculas(),
            minusculas: e.get_minusculas(),
            cifras: e.get_cifras(),
            signos: e.get_signos(),
            min_cifras: e.get_min_cifras(),
            min_signos: e.get_min_signos(),
            sin_ambiguos: e.get_sin_ambiguos(),
            palabras: e.get_palabras(),
            separador: e.get_separador().into(),
            frase_mayuscula: e.get_frase_mayuscula(),
            frase_numero: e.get_frase_numero(),
            usuario_tipo: e.get_usuario_tipo(),
            usuario_mayuscula: e.get_usuario_mayuscula(),
            usuario_numero: e.get_usuario_numero(),
        });
        self.ajustes.borrow_mut().generador = g;
    }

    /// `para` es `clave`, `usuario` o nada si se abre desde el menu.
    pub fn abrir_generador(&self, para: SharedString, campo: SharedString) {
        *self.generador_para.borrow_mut() = campo.into();
        self.ver(|e| {
            match &*para {
                "usuario" => e.set_generar_que(2),
                "clave" if e.get_generar_que() == 2 => e.set_generar_que(0),
                _ => {}
            }
            e.set_generador_para(para);
            e.set_problema("".into());
            e.set_dialogo("generador".into());
        });
        self.poner_alias();
        self.generar();
    }

    /// Los datos del servicio de alias que se usaron la ultima vez.
    fn poner_alias(&self) {
        let Some(s) = self.sesion() else { return };
        self.tarea(async move { s.alias().await }, |app, r| {
            let Ok(a) = r else { return };
            app.ver(|e| {
                e.set_alias_servicio(a.servicio as i32);
                e.set_alias_clave(a.clave.as_str().into());
                e.set_alias_dominio(a.dominio.into());
                e.set_alias_direccion(a.direccion.into());
            });
        });
    }

    /// Pide una direccion nueva al servicio de alias.
    pub fn alias_crear(&self) {
        let servicio = self.ver(|e| e.get_alias_servicio());
        let Some(servicio) = usize::try_from(servicio)
            .ok()
            .and_then(|n| SERVICIOS.get(n).copied())
        else {
            return;
        };
        let (clave, dominio, direccion) = self.ver(|e| {
            (
                e.get_alias_clave(),
                e.get_alias_dominio(),
                e.get_alias_direccion(),
            )
        });
        let de_serie = match servicio {
            ServicioAlias::AddyIo => "https://app.addy.io",
            ServicioAlias::SimpleLogin => "https://app.simplelogin.io",
            _ => "",
        };
        let direccion = match direccion.trim() {
            "" => de_serie,
            d => d,
        };
        let con_dominio = matches!(
            servicio,
            ServicioAlias::AddyIo | ServicioAlias::ForwardEmail
        );
        let falta = if clave.trim().is_empty() {
            Some("aliasFaltaClave")
        } else if con_dominio && dominio.trim().is_empty() {
            Some("aliasFaltaDominio")
        } else if !de_serie.is_empty() && !direccion.starts_with("https://") {
            // La clave iria sin cifrar.
            Some("aliasDireccionMal")
        } else {
            None
        };
        if let Some(falta) = falta {
            return self.ver(|e| e.set_problema(t(falta).into()));
        }
        let a = Alias {
            servicio,
            clave: clave.trim().to_owned().into(),
            dominio: dominio.trim().into(),
            direccion: direccion.into(),
        };
        self.con_sesion(
            |s| async move {
                let nueva = s.generar_usuario(RecetaUsuario::Alias(a.clone())).await?;
                s.recordar_alias(&a).await?;
                Ok(nueva)
            },
            |app, nueva| app.ver(|e| e.set_generado(nueva.into())),
        );
    }

    pub fn generar(&self) {
        let Some(s) = self.sesion() else { return };
        self.ver(|e| {
            if !(e.get_mayusculas() || e.get_minusculas() || e.get_cifras() || e.get_signos()) {
                e.set_minusculas(true);
            }
        });
        self.cumplir_norma_generador();
        self.leer_generador();
        let g = self.ajustes.borrow().generador.clone();
        let (correo, dominio) = self.ver(|e| (e.get_usuario_correo(), e.get_usuario_dominio()));
        let tanda = self.tanda.get() + 1;
        self.tanda.set(tanda);
        let trabajo = async move {
            match g.que {
                0 => {
                    let minimo = |si: bool, n: i32| si.then(|| corto(n, 0, 9));
                    let (cifras, signos) = (
                        minimo(g.cifras, g.min_cifras),
                        minimo(g.signos, g.min_signos),
                    );
                    // Nunca mas corta que la suma de lo que se le exige.
                    let suma = u8::from(g.mayusculas)
                        + u8::from(g.minusculas)
                        + cifras.unwrap_or(0).max(u8::from(g.cifras))
                        + signos.unwrap_or(0).max(u8::from(g.signos));
                    s.generar_clave(PasswordGeneratorRequest {
                        lowercase: g.minusculas,
                        uppercase: g.mayusculas,
                        numbers: g.cifras,
                        special: g.signos,
                        length: corto(g.largo, 5, 128).max(suma),
                        avoid_ambiguous: g.sin_ambiguos,
                        min_lowercase: None,
                        min_uppercase: None,
                        min_number: cifras,
                        min_special: signos,
                        custom_required_chars: None,
                        custom_allowed_chars: None,
                        max_consecutive: None,
                    })
                }
                1 => s.generar_frase(PassphraseGeneratorRequest {
                    num_words: corto(g.palabras, 3, 20),
                    word_separator: g.separador,
                    capitalize: g.frase_mayuscula,
                    include_number: g.frase_numero,
                }),
                _ => {
                    let receta = match g.usuario_tipo {
                        1 if correo.contains('@') => RecetaUsuario::CorreoConAnadido {
                            correo: correo.trim().into(),
                        },
                        2 if !dominio.trim().is_empty() => RecetaUsuario::Dominio {
                            dominio: dominio.trim().trim_start_matches('@').into(),
                        },
                        0 => RecetaUsuario::Palabra {
                            mayuscula: g.usuario_mayuscula,
                            numero: g.usuario_numero,
                        },
                        // El alias se crea de verdad: solo al pulsar su boton.
                        // Falta el correo o el dominio: todavia no hay nada que ensenar.
                        _ => return Ok(String::new()),
                    };
                    s.generar_usuario(receta).await
                }
            }
        };
        self.tarea(trabajo, move |app, r| {
            if app.tanda.get() != tanda || app.ver(|e| e.get_dialogo()) != "generador" {
                return;
            }
            match r {
                Ok(v) => app.ver(|e| {
                    e.set_problema("".into());
                    e.set_generado(v.into());
                }),
                Err(f) => {
                    app.ver(|e| e.set_generado("".into()));
                    app.problema(&f);
                }
            }
        });
    }

    fn recordar_generado(&self) {
        let generado = self.ver(|e| e.get_generado());
        let (Some(s), false) = (self.sesion(), generado.is_empty()) else {
            return;
        };
        if self.ultima_generada.borrow().as_ref() == Some(&generado) {
            return;
        }
        *self.ultima_generada.borrow_mut() = Some(generado.clone());
        self.tarea(
            async move { s.recordar_generada(&generado).await },
            |app, r| {
                if let Err(f) = r {
                    app.avisar(&crate::textos::fallo(&f));
                }
            },
        );
    }

    pub fn copiar_generado(&self) {
        let generado = self.ver(|e| e.get_generado());
        if !generado.is_empty() {
            self.copiar(&generado);
            self.recordar_generado();
        }
    }

    pub fn usar_generado(&self) {
        let clave = self.generador_para.take();
        let generado = self.ver(|e| e.get_generado());
        if clave == "envio.clave" {
            self.ver(|e| e.set_envio_clave(generado.clone()));
        }
        let secciones = self.ver(|e| e.get_formulario());
        for s in secciones.iter() {
            for (i, mut c) in s.campos.iter().enumerate() {
                if c.clave == clave.as_str() {
                    c.valor = generado.clone();
                    s.campos.set_row_data(i, c);
                }
            }
        }
        self.cancelar();
    }

    fn poner_generadas(&self, lista: &[nucleo::boveda::PasswordHistoryView], dialogo: &str) {
        let filas = lista.iter().map(|p| Generada {
            valor: (&p.password).into(),
            fecha: p
                .last_used_date
                .with_timezone(&chrono::Local)
                .format("%d/%m/%Y %H:%M")
                .to_string()
                .into(),
        });
        let filas = ModelRc::new(VecModel::from_iter(filas));
        self.ver(|e| {
            e.set_generadas(filas);
            e.set_dialogo(dialogo.into());
        });
    }

    pub fn ver_generadas(&self) {
        self.recordar_generado();
        let Some(s) = self.sesion() else { return };
        self.tarea(async move { s.generadas().await }, |app, r| match r {
            Ok(g) => app.poner_generadas(&g, "generadas"),
            Err(f) => app.problema(&f),
        });
    }

    pub fn ver_antiguas(&self) {
        let antiguas = self
            .abierta
            .borrow()
            .as_ref()
            .and_then(|a| a.entrada.vista.password_history.clone());
        self.poner_generadas(&antiguas.unwrap_or_default(), "antiguas");
    }

    pub fn borrar_generadas(&self) {
        let texto = "clearGeneratorHistoryDescription";
        self.preguntar(
            "clearGeneratorHistoryTitle",
            texto,
            "clearHistory",
            true,
            |app| {
                app.ver(|e| e.set_generadas(ModelRc::default()));
                app.con_sesion(
                    |s| async move { s.olvidar_generadas().await },
                    |app, ()| app.avisar(&t("historialBorrado")),
                );
            },
        );
    }

    pub fn copiar_texto(&self, texto: SharedString) {
        self.copiar(&texto);
    }

    // -----------------------------------------------------------------------------------------
    // Ajustes, huella y solicitudes

    pub fn ver_ajustes(&self) {
        self.ver(|e| {
            e.set_problema("".into());
            e.set_dialogo("ajustes".into());
        });
        self.poner_atajos();
        self.poner_reemplazo();
    }

    pub fn cambiar_ajustes(&self) {
        let idioma = self.ajustes.borrow().idioma;
        self.ver(|e| {
            let mut a = self.ajustes.borrow_mut();
            a.idioma = e.get_ajuste_idioma();
            a.tema = e.get_ajuste_tema();
            a.bloqueo = e.get_ajuste_bloqueo();
            a.minutos = u32::try_from(e.get_ajuste_minutos()).unwrap_or(1);
            a.al_bloquear = e.get_ajuste_al_bloquear();
            a.portapapeles = e.get_ajuste_portapapeles();
            a.minimizar_al_copiar = e.get_ajuste_minimizar();
            a.iconos = e.get_ajuste_iconos();
            a.en_segundo_plano = e.get_ajuste_segundo_plano();
            a.capturas = e.get_ajuste_capturas();
            a.ssh = e.get_ajuste_ssh();
            a.autoescritura = e.get_ajuste_autoescritura();
            a.actualizaciones = e.get_ajuste_actualizaciones();
        });
        if idioma == self.ajustes.borrow().idioma {
            let tema = self.ajustes.borrow().tema;
            self.ventana().invoke_poner_tema(tema);
        } else {
            self.poner_idioma();
            self.poner_hora();
            // Las listas de este dialogo cambian de texto: que no pierdan lo elegido.
            let a = self.ajustes.borrow().clone();
            self.ver(|e| {
                e.set_ajuste_idioma(a.idioma);
                e.set_ajuste_tema(a.tema);
                e.set_ajuste_bloqueo(a.bloqueo);
                e.set_ajuste_al_bloquear(a.al_bloquear);
                e.set_ajuste_portapapeles(a.portapapeles);
                e.set_ajuste_autoescritura(a.autoescritura);
            });
        }
        self.poner_bandeja();
        self.poner_capturas();
        self.poner_ssh();
        self.poner_autoescritura();
        self.guardar_ajustes();
    }

    /// Vive en el registro de Windows y no en los ajustes: tambien se quita desde Windows.
    pub fn cambiar_inicio(&self) {
        let si = self.ver(|e| e.get_ajuste_inicio());
        if self.en_pruebas() {
            return;
        }
        if let Err(e) = sistema::empezar_con_el_equipo(si) {
            self.ver(|e| e.set_ajuste_inicio(!si));
            self.avisar(&format!("{} {e}", t("falloAjustes")));
        }
    }

    pub fn ver_huella(&self) {
        self.con_sesion(
            |s| async move { s.huella() },
            |app, h| {
                app.ver(|e| {
                    e.set_huella(h.into());
                    e.set_dialogo("huella".into());
                });
            },
        );
    }

    /// Otro equipo quiere entrar en la cuenta.
    pub fn mirar_solicitudes(&self) {
        let Some(s) = self.sesion() else { return };
        self.tarea(async move { s.solicitudes().await }, |app, r| {
            let Some(s) = r.ok().and_then(|v| v.into_iter().max_by_key(|s| s.creada)) else {
                return;
            };
            app.ver(|e| {
                e.set_solicitud_huella(s.huella.clone().into());
                e.set_solicitud_equipo(s.dispositivo.clone().unwrap_or_default().into());
                e.set_solicitud_ip(s.ip.clone().unwrap_or_default().into());
                let hora = s.creada.map(|c| {
                    let c = c.with_timezone(&chrono::Local);
                    c.format("%d/%m/%Y %H:%M").to_string()
                });
                e.set_solicitud_hora(hora.unwrap_or_default().into());
                if e.get_dialogo() == "" {
                    e.set_problema("".into());
                    e.set_dialogo("solicitud".into());
                }
            });
            *app.solicitud.borrow_mut() = Some(s);
        });
    }

    pub fn contestar(&self, si: bool) {
        let Some(sol) = self.solicitud.borrow().clone() else {
            return;
        };
        self.con_sesion(
            move |s| async move { s.contestar(&sol, si).await },
            move |app, ()| {
                app.solicitud.take();
                app.cerrar_dialogo();
                app.avisar(&t(if si {
                    "loginApproved"
                } else {
                    "accesoDenegado"
                }));
            },
        );
    }

    // -----------------------------------------------------------------------------------------
    // Ventana

    pub fn pantalla_completa(&self) {
        let v = self.ventana();
        let ahora = v.window().is_fullscreen();
        v.window().set_fullscreen(!ahora);
    }

    pub fn minimizar(&self) {
        self.ventana().window().set_minimized(true);
    }

    pub fn cerrar(&self) {
        // La pregunta se tiene que ver, aunque se cierre desde el icono del reloj.
        if self.hay_cambios() {
            self.traer();
        }
        self.si_no_hay_cambios(|_: &Rc<App>| {
            let _ = slint::quit_event_loop();
        });
    }
}
