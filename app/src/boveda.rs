//! La lista, los filtros, el detalle, las carpetas y la papelera.

use std::rc::Rc;

use nucleo::{
    CollectionId, Entrada, Fallo, OrganizationId,
    boveda::{CipherId, CipherRepromptType, CipherType, CipherView, FolderId},
};
use slint::{Model, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, VecModel};

use crate::{
    Estado, Fila, FilaCarpeta,
    app::{Abierta, App, CarpetaVista},
    formulario::{self, TIPOS},
    sistema, textos,
    textos::t,
};

/// Lo justo de cada entrada para la lista. El resto se pide al abrirla.
pub struct Resumen {
    pub id: CipherId,
    pub nombre: String,
    detalle: String,
    pub tipo: CipherType,
    pub carpeta: Option<FolderId>,
    favorita: bool,
    pub borrada: bool,
    archivada: bool,
    pub organizacion: Option<OrganizationId>,
    pub colecciones: Vec<CollectionId>,
    adjuntos: bool,
    usuario: bool,
    clave: bool,
    /// De donde es su icono.
    sitio: String,
    /// Nombre, detalle y webs, sin acentos ni mayusculas.
    buscable: String,
    orden: String,
}

impl Resumen {
    fn de(e: Entrada) -> Option<Self> {
        let v = e.vista;
        let detalle = formulario::subtitulo(&v);
        let webs = v.login.iter().flat_map(|l| l.uris.iter().flatten());
        let mut buscable = format!("{}\n{detalle}", v.name);
        for w in webs.filter_map(|u| u.uri.as_deref()) {
            buscable.push('\n');
            buscable.push_str(w);
        }
        Some(Self {
            id: v.id?,
            tipo: v.r#type,
            carpeta: v.folder_id,
            favorita: v.favorite,
            borrada: v.deleted_date.is_some(),
            archivada: v.archived_date.is_some(),
            organizacion: v.organization_id,
            colecciones: v.collection_ids.clone(),
            adjuntos: v.attachments.as_ref().is_some_and(|a| !a.is_empty()),
            usuario: formulario::valor(&v, "usuario").is_some(),
            clave: formulario::valor(&v, "clave").is_some(),
            sitio: sitio_del_icono(&v),
            buscable: sin_acentos(&buscable),
            orden: sin_acentos(&v.name),
            nombre: v.name.clone(),
            detalle,
        })
    }
}

/// El sitio de la primera web, si es de internet.
fn sitio_del_icono(v: &nucleo::boveda::CipherView) -> String {
    let web = v.login.iter().flat_map(|l| l.uris.iter().flatten()).next();
    let web = web.and_then(|u| u.uri.as_deref());
    web.and_then(nucleo::sitio_de).unwrap_or_default()
}

/// Llega de fuera: se mira el tamano antes de abrirla.
fn abrir_imagen(datos: &[u8]) -> Option<SharedPixelBuffer<Rgba8Pixel>> {
    let mut limites = image::Limits::default();
    limites.max_image_width = Some(1024);
    limites.max_image_height = Some(1024);
    limites.max_alloc = Some(16 * 1024 * 1024);
    let mut lector = image::ImageReader::new(std::io::Cursor::new(datos));
    lector.limits(limites);
    let imagen = lector.with_guessed_format().ok()?.decode().ok()?;
    // Al doble de como se ve, para que con zoom no se note.
    let imagen = imagen.thumbnail(64, 64).into_rgba8();
    Some(SharedPixelBuffer::clone_from_slice(
        imagen.as_raw(),
        imagen.width(),
        imagen.height(),
    ))
}

/// Minusculas y sin los acentos del espanol y los idiomas cercanos.
pub fn sin_acentos(texto: &str) -> String {
    texto
        .chars()
        .flat_map(char::to_lowercase)
        .filter(|c| !('\u{300}'..='\u{36f}').contains(c))
        .map(|c| match c {
            'á' | 'à' | 'ä' | 'â' | 'ã' | 'å' => 'a',
            'é' | 'è' | 'ë' | 'ê' => 'e',
            'í' | 'ì' | 'ï' | 'î' => 'i',
            'ó' | 'ò' | 'ö' | 'ô' | 'õ' => 'o',
            'ú' | 'ù' | 'ü' | 'û' => 'u',
            'ñ' => 'n',
            'ç' => 'c',
            c => c,
        })
        .collect()
}

fn textos_modelo(v: impl IntoIterator<Item = String>) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from_iter(v.into_iter().map(SharedString::from)))
}

impl App {
    /// Listas de opciones, que dependen del idioma y de las carpetas.
    pub fn poner_opciones(&self) {
        let mut tipos = vec![t("allItems")];
        tipos.extend(TIPOS.iter().map(|x| t(x.1)));
        let mut carpetas = vec![t("todasLasCarpetas"), t("noneFolder")];
        carpetas.extend(self.carpetas.borrow().iter().map(|c| c.nombre.clone()));
        let duenos = self.nombres_de_duenos();
        let con_enlace = self.edicion.borrow().as_ref().map(|e| e.borrador.tipo());
        self.ver(|e| {
            // Cambiar la lista de opciones no debe cambiar la elegida.
            let (tipo, carpeta) = (e.get_tipo(), e.get_carpeta());
            e.set_tipos(textos_modelo(tipos));
            e.set_carpetas(textos_modelo(carpetas));
            e.set_tipo(tipo);
            e.set_carpeta(carpeta);
            let dueno = e.get_dueno();
            e.set_duenos(textos_modelo(duenos));
            e.set_dueno(dueno);
            let campos = formulario::tipos_de_campo(con_enlace.unwrap_or(CipherType::Login));
            e.set_tipos_campo(textos_modelo(campos));
        });
        self.poner_detalle();
    }

    /// Vuelve a leer la boveda de este equipo.
    pub fn recargar(&self) {
        let Some(s) = self.sesion() else { return };
        let trabajo = async move {
            let lista = s.entradas().await?;
            let carpetas = s.carpetas().await?;
            let faltan = lista.no_entendidas;
            let mut resumen: Vec<_> = lista.entradas.into_iter().filter_map(Resumen::de).collect();
            resumen.sort_by(|a, b| a.orden.cmp(&b.orden).then_with(|| a.nombre.cmp(&b.nombre)));
            let mut carpetas: Vec<_> = carpetas
                .into_iter()
                .filter_map(|c| {
                    Some(CarpetaVista {
                        id: c.vista.id?,
                        nombre: c.vista.name,
                        danada: c.danada,
                    })
                })
                .collect();
            carpetas.sort_by_key(|c| sin_acentos(&c.nombre));
            let envios = s.envios().await?;
            let compartido = (
                s.organizaciones().await,
                s.colecciones().await?,
                s.normas().await,
            );
            let premium = s.premium().await;
            Ok((resumen, carpetas, faltan, envios, premium, compartido))
        };
        self.tarea(trabajo, |app, r| match r {
            Ok((lista, carpetas, faltan, envios, premium, (orgs, colecciones, normas))) => {
                app.recibir_compartido(orgs, colecciones, normas);
                app.recibir(lista, carpetas);
                app.recibir_envios(envios);
                app.ver(|e| {
                    e.set_no_entendidas(faltan as i32);
                    e.set_premium(premium);
                });
                app.poner_hora();
            }
            Err(Fallo::Bloqueada) => {}
            Err(f) => app.problema(&f),
        });
    }

    #[cfg(test)]
    pub fn probar_lista(&self, entradas: Vec<Entrada>) {
        self.recibir(
            entradas.into_iter().filter_map(Resumen::de).collect(),
            vec![],
        );
    }

    fn recibir(&self, lista: Vec<Resumen>, carpetas: Vec<CarpetaVista>) {
        // La carpeta elegida en el filtro puede haber cambiado de sitio o no estar.
        let elegida = usize::try_from(self.ver(|e| e.get_carpeta())).unwrap_or(0);
        let nuevo = if elegida < 2 {
            elegida
        } else {
            let id = self.carpetas.borrow().get(elegida - 2).map(|c| c.id);
            let sitio = carpetas.iter().position(|c| Some(c.id) == id);
            sitio.map_or(0, |i| i + 2)
        };
        *self.lista.borrow_mut() = lista;
        *self.carpetas.borrow_mut() = carpetas;
        self.ver(|e| e.set_carpeta(nuevo as i32));
        self.poner_opciones();
        self.filtrar();
        self.refrescar_abierta();
    }

    pub fn filtrar(&self) {
        let carpetas = self.carpetas.borrow();
        let lista = self.lista.borrow();
        let nombre_carpeta = |id: Option<FolderId>| {
            let c = carpetas.iter().find(|c| Some(c.id) == id);
            c.map(|c| c.nombre.clone()).unwrap_or_default()
        };
        let (seccion, texto, tipo, carpeta, favoritas) = self.ver(|e| {
            (
                e.get_seccion(),
                sin_acentos(e.get_texto_buscado().trim()),
                e.get_tipo(),
                e.get_carpeta(),
                e.get_solo_favoritas(),
            )
        });
        let dueno = self.dueno_elegido();
        let palabras: Vec<&str> = texto.split_whitespace().collect();
        let tipo = usize::try_from(tipo - 1).ok().and_then(|i| TIPOS.get(i));
        let filas: Vec<Fila> = lista
            .iter()
            .filter(|r| match &*seccion {
                "papelera" => r.borrada,
                "archivo" => r.archivada && !r.borrada,
                _ => !r.borrada && !r.archivada,
            })
            .filter(|r| tipo.is_none_or(|t| t.0 == r.tipo))
            .filter(|r| match carpeta {
                0 => true,
                // Una carpeta que ya no existe cuenta como ninguna.
                1 => !carpetas.iter().any(|c| Some(c.id) == r.carpeta),
                n => carpetas
                    .get(n as usize - 2)
                    .is_some_and(|c| Some(c.id) == r.carpeta),
            })
            .filter(|r| !favoritas || r.favorita)
            .filter(|r| dueno.incluye(r))
            .filter(|r| palabras.iter().all(|p| r.buscable.contains(p)))
            .map(|r| Fila {
                id: r.id.to_string().into(),
                nombre: r.nombre.clone().into(),
                detalle: r.detalle.clone().into(),
                icono: TIPOS[formulario::puesto_del_tipo(r.tipo)].2.into(),
                sitio: r.sitio.clone().into(),
                carpeta: nombre_carpeta(r.carpeta).into(),
                favorita: r.favorita,
                adjuntos: r.adjuntos,
                organizacion: r.organizacion.is_some(),
                usuario: r.usuario,
                clave: r.clave,
            })
            .collect();
        let cuenta = |c: &CarpetaVista| {
            let dentro = lista.iter().filter(|r| r.carpeta == Some(c.id));
            dentro.filter(|r| !r.borrada && !r.archivada).count()
        };
        let vistas: Vec<_> = carpetas
            .iter()
            .map(|c| FilaCarpeta {
                id: c.id.to_string().into(),
                nombre: c.nombre.clone().into(),
                cuantas: cuenta(c) as i32,
                danada: c.danada,
            })
            .collect();
        self.ver(|e| {
            e.set_total(filas.len() as i32);
            e.set_filas(ModelRc::new(VecModel::from(filas)));
            e.set_lista_carpetas(ModelRc::new(VecModel::from(vistas)));
        });
    }

    pub fn ir_a(&self, seccion: SharedString) {
        self.si_no_hay_cambios(move |app| {
            app.soltar_panel();
            app.ver(|e| {
                e.set_problema("".into());
                e.set_seccion(seccion);
                e.set_texto_buscado("".into());
                e.set_tipo(0);
                e.set_carpeta(0);
                e.set_dueno(0);
                e.set_solo_favoritas(false);
            });
            app.filtrar();
        });
    }

    // -----------------------------------------------------------------------------------------
    // Detalle

    pub fn ver_entrada(&self, id: SharedString) {
        let ya = self.ver(|e| e.get_elegida() == id && e.get_panel() == "ver");
        let Ok(id) = id.parse::<CipherId>() else {
            return;
        };
        if ya {
            return;
        }
        self.si_no_hay_cambios(move |app| {
            app.soltar_panel();
            app.ver(|e| e.set_elegida(id.to_string().into()));
            app.con_permiso(id, move |app, entrada| {
                *app.abierta.borrow_mut() = Some(Abierta { id, entrada });
                app.ver(|e| e.set_panel("ver".into()));
                app.poner_detalle();
            });
        });
    }

    /// Lee una entrada. Si vuelve a pedir la contrasena maestra, primero hay que darla.
    fn con_permiso(&self, id: CipherId, luego: impl FnOnce(&Rc<App>, Entrada) + 'static) {
        let Some(s) = self.sesion() else { return };
        self.tarea(async move { s.entrada(id).await }, move |app, r| match r {
            // Mientras se leia se ha elegido otra: esta ya no interesa.
            Ok(_) if app.ver(|e| e.get_elegida()) != id.to_string() => {}
            Ok(entrada) if entrada.vista.reprompt == CipherRepromptType::None => {
                luego(app, entrada);
            }
            Ok(entrada) => {
                *app.tras_clave.borrow_mut() = Some(Box::new(move |app| luego(app, entrada)));
                app.ver(|e| {
                    e.set_problema("".into());
                    e.set_dialogo("clave".into());
                });
            }
            Err(f) => app.problema(&f),
        });
    }

    /// Tras un cambio en la boveda, lo que se ve a la derecha se pone al dia.
    fn refrescar_abierta(&self) {
        let id = self.abierta.borrow().as_ref().map(|a| a.id);
        let (Some(id), Some(s)) = (id, self.sesion()) else {
            return;
        };
        if self.edicion.borrow().is_some() {
            return;
        }
        self.tarea(async move { s.entrada(id).await }, move |app, r| {
            if app.edicion.borrow().is_some() {
                return;
            }
            let otra = app.abierta.borrow().as_ref().is_none_or(|a| a.id != id);
            match r {
                _ if otra => {}
                Ok(entrada) => {
                    // Si entro o salio de la papelera o del archivo, ya no esta en esta lista.
                    let antes = app.abierta.borrow().as_ref().map(sitio);
                    let nueva = Abierta { id, entrada };
                    if antes != Some(sitio(&nueva)) {
                        return app.soltar_panel();
                    }
                    *app.abierta.borrow_mut() = Some(nueva);
                    app.poner_detalle();
                }
                Err(_) => app.soltar_panel(),
            }
        });
    }

    pub fn poner_detalle(&self) {
        let abierta = self.abierta.borrow();
        let Some(a) = abierta.as_ref() else { return };
        if self.edicion.borrow().is_some() {
            return;
        }
        let v = &a.entrada.vista;
        let visibles = self.visibles.borrow();
        let secciones = formulario::detalle(v, &|c| visibles.contains(c));
        let carpetas = self.carpetas.borrow();
        let carpeta = carpetas.iter().find(|c| Some(c.id) == v.folder_id);
        let carpeta = carpeta.map_or_else(|| t("noneFolder"), |c| c.nombre.clone());
        let suspendida = v.organization_id.is_some_and(|o| !self.esta_activa(o));
        let motivo = if suspendida {
            Some(t("organizacionSuspendida"))
        } else {
            a.entrada.solo_lectura.map(textos::motivo)
        };
        let propio = !suspendida && a.entrada.solo_lo_propio();
        let borrable = !suspendida && !v.partial && nucleo::se_puede_borrar(v);
        let restaurable = !suspendida && !v.partial && nucleo::se_puede_restaurar(v);
        let compartible = motivo.is_none() && self.se_puede_compartir(v);
        let de_quien = self.de_quien(v);
        let antiguas = v.password_history.as_ref().map_or(0, Vec::len);
        let tipo = TIPOS[formulario::puesto_del_tipo(v.r#type)];
        self.ver(|e| {
            e.set_titulo_panel(t(tipo.1).into());
            e.set_nombre(v.name.clone().into());
            e.set_icono(tipo.2.into());
            e.set_sitio(sitio_del_icono(v).into());
            e.set_nombre_carpeta(carpeta.into());
            e.set_favorita(v.favorite);
            e.set_borrada(v.deleted_date.is_some());
            e.set_archivada(v.archived_date.is_some());
            e.set_solo_lectura(motivo.unwrap_or_default().into());
            e.set_solo_lo_propio(propio);
            e.set_borrable(borrable);
            e.set_restaurable(restaurable);
            e.set_compartible(compartible);
            e.set_clonable(v.view_password && !v.partial);
            e.set_de_organizacion(v.organization_id.is_some());
            e.set_de_quien(de_quien.into());
            e.set_cuantas_antiguas(if v.view_password { antiguas as i32 } else { 0 });
            e.set_secciones(ModelRc::new(VecModel::from(secciones)));
        });
        self.poner_adjuntos(v.attachments.as_ref());
        drop((abierta, visibles, carpetas));
        self.poner_codigo();
    }

    /// Calcula el codigo de un solo uso de la entrada abierta.
    pub fn poner_codigo(&self) {
        let clave = self.abierta.borrow().as_ref().and_then(|a| {
            let clave = formulario::valor(&a.entrada.vista, "totp")?;
            self.edicion.borrow().is_none().then_some(clave)
        });
        let Some(clave) = clave else { return };
        let (texto, quedan, parte) = match nucleo::codigo(&clave) {
            Ok(c) => {
                let periodo = i64::from(c.periodo.max(1));
                let quedan = periodo - chrono::Utc::now().timestamp() % periodo;
                (partir(&c.codigo), quedan, quedan as f32 / periodo as f32)
            }
            Err(_) => (t("codigoMal"), 0, 0.),
        };
        self.ver(|e| {
            e.set_codigo(texto.into());
            e.set_codigo_quedan(quedan as i32);
            e.set_codigo_parte(parte);
        });
    }

    fn dato_abierto(&self, clave: &str) -> Option<String> {
        let abierta = self.abierta.borrow();
        valor_para_copiar(&abierta.as_ref()?.entrada.vista, clave)
    }

    pub fn copiar_dato(&self, clave: SharedString) {
        match self.dato_abierto(&clave) {
            Some(v) => self.copiar(&v),
            None => self.avisar(&t("noDetailsToCopy")),
        }
    }

    /// Copia de una entrada de la lista, sin abrirla.
    pub fn copiar_de(&self, id: SharedString, que: SharedString) {
        let Ok(id) = id.parse::<CipherId>() else {
            return;
        };
        if self.abierta.borrow().as_ref().is_some_and(|a| a.id == id) {
            return self.copiar_dato(que);
        }
        self.si_no_hay_cambios(move |app| {
            if app.abierta.borrow().is_some() || app.edicion.borrow().is_some() {
                app.soltar_panel();
            }
            app.ver(|e| e.set_elegida(id.to_string().into()));
            app.con_permiso(id, move |app, e| match valor_para_copiar(&e.vista, &que) {
                Some(v) => app.copiar(&v),
                None => app.avisar(&t("noDetailsToCopy")),
            });
        });
    }

    pub fn mostrar(&self, clave: SharedString) {
        {
            let mut v = self.visibles.borrow_mut();
            if !v.remove(&*clave) {
                v.insert(clave.to_string());
            }
        }
        // Solo cambia esa fila: asi el foco del teclado se queda donde estaba.
        let abierta = self.abierta.borrow();
        let Some(a) = abierta.as_ref() else { return };
        let visible = self.visibles.borrow().contains(&*clave);
        let valor = formulario::valor(&a.entrada.vista, &clave).unwrap_or_default();
        let secciones = self.ver(|e| e.get_secciones());
        for s in secciones.iter() {
            for (i, mut d) in s.datos.iter().enumerate() {
                if d.clave == clave {
                    d.visible = visible;
                    d.valor = if visible { (&valor).into() } else { "".into() };
                    s.datos.set_row_data(i, d);
                    return;
                }
            }
        }
    }

    pub fn abrir(&self, clave: SharedString) {
        let web = self.dato_abierto(&clave);
        match web.and_then(|w| formulario::direccion_web(&w)) {
            Some(w) => self.navegador(&w),
            None => self.avisar(&t("webMal")),
        }
    }

    /// Una pagina de la web del servidor de la cuenta.
    pub fn abrir_web(&self, parte: SharedString) {
        let servidor = match &*self.ver(|e| e.get_pantalla()) {
            "entrar" => match self.ver(|e| e.get_donde()) {
                0 => Some(nucleo::Servidor::bitwarden_com()),
                1 => Some(nucleo::Servidor::bitwarden_eu()),
                _ => None,
            },
            _ => self.servidor.borrow().clone(),
        };
        if let Some(s) = servidor {
            self.navegador(&format!("{}/{parte}", s.web()));
        }
    }

    /// El icono de un sitio. Si no se tiene, se pide, y la lista se vuelve a pintar al llegar. Solo
    /// se llama con las filas que se ven.
    pub fn icono_de(&self, sitio: &str) -> slint::Image {
        if sitio.is_empty() || !self.ajustes.borrow().iconos {
            return slint::Image::default();
        }
        if let Some(i) = self.iconos.borrow().get(sitio) {
            return i.clone();
        }
        let Some(s) = self.sesion() else {
            return slint::Image::default();
        };
        self.iconos
            .borrow_mut()
            .insert(sitio.to_owned(), slint::Image::default());
        #[cfg(test)]
        let de_prueba = Some(self.icono_de_prueba.borrow().clone());
        #[cfg(not(test))]
        let de_prueba: Option<Option<Vec<u8>>> = None;
        let (turno, pedido) = (self.pocos_a_la_vez.clone(), sitio.to_owned());
        let trabajo = async move {
            let datos = match de_prueba {
                Some(d) => d?,
                None => {
                    let _turno = turno.acquire().await.ok()?;
                    let plazo = std::time::Duration::from_secs(15);
                    let r = tokio::time::timeout(plazo, s.icono(&pedido)).await;
                    r.ok()?.ok()??
                }
            };
            Some((pedido, abrir_imagen(&datos)?))
        };
        self.tarea(trabajo, |app, r| {
            if let Some((sitio, imagen)) = r {
                let imagen = slint::Image::from_rgba8(imagen);
                app.iconos.borrow_mut().insert(sitio, imagen);
                app.ver(|e| e.set_iconos_llegados(e.get_iconos_llegados() + 1));
            }
        });
        slint::Image::default()
    }

    pub fn abrir_navegador(&self) {
        let web = self.ver(|e| e.get_web_navegador());
        if !web.is_empty() {
            self.navegador(&web);
        }
    }

    pub fn navegador(&self, web: &str) {
        if let Some(abiertas) = &mut *self.webs_abiertas.borrow_mut() {
            abiertas.push(web.to_owned());
        } else {
            sistema::abrir_web(web);
        }
    }

    pub fn soltar_panel(&self) {
        self.abierta.take();
        self.edicion.take();
        self.envio_abierto.take();
        self.visibles.borrow_mut().clear();
        self.ver(|e| {
            e.set_panel("".into());
            e.set_elegida("".into());
            e.set_problema("".into());
            e.set_conflicto(false);
            e.set_codigo("".into());
            e.set_nombre("".into());
            e.set_secciones(ModelRc::default());
            e.set_formulario(ModelRc::default());
            e.set_adjuntos(ModelRc::default());
            // Lo escrito en un envio tampoco se queda.
            for borrar in [
                Estado::set_envio_nombre,
                Estado::set_envio_texto,
                Estado::set_envio_archivo,
                Estado::set_envio_correos,
                Estado::set_envio_clave,
                Estado::set_envio_nota,
                Estado::set_envio_enlace,
            ] {
                borrar(&e, "".into());
            }
        });
    }

    // -----------------------------------------------------------------------------------------
    // Papelera

    pub fn id_abierta(&self) -> Option<CipherId> {
        self.abierta.borrow().as_ref().map(|a| a.id)
    }

    pub fn a_la_papelera(&self) {
        let Some(id) = self.id_abierta() else { return };
        let (dialogo, puede) = self.ver(|e| (e.get_dialogo(), e.get_borrable()));
        if self.edicion.borrow().is_some() || !dialogo.is_empty() || !puede {
            return;
        }
        if self.abierta.borrow().as_ref().is_some_and(borrada) {
            return self.borrar();
        }
        self.preguntar(
            "deleteItem",
            "deleteItemConfirmation",
            "delete",
            true,
            move |app| {
                app.con_sesion(
                    move |s| async move { s.a_la_papelera(vec![id]).await },
                    |app, ()| app.hecho("deletedItem"),
                );
            },
        );
    }

    pub fn restaurar(&self) {
        let Some(id) = self.id_abierta() else { return };
        self.con_sesion(
            move |s| async move { s.restaurar(vec![id]).await },
            |app, ()| app.hecho("restoredItem"),
        );
    }

    pub fn borrar(&self) {
        let Some(id) = self.id_abierta() else { return };
        let texto = "permanentlyDeleteItemConfirmation";
        self.preguntar(
            "deleteItemPermanently",
            texto,
            "permanentlyDelete",
            true,
            move |app| {
                app.con_sesion(
                    move |s| async move { s.borrar_para_siempre(vec![id]).await },
                    |app, ()| app.hecho("permanentlyDeletedItem"),
                );
            },
        );
    }

    pub fn hecho(&self, aviso: &str) {
        self.soltar_panel();
        self.recargar();
        self.avisar(&t(aviso));
    }

    // -----------------------------------------------------------------------------------------
    // Carpetas

    fn dialogo_carpeta(&self, id: Option<FolderId>, nombre: &str) {
        self.carpeta_editada.set(id);
        self.ver(|e| {
            e.set_problema("".into());
            e.set_texto_carpeta(nombre.into());
            e.set_dialogo("carpeta".into());
        });
    }

    pub fn carpeta_nueva(&self) {
        self.dialogo_carpeta(None, "");
    }

    fn carpeta(&self, id: &str) -> Option<CarpetaVista> {
        let id = id.parse::<FolderId>().ok()?;
        self.carpetas.borrow().iter().find(|c| c.id == id).cloned()
    }

    pub fn carpeta_renombrar(&self, id: SharedString) {
        if let Some(c) = self.carpeta(&id) {
            self.dialogo_carpeta(Some(c.id), &c.nombre);
        }
    }

    pub fn carpeta_guardar(&self, nombre: SharedString) {
        let nombre = nombre.trim().to_owned();
        if nombre.is_empty() {
            return self.ver(|e| e.set_problema(t("nameRequired").into()));
        }
        let id = self.carpeta_editada.get();
        // El nombre que se veia, para que el nucleo note si otro equipo lo ha cambiado.
        let visto = self
            .carpetas
            .borrow()
            .iter()
            .find(|c| Some(c.id) == id)
            .cloned();
        let trabajo = move |s: std::sync::Arc<nucleo::Sesion>| async move {
            let Some(id) = id else {
                return s.crear_carpeta(&nombre).await.map(|_| "addedFolder");
            };
            let todas = s.carpetas().await?;
            let ahora = todas.iter().find(|c| c.vista.id == Some(id));
            let ahora = ahora.ok_or(Fallo::NoExiste)?;
            if visto.is_some_and(|v| v.nombre != ahora.vista.name) {
                return Err(Fallo::Conflicto);
            }
            s.renombrar_carpeta(&ahora.vista, &nombre).await?;
            Ok("editedFolder")
        };
        self.con_sesion(trabajo, |app, aviso| {
            app.ver(|e| e.set_dialogo("".into()));
            app.recargar();
            app.avisar(&t(aviso));
        });
    }

    pub fn carpeta_borrar(&self, id: SharedString) {
        let Some(c) = self.carpeta(&id) else { return };
        let texto = "borrarCarpetaExplica";
        self.preguntar("deleteFolder", texto, "delete", true, move |app| {
            app.con_sesion(
                move |s| async move { s.borrar_carpeta(c.id).await },
                |app, ()| {
                    app.recargar();
                    app.avisar(&t("deletedFolder"));
                },
            );
        });
    }

    pub fn carpeta_ver(&self, id: SharedString) {
        let puesto = {
            let todas = self.carpetas.borrow();
            todas.iter().position(|c| c.id.to_string() == *id)
        };
        self.ver(|e| {
            e.set_seccion("todo".into());
            e.set_carpeta(puesto.map_or(0, |p| p as i32 + 2));
            e.set_dueno(0);
        });
        self.filtrar();
    }
}

/// En que lista esta: la normal, el archivo o la papelera.
fn sitio(a: &Abierta) -> (bool, bool) {
    (borrada(a), a.entrada.vista.archived_date.is_some())
}

fn borrada(a: &Abierta) -> bool {
    a.entrada.vista.deleted_date.is_some()
}

/// Del codigo de un solo uso se copia el codigo, no la clave que lo genera.
fn valor_para_copiar(v: &CipherView, clave: &str) -> Option<String> {
    let valor = formulario::valor(v, clave)?;
    if clave == "totp" {
        return nucleo::codigo(&valor).ok().map(|c| c.codigo);
    }
    Some(valor)
}

/// `123456` se lee mejor `123 456`.
fn partir(codigo: &str) -> String {
    if codigo.len() < 6 || !codigo.bytes().all(|b| b.is_ascii_digit()) {
        return codigo.to_owned();
    }
    let (a, b) = codigo.split_at(codigo.len() / 2);
    format!("{a} {b}")
}
