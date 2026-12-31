//! Crear y modificar entradas.

use std::rc::Rc;

use nucleo::{
    Fallo,
    boveda::{CipherId, CipherView},
};
use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{
    app::{Abierta, App, Edicion},
    formulario::{self, Borrador, Escrito, TIPOS},
    textos::t,
};

impl App {
    /// Lo que hay escrito ahora mismo en el formulario.
    fn escrito(&self) -> Vec<Escrito> {
        let secciones = self.ver(|e| e.get_formulario());
        let campos = secciones
            .iter()
            .flat_map(|s| s.campos.iter().collect::<Vec<_>>());
        campos
            .map(|c| Escrito {
                clave: c.clave.into(),
                texto: c.valor.into(),
                elegida: c.elegida,
                marcado: c.marcado,
            })
            .collect()
    }

    fn huella_formulario(&self) -> String {
        let publica = self
            .edicion
            .borrow()
            .as_ref()
            .map(|e| e.borrador.sin_llave());
        let mut r = format!("{publica:?}");
        for e in self.escrito() {
            r += &format!(
                "{}\u{1}{}\u{1}{}{}\u{2}",
                e.clave, e.texto, e.elegida, e.marcado
            );
        }
        r
    }

    pub fn hay_cambios(&self) -> bool {
        let antes = self.edicion.borrow().as_ref().map(|e| e.huella.clone());
        antes.is_some_and(|a| a != self.huella_formulario()) || self.envio_con_cambios()
    }

    /// Sigue si no se pierde nada escrito. Si lo hay, pregunta.
    pub fn si_no_hay_cambios(&self, luego: impl FnOnce(&Rc<App>) + 'static) {
        if self.hay_cambios() {
            let texto = "unsavedChangesConfirmation";
            self.preguntar("unsavedChangesTitle", texto, "descartar", true, luego);
        } else {
            luego(&self.yo());
        }
    }

    pub fn nueva_entrada(&self, tipo: i32) {
        let Some(tipo) = usize::try_from(tipo - 1).ok().and_then(|i| TIPOS.get(i)) else {
            return;
        };
        if self.tipo_prohibido(tipo.0) {
            return;
        }
        self.si_no_hay_cambios(move |app| {
            let (organizacion, colecciones) = app.dueno_de_lo_nuevo();
            // Se empieza en la carpeta que se esta mirando.
            let puesto = usize::try_from(app.ver(|e| e.get_carpeta()) - 2).ok();
            let carpeta = puesto.and_then(|p| app.carpetas.borrow().get(p).map(|c| c.id));
            let favorita = app.ver(|e| e.get_solo_favoritas());
            app.soltar_panel();
            app.ver(|e| e.set_seccion("todo".into()));
            app.filtrar();
            let mut borrador = Borrador::nuevo(tipo.0, carpeta, favorita);
            borrador.organizacion = organizacion;
            borrador.colecciones = colecciones;
            app.empezar_edicion(None, borrador, false);
        });
    }

    pub fn editar(&self) {
        if self.edicion.borrow().is_some() {
            return;
        }
        let (fija, solo_lo_propio) = self.ver(|e| (e.get_solo_lectura(), e.get_solo_lo_propio()));
        let vista = {
            let abierta = self.abierta.borrow();
            let Some(a) = abierta.as_ref() else { return };
            let se_puede = fija.is_empty() || solo_lo_propio;
            if !se_puede || a.entrada.vista.deleted_date.is_some() {
                return;
            }
            a.entrada.vista.clone()
        };
        let borrador = Borrador::de(&vista);
        self.empezar_edicion(Some(vista), borrador, solo_lo_propio);
    }

    /// Empieza una entrada nueva igual que la abierta. Las claves de acceso no se copian.
    pub fn clonar(&self) {
        let vista = {
            let abierta = self.abierta.borrow();
            let Some(a) = abierta.as_ref() else { return };
            // Sin ver la clave no se puede copiar.
            if a.entrada.vista.partial || !a.entrada.vista.view_password {
                return;
            }
            a.entrada.vista.clone()
        };
        if self.edicion.borrow().is_some() || self.tipo_prohibido(vista.r#type) {
            return;
        }
        let login = vista.login.as_ref();
        let con_llaves = login
            .and_then(|l| l.fido2_credentials.as_ref())
            .is_some_and(|f| !f.is_empty());
        let seguir = move |app: &Rc<App>| app.empezar_clon(&vista);
        if con_llaves {
            let texto = "passkeyNotCopiedAlert";
            self.preguntar("passkeyNotCopied", texto, "clone", false, seguir);
        } else {
            seguir(&self.yo());
        }
    }

    fn empezar_clon(&self, vista: &CipherView) {
        let mut b = Borrador::copia_de(vista);
        let sitio = self.elegibles();
        let cabe = |o: &nucleo::OrganizationId| sitio.duenos.iter().any(|d| d.0 == Some(*o));
        b.organizacion = vista.organization_id.filter(cabe);
        b.colecciones = vista.collection_ids.clone();
        b.colecciones
            .retain(|c| sitio.colecciones.iter().any(|x| x.1 == *c));
        if b.organizacion.is_none() {
            (b.organizacion, b.colecciones) = self.dueno_de_lo_nuevo();
        }
        self.soltar_panel();
        self.empezar_edicion(None, b, false);
    }

    /// Al cambiar de dueno cambian las carpetas compartidas que se pueden elegir.
    pub fn dueno_cambiado(&self) {
        self.cambiar_borrador(false, |_| {});
    }

    fn empezar_edicion(&self, antes: Option<CipherView>, borrador: Borrador, propio: bool) {
        let tipo = TIPOS[formulario::puesto_del_tipo(borrador.tipo())];
        let titulo = if antes.is_some() {
            "editItem"
        } else {
            "newItem"
        };
        *self.edicion.borrow_mut() = Some(Edicion {
            antes,
            borrador,
            solo_lo_propio: propio,
            huella: String::new(),
        });
        self.poner_opciones();
        self.poner_formulario(&|_| false);
        self.ver(|e| {
            e.set_problema("".into());
            e.set_conflicto(false);
            e.set_titulo_panel(format!("{}: {}", t(titulo), t(tipo.1)).into());
            e.set_panel("editar".into());
        });
        let huella = self.huella_formulario();
        if let Some(e) = &mut *self.edicion.borrow_mut() {
            e.huella = huella;
        }
    }

    /// Pinta el borrador. Las secciones que no cambian no se tocan.
    fn poner_formulario(&self, visible: &dyn Fn(&str) -> bool) {
        let sitio = self.elegibles();
        let nuevas = match &*self.edicion.borrow() {
            Some(e) if e.solo_lo_propio => vec![e.borrador.lo_propio(&sitio, visible)],
            Some(e) => e.borrador.secciones(&sitio, visible),
            None => return,
        };
        let modelo = self.ver(|e| e.get_formulario());
        if modelo.row_count() != nuevas.len() {
            let modelo = ModelRc::new(VecModel::from(nuevas));
            return self.ver(|e| e.set_formulario(modelo));
        }
        for (i, nueva) in nuevas.into_iter().enumerate() {
            let vieja = modelo
                .row_data(i)
                .map(|s| s.campos.iter().collect::<Vec<_>>());
            let claves = |c: &[crate::Campo]| {
                let c = c
                    .iter()
                    .map(|c| (c.clave.clone(), c.valor.clone(), c.clase));
                c.collect::<Vec<_>>()
            };
            let campos: Vec<_> = nueva.campos.iter().collect();
            if vieja.is_none_or(|v| claves(&v) != claves(&campos)) {
                modelo.set_row_data(i, nueva);
            }
        }
    }

    /// Pasa lo escrito al borrador. Si algo esta mal lo dice y devuelve `false`.
    fn recoger(&self) -> bool {
        let (escrito, sitio) = (self.escrito(), self.elegibles());
        let r = match &mut *self.edicion.borrow_mut() {
            Some(e) => e.borrador.aplicar(&escrito, &sitio),
            None => return false,
        };
        self.ver(|e| e.set_problema(r.clone().err().unwrap_or_default().into()));
        r.is_ok()
    }

    fn cambiar_borrador(&self, campos_ocultos: bool, cambio: impl FnOnce(&mut Borrador)) {
        if !self.recoger() {
            return;
        }
        let secciones = self.ver(|e| e.get_formulario());
        let visibles: Vec<_> = secciones
            .iter()
            .flat_map(|s| s.campos.iter().collect::<Vec<_>>())
            .filter(|c| c.visible && !(campos_ocultos && c.clave.starts_with("campo.")))
            .map(|c| c.clave)
            .collect();
        if let Some(e) = &mut *self.edicion.borrow_mut() {
            cambio(&mut e.borrador);
        }
        self.poner_formulario(&|c| visibles.iter().any(|v| v == c));
    }

    fn que_anade(&self, seccion: i32) -> SharedString {
        let secciones = self.ver(|e| e.get_formulario());
        let s = usize::try_from(seccion)
            .ok()
            .and_then(|i| secciones.row_data(i));
        s.map(|s| s.anadir).unwrap_or_default()
    }

    pub fn anadir(&self, seccion: i32, clase: i32) {
        let web = self.que_anade(seccion) == "web";
        self.cambiar_borrador(false, |b| {
            if web {
                b.anadir_web();
            } else {
                b.anadir_campo(usize::try_from(clase).unwrap_or(0));
            }
        });
    }

    pub fn quitar(&self, seccion: i32, puesto: i32) {
        let secciones = self.ver(|e| e.get_formulario());
        let campo = usize::try_from(seccion)
            .ok()
            .and_then(|i| secciones.row_data(i))
            .and_then(|s| s.campos.row_data(usize::try_from(puesto).ok()?));
        let Some(campo) = campo else { return };
        let mut partes = campo.clave.split('.');
        let que = partes.next().unwrap_or_default();
        let Some(n) = partes.next().and_then(|n| n.parse().ok()) else {
            return;
        };
        // Los numeros se corren: lo que estaba a la vista podria ser ahora otro campo oculto.
        self.cambiar_borrador(true, |b| {
            if que == "uri" {
                b.quitar_web(n);
            } else {
                b.quitar_campo(n);
            }
        });
    }

    pub fn llave_nueva(&self) {
        self.con_sesion(
            |_| async { nucleo::crear_llave_ssh() },
            |app, k| app.cambiar_borrador(false, |b| b.poner_llave(k)),
        );
    }

    pub fn llave_pegada(&self) {
        let Some(texto) = self.portapapeles.borrow_mut().leer() else {
            return self.ver(|e| e.set_problema(t("llaveMal").into()));
        };
        let Some(_) = self.sesion() else { return };
        *self.llave_por_abrir.borrow_mut() = Some(texto);
        self.leer_llave(None);
    }

    /// La contrasena de la clave SSH que se ha pegado.
    pub fn llave_con_clave(&self, clave: SharedString) {
        self.leer_llave(Some(clave.into()));
    }

    fn leer_llave(&self, clave: Option<String>) {
        let Some(texto) = self.llave_por_abrir.borrow().clone() else {
            return;
        };
        let leer = async move { nucleo::leer_llave_ssh(&texto, clave) };
        self.tarea(leer, |app, r| match r {
            Ok(k) => {
                app.llave_por_abrir.take();
                app.ver(|e| {
                    e.set_problema("".into());
                    e.set_dialogo("".into());
                });
                app.cambiar_borrador(false, |b| b.poner_llave(k));
            }
            Err(Fallo::LlaveConClave) => app.ver(|e| {
                e.set_problema("".into());
                e.set_dialogo("clave-llave".into());
            }),
            Err(Fallo::Archivo(_)) => {
                app.ver(|e| e.set_problema(t("sshKeyWrongPassword").into()));
            }
            Err(_) => app.ver(|e| e.set_problema(t("llaveMal").into())),
        });
    }

    pub fn guardar(&self) {
        let (ocupado, conflicto) = self.ver(|e| (e.get_ocupado(), e.get_conflicto()));
        if ocupado || conflicto || !self.recoger() {
            return;
        }
        if !self.hay_cambios()
            && self
                .edicion
                .borrow()
                .as_ref()
                .is_some_and(|e| e.antes.is_some())
        {
            return self.volver_al_detalle();
        }
        let nada_personal = self.compartido.borrow().normas.nada_personal.is_some();
        let (antes, despues, peticion, propio) = {
            let mut edicion = self.edicion.borrow_mut();
            let Some(e) = &mut *edicion else { return };
            let falta = if e.borrador.nombre.trim().is_empty() {
                Some("nameRequired")
            } else if e.borrador.sin_llave() {
                Some("faltaLlave")
            } else if e.antes.is_none()
                && e.borrador.organizacion.is_some()
                && e.borrador.colecciones.is_empty()
            {
                Some("faltaCompartida")
            } else if e.antes.is_none() && e.borrador.organizacion.is_none() && nada_personal {
                Some("personalOwnershipSubmitError")
            } else {
                None
            };
            if let Some(f) = falta {
                return self.ver(|e| e.set_problema(t(f).into()));
            }
            e.borrador.limpiar();
            let despues = e.antes.as_ref().map(|a| e.borrador.sobre(a));
            let peticion = e.borrador.peticion();
            (e.antes.clone(), despues, peticion, e.solo_lo_propio)
        };
        let nueva = |vista| nucleo::Entrada {
            vista,
            solo_lectura: None,
        };
        self.con_sesion(
            move |s| async move {
                match (antes, despues) {
                    (Some(a), Some(d)) if propio => {
                        let id = a.id.ok_or(nucleo::Fallo::NoExiste)?;
                        s.cambiar_lo_propio(id, d.folder_id, d.favorite).await?;
                        Ok((s.entrada(id).await?, "editedItem"))
                    }
                    (Some(a), Some(d)) => s.editar(&a, d).await.map(|v| (nueva(v), "editedItem")),
                    _ => s.crear(peticion).await.map(|v| (nueva(v), "addedItem")),
                }
            },
            |app, (entrada, aviso)| {
                app.edicion.take();
                app.avisar(&t(aviso));
                if let Some(id) = entrada.vista.id {
                    app.ensenar(id, entrada);
                }
                app.recargar();
            },
        );
    }

    fn ensenar(&self, id: CipherId, entrada: nucleo::Entrada) {
        self.visibles.borrow_mut().clear();
        *self.abierta.borrow_mut() = Some(Abierta { id, entrada });
        self.poner_detalle();
        self.ver(|e| {
            e.set_problema("".into());
            e.set_conflicto(false);
            e.set_elegida(id.to_string().into());
            e.set_panel("ver".into());
            e.set_formulario(ModelRc::default());
        });
    }

    /// Deja de editar y vuelve a ensenar la entrada como estaba.
    fn volver_al_detalle(&self) {
        self.edicion.take();
        let abierta = self.abierta.take();
        match abierta {
            Some(a) => {
                self.ensenar(a.id, a.entrada);
                // Pudo llegar un cambio de otro equipo mientras se editaba.
                self.recargar();
            }
            None => self.soltar_panel(),
        }
    }

    /// La X del panel y el boton Cancelar.
    pub fn cerrar_panel(&self) {
        let editando = self.edicion.borrow().is_some();
        self.si_no_hay_cambios(move |app| {
            if editando {
                app.volver_al_detalle();
            } else {
                app.soltar_panel();
            }
        });
    }

    /// Tras un conflicto: se tira lo escrito y se ensena lo que hay en el servidor.
    pub fn ver_nueva(&self) {
        if self.envio_abierto.borrow().is_some() {
            return self.si_no_hay_cambios(|app| app.envio_ver_nuevo());
        }
        self.si_no_hay_cambios(|app| {
            app.volver_al_detalle();
            app.sincronizar(true);
        });
    }
}
