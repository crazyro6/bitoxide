//! Organizaciones: a quien pertenece cada entrada, carpetas compartidas y normas.

use std::rc::Rc;

use nucleo::{
    Coleccion, CollectionId, Normas, Organizacion, OrganizationId, PasswordGeneratorType,
    boveda::{CipherType, CipherView},
};
use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{
    Marca,
    app::App,
    boveda::{Resumen, sin_acentos},
    formulario::{Elegibles, TIPOS},
    textos::t,
};

/// De quien son las entradas que se ven en la lista.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Dueno {
    #[default]
    Todos,
    Yo,
    Organizacion(OrganizationId),
    Coleccion(OrganizationId, CollectionId),
}

impl Dueno {
    pub fn incluye(self, r: &Resumen) -> bool {
        match self {
            Self::Todos => true,
            Self::Yo => r.organizacion.is_none(),
            Self::Organizacion(o) => r.organizacion == Some(o),
            Self::Coleccion(_, c) => r.colecciones.contains(&c),
        }
    }
}

/// Lo que se sabe de las organizaciones de la cuenta abierta.
#[derive(Default)]
pub struct Compartido {
    pub organizaciones: Vec<Organizacion>,
    pub colecciones: Vec<Coleccion>,
    pub normas: Normas,
    /// Lo que se puede elegir en el filtro, en su orden.
    filtros: Vec<Dueno>,
    /// Que se esta compartiendo, mientras esta abierto el dialogo.
    compartiendo: Option<CipherView>,
}

impl Compartido {
    fn nombre(&self, c: CollectionId) -> String {
        let c = self.colecciones.iter().find(|x| x.vista.id == Some(c));
        c.map_or_else(String::new, |c| c.vista.name.clone())
    }

    /// Las que admiten cosas nuevas.
    fn donde_se_puede(&self, o: OrganizationId) -> Vec<(CollectionId, String)> {
        self.colecciones
            .iter()
            .filter(|c| c.vista.organization_id == o && !c.vista.read_only && !c.danada)
            .filter_map(|c| Some((c.vista.id?, c.vista.name.clone())))
            .collect()
    }

    /// Las organizaciones a las que se puede anadir algo.
    fn donde(&self) -> impl Iterator<Item = &Organizacion> {
        let sitio = |o: &&Organizacion| o.activa && !self.donde_se_puede(o.id).is_empty();
        self.organizaciones.iter().filter(sitio)
    }
}

impl App {
    pub fn recibir_compartido(
        &self,
        organizaciones: Vec<Organizacion>,
        mut colecciones: Vec<Coleccion>,
        normas: Normas,
    ) {
        colecciones.sort_by_key(|c| sin_acentos(&c.vista.name));
        let elegido = self.dueno_elegido();
        let mut filtros = vec![Dueno::Todos];
        if !organizaciones.is_empty() {
            filtros.push(Dueno::Yo);
        }
        for o in &organizaciones {
            filtros.push(Dueno::Organizacion(o.id));
            let suyas = colecciones
                .iter()
                .filter(|c| c.vista.organization_id == o.id);
            filtros.extend(suyas.filter_map(|c| Some(Dueno::Coleccion(o.id, c.vista.id?))));
        }
        let puesto = filtros.iter().position(|f| *f == elegido).unwrap_or(0);
        let permitidos = TIPOS
            .iter()
            .map(|t| !normas.tipos_prohibidos.contains(&t.0));
        // El primero de la lista de tipos es "todos".
        let permitidos = std::iter::once(true).chain(permitidos);
        let permitidos = ModelRc::new(VecModel::from_iter(permitidos));
        self.ver(|e| {
            e.set_tipos_permitidos(permitidos);
            e.set_dueno(puesto as i32);
            e.set_sin_envios(normas.sin_envios);
            e.set_envio_con_correo(normas.envios_con_correo);
            e.set_norma_generador(normas.generador.is_some());
        });
        if let Some(s) = self.sesion() {
            self.limitar_cuenta(s.usuario(), normas.bloqueo);
        }
        let mut c = self.compartido.borrow_mut();
        c.organizaciones = organizaciones;
        c.colecciones = colecciones;
        c.normas = normas;
        c.filtros = filtros;
    }

    pub fn dueno_elegido(&self) -> Dueno {
        let puesto = usize::try_from(self.ver(|e| e.get_dueno())).unwrap_or(0);
        let c = self.compartido.borrow();
        c.filtros.get(puesto).copied().unwrap_or_default()
    }

    /// Los nombres del filtro. Vacio si no se pertenece a ninguna organizacion.
    pub fn nombres_de_duenos(&self) -> Vec<String> {
        let c = self.compartido.borrow();
        let nombre = |f: &Dueno| match f {
            Dueno::Todos => t("allVaults"),
            Dueno::Yo => t("myVault"),
            Dueno::Organizacion(o) => {
                let o = c.organizaciones.iter().find(|x| x.id == *o);
                o.map_or_else(String::new, |o| o.nombre.clone())
            }
            Dueno::Coleccion(_, id) => format!("      {}", c.nombre(*id)),
        };
        if c.organizaciones.is_empty() {
            return Vec::new();
        }
        c.filtros.iter().map(nombre).collect()
    }

    /// De quien es y en que carpetas compartidas esta. Vacio si es propia.
    pub fn de_quien(&self, v: &CipherView) -> String {
        let Some(o) = v.organization_id else {
            return String::new();
        };
        let c = self.compartido.borrow();
        let nombre = c.organizaciones.iter().find(|x| x.id == o);
        let nombre = nombre.map_or_else(|| t("organization"), |o| o.nombre.clone());
        let mut donde: Vec<_> = v.collection_ids.iter().map(|id| c.nombre(*id)).collect();
        donde.retain(|n| !n.is_empty());
        if donde.is_empty() {
            return nombre;
        }
        format!("{nombre} · {}", donde.join(", "))
    }

    pub fn esta_activa(&self, o: OrganizationId) -> bool {
        let c = self.compartido.borrow();
        c.organizaciones.iter().any(|x| x.id == o && x.activa)
    }

    /// Si se puede cambiar de carpetas compartidas, o pasar a una organizacion.
    pub fn se_puede_compartir(&self, v: &CipherView) -> bool {
        match v.organization_id {
            Some(o) => self.esta_activa(o),
            None => self.compartido.borrow().donde().next().is_some(),
        }
    }

    /// Lo que se puede elegir en el formulario de una entrada.
    pub fn elegibles(&self) -> Elegibles {
        let carpetas = self.carpetas.borrow();
        let c = self.compartido.borrow();
        let mut duenos = Vec::new();
        if c.normas.nada_personal.is_none() {
            duenos.push((None, self.ver(|e| e.get_correo()).into()));
        }
        duenos.extend(c.donde().map(|o| (Some(o.id), o.nombre.clone())));
        let colecciones = c.donde().flat_map(|o| {
            let suyas = c.donde_se_puede(o.id).into_iter();
            suyas.map(|(id, nombre)| (o.id, id, nombre))
        });
        Elegibles {
            carpetas: carpetas.iter().map(|c| (c.id, c.nombre.clone())).collect(),
            colecciones: colecciones.collect(),
            duenos,
        }
    }

    /// De quien sera lo nuevo: de lo que se esta mirando, o de quien diga la norma.
    pub fn dueno_de_lo_nuevo(&self) -> (Option<OrganizationId>, Vec<CollectionId>) {
        let elegido = self.dueno_elegido();
        let c = self.compartido.borrow();
        let vale = |o: &OrganizationId| c.donde().any(|x| x.id == *o);
        let organizacion = match elegido {
            Dueno::Organizacion(o) | Dueno::Coleccion(o, _) => Some(o),
            _ => None,
        };
        let norma = c.normas.nada_personal;
        let primera = || c.donde().next().map(|o| o.id);
        let organizacion = organizacion.filter(vale).or_else(|| {
            let obligada = norma.filter(vale);
            obligada.or_else(|| norma.and_then(|_| primera()))
        });
        let Some(o) = organizacion else {
            return (None, Vec::new());
        };
        let mut donde = c.donde_se_puede(o);
        if let Dueno::Coleccion(_, id) = elegido {
            donde.retain(|d| d.0 == id);
        } else if donde.len() > 1 {
            donde.clear();
        }
        (Some(o), donde.into_iter().map(|d| d.0).collect())
    }

    pub fn tipo_prohibido(&self, tipo: CipherType) -> bool {
        let si = self
            .compartido
            .borrow()
            .normas
            .tipos_prohibidos
            .contains(&tipo);
        if si {
            self.avisar(&t("tipoProhibido"));
        }
        si
    }

    /// Avisa si una norma lo impide.
    pub fn impedido(&self, norma: impl FnOnce(&Normas) -> bool, aviso: &str) -> bool {
        let si = norma(&self.compartido.borrow().normas);
        if si {
            self.avisar(&t(aviso));
        }
        si
    }

    /// Sube las opciones del generador hasta lo que piden las organizaciones.
    pub fn cumplir_norma_generador(&self) {
        let Some(n) = self.compartido.borrow().normas.generador.clone() else {
            return;
        };
        let si = |x: Option<bool>| x == Some(true);
        let minimo = |x: Option<i32>| x.unwrap_or(0);
        self.ver(|e| {
            if e.get_generar_que() < 2 {
                match n.override_password_type {
                    Some(PasswordGeneratorType::Password) => e.set_generar_que(0),
                    Some(PasswordGeneratorType::Passphrase) => e.set_generar_que(1),
                    None => {}
                }
            }
            e.set_largo(e.get_largo().max(minimo(n.min_length)));
            e.set_mayusculas(e.get_mayusculas() || si(n.use_upper));
            e.set_minusculas(e.get_minusculas() || si(n.use_lower));
            e.set_cifras(e.get_cifras() || si(n.use_numbers));
            e.set_signos(e.get_signos() || si(n.use_special));
            e.set_min_cifras(e.get_min_cifras().max(minimo(n.min_numbers)));
            e.set_min_signos(e.get_min_signos().max(minimo(n.min_special)));
            e.set_palabras(e.get_palabras().max(minimo(n.min_number_words)));
            e.set_frase_mayuscula(e.get_frase_mayuscula() || si(n.capitalize));
            e.set_frase_numero(e.get_frase_numero() || si(n.include_number));
        });
    }

    // -----------------------------------------------------------------------------------------
    // Compartir

    /// Pide a que organizacion y a que carpetas compartidas va la entrada abierta.
    pub fn compartir_abrir(&self) {
        let vista = {
            let abierta = self.abierta.borrow();
            let Some(a) = abierta.as_ref() else { return };
            if a.entrada.solo_lectura.is_some() || !self.se_puede_compartir(&a.entrada.vista) {
                return;
            }
            a.entrada.vista.clone()
        };
        let nombres: Vec<SharedString> = match vista.organization_id {
            Some(_) => Vec::new(),
            None => {
                let c = self.compartido.borrow();
                c.donde().map(|o| (&o.nombre).into()).collect()
            }
        };
        self.compartido.borrow_mut().compartiendo = Some(vista);
        self.ver(|e| {
            e.set_problema("".into());
            e.set_compartir_organizaciones(ModelRc::new(VecModel::from(nombres)));
            e.set_compartir_organizacion(0);
            e.set_dialogo("compartir".into());
        });
        self.compartir_organizacion();
    }

    fn destino_de_compartir(&self) -> Option<OrganizationId> {
        let puesto = usize::try_from(self.ver(|e| e.get_compartir_organizacion())).ok()?;
        let c = self.compartido.borrow();
        let v = c.compartiendo.as_ref()?;
        v.organization_id
            .or_else(|| c.donde().nth(puesto).map(|o| o.id))
    }

    /// Ensena las carpetas compartidas de la organizacion elegida.
    pub fn compartir_organizacion(&self) {
        let Some(o) = self.destino_de_compartir() else {
            return;
        };
        let (marcas, fijas) = {
            let c = self.compartido.borrow();
            let puestas = c.compartiendo.as_ref().map(|v| v.collection_ids.clone());
            let puestas = puestas.unwrap_or_default();
            let donde = c.donde_se_puede(o);
            let unica = donde.len() == 1 && puestas.is_empty();
            let marcas = donde.iter().map(|(id, nombre)| Marca {
                id: id.to_string().into(),
                nombre: nombre.into(),
                marcado: unica || puestas.contains(id),
            });
            let marcas: Vec<_> = marcas.collect();
            // Las que solo se pueden leer no se pueden quitar.
            let fijas = puestas.iter().filter(|p| !donde.iter().any(|d| d.0 == **p));
            let fijas: Vec<_> = fijas.map(|p| c.nombre(*p)).collect();
            (marcas, fijas.join(", "))
        };
        self.ver(|e| {
            e.set_problema("".into());
            e.set_compartir_fijas(fijas.into());
            e.set_compartir_colecciones(ModelRc::new(VecModel::from(marcas)));
        });
    }

    pub fn compartir_guardar(&self) {
        let marcas = self.ver(|e| e.get_compartir_colecciones());
        let fijas = self.ver(|e| e.get_compartir_fijas());
        let elegidas: Vec<CollectionId> = marcas
            .iter()
            .filter(|m| m.marcado)
            .filter_map(|m| m.id.parse().ok())
            .collect();
        if elegidas.is_empty() && fijas.is_empty() {
            return self.ver(|e| e.set_problema(t("faltaCompartida").into()));
        }
        let Some(o) = self.destino_de_compartir() else {
            return;
        };
        let Some(vista) = self.compartido.borrow().compartiendo.clone() else {
            return;
        };
        let propia = vista.organization_id.is_none();
        self.con_sesion(
            move |s| async move {
                if propia {
                    s.compartir(&vista, o, elegidas).await.map(Some)
                } else {
                    s.poner_en_colecciones(&vista, elegidas).await
                }
            },
            move |app: &Rc<App>, quedo| {
                app.compartido.borrow_mut().compartiendo = None;
                app.ver(|e| {
                    e.set_dialogo("".into());
                    e.set_compartir_colecciones(ModelRc::default());
                });
                if quedo.is_none() {
                    app.soltar_panel();
                }
                app.recargar();
                app.avisar(&t(if propia {
                    "compartidaHecha"
                } else {
                    "successfullyAddedSharedFolders"
                }));
            },
        );
    }
}
