//! Lo que la caja fuerte hace en otros programas: firmar con las claves SSH y escribir el usuario y la
//! contrasena donde este el cursor. Las dos cosas se activan en los ajustes.

use std::{sync::Arc, time::Duration};

#[cfg(any(windows, test))]
use nucleo::boveda::{CipherRepromptType, CipherView};
use nucleo::{AgenteSsh, GuardaSsh, PeticionSsh, Sesion};
#[cfg(any(windows, test))]
use zeroize::Zeroizing;

use crate::{app::App, navegador::en_la_app, sistema, textos::t};

/// Como la app oficial, para quien tenga ya entradas con ella.
#[cfg(any(windows, test))]
const DE_VENTANA: &str = "apptitle://";
/// La letra que va con Ctrl y Alt. La primera es la de la app oficial.
const LETRAS: [u8; 4] = *b"BPUY";

struct Guarda;

#[async_trait::async_trait]
impl GuardaSsh for Guarda {
    async fn abiertas(&self) -> Vec<Arc<Sesion>> {
        // Un minuto para abrirla, como la app oficial.
        for vez in 0..120 {
            let r = en_la_app(move |app| {
                let sesiones: Vec<_> = {
                    let cuentas = app.cuentas.borrow();
                    let todas = cuentas.iter().filter_map(|c| c.sesion.clone());
                    todas.filter(|s| !s.bloqueada()).collect()
                };
                // En la pantalla de entrar no hay nada que esperar.
                if sesiones.is_empty() && app.ver(|e| e.get_pantalla()) != "bloqueo" {
                    return None;
                }
                if vez == 0 && sesiones.is_empty() {
                    app.traer();
                    app.avisar(&t("sshAbre"));
                }
                Some(sesiones)
            });
            match r.await {
                None => break,
                Some(s) if !s.is_empty() => return s,
                Some(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
        Vec::new()
    }

    async fn permitir(&self, p: PeticionSsh) -> bool {
        let texto = pregunta(&p);
        let titulo = t("sshkeyApprovalTitle");
        let r = tokio::task::spawn_blocking(move || sistema::preguntar_encima(&titulo, &texto));
        r.await.unwrap_or(false)
    }
}

fn pregunta(p: &PeticionSsh) -> String {
    let programa = p.programa.clone().unwrap_or_else(|| t("sshAlguien"));
    let para = t(if p.de_git { "sshGit" } else { "sshUsar" });
    format!("{programa}\n\n{para}\n{}", p.clave)
}

impl App {
    /// Deja el agente SSH como dicen los ajustes.
    pub fn poner_ssh(&self) {
        let si = self.ajustes.borrow().ssh;
        if si == self.agente.borrow().is_some() {
            return;
        }
        if let Some(antes) = self.agente.take() {
            return antes.abort();
        }
        let canal = if self.en_pruebas() {
            format!("{}-ssh", nucleo::nombre_de_canal(&self.carpeta))
        } else {
            nucleo::canal_ssh()
        };
        let dentro = self.motor.enter();
        let r = AgenteSsh::abrir(&canal);
        drop(dentro);
        match r {
            Ok(agente) => {
                let tarea = self.motor.spawn(async move {
                    if let Err(e) = agente.atender(Arc::new(Guarda)).await {
                        eprintln!("el agente SSH se ha parado: {e}");
                    }
                });
                *self.agente.borrow_mut() = Some(tarea.abort_handle());
            }
            Err(_) => {
                self.ajustes.borrow_mut().ssh = false;
                self.ver(|e| e.set_ajuste_ssh(false));
                self.avisar(&t("sshOcupado"));
            }
        }
    }

    /// Deja el atajo de escribir como dicen los ajustes.
    pub fn poner_autoescritura(&self) {
        let cual = self.ajustes.borrow().autoescritura;
        if self.en_pruebas() || self.autoescritura.replace(cual) == cual {
            return;
        }
        let letra = usize::try_from(cual - 1)
            .ok()
            .and_then(|n| LETRAS.get(n).copied());
        if !sistema::poner_atajo(letra) {
            self.autoescritura.set(0);
            self.ajustes.borrow_mut().autoescritura = 0;
            self.ver(|e| e.set_ajuste_autoescritura(0));
            self.avisar(&t("autoescrituraOcupado"));
        }
    }

    /// Se ha pulsado el atajo con esa ventana delante.
    #[cfg(windows)]
    pub fn autoescribir(&self, ventana: isize, titulo: String) {
        let Some(s) = self.sesion() else {
            return self.traer();
        };
        let buscar = async move {
            // La app oficial tambien lo reserva a las cuentas de pago.
            if !s.premium().await {
                return None;
            }
            let lista = s.entradas().await.ok()?;
            // shortcut: si encajan varias se escribe la primera, como la app oficial; dejar elegir si
            // alguien guarda dos cuentas del mismo programa.
            lista
                .entradas
                .iter()
                .find_map(|e| para_la_ventana(&e.vista, &titulo))
        };
        self.tarea(buscar, move |_, r| {
            if let Some(texto) = r {
                sistema::escribir_en(ventana, &texto);
            }
        });
    }
}

/// Lo que se escribe si la entrada es de una ventana con ese titulo.
#[cfg(any(windows, test))]
fn para_la_ventana(v: &CipherView, titulo: &str) -> Option<Zeroizing<String>> {
    // Las que piden la contrasena maestra para verse no se escriben sin pedirla.
    if v.deleted_date.is_some() || v.reprompt != CipherRepromptType::None {
        return None;
    }
    let l = v.login.as_ref()?;
    let titulo = titulo.to_lowercase();
    let encaja = l.uris.iter().flatten().any(|u| {
        let parte = u.uri.as_deref().and_then(|u| u.strip_prefix(DE_VENTANA));
        parte.is_some_and(|p| !p.trim().is_empty() && titulo.contains(&p.to_lowercase()))
    });
    let (usuario, clave) = (l.username.as_deref()?, l.password.as_deref()?);
    // Un salto de linea seria pulsar Intro a medias.
    let limpio = |t: &str| !t.is_empty() && !t.contains(char::is_control);
    (encaja && limpio(usuario) && limpio(clave)).then(|| format!("{usuario}\t{clave}").into())
}

#[cfg(test)]
#[test]
fn solo_escribe_en_su_ventana() {
    let entrada = |uri: &str, clave: &str| -> CipherView {
        serde_json::from_value(serde_json::json!({
            "collectionIds": [], "name": "x", "favorite": false, "reprompt": 0,
            "organizationUseTotp": false, "edit": true, "viewPassword": true, "type": 1,
            "login": {"username": "ana", "password": clave, "uris": [{"uri": uri}]},
            "creationDate": "2024-01-01T00:00:00Z", "revisionDate": "2024-01-01T00:00:00Z"
        }))
        .unwrap()
    };
    let ver = |v: &CipherView, titulo: &str| para_la_ventana(v, titulo).map(|t| t.to_string());
    let v = entrada("apptitle://Steam", "a b");
    assert_eq!(
        ver(&v, "iniciar sesión en STEAM").as_deref(),
        Some("ana\ta b")
    );
    assert_eq!(ver(&v, "Bloc de notas"), None);
    assert_eq!(ver(&entrada("apptitle://", "a"), "Steam"), None);
    assert_eq!(ver(&entrada("https://steam", "a"), "https://steam"), None);
    assert_eq!(ver(&entrada("apptitle://Steam", "a\nb"), "Steam"), None);
    let mut otra = v.clone();
    otra.reprompt = CipherRepromptType::Password;
    assert_eq!(ver(&otra, "Steam"), None);
    otra = v;
    otra.deleted_date = Some(Default::default());
    assert_eq!(ver(&otra, "Steam"), None);
}
