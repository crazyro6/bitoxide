//! Organizaciones: sus claves, sus colecciones y las normas que imponen a sus miembros.

use std::collections::HashSet;

use anyhow::Context;
use bitwarden_api_api::models::{
    OrganizationUserStatusType as EstadoApi, OrganizationUserType as RolApi, PolicyResponseModel,
    ProfileOrganizationResponseModel, SyncResponseModel,
};
use bitwarden_collections::collection::{Collection, CollectionId, CollectionView};
use bitwarden_core::{OrganizationId, key_management::crypto::InitOrgCryptoRequest};
use bitwarden_crypto::UnsignedSharedKey;
use bitwarden_organizations::{OrganizationUserStatusType as Estado, OrganizationUserType as Rol};
use bitwarden_pm::PasswordManagerClient;
use bitwarden_policies::{
    OrganizationUserPolicyContext, PasswordGeneratorPolicyData, PasswordGeneratorType, Policy,
    PolicyClient, PolicyDataType, PolicyType, VaultTimeoutAction, VaultTimeoutType,
};
use bitwarden_vault::{CipherId, CipherPartialEditRequest, CipherType, CipherView, FolderId};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Fallo, Resultado, entradas::motivo_solo_lectura, sesion::Sesion};

/// Lo que se guarda en este equipo de cada organizacion. La clave va cifrada para esta cuenta.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Guardada {
    nombre: String,
    clave: Option<UnsignedSharedKey>,
    contexto: OrganizationUserPolicyContext,
}

/// Todo lo de las organizaciones de una cuenta, tal como lo manda el servidor.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Organizaciones {
    todas: Vec<Guardada>,
    colecciones: Vec<Collection>,
    normas: Vec<Policy>,
}

/// Una organizacion a la que se pertenece y cuya clave esta en la cuenta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Organizacion {
    pub id: OrganizationId,
    pub nombre: String,
    /// Suspendida: se ve, pero no admite cambios.
    pub activa: bool,
}

#[derive(Clone, Debug)]
pub struct Coleccion {
    pub vista: CollectionView,
    /// El nombre no se puede descifrar.
    pub danada: bool,
}

/// Lo que las organizaciones no dejan hacer a esta cuenta. Lo aplica cada programa: el servidor
/// solo comprueba una parte.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Normas {
    /// Lo nuevo tiene que ser de esta organizacion.
    pub nada_personal: Option<OrganizationId>,
    pub sin_envios: bool,
    /// Quien recibe un envio tiene que ver el correo de quien lo manda.
    pub envios_con_correo: bool,
    pub sin_exportar: bool,
    pub sin_pin: bool,
    pub bloqueo: Option<Bloqueo>,
    /// Tipos que no se pueden crear.
    pub tipos_prohibidos: Vec<CipherType>,
    pub generador: Option<PasswordGeneratorPolicyData>,
}

/// Lo mas tarde que se puede bloquear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bloqueo {
    /// `None`: al cerrar el programa.
    pub minutos: Option<u64>,
    /// Hay que cerrar la sesion en vez de bloquear.
    pub cerrar_sesion: bool,
    /// Tambien al bloquear Windows.
    pub con_windows: bool,
}

fn guardada(o: ProfileOrganizationResponseModel) -> Option<Guardada> {
    let status = match o.status? {
        EstadoApi::Accepted => Estado::Accepted,
        EstadoApi::Confirmed => Estado::Confirmed,
        // Invitado, expulsado o algo que no se conoce: no da acceso a nada.
        _ => return None,
    };
    let role = match o.r#type? {
        RolApi::Owner => Rol::Owner,
        RolApi::Admin => Rol::Admin,
        RolApi::Custom => Rol::Custom,
        // Uno desconocido se trata como el que menos puede.
        _ => Rol::User,
    };
    Some(Guardada {
        nombre: o.name.unwrap_or_default(),
        clave: match status {
            Estado::Confirmed => o.key.and_then(|k| k.parse().ok()),
            _ => None,
        },
        contexto: OrganizationUserPolicyContext {
            id: OrganizationId::new(o.id?),
            status,
            role,
            enabled: o.enabled.unwrap_or(false),
            use_policies: o.use_policies.unwrap_or(false),
            is_provider_user: false,
        },
    })
}

impl Organizaciones {
    pub fn de(r: &SyncResponseModel) -> Self {
        let perfil = r.profile.as_deref();
        let todas = perfil.and_then(|p| p.organizations.clone());
        let normas: Vec<PolicyResponseModel> = r
            .policies_new
            .clone()
            .or_else(|| r.policies.clone())
            .unwrap_or_default();
        Self {
            todas: todas.into_iter().flatten().filter_map(guardada).collect(),
            colecciones: r
                .collections
                .iter()
                .flatten()
                .filter_map(|c| Collection::try_from(c.clone()).ok())
                .collect(),
            normas: normas
                .into_iter()
                .filter_map(|p| Policy::try_from(p).ok())
                .collect(),
        }
    }

    /// Da al SDK las claves de las organizaciones. La boveda tiene que estar abierta.
    ///
    /// Una clave estropeada solo deja sin abrir lo de su organizacion.
    pub async fn abrir(&self, pm: &PasswordManagerClient) {
        let claves: Vec<_> = self
            .todas
            .iter()
            .filter_map(|o| Some((o.contexto.id, o.clave.clone()?)))
            .collect();
        let dar = async |claves: Vec<(OrganizationId, UnsignedSharedKey)>| {
            let peticion = InitOrgCryptoRequest {
                organization_keys: claves.into_iter().collect(),
            };
            pm.crypto().initialize_org_crypto(peticion).await.is_ok()
        };
        if dar(claves.clone()).await {
            return;
        }
        let mut buenas = Vec::new();
        for c in claves {
            if dar(vec![c.clone()]).await {
                buenas.push(c);
            }
        }
        // Cada vez se olvidan las anteriores: al final, todas las buenas juntas.
        dar(buenas).await;
    }

    #[cfg(test)]
    pub fn estropear(&mut self, cual: OrganizationId) {
        for o in self.todas.iter_mut().filter(|o| o.contexto.id == cual) {
            o.clave = format!("4.{}", "A".repeat(342) + "==").parse().ok();
            assert!(o.clave.is_some());
        }
    }

    /// Lo que decide cada norma en vigor de ese tipo, y la organizacion que la pone.
    fn en_vigor(&self, tipo: PolicyType) -> Vec<(OrganizationId, PolicyDataType)> {
        let contextos = self.todas.iter().map(|o| o.contexto.clone()).collect();
        PolicyClient::new()
            .get_all_enforced_erased(tipo, self.normas.clone(), contextos)
            .into_iter()
            .filter(|d| d.enforced)
            .map(|d| (d.organization_id, d.data))
            .collect()
    }

    fn datos_sin_tipo(&self, de: OrganizationId, tipo: PolicyType) -> Value {
        let norma = self
            .normas
            .iter()
            .find(|p| p.organization_id == de && p.r#type == tipo && p.enabled);
        norma
            .and_then(|p| serde_json::from_str(p.data.as_deref()?).ok())
            .unwrap_or(Value::Null)
    }

    pub fn normas(&self) -> Normas {
        let vigor = |t| self.en_vigor(t);
        let mut n = Normas {
            nada_personal: vigor(PolicyType::OrganizationDataOwnership)
                .first()
                .map(|d| d.0),
            sin_envios: !vigor(PolicyType::DisableSend).is_empty(),
            sin_exportar: !vigor(PolicyType::DisablePersonalVaultExport).is_empty(),
            sin_pin: !vigor(PolicyType::RemoveUnlockWithPin).is_empty(),
            ..Normas::default()
        };
        for (_, d) in vigor(PolicyType::SendOptions) {
            if let PolicyDataType::SendOptions(d) = d {
                n.envios_con_correo |= d.disable_hide_email == Some(true);
            }
        }
        for (de, _) in vigor(PolicyType::SendControls) {
            let d = self.datos_sin_tipo(de, PolicyType::SendControls);
            n.sin_envios |= d["disableSend"] == true;
            n.envios_con_correo |= d["disableHideEmail"] == true;
        }
        for (_, d) in vigor(PolicyType::MaximumVaultTimeout) {
            if let PolicyDataType::MaximumVaultTimeout(d) = d {
                let nuevo = Bloqueo {
                    minutos: match d.timeout_type {
                        Some(VaultTimeoutType::Never | VaultTimeoutType::OnAppRestart) => None,
                        Some(VaultTimeoutType::Immediately) => Some(0),
                        Some(VaultTimeoutType::OnSystemLock) => None,
                        Some(VaultTimeoutType::Custom) | None => {
                            d.minutes.and_then(|m| u64::try_from(m).ok())
                        }
                    },
                    cerrar_sesion: d.action == Some(VaultTimeoutAction::LogOut),
                    con_windows: d.timeout_type == Some(VaultTimeoutType::OnSystemLock),
                };
                n.bloqueo = Some(match n.bloqueo {
                    Some(b) => b.junto_con(nuevo),
                    None => nuevo,
                });
            }
        }
        for (de, _) in vigor(PolicyType::RestrictedItemTypes) {
            let d = self.datos_sin_tipo(de, PolicyType::RestrictedItemTypes);
            // Sin datos, lo que se prohibe son las tarjetas.
            let tipos: Vec<CipherType> = match d {
                Value::Null => vec![CipherType::Card],
                d => serde_json::from_value(d).unwrap_or_else(|_| vec![CipherType::Card]),
            };
            for t in tipos {
                if !n.tipos_prohibidos.contains(&t) {
                    n.tipos_prohibidos.push(t);
                }
            }
        }
        for (_, d) in vigor(PolicyType::PasswordGenerator) {
            if let PolicyDataType::PasswordGenerator(d) = d {
                n.generador = Some(match n.generador.take() {
                    Some(g) => mas_exigente(g, d),
                    None => d,
                });
            }
        }
        n
    }
}

impl Bloqueo {
    fn junto_con(self, otro: Self) -> Self {
        Self {
            minutos: match (self.minutos, otro.minutos) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
            cerrar_sesion: self.cerrar_sesion || otro.cerrar_sesion,
            con_windows: self.con_windows || otro.con_windows,
        }
    }
}

/// Con dos organizaciones hay que cumplir lo que piden las dos.
fn mas_exigente(
    a: PasswordGeneratorPolicyData,
    b: PasswordGeneratorPolicyData,
) -> PasswordGeneratorPolicyData {
    let si = |a: Option<bool>, b: Option<bool>| Some(a == Some(true) || b == Some(true));
    PasswordGeneratorPolicyData {
        override_password_type: match (a.override_password_type, b.override_password_type) {
            (Some(PasswordGeneratorType::Password), _)
            | (_, Some(PasswordGeneratorType::Password)) => Some(PasswordGeneratorType::Password),
            (a, b) => a.or(b),
        },
        min_length: a.min_length.max(b.min_length),
        use_upper: si(a.use_upper, b.use_upper),
        use_lower: si(a.use_lower, b.use_lower),
        use_numbers: si(a.use_numbers, b.use_numbers),
        use_special: si(a.use_special, b.use_special),
        min_numbers: a.min_numbers.max(b.min_numbers),
        min_special: a.min_special.max(b.min_special),
        min_number_words: a.min_number_words.max(b.min_number_words),
        capitalize: si(a.capitalize, b.capitalize),
        include_number: si(a.include_number, b.include_number),
    }
}

impl Sesion {
    /// Las organizaciones de esta cuenta, por orden alfabetico.
    pub async fn organizaciones(&self) -> Vec<Organizacion> {
        let guardadas = self.de_organizaciones().await;
        let mut todas: Vec<_> = guardadas
            .todas
            .into_iter()
            .filter(|o| o.clave.is_some())
            .map(|o| Organizacion {
                id: o.contexto.id,
                nombre: o.nombre,
                activa: o.contexto.enabled,
            })
            .collect();
        todas.sort_by_key(|o| o.nombre.to_lowercase());
        todas
    }

    pub async fn colecciones(&self) -> Resultado<Vec<Coleccion>> {
        self.exigir_abierta()?;
        let guardadas = self.de_organizaciones().await.colecciones;
        let r = self.pm.collections().decrypt_list_with_failures(guardadas);
        let malas = r.failures.into_iter().map(|c| Coleccion {
            vista: CollectionView {
                id: c.id,
                organization_id: c.organization_id,
                name: String::new(),
                external_id: c.external_id,
                hide_passwords: c.hide_passwords,
                read_only: true,
                manage: false,
                r#type: c.r#type,
                has_enabled_access_rule: c.has_enabled_access_rule,
            },
            danada: true,
        });
        let buenas = r.successes.into_iter().map(|vista| Coleccion {
            vista,
            danada: false,
        });
        Ok(buenas.chain(malas).collect())
    }

    /// Lo que imponen las organizaciones. Sin conexion vale lo ultimo que se supo.
    pub async fn normas(&self) -> Normas {
        self.de_organizaciones().await.normas()
    }

    /// Pasa una entrada propia a una organizacion. No tiene vuelta atras.
    pub async fn compartir(
        &self,
        antes: &CipherView,
        organizacion: OrganizationId,
        colecciones: Vec<CollectionId>,
    ) -> Resultado<CipherView> {
        self.exigir_abierta()?;
        if antes.organization_id.is_some() {
            return Err(anyhow::anyhow!("la entrada ya es de una organizacion").into());
        }
        if colecciones.is_empty() {
            return Err(anyhow::anyhow!("hay que elegir una coleccion").into());
        }
        if antes.attachments.iter().flatten().any(|a| a.key.is_none()) {
            return Err(Fallo::AdjuntoAntiguo);
        }
        let _turno = self.turno.lock().await;
        let vista = self.sin_cambios(antes).await?;
        self.pm
            .vault()
            .ciphers()
            .share_cipher(vista, organizacion, colecciones, None)
            .await
            .map_err(Fallo::de)
    }

    /// Cambia las colecciones de una entrada de una organizacion. `None`: ya no se tiene acceso a
    /// ella desde ninguna.
    pub async fn poner_en_colecciones(
        &self,
        antes: &CipherView,
        elegidas: Vec<CollectionId>,
    ) -> Resultado<Option<CipherView>> {
        self.exigir_abierta()?;
        let id = antes.id.context("la entrada no tiene identificador")?;
        let _turno = self.turno.lock().await;
        let vista = self.sin_cambios(antes).await?;
        // Las que no podemos cambiar se quedan como estan.
        let nuestras: HashSet<CollectionId> = self
            .de_organizaciones()
            .await
            .colecciones
            .iter()
            .filter(|c| !c.read_only)
            .filter_map(|c| c.id)
            .collect();
        let mut todas = elegidas;
        todas.retain(|c| nuestras.contains(c));
        todas.extend(
            vista
                .collection_ids
                .iter()
                .filter(|c| !nuestras.contains(c)),
        );
        if todas.is_empty() {
            return Err(anyhow::anyhow!("hay que elegir una coleccion").into());
        }
        let ciphers = self.pm.vault().ciphers();
        let r = ciphers.update_collection(id, todas).await;
        // La respuesta no siempre trae las colecciones, y sin acceso no trae nada.
        self.al_dia().await?;
        match self.entrada(id).await {
            Ok(e) => r.map_err(Fallo::de).map(|_| Some(e.vista)),
            Err(Fallo::NoExiste) => Ok(None),
            Err(f) => Err(f),
        }
    }

    /// La carpeta y la estrella son de cada cual: se pueden cambiar tambien en lo que no se puede
    /// editar.
    pub async fn cambiar_lo_propio(
        &self,
        id: CipherId,
        carpeta: Option<FolderId>,
        favorita: bool,
    ) -> Resultado<()> {
        self.exigir_abierta()?;
        let _turno = self.turno.lock().await;
        self.pm
            .vault()
            .ciphers()
            .edit_partial(CipherPartialEditRequest {
                id,
                folder_id: carpeta,
                favorite: favorita,
            })
            .await
            .map_err(Fallo::de)?;
        Ok(())
    }
}

/// Si se puede mandar a la papelera. En una organizacion depende de los permisos.
pub fn se_puede_borrar(v: &CipherView) -> bool {
    match (v.organization_id, v.permissions) {
        (None, _) => true,
        (_, Some(p)) => p.delete,
        // Un servidor antiguo no lo dice.
        _ => motivo_solo_lectura(v).is_none(),
    }
}

pub fn se_puede_restaurar(v: &CipherView) -> bool {
    match (v.organization_id, v.permissions) {
        (None, _) => true,
        (_, Some(p)) => p.restore,
        _ => motivo_solo_lectura(v).is_none(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// Una cuenta en dos organizaciones, con las normas `(organizacion, tipo, datos)`.
    fn con_normas(papel: u8, estado: i8, normas: &[(u8, u8, Value)]) -> Normas {
        let id = |n: u8| uuid::Uuid::from_bytes([n; 16]);
        let organizacion = |n| {
            json!({
                "id": id(n), "name": "x", "enabled": true, "usePolicies": true,
                "status": estado, "type": papel,
            })
        };
        let normas = normas.iter().enumerate().map(|(i, (de, tipo, datos))| {
            json!({
                "id": id(100 + i as u8), "organizationId": id(*de), "type": tipo,
                "data": datos, "enabled": true,
            })
        });
        let r = json!({
            "profile": { "organizations": [organizacion(1), organizacion(2)] },
            "policies": normas.collect::<Vec<_>>(),
        });
        Organizaciones::de(&serde_json::from_value(r).unwrap()).normas()
    }

    const MIEMBRO: u8 = 2;

    #[test]
    fn el_bloqueo_mas_corto_es_el_que_vale() {
        let bloqueo = |n: &[(u8, u8, Value)]| con_normas(MIEMBRO, 2, n).bloqueo.unwrap();
        let b = bloqueo(&[
            (1, 9, json!({ "minutes": 60, "action": "logOut" })),
            (2, 9, json!({ "type": "custom", "minutes": 15 })),
        ]);
        assert!(b.minutos == Some(15) && b.cerrar_sesion && !b.con_windows);
        let b = bloqueo(&[(1, 9, json!({ "type": "onAppRestart" }))]);
        assert_eq!(b.minutos, None);
        let b = bloqueo(&[(1, 9, json!({ "type": "immediately" }))]);
        assert_eq!(b.minutos, Some(0));
        let b = bloqueo(&[(1, 9, json!({ "type": "onSystemLock" }))]);
        assert!(b.con_windows);
    }

    #[test]
    fn que_se_prohibe_y_a_quien() {
        let todas = [
            (1, 5, json!(null)),
            (1, 10, json!(null)),
            (1, 14, json!(null)),
            (2, 15, json!([3, 4])),
            (1, 21, json!({ "disableSend": true })),
        ];
        let n = con_normas(MIEMBRO, 2, &todas);
        assert!(n.nada_personal.is_some() && n.sin_exportar && n.sin_envios);
        assert!(n.sin_pin);
        assert_eq!(n.tipos_prohibidos, [CipherType::Card, CipherType::Identity]);
        // Sin datos, solo las tarjetas.
        let n = con_normas(MIEMBRO, 2, &[(1, 15, json!(null))]);
        assert_eq!(n.tipos_prohibidos, [CipherType::Card]);
        // El dueno solo queda sujeto a las que valen para todos.
        let n = con_normas(0, 2, &todas);
        assert!(n.nada_personal.is_none() && !n.sin_exportar && !n.sin_envios);
        assert_eq!(n.tipos_prohibidos.len(), 2);
        // Invitado o expulsado: aun no, o ya no, es de la organizacion.
        assert_eq!(con_normas(MIEMBRO, 0, &[]), Normas::default());
    }

    #[test]
    fn se_cumple_lo_que_piden_las_dos() {
        let g = con_normas(
            MIEMBRO,
            2,
            &[
                (1, 2, json!({ "minLength": 14, "useUpper": true })),
                (2, 2, json!({ "minLength": 20, "useSpecial": true })),
            ],
        );
        let g = g.generador.unwrap();
        assert_eq!(g.min_length, Some(20));
        assert!(g.use_upper == Some(true) && g.use_special == Some(true));
    }
}
