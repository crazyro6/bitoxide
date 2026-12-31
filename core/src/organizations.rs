//! Organizations: their keys, their collections and the policies they impose on their members.

use std::collections::HashSet;

use anyhow::Context;
use bitwarden_api_api::models::{
    OrganizationUserStatusType as ApiState, OrganizationUserType as ApiRole, PolicyResponseModel,
    ProfileOrganizationResponseModel, SyncResponseModel,
};
use bitwarden_collections::collection::{Collection, CollectionId, CollectionView};
use bitwarden_core::{OrganizationId, key_management::crypto::InitOrgCryptoRequest};
use bitwarden_crypto::UnsignedSharedKey;
use bitwarden_organizations::{OrganizationUserStatusType as State, OrganizationUserType as Role};
use bitwarden_pm::PasswordManagerClient;
use bitwarden_policies::{
    OrganizationUserPolicyContext, PasswordGeneratorPolicyData, PasswordGeneratorType, Policy,
    PolicyClient, PolicyDataType, PolicyType, VaultTimeoutAction, VaultTimeoutType,
};
use bitwarden_vault::{CipherId, CipherPartialEditRequest, CipherType, CipherView, FolderId};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{CoreError, CoreResult, items::read_only_reason, session::Session};

/// What is stored on this device about each organization. The key is encrypted for this account.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedOrganization {
    name: String,
    key: Option<UnsignedSharedKey>,
    context: OrganizationUserPolicyContext,
}

/// Everything about an account's organizations, as the server sends it.
#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Organizations {
    all: Vec<SavedOrganization>,
    collections: Vec<Collection>,
    policies: Vec<Policy>,
}

/// An organization the account belongs to and whose key is in the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Organization {
    pub id: OrganizationId,
    pub name: String,
    /// Suspended: it is visible, but accepts no changes.
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct OrgCollection {
    pub view: CollectionView,
    /// The name cannot be decrypted.
    pub damaged: bool,
}

/// What the organizations do not let this account do. Each program applies it: the server only
/// checks part of it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policies {
    /// New things have to belong to this organization.
    pub no_personal_items: Option<OrganizationId>,
    pub without_sends: bool,
    /// Whoever receives a Send has to see the email of whoever sends it.
    pub sends_with_email: bool,
    pub not_exported: bool,
    pub without_pin: bool,
    pub lock_timeout: Option<LockTimeout>,
    /// Types that cannot be created.
    pub forbidden_types: Vec<CipherType>,
    pub generator: Option<PasswordGeneratorPolicyData>,
}

/// The latest it can lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockTimeout {
    /// `None`: when the program closes.
    pub minutes: Option<u64>,
    /// It must log out instead of locking.
    pub log_out: bool,
    /// Also when the system locks.
    pub on_system_event: bool,
}

fn saved(o: ProfileOrganizationResponseModel) -> Option<SavedOrganization> {
    let status = match o.status? {
        ApiState::Accepted => State::Accepted,
        ApiState::Confirmed => State::Confirmed,
        // Invited, expelled or something unknown: it gives access to nothing.
        _ => return None,
    };
    let role = match o.r#type? {
        ApiRole::Owner => Role::Owner,
        ApiRole::Admin => Role::Admin,
        ApiRole::Custom => Role::Custom,
        // An unknown one is treated as the one that can do the least.
        _ => Role::User,
    };
    Some(SavedOrganization {
        name: o.name.unwrap_or_default(),
        key: match status {
            State::Confirmed => o.key.and_then(|k| k.parse().ok()),
            _ => None,
        },
        context: OrganizationUserPolicyContext {
            id: OrganizationId::new(o.id?),
            status,
            role,
            enabled: o.enabled.unwrap_or(false),
            use_policies: o.use_policies.unwrap_or(false),
            is_provider_user: false,
        },
    })
}

impl Organizations {
    pub fn from_sync(r: &SyncResponseModel) -> Self {
        let profile = r.profile.as_deref();
        let all = profile.and_then(|p| p.organizations.clone());
        let policies: Vec<PolicyResponseModel> = r
            .policies_new
            .clone()
            .or_else(|| r.policies.clone())
            .unwrap_or_default();
        Self {
            all: all.into_iter().flatten().filter_map(saved).collect(),
            collections: r
                .collections
                .iter()
                .flatten()
                .filter_map(|c| Collection::try_from(c.clone()).ok())
                .collect(),
            policies: policies
                .into_iter()
                .filter_map(|p| Policy::try_from(p).ok())
                .collect(),
        }
    }

    /// Gives the SDK the organizations' keys. The vault has to be open.
    ///
    /// A damaged key only leaves its own organization's things unopened.
    pub async fn open(&self, pm: &PasswordManagerClient) {
        let keys: Vec<_> = self
            .all
            .iter()
            .filter_map(|o| Some((o.context.id, o.key.clone()?)))
            .collect();
        let get = async |keys: Vec<(OrganizationId, UnsignedSharedKey)>| {
            let request = InitOrgCryptoRequest {
                organization_keys: keys.into_iter().collect(),
            };
            pm.crypto().initialize_org_crypto(request).await.is_ok()
        };
        if get(keys.clone()).await {
            return;
        }
        let mut good_ones = Vec::new();
        for c in keys {
            if get(vec![c.clone()]).await {
                good_ones.push(c);
            }
        }
        // Each time the previous ones are forgotten: at the end, all the good ones together.
        get(good_ones).await;
    }

    #[cfg(test)]
    pub fn corrupt(&mut self, which: OrganizationId) {
        for o in self.all.iter_mut().filter(|o| o.context.id == which) {
            o.key = format!("4.{}", "A".repeat(342) + "==").parse().ok();
            assert!(o.key.is_some());
        }
    }

    /// What each policy of that type in force decides, and the organization that sets it.
    fn in_force(&self, item_type: PolicyType) -> Vec<(OrganizationId, PolicyDataType)> {
        let contexts = self.all.iter().map(|o| o.context.clone()).collect();
        PolicyClient::new()
            .get_all_enforced_erased(item_type, self.policies.clone(), contexts)
            .into_iter()
            .filter(|d| d.enforced)
            .map(|d| (d.organization_id, d.data))
            .collect()
    }

    fn data_without_type(&self, organization: OrganizationId, item_type: PolicyType) -> Value {
        let policy = self
            .policies
            .iter()
            .find(|p| p.organization_id == organization && p.r#type == item_type && p.enabled);
        policy
            .and_then(|p| serde_json::from_str(p.data.as_deref()?).ok())
            .unwrap_or(Value::Null)
    }

    pub fn policies(&self) -> Policies {
        let in_effect = |t| self.in_force(t);
        let mut n = Policies {
            no_personal_items: in_effect(PolicyType::OrganizationDataOwnership)
                .first()
                .map(|d| d.0),
            without_sends: !in_effect(PolicyType::DisableSend).is_empty(),
            not_exported: !in_effect(PolicyType::DisablePersonalVaultExport).is_empty(),
            without_pin: !in_effect(PolicyType::RemoveUnlockWithPin).is_empty(),
            ..Policies::default()
        };
        for (_, d) in in_effect(PolicyType::SendOptions) {
            if let PolicyDataType::SendOptions(d) = d {
                n.sends_with_email |= d.disable_hide_email == Some(true);
            }
        }
        for (organization, _) in in_effect(PolicyType::SendControls) {
            let d = self.data_without_type(organization, PolicyType::SendControls);
            n.without_sends |= d["disableSend"] == true;
            n.sends_with_email |= d["disableHideEmail"] == true;
        }
        for (_, d) in in_effect(PolicyType::MaximumVaultTimeout) {
            if let PolicyDataType::MaximumVaultTimeout(d) = d {
                let new = LockTimeout {
                    minutes: match d.timeout_type {
                        Some(VaultTimeoutType::Never | VaultTimeoutType::OnAppRestart) => None,
                        Some(VaultTimeoutType::Immediately) => Some(0),
                        Some(VaultTimeoutType::OnSystemLock) => None,
                        Some(VaultTimeoutType::Custom) | None => {
                            d.minutes.and_then(|m| u64::try_from(m).ok())
                        }
                    },
                    log_out: d.action == Some(VaultTimeoutAction::LogOut),
                    on_system_event: d.timeout_type == Some(VaultTimeoutType::OnSystemLock),
                };
                n.lock_timeout = Some(match n.lock_timeout {
                    Some(b) => b.together_with(new),
                    None => new,
                });
            }
        }
        for (organization, _) in in_effect(PolicyType::RestrictedItemTypes) {
            let d = self.data_without_type(organization, PolicyType::RestrictedItemTypes);
            // Without data, what is forbidden is cards.
            let item_types: Vec<CipherType> = match d {
                Value::Null => vec![CipherType::Card],
                d => serde_json::from_value(d).unwrap_or_else(|_| vec![CipherType::Card]),
            };
            for t in item_types {
                if !n.forbidden_types.contains(&t) {
                    n.forbidden_types.push(t);
                }
            }
        }
        for (_, d) in in_effect(PolicyType::PasswordGenerator) {
            if let PolicyDataType::PasswordGenerator(d) = d {
                n.generator = Some(match n.generator.take() {
                    Some(g) => strictest(g, d),
                    None => d,
                });
            }
        }
        n
    }
}

impl LockTimeout {
    fn together_with(self, other: Self) -> Self {
        Self {
            minutes: match (self.minutes, other.minutes) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
            log_out: self.log_out || other.log_out,
            on_system_event: self.on_system_event || other.on_system_event,
        }
    }
}

/// With two organizations, what both require must be met.
fn strictest(
    a: PasswordGeneratorPolicyData,
    b: PasswordGeneratorPolicyData,
) -> PasswordGeneratorPolicyData {
    let yes = |a: Option<bool>, b: Option<bool>| Some(a == Some(true) || b == Some(true));
    PasswordGeneratorPolicyData {
        override_password_type: match (a.override_password_type, b.override_password_type) {
            (Some(PasswordGeneratorType::Password), _)
            | (_, Some(PasswordGeneratorType::Password)) => Some(PasswordGeneratorType::Password),
            (a, b) => a.or(b),
        },
        min_length: a.min_length.max(b.min_length),
        use_upper: yes(a.use_upper, b.use_upper),
        use_lower: yes(a.use_lower, b.use_lower),
        use_numbers: yes(a.use_numbers, b.use_numbers),
        use_special: yes(a.use_special, b.use_special),
        min_numbers: a.min_numbers.max(b.min_numbers),
        min_special: a.min_special.max(b.min_special),
        min_number_words: a.min_number_words.max(b.min_number_words),
        capitalize: yes(a.capitalize, b.capitalize),
        include_number: yes(a.include_number, b.include_number),
    }
}

impl Session {
    /// This account's organizations, in alphabetical order.
    pub async fn organizations(&self) -> Vec<Organization> {
        let saved_ones = self.organization_data().await;
        let mut all: Vec<_> = saved_ones
            .all
            .into_iter()
            .filter(|o| o.key.is_some())
            .map(|o| Organization {
                id: o.context.id,
                name: o.name,
                active: o.context.enabled,
            })
            .collect();
        all.sort_by_key(|o| o.name.to_lowercase());
        all
    }

    pub async fn collections(&self) -> CoreResult<Vec<OrgCollection>> {
        self.require_open()?;
        let saved_ones = self.organization_data().await.collections;
        let r = self.pm.collections().decrypt_list_with_failures(saved_ones);
        let bad_ones = r.failures.into_iter().map(|c| OrgCollection {
            view: CollectionView {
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
            damaged: true,
        });
        let good_ones = r.successes.into_iter().map(|view| OrgCollection {
            view,
            damaged: false,
        });
        Ok(good_ones.chain(bad_ones).collect())
    }

    /// What the organizations impose. Offline, the last known state applies.
    pub async fn policies(&self) -> Policies {
        self.organization_data().await.policies()
    }

    /// Moves one of the account's own items to an organization. There is no way back.
    pub async fn share(
        &self,
        before: &CipherView,
        organization: OrganizationId,
        collections: Vec<CollectionId>,
    ) -> CoreResult<CipherView> {
        self.require_open()?;
        if before.organization_id.is_some() {
            return Err(anyhow::anyhow!("the item already belongs to an organization").into());
        }
        if collections.is_empty() {
            return Err(anyhow::anyhow!("a collection must be chosen").into());
        }
        if before.attachments.iter().flatten().any(|a| a.key.is_none()) {
            return Err(CoreError::OldAttachment);
        }
        let _turn = self.turn.lock().await;
        let view = self.unchanged(before).await?;
        self.pm
            .vault()
            .ciphers()
            .share_cipher(view, organization, collections, None)
            .await
            .map_err(CoreError::wrap)
    }

    /// Changes the collections of an organization's item. `None`: no collection gives access to it
    /// any more.
    pub async fn put_in_collections(
        &self,
        before: &CipherView,
        selected_ones: Vec<CollectionId>,
    ) -> CoreResult<Option<CipherView>> {
        self.require_open()?;
        let id = before.id.context("the item has no identifier")?;
        let _turn = self.turn.lock().await;
        let view = self.unchanged(before).await?;
        // Those we cannot change stay as they are.
        let our_own: HashSet<CollectionId> = self
            .organization_data()
            .await
            .collections
            .iter()
            .filter(|c| !c.read_only)
            .filter_map(|c| c.id)
            .collect();
        let mut all = selected_ones;
        all.retain(|c| our_own.contains(c));
        all.extend(view.collection_ids.iter().filter(|c| !our_own.contains(c)));
        if all.is_empty() {
            return Err(anyhow::anyhow!("a collection must be chosen").into());
        }
        let ciphers = self.pm.vault().ciphers();
        let r = ciphers.update_collection(id, all).await;
        // The response does not always carry the collections, and without access it carries
        // nothing.
        self.up_to_date().await?;
        match self.item(id).await {
            Ok(e) => r.map_err(CoreError::wrap).map(|_| Some(e.view)),
            Err(CoreError::NotFound) => Ok(None),
            Err(f) => Err(f),
        }
    }

    /// The folder and the star belong to each person: they can also be changed in what cannot be
    /// edited.
    pub async fn change_own_data(
        &self,
        id: CipherId,
        folder: Option<FolderId>,
        favorite: bool,
    ) -> CoreResult<()> {
        self.require_open()?;
        let _turn = self.turn.lock().await;
        self.pm
            .vault()
            .ciphers()
            .edit_partial(CipherPartialEditRequest {
                id,
                folder_id: folder,
                favorite,
            })
            .await
            .map_err(CoreError::wrap)?;
        Ok(())
    }
}

/// Whether it can be sent to the trash. In an organization it depends on the permissions.
pub fn can_delete(v: &CipherView) -> bool {
    match (v.organization_id, v.permissions) {
        (None, _) => true,
        (_, Some(p)) => p.delete,
        // An old server does not say so.
        _ => read_only_reason(v).is_none(),
    }
}

pub fn can_restore(v: &CipherView) -> bool {
    match (v.organization_id, v.permissions) {
        (None, _) => true,
        (_, Some(p)) => p.restore,
        _ => read_only_reason(v).is_none(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// An account in two organizations, with the policies `(organization, type, data)`.
    fn with_policies(role: u8, state: i8, policies: &[(u8, u8, Value)]) -> Policies {
        let id = |n: u8| uuid::Uuid::from_bytes([n; 16]);
        let organization = |n| {
            json!({
                "id": id(n), "name": "x", "enabled": true, "usePolicies": true,
                "status": state, "type": role,
            })
        };
        let policies = policies
            .iter()
            .enumerate()
            .map(|(i, (of, item_type, data))| {
                json!({
                    "id": id(100 + i as u8), "organizationId": id(*of), "type": item_type,
                    "data": data, "enabled": true,
                })
            });
        let r = json!({
            "profile": { "organizations": [organization(1), organization(2)] },
            "policies": policies.collect::<Vec<_>>(),
        });
        Organizations::from_sync(&serde_json::from_value(r).unwrap()).policies()
    }

    const MEMBER: u8 = 2;

    #[test]
    fn the_shortest_timeout_wins() {
        let lock_timeout =
            |n: &[(u8, u8, Value)]| with_policies(MEMBER, 2, n).lock_timeout.unwrap();
        let b = lock_timeout(&[
            (1, 9, json!({ "minutes": 60, "action": "logOut" })),
            (2, 9, json!({ "type": "custom", "minutes": 15 })),
        ]);
        assert!(b.minutes == Some(15) && b.log_out && !b.on_system_event);
        let b = lock_timeout(&[(1, 9, json!({ "type": "onAppRestart" }))]);
        assert_eq!(b.minutes, None);
        let b = lock_timeout(&[(1, 9, json!({ "type": "immediately" }))]);
        assert_eq!(b.minutes, Some(0));
        let b = lock_timeout(&[(1, 9, json!({ "type": "onSystemLock" }))]);
        assert!(b.on_system_event);
    }

    #[test]
    fn what_is_forbidden_and_to_whom() {
        let all = [
            (1, 5, json!(null)),
            (1, 10, json!(null)),
            (1, 14, json!(null)),
            (2, 15, json!([3, 4])),
            (1, 21, json!({ "disableSend": true })),
        ];
        let n = with_policies(MEMBER, 2, &all);
        assert!(n.no_personal_items.is_some() && n.not_exported && n.without_sends);
        assert!(n.without_pin);
        assert_eq!(n.forbidden_types, [CipherType::Card, CipherType::Identity]);
        // Without data, only cards.
        let n = with_policies(MEMBER, 2, &[(1, 15, json!(null))]);
        assert_eq!(n.forbidden_types, [CipherType::Card]);
        // The owner is only bound by those that apply to everyone.
        let n = with_policies(0, 2, &all);
        assert!(n.no_personal_items.is_none() && !n.not_exported && !n.without_sends);
        assert_eq!(n.forbidden_types.len(), 2);
        // Invited or expelled: not yet, or no longer, part of the organization.
        assert_eq!(with_policies(MEMBER, 0, &[]), Policies::default());
    }

    #[test]
    fn both_requirements_are_met() {
        let g = with_policies(
            MEMBER,
            2,
            &[
                (1, 2, json!({ "minLength": 14, "useUpper": true })),
                (2, 2, json!({ "minLength": 20, "useSpecial": true })),
            ],
        );
        let g = g.generator.unwrap();
        assert_eq!(g.min_length, Some(20));
        assert!(g.use_upper == Some(true) && g.use_special == Some(true));
    }
}
