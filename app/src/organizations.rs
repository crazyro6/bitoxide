//! Organizations: who each item belongs to, collections and policies.

use std::rc::Rc;

use bitoxide_core::{
    CollectionId, OrgCollection, Organization, OrganizationId, PasswordGeneratorType, Policies,
    vault::{CipherType, CipherView},
};
use slint::{Model, ModelRc, SharedString, VecModel};

use crate::{
    Tick,
    app::App,
    form::{Choices, ITEM_TYPES},
    texts::t,
    vault::{Summary, without_accents},
};

/// Whose items the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Owner {
    #[default]
    All,
    Me,
    Organization(OrganizationId),
    OrgCollection(OrganizationId, CollectionId),
}

impl Owner {
    pub fn includes(self, r: &Summary) -> bool {
        match self {
            Self::All => true,
            Self::Me => r.organization.is_none(),
            Self::Organization(o) => r.organization == Some(o),
            Self::OrgCollection(_, c) => r.collections.contains(&c),
        }
    }
}

/// What is known about the open account's organizations.
#[derive(Default)]
pub struct Shared {
    pub organizations: Vec<Organization>,
    pub collections: Vec<OrgCollection>,
    pub policies: Policies,
    /// What can be chosen in the filter, in its order.
    filters: Vec<Owner>,
    /// What is being shared, while the dialog is open.
    sharing: Option<CipherView>,
}

impl Shared {
    fn name(&self, c: CollectionId) -> String {
        let c = self.collections.iter().find(|x| x.view.id == Some(c));
        c.map_or_else(String::new, |c| c.view.name.clone())
    }

    /// Its collections that accept new items.
    fn where_allowed(&self, o: OrganizationId) -> Vec<(CollectionId, String)> {
        self.collections
            .iter()
            .filter(|c| c.view.organization_id == o && !c.view.read_only && !c.damaged)
            .filter_map(|c| Some((c.view.id?, c.view.name.clone())))
            .collect()
    }

    /// The organizations something can be added to.
    fn writable(&self) -> impl Iterator<Item = &Organization> {
        let accepts = |o: &&Organization| o.active && !self.where_allowed(o.id).is_empty();
        self.organizations.iter().filter(accepts)
    }
}

impl App {
    pub fn receive_shared(
        &self,
        organizations: Vec<Organization>,
        mut collections: Vec<OrgCollection>,
        policies: Policies,
    ) {
        collections.sort_by_key(|c| without_accents(&c.view.name));
        let chosen = self.chosen_owner();
        let mut filters = vec![Owner::All];
        if !organizations.is_empty() {
            filters.push(Owner::Me);
        }
        for o in &organizations {
            filters.push(Owner::Organization(o.id));
            let of_org = collections
                .iter()
                .filter(|c| c.view.organization_id == o.id);
            filters.extend(of_org.filter_map(|c| Some(Owner::OrgCollection(o.id, c.view.id?))));
        }
        let position = filters.iter().position(|f| *f == chosen).unwrap_or(0);
        let allowed = ITEM_TYPES
            .iter()
            .map(|t| !policies.forbidden_types.contains(&t.0));
        // The first in the list of types is "all".
        let allowed = std::iter::once(true).chain(allowed);
        let allowed = ModelRc::new(VecModel::from_iter(allowed));
        self.view(|e| {
            e.set_allowed_types(allowed);
            e.set_owner(position as i32);
            e.set_without_sends(policies.without_sends);
            e.set_send_with_email(policies.sends_with_email);
            e.set_generator_policy(policies.generator.is_some());
        });
        if let Some(s) = self.session() {
            self.limit_account(s.user(), policies.lock_timeout);
        }
        let mut c = self.shared.borrow_mut();
        c.organizations = organizations;
        c.collections = collections;
        c.policies = policies;
        c.filters = filters;
    }

    pub fn chosen_owner(&self) -> Owner {
        let position = usize::try_from(self.view(|e| e.get_owner())).unwrap_or(0);
        let c = self.shared.borrow();
        c.filters.get(position).copied().unwrap_or_default()
    }

    /// The names of the filter. Empty if the account belongs to no organization.
    pub fn owner_names(&self) -> Vec<String> {
        let c = self.shared.borrow();
        let name = |f: &Owner| match f {
            Owner::All => t("allVaults"),
            Owner::Me => t("myVault"),
            Owner::Organization(o) => {
                let o = c.organizations.iter().find(|x| x.id == *o);
                o.map_or_else(String::new, |o| o.name.clone())
            }
            Owner::OrgCollection(_, id) => format!("      {}", c.name(*id)),
        };
        if c.organizations.is_empty() {
            return Vec::new();
        }
        c.filters.iter().map(name).collect()
    }

    /// Whose it is and which collections it is in. Empty if it is one's own.
    pub fn whose(&self, v: &CipherView) -> String {
        let Some(o) = v.organization_id else {
            return String::new();
        };
        let c = self.shared.borrow();
        let name = c.organizations.iter().find(|x| x.id == o);
        let name = name.map_or_else(|| t("organization"), |o| o.name.clone());
        let mut collections: Vec<_> = v.collection_ids.iter().map(|id| c.name(*id)).collect();
        collections.retain(|n| !n.is_empty());
        if collections.is_empty() {
            return name;
        }
        format!("{name} · {}", collections.join(", "))
    }

    pub fn is_active(&self, o: OrganizationId) -> bool {
        let c = self.shared.borrow();
        c.organizations.iter().any(|x| x.id == o && x.active)
    }

    /// Whether its collections can be changed, or it can move to an organization.
    pub fn can_share(&self, owner: Option<OrganizationId>) -> bool {
        match owner {
            Some(o) => self.is_active(o),
            None => self.shared.borrow().writable().next().is_some(),
        }
    }

    /// What can be chosen in an item's form.
    pub fn choices(&self) -> Choices {
        let folders = self.folders.borrow();
        let c = self.shared.borrow();
        let mut owners = Vec::new();
        if c.policies.no_personal_items.is_none() {
            owners.push((None, self.view(|e| e.get_email()).into()));
        }
        owners.extend(c.writable().map(|o| (Some(o.id), o.name.clone())));
        let collections = c.writable().flat_map(|o| {
            let of_org = c.where_allowed(o.id).into_iter();
            of_org.map(|(id, name)| (o.id, id, name))
        });
        Choices {
            folders: folders.iter().map(|c| (c.id, c.name.clone())).collect(),
            collections: collections.collect(),
            owners,
        }
    }

    /// Who new things will belong to: whoever is being viewed, or whoever the policy says.
    pub fn owner_of_new_items(&self) -> (Option<OrganizationId>, Vec<CollectionId>) {
        let chosen = self.chosen_owner();
        let c = self.shared.borrow();
        let is_valid = |o: &OrganizationId| c.writable().any(|x| x.id == *o);
        let organization = match chosen {
            Owner::Organization(o) | Owner::OrgCollection(o, _) => Some(o),
            _ => None,
        };
        let policy = c.policies.no_personal_items;
        let first = || c.writable().next().map(|o| o.id);
        let organization = organization.filter(is_valid).or_else(|| {
            let forced = policy.filter(is_valid);
            forced.or_else(|| policy.and_then(|_| first()))
        });
        let Some(o) = organization else {
            return (None, Vec::new());
        };
        let mut collections = c.where_allowed(o);
        if let Owner::OrgCollection(_, id) = chosen {
            collections.retain(|d| d.0 == id);
        } else if collections.len() > 1 {
            collections.clear();
        }
        (Some(o), collections.into_iter().map(|d| d.0).collect())
    }

    pub fn forbidden_type(&self, item_type: CipherType) -> bool {
        let yes = self
            .shared
            .borrow()
            .policies
            .forbidden_types
            .contains(&item_type);
        if yes {
            self.notify(&t("typeNotAllowed"));
        }
        yes
    }

    /// Tells the person if a policy prevents it.
    pub fn prevented(&self, policy: impl FnOnce(&Policies) -> bool, notice: &str) -> bool {
        let yes = policy(&self.shared.borrow().policies);
        if yes {
            self.notify(&t(notice));
        }
        yes
    }

    /// Raises the generator's options to what the organizations require.
    pub fn apply_generator_policy(&self) {
        let Some(n) = self.shared.borrow().policies.generator.clone() else {
            return;
        };
        let yes = |x: Option<bool>| x == Some(true);
        let minimum = |x: Option<i32>| x.unwrap_or(0);
        self.view(|e| {
            if e.get_generate_what() < 2 {
                match n.override_password_type {
                    Some(PasswordGeneratorType::Password) => e.set_generate_what(0),
                    Some(PasswordGeneratorType::Passphrase) => e.set_generate_what(1),
                    None => {}
                }
            }
            e.set_length(e.get_length().max(minimum(n.min_length)));
            e.set_uppercase(e.get_uppercase() || yes(n.use_upper));
            e.set_lowercase(e.get_lowercase() || yes(n.use_lower));
            e.set_digits(e.get_digits() || yes(n.use_numbers));
            e.set_symbols(e.get_symbols() || yes(n.use_special));
            e.set_min_digits(e.get_min_digits().max(minimum(n.min_numbers)));
            e.set_min_symbols(e.get_min_symbols().max(minimum(n.min_special)));
            e.set_words(e.get_words().max(minimum(n.min_number_words)));
            e.set_passphrase_capitalize(e.get_passphrase_capitalize() || yes(n.capitalize));
            e.set_passphrase_number(e.get_passphrase_number() || yes(n.include_number));
        });
    }

    // -----------------------------------------------------------------------------------------
    // Sharing

    /// Asks which organization and which collections the open item goes to.
    pub fn share_open(&self) {
        let view = {
            let open_item = self.open_item.borrow();
            let Some(a) = open_item.as_ref() else { return };
            if a.item.read_only.is_some() || !self.can_share(a.item.view.organization_id) {
                return;
            }
            a.item.view.clone()
        };
        let names: Vec<SharedString> = match view.organization_id {
            Some(_) => Vec::new(),
            None => {
                let c = self.shared.borrow();
                c.writable().map(|o| (&o.name).into()).collect()
            }
        };
        self.shared.borrow_mut().sharing = Some(view);
        self.view(|e| {
            e.set_problem("".into());
            e.set_share_organizations(ModelRc::new(VecModel::from(names)));
            e.set_share_organization(0);
            e.set_dialog("share".into());
        });
        self.share_organization();
    }

    fn share_destination(&self) -> Option<OrganizationId> {
        let position = usize::try_from(self.view(|e| e.get_share_organization())).ok()?;
        let c = self.shared.borrow();
        let v = c.sharing.as_ref()?;
        v.organization_id
            .or_else(|| c.writable().nth(position).map(|o| o.id))
    }

    /// Shows the collections of the chosen organization.
    pub fn share_organization(&self) {
        let Some(o) = self.share_destination() else {
            return;
        };
        let (ticks, locked) = {
            let c = self.shared.borrow();
            let current = c.sharing.as_ref().map(|v| v.collection_ids.clone());
            let current = current.unwrap_or_default();
            let collections = c.where_allowed(o);
            let single = collections.len() == 1 && current.is_empty();
            let ticks = collections.iter().map(|(id, name)| Tick {
                id: id.to_string().into(),
                name: name.into(),
                ticked: single || current.contains(id),
            });
            let ticks: Vec<_> = ticks.collect();
            // Read-only ones cannot be removed.
            let locked = current
                .iter()
                .filter(|p| !collections.iter().any(|d| d.0 == **p));
            let locked: Vec<_> = locked.map(|p| c.name(*p)).collect();
            (ticks, locked.join(", "))
        };
        self.view(|e| {
            e.set_problem("".into());
            e.set_share_locked(locked.into());
            e.set_share_collections(ModelRc::new(VecModel::from(ticks)));
        });
    }

    pub fn share_save(&self) {
        let ticks = self.view(|e| e.get_share_collections());
        let locked = self.view(|e| e.get_share_locked());
        let selected: Vec<CollectionId> = ticks
            .iter()
            .filter(|m| m.ticked)
            .filter_map(|m| m.id.parse().ok())
            .collect();
        if selected.is_empty() && locked.is_empty() {
            return self.view(|e| e.set_problem(t("missingShared").into()));
        }
        let Some(o) = self.share_destination() else {
            return;
        };
        let Some(view) = self.shared.borrow().sharing.clone() else {
            return;
        };
        let own = view.organization_id.is_none();
        self.with_session(
            move |s| async move {
                if own {
                    s.share(&view, o, selected).await.map(Some)
                } else {
                    s.put_in_collections(&view, selected).await
                }
            },
            move |app: &Rc<App>, ended_as| {
                app.shared.borrow_mut().sharing = None;
                app.view(|e| {
                    e.set_dialog("".into());
                    e.set_share_collections(ModelRc::default());
                });
                if ended_as.is_none() {
                    app.drop_panel();
                }
                app.reload();
                app.notify(&t(if own {
                    "shareDone"
                } else {
                    "successfullyAddedSharedFolders"
                }));
            },
        );
    }
}
