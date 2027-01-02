//! What the vault does in other programs: signing with SSH keys and typing the user name and
//! password wherever the cursor is. Both are turned on in the settings.

use std::{sync::Arc, time::Duration};

#[cfg(any(windows, test))]
use bitoxide_core::vault::{CipherRepromptType, CipherView};
use bitoxide_core::{Session, SshAgent, SshGate, SshRequest};
#[cfg(any(windows, test))]
use zeroize::Zeroizing;

use crate::{app::App, browser::in_app, system, texts::t};

/// Like the official app, for those who already have items made with it.
#[cfg(any(windows, test))]
const WINDOW_TITLE_PREFIX: &str = "apptitle://";
/// The letter that goes with Ctrl and Alt. The first is the official app's.
const LETTERS: [u8; 4] = *b"BPUY";

/// A yes that is reused: to that program, with that key and for the same kind of thing.
pub type Allowed = (Vec<u8>, String, bool);

/// `None` if a yes to this must not be reused: it is not known who asks, or it may be another
/// computer.
fn to_remember(p: &SshRequest) -> Option<Allowed> {
    let program = p.program.clone().filter(|_| p.from_here)?;
    Some((p.public_key.clone(), program, p.is_git))
}

struct SshGuard;

#[async_trait::async_trait]
impl SshGate for SshGuard {
    async fn opened(&self) -> Vec<Arc<Session>> {
        // One minute to unlock it, like the official app.
        for attempt in 0..120 {
            let r = in_app(move |app| {
                let sessions: Vec<_> = {
                    let accounts = app.accounts.borrow();
                    let all = accounts.iter().filter_map(|c| c.session.clone());
                    all.filter(|s| !s.locked()).collect()
                };
                // On the login screen there is nothing to wait for.
                if sessions.is_empty() && app.view(|e| e.get_screen()) != "locked" {
                    return None;
                }
                if attempt == 0 && sessions.is_empty() {
                    app.bring();
                    app.notify(&t("sshOpens"));
                }
                Some(sessions)
            });
            match r.await {
                None => break,
                Some(s) if !s.is_empty() => return s,
                Some(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
        Vec::new()
    }

    async fn allow_it(&self, p: SshRequest) -> bool {
        let known = to_remember(&p);
        let (asked, p_from_here) = (known.clone(), p.from_here);
        let now = in_app(move |app| {
            let yes = match app.settings.borrow().ssh_asks {
                1 => asked.is_some_and(|a| app.ssh_allowed.borrow().contains(&a)),
                // Another computer always has to ask.
                2 => p_from_here,
                _ => false,
            };
            Some((yes, app.ssh_turn.get()))
        });
        let Some((already, turn)) = now.await else {
            return false;
        };
        if already {
            return true;
        }
        let text = question(&p);
        let title = t("sshkeyApprovalTitle");
        let r = tokio::task::spawn_blocking(move || system::ask_on_top(&title, &text));
        let yes = r.await.unwrap_or(false);
        if let Some(known) = known.filter(|_| yes) {
            let keep = in_app(move |app| {
                let until_locked = app.settings.borrow().ssh_asks == 1;
                // It may have been locked while it was asking.
                if until_locked && app.ssh_turn.get() == turn {
                    app.ssh_allowed.borrow_mut().insert(known);
                }
                Some(())
            });
            keep.await;
        }
        yes
    }
}

fn question(p: &SshRequest) -> String {
    let program = p.program.clone().unwrap_or_else(|| t("sshSomeone"));
    let purpose = t(if p.is_git { "sshGitSign" } else { "sshUse" });
    format!("{program}\n\n{purpose}\n{}", p.key)
}

impl App {
    /// The next time, every program has to ask again.
    pub fn forget_ssh(&self) {
        self.ssh_allowed.borrow_mut().clear();
        self.ssh_turn.set(self.ssh_turn.get() + 1);
    }

    /// Leaves the SSH agent as the settings say.
    pub fn set_ssh(&self) {
        let yes = self.settings.borrow().ssh;
        if yes == self.agent.borrow().is_some() {
            return;
        }
        if let Some(before) = self.agent.take() {
            return before.abort();
        }
        let channel = if self.in_tests() {
            format!("{}-ssh", bitoxide_core::channel_name(&self.folder))
        } else {
            bitoxide_core::ssh_channel()
        };
        let guard = self.runtime.enter();
        let r = SshAgent::open(&channel);
        drop(guard);
        match r {
            Ok(agent) => {
                let job = self.runtime.spawn(async move {
                    if let Err(e) = agent.serve(Arc::new(SshGuard)).await {
                        eprintln!("the SSH agent has stopped: {e}");
                    }
                });
                *self.agent.borrow_mut() = Some(job.abort_handle());
            }
            Err(_) => {
                self.settings.borrow_mut().ssh = false;
                self.view(|e| e.set_setting_ssh(false));
                self.notify(&t("sshTaken"));
            }
        }
    }

    /// Leaves the auto-type hotkey as the settings say.
    pub fn set_auto_type(&self) {
        let which = self.settings.borrow().auto_type_hotkey;
        if self.in_tests() || self.auto_type_hotkey.replace(which) == which {
            return;
        }
        let letter = usize::try_from(which - 1)
            .ok()
            .and_then(|n| LETTERS.get(n).copied());
        if !system::set_hotkey(letter) {
            self.auto_type_hotkey.set(0);
            self.settings.borrow_mut().auto_type_hotkey = 0;
            self.view(|e| e.set_setting_auto_type(0));
            self.notify(&t("autoTypeTaken"));
        }
    }

    /// The hotkey was pressed with that window in front.
    #[cfg(windows)]
    pub fn auto_type(&self, window: isize, title: String) {
        let Some(s) = self.session() else {
            return self.bring();
        };
        let search = async move {
            // The official app also reserves it for paid accounts.
            if !s.premium().await {
                return None;
            }
            let list = s.items().await.ok()?;
            // shortcut: if several match, the first is typed, like the official app; let the person
            // choose if someone keeps two accounts of the same program.
            list.items.iter().find_map(|e| for_window(&e.view, &title))
        };
        self.job(search, move |_, r| {
            if let Some(text) = r {
                system::type_into(window, &text);
            }
        });
    }
}

/// What is typed if the item belongs to a window with that title.
#[cfg(any(windows, test))]
fn for_window(v: &CipherView, title: &str) -> Option<Zeroizing<String>> {
    // Items that ask for the master password to be seen are not typed without asking for it.
    if v.deleted_date.is_some() || v.reprompt != CipherRepromptType::None {
        return None;
    }
    let l = v.login.as_ref()?;
    let title = title.to_lowercase();
    let matches = l.uris.iter().flatten().any(|u| {
        let part = u
            .uri
            .as_deref()
            .and_then(|u| u.strip_prefix(WINDOW_TITLE_PREFIX));
        part.is_some_and(|p| !p.trim().is_empty() && title.contains(&p.to_lowercase()))
    });
    let (user, password) = (l.username.as_deref()?, l.password.as_deref()?);
    // A line break would press Enter halfway through.
    let clean = |t: &str| !t.is_empty() && !t.contains(char::is_control);
    (matches && clean(user) && clean(password)).then(|| format!("{user}\t{password}").into())
}

#[cfg(test)]
#[test]
fn types_only_in_its_window() {
    let item = |uri: &str, password: &str| -> CipherView {
        serde_json::from_value(serde_json::json!({
            "collectionIds": [], "name": "x", "favorite": false, "reprompt": 0,
            "organizationUseTotp": false, "edit": true, "viewPassword": true, "type": 1,
            "login": {"username": "ann", "password": password, "uris": [{"uri": uri}]},
            "creationDate": "2024-01-01T00:00:00Z", "revisionDate": "2024-01-01T00:00:00Z"
        }))
        .unwrap()
    };
    let view = |v: &CipherView, title: &str| for_window(v, title).map(|t| t.to_string());
    let v = item("apptitle://Steam", "a b");
    assert_eq!(view(&v, "sign in to STEAM").as_deref(), Some("ann\ta b"));
    assert_eq!(view(&v, "Notepad"), None);
    assert_eq!(view(&item("apptitle://", "a"), "Steam"), None);
    assert_eq!(view(&item("https://steam", "a"), "https://steam"), None);
    assert_eq!(view(&item("apptitle://Steam", "a\nb"), "Steam"), None);
    let mut other = v.clone();
    other.reprompt = CipherRepromptType::Password;
    assert_eq!(view(&other, "Steam"), None);
    other = v;
    other.deleted_date = Some(Default::default());
    assert_eq!(view(&other, "Steam"), None);
}
