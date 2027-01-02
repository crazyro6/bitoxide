//! Several accounts at once: switching between them, adding one, and what happens in the ones out
//! of view.

use std::{rc::Rc, sync::Arc, time::Duration};

use bitoxide_core::{CoreError, LockTimeout, Notification, Server, Session, SyncOutcome, UserId};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use tokio::task::AbortHandle;

use crate::{
    AccountRow,
    app::App,
    system::SystemEvent,
    texts::{self, t},
};

/// The same as the official app.
const MAX: usize = 5;

/// An account on this device.
pub struct Account {
    pub user: UserId,
    pub email: String,
    server: Option<Server>,
    /// `None` until it is first unlocked since the program was opened.
    pub session: Option<Arc<Session>>,
    listener: Option<AbortHandle>,
    /// The longest its organizations let it stay unlocked.
    limit: Option<LockTimeout>,
}

impl Drop for Account {
    fn drop(&mut self) {
        self.stop_listening();
    }
}

impl Account {
    fn stop_listening(&mut self) {
        if let Some(e) = self.listener.take() {
            e.abort();
        }
    }
}

impl App {
    /// The saved accounts, when the program opens. It starts on the last one used.
    pub fn add_saved(&self, saved: Vec<bitoxide_core::SavedAccount>) {
        let mut accounts: Vec<_> = saved
            .into_iter()
            .map(|c| Account {
                user: c.user,
                email: c.email,
                server: Some(c.server),
                session: None,
                listener: None,
                limit: None,
            })
            .collect();
        accounts.sort_by(|a, b| a.email.cmp(&b.email));
        let last = self.settings.borrow().last_account.clone();
        let selected = accounts
            .iter()
            .find(|c| c.user.to_string() == last)
            .or(accounts.first())
            .map(|c| c.user);
        *self.accounts.borrow_mut() = accounts;
        self.show_accounts();
        match selected {
            Some(u) => self.activate(u),
            None => self.screen("login"),
        }
    }

    fn active(&self) -> Option<UserId> {
        self.session.borrow().as_ref().map(|s| s.user())
    }

    pub fn show_accounts(&self) {
        let active = self.active();
        let accounts = self.accounts.borrow();
        let views = accounts.iter().map(|c| AccountRow {
            id: c.user.to_string().into(),
            email: (&c.email).into(),
            server: c
                .server
                .as_ref()
                .map(Server::name)
                .unwrap_or_default()
                .into(),
            unlocked: c.session.as_ref().is_some_and(|s| !s.locked()),
            active: Some(c.user) == active,
        });
        let views = ModelRc::new(VecModel::from_iter(views));
        self.view(|e| {
            e.set_accounts(views);
            e.set_room_for_more(accounts.len() < MAX);
        });
    }

    /// Switches to another account. The one left behind stays unlocked until its time comes.
    fn activate(&self, user: UserId) {
        self.clear();
        self.session.take();
        let (session, email, server) = {
            let accounts = self.accounts.borrow();
            let Some(c) = accounts.iter().find(|c| c.user == user) else {
                return self.screen("login");
            };
            (c.session.clone(), c.email.clone(), c.server.clone())
        };
        if let Some(s) = &server {
            self.account_data(&email, s);
        }
        self.settings.borrow_mut().last_account = user.to_string();
        if let Some(s) = session {
            return self.show_account(s);
        }
        let Some(engine) = self.engine.borrow().clone() else {
            return;
        };
        self.screen("loading");
        self.job(
            async move { engine.reopen(user).await },
            move |app, r| match r {
                Ok(s) => {
                    let s = Arc::new(s);
                    app.record_session(&s);
                    app.show_account(s);
                }
                Err(f) => {
                    // Going back from there leads to another account, which may open.
                    let accounts = app.accounts.borrow();
                    let other = accounts.iter().find(|c| c.user != user);
                    app.previous.set(other.map(|c| c.user));
                    drop(accounts);
                    app.show_accounts();
                    app.screen("login");
                    app.problem(&f);
                }
            },
        );
    }

    fn show_account(&self, s: Arc<Session>) {
        if s.locked() {
            *self.session.borrow_mut() = Some(s.clone());
            self.show_accounts();
            self.lock_screen(&s);
        } else {
            self.inside(s);
        }
    }

    /// Keeps the session in the account list, adding the account if it is new.
    pub fn record_session(&self, s: &Arc<Session>) {
        let mut accounts = self.accounts.borrow_mut();
        let user = s.user();
        match accounts.iter_mut().find(|c| c.user == user) {
            Some(c) => c.session = Some(s.clone()),
            None => accounts.push(Account {
                user,
                email: String::new(),
                server: None,
                session: Some(s.clone()),
                listener: None,
                limit: None,
            }),
        }
    }

    pub fn record_data(&self, user: UserId, email: &str, server: &Server) {
        for c in &mut *self.accounts.borrow_mut() {
            if c.user == user {
                c.email = email.into();
                c.server = Some(server.clone());
            }
        }
        let mut accounts = self.accounts.borrow_mut();
        accounts.sort_by(|a, b| a.email.cmp(&b.email));
        drop(accounts);
        self.show_accounts();
    }

    /// If it is already on this device there is no need to ask the server.
    pub fn already_added(&self, email: &str, server: &Server) -> bool {
        self.accounts.borrow().iter().any(|c| {
            c.email.eq_ignore_ascii_case(email.trim()) && c.server.as_ref() == Some(server)
        })
    }

    pub fn account_switch(&self, id: SharedString) {
        let Ok(user) = id.parse::<UserId>() else {
            return;
        };
        if self.active() == Some(user) {
            return;
        }
        self.if_no_changes(move |app| app.activate(user));
    }

    pub fn account_add(&self) {
        if self.accounts.borrow().len() >= MAX {
            return self.notify(&t("accountSwitcherLimitReached"));
        }
        self.if_no_changes(|app| {
            app.previous.set(app.active());
            app.clear();
            app.session.take();
            app.show_accounts();
            app.view(|e| e.set_email("".into()));
            app.screen("login");
        });
    }

    /// Stops adding an account and goes back to the previous one.
    pub fn account_back(&self) {
        let previous = self.previous.take();
        let u = {
            let accounts = self.accounts.borrow();
            let this_one = accounts.iter().find(|c| Some(c.user) == previous);
            this_one.or(accounts.first()).map(|c| c.user)
        };
        if let Some(u) = u {
            self.activate(u);
        }
    }

    /// Stops receiving notifications for an account.
    pub fn stop_listening(&self, user: UserId) {
        for c in &mut *self.accounts.borrow_mut() {
            if c.user == user {
                c.stop_listening();
            }
        }
    }

    pub fn limit_account(&self, user: UserId, limit: Option<LockTimeout>) {
        for c in &mut *self.accounts.borrow_mut() {
            if c.user == user {
                c.limit = limit;
            }
        }
    }

    /// Locks the accounts that have been idle for too long.
    pub fn expire(&self, idle: Duration) {
        let chosen_minutes = self.settings.borrow().minutes();
        self.lock_if(|limit| {
            let minutes = match (chosen_minutes, limit.and_then(|l| l.minutes)) {
                (Some(a), Some(b)) => a.min(b),
                (a, b) => match a.or(b) {
                    Some(m) => m,
                    None => return false,
                },
            };
            idle >= Duration::from_secs(minutes.max(1) * 60)
        });
    }

    /// Locks the accounts that must lock when this happens to the system.
    pub fn on_system_event(&self, moment: SystemEvent) {
        let chosen = self.settings.borrow().moment() == Some(moment);
        self.lock_if(|limit| {
            chosen
                || (moment == SystemEvent::ScreenLocked && limit.is_some_and(|l| l.on_system_event))
        });
    }

    /// Locks the unlocked accounts whose time has come, or logs them out if that is the setting. It
    /// is given what their organizations require.
    fn lock_if(&self, is_due: impl Fn(Option<LockTimeout>) -> bool) {
        let always_log_out = self.settings.borrow().on_lock == 1;
        let (mut to_lock, mut to_log_out) = (Vec::new(), Vec::new());
        for c in &*self.accounts.borrow() {
            if c.session.as_ref().is_none_or(|s| s.locked()) {
                continue;
            }
            if is_due(c.limit) {
                if always_log_out || c.limit.is_some_and(|l| l.log_out) {
                    to_log_out.push(c.user);
                } else {
                    to_lock.push(c.user);
                }
            }
        }
        if !to_lock.is_empty() {
            self.lock_accounts(&to_lock);
        }
        for u in to_log_out {
            if self.active() == Some(u) {
                self.log_out("");
            } else {
                self.log_out_in_background(u, "loggedOutByTimeout");
            }
        }
    }

    pub fn lock_all(&self) {
        let all: Vec<_> = self.accounts.borrow().iter().map(|c| c.user).collect();
        self.lock_accounts(&all);
    }

    fn lock_accounts(&self, users: &[UserId]) {
        self.forget_ssh();
        let active = self.active();
        let mut others = Vec::new();
        for c in &mut *self.accounts.borrow_mut() {
            if Some(c.user) != active
                && users.contains(&c.user)
                && let Some(s) = c.session.as_ref().filter(|s| !s.locked())
            {
                others.push(s.clone());
                c.stop_listening();
            }
        }
        // The visible one first.
        let view = self.session();
        if view.is_some_and(|s| !s.locked() && users.contains(&s.user())) {
            self.lock();
        }
        if !others.is_empty() {
            let work = async move {
                for s in others {
                    s.lock().await;
                }
            };
            self.job(work, |app, ()| app.show_accounts());
        }
    }

    /// Removes the account from the list. Returns its session, if it had one.
    pub fn remove_account(&self, user: UserId) -> Option<Arc<Session>> {
        self.forget_ssh();
        let mut accounts = self.accounts.borrow_mut();
        let position = accounts.iter().position(|c| c.user == user)?;
        accounts.remove(position).session.take()
    }

    /// After logging out it switches to another account, if there is one.
    pub fn go_to_next(&self, reason: &str) {
        let next_one = {
            let accounts = self.accounts.borrow();
            let unlocked = |c: &&Account| c.session.as_ref().is_some_and(|s| !s.locked());
            let c = accounts.iter().find(unlocked).or(accounts.first());
            c.map(|c| c.user)
        };
        self.show_accounts();
        match next_one {
            Some(u) => {
                self.activate(u);
                if !reason.is_empty() {
                    self.notify(reason);
                }
            }
            None => {
                self.screen("login");
                self.view(|e| e.set_problem(reason.into()));
            }
        }
    }

    /// Receives an account's server notifications while it is unlocked, whether it is visible or
    /// not.
    pub fn listen(&self, s: &Arc<Session>) {
        let user = s.user();
        let window = self.window().as_weak();
        let s = s.clone();
        let work = async move {
            let mut listener = s.listen().await;
            while let Some(notice) = listener.next().await {
                // Notifications are handed to the window thread one at a time.
                let r = window.upgrade_in_event_loop(move |_| {
                    App::current(|app| app.when_notified_about(user, notice));
                });
                if r.is_err() {
                    return;
                }
            }
        };
        let job = self.job(work, |_, ()| {});
        for c in &mut *self.accounts.borrow_mut() {
            if c.user == user {
                c.stop_listening();
                c.listener = Some(job.clone());
            }
        }
    }

    pub fn listening(&self, user: UserId) -> bool {
        let accounts = self.accounts.borrow();
        let c = accounts.iter().find(|c| c.user == user);
        c.and_then(|c| c.listener.as_ref())
            .is_some_and(|e| !e.is_finished())
    }

    fn when_notified_about(&self, user: UserId, notice: Notification) {
        let s = {
            let accounts = self.accounts.borrow();
            let c = accounts.iter().find(|c| c.user == user);
            c.and_then(|c| c.session.clone())
        };
        // It was closed or locked while the notification was waiting.
        let Some(s) = s.filter(|s| !s.locked()) else {
            return;
        };
        if self.active() == Some(user) {
            return self.when_notified(notice);
        }
        match notice {
            Notification::LogOut => self.log_out_in_background(user, "errorExpired"),
            Notification::Connected | Notification::Changes => {
                self.job(
                    async move {
                        let r = s.sync(false).await;
                        (r, s.policies().await.lock_timeout)
                    },
                    move |app, (r, limit)| match r {
                        Err(CoreError::SessionExpired) => {
                            app.log_out_in_background(user, "errorExpired");
                        }
                        Ok(SyncOutcome::MustUnlock) => {
                            app.stop_listening(user);
                            app.show_accounts();
                        }
                        Ok(_) => app.limit_account(user, limit),
                        Err(_) => {}
                    },
                );
            }
            // It shows when switching to that account.
            Notification::LoginRequested | Notification::Disconnected => {}
        }
    }

    /// Logs out of an account that is not visible.
    fn log_out_in_background(&self, user: UserId, reason: &str) {
        let email = {
            let accounts = self.accounts.borrow();
            let c = accounts.iter().find(|c| c.user == user);
            c.map(|c| c.email.clone()).unwrap_or_default()
        };
        let Some(s) = self.remove_account(user) else {
            return;
        };
        self.show_accounts();
        self.notify(&format!("{email}: {}", t(reason)));
        self.job(async move { s.log_out().await }, |app: &Rc<App>, r| {
            if let Err(f) = r {
                app.notify(&texts::failure(&f));
            }
        });
    }
}
