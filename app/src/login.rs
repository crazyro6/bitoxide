//! Log in, two-step login, approval from another device, locking and server notifications.

use std::{rc::Rc, sync::Arc, time::Duration};

use bitoxide_core::{
    CoreError, Engine, Notification, Server, Session, Step, SyncOutcome, TwoStepMethod,
};
use slint::{ModelRc, SharedString, VecModel};
use tokio::sync::Mutex;

use crate::{app::App, system, texts, texts::t};

impl App {
    pub fn open_data(&self) {
        let engine = match Engine::open(&self.folder) {
            Ok(n) => n,
            Err(f) => {
                self.screen("error");
                return self.problem(&f);
            }
        };
        let accounts = engine.accounts();
        *self.engine.borrow_mut() = Some(engine);
        self.listen_to_browser();
        self.set_ssh();
        self.set_auto_type();
        self.find_version(false);
        let (readable, unreadable): (Vec<_>, Vec<_>) = match accounts {
            Ok(c) => c.into_iter().partition(Result::is_ok),
            Err(f) => {
                self.screen("error");
                return self.problem(&f);
            }
        };
        let readable: Vec<_> = readable.into_iter().flatten().collect();
        let none_left = readable.is_empty();
        self.add_saved(readable);
        if !unreadable.is_empty() {
            let text = t("accountUnreadable");
            if none_left {
                self.view(|e| e.set_problem(text.into()));
            } else {
                self.notify(&text);
            }
        }
    }

    pub fn screen(&self, which: &str) {
        self.view(|e| {
            e.set_busy(false);
            e.set_problem("".into());
            e.set_screen(which.into());
        });
    }

    pub fn account_data(&self, email: &str, server: &Server) {
        self.view(|e| {
            e.set_email(email.into());
            e.set_server(server.name().into());
            e.set_username_email(email.into());
        });
        *self.server.borrow_mut() = Some(server.clone());
    }

    fn chosen_server(&self) -> Option<Server> {
        let (choice, address) = self.view(|e| (e.get_server_choice(), e.get_address()));
        let server = match choice {
            0 => Ok(Server::bitwarden_com()),
            1 => Ok(Server::bitwarden_eu()),
            _ => Server::own(&address),
        };
        {
            let mut a = self.settings.borrow_mut();
            a.server_choice = choice;
            a.address = address.into();
        }
        match server {
            Ok(s) => Some(s),
            Err(_) => {
                self.view(|e| e.set_problem(t("badAddress").into()));
                None
            }
        }
    }

    fn start_login(&self) -> Option<(Engine, Server)> {
        let server = self.chosen_server()?;
        let engine = self.engine.borrow().clone()?;
        self.view(|e| {
            e.set_problem("".into());
            e.set_busy(true);
        });
        *self.server.borrow_mut() = Some(server.clone());
        Some((engine, server))
    }

    pub fn show_problem(&self, key: &str) {
        self.view(|e| e.set_problem(t(key).into()));
    }

    fn fail_not_busy(&self, key: &str) {
        self.view(|e| e.set_busy(false));
        self.show_problem(key);
    }

    pub fn log_in(&self, who: SharedString, secret: SharedString, password: SharedString) {
        let with_api = self.view(|e| e.get_log_in_with()) == 1;
        if who.trim().is_empty() || (with_api && secret.trim().is_empty()) {
            return self.show_problem(if with_api {
                "missingApiKey"
            } else {
                "emailRequired"
            });
        }
        if password.is_empty() {
            return self.show_problem("masterPasswordRequired");
        }
        let Some((engine, server)) = self.start_login() else {
            return;
        };
        if with_api {
            let work = async move {
                let s = engine.log_in_with_api_key(&server, &who, &secret, &password);
                Ok(Step::LoggedIn(Box::new(s.await?)))
            };
            self.job(work, App::after_step);
        } else {
            self.view(|e| e.set_email(who.trim().into()));
            if self.already_added(&who, &server) {
                return self.fail_not_busy("accountAlreadyAdded");
            }
            let work = async move { engine.log_in(&server, who.trim(), &password).await };
            self.job(work, App::after_step);
        }
    }

    fn after_step(app: &Rc<App>, r: Result<Step, CoreError>) {
        app.view(|e| e.set_busy(false));
        match r {
            Ok(Step::LoggedIn(s)) => app.inside(Arc::new(*s)),
            Ok(Step::CodeNeeded(p)) => {
                app.screen("code");
                app.show_methods(p.methods());
                *app.pending.borrow_mut() = Some(Arc::new(Mutex::new(*p)));
                app.change_method();
            }
            Ok(Step::PasswordNeeded(p)) => {
                app.screen("password");
                *app.to_open.borrow_mut() = Some(Arc::new(*p));
            }
            // With the API key, whose it is stays unknown until the end.
            Err(CoreError::InUse) => app.show_problem("accountAlreadyAdded"),
            Err(f) => {
                app.problem(&f);
                app.suggest_server(&f);
            }
        }
    }

    /// bitwarden.com and bitwarden.eu do not share accounts, and the answer does not say so.
    pub fn suggest_server(&self, f: &CoreError) {
        let official = self.view(|e| e.get_server_choice()) < 2;
        let with_password = self.view(|e| e.get_log_in_with()) == 0;
        // The text for hidden settings already mentions the server.
        let rejected = matches!(f, CoreError::WrongPassword | CoreError::Rejected(_));
        if official && with_password && rejected && self.view(|e| e.get_screen()) == "login" {
            let text = format!("{}\n{}", texts::failure(f), t("checkServer"));
            self.view(|e| e.set_problem(text.into()));
        }
    }

    fn show_methods(&self, methods: &[TwoStepMethod]) {
        let names = methods.iter().map(|m| {
            SharedString::from(t(match m {
                TwoStepMethod::App => "enterTheCodeFromYourAuthenticatorApp",
                TwoStepMethod::Email => "methodEmail",
                TwoStepMethod::YubiKey => "methodYubiKey",
                TwoStepMethod::SecurityKey => "securityKeyWebAuthn",
                TwoStepMethod::Duo => "methodDuo",
                TwoStepMethod::DuoOrganization => "methodDuoOrganization",
                TwoStepMethod::Recovery => "recoveryCodeTitle",
                TwoStepMethod::NewDevice => "methodNewDevice",
            }))
        });
        let names = ModelRc::new(VecModel::from(names.collect::<Vec<_>>()));
        self.view(|e| {
            e.set_methods(names);
            e.set_method(0);
        });
    }

    pub fn method(&self) -> usize {
        usize::try_from(self.view(|e| e.get_method())).unwrap_or(0)
    }

    /// When email is chosen as the method, or a new code is requested, the server sends it.
    pub fn change_method(&self) {
        let Some(p) = self.pending.borrow().clone() else {
            return;
        };
        let position = self.method();
        let work = async move {
            let p = p.lock().await;
            let method = p.methods().get(position).copied();
            let r = match method {
                Some(TwoStepMethod::Email) => p.send_email().await,
                _ => Ok(()),
            };
            (method, r)
        };
        self.job(work, |app, (method, r)| {
            let email = method == Some(TwoStepMethod::Email);
            app.view(|e| {
                e.set_method_email(email);
                e.set_method_security_key(method == Some(TwoStepMethod::SecurityKey));
                let duo = [TwoStepMethod::Duo, TwoStepMethod::DuoOrganization]
                    .map(Some)
                    .contains(&method);
                e.set_method_duo(duo);
                e.set_method_recovery(method == Some(TwoStepMethod::Recovery));
            });
            match r {
                Ok(()) if email => app.notify(&t("emailSent")),
                Ok(()) => {}
                Err(f) => app.problem(&f),
            }
        });
    }

    pub fn reply_to(&self, code: SharedString, remember: bool) {
        let Some(p) = self.pending.borrow().clone() else {
            return;
        };
        if code.trim().is_empty() {
            return self.show_problem("verificationCodeRequired");
        }
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        let position = self.method();
        let work = async move {
            let mut p = p.lock().await;
            let Some(method) = p.methods().get(position).copied() else {
                return Err(CoreError::NotFound);
            };
            let r = p.reply_to(method, &code, remember).await?;
            Ok((r, p.methods().to_vec()))
        };
        self.job(work, App::after_code);
    }

    fn after_code(app: &Rc<App>, r: Result<(Option<Step>, Vec<TwoStepMethod>), CoreError>) {
        app.view(|e| e.set_busy(false));
        match r {
            Ok((Some(step), _)) => App::after_step(app, Ok(step)),
            // One more is missing: it happens when there is both two-step login and a new device.
            Ok((None, methods)) => {
                app.show_methods(&methods);
                app.view(|e| e.set_problem(t("missingAnotherCode").into()));
                app.change_method();
            }
            Err(f) => app.problem(&f),
        }
    }

    /// The window for touching the key belongs to the system: here we only wait.
    pub fn use_security_key(&self, remember: bool) {
        let Some(p) = self.pending.borrow().clone() else {
            return;
        };
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        let in_tests = self.in_tests();
        let window = system::active_window();
        let work = async move {
            let mut p = p.lock().await;
            let request = p.ask_security_key().await?;
            let for_signing = request.clone();
            let sign = move || system::sign_with_key(window, &for_signing);
            let signature = if in_tests {
                None
            } else {
                // It waits for the person: it cannot hold one of the worker threads.
                tokio::task::spawn_blocking(sign).await.ok().flatten()
            };
            let Some(signature) = signature else {
                return Ok(None);
            };
            let r = p.reply_with_key(&request, &signature, remember).await?;
            Ok(Some((r, p.methods().to_vec())))
        };
        self.job(work, |app, r| match r {
            Ok(Some(r)) => App::after_code(app, Ok(r)),
            Ok(None) => app.fail_not_busy("webauthnCancelOrTimeout"),
            Err(f) => App::after_code(app, Err(f)),
        });
    }

    /// Logging in with the company account: it carries on in the browser and the answer comes back
    /// by itself.
    pub fn use_sso(&self, email: SharedString) {
        if email.trim().is_empty() {
            return self.show_problem("emailRequired");
        }
        let Some((engine, server)) = self.start_login() else {
            return;
        };
        self.view(|e| e.set_email(email.trim().into()));
        if self.already_added(&email, &server) {
            return self.fail_not_busy("accountAlreadyAdded");
        }
        let work = async move { engine.log_in_with_sso(&server, &email).await };
        self.job(work, |app, r| {
            let item = match r {
                Ok(e) => e,
                Err(f) => {
                    app.view(|e| e.set_busy(false));
                    return app.problem(&f);
                }
            };
            app.screen("browser");
            app.view(|e| e.set_browser_url(item.address.clone().into()));
            app.browser(&item.address);
            let wait = app.job(item.wait_for(), App::after_step);
            *app.wait.borrow_mut() = Some(wait);
        });
    }

    pub fn open_with_password(&self, password: SharedString) {
        let Some(p) = self.to_open.borrow().clone() else {
            return;
        };
        if password.is_empty() {
            return self.show_problem("masterPasswordRequired");
        }
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        self.job(async move { p.open(&password).await }, |app, r| {
            App::after_step(app, r.map(|s| Step::LoggedIn(Box::new(s))));
        });
    }

    pub fn ask_permission(&self, email: SharedString) {
        if email.trim().is_empty() {
            return self.show_problem("emailRequired");
        }
        let Some((engine, server)) = self.start_login() else {
            return;
        };
        self.view(|e| e.set_email(email.trim().into()));
        if self.already_added(&email, &server) {
            return self.fail_not_busy("accountAlreadyAdded");
        }
        let work = async move { engine.ask_other_device(&server, email.trim()).await };
        self.job(work, |app, r| {
            let request = match r {
                Ok(p) => p,
                Err(f) => {
                    app.view(|e| e.set_busy(false));
                    return app.problem(&f);
                }
            };
            app.screen("approval");
            app.view(|e| e.set_fingerprint(request.fingerprint.clone().into()));
            let wait = async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    match request.check().await {
                        Ok(None) | Err(CoreError::Offline) => {}
                        Ok(Some(step)) => return Ok(step),
                        Err(f) => return Err(f),
                    }
                }
            };
            *app.wait.borrow_mut() = Some(app.job(wait, App::after_step));
        });
    }

    /// Stops trying to log in.
    pub fn go_back(&self) {
        self.clear();
        self.screen("login");
    }

    pub fn unlock(&self, password: SharedString) {
        if password.is_empty() {
            return self.show_problem("masterPasswordRequired");
        }
        self.with_session(
            |s| async move { s.unlock(&password).await },
            |app, ()| app.unlocked(),
        );
    }

    /// The vault is open: it shows what is on this device and looks for changes.
    pub fn inside(&self, s: Arc<Session>) {
        self.pending.take();
        self.to_open.take();
        self.wait.take();
        self.activity.set(system::clock());
        let user = s.user();
        *self.session.borrow_mut() = Some(s.clone());
        self.record_session(&s);
        self.show_accounts();
        self.settings.borrow_mut().last_account = user.to_string();
        // When going back to an account that was still unlocked, it is already being listened to.
        if !self.listening(user) {
            self.listen(&s);
        }
        let data = async move { (s.email().await, s.server().await) };
        self.job(data, move |app, (email, server)| {
            app.account_data(&email, &server);
            app.record_data(user, &email, &server);
        });
        self.save_settings();
        self.screen("vault");
        self.reload();
        self.sync(false);
        self.check_login_requests();
    }

    pub fn when_notified(&self, notice: Notification) {
        match notice {
            Notification::Connected | Notification::Changes => self.sync(false),
            Notification::Disconnected => self.view(|e| e.set_offline(true)),
            Notification::LogOut => self.session_expired(),
            Notification::LoginRequested => self.check_login_requests(),
        }
    }

    pub fn sync_by_hand(&self) {
        self.sync(true);
    }

    pub fn sync(&self, by_hand: bool) {
        let Some(s) = self.session() else { return };
        self.job(
            async move { s.sync(by_hand).await },
            move |app, r| match r {
                Ok(SyncOutcome::MustUnlock) => {
                    app.lock();
                    app.view(|e| e.set_problem(t("passwordChanged").into()));
                }
                Ok(r) => {
                    app.view(|e| e.set_offline(false));
                    if r == SyncOutcome::Updated {
                        app.reload();
                    }
                    app.set_time();
                    if by_hand {
                        app.notify(&t("syncingComplete"));
                    }
                }
                Err(CoreError::Offline) => {
                    app.view(|e| e.set_offline(true));
                    if by_hand {
                        app.notify(&t("errorConnection"));
                    }
                }
                Err(CoreError::SessionExpired) => app.session_expired(),
                Err(CoreError::Locked) => {}
                Err(f) => app.notify(&format!("{}: {}", t("syncingFailed"), texts::failure(&f))),
            },
        );
    }

    pub fn set_time(&self) {
        let Some(s) = self.session() else { return };
        self.job(async move { s.synced().await }, |app, f| {
            let time = f.map(|f| {
                let f = f.with_timezone(&chrono::Local).format("%d/%m/%Y %H:%M");
                format!("{} {f}", t("lastSyncAt"))
            });
            app.view(|e| e.set_synced(time.unwrap_or_default().into()));
        });
    }

    /// First it disappears from the screen and then the keys are erased.
    pub fn lock(&self) {
        let Some(s) = self.session() else { return };
        self.clear();
        self.stop_listening(s.user());
        self.lock_screen(&s);
        self.job(async move { s.lock().await }, |app, ()| {
            app.show_accounts();
        });
    }

    pub fn ask_log_out(&self) {
        self.ask_user("logOut", "logOutConfirmation", "logOut", true, |app| {
            app.log_out("");
        });
    }

    pub fn session_expired(&self) {
        self.log_out("errorExpired");
    }

    pub fn log_out(&self, reason: &'static str) {
        let Some(s) = self.session.take() else { return };
        self.clear();
        self.remove_account(s.user());
        self.screen("loading");
        let work = async move { s.log_out().await };
        self.job(work, move |app, r| {
            let text = match r {
                Err(f) => texts::failure(&f),
                Ok(()) if reason.is_empty() => String::new(),
                Ok(()) => t(reason),
            };
            app.go_to_next(&text);
        });
    }
}
