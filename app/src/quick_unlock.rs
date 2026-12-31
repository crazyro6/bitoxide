//! Unlocking the account with a PIN or with Windows Hello: the lock screen and its settings.

use std::sync::Arc;

use bitoxide_core::{CoreResult, Hello, MIN_PIN, Session};
use slint::SharedString;

use crate::{app::App, texts::t};

impl App {
    #[cfg(not(test))]
    fn hello(&self) -> Arc<dyn Hello> {
        Arc::new(bitoxide_core::SystemHello(
            self.window_handle().unwrap_or(0),
        ))
    }

    #[cfg(test)]
    fn hello(&self) -> Arc<dyn Hello> {
        self.test_hello.clone()
    }

    /// Shows the lock screen and, as soon as it is known, what the account has set up.
    pub fn lock_screen(&self, s: &Arc<Session>) {
        self.view(|e| {
            e.set_unlock_method("password".into());
            e.set_pin_available(false);
            e.set_hello_available(false);
        });
        self.screen("locked");
        let s = s.clone();
        self.job(async move { s.unlock_methods().await }, |app, f| {
            let pin = f.pin.is_some_and(|p| p.ready);
            let hello = f.hello.is_some_and(|h| h.ready);
            app.view(|e| {
                e.set_pin_available(pin);
                e.set_hello_available(hello);
                if hello {
                    e.set_unlock_method("hello".into());
                } else if pin {
                    e.set_unlock_method("pin".into());
                }
            });
        });
    }

    pub fn unlock_with_pin(&self, pin: SharedString) {
        if pin.is_empty() {
            return self.show_problem("pinRequired");
        }
        self.with_session(
            |s| async move { s.unlock_with_pin(&pin).await },
            |app, ()| app.unlocked(),
        );
    }

    pub fn unlock_with_hello(&self) {
        let hello = self.hello();
        self.with_session(
            |s| async move { s.unlock_with_hello(hello, t("helloText")).await },
            |app, ()| app.unlocked(),
        );
    }

    /// What the open account has set up, for the settings.
    pub fn show_quick_unlock(&self) {
        let allowed = !self.shared.borrow().policies.without_pin;
        self.view(|e| e.set_setting_pin_allowed(allowed));
        let Some(s) = self.session() else { return };
        let hello = self.hello();
        self.job(
            async move { (s.unlock_methods().await, hello.available()) },
            |app, (f, any)| {
                app.view(|e| {
                    e.set_setting_pin(f.pin.is_some());
                    e.set_setting_hello(f.hello.is_some());
                    e.set_setting_hello_on_restart(f.hello.is_none_or(|h| !h.at_start));
                    e.set_has_hello(any || f.hello.is_some());
                });
            },
        );
    }

    /// Changes a quick unlock option from the settings. Whether it works or not, the boxes show
    /// what there is.
    fn change_quick_unlock<F>(&self, work: impl FnOnce(Arc<Session>) -> F)
    where
        F: Future<Output = CoreResult<()>> + Send + 'static,
    {
        let Some(s) = self.session() else { return };
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        self.job(work(s), |app, r| {
            app.view(|e| e.set_busy(false));
            if let Err(f) = r {
                app.problem(&f);
            }
            app.show_quick_unlock();
        });
    }

    pub fn change_pin(&self) {
        if self.view(|e| e.get_setting_pin()) {
            self.view(|e| {
                e.set_problem("".into());
                e.set_dialog("pin".into());
            });
        } else {
            self.change_quick_unlock(|s| async move { s.remove_pin().await });
        }
    }

    pub fn set_pin(&self, pin: SharedString, at_start: bool) {
        if pin.chars().count() < MIN_PIN {
            return self.show_problem("pinTooShort");
        }
        self.with_session(
            move |s| async move { s.set_pin(&pin, at_start).await },
            |app, ()| app.view_settings(),
        );
    }

    pub fn change_hello(&self) {
        let (yes, restart) =
            self.view(|e| (e.get_setting_hello(), e.get_setting_hello_on_restart()));
        let hello = self.hello();
        self.change_quick_unlock(move |s| async move {
            if yes {
                s.set_hello(hello, t("helloText"), !restart).await
            } else {
                s.remove_hello().await
            }
        });
    }

    /// After five wrong PINs.
    pub fn pin_exhausted(&self) {
        self.log_out("tooManyInvalidPinEntryAttemptsLoggingOut");
    }

    pub fn unlocked(&self) {
        if let Some(s) = self.session() {
            self.inside(s);
        }
    }
}
