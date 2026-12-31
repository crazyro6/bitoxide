//! What comes from the browser: the official extension, which asks for an account's key, and the
//! `bitwarden://` links. And the button that brings them here instead of to the official app.

use std::sync::Arc;

use bitoxide_core::{Desktop, Hello, Session, TwoStepMethod, UserId, duo_code};

use crate::{app::App, replacement::Replacement, texts::t};

pub struct Bridge {
    #[cfg(test)]
    pub hello: Arc<bitoxide_core::TestHello>,
}

/// Does something on the interface thread and waits for the answer.
pub async fn in_app<T: Send + 'static>(
    f: impl FnOnce(&std::rc::Rc<App>) -> Option<T> + Send + 'static,
) -> Option<T> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = move || App::current(|app| drop(tx.send(f(app))));
    slint::invoke_from_event_loop(task).ok()?;
    rx.await.ok()?
}

#[async_trait::async_trait]
impl Desktop for Bridge {
    async fn account(&self, user: UserId) -> Option<(Arc<Session>, String)> {
        // shortcut: an account not looked at since the program opened counts as missing; unlock it
        // here if someone uses the extension with several.
        in_app(move |app| {
            let accounts = app.accounts.borrow();
            let c = accounts.iter().find(|c| c.user == user)?;
            Some((
                c.session.clone()?,
                format!("{} {}", t("browserAsks"), c.email),
            ))
        })
        .await
    }

    /// The question shows in front of whatever the person has, which is the browser.
    fn hello(&self) -> Arc<dyn Hello> {
        #[cfg(test)]
        return self.hello.clone();
        #[cfg(not(test))]
        Arc::new(bitoxide_core::SystemHello(crate::system::active_window()))
    }

    fn question(&self) -> String {
        t("browserConfirm")
    }

    fn link(&self, link: String) {
        let _ = slint::invoke_from_event_loop(move || {
            App::current(|app| {
                #[cfg(unix)]
                if link == crate::system::SHOW {
                    return app.bring();
                }
                app.link_arrived(&link);
            });
        });
    }
}

impl App {
    /// Always listening: without Windows Hello set up for an account there is nothing to hand out,
    /// and with it the person decides every time.
    pub fn listen_to_browser(&self) {
        let channel = bitoxide_core::channel_name(&self.folder);
        let bridge = Arc::new(Bridge {
            #[cfg(test)]
            hello: self.test_hello.clone(),
        });
        self.runtime.spawn(async move {
            if let Err(e) = bitoxide_core::serve_browsers(&channel, bridge).await {
                eprintln!("cannot talk to the browser: {e}");
            }
        });
    }

    fn replacement(&self) -> std::io::Result<Replacement> {
        #[cfg(test)]
        return Err(std::io::ErrorKind::Unsupported.into());
        #[cfg(not(test))]
        Replacement::new(&self.folder)
    }

    pub fn show_replacement(&self) {
        let (is_set, can_undo) = self
            .replacement()
            .map_or((false, false), |r| (r.is_set(), r.can_undo()));
        self.view(|e| {
            e.set_replacement_active(is_set);
            e.set_replacement_undo(can_undo);
        });
    }

    pub fn replace_official(&self) {
        self.ask_user(
            "replaceOfficial",
            "replaceOfficialHelp",
            "replaceOfficial",
            false,
            |app| app.change_replacement(Replacement::put, "replacementDone"),
        );
    }

    pub fn undo_replacement(&self) {
        self.change_replacement(Replacement::undo, "replacementUndone");
    }

    fn change_replacement(&self, what: fn(&Replacement) -> std::io::Result<()>, done: &str) {
        match self.replacement().and_then(|r| what(&r)) {
            Ok(()) => self.notify(&t(done)),
            Err(e) => self.notify(&format!("{} {e}", t("errorSettings"))),
        }
        self.show_replacement();
    }

    /// Carries on at Duo's page, and comes back through a link.
    pub fn use_duo(&self, remember: bool) {
        let Some(p) = self.pending.borrow().clone() else {
            return;
        };
        // Without the links, the answer would go to the official app.
        if !self.in_tests() && !self.replacement().is_ok_and(|r| r.is_set()) {
            return self.ask_user(
                "replaceOfficial",
                "duoLinks",
                "replaceOfficial",
                false,
                move |app| {
                    app.change_replacement(Replacement::put, "replacementDone");
                    if app.replacement().is_ok_and(|r| r.is_set()) {
                        app.use_duo(remember);
                    }
                },
            );
        }
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        let position = self.method();
        let work = async move {
            let mut p = p.lock().await;
            let method = p.methods().get(position).copied();
            p.ask_duo(method.unwrap_or(TwoStepMethod::Duo)).await
        };
        self.job(work, move |app, r| {
            app.view(|e| e.set_busy(false));
            match r {
                Ok(page) => {
                    app.duo.set(Some(remember));
                    app.browser(&page);
                }
                Err(f) => app.problem(&f),
            }
        });
    }

    /// Any page can open one: only the expected one is honoured.
    pub fn link_arrived(&self, link: &str) {
        if self.view(|e| e.get_screen()) != "code" {
            return;
        }
        if let Some(code) = duo_code(link)
            && let Some(remember) = self.duo.take()
        {
            self.reply_to(code.into(), remember);
        }
    }
}
