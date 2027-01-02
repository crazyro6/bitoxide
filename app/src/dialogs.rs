//! Dialogs, generator, settings, login requests from other devices, and window.

use std::rc::Rc;

use bitoxide_core::{
    Alias, AliasService, PassphraseGeneratorRequest, PasswordGeneratorRequest, UsernameRecipe,
};
use slint::{
    ComponentHandle, Model, ModelRc, SharedString, VecModel,
    platform::{Key, WindowEvent},
};

use crate::{Generated, app::App, settings::Generator, system, texts::t};

/// In the order of the dialog's list.
const SERVICES: [AliasService; 6] = [
    AliasService::AddyIo,
    AliasService::DuckDuckGo,
    AliasService::Fastmail,
    AliasService::Firefox,
    AliasService::ForwardEmail,
    AliasService::SimpleLogin,
];

fn short(n: i32, minimum: u8, max: u8) -> u8 {
    u8::try_from(n.clamp(minimum.into(), max.into())).unwrap_or(minimum)
}

impl App {
    /// Clears everything about the open account from the screen and from here.
    pub fn clear(&self) {
        self.epoch.set(self.epoch.get() + 1);
        self.forget_ssh();
        if let Some(job) = self.wait.take() {
            job.abort();
        }
        self.pending.take();
        self.to_open.take();
        // Their names would reveal which sites the account has.
        self.icons.borrow_mut().clear();
        self.question.take();
        self.after_password.take();
        self.login_request.take();
        self.importing.take();
        self.key_to_open.take();
        self.last_generated.take();
        self.generator_for.take();
        self.list.borrow_mut().clear();
        self.marked.borrow_mut().clear();
        self.to_move.borrow_mut().clear();
        self.folders.borrow_mut().clear();
        self.sends.borrow_mut().clear();
        self.shared.take();
        self.drop_panel();
        self.view(|e| {
            e.set_dialog("".into());
            e.set_busy(false);
            e.set_notice("".into());
            e.set_rows(ModelRc::default());
            e.set_total(0);
            e.set_marked_count(0);
            e.set_menu(crate::ItemMenu::default());
            e.set_move_folders(ModelRc::default());
            e.set_folder_list(ModelRc::default());
            e.set_search_text("".into());
            e.set_section("all".into());
            e.set_item_type(0);
            e.set_folder(0);
            e.set_owner(0);
            e.set_share_collections(ModelRc::default());
            e.set_share_organizations(ModelRc::default());
            e.set_share_locked("".into());
            e.set_whose("".into());
            e.set_favorites_only(false);
            e.set_generated("".into());
            e.set_outcome(ModelRc::default());
            e.set_import_summary(ModelRc::default());
            e.set_import_skipped(ModelRc::default());
            e.set_generated_list(ModelRc::default());
            e.set_fingerprint("".into());
            e.set_browser_url("".into());
            e.set_folder_text("".into());
            e.set_generator_for("".into());
            e.set_synced("".into());
            e.set_unknown_items(0);
            e.set_premium(false);
            e.set_alias_key("".into());
            e.set_alias_domain("".into());
            e.set_alias_address("".into());
            e.set_sends(ModelRc::default());
            e.set_unknown_sends(0);
            e.set_sends_text("".into());
            e.set_offline(false);
        });
        self.put_options();
    }

    fn close_dialog(&self) {
        self.view(|e| {
            e.set_dialog("".into());
            // The conflict one stays: it explains why saving is not possible.
            if !e.get_conflict() {
                e.set_problem("".into());
            }
        });
        if self.login_request.borrow().is_some() {
            self.view(|e| e.set_dialog("login-request".into()));
        }
    }

    pub fn confirm(&self) {
        let question = self.question.take();
        self.close_dialog();
        if let Some(yes) = question {
            yes(&self.me());
        }
    }

    pub fn cancel(&self) {
        let dialog = self.view(|e| e.get_dialog());
        match &*dialog {
            // Already running: it cannot stop halfway.
            "working" if self.view(|e| e.get_busy()) => return,
            "import" => {
                self.importing.take();
                self.view(|e| e.set_busy(false));
            }
            "generator" => {
                // The last one seen stays in the history, in case it was copied by hand.
                self.remember_generated();
                self.generator_for.take();
                self.view(|e| {
                    e.set_generated("".into());
                    e.set_generator_for("".into());
                });
            }
            "generator-history" | "password-history" => {
                self.view(|e| e.set_generated_list(ModelRc::default()));
                if !self.view(|e| e.get_generated()).is_empty() {
                    return self.view(|e| e.set_dialog("generator".into()));
                }
            }
            "login-request" => {
                self.login_request.take();
            }
            "settings" => self.save_settings(),
            "key-password" => {
                self.key_to_open.take();
            }
            "pin" => return self.view_settings(),
            "password" => {
                // The password was not given: the item does not open.
                self.after_password.take();
                if self.open_item.borrow().is_none() {
                    self.view(|e| e.set_selected("".into()));
                }
            }
            _ => {}
        }
        self.question.take();
        self.close_dialog();
    }

    pub fn give_password(&self, password: SharedString) {
        if password.is_empty() {
            return self.view(|e| e.set_problem(t("masterPasswordRequired").into()));
        }
        self.with_session(
            |s| async move { s.check_password(&password).await },
            |app, ()| {
                // It may have been cancelled while it was being checked.
                if let Some(then_do) = app.after_password.take() {
                    app.close_dialog();
                    then_do(app);
                }
            },
        );
    }

    // -----------------------------------------------------------------------------------------
    // Generator

    pub fn show_generator(&self) {
        let g = self.settings.borrow().generator.clone();
        self.view(|e| {
            e.set_generate_what(g.what);
            e.set_length(g.length);
            e.set_uppercase(g.uppercase);
            e.set_lowercase(g.lowercase);
            e.set_digits(g.digits);
            e.set_symbols(g.symbols);
            e.set_min_digits(g.min_digits);
            e.set_min_symbols(g.min_symbols);
            e.set_avoid_ambiguous(g.avoid_ambiguous);
            e.set_words(g.words);
            e.set_separator(g.separator.into());
            e.set_passphrase_capitalize(g.passphrase_capitalize);
            e.set_passphrase_number(g.passphrase_number);
            e.set_username_type(g.username_type);
            e.set_username_capitalize(g.username_capitalize);
            e.set_username_number(g.username_number);
        });
    }

    pub fn read_generator(&self) {
        let g = self.view(|e| Generator {
            what: e.get_generate_what(),
            length: e.get_length(),
            uppercase: e.get_uppercase(),
            lowercase: e.get_lowercase(),
            digits: e.get_digits(),
            symbols: e.get_symbols(),
            min_digits: e.get_min_digits(),
            min_symbols: e.get_min_symbols(),
            avoid_ambiguous: e.get_avoid_ambiguous(),
            words: e.get_words(),
            separator: e.get_separator().into(),
            passphrase_capitalize: e.get_passphrase_capitalize(),
            passphrase_number: e.get_passphrase_number(),
            username_type: e.get_username_type(),
            username_capitalize: e.get_username_capitalize(),
            username_number: e.get_username_number(),
        });
        self.settings.borrow_mut().generator = g;
    }

    /// `purpose` is `password`, `user`, or nothing when opened from the menu.
    pub fn open_generator(&self, purpose: SharedString, field: SharedString) {
        *self.generator_for.borrow_mut() = field.into();
        self.view(|e| {
            match &*purpose {
                "user" => e.set_generate_what(2),
                "password" if e.get_generate_what() == 2 => e.set_generate_what(0),
                _ => {}
            }
            e.set_generator_for(purpose);
            e.set_problem("".into());
            e.set_dialog("generator".into());
        });
        self.set_alias();
        self.generate();
    }

    /// The alias service details used last time.
    fn set_alias(&self) {
        let Some(s) = self.session() else { return };
        self.job(async move { s.alias().await }, |app, r| {
            let Ok(a) = r else { return };
            app.view(|e| {
                e.set_alias_service(a.service as i32);
                e.set_alias_key(a.key.as_str().into());
                e.set_alias_domain(a.domain.into());
                e.set_alias_address(a.address.into());
            });
        });
    }

    /// Asks the alias service for a new address.
    pub fn alias_create(&self) {
        let service = self.view(|e| e.get_alias_service());
        let Some(service) = usize::try_from(service)
            .ok()
            .and_then(|n| SERVICES.get(n).copied())
        else {
            return;
        };
        let (key, domain, address) = self.view(|e| {
            (
                e.get_alias_key(),
                e.get_alias_domain(),
                e.get_alias_address(),
            )
        });
        let default_address = match service {
            AliasService::AddyIo => "https://app.addy.io",
            AliasService::SimpleLogin => "https://app.simplelogin.io",
            _ => "",
        };
        let address = match address.trim() {
            "" => default_address,
            d => d,
        };
        let with_domain = matches!(service, AliasService::AddyIo | AliasService::ForwardEmail);
        let missing = if key.trim().is_empty() {
            Some("aliasMissingKey")
        } else if with_domain && domain.trim().is_empty() {
            Some("aliasMissingDomain")
        } else if !default_address.is_empty() && !address.starts_with("https://") {
            // The key would travel unencrypted.
            Some("aliasBadAddress")
        } else {
            None
        };
        if let Some(missing) = missing {
            return self.view(|e| e.set_problem(t(missing).into()));
        }
        let a = Alias {
            service,
            key: key.trim().to_owned().into(),
            domain: domain.trim().into(),
            address: address.into(),
        };
        self.with_session(
            |s| async move {
                let new = s
                    .generate_username(UsernameRecipe::Alias(a.clone()))
                    .await?;
                s.remember_alias(&a).await?;
                Ok(new)
            },
            |app, new| app.view(|e| e.set_generated(new.into())),
        );
    }

    pub fn generate(&self) {
        let Some(s) = self.session() else { return };
        self.view(|e| {
            if !(e.get_uppercase() || e.get_lowercase() || e.get_digits() || e.get_symbols()) {
                e.set_lowercase(true);
            }
        });
        self.apply_generator_policy();
        self.read_generator();
        let g = self.settings.borrow().generator.clone();
        let (email, domain) = self.view(|e| (e.get_username_email(), e.get_username_domain()));
        let generation = self.generation.get() + 1;
        self.generation.set(generation);
        let work = async move {
            match g.what {
                0 => {
                    let minimum = |yes: bool, n: i32| yes.then(|| short(n, 0, 9));
                    let (digits, symbols) = (
                        minimum(g.digits, g.min_digits),
                        minimum(g.symbols, g.min_symbols),
                    );
                    // Never shorter than the sum of what is required of it.
                    let sum = u8::from(g.uppercase)
                        + u8::from(g.lowercase)
                        + digits.unwrap_or(0).max(u8::from(g.digits))
                        + symbols.unwrap_or(0).max(u8::from(g.symbols));
                    s.generate_password(PasswordGeneratorRequest {
                        lowercase: g.lowercase,
                        uppercase: g.uppercase,
                        numbers: g.digits,
                        special: g.symbols,
                        length: short(g.length, 5, 128).max(sum),
                        avoid_ambiguous: g.avoid_ambiguous,
                        min_lowercase: None,
                        min_uppercase: None,
                        min_number: digits,
                        min_special: symbols,
                        custom_required_chars: None,
                        custom_allowed_chars: None,
                        max_consecutive: None,
                    })
                }
                1 => s.generate_passphrase(PassphraseGeneratorRequest {
                    num_words: short(g.words, 3, 20),
                    word_separator: g.separator,
                    capitalize: g.passphrase_capitalize,
                    include_number: g.passphrase_number,
                }),
                _ => {
                    let recipe = match g.username_type {
                        1 if email.contains('@') => UsernameRecipe::PlusAddress {
                            email: email.trim().into(),
                        },
                        2 if !domain.trim().is_empty() => UsernameRecipe::Domain {
                            domain: domain.trim().trim_start_matches('@').into(),
                        },
                        0 => UsernameRecipe::Word {
                            capitalized: g.username_capitalize,
                            number: g.username_number,
                        },
                        // The alias is created for real: only when its button is pressed. With the
                        // email or the domain missing there is nothing to show yet.
                        _ => return Ok(String::new()),
                    };
                    s.generate_username(recipe).await
                }
            }
        };
        self.job(work, move |app, r| {
            if app.generation.get() != generation || app.view(|e| e.get_dialog()) != "generator" {
                return;
            }
            match r {
                Ok(v) => app.view(|e| {
                    e.set_problem("".into());
                    e.set_generated(v.into());
                }),
                Err(f) => {
                    app.view(|e| e.set_generated("".into()));
                    app.problem(&f);
                }
            }
        });
    }

    fn remember_generated(&self) {
        let generated = self.view(|e| e.get_generated());
        let (Some(s), false) = (self.session(), generated.is_empty()) else {
            return;
        };
        if self.last_generated.borrow().as_ref() == Some(&generated) {
            return;
        }
        *self.last_generated.borrow_mut() = Some(generated.clone());
        self.job(
            async move { s.remember_generated_password(&generated).await },
            |app, r| {
                if let Err(f) = r {
                    app.notify(&crate::texts::failure(&f));
                }
            },
        );
    }

    pub fn copy_generated(&self) {
        let generated = self.view(|e| e.get_generated());
        if !generated.is_empty() {
            self.copy(&generated);
            self.remember_generated();
        }
    }

    pub fn use_generated(&self) {
        let key = self.generator_for.take();
        let generated = self.view(|e| e.get_generated());
        if key == "send.password" {
            self.view(|e| e.set_send_password(generated.clone()));
        }
        let sections = self.view(|e| e.get_form());
        for s in sections.iter() {
            for (i, mut c) in s.fields.iter().enumerate() {
                if c.key == key.as_str() {
                    c.value = generated.clone();
                    s.fields.set_row_data(i, c);
                }
            }
        }
        self.cancel();
    }

    fn show_generated(&self, list: &[bitoxide_core::vault::PasswordHistoryView], dialog: &str) {
        let rows = list.iter().map(|p| Generated {
            value: (&p.password).into(),
            date: p
                .last_used_date
                .with_timezone(&chrono::Local)
                .format("%d/%m/%Y %H:%M")
                .to_string()
                .into(),
        });
        let rows = ModelRc::new(VecModel::from_iter(rows));
        self.view(|e| {
            e.set_generated_list(rows);
            e.set_dialog(dialog.into());
        });
    }

    pub fn view_generated(&self) {
        self.remember_generated();
        let Some(s) = self.session() else { return };
        self.job(async move { s.generated().await }, |app, r| match r {
            Ok(g) => app.show_generated(&g, "generator-history"),
            Err(f) => app.problem(&f),
        });
    }

    pub fn view_old(&self) {
        let old = self
            .open_item
            .borrow()
            .as_ref()
            .and_then(|a| a.item.view.password_history.clone());
        self.show_generated(&old.unwrap_or_default(), "password-history");
    }

    pub fn delete_generated(&self) {
        let text = "clearGeneratorHistoryDescription";
        self.ask_user(
            "clearGeneratorHistoryTitle",
            text,
            "clearHistory",
            true,
            |app| {
                app.view(|e| e.set_generated_list(ModelRc::default()));
                app.with_session(
                    |s| async move { s.forget_generated().await },
                    |app, ()| app.notify(&t("historyCleared")),
                );
            },
        );
    }

    pub fn copy_text(&self, text: SharedString) {
        self.copy(&text);
    }

    // -----------------------------------------------------------------------------------------
    // Settings, fingerprint and login requests

    pub fn view_settings(&self) {
        self.view(|e| {
            e.set_problem("".into());
            e.set_dialog("settings".into());
        });
        self.show_quick_unlock();
        self.show_replacement();
    }

    pub fn change_settings(&self) {
        let language = self.settings.borrow().language;
        self.view(|e| {
            let mut a = self.settings.borrow_mut();
            a.language = e.get_setting_language();
            a.theme = e.get_setting_theme();
            a.lock_timeout = e.get_setting_lock();
            a.minutes = u32::try_from(e.get_setting_minutes()).unwrap_or(1);
            a.on_lock = e.get_setting_on_lock();
            a.clipboard = e.get_setting_clipboard();
            a.minimize_on_copy = e.get_setting_minimize();
            a.icons = e.get_setting_icons();
            a.run_in_background = e.get_setting_run_in_background();
            a.screenshots = e.get_setting_screenshots();
            a.ssh = e.get_setting_ssh();
            if a.ssh_asks != e.get_setting_ssh_asks() {
                a.ssh_asks = e.get_setting_ssh_asks();
                self.forget_ssh();
            }
            a.auto_type_hotkey = e.get_setting_auto_type();
            a.updates = e.get_setting_updates();
        });
        if language == self.settings.borrow().language {
            let theme = self.settings.borrow().theme;
            self.window().invoke_set_theme(theme);
        } else {
            self.set_language();
            self.set_time();
            // The lists in this dialog change their text: they must not lose the selection.
            let a = self.settings.borrow().clone();
            self.view(|e| {
                e.set_setting_language(a.language);
                e.set_setting_theme(a.theme);
                e.set_setting_lock(a.lock_timeout);
                e.set_setting_on_lock(a.on_lock);
                e.set_setting_clipboard(a.clipboard);
                e.set_setting_auto_type(a.auto_type_hotkey);
                e.set_setting_ssh_asks(a.ssh_asks);
            });
        }
        self.set_tray();
        self.set_screenshots();
        self.set_ssh();
        self.set_auto_type();
        self.save_settings();
    }

    /// Lives in the system's startup list and not in the settings: it can also be removed from
    /// there.
    pub fn change_startup(&self) {
        let yes = self.view(|e| e.get_setting_startup());
        if self.in_tests() {
            return;
        }
        if let Err(e) = system::start_with_system(yes) {
            self.view(|e| e.set_setting_startup(!yes));
            self.notify(&format!("{} {e}", t("errorSettings")));
        }
    }

    pub fn view_fingerprint(&self) {
        self.with_session(
            |s| async move { s.fingerprint() },
            |app, h| {
                app.view(|e| {
                    e.set_fingerprint(h.into());
                    e.set_dialog("fingerprint".into());
                });
            },
        );
    }

    /// Another device wants to log in to the account.
    pub fn check_login_requests(&self) {
        let Some(s) = self.session() else { return };
        self.job(async move { s.login_requests().await }, |app, r| {
            let Some(s) = r.ok().and_then(|v| v.into_iter().max_by_key(|s| s.created)) else {
                return;
            };
            app.view(|e| {
                e.set_login_request_fingerprint(s.fingerprint.clone().into());
                e.set_login_request_device(s.device_type.clone().unwrap_or_default().into());
                e.set_login_request_ip(s.ip.clone().unwrap_or_default().into());
                let time = s.created.map(|c| {
                    let c = c.with_timezone(&chrono::Local);
                    c.format("%d/%m/%Y %H:%M").to_string()
                });
                e.set_login_request_time(time.unwrap_or_default().into());
                if e.get_dialog() == "" {
                    e.set_problem("".into());
                    e.set_dialog("login-request".into());
                }
            });
            *app.login_request.borrow_mut() = Some(s);
        });
    }

    pub fn reply_with(&self, yes: bool) {
        let Some(request) = self.login_request.borrow().clone() else {
            return;
        };
        self.with_session(
            move |s| async move { s.reply_with(&request, yes).await },
            move |app, ()| {
                app.login_request.take();
                app.close_dialog();
                app.notify(&t(if yes {
                    "loginApproved"
                } else {
                    "accessDeniedByDevice"
                }));
            },
        );
    }

    // -----------------------------------------------------------------------------------------
    // Window

    pub fn full_screen(&self) {
        let v = self.window();
        let now = v.window().is_fullscreen();
        v.window().set_fullscreen(!now);
    }

    pub fn minimize(&self) {
        self.window().window().set_minimized(true);
    }

    /// Leaves it next to the clock, if it stays there.
    pub fn hide(&self) {
        if self.settings.borrow().run_in_background {
            let _ = self.window().hide();
        }
    }

    /// The same as the window's X.
    pub fn close_window(&self) {
        if self.settings.borrow().run_in_background {
            self.hide();
        } else {
            self.close();
        }
    }

    /// The Edit menu does what the keys do, in whatever is being written.
    pub fn edit_key(&self, key: SharedString) {
        let me = self.me();
        // The menu closes first, and the keyboard goes back to where it was.
        slint::Timer::single_shot(std::time::Duration::ZERO, move || {
            let v = me.window();
            let shift = (key == "Z").then_some(Key::Shift);
            let held: Vec<SharedString> = std::iter::once(Key::Control)
                .chain(shift)
                .map(Into::into)
                .collect();
            for text in &held {
                let text = text.clone();
                v.window().dispatch_event(WindowEvent::KeyPressed { text });
            }
            let text = key.clone();
            v.window().dispatch_event(WindowEvent::KeyPressed { text });
            for text in std::iter::once(key).chain(held) {
                v.window().dispatch_event(WindowEvent::KeyReleased { text });
            }
        });
    }

    pub fn close(&self) {
        // The question must be visible, even when closing from the tray icon.
        if self.has_changes() {
            self.bring();
        }
        self.if_no_changes(|_: &Rc<App>| {
            let _ = slint::quit_event_loop();
        });
    }
}
