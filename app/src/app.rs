//! Program state and what every screen shares.
//!
//! All of this lives on the window thread. The work (network, encryption) goes to the runtime
//! threads and comes back here when it finishes.

use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet},
    future::Future,
    path::PathBuf,
    rc::Rc,
    sync::Arc,
    time::Duration,
};

use bitoxide_core::{
    CoreError, CoreResult, Engine, LoginRequest, Pending, SendItem, Server, Session, ToUnlock,
    UserId, VaultItem,
    vault::{CipherId, CipherView, FolderId},
};
#[cfg(unix)]
use slint::winit_030::WinitWindowAccessor;
use slint::{
    CloseRequestResponse, ComponentHandle, Global, ModelRc, SharedString, Timer, TimerMode,
    VecModel, platform::WindowEvent,
};
use tokio::{runtime::Handle, sync::Mutex, task::AbortHandle};

use crate::{
    Actions, AppWindow, State, Texts, Tray,
    accounts::Account,
    form::Draft,
    import_export::Importing,
    organizations::Shared,
    settings::{Settings, WindowSpot},
    sharing::OpenSend,
    system,
    system::Clipboard,
    texts,
    texts::t,
    vault::Summary,
};

pub struct App {
    me: std::rc::Weak<App>,
    window: slint::Weak<AppWindow>,
    pub runtime: Handle,
    pub folder: PathBuf,
    pub settings: RefCell<Settings>,
    pub clipboard: RefCell<Clipboard>,
    pub engine: RefCell<Option<Engine>>,
    pub session: RefCell<Option<Arc<Session>>>,
    pub pending: RefCell<Option<Arc<Mutex<Pending>>>>,
    /// The icons already requested. Without an image if it has not arrived or there is none.
    pub icons: RefCell<HashMap<String, slint::Image>>,
    pub icon_slots: Arc<tokio::sync::Semaphore>,
    /// The icon that "arrives" in the tests.
    #[cfg(test)]
    pub test_icon: RefCell<Option<Vec<u8>>>,
    /// How many breaches "are found" in the tests.
    #[cfg(test)]
    pub test_exposed: Cell<u32>,
    #[cfg(test)]
    pub test_hello: Arc<bitoxide_core::TestHello>,
    /// After SSO, with only the master password missing.
    pub to_open: RefCell<Option<Arc<ToUnlock>>>,
    /// Every account on this device, the visible one included.
    pub accounts: RefCell<Vec<Account>>,
    /// The one that was visible before adding another.
    pub previous: Cell<Option<UserId>>,
    /// Waiting for approval; cancelled when the screen changes.
    pub wait: RefCell<Option<AbortHandle>>,
    /// Waiting for Duo's answer, and whether to remember this device afterwards.
    pub duo: Cell<Option<bool>>,
    pub server: RefCell<Option<Server>>,

    pub list: RefCell<Vec<Summary>>,
    /// The ticked items, always among those in view.
    pub marked: RefCell<HashSet<CipherId>>,
    /// The ones waiting for a folder to be chosen.
    pub to_move: RefCell<Vec<CipherId>>,
    pub folders: RefCell<Vec<FolderRow>>,
    pub open_item: RefCell<Option<OpenItem>>,
    pub edit: RefCell<Option<Edit>>,
    pub revealed: RefCell<HashSet<String>>,
    pub question: RefCell<Option<Question>>,
    /// What to do once the master password is confirmed.
    pub after_password: RefCell<Option<Question>>,
    /// A pasted SSH key whose password is still missing.
    pub key_to_open: RefCell<Option<zeroize::Zeroizing<String>>>,
    pub edited_folder: Cell<Option<FolderId>>,
    pub generator_for: RefCell<String>,
    pub last_generated: RefCell<Option<slint::SharedString>>,
    pub login_request: RefCell<Option<LoginRequest>>,
    pub importing: RefCell<Option<Importing>>,
    pub sends: RefCell<Vec<SendItem>>,
    pub open_send: RefCell<Option<OpenSend>>,
    pub shared: RefCell<Shared>,

    /// Changes on lock or log out: whatever arrives from before is dropped.
    pub epoch: Cell<u64>,
    pub activity: Cell<Duration>,
    /// Avoids showing a generator result that is already out of date.
    pub generation: Cell<u32>,
    /// In the tests, pages are recorded here instead of being opened.
    pub opened_websites: RefCell<Option<Vec<String>>>,
    /// In the tests, the file that gets chosen.
    pub test_file: RefCell<Option<PathBuf>>,
    /// The scale we have set and how much of it is zoom.
    scale: Cell<f32>,
    zoom_set: Cell<f32>,
    /// The icon in the tray. Not present in the tests.
    pub tray: RefCell<Option<Tray>>,
    /// The last thing the system was told about screenshots.
    screenshots: Cell<Option<bool>>,
    /// The SSH agent, if it is on.
    pub agent: RefCell<Option<AbortHandle>>,
    /// Who was told yes until the vault is locked.
    pub ssh_allowed: RefCell<HashSet<crate::other_apps::Allowed>>,
    /// Changes when they are forgotten: a yes from before is no longer kept.
    pub ssh_turn: Cell<u64>,
    /// The hotkey the system has now, as in the settings.
    pub auto_type_hotkey: Cell<i32>,
    /// The new version that was found.
    pub new_version: RefCell<Option<bitoxide_core::NewVersion>>,
    /// The one that is no longer announced until the next start.
    pub dismissed_version: RefCell<String>,
    pub version_checked: Cell<Duration>,
    /// Its signature is already checked, and it only remains to start it.
    #[cfg(windows)]
    pub downloaded: RefCell<Option<Vec<u8>>>,
    /// On exit, open the version that was just installed.
    #[cfg(windows)]
    pub start_over: Cell<bool>,
    clock: Timer,
    notice: Timer,
    pub clipboard_timer: Timer,
}

thread_local! {
    static CURRENT: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

pub type Question = Box<dyn FnOnce(&Rc<App>)>;

#[derive(Clone)]
pub struct FolderRow {
    pub id: FolderId,
    pub name: String,
    pub damaged: bool,
}

/// The item shown on the right.
pub struct OpenItem {
    pub id: CipherId,
    pub item: VaultItem,
}

pub struct Edit {
    /// `None` if it is new.
    pub before: Option<CipherView>,
    pub draft: Draft,
    /// Only the folder and the star can be changed.
    pub own_only: bool,
    /// The form as it was when opened, to tell whether there are changes.
    pub fingerprint: String,
}

impl App {
    pub fn new(window: &AppWindow, runtime: Handle, folder: PathBuf, in_tests: bool) -> Rc<Self> {
        let settings = Settings::read(&folder);
        let app = Rc::new_cyclic(|me| Self {
            me: me.clone(),
            window: window.as_weak(),
            runtime,
            folder,
            settings: RefCell::new(settings),
            clipboard: RefCell::new(Clipboard::new(in_tests)),
            engine: RefCell::default(),
            session: RefCell::default(),
            pending: RefCell::default(),
            to_open: RefCell::default(),
            icons: RefCell::default(),
            icon_slots: Arc::new(tokio::sync::Semaphore::new(6)),
            #[cfg(test)]
            test_icon: RefCell::default(),
            #[cfg(test)]
            test_exposed: Cell::default(),
            #[cfg(test)]
            test_hello: Arc::default(),
            accounts: RefCell::default(),
            previous: Cell::default(),
            wait: RefCell::default(),
            duo: Cell::default(),
            server: RefCell::default(),
            list: RefCell::default(),
            marked: RefCell::default(),
            to_move: RefCell::default(),
            folders: RefCell::default(),
            open_item: RefCell::default(),
            edit: RefCell::default(),
            revealed: RefCell::default(),
            question: RefCell::default(),
            after_password: RefCell::default(),
            key_to_open: RefCell::default(),
            edited_folder: Cell::default(),
            generator_for: RefCell::default(),
            last_generated: RefCell::default(),
            login_request: RefCell::default(),
            importing: RefCell::default(),
            sends: RefCell::default(),
            open_send: RefCell::default(),
            shared: RefCell::default(),
            epoch: Cell::new(0),
            activity: Cell::new(system::clock()),
            generation: Cell::new(0),
            opened_websites: RefCell::new(in_tests.then(Vec::new)),
            test_file: RefCell::default(),
            scale: Cell::new(0.),
            zoom_set: Cell::new(1.),
            tray: RefCell::default(),
            screenshots: Cell::default(),
            agent: RefCell::default(),
            ssh_allowed: RefCell::default(),
            ssh_turn: Cell::default(),
            auto_type_hotkey: Cell::default(),
            new_version: RefCell::default(),
            dismissed_version: RefCell::default(),
            version_checked: Cell::default(),
            #[cfg(windows)]
            downloaded: RefCell::default(),
            #[cfg(windows)]
            start_over: Cell::default(),
            clock: Timer::default(),
            notice: Timer::default(),
            clipboard_timer: Timer::default(),
        });
        app.connect_actions(window);
        CURRENT.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        app
    }

    /// For what comes from other threads, which cannot hold the app.
    pub fn current(f: impl FnOnce(&Rc<App>)) {
        if let Some(app) = CURRENT.with(|a| a.borrow().upgrade()) {
            f(&app);
        }
    }

    pub fn me(&self) -> Rc<Self> {
        self.me.upgrade().expect("the app is still alive")
    }

    pub fn window(&self) -> AppWindow {
        self.window.upgrade().expect("the window is still alive")
    }

    /// Does something with the state the interface sees.
    pub fn view<R>(&self, f: impl FnOnce(State<'_>) -> R) -> R {
        let v = self.window();
        f(State::get(&v))
    }

    pub fn session(&self) -> Option<Arc<Session>> {
        self.session.borrow().clone()
    }

    /// Prepares texts and settings, and shows the first screen.
    pub fn start_with(&self) {
        let v = self.window();
        Texts::get(&v).on_translate(|key, _| t(&key).into());
        let me = self.me.clone();
        crate::SiteIcons::get(&v).on_icon(move |site, _| {
            let app = me.upgrade();
            app.map_or_else(slint::Image::default, |a| a.icon_of(&site))
        });
        self.view(|e| {
            e.set_version(env!("CARGO_PKG_VERSION").into());
            let a = self.settings.borrow();
            e.set_setting_language(a.language);
            e.set_setting_theme(a.theme);
            e.set_setting_lock(a.lock_timeout);
            e.set_setting_minutes(a.minutes as i32);
            e.set_setting_on_lock(a.on_lock);
            e.set_setting_icons(a.icons);
            e.set_setting_clipboard(a.clipboard);
            e.set_setting_minimize(a.minimize_on_copy);
            e.set_setting_run_in_background(a.run_in_background);
            e.set_setting_screenshots(a.screenshots);
            e.set_setting_ssh(a.ssh);
            e.set_setting_ssh_asks(a.ssh_asks);
            e.set_setting_auto_type(a.auto_type_hotkey);
            e.set_on_windows(cfg!(windows));
            e.set_on_linux(cfg!(target_os = "linux"));
            e.set_setting_updates(a.updates);
            e.set_updatable(crate::install::can_update());
            e.set_setting_startup(!self.in_tests() && system::starts_with_system());
            e.set_always_on_top(a.always_on_top);
            e.set_server_choice(a.server_choice.clamp(0, 2));
            e.set_address(a.address.clone().into());
        });
        self.show_generator();
        self.set_language();
        let me = self.me.clone();
        v.window().on_close_requested(move || match me.upgrade() {
            Some(app) if !app.settings.borrow().run_in_background => {
                app.close();
                CloseRequestResponse::KeepWindowShown
            }
            _ => CloseRequestResponse::HideWindow,
        });
        let me = self.me.clone();
        self.clock
            .start(TimerMode::Repeated, Duration::from_millis(500), move || {
                if let Some(app) = me.upgrade() {
                    app.tick();
                }
            });
        self.open_data();
    }

    /// Opens the window where it was, always fully inside the screen.
    pub fn place_window(&self) {
        let (before, maximized) = {
            let a = self.settings.borrow();
            (a.window, a.maximized)
        };
        let v = self.window();
        if let Some(h) = system::visible_area(before) {
            let size = {
                // Windows subtracts the menu's height when it is added.
                let height = h.height + system::menu_height();
                slint::PhysicalSize::new(h.width as u32, height as u32)
            };
            v.window().set_size(size);
            let position = slint::PhysicalPosition::new(h.x, h.y);
            v.window().set_position(position);
        }
        v.window().set_maximized(maximized);
    }

    fn remember_window(&self) {
        let v = self.window();
        let w = v.window();
        if !w.is_visible() || w.is_minimized() {
            return;
        }
        let mut a = self.settings.borrow_mut();
        a.maximized = w.is_maximized();
        if !a.maximized {
            let (position, size) = (w.position(), w.size());
            a.window = Some(WindowSpot {
                x: position.x,
                y: position.y,
                width: size.width as i32,
                height: size.height as i32,
            });
        }
    }

    pub fn in_tests(&self) -> bool {
        self.opened_websites.borrow().is_some()
    }

    /// Shows the tray icon with its texts, or removes it.
    pub fn set_tray(&self) {
        if let Some(b) = &*self.tray.borrow() {
            b.set_tooltip_text(t("appName").into());
            b.set_show_label(t("show").into());
            b.set_exit_label(t("exitApp").into());
            b.set_shown(self.settings.borrow().run_in_background);
        }
    }

    pub fn start_tray(&self, b: Tray) {
        let me = self.me.clone();
        b.on_open(move || {
            if let Some(app) = me.upgrade() {
                app.bring();
            }
        });
        let me = self.me.clone();
        b.on_close(move || {
            if let Some(app) = me.upgrade() {
                app.close();
            }
        });
        *self.tray.borrow_mut() = Some(b);
        self.set_tray();
    }

    /// Brings the window to the front, whether it is hidden, minimized or behind others.
    pub fn bring(&self) {
        let v = self.window();
        if let Err(e) = v.show() {
            return eprintln!("cannot show the window: {e}");
        }
        v.window().set_minimized(false);
        #[cfg(windows)]
        if let Some(h) = self.window_handle() {
            system::bring_to_front(h);
        }
        #[cfg(unix)]
        v.window().with_winit_window(|w| w.focus_window());
    }

    /// The window's HWND; not needed elsewhere. There is none until the event loop starts.
    #[cfg(any(windows, not(test)))]
    pub fn window_handle(&self) -> Option<isize> {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        let window = self.window().window().window_handle();
        match window.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
            _ => None,
        }
    }

    pub fn set_screenshots(&self) {
        let yes = self.settings.borrow().screenshots;
        if self.screenshots.get() == Some(yes) {
            return;
        }
        #[cfg(windows)]
        let done = self
            .window_handle()
            .is_some_and(|h| system::allow_screenshots(h, yes));
        // Linux has no way to prevent them, so the option is not shown.
        #[cfg(unix)]
        let done = self
            .window()
            .window()
            .with_winit_window(|w| w.set_content_protected(!yes))
            .is_some();
        if done {
            self.screenshots.set(Some(yes));
        }
    }

    pub fn on_exit(&self, runtime: &tokio::runtime::Runtime) {
        self.save_settings();
        self.clipboard.borrow_mut().clear();
        self.session.take();
        let opened: Vec<_> = self
            .accounts
            .take()
            .iter_mut()
            .filter_map(|c| c.session.take())
            .collect();
        runtime.block_on(async move {
            for s in opened {
                s.lock().await;
            }
        });
    }

    pub fn set_language(&self) {
        let language = self.settings.borrow().language;
        texts::set_language(language);
        let v = self.window();
        let texts = Texts::get(&v);
        texts.set_language(texts.get_language() + 1);
        let names = texts::languages().into_iter().map(SharedString::from);
        let names = ModelRc::new(VecModel::from(names.collect::<Vec<_>>()));
        self.view(|e| {
            e.set_languages(names);
            e.set_setting_language(language);
        });
        self.put_options();
        self.set_tray();
        v.invoke_set_theme(self.settings.borrow().theme);
    }

    pub fn save_settings(&self) {
        // If the data folder was not opened, it may belong to another running copy.
        if self.engine.borrow().is_none() {
            return;
        }
        self.read_generator();
        self.view(|e| self.settings.borrow_mut().always_on_top = e.get_always_on_top());
        if let Err(e) = self.settings.borrow().save(&self.folder) {
            self.notify(&format!("{} {e}", t("errorSettings")));
        }
    }

    /// Runs `work` on the runtime threads and `after` here. If the session is locked or closed in
    /// between, the result is dropped.
    pub fn job<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
        then_do: impl FnOnce(&Rc<App>, T) + 'static,
    ) -> AbortHandle {
        self.run(work, Some(self.epoch.get()), then_do)
    }

    /// Like `job`, for what belongs to no account: locking or changing account does not drop it.
    pub fn job_for_everyone<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
        then_do: impl FnOnce(&Rc<App>, T) + 'static,
    ) {
        self.run(work, None, then_do);
    }

    fn run<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
        epoch: Option<u64>,
        then_do: impl FnOnce(&Rc<App>, T) + 'static,
    ) -> AbortHandle {
        let thread = self.runtime.spawn(work);
        let cancel = thread.abort_handle();
        let me = self.me.clone();
        let wait = async move {
            let r = thread.await;
            let same = |a: &Rc<App>| epoch.is_none_or(|e| a.epoch.get() == e);
            let Some(app) = me.upgrade().filter(same) else {
                return;
            };
            match r {
                Ok(r) => then_do(&app, r),
                Err(e) if e.is_cancelled() => {}
                Err(_) => {
                    // Without the failure's text: it could carry data.
                    app.view(|e| e.set_busy(false));
                    app.problem(&CoreError::Other(
                        std::io::Error::other(t("errorInternal")).into(),
                    ));
                }
            }
        };
        slint::spawn_local(wait).expect("the window is still open");
        cancel
    }

    /// Like `job`, with the session open, the wait indicator and the errors on screen.
    pub fn with_session<T, F>(
        &self,
        work: impl FnOnce(Arc<Session>) -> F,
        then_do: impl FnOnce(&Rc<App>, T) + 'static,
    ) where
        T: Send + 'static,
        F: Future<Output = CoreResult<T>> + Send + 'static,
    {
        let Some(s) = self.session() else { return };
        self.view(|e| {
            e.set_busy(true);
            e.set_problem("".into());
        });
        self.job(work(s), |app, r| {
            app.view(|e| e.set_busy(false));
            match r {
                Ok(r) => then_do(app, r),
                Err(f) => app.problem(&f),
            }
        });
    }

    pub fn problem(&self, f: &CoreError) {
        match f {
            CoreError::SessionExpired => return self.session_expired(),
            CoreError::PinExhausted => return self.pin_exhausted(),
            CoreError::Locked if self.view(|e| e.get_screen()) == "vault" => {
                return self.lock();
            }
            CoreError::Conflict => self.view(|e| e.set_conflict(true)),
            _ => {}
        }
        self.view(|e| e.set_problem(texts::failure(f).into()));
    }

    /// A short message that goes away by itself.
    pub fn notify(&self, text: &str) {
        self.view(|e| e.set_notice(text.into()));
        let me = self.me.clone();
        self.notice
            .start(TimerMode::SingleShot, Duration::from_secs(4), move || {
                if let Some(app) = me.upgrade() {
                    app.view(|e| e.set_notice("".into()));
                }
            });
    }

    pub fn ask_user(
        &self,
        title: &str,
        text: &str,
        button: &str,
        danger: bool,
        yes: impl FnOnce(&Rc<App>) + 'static,
    ) {
        *self.question.borrow_mut() = Some(Box::new(yes));
        self.view(|e| {
            e.set_question_title(t(title).into());
            e.set_question_text(t(text).into());
            e.set_question_button(t(button).into());
            e.set_question_danger(danger);
            e.set_dialog("question".into());
        });
    }

    /// Ctrl+C was pressed on visible text. Slint copies it, and cannot clear it later.
    pub fn copied_by_hand(&self) {
        let before = self.clipboard.borrow_mut().read();
        let me = self.me.clone();
        Timer::single_shot(Duration::from_millis(100), move || {
            let Some(app) = me.upgrade() else { return };
            let now = app.clipboard.borrow_mut().read();
            if let Some(text) = now.filter(|a| Some(a) != before.as_ref()) {
                app.to_clipboard(&text);
            }
        });
    }

    /// Copies it and schedules when it is cleared. Returns whether it could.
    fn to_clipboard(&self, text: &str) -> bool {
        let r = self.clipboard.borrow_mut().copy(text);
        if let Err(e) = r {
            self.notify(&format!("{} {e}", t("errorClipboard")));
            return false;
        }
        let seconds = self.settings.borrow().seconds();
        match seconds {
            Some(s) => self.clear_after(Duration::from_secs(s)),
            None => self.clipboard_timer.stop(),
        }
        true
    }

    pub fn copy(&self, text: &str) {
        if !self.to_clipboard(text) {
            return;
        }
        self.notify(&t("copied"));
        if self.settings.borrow().minimize_on_copy {
            self.window().window().set_minimized(true);
        }
    }

    fn clear_after(&self, deadline: Duration) {
        let me = self.me.clone();
        self.clipboard_timer
            .start(TimerMode::SingleShot, deadline, move || {
                let Some(app) = me.upgrade() else { return };
                app.clipboard.borrow_mut().clear();
                if app.clipboard.borrow().pending() {
                    app.clear_after(Duration::from_secs(1));
                }
            });
    }

    /// Twice a second.
    fn tick(&self) {
        self.set_code();
        if self.window().window().scale_factor() != self.scale.get() {
            self.apply_zoom();
        }
        self.set_screenshots();
        self.watch_idle(system::clock(), system::untouched());
        if system::system_idle() >= Duration::from_secs(5 * 60) {
            self.on_system_event(system::SystemEvent::Idle);
        }
        self.remember_window();
        self.find_version_daily(system::clock());
    }

    /// `untouched` is `None` if our window is not in front: that does not count as activity.
    pub fn watch_idle(&self, now: Duration, untouched: Option<Duration>) {
        if let Some(idle) = untouched {
            let last = now.saturating_sub(idle);
            self.activity.set(self.activity.get().max(last));
        }
        self.expire(now.saturating_sub(self.activity.get()));
    }

    pub fn change_zoom(&self, step: i32) {
        const STEPS: [u32; 9] = [70, 80, 90, 100, 110, 125, 150, 175, 200];
        let mut a = self.settings.borrow_mut();
        a.zoom = match step {
            0 => 100,
            1 => *STEPS.iter().find(|p| **p > a.zoom).unwrap_or(&200),
            _ => *STEPS.iter().rev().find(|p| **p < a.zoom).unwrap_or(&70),
        };
        let zoom = a.zoom;
        drop(a);
        self.apply_zoom();
        self.notify(&format!("{} {zoom} %", t("zoom")));
        self.save_settings();
    }

    /// The zoom is a scale on top of the system's. If that changes (another monitor), it is applied
    /// again.
    fn apply_zoom(&self) {
        let v = self.window();
        let w = v.window();
        let (now, set_scale) = (w.scale_factor(), self.scale.get());
        let previous = if (now - set_scale).abs() < 0.001 {
            self.zoom_set.get()
        } else {
            1.
        };
        let zoom = self.settings.borrow().zoom.clamp(70, 200) as f32 / 100.;
        let new = now / previous * zoom;
        if (new - now).abs() > 0.001 {
            let physical = w.size();
            w.dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: new });
            w.dispatch_event(WindowEvent::Resized {
                size: physical.to_logical(new),
            });
            w.request_redraw();
        }
        self.scale.set(new);
        self.zoom_set.set(zoom);
    }

    fn connect_actions(self: &Rc<Self>, window: &AppWindow) {
        let a = Actions::get(window);
        // Every interface action calls a method with the same name.
        macro_rules! connect {
            ($($en:ident => $method:ident($($p:ident),*)),* $(,)?) => {$(
                let me = Rc::downgrade(self);
                a.$en(move |$($p),*| {
                    if let Some(app) = me.upgrade() {
                        app.$method($($p),*);
                    }
                });
            )*};
        }
        connect! {
            on_log_in => log_in(who, secret, password),
            on_request_approval => ask_permission(email),
            on_go_back => go_back(),
            on_open_browser => open_browser(),
            on_use_sso => use_sso(email),
            on_open_with_password => open_with_password(password),
            on_use_security_key => use_security_key(remember),
            on_use_duo => use_duo(remember),
            on_replace_official => replace_official(),
            on_undo_replacement => undo_replacement(),
            on_submit_code => reply_to(code, remember),
            on_send_email => change_method(),
            on_unlock => unlock(password),
            on_unlock_with_pin => unlock_with_pin(pin),
            on_unlock_with_hello => unlock_with_hello(),
            on_change_pin => change_pin(),
            on_set_pin => set_pin(pin, at_start),
            on_change_hello => change_hello(),
            on_log_out => ask_log_out(),
            on_lock => lock(),
            on_filter_items => filter_items(),
            on_go_to => go_to(section),
            on_view => view_item(id),
            on_close_panel => close_panel(),
            on_sync => sync_by_hand(),
            on_copy => copy_value(key),
            on_copy_from => copy_from(id, what),
            on_prepare_menu => prepare_menu(id),
            on_from_menu => choose_in_menu(id, what),
            on_open_from => open_from(id, key),
            on_mark => mark(id),
            on_mark_all => mark_all(),
            on_unmark_all => unmark_all(),
            on_act_on_marked => act_on_marked(what),
            on_move_marked => move_marked(),
            on_check_password => check_password(password),
            on_reveal => reveal(key),
            on_open => open(key),
            on_open_website => open_website(part),
            on_support => support(),
            on_open_page => open_page(web),
            on_new => new_item(item_type),
            on_edit => edit(),
            on_save => save(),
            on_discard => close_panel(),
            on_add => add(section, kind),
            on_remove => remove(section, position),
            on_new_ssh_key => key_new(),
            on_key_pasted => key_pasted(),
            on_key_with_password => key_with_password(password),
            on_alias_create => alias_create(),
            on_copied_by_hand => copied_by_hand(),
            on_move_to_trash => move_to_trash(),
            on_restore => restore(),
            on_delete => delete(),
            on_view_new_version => view_new(),
            on_folder_new => folder_new(),
            on_folder_rename => folder_rename(id),
            on_folder_delete => folder_delete(id),
            on_folder_save => folder_save(name),
            on_folder_view => folder_view(id),
            on_confirm => confirm(),
            on_cancel => cancel(),
            on_submit_password => give_password(password),
            on_open_generator => open_generator(purpose, key),
            on_generate => generate(),
            on_copy_generated => copy_generated(),
            on_use_generated => use_generated(),
            on_view_generated => view_generated(),
            on_view_old => view_old(),
            on_delete_generated => delete_generated(),
            on_copy_text => copy_text(text),
            on_view_settings => view_settings(),
            on_find_version => find_version(by_hand),
            on_update => update(),
            on_update_later => update_later(),
            on_save_settings => change_settings(),
            on_change_startup => change_startup(),
            on_view_fingerprint => view_fingerprint(),
            on_answer => reply_with(yes),
            on_export_open => export_open(),
            on_export_vault => export_vault(password, repeated),
            on_import_open => import_open(),
            on_import_choose => import_choose(),
            on_import_password => import_password(password),
            on_import => import(),
            on_clone_item => clone_item(),
            on_owner_changed => owner_changed(),
            on_share_open => share_open(),
            on_share_organization_changed => share_organization(),
            on_share_save => share_save(),
            on_archive => archive(),
            on_unarchive => unarchive(),
            on_attachment_add => attachment_add(),
            on_attachment_download => attachment_download(id),
            on_attachment_delete => attachment_delete(id),
            on_attachment_renew => attachment_renew(id),
            on_filter_sends => show_sends(),
            on_send_new => send_new(is_file),
            on_send_view => send_view(id),
            on_send_copy => send_copy(id),
            on_send_delete => send_delete(id),
            on_send_choose_file => send_select(),
            on_send_save => send_save(),
            on_send_open_to_everyone => send_open_to_everyone(),
            on_account_switch => account_switch(id),
            on_account_add => account_add(),
            on_account_back => account_back(),
            on_lock_all => lock_all(),
            on_zoom => change_zoom(step),
            on_full_screen => full_screen(),
            on_minimize => minimize(),
            on_hide => hide(),
            on_close_window => close_window(),
            on_edit_key => edit_key(key),
            on_close => close(),
        }
    }
}
