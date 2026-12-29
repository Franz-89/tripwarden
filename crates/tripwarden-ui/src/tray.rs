// From RustTaskManager, by the same author and under the same licence.
//! The icon beside the clock. It lives in its own process, always there, so it draws nothing but
//! its icon: the window is another start of the program.
use crate::{
    args::Goal,
    driver::{Mailbox, WAKE, Waker},
    instance,
    window::{self, Handle},
};
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
    time::{Duration, Instant},
};
use tripwarden_view::{Alert, Labels, TrayView};
use windows_core::Result;
use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
        UI::{
            Shell::{NIN_BALLOONUSERCLICK, NIN_SELECT, NINF_KEY},
            WindowsAndMessaging::*,
        },
    },
    w,
};

mod icon;
mod menu;

use icon::NotifyIcon;
use menu::Choice;

/// Who drives the icon. It is called on the thread of the icon and must return at once; what it
/// has to say goes through a [`TrayHandle`].
pub trait TrayDriver {
    fn check_now(&mut self);

    /// Something woke the icon: what the driver has to say about it goes through its
    /// [`TrayHandle`] before this returns.
    fn woken(&mut self);

    /// The words of the menu, asked for each time it opens.
    fn labels(&mut self) -> Labels;
}

enum News {
    View(TrayView),
    Alert(Alert),
}

/// Changes the icon from any thread, also before it is there.
#[derive(Clone)]
pub struct TrayHandle(Mailbox<News>);

impl Default for TrayHandle {
    fn default() -> Self {
        Self(Mailbox::new(Waker::default()))
    }
}

impl TrayHandle {
    pub fn show(&self, view: TrayView) {
        self.0.send(News::View(view));
    }

    pub fn alert(&self, alert: Alert) {
        self.0.send(News::Alert(alert));
    }

    /// Wakes the icon, for a driver with a [`Mailbox`] of its own.
    pub fn waker(&self) -> Waker {
        self.0.waker().clone()
    }
}

/// The icon to add.
pub struct Tray {
    /// What it shows first.
    pub view: TrayView,
    pub handle: TrayHandle,
    /// The program that opens the window, with its full path.
    pub program: PathBuf,
}

/// From the icon, about the mouse and the keyboard. Any program can send it: at worst it opens
/// the window or the menu.
const CALLBACK: u32 = WM_APP + 2;
/// Enter or the space bar on the icon.
const NIN_KEYSELECT: u32 = NIN_SELECT | NINF_KEY;
const RETRY_TIMER: usize = 1;
const RETRY_MS: u32 = 5_000;
/// A double click is two clicks for the icon, and Enter can be two keys.
const TWICE: Duration = Duration::from_millis(600);

struct App {
    window: HWND,
    icon: NotifyIcon,
    driver: Box<dyn TrayDriver>,
    handle: TrayHandle,
    program: PathBuf,
    /// What the last notification was about.
    finding: Option<u64>,
    /// A notification that Windows did not take, for when it does.
    missed: Option<Alert>,
    opened: Option<(Goal, Instant)>,
}

impl Tray {
    /// Shows the icon until the user closes it.
    pub fn run(self, driver: Box<dyn TrayDriver>) -> Result<()> {
        // Not a message-only window: those are not told when the task bar is created.
        let class = instance::name("Tripwarden.Tray");
        let handle = Handle::new(class, "Tripwarden", WS_POPUP, Some(window_proc))?;
        let window = handle.window;
        // The task bar has fewer privileges than an icon started as administrator.
        instance::let_in(window, &[CALLBACK, taskbar_created()]);
        let mailbox = self.handle.0.clone();
        let app = RefCell::new(App {
            window,
            icon: NotifyIcon::new(window, CALLBACK, self.view),
            driver,
            handle: self.handle,
            program: self.program,
            finding: None,
            missed: None,
            opened: None,
        });
        // SAFETY: The cell outlives the pointer, which WM_NCDESTROY clears; if the loop fails,
        // the lines after it do.
        unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, (&raw const app) as isize) };
        with_app(window, App::add);
        mailbox.waker().attach(window);
        let result = window::message_loop();
        mailbox.waker().detach();
        // SAFETY: Only a window that is still there has the pointer.
        unsafe {
            if IsWindow(window) != 0 {
                SetWindowLongPtrW(window, GWLP_USERDATA, 0);
            }
        }
        drop(app);
        drop(handle);
        result
    }
}

impl App {
    /// Puts the icon beside the clock, also when the task bar is new, or tries again later.
    fn add(&mut self) {
        let added = self.icon.add();
        // SAFETY: The window belongs to this thread and the timer has no callback.
        unsafe {
            if added {
                KillTimer(self.window, RETRY_TIMER);
            } else {
                SetTimer(self.window, RETRY_TIMER, RETRY_MS, None);
            }
        }
        if added && let Some(alert) = self.missed.take() {
            self.alert(alert);
        }
    }

    fn news(&mut self) {
        self.handle.0.waker().answered();
        self.driver.woken();
        for news in self.handle.0.take() {
            match news {
                News::View(view) => {
                    if !self.icon.show(view) {
                        self.add();
                    }
                }
                News::Alert(alert) => self.alert(alert),
            }
        }
    }

    fn alert(&mut self, alert: Alert) {
        self.finding = alert.finding;
        if !self.icon.alert(&alert.title, &alert.text) {
            self.missed = Some(alert);
        }
    }

    fn open(&mut self, goal: Goal) {
        let now = Instant::now();
        let before = self.opened.replace((goal, now));
        if before.is_some_and(|(last, at)| last == goal && now.duration_since(at) < TWICE) {
            return;
        }
        let started = command(&self.program, goal).and_then(|mut command| command.spawn().ok());
        match started {
            // SAFETY: The call takes any process id. The user just clicked here, so this program
            // may give away the right to be in front.
            Some(window) => unsafe {
                AllowSetForegroundWindow(window.id());
            },
            None => {
                let labels = self.driver.labels();
                self.alert(Alert {
                    finding: None,
                    title: labels.no_window_title.into(),
                    text: labels.no_window_text.into(),
                });
            }
        }
    }
}

/// `None` without a full path: Windows would look for the name in other folders.
fn command(program: &Path, goal: Goal) -> Option<Command> {
    let folder = program.parent().filter(|_| program.is_absolute())?;
    let mut command = Command::new(program);
    command.args(goal.arguments()).current_dir(folder);
    Some(command)
}

/// What a message of the icon asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    Open,
    /// What the last notification was about.
    OpenLast,
    Menu,
}

fn asked(lparam: LPARAM) -> Option<Asked> {
    match lparam as u32 & 0xffff {
        NIN_SELECT | NIN_KEYSELECT => Some(Asked::Open),
        NIN_BALLOONUSERCLICK => Some(Asked::OpenLast),
        WM_CONTEXTMENU => Some(Asked::Menu),
        _ => None,
    }
}

/// Sent to every window when the task bar starts again, without any icon.
fn taskbar_created() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    // SAFETY: The name is static and terminated.
    *MESSAGE.get_or_init(|| unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) })
}

/// `None` when there is no app, or it is busy with the message that caused this one.
fn with_app<T>(window: HWND, call: impl FnOnce(&mut App) -> T) -> Option<T> {
    // SAFETY: The only value ever stored there is the cell of `Tray::run`, on this thread.
    let cell =
        unsafe { (GetWindowLongPtrW(window, GWLP_USERDATA) as *const RefCell<App>).as_ref()? };
    let mut app = cell.try_borrow_mut().ok()?;
    Some(call(&mut app))
}

extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WAKE => {
            again_if_busy(window, message, with_app(window, App::news));
            return 0;
        }
        CALLBACK => {
            match asked(lparam) {
                Some(Asked::Open) => {
                    with_app(window, |app| app.open(Goal::Front));
                }
                Some(Asked::OpenLast) => {
                    with_app(window, |app| {
                        let goal = app.finding.and_then(Goal::finding);
                        app.open(goal.unwrap_or(Goal::Front));
                    });
                }
                Some(Asked::Menu) => {
                    let at = POINT {
                        x: i32::from(wparam as i16),
                        y: i32::from((wparam >> 16) as i16),
                    };
                    open_menu(window, at);
                }
                None => {}
            }
            return 0;
        }
        WM_TIMER if wparam == RETRY_TIMER => {
            with_app(window, App::add);
            return 0;
        }
        WM_DESTROY => {
            // The icon goes first: without its window it would stay there, dead.
            with_app(window, |app| app.icon.remove());
            // SAFETY: The window goes away on the thread of the message loop.
            unsafe { PostQuitMessage(0) };
            return 0;
        }
        WM_NCDESTROY => {
            // SAFETY: No later message may reach the app through this window.
            unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, 0) };
        }
        _ if message == taskbar_created() => {
            again_if_busy(window, message, with_app(window, App::add));
            return 0;
        }
        _ => {}
    }
    // SAFETY: All arguments are the ones Windows gave to this callback.
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

/// Puts a message without arguments back in the queue when the app could not take it.
fn again_if_busy(window: HWND, message: u32, done: Option<()>) {
    // SAFETY: Reading the pointer of a live window, and posting a message without pointers.
    unsafe {
        if done.is_none() && GetWindowLongPtrW(window, GWLP_USERDATA) != 0 {
            PostMessageW(window, message, 0, 0);
        }
    }
}

/// The app is free while the menu is open, so the icon goes on changing.
fn open_menu(window: HWND, at: POINT) {
    let Some((state, labels)) = with_app(window, |app| (app.icon.state(), app.driver.labels()))
    else {
        return;
    };
    match menu::choose(window, at, state, &labels) {
        Some(Choice::Open) => {
            with_app(window, |app| app.open(Goal::Front));
        }
        Some(Choice::Settings) => {
            with_app(window, |app| app.open(Goal::Settings));
        }
        Some(Choice::CheckNow) => {
            with_app(window, |app| app.driver.check_now());
        }
        // SAFETY: The window belongs to this thread, and the app is not in use.
        Some(Choice::Close) => unsafe {
            DestroyWindow(window);
        },
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripwarden_view::Tone;

    #[test]
    fn a_message_of_the_icon_is_read_by_its_low_half() {
        // The high half is the number of the icon.
        let from_icon = |event: u32| (1 << 16 | event) as LPARAM;
        assert_eq!(asked(from_icon(NIN_SELECT)), Some(Asked::Open));
        assert_eq!(asked(from_icon(NIN_KEYSELECT)), Some(Asked::Open));
        assert_eq!(
            asked(from_icon(NIN_BALLOONUSERCLICK)),
            Some(Asked::OpenLast)
        );
        assert_eq!(asked(from_icon(WM_CONTEXTMENU)), Some(Asked::Menu));
        for other in [WM_MOUSEMOVE, WM_LBUTTONUP, WM_RBUTTONUP, 0] {
            assert_eq!(asked(from_icon(other)), None);
        }
    }

    #[test]
    fn the_window_is_started_by_full_path_with_a_number_at_most() {
        let program = Path::new(r"C:\Program Files\Tripwarden\tripwarden-ui.exe");
        let arguments = |goal| {
            let command = command(program, goal).unwrap();
            assert_eq!(command.get_program(), program);
            assert_eq!(command.get_current_dir(), program.parent());
            command
                .get_args()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        };
        assert!(arguments(Goal::Front).is_empty());
        assert_eq!(arguments(Goal::Settings), ["--finding", "0"]);
        assert_eq!(arguments(Goal::finding(41).unwrap()), ["--finding", "41"]);
        for vague in ["tripwarden-ui.exe", r".\tripwarden-ui.exe", r"\x.exe", ""] {
            assert!(command(Path::new(vague), Goal::Front).is_none());
        }
    }

    #[test]
    fn news_from_other_threads_wait_for_the_icon() {
        let handle = TrayHandle::default();
        let sender = handle.clone();
        let view = TrayView {
            state: Tone::Good,
            tooltip: "Tripwarden".into(),
        };
        let sent = view.clone();
        std::thread::spawn(move || sender.show(sent))
            .join()
            .unwrap();
        let news = handle.0.take();
        assert!(matches!(&news[..], [News::View(shown)] if *shown == view));
    }
}
