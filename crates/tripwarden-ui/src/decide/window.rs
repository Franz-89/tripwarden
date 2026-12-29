//! The window of a decision. Its process has the rights of an administrator, so Windows keeps out
//! the messages of programs with fewer: unlike the other windows, this one lets none of them in.
//!
//! So another program can neither press a button here nor change the words, which are read again
//! from the service and drawn with the fonts of Windows. It can still put a window of its own over
//! this one and hide some of them, as over any window: what is presented is not always seen. The
//! title is drawn by Windows, with the font that the user has for titles.
use super::{
    End, Task,
    dialog::{Dialog, Stage, TOO_SOON, Wish},
};
use crate::{
    app::Geometry,
    driver::{Mailbox, WAKE, Waker},
    metrics::Point,
    painter::Painter,
    theme::Theme,
    uia::{self, Reader},
    window::{self, Handle},
};
use std::{
    cell::{Cell, RefCell},
    mem::Discriminant,
    thread,
    time::{Duration, Instant},
};
use tripwarden_view::{Outcome, Theme as ThemePreference};
use windows::Win32::Graphics::Gdi::HDC;
use windows_core::Result;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    Graphics::Gdi::{
        BeginPaint, DC_BRUSH, EndPaint, FillRect, GetStockObject, PAINTSTRUCT, SetDCBrushColor,
    },
    UI::{
        Controls::WM_MOUSELEAVE,
        Input::KeyboardAndMouse::{GetCapture, ReleaseCapture, SetCapture},
        WindowsAndMessaging::*,
    },
};

mod place;
mod reader;
#[cfg(test)]
mod tests;

use place::{frame, is_in_front, place};

const CLASS: &str = "Tripwarden.Decision";
/// In DIPs, without the frame. A fingerprint takes one line.
const WIDTH: f32 = 680.0;
const LEAST: (f32, f32) = (440.0, 220.0);
/// The most of the screen that the window takes by itself.
const MOST: f32 = 0.85;
/// When a decision can be confirmed, or whether the window is in front has to be looked at again.
const READY_TIMER: usize = 1;
const LOOK_AGAIN: Duration = Duration::from_millis(200);
/// When to try again after a drawing that failed, and how many in a row are enough.
const DRAW_TIMER: usize = 2;
const DRAW_AGAIN: Duration = Duration::from_millis(200);
const MOST_FAILURES: u32 = 5;

thread_local! {
    /// The window of this thread was told to close, maybe while the app was busy.
    static CLOSING: Cell<bool> = const { Cell::new(false) };
}

/// How it ended, and what the window should have shown and could not.
pub(super) struct Closed {
    pub(super) end: End,
    pub(super) untold: Option<Untold>,
}

pub(super) enum Untold {
    /// Nothing was done.
    Question,
    Outcome(Outcome),
}

struct App {
    window: HWND,
    task: Task,
    dialog: Dialog,
    painter: Painter,
    preference: ThemePreference,
    theme: Theme,
    geometry: Geometry,
    /// The painter holds what is to be shown.
    drawn: bool,
    letters: Mailbox<Outcome>,
    /// Closed by the user while it was being carried out: the process ends with it.
    hidden: bool,
    end: End,
    /// Tries to draw that failed since the last one that did not.
    failures: u32,
    /// The next try is already set.
    trying: bool,
    /// It could not be drawn: what there is to say is said without this window.
    unseen: bool,
    reader: Reader,
    /// What the reader knows: the sheet, and whether it can be confirmed.
    read: (u64, bool),
    /// The stage that the reader was told.
    told: Option<Discriminant<Stage>>,
}

pub(super) fn run(task: Task, preference: ThemePreference, painter: Painter) -> Result<Closed> {
    open(task, preference, painter, SW_SHOWNORMAL)
}

fn open(
    task: Task,
    preference: ThemePreference,
    mut painter: Painter,
    show: SHOW_WINDOW_CMD,
) -> Result<Closed> {
    CLOSING.set(false);
    let class = CLASS.encode_utf16().chain([0]).collect();
    let handle = Handle::new(class, "Tripwarden", WS_OVERLAPPEDWINDOW, Some(window_proc))?;
    let window = handle.window;
    let theme = Theme::plain(preference);
    theme.apply_title_bar(window);
    place(window, &task, &mut painter)?;
    let geometry = window::geometry(window);
    painter.resize(geometry.size, geometry.dpi)?;
    let waker = Waker::default();
    let dialog = task.dialog(geometry.dips(), &mut painter)?;
    let app = RefCell::new(App {
        window,
        end: match dialog.stage() {
            Stage::Asking(asked) if asked.confirm.is_some() => End::Cancelled,
            _ => End::Failed,
        },
        task,
        dialog,
        painter,
        preference,
        theme,
        geometry,
        drawn: false,
        letters: Mailbox::new(waker.clone()),
        hidden: false,
        failures: 0,
        trying: false,
        unseen: false,
        reader: Reader::default(),
        read: (0, false),
        told: None,
    });
    // SAFETY: The cell outlives the pointer: WM_NCDESTROY clears it when the window closes, and
    // the lines after the loop do when the loop fails.
    unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, (&raw const app) as isize) };
    waker.attach(window);
    // SAFETY: The window is live and belongs to this thread.
    unsafe {
        ShowWindow(window, show);
        if show != SW_HIDE {
            SetForegroundWindow(window);
        }
    }
    with_app(window, App::activated);
    let result = window::message_loop();
    waker.detach();
    // SAFETY: Only a window that is still there has the pointer.
    unsafe {
        if IsWindow(window) != 0 {
            SetWindowLongPtrW(window, GWLP_USERDATA, 0);
        }
    }
    drop(handle);
    result?;
    let app = app.into_inner();
    let untold = app.unseen.then(|| match app.dialog.stage() {
        Stage::Asking(_) => Untold::Question,
        Stage::Working(_) => Untold::Outcome(app.task.unanswered()),
        Stage::Over(outcome) => Untold::Outcome(outcome.clone()),
    });
    Ok(Closed {
        end: app.end,
        untold,
    })
}

impl App {
    fn after(&mut self) {
        if self.dialog.take_changes() {
            self.drawn = false;
            window::invalidate(self.window);
        }
        self.inform();
    }

    /// The window is active. For Windows it can be so behind the one of another program, and it
    /// says nothing more when it then comes to the front: until it does, this looks again.
    fn activated(&mut self) {
        let now = Instant::now();
        let wait = if is_in_front(self.window) {
            self.dialog.in_front(now);
            TOO_SOON
        } else {
            self.dialog.behind(now);
            LOOK_AGAIN
        };
        // SAFETY: The window belongs to this thread and the timer has no callback.
        unsafe { SetTimer(self.window, READY_TIMER, wait.as_millis() as u32, None) };
        self.after();
    }

    /// Another window is active: when this one is again, everything starts as the first time.
    fn deactivated(&mut self) {
        // SAFETY: The window belongs to this thread.
        unsafe { KillTimer(self.window, READY_TIMER) };
        self.dialog.behind(Instant::now());
        self.after();
    }

    fn on_timer(&mut self) {
        // SAFETY: The window belongs to this thread.
        unsafe { KillTimer(self.window, READY_TIMER) };
        if self.dialog.is_in_front() {
            let now = Instant::now();
            self.dialog.look(now);
            if let Some(rest) = self.dialog.too_soon(now) {
                // The timer of Windows may be a little early.
                let rest = rest.as_millis() as u32 + 1;
                // SAFETY: The window belongs to this thread and the timer has no callback.
                unsafe { SetTimer(self.window, READY_TIMER, rest, None) };
            }
            self.after();
        } else if matches!(self.dialog.stage(), Stage::Asking(_)) {
            self.activated();
        }
    }

    fn event(&mut self, happen: impl FnOnce(&mut Dialog, Instant) -> Wish) -> bool {
        if self.dialog.is_in_front() && !is_in_front(self.window) {
            self.activated();
        }
        if CLOSING.get() {
            self.dialog.leave(Instant::now());
        }
        let wish = happen(&mut self.dialog, Instant::now());
        let leave = match wish {
            Wish::Nothing => false,
            Wish::Confirm => {
                self.confirm();
                false
            }
            Wish::Leave => self.leave(),
        };
        self.after();
        leave
    }

    /// Asks the service, on another thread.
    fn confirm(&mut self) {
        let (Some(request), Stage::Asking(asked)) = (self.task.request(), self.dialog.stage())
        else {
            return;
        };
        let stage = Stage::Working(asked.clone());
        let (task, letters) = (self.task.clone(), self.letters.clone());
        let started = thread::Builder::new()
            .name("carrying out".into())
            .spawn(move || letters.send(task.carry_out(request)));
        // From here on it is no longer cancelled, whatever happens to the window.
        self.end = End::Failed;
        match started {
            Ok(_) => self.go_on(stage),
            // Nothing was asked of anybody.
            Err(_) => self.go_on(Stage::Over(self.task.unanswered())),
        }
    }

    fn go_on(&mut self, stage: Stage) {
        let now = Instant::now();
        if self.dialog.go_on(stage, &mut self.painter, now).is_err() {
            self.restart();
        }
    }

    /// Returns whether to close the window now.
    fn leave(&mut self) -> bool {
        self.dialog.leave(Instant::now());
        if !matches!(self.dialog.stage(), Stage::Working(_)) {
            return true;
        }
        // Nothing can stop it any more. The program that asked for the decision waits for this
        // one to end, so it ends when the thing is done.
        self.hidden = true;
        // SAFETY: The window is live and belongs to this thread.
        unsafe { ShowWindow(self.window, SW_HIDE) };
        false
    }

    /// Returns whether to close the window now.
    fn on_wake(&mut self) -> bool {
        self.letters.waker().answered();
        for outcome in self.letters.take() {
            self.end = End::of(&outcome);
            self.go_on(Stage::Over(outcome));
        }
        self.after();
        self.hidden && matches!(self.dialog.stage(), Stage::Over(_))
    }

    /// The window is on a screen with another DPI, where everything has another size.
    fn on_dpi(&mut self) {
        self.on_geometry();
        self.dialog.forget_reading(Instant::now());
        self.dialog.redraw();
        self.after();
    }

    fn on_geometry(&mut self) {
        let next = window::geometry(self.window);
        if next == self.geometry || next.minimized {
            return;
        }
        self.geometry = next;
        let done = self.painter.resize(next.size, next.dpi).and_then(|()| {
            self.dialog
                .resize(next.dips(), &mut self.painter, Instant::now())
        });
        if done.is_err() {
            self.restart();
        }
        self.after();
    }

    fn on_setting_change(&mut self) {
        let theme = Theme::plain(self.preference);
        if theme != self.theme {
            self.theme = theme;
            theme.apply_title_bar(self.window);
            window::redraw_title_bar(self.window);
            self.dialog.redraw();
            self.after();
        }
    }

    /// With a new painter, after one that could not measure or draw.
    fn restart(&mut self) {
        self.dialog.not_presented(Instant::now());
        if let Ok(painter) = Painter::with_fonts_of_windows() {
            self.painter = painter;
        }
        let Geometry { size, dpi, .. } = self.geometry;
        let _ = self.painter.resize(size, dpi).and_then(|()| {
            self.dialog
                .resize(self.geometry.dips(), &mut self.painter, Instant::now())
        });
        self.drawn = false;
    }

    /// Returns whether it could.
    fn paint(&mut self, dc: HDC) -> bool {
        let done = self.draw(dc);
        if done {
            self.failures = 0;
            self.dialog.presented(Instant::now());
            // The button may have become usable.
            self.after();
        } else {
            self.dialog.not_presented(Instant::now());
            // Not at once, or it would do nothing else. Windows may ask for more drawings before:
            // they neither count nor put it off.
            if !std::mem::replace(&mut self.trying, true) {
                self.failures += 1;
                // SAFETY: The window belongs to this thread and the timer has no callback.
                unsafe { SetTimer(self.window, DRAW_TIMER, DRAW_AGAIN.as_millis() as u32, None) };
            }
        }
        done
    }

    /// Some time after a drawing that failed. Returns whether to close the window now.
    fn on_draw_timer(&mut self) -> bool {
        // SAFETY: The window belongs to this thread.
        unsafe { KillTimer(self.window, DRAW_TIMER) };
        self.trying = false;
        if self.failures < MOST_FAILURES {
            window::invalidate(self.window);
            return false;
        }
        self.unseen = true;
        if matches!(self.dialog.stage(), Stage::Asking(_)) {
            self.end = End::Failed;
        }
        self.leave()
    }

    fn draw(&mut self, dc: HDC) -> bool {
        #[cfg(test)]
        if tests::is_broken() {
            return false;
        }
        for _ in 0..2 {
            if !self.drawn {
                let (sheet, state) = (self.dialog.sheet(), self.dialog.state());
                self.drawn = self.painter.draw_sheet(sheet, &self.theme, state).is_ok();
            }
            if self.drawn {
                return self.painter.present(dc).is_ok();
            }
            self.restart();
        }
        false
    }
}

/// `None` when there is no app, or it is busy with the message that caused this one.
fn with_app<T>(window: HWND, call: impl FnOnce(&mut App) -> T) -> Option<T> {
    // SAFETY: The only value ever stored there is the cell of `run`, on this thread.
    let cell =
        unsafe { (GetWindowLongPtrW(window, GWLP_USERDATA) as *const RefCell<App>).as_ref()? };
    let mut app = cell.try_borrow_mut().ok()?;
    Some(call(&mut app))
}

/// Closes the window when the app says so.
fn close_if(window: HWND, leave: Option<bool>) {
    if leave == Some(true) {
        // SAFETY: The window belongs to this thread, and the app is not in use.
        unsafe { DestroyWindow(window) };
    }
}

extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let point = |lparam| -> Point { window::point(window, lparam) };
    match message {
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            paint(window);
            return 0;
        }
        WM_SIZE => {
            with_app(window, App::on_geometry);
            return 0;
        }
        WM_GETMINMAXINFO => {
            let (width, height) = frame(window::dpi(window), LEAST);
            // SAFETY: Windows provides a writable MINMAXINFO for the duration of this call.
            let info = unsafe { &mut *(lparam as *mut MINMAXINFO) };
            info.ptMinTrackSize = POINT {
                x: width,
                y: height,
            };
            return 0;
        }
        WM_DPICHANGED => {
            window::take_proposed_place(window, wparam, lparam);
            with_app(window, App::on_dpi);
            return 0;
        }
        WM_GETOBJECT if uia::is_asked(lparam) => {
            if let Some(bridge) = with_app(window, App::reader).flatten() {
                return uia::answer(bridge, wparam, lparam);
            }
        }
        uia::ACT => {
            let leave = with_app(window, App::serve);
            close_if(window, window::or_again(window, uia::ACT, leave));
            return 0;
        }
        uia::TELL => {
            if let Some(news) = with_app(window, App::news).flatten() {
                news.tell();
            }
            return 0;
        }
        WM_SETFOCUS => {
            with_app(window, App::keyboard);
        }
        WM_SETTINGCHANGE | WM_SYSCOLORCHANGE | WM_THEMECHANGED | WM_DWMCOLORIZATIONCOLORCHANGED => {
            with_app(window, App::on_setting_change);
        }
        WM_ACTIVATE => {
            let active = wparam & 0xffff != WA_INACTIVE as usize;
            let told = if active {
                App::activated
            } else {
                App::deactivated
            };
            with_app(window, told);
        }
        WAKE => {
            close_if(window, with_app(window, App::on_wake));
            return 0;
        }
        WM_TIMER if wparam == READY_TIMER => {
            with_app(window, App::on_timer);
            return 0;
        }
        WM_TIMER if wparam == DRAW_TIMER => {
            close_if(window, with_app(window, App::on_draw_timer));
            return 0;
        }
        WM_MOUSEMOVE => {
            window::track_leaving(window);
            with_app(window, |app| {
                app.dialog.pointer_moved(point(lparam), Instant::now());
                app.after();
            });
            return 0;
        }
        WM_MOUSELEAVE => {
            with_app(window, |app| {
                app.dialog.pointer_left(Instant::now());
                app.after();
            });
            return 0;
        }
        WM_LBUTTONDOWN => {
            let held = with_app(window, |app| {
                let held = app.dialog.press(point(lparam), Instant::now());
                app.after();
                held
            });
            if held == Some(true) {
                // SAFETY: The window is live and belongs to this thread.
                unsafe { SetCapture(window) };
            }
            return 0;
        }
        WM_LBUTTONUP => {
            let leave = with_app(window, |app| {
                app.event(|dialog, now| dialog.release(point(lparam), now))
            });
            // SAFETY: Both calls are about the mouse capture of this thread.
            unsafe {
                if GetCapture() == window {
                    ReleaseCapture();
                }
            }
            close_if(window, leave);
            return 0;
        }
        WM_CAPTURECHANGED => {
            with_app(window, |app| {
                app.dialog.cancel_press(Instant::now());
                app.after();
            });
            return 0;
        }
        WM_MOUSEWHEEL => {
            let delta = (wparam >> 16) as i16;
            with_app(window, |app| {
                app.dialog
                    .wheel(delta, window::wheel_lines(), Instant::now());
                app.after();
            });
            return 0;
        }
        WM_KEYDOWN => {
            if let Some(key) = window::key(wparam, lparam) {
                let leave = with_app(window, |app| app.event(|dialog, now| dialog.key(key, now)));
                close_if(window, leave);
                return 0;
            }
        }
        WM_CLOSE => {
            CLOSING.set(true);
            let leave = with_app(window, App::leave);
            close_if(window, window::or_again(window, WM_CLOSE, leave));
            return 0;
        }
        WM_DESTROY => {
            if let Some(bridge) = with_app(window, App::part).flatten() {
                uia::part(bridge);
            }
            // SAFETY: The window goes away on the thread of the message loop.
            unsafe { PostQuitMessage(0) };
            return 0;
        }
        WM_NCDESTROY => {
            // SAFETY: No later message may reach the app through this window.
            unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, 0) };
        }
        _ => {}
    }
    // SAFETY: All arguments are the ones Windows gave to this callback.
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

fn paint(window: HWND) {
    let mut paint = PAINTSTRUCT::default();
    // SAFETY: BeginPaint fills the structure. Its DC and the stock brush are valid until
    // EndPaint, which balances the call.
    unsafe {
        let dc = BeginPaint(window, &mut paint);
        let done = with_app(window, |app| {
            (app.paint(HDC(dc)), app.theme.background.colorref())
        });
        if let Some((false, color)) = done {
            SetDCBrushColor(dc, color);
            FillRect(dc, &paint.rcPaint, GetStockObject(DC_BRUSH));
        }
        EndPaint(window, &paint);
        if done.is_none() {
            window::invalidate(window);
        }
    }
}
