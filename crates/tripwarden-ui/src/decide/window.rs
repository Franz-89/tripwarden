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
    metrics::{Dpi, Point},
    painter::Painter,
    theme::Theme,
    window::{self, Handle},
};
use std::{
    cell::RefCell,
    mem::size_of,
    ptr::null_mut,
    thread,
    time::{Duration, Instant},
};
use tripwarden_view::{Outcome, Theme as ThemePreference};
use windows::Win32::Graphics::Gdi::HDC;
use windows_core::Result;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::{
        BeginPaint, DC_BRUSH, EndPaint, FillRect, GetMonitorInfoW, GetStockObject,
        MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint, PAINTSTRUCT, SetDCBrushColor,
    },
    UI::{
        Controls::WM_MOUSELEAVE,
        HiDpi::AdjustWindowRectExForDpi,
        Input::KeyboardAndMouse::{GetCapture, ReleaseCapture, SetCapture},
        WindowsAndMessaging::*,
    },
};

const CLASS: &str = "Tripwarden.Decision";
/// In DIPs, without the frame. A fingerprint takes one line.
const WIDTH: f32 = 680.0;
const LEAST: (f32, f32) = (440.0, 220.0);
/// The most of the screen that the window takes by itself.
const MOST: f32 = 0.85;
/// When a decision can be confirmed, or whether the window is in front has to be looked at again.
const READY_TIMER: usize = 1;
const LOOK_AGAIN: Duration = Duration::from_millis(200);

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
}

pub(super) fn run(task: Task, preference: ThemePreference, mut painter: Painter) -> Result<End> {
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
    });
    // SAFETY: The cell outlives the pointer: WM_NCDESTROY clears it when the window closes, and
    // the lines after the loop do when the loop fails.
    unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, (&raw const app) as isize) };
    waker.attach(window);
    // SAFETY: The window is live and belongs to this thread.
    unsafe {
        ShowWindow(window, SW_SHOWNORMAL);
        SetForegroundWindow(window);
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
    result.map(|()| app.into_inner().end)
}

/// Puts the hidden window in the middle of the screen where the mouse is, as high as what it says
/// if there is room.
fn place(window: HWND, task: &Task, painter: &mut Painter) -> Result<()> {
    let mut mouse = POINT::default();
    let mut monitor = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: The outputs are writable and have their size. The window is live.
    unsafe {
        GetCursorPos(&mut mouse);
        GetMonitorInfoW(
            MonitorFromPoint(mouse, MONITOR_DEFAULTTOPRIMARY),
            &mut monitor,
        );
    }
    let work = monitor.rcWork;
    let flags = SWP_NOZORDER | SWP_NOACTIVATE;
    // There first, so that it has the DPI of that screen.
    // SAFETY: The window is live.
    unsafe {
        SetWindowPos(
            window,
            null_mut(),
            work.left,
            work.top,
            0,
            0,
            flags | SWP_NOSIZE,
        )
    };
    let dpi = window::dpi(window);
    painter.resize((1, 1), dpi)?;
    let whole = task.dialog((WIDTH, 0.0), painter)?.sheet().whole_height();
    let (width, height) = frame(dpi, (WIDTH, whole.ceil().max(LEAST.1)));
    let (across, down) = (work.right - work.left, work.bottom - work.top);
    let most = |side: i32| (side as f32 * MOST) as i32;
    let (width, height) = (width.min(most(across)), height.min(most(down)));
    let (left, top) = (
        work.left + (across - width) / 2,
        work.top + (down - height) / 2,
    );
    // SAFETY: The window is live.
    unsafe { SetWindowPos(window, null_mut(), left, top, width, height, flags) };
    Ok(())
}

/// The size of a window, in pixels, whose inside has this one in DIPs.
fn frame(dpi: Dpi, (width, height): (f32, f32)) -> (i32, i32) {
    let mut rect = RECT {
        right: dpi.pixels(width),
        bottom: dpi.pixels(height),
        ..Default::default()
    };
    // SAFETY: The rectangle is writable.
    unsafe { AdjustWindowRectExForDpi(&mut rect, WS_OVERLAPPEDWINDOW, 0, 0, dpi.value()) };
    (rect.right - rect.left, rect.bottom - rect.top)
}

impl App {
    fn after(&mut self) {
        if self.dialog.take_changes() {
            self.drawn = false;
            window::invalidate(self.window);
        }
    }

    /// The window is active. For Windows it can be so behind the one of another program, and it
    /// says nothing more when it then comes to the front: until it does, this looks again.
    fn activated(&mut self) {
        let now = Instant::now();
        // SAFETY: The call has no preconditions.
        let wait = if unsafe { GetForegroundWindow() } == self.window {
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

    fn on_timer(&mut self) {
        // SAFETY: The window belongs to this thread.
        unsafe { KillTimer(self.window, READY_TIMER) };
        if self.dialog.is_in_front() {
            // The timer of Windows may be a little early.
            self.dialog.look(Instant::now() + Duration::from_millis(30));
            self.after();
        } else if matches!(self.dialog.stage(), Stage::Asking(_)) {
            self.activated();
        }
    }

    fn event(&mut self, happen: impl FnOnce(&mut Dialog, Instant) -> Wish) -> bool {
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
            self.dialog.presented(Instant::now());
        } else {
            self.dialog.not_presented(Instant::now());
        }
        // The button may have become usable.
        self.after();
        done
    }

    fn draw(&mut self, dc: HDC) -> bool {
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
            window::take_proposed_place(window, lparam);
            with_app(window, App::on_geometry);
            return 0;
        }
        WM_SETTINGCHANGE | WM_SYSCOLORCHANGE | WM_THEMECHANGED | WM_DWMCOLORIZATIONCOLORCHANGED => {
            with_app(window, App::on_setting_change);
        }
        WM_ACTIVATE if wparam & 0xffff != WA_INACTIVE as usize => {
            with_app(window, App::activated);
        }
        WAKE => {
            close_if(window, with_app(window, App::on_wake));
            return 0;
        }
        WM_TIMER if wparam == READY_TIMER => {
            with_app(window, App::on_timer);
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
            close_if(window, with_app(window, App::leave));
            return 0;
        }
        WM_DESTROY => {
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
