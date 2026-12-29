// From RustTaskManager, by the same author and under the same licence.
//! The Win32 window: it turns messages into calls to [`App`].
use crate::{
    app::{App, Geometry, Placement},
    args::Goal,
    driver::{Driver, WAKE, Waker},
    instance::{self, COME_FORWARD},
    metrics::{self as m, Dpi, Point},
    ui::Key,
};
use std::{
    cell::RefCell,
    mem::size_of,
    ptr::{null, null_mut},
};
use windows::Win32::Graphics::Gdi::HDC;
use windows_core::{Error, Result};
use windows_sys::{
    Win32::{
        Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
        Graphics::Gdi::{
            BeginPaint, DC_BRUSH, EndPaint, FillRect, GetStockObject, InvalidateRect,
            MONITOR_DEFAULTTONULL, MonitorFromRect, PAINTSTRUCT, SetDCBrushColor,
        },
        System::LibraryLoader::GetModuleHandleW,
        UI::{
            Controls::WM_MOUSELEAVE,
            HiDpi::{GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi},
            Input::KeyboardAndMouse::{
                GetCapture, GetKeyState, ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT,
                TrackMouseEvent, VK_1, VK_9, VK_CONTROL, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME,
                VK_NEXT, VK_OEM_COMMA, VK_PRIOR, VK_RETURN, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
            },
            WindowsAndMessaging::*,
        },
    },
    core::PCWSTR,
};

/// The number of the program's icon in `resources.rc`.
const ICON: usize = 1;
const MOTION_TIMER: usize = 1;
const MOTION_INTERVAL_MS: u32 = 15;
/// Work that arrived while the app was busy with another message, to do again from the queue.
const AGAIN_GEOMETRY: u32 = WM_APP + 2;
const AGAIN_SETTINGS: u32 = WM_APP + 3;
const AGAIN_PAINT: u32 = WM_APP + 4;
const AGAIN_CANCEL: u32 = WM_APP + 5;
/// Set in the `lparam` of a key that is held down.
const REPEATED: LPARAM = 1 << 30;

/// The window to open.
pub struct Window {
    pub title: String,
    /// Where it was the last time.
    pub placement: Option<Placement>,
    /// Wakes the driver from other threads while the window is open.
    pub waker: Waker,
    /// What to show first.
    pub goal: Goal,
}

/// The registered class and the window, both gone when this is dropped.
pub(crate) struct Handle {
    pub(crate) window: HWND,
    instance: HINSTANCE,
    /// Terminated.
    class: Vec<u16>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: This guard owns the class and any window that is still there.
        unsafe {
            if IsWindow(self.window) != 0 {
                DestroyWindow(self.window);
            }
            UnregisterClassW(self.class.as_ptr(), self.instance);
        }
    }
}

thread_local! {
    /// Read when the window is about to go, to be returned by [`Window::run`].
    static LAST_PLACEMENT: RefCell<Option<Placement>> = const { RefCell::new(None) };
}

impl Window {
    /// Shows the window until the user closes it, and tells where it was then.
    pub fn run(self, driver: Box<dyn Driver>) -> Result<Option<Placement>> {
        let class = instance::window_class();
        let handle = Handle::new(class, &self.title, WS_OVERLAPPEDWINDOW, Some(window_proc))?;
        let window = handle.window;
        // A second start with fewer privileges than this one can still call it.
        instance::let_in(window, &[COME_FORWARD]);
        LAST_PLACEMENT.set(None);
        let maximized = place(window, self.placement);
        let mut app = App::new(window, driver, self.waker.clone())?;
        app.open(self.goal);
        let app = RefCell::new(app);
        // SAFETY: The cell outlives the pointer: WM_NCDESTROY clears it when the window closes,
        // and the lines after the loop do when the loop fails.
        unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, (&raw const app) as isize) };
        self.waker.attach(window);
        // SAFETY: The window is live and belongs to this thread.
        unsafe {
            let command = if maximized {
                SW_SHOWMAXIMIZED
            } else {
                SW_SHOWNORMAL
            };
            ShowWindow(window, command);
        }
        let result = message_loop();
        self.waker.detach();
        // SAFETY: Only a window that is still there has the pointer.
        unsafe {
            if IsWindow(window) != 0 {
                SetWindowLongPtrW(window, GWLP_USERDATA, 0);
            }
        }
        drop(handle);
        result.map(|()| LAST_PLACEMENT.take())
    }
}

impl Handle {
    /// Registers the class and creates its window, hidden.
    pub(crate) fn new(
        class: Vec<u16>,
        title: &str,
        style: WINDOW_STYLE,
        procedure: WNDPROC,
    ) -> Result<Self> {
        let title: Vec<u16> = title.encode_utf16().chain([0]).collect();
        // SAFETY: RegisterClassExW copies an initialized class with a terminated name.
        // CreateWindowExW gets the registered name and a terminated title.
        unsafe {
            let instance = GetModuleHandleW(null());
            let registered = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: procedure,
                hInstance: instance,
                hIcon: icon(instance, SM_CXICON),
                hIconSm: icon(instance, SM_CXSMICON),
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                lpszClassName: class.as_ptr(),
                ..Default::default()
            };
            if RegisterClassExW(&registered) == 0 {
                return Err(Error::from_thread());
            }
            let mut handle = Self {
                window: null_mut(),
                instance,
                class,
            };
            handle.window = CreateWindowExW(
                0,
                handle.class.as_ptr(),
                title.as_ptr(),
                style,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                m::DEFAULT_WIDTH as i32,
                m::DEFAULT_HEIGHT as i32,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if handle.window.is_null() {
                return Err(Error::from_thread());
            }
            Ok(handle)
        }
    }
}

/// The icon of the program, which lives as long as the process; null in a program without one.
fn icon(instance: HINSTANCE, side: SYSTEM_METRICS_INDEX) -> HICON {
    // SAFETY: A small number stands for the name of the resource.
    unsafe {
        let size = GetSystemMetricsForDpi(side, GetDpiForSystem());
        let name = ICON as PCWSTR;
        LoadImageW(instance, name, IMAGE_ICON, size, size, LR_DEFAULTCOLOR)
    }
}

/// Puts the hidden window where it was, or gives it the default size on the monitor that Windows
/// chose. Returns whether to show it maximised.
fn place(window: HWND, placement: Option<Placement>) -> bool {
    let known = placement.filter(|place| place.width > 0 && place.height > 0);
    if let Some(place) = known {
        let rect = RECT {
            left: place.x,
            top: place.y,
            right: place.x.saturating_add(place.width),
            bottom: place.y.saturating_add(place.height),
        };
        let position = WINDOWPLACEMENT {
            length: size_of::<WINDOWPLACEMENT>() as u32,
            showCmd: SW_HIDE as u32,
            rcNormalPosition: rect,
            ..Default::default()
        };
        // SAFETY: The structures are initialized and the window is live. A place whose title bar
        // is on no monitor is left out: the window could not be moved from there.
        unsafe {
            if !MonitorFromRect(&title_bar(&rect), MONITOR_DEFAULTTONULL).is_null() {
                let before = GetDpiForWindow(window);
                SetWindowPlacement(window, &position);
                if GetDpiForWindow(window) != before {
                    // Windows scaled the size for the other monitor: it was already right.
                    SetWindowPlacement(window, &position);
                }
                return place.maximized;
            }
        }
    }
    let dpi = dpi(window);
    let [width, height] = [m::DEFAULT_WIDTH, m::DEFAULT_HEIGHT].map(|side| dpi.pixels(side as f32));
    let flags = SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE;
    // SAFETY: The window is live.
    unsafe { SetWindowPos(window, null_mut(), 0, 0, width, height, flags) };
    known.is_some_and(|place| place.maximized)
}

/// Enough of the top of a window to take it with the mouse.
fn title_bar(window: &RECT) -> RECT {
    const TALL: i32 = 24;
    const SIDES: i32 = 48;
    let wide = window.right.saturating_sub(window.left) > 3 * SIDES;
    let side = if wide { SIDES } else { 0 };
    RECT {
        left: window.left + side,
        top: window.top,
        right: window.right - side,
        bottom: window.bottom.min(window.top.saturating_add(TALL)),
    }
}

fn placement(window: HWND) -> Option<Placement> {
    let mut placement = WINDOWPLACEMENT {
        length: size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    // SAFETY: The window is live and the structure, with its length, is writable.
    if unsafe { GetWindowPlacement(window, &mut placement) } == 0 {
        return None;
    }
    let rect = placement.rcNormalPosition;
    Some(Placement {
        x: rect.left,
        y: rect.top,
        width: rect.right.saturating_sub(rect.left),
        height: rect.bottom.saturating_sub(rect.top),
        maximized: if placement.showCmd == SW_SHOWMINIMIZED as u32 {
            placement.flags & WPF_RESTORETOMAXIMIZED != 0
        } else {
            placement.showCmd == SW_SHOWMAXIMIZED as u32
        },
    })
}

pub(crate) fn message_loop() -> Result<()> {
    let mut message = MSG::default();
    loop {
        // SAFETY: The message buffer is writable, and null reads the whole queue of the thread.
        match unsafe { GetMessageW(&mut message, null_mut(), 0, 0) } {
            -1 => return Err(Error::from_thread()),
            0 => return Ok(()),
            // SAFETY: GetMessageW filled the message, and the window is of this thread.
            _ => unsafe { DispatchMessageW(&message) },
        };
    }
}

/// `None` when there is no app, or it is busy with the message that caused this one.
fn with_app<T>(window: HWND, call: impl FnOnce(&mut App) -> T) -> Option<T> {
    // SAFETY: The only value ever stored there is the cell of `Window::run`, on this thread.
    let cell =
        unsafe { (GetWindowLongPtrW(window, GWLP_USERDATA) as *const RefCell<App>).as_ref()? };
    let mut app = cell.try_borrow_mut().ok()?;
    Some(call(&mut app))
}

/// Calls the app now, or posts `again` to do it later.
fn or_later(window: HWND, again: u32, call: impl FnOnce(&mut App)) {
    // SAFETY: Reading the pointer of a live window, and posting a message without pointers.
    unsafe {
        if GetWindowLongPtrW(window, GWLP_USERDATA) != 0 && with_app(window, call).is_none() {
            PostMessageW(window, again, 0, 0);
        }
    }
}

extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_ERASEBKGND => return 1,
        WM_PAINT => {
            paint(window);
            return 0;
        }
        WM_SIZE | AGAIN_GEOMETRY => {
            or_later(window, AGAIN_GEOMETRY, App::on_geometry);
            return 0;
        }
        WM_GETMINMAXINFO => {
            let dpi = dpi(window);
            // SAFETY: Windows provides a writable MINMAXINFO for the duration of this call.
            let info = unsafe { &mut *(lparam as *mut MINMAXINFO) };
            info.ptMinTrackSize.x = dpi.pixels(m::MIN_WIDTH as f32);
            info.ptMinTrackSize.y = dpi.pixels(m::MIN_HEIGHT as f32);
            return 0;
        }
        WM_DPICHANGED => {
            take_proposed_place(window, lparam);
            or_later(window, AGAIN_GEOMETRY, App::on_geometry);
            return 0;
        }
        WM_SETTINGCHANGE
        | WM_SYSCOLORCHANGE
        | WM_THEMECHANGED
        | WM_DWMCOLORIZATIONCOLORCHANGED
        | AGAIN_SETTINGS => or_later(window, AGAIN_SETTINGS, App::on_setting_change),
        WAKE => {
            or_later(window, WAKE, App::on_wake);
            return 0;
        }
        COME_FORWARD => {
            let goal = instance::read_message(wparam, lparam);
            return goal.is_some_and(|goal| come_forward(window, goal)).into();
        }
        AGAIN_PAINT => {
            invalidate(window);
            return 0;
        }
        WM_TIMER if wparam == MOTION_TIMER => {
            with_app(window, App::on_timer);
            return 0;
        }
        WM_MOUSEMOVE => {
            track_leaving(window);
            with_app(window, |app| app.pointer_moved(point(window, lparam)));
            return 0;
        }
        WM_MOUSELEAVE => {
            with_app(window, App::pointer_left);
            return 0;
        }
        WM_LBUTTONDOWN => {
            if with_app(window, |app| app.press(point(window, lparam))) == Some(true) {
                // SAFETY: The window is live and belongs to this thread.
                unsafe { SetCapture(window) };
            }
            return 0;
        }
        WM_LBUTTONUP => {
            with_app(window, |app| app.release(point(window, lparam)));
            // SAFETY: Both calls are about the mouse capture of this thread.
            unsafe {
                if GetCapture() == window {
                    ReleaseCapture();
                }
            }
            return 0;
        }
        WM_CAPTURECHANGED | AGAIN_CANCEL => {
            or_later(window, AGAIN_CANCEL, App::cancel);
            return 0;
        }
        WM_MOUSEWHEEL => {
            let delta = (wparam >> 16) as i16;
            with_app(window, |app| app.wheel(delta, wheel_lines()));
            return 0;
        }
        WM_KEYDOWN => {
            if key(wparam, lparam).and_then(|key| with_app(window, |app| app.key(key)))
                == Some(true)
            {
                return 0;
            }
        }
        WM_DESTROY => {
            LAST_PLACEMENT.set(placement(window));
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

/// Moves the window where Windows proposes with WM_DPICHANGED.
pub(crate) fn take_proposed_place(window: HWND, lparam: LPARAM) {
    // SAFETY: Windows provides a readable RECT for the duration of the message.
    unsafe {
        let rect = &*(lparam as *const RECT);
        SetWindowPos(
            window,
            null_mut(),
            rect.left,
            rect.top,
            rect.right - rect.left,
            rect.bottom - rect.top,
            SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

/// Another start of the program asks for this window. Returns false when the app is busy: then it
/// asks again.
fn come_forward(window: HWND, goal: Goal) -> bool {
    // SAFETY: The window is live and belongs to this thread.
    unsafe {
        // It may also be hidden, when whoever started it asked for that.
        let command = if IsIconic(window) != 0 {
            SW_RESTORE
        } else {
            SW_SHOW
        };
        ShowWindow(window, command);
        let done = with_app(window, |app| app.open(goal)).is_some();
        if done {
            SetForegroundWindow(window);
        }
        done
    }
}

/// What a pressed key means; one held down only repeats what moves.
pub(crate) fn key(code: WPARAM, lparam: LPARAM) -> Option<Key> {
    let repeated = lparam & REPEATED != 0;
    // SAFETY: Both are valid virtual keys.
    let [ctrl, shift] =
        [VK_CONTROL, VK_SHIFT].map(|key| unsafe { GetKeyState(i32::from(key)) } < 0);
    let code = u16::try_from(code).ok()?;
    let key = match code {
        VK_TAB if ctrl && shift => Key::PreviousTab,
        VK_TAB if ctrl => Key::NextTab,
        VK_TAB if shift => Key::Previous,
        VK_TAB => Key::Next,
        VK_1..=VK_9 if ctrl && !shift => Key::Tab(usize::from(code - VK_1)),
        VK_OEM_COMMA if ctrl && !shift => Key::Settings,
        _ if ctrl => return None,
        VK_RETURN | VK_SPACE => Key::Press,
        VK_ESCAPE => Key::Escape,
        VK_UP => Key::Up,
        VK_DOWN => Key::Down,
        VK_PRIOR => Key::PageUp,
        VK_NEXT => Key::PageDown,
        VK_HOME => Key::Home,
        VK_END => Key::End,
        _ => return None,
    };
    let once = matches!(key, Key::Press | Key::Escape | Key::Settings);
    (!repeated || !once).then_some(key)
}

fn paint(window: HWND) {
    let mut paint = PAINTSTRUCT::default();
    // SAFETY: BeginPaint fills the structure. Its DC and the stock brush are valid until
    // EndPaint, which balances the call.
    unsafe {
        let dc = BeginPaint(window, &mut paint);
        let done = with_app(window, |app| (app.paint(HDC(dc)), app.background()));
        if let Some((false, color)) = done {
            SetDCBrushColor(dc, color);
            FillRect(dc, &paint.rcPaint, GetStockObject(DC_BRUSH));
        }
        EndPaint(window, &paint);
        if done.is_none() {
            PostMessageW(window, AGAIN_PAINT, 0, 0);
        }
    }
}

pub(crate) fn track_leaving(window: HWND) {
    let mut track = TRACKMOUSEEVENT {
        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_LEAVE,
        hwndTrack: window,
        dwHoverTime: 0,
    };
    // SAFETY: The initialized structure names the live window.
    unsafe { TrackMouseEvent(&mut track) };
}

/// Lines to scroll for each notch of the wheel; `None` for a page.
pub(crate) fn wheel_lines() -> Option<u32> {
    let mut lines = 3_u32;
    // SAFETY: SPI_GETWHEELSCROLLLINES writes a UINT to the given buffer.
    unsafe { SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, (&raw mut lines).cast(), 0) };
    (lines != u32::MAX).then_some(lines)
}

pub(crate) fn dpi(window: HWND) -> Dpi {
    // SAFETY: The window is live.
    Dpi::new(unsafe { GetDpiForWindow(window) })
}

pub(crate) fn point(window: HWND, lparam: LPARAM) -> Point {
    let point = POINT {
        x: i32::from(lparam as i16),
        y: i32::from((lparam >> 16) as i16),
    };
    let dpi = dpi(window);
    Point {
        x: dpi.dips(point.x),
        y: dpi.dips(point.y),
    }
}

pub(crate) fn geometry(window: HWND) -> Geometry {
    let mut rect = RECT::default();
    // SAFETY: The window is live and the RECT is writable.
    let minimized = unsafe {
        GetClientRect(window, &mut rect);
        IsIconic(window) != 0
    };
    Geometry {
        size: (rect.right.max(1) as u32, rect.bottom.max(1) as u32),
        dpi: dpi(window),
        minimized,
    }
}

pub(crate) fn invalidate(window: HWND) {
    // SAFETY: Null means the whole client area.
    unsafe { InvalidateRect(window, null(), 0) };
}

/// Windows 10 shows a title bar turned dark or light only the next time it draws it, which is when
/// the window seems to become inactive and then active again.
pub(crate) fn redraw_title_bar(window: HWND) {
    // SAFETY: The window is live and the messages carry no pointers.
    unsafe {
        let active = GetForegroundWindow() == window;
        for shown in [!active, active] {
            PostMessageW(window, WM_NCACTIVATE, usize::from(shown), 0);
        }
    }
}

pub(crate) fn animation_timer(window: HWND, active: bool) {
    // SAFETY: The window belongs to this thread and the timer has no callback.
    unsafe {
        if active {
            SetTimer(window, MOTION_TIMER, MOTION_INTERVAL_MS, None);
        } else {
            KillTimer(window, MOTION_TIMER);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_far_from_every_screen_comes_back() {
        let class = format!("Tripwarden.Test.{}", std::process::id());
        let class = class.encode_utf16().chain([0]).collect();
        let handle = Handle::new(class, "", WS_OVERLAPPEDWINDOW, Some(DefWindowProcW)).unwrap();
        let reachable = |place: Placement| {
            let rect = RECT {
                left: place.x,
                top: place.y,
                right: place.x + place.width,
                bottom: place.y + place.height,
            };
            // SAFETY: The rectangle is readable.
            unsafe { !MonitorFromRect(&title_bar(&rect), MONITOR_DEFAULTTONULL).is_null() }
        };
        let near = Placement {
            x: 40,
            y: 50,
            width: 900,
            height: 600,
            maximized: false,
        };
        assert!(!place(handle.window, Some(near)));
        assert!(placement(handle.window).is_some_and(reachable));
        for (x, y) in [
            (60_000, 60_000),
            (-60_000, 50),
            (i32::MIN, i32::MIN),
            (i32::MAX, i32::MAX),
            // Only the bottom is on the screen.
            (40, -590),
        ] {
            let far = Placement {
                x,
                y,
                maximized: true,
                ..near
            };
            assert!(place(handle.window, Some(far)));
            assert!(placement(handle.window).is_some_and(reachable), "{x} {y}");
        }
    }
}
