// From RustTaskManager, by the same author and under the same licence.
//! The Win32 window: it turns messages into calls to [`App`].
use crate::{
    app::{App, Geometry, Placement},
    args::Goal,
    driver::{Driver, WAKE, Waker},
    instance::{self, COME_FORWARD},
    metrics::{self as m, Dpi, Point},
    ui::Key,
    uia,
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
            BeginPaint, DC_BRUSH, EndPaint, FillRect, GetStockObject, InvalidateRect, PAINTSTRUCT,
            SetDCBrushColor,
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

mod place;

use place::{place, placement};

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
        self.open(driver, true)
    }

    /// Only a test leaves it hidden.
    pub(crate) fn open(self, driver: Box<dyn Driver>, shown: bool) -> Result<Option<Placement>> {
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
            let command = match (shown, maximized) {
                (false, _) => SW_HIDE,
                (_, true) => SW_SHOWMAXIMIZED,
                (_, false) => SW_SHOWNORMAL,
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
    or_again(window, again, with_app(window, call));
}

/// Posts `again` when nothing was `done`, because the app of the window is busy.
pub(crate) fn or_again<T>(window: HWND, again: u32, done: Option<T>) -> Option<T> {
    // SAFETY: Reading the pointer of a live window, and posting a message without pointers.
    unsafe {
        if done.is_none() && GetWindowLongPtrW(window, GWLP_USERDATA) != 0 {
            PostMessageW(window, again, 0, 0);
        }
    }
    done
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
            take_proposed_place(window, wparam, lparam);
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
        WM_GETOBJECT if uia::is_asked(lparam) => {
            if let Some(bridge) = with_app(window, App::reader).flatten() {
                return uia::answer(bridge, wparam, lparam);
            }
        }
        uia::ACT => {
            or_later(window, uia::ACT, App::serve);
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

/// Moves the window where Windows proposes with WM_DPICHANGED.
pub(crate) fn take_proposed_place(window: HWND, wparam: WPARAM, lparam: LPARAM) {
    crate::pretend::dpi_changed(wparam as u32 & 0xffff);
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
    crate::pretend::dpi_now().unwrap_or_else(|| {
        // SAFETY: The window is live.
        Dpi::new(unsafe { GetDpiForWindow(window) })
    })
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
