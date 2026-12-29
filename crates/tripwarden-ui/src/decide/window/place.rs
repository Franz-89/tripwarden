//! Where the window opens, and how large.
use super::{super::Task, LEAST, MOST, WIDTH};
use crate::{metrics::Dpi, painter::Painter, window};
use std::{mem::size_of, ptr::null_mut};
use windows_core::Result;
use windows_sys::Win32::{
    Foundation::{HWND, POINT, RECT},
    Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint},
    UI::{
        HiDpi::AdjustWindowRectExForDpi,
        WindowsAndMessaging::{
            GetCursorPos, GetForegroundWindow, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER,
            SetWindowPos, WS_OVERLAPPEDWINDOW,
        },
    },
};

/// Whether nothing of another program is before the window.
pub(super) fn is_in_front(window: HWND) -> bool {
    #[cfg(test)]
    if let Some(pretended) = super::tests::front() {
        return pretended;
    }
    // SAFETY: The call has no preconditions.
    unsafe { GetForegroundWindow() == window }
}

/// Puts the hidden window in the middle of the screen where the mouse is, as high as what it says
/// if there is room.
pub(super) fn place(window: HWND, task: &Task, painter: &mut Painter) -> Result<()> {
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
pub(super) fn frame(dpi: Dpi, (width, height): (f32, f32)) -> (i32, i32) {
    let mut rect = RECT {
        right: dpi.pixels(width),
        bottom: dpi.pixels(height),
        ..Default::default()
    };
    // SAFETY: The rectangle is writable.
    unsafe { AdjustWindowRectExForDpi(&mut rect, WS_OVERLAPPEDWINDOW, 0, 0, dpi.value()) };
    (rect.right - rect.left, rect.bottom - rect.top)
}
