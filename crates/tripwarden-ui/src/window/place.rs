// From RustTaskManager, by the same author and under the same licence.
//! Where the window opens, and where it was when it closed.
use super::dpi;
use crate::{app::Placement, metrics as m};
use std::{mem::size_of, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{HWND, RECT},
    Graphics::Gdi::{MONITOR_DEFAULTTONULL, MonitorFromRect},
    UI::{
        HiDpi::GetDpiForWindow,
        WindowsAndMessaging::{
            GetWindowPlacement, SW_HIDE, SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED, SWP_NOACTIVATE,
            SWP_NOMOVE, SWP_NOZORDER, SetWindowPlacement, SetWindowPos, WINDOWPLACEMENT,
            WPF_RESTORETOMAXIMIZED,
        },
    },
};

/// Puts the hidden window where it was, or gives it the default size on the monitor that Windows
/// chose. Returns whether to show it maximised.
pub(super) fn place(window: HWND, placement: Option<Placement>) -> bool {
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

pub(super) fn placement(window: HWND) -> Option<Placement> {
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

#[cfg(test)]
mod tests {
    use super::{super::Handle, *};
    use windows_sys::Win32::UI::WindowsAndMessaging::{DefWindowProcW, WS_OVERLAPPEDWINDOW};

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
