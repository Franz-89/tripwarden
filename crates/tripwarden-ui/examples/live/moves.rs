//! Tells the window of this process that it is on another screen, as Windows does. The message
//! carries a pointer, so nobody else can send it.
use std::{ptr::null, thread, time::Duration};
use windows_sys::Win32::{
    Foundation::RECT,
    UI::WindowsAndMessaging::{
        FindWindowExW, GetWindowRect, GetWindowThreadProcessId, IsWindowVisible, SendMessageW,
        WM_DPICHANGED,
    },
};

/// Two seconds from now, with the window growing or shrinking as much as the dots did.
pub fn later(from: u32, to: u32) {
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(2));
        let mut window = std::ptr::null_mut();
        loop {
            // SAFETY: Null stands for every parent, class and title. The outputs are writable,
            // and the rectangle lives through the call that has it.
            unsafe {
                window = FindWindowExW(std::ptr::null_mut(), window, null(), null());
                let (mut owner, mut place) = (0, RECT::default());
                GetWindowThreadProcessId(window, &mut owner);
                if window.is_null() {
                    return;
                }
                if owner != std::process::id() || IsWindowVisible(window) == 0 {
                    continue;
                }
                GetWindowRect(window, &mut place);
                let side = |side: i32| (i64::from(side) * i64::from(to) / i64::from(from)) as i32;
                place = RECT {
                    left: 40,
                    top: 40,
                    right: 40 + side(place.right - place.left),
                    bottom: 40 + side(place.bottom - place.top),
                };
                let both = (to << 16 | to) as usize;
                SendMessageW(window, WM_DPICHANGED, both, (&raw const place) as isize);
                return;
            }
        }
    });
}
