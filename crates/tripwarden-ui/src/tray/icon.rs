// From RustTaskManager, by the same author and under the same licence.
//! The icon as Windows knows it.
use super::TrayView;
use crate::{
    artwork::{self, Look},
    view::Tone,
};
use std::{mem::size_of, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::HWND,
    UI::{
        HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi},
        Shell::*,
        WindowsAndMessaging::{
            CreateIconFromResourceEx, DestroyIcon, HICON, LR_DEFAULTCOLOR, SM_CXICON, SM_CXSMICON,
            SYSTEM_METRICS_INDEX,
        },
    },
};

const NUMBER: u32 = 1;

struct Picture(HICON);

impl Picture {
    fn new(window: HWND, side: SYSTEM_METRICS_INDEX, state: Tone) -> Self {
        // SAFETY: The window is live. The bytes are a whole picture of the size they declare, and
        // Windows copies them.
        unsafe {
            let size = GetSystemMetricsForDpi(side, GetDpiForWindow(window)).clamp(16, 256);
            let bytes = artwork::encoded(size as u32, Look::Tray(state));
            Self(CreateIconFromResourceEx(
                bytes.as_ptr(),
                bytes.len() as u32,
                1,
                0x0003_0000,
                size,
                size,
                LR_DEFAULTCOLOR,
            ))
        }
    }
}

impl Drop for Picture {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: This owns the icon.
            unsafe { DestroyIcon(self.0) };
        }
    }
}

pub(super) struct NotifyIcon {
    window: HWND,
    callback: u32,
    view: TrayView,
    picture: Picture,
    /// The one in the last notification.
    large: Option<Picture>,
    added: bool,
}

impl NotifyIcon {
    /// Not beside the clock yet.
    pub(super) fn new(window: HWND, callback: u32, view: TrayView) -> Self {
        Self {
            window,
            callback,
            picture: Picture::new(window, SM_CXSMICON, view.state),
            view,
            large: None,
            added: false,
        }
    }

    pub(super) fn state(&self) -> Tone {
        self.view.state
    }

    /// Returns whether Windows took the icon. It is also the way to put back one that is gone.
    pub(super) fn add(&mut self) -> bool {
        // A new task bar can have another size.
        self.picture = Picture::new(self.window, SM_CXSMICON, self.view.state);
        let mut data = self.look();
        data.uFlags |= NIF_MESSAGE;
        data.uCallbackMessage = self.callback;
        // Adding fails when the icon is there, as after a change of DPI.
        self.added = send(NIM_ADD, &data) || send(NIM_MODIFY, &data);
        if self.added {
            let mut data = self.data();
            data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            send(NIM_SETVERSION, &data);
        }
        self.added
    }

    /// Returns false when the icon has to be added again.
    pub(super) fn show(&mut self, view: TrayView) -> bool {
        if view == self.view {
            return self.added;
        }
        let before = (view.state != self.view.state).then(|| {
            let picture = Picture::new(self.window, SM_CXSMICON, view.state);
            std::mem::replace(&mut self.picture, picture)
        });
        self.view = view;
        self.added = self.added && send(NIM_MODIFY, &self.look());
        // The old picture was in use until now.
        drop(before);
        self.added
    }

    /// Returns whether Windows took the notification.
    pub(super) fn alert(&mut self, title: &str, text: &str) -> bool {
        let large = Picture::new(self.window, SM_CXICON, self.view.state);
        let mut data = self.data();
        data.uFlags = NIF_INFO;
        data.dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON;
        data.hBalloonIcon = large.0;
        fill(&mut data.szInfoTitle, title);
        fill(&mut data.szInfo, text);
        let taken = self.added && send(NIM_MODIFY, &data);
        self.large = Some(large);
        taken
    }

    pub(super) fn remove(&mut self) {
        if std::mem::take(&mut self.added) {
            send(NIM_DELETE, &self.data());
        }
    }

    fn look(&self) -> NOTIFYICONDATAW {
        let mut data = self.data();
        data.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        data.hIcon = self.picture.0;
        fill(&mut data.szTip, &self.view.tooltip);
        data
    }

    fn data(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.window,
            uID: NUMBER,
            hIcon: null_mut(),
            ..Default::default()
        }
    }
}

impl Drop for NotifyIcon {
    fn drop(&mut self) {
        self.remove();
    }
}

fn send(message: NOTIFY_ICON_MESSAGE, data: &NOTIFYICONDATAW) -> bool {
    // SAFETY: The structure is initialized, with its size, and its strings are terminated.
    unsafe { Shell_NotifyIconW(message, data) != 0 }
}

/// Writes the text and its terminator. One that does not fit is cut between two characters and
/// ends with an ellipsis.
fn fill(room: &mut [u16], text: &str) {
    room.fill(0);
    let room_for_text = room.len().saturating_sub(1);
    // A terminator inside would hide the rest.
    let text = || text.chars().filter(|&letter| letter != '\0');
    let fits = text().map(char::len_utf16).sum::<usize>() <= room_for_text;
    let limit = room_for_text.saturating_sub(usize::from(!fits));
    let mut used = 0;
    for letter in text() {
        let end = used + letter.len_utf16();
        if end > limit {
            break;
        }
        letter.encode_utf16(&mut room[used..end]);
        used = end;
    }
    if !fits && used < room_for_text {
        '…'.encode_utf16(&mut room[used..]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filled<const ROOM: usize>(text: &str) -> String {
        // What was there before must not show through.
        let mut room = [0xffff_u16; ROOM];
        fill(&mut room, text);
        let end = room.iter().position(|&unit| unit == 0).unwrap();
        assert!(room[end..].iter().all(|&unit| unit == 0));
        // Fails on half a character.
        String::from_utf16(&room[..end]).unwrap()
    }

    #[test]
    fn a_text_is_cut_between_two_characters() {
        assert_eq!(filled::<6>("abcde"), "abcde");
        assert_eq!(filled::<6>("abcdef"), "abcd…");
        // Two units each: the third does not fit beside the ellipsis.
        assert_eq!(filled::<6>("🦀🦀🦀"), "🦀🦀…");
        assert_eq!(filled::<6>("a🦀🦀🦀"), "a🦀…");
        assert_eq!(filled::<5>("🦀🦀"), "🦀🦀");
        assert_eq!(filled::<6>("è però"), "è pe…");
        assert_eq!(filled::<6>("a\0b"), "ab");
        assert_eq!(filled::<6>(""), "");
        assert_eq!(filled::<1>("abc"), "");
        fill(&mut [], "abc");
    }

    #[test]
    fn the_texts_of_the_structure_take_any_text() {
        for text in ["🦀".repeat(5000), "x".repeat(5000), "\0".repeat(5000)] {
            let units = |text: String| text.encode_utf16().count();
            assert!(units(filled::<128>(&text)) <= 127);
            assert!(units(filled::<64>(&text)) <= 63);
            assert!(units(filled::<256>(&text)) <= 255);
        }
    }

    #[test]
    fn windows_makes_an_icon_of_every_picture() {
        for state in [Tone::Good, Tone::Attention, Tone::Bad, Tone::Off] {
            for side in [SM_CXSMICON, SM_CXICON] {
                assert!(!Picture::new(null_mut(), side, state).0.is_null());
            }
        }
    }
}
