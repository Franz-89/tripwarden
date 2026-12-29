//! Between the window and whoever knows the facts.
use crate::{
    theme::ThemePreference,
    view::{List, Page, ScreenView, Setting},
};
use std::sync::{
    Arc, Mutex, PoisonError,
    atomic::{AtomicBool, AtomicIsize, Ordering},
};
use windows_sys::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{PostMessageW, WM_APP},
};

/// What the user did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Show(Page),
    /// The window was opened on this finding: its card opens, and the group it is in.
    Find(u64),
    /// Opens or closes a card.
    Card {
        page: Page,
        card: u64,
        open: bool,
    },
    /// Opens or closes the informative findings.
    Group {
        open: bool,
    },
    CheckNow,
    StopCheck,
    LoadMore(List),
    Press {
        page: Page,
        card: u64,
        button: u32,
    },
    Choose {
        setting: Setting,
        option: usize,
    },
    Switch {
        setting: Setting,
        on: bool,
    },
}

/// Who drives the window. Everything is called on the window's thread and must return at once:
/// slow work belongs to another thread, which answers through a [`Mailbox`].
pub trait Driver {
    fn act(&mut self, act: Act);

    /// Something woke the window. Returns whether the views may have changed.
    fn woken(&mut self) -> bool;

    fn view(&self, page: Page) -> ScreenView;

    fn theme(&self) -> ThemePreference;
}

pub(crate) const WAKE: u32 = WM_APP + 1;

/// Wakes the window from any thread, also before it opens and after it closes.
#[derive(Clone, Default)]
pub struct Waker(Arc<WakerState>);

#[derive(Default)]
struct WakerState {
    window: AtomicIsize,
    /// A message is on its way: one is enough, however many wakes.
    pending: AtomicBool,
}

impl Waker {
    pub fn wake(&self) {
        if !self.0.pending.swap(true, Ordering::SeqCst) {
            self.post();
        }
    }

    fn post(&self) {
        let window = self.0.window.load(Ordering::SeqCst);
        // SAFETY: PostMessageW accepts any window handle, also one that is gone, and the message
        // carries no pointer.
        if window != 0 && unsafe { PostMessageW(window as HWND, WAKE, 0, 0) } == 0 {
            self.0.pending.store(false, Ordering::SeqCst);
        }
    }

    pub(crate) fn attach(&self, window: HWND) {
        self.0.window.store(window as isize, Ordering::SeqCst);
        if self.0.pending.load(Ordering::SeqCst) {
            self.post();
        }
    }

    pub(crate) fn detach(&self) {
        self.0.window.store(0, Ordering::SeqCst);
    }

    /// To call before reading the news, so that what arrives meanwhile wakes again.
    pub(crate) fn answered(&self) {
        self.0.pending.store(false, Ordering::SeqCst);
    }
}

/// Values for the driver from other threads, each of which wakes the window.
pub struct Mailbox<T> {
    letters: Arc<Mutex<Vec<T>>>,
    waker: Waker,
}

impl<T> Clone for Mailbox<T> {
    fn clone(&self) -> Self {
        Self {
            letters: Arc::clone(&self.letters),
            waker: self.waker.clone(),
        }
    }
}

impl<T> Mailbox<T> {
    pub fn new(waker: Waker) -> Self {
        Self {
            letters: Arc::default(),
            waker,
        }
    }

    pub fn send(&self, letter: T) {
        self.letters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(letter);
        self.waker.wake();
    }

    pub(crate) fn waker(&self) -> &Waker {
        &self.waker
    }

    /// Everything that arrived, oldest first.
    pub fn take(&self) -> Vec<T> {
        std::mem::take(&mut *self.letters.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn letters_from_threads_all_arrive() {
        let mailbox = Mailbox::new(Waker::default());
        let threads: Vec<_> = (0..4)
            .map(|thread| {
                let mailbox = mailbox.clone();
                std::thread::spawn(move || (0..100).for_each(|n| mailbox.send((thread, n))))
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let letters = mailbox.take();
        assert_eq!(letters.len(), 400);
        for thread in 0..4 {
            let sent = letters.iter().filter(|letter| letter.0 == thread);
            assert!(sent.map(|letter| letter.1).eq(0..100));
        }
        assert!(mailbox.take().is_empty());
        // Nobody is there to wake: the wake waits for the window.
        assert!(mailbox.waker.0.pending.load(Ordering::SeqCst));
    }
}
