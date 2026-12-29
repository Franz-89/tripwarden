// Adapted from RustTaskManager, by the same author and under the same licence.
//! The windows for who does not see them: screen readers ask Windows, which asks here. Until one
//! does there is nothing, and what is told is what is drawn.
use crate::{
    metrics::{Dpi, Point},
    screen::Target,
};
use std::{
    mem::size_of,
    ptr::null_mut,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
};
use windows::Win32::{
    Foundation as com,
    UI::Accessibility::{
        ExpandCollapseState_Collapsed, ExpandCollapseState_Expanded, IRawElementProviderSimple,
        NotificationKind_Other, NotificationProcessing_All,
        StructureChangeType_ChildrenInvalidated, ToggleState_Off, ToggleState_On,
        UIA_AutomationFocusChangedEventId, UIA_ExpandCollapseExpandCollapseStatePropertyId,
        UIA_IsEnabledPropertyId, UIA_NamePropertyId, UIA_SelectionItem_ElementSelectedEventId,
        UIA_ToggleToggleStatePropertyId, UiaClientsAreListening, UiaDisconnectProvider,
        UiaRaiseAutomationEvent, UiaRaiseAutomationPropertyChangedEvent, UiaRaiseNotificationEvent,
        UiaRaiseStructureChangedEvent, UiaRect, UiaReturnRawElementProvider, UiaRootObjectId,
    },
};
use windows_core::BSTR;
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::{ClientToScreen, ScreenToClient},
    System::Threading::GetCurrentThreadId,
    UI::WindowsAndMessaging::{
        GUITHREADINFO, GetGUIThreadInfo, GetWindowRect, PostMessageW, SMTO_ABORTIFHUNG,
        SendMessageTimeoutW, WM_APP,
    },
};

mod page;
mod provider;
mod question;
#[cfg(test)]
pub(crate) mod tests;
mod tree;
mod variant;

pub(crate) use page::{news, page};
pub(crate) use question::{question, words};
pub(crate) use tree::{Tree, View};

use tree::{Event, Id, changes};
use variant::OwnedVariant;

/// A reader wants something: the acts wait in the window's own memory, so for another program the
/// message says nothing.
pub(crate) const ACT: u32 = WM_APP + 7;
/// There is something to tell the reader. By then the window is no longer busy with what caused
/// it: a reader that is told something asks back at once.
pub(crate) const TELL: u32 = WM_APP + 8;

/// How long a reader waits for the window to do what it asked.
const PATIENCE_MS: u32 = 500;

/// What a reader can ask for, for the user. The window decides, as for a click.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Act {
    Press(Target),
    Focus(Target),
    /// To have it open, or closed.
    Open(Target, bool),
    /// Down to there, in DIPs.
    Scroll(f32),
}

/// Between the window and what the readers hold, which they ask from any thread and can outlive
/// the window.
pub(crate) struct Bridge {
    window: isize,
    thread: u32,
    alive: AtomicBool,
    dpi: AtomicU32,
    tree: Mutex<Tree>,
    acts: Mutex<Vec<Act>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Bridge {
    fn window(&self) -> HWND {
        self.window as HWND
    }

    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    fn tree(&self) -> MutexGuard<'_, Tree> {
        lock(&self.tree)
    }

    fn dpi(&self) -> Dpi {
        Dpi::new(self.dpi.load(Ordering::Relaxed))
    }

    /// On the screen, in pixels.
    fn place(&self, rect: crate::metrics::Rect) -> UiaRect {
        let (dpi, mut origin) = (self.dpi(), POINT::default());
        // SAFETY: The point is writable, and a window that is gone only makes the call fail.
        unsafe { ClientToScreen(self.window(), &mut origin) };
        let [left, top, right, bottom] =
            [rect.left, rect.top, rect.right, rect.bottom].map(|side| dpi.pixels(side));
        UiaRect {
            left: f64::from(origin.x + left),
            top: f64::from(origin.y + top),
            width: f64::from(right - left),
            height: f64::from(bottom - top),
        }
    }

    fn point(&self, x: f64, y: f64) -> Point {
        let mut point = POINT {
            x: x.round() as i32,
            y: y.round() as i32,
        };
        // SAFETY: The point is writable, and a window that is gone only makes the call fail.
        unsafe { ScreenToClient(self.window(), &mut point) };
        let dpi = self.dpi();
        Point {
            x: dpi.dips(point.x),
            y: dpi.dips(point.y),
        }
    }

    fn around(&self) -> UiaRect {
        let mut rect = RECT::default();
        // SAFETY: The rectangle is writable, and a window that is gone only makes the call fail.
        unsafe { GetWindowRect(self.window(), &mut rect) };
        UiaRect {
            left: f64::from(rect.left),
            top: f64::from(rect.top),
            width: f64::from(rect.right - rect.left),
            height: f64::from(rect.bottom - rect.top),
        }
    }

    /// Whether the keys go to the window.
    fn has_keyboard(&self) -> bool {
        let mut info = GUITHREADINFO {
            cbSize: size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        // SAFETY: The structure is writable and has its size.
        let known = unsafe { GetGUIThreadInfo(self.thread, &mut info) } != 0;
        known && info.hwndFocus == self.window()
    }

    /// Has the window do it. With `wait`, a reader that then asks finds it done.
    fn ask(&self, act: Act, wait: bool) {
        lock(&self.acts).push(act);
        // SAFETY: The messages carry no pointers, and the thread has no preconditions. What a
        // window that does not answer in time was asked for is still in its list.
        unsafe {
            let ours = GetCurrentThreadId() == self.thread;
            let mut answer = 0;
            let (window, flags) = (self.window(), SMTO_ABORTIFHUNG);
            if ours
                || !wait
                || SendMessageTimeoutW(window, ACT, 0, 0, flags, PATIENCE_MS, &mut answer) == 0
            {
                PostMessageW(window, ACT, 0, 0);
            }
        }
    }

    pub(crate) fn view(&self) -> View {
        self.tree().view
    }

    /// Without telling the window.
    #[cfg(test)]
    pub(crate) fn queue(&self, acts: &[Act]) {
        lock(&self.acts).extend_from_slice(acts);
    }

    /// What was asked for since the last time.
    pub(crate) fn acts(&self) -> Vec<Act> {
        std::mem::take(&mut *lock(&self.acts))
    }
}

/// Of the window: what its readers know of it.
#[derive(Default)]
pub(crate) struct Reader {
    /// `None` until one asks.
    bridge: Option<Arc<Bridge>>,
    events: Vec<Event>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        if let Some(bridge) = &self.bridge {
            bridge.alive.store(false, Ordering::Release);
        }
    }
}

impl Reader {
    pub(crate) fn is_there(&self) -> bool {
        self.bridge.is_some()
    }

    /// The first question of a reader. What it finds is in `tree`.
    pub(crate) fn arrive(&mut self, window: HWND, dpi: Dpi, tree: Tree) {
        self.bridge = Some(Arc::new(Bridge {
            window: window as isize,
            // SAFETY: The call has no preconditions.
            thread: unsafe { GetCurrentThreadId() },
            alive: AtomicBool::new(true),
            dpi: AtomicU32::new(dpi.value()),
            tree: Mutex::new(tree),
            acts: Mutex::default(),
        }));
    }

    pub(crate) fn bridge(&self) -> Option<Arc<Bridge>> {
        self.bridge.clone()
    }

    /// The window shows something else.
    pub(crate) fn show(&mut self, next: Tree, dpi: Dpi) {
        let Some(bridge) = &self.bridge else {
            return;
        };
        bridge.dpi.store(dpi.value(), Ordering::Relaxed);
        let mut tree = bridge.tree();
        self.events.extend(changes(&tree, &next));
        let focus = next.focus();
        if tree.focus() != focus {
            self.events.extend(focus.map(Event::Focus));
        }
        *tree = next;
    }

    /// The same things are elsewhere, or the keyboard is.
    pub(crate) fn look(&mut self, view: View) {
        let Some(bridge) = &self.bridge else {
            return;
        };
        let mut tree = bridge.tree();
        let moved = tree.view.focus != view.focus;
        tree.view = view;
        if moved {
            self.events.extend(tree.focus().map(Event::Focus));
        }
    }

    /// The keyboard came to the window.
    pub(crate) fn focus(&mut self) {
        let focus = self
            .bridge
            .as_ref()
            .and_then(|bridge| bridge.tree().focus());
        self.events.extend(focus.map(Event::Focus));
        self.post();
    }

    pub(crate) fn say(&mut self, text: String) {
        self.events.push(Event::Say(text));
    }

    /// Has what happened told, if anything did.
    pub(crate) fn post(&self) {
        if let Some(bridge) = self.bridge.as_ref().filter(|_| !self.events.is_empty()) {
            // SAFETY: The message carries no pointer.
            unsafe { PostMessageW(bridge.window(), TELL, 0, 0) };
        }
    }

    pub(crate) fn news(&mut self) -> Option<News> {
        let events = std::mem::take(&mut self.events);
        let bridge = self.bridge.clone().filter(|_| !events.is_empty())?;
        Some(News { bridge, events })
    }

    /// The window is going.
    pub(crate) fn end(&mut self) -> Option<Arc<Bridge>> {
        self.bridge.take()
    }
}

/// Whether WM_GETOBJECT asks for what is here.
pub(crate) fn is_asked(lparam: LPARAM) -> bool {
    // It is a number of 32 bits, whatever comes above them.
    lparam as i32 == UiaRootObjectId
}

/// The answer to WM_GETOBJECT, given while the window is not busy.
pub(crate) fn answer(bridge: Arc<Bridge>, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let window = com::HWND(bridge.window());
    let root = provider::root(bridge);
    // SAFETY: These are what WM_GETOBJECT brought, and the provider of that window.
    unsafe {
        UiaReturnRawElementProvider(window, com::WPARAM(wparam), com::LPARAM(lparam), &root).0
    }
}

/// To call before the window is destroyed: the readers let go of what they hold.
pub(crate) fn part(bridge: Arc<Bridge>) {
    let window = com::HWND(bridge.window());
    let root = provider::root(Arc::clone(&bridge));
    // SAFETY: Zeros and no provider say that there will be no more of this window, which is still
    // there. Failing only leaves the readers with elements that say they are gone.
    unsafe {
        UiaReturnRawElementProvider(window, com::WPARAM(0), com::LPARAM(0), None);
        let _ = UiaDisconnectProvider(&root);
    }
    bridge.alive.store(false, Ordering::Release);
}

/// What there is to tell.
pub(crate) struct News {
    bridge: Arc<Bridge>,
    events: Vec<Event>,
}

impl News {
    /// To call while the window is not busy: the readers ask back.
    pub(crate) fn tell(self) {
        // SAFETY: The call has no arguments.
        if !unsafe { UiaClientsAreListening() }.as_bool() {
            return;
        }
        for event in self.events {
            // Nobody hearing it changes nothing here.
            let _ = tell(&self.bridge, event);
        }
    }
}

fn tell(bridge: &Arc<Bridge>, event: Event) -> windows_core::Result<()> {
    let node = |id: Id| provider::node(Arc::clone(bridge), id);
    let changed = |id: Id, property, old: OwnedVariant, new: OwnedVariant| {
        // SAFETY: The provider and both values live through the call.
        unsafe {
            UiaRaiseAutomationPropertyChangedEvent(&node(id), property, old.as_raw(), new.as_raw())
        }
    };
    let raise = |id: Id, event| {
        // SAFETY: The provider lives through the call.
        unsafe { UiaRaiseAutomationEvent(&node(id), event) }
    };
    match event {
        Event::Inside(id) => {
            let around: IRawElementProviderSimple =
                id.map_or_else(|| provider::root(Arc::clone(bridge)), node);
            let kind = StructureChangeType_ChildrenInvalidated;
            // SAFETY: This kind of change names no child.
            unsafe { UiaRaiseStructureChangedEvent(&around, kind, null_mut(), 0) }
        }
        Event::Selected(id) => raise(id, UIA_SelectionItem_ElementSelectedEventId),
        Event::Focus(id) => {
            if bridge.has_keyboard() {
                raise(id, UIA_AutomationFocusChangedEventId)
            } else {
                Ok(())
            }
        }
        Event::Name(id, old) => {
            let name = bridge.tree().get(id).map(|node| node.name.clone());
            let new = name.unwrap_or_default();
            let [old, new] = [old, new].map(|name| OwnedVariant::bstr(&name));
            changed(id, UIA_NamePropertyId, old, new)
        }
        Event::Enabled(id, old) => {
            let [old, new] = [old, !old].map(OwnedVariant::bool);
            changed(id, UIA_IsEnabledPropertyId, old, new)
        }
        Event::Open(id, old) => {
            let state = |open| match open {
                true => ExpandCollapseState_Expanded.0,
                false => ExpandCollapseState_Collapsed.0,
            };
            let [old, new] = [old, !old].map(|open| OwnedVariant::i32(state(open)));
            let property = UIA_ExpandCollapseExpandCollapseStatePropertyId;
            changed(id, property, old, new)
        }
        Event::On(id, old) => {
            let state = |on| {
                if on {
                    ToggleState_On.0
                } else {
                    ToggleState_Off.0
                }
            };
            let [old, new] = [old, !old].map(|on| OwnedVariant::i32(state(on)));
            changed(id, UIA_ToggleToggleStatePropertyId, old, new)
        }
        Event::Say(text) => {
            let root = provider::root(Arc::clone(bridge));
            let (kind, order) = (NotificationKind_Other, NotificationProcessing_All);
            let (text, about) = (BSTR::from(text), BSTR::from("Tripwarden"));
            // SAFETY: The provider and the texts live through the call.
            unsafe { UiaRaiseNotificationEvent(&root, kind, order, &text, &about) }
        }
    }
}

/// One text out of several, each with its end.
pub(crate) fn sentences<T: AsRef<str>>(texts: impl IntoIterator<Item = T>) -> String {
    let mut all = String::new();
    for text in texts {
        let text = text.as_ref().trim_end();
        if text.is_empty() {
            continue;
        }
        if !all.is_empty() {
            all.push(' ');
        }
        all.push_str(text);
        if !text.ends_with(['.', '!', '?', ':', '…']) {
            all.push('.');
        }
    }
    all
}
