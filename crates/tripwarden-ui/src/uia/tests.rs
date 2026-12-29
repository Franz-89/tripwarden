//! What a reader finds, first in the elements alone and then with a real client of UI Automation
//! on another thread than the window, which stays hidden.
use super::{
    page,
    tree::{Role, Tree},
};
use crate::{
    driver::{Driver, Waker},
    link::Service,
    live::Live,
    metrics, pretend,
    pretended::{Pretended, lists::HIGH},
    screen::{
        Layout, State,
        tests::{Wide, pages},
    },
    view::{
        CheckState, CheckView, Context, Kind, Labels, Language, Model, PageView, Setting,
        StatusView, Timestamp, Tone, UserAct,
    },
    window::Window,
};
use std::{
    sync::{
        Mutex, MutexGuard, PoisonError,
        mpsc::{Receiver, Sender, channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows::Win32::{
    Foundation::HWND,
    System::Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx},
    UI::Accessibility::*,
};
use windows_core::{BSTR, Interface, Ref, Result, implement};
use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, HWND_MESSAGE, PostMessageW, SM_CXMAXTRACK, SM_CYMAXTRACK, SendMessageW,
    SetParent, WM_CLOSE, WM_DPICHANGED,
};

pub(crate) fn labels() -> Labels {
    let nobody = Context {
        user_name: String::new(),
        computer_name: String::new(),
        now: Timestamp(0),
        utc_offset_minutes: 0,
        language: Language::English,
    };
    Model::new(Kind::Window, nobody).labels()
}

/// One element, as a client has it.
#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub(crate) element: IUIAutomationElement,
    pub(crate) role: UIA_CONTROLTYPE_ID,
    pub(crate) name: String,
}

impl Found {
    pub(crate) fn is(&self, role: UIA_CONTROLTYPE_ID, name: &str) -> bool {
        self.role == role && self.name.starts_with(name)
    }

    pub(crate) fn pattern<T: Interface>(&self, pattern: UIA_PATTERN_ID) -> Option<T> {
        // SAFETY: The element is live, and the call checks the type.
        unsafe { self.element.GetCurrentPatternAs(pattern) }.ok()
    }

    pub(crate) fn is_enabled(&self) -> bool {
        // SAFETY: The element is live.
        unsafe { self.element.CurrentIsEnabled() }
            .unwrap()
            .as_bool()
    }

    fn is_offscreen(&self) -> bool {
        // SAFETY: The element is live.
        unsafe { self.element.CurrentIsOffscreen() }
            .unwrap()
            .as_bool()
    }

    fn help(&self) -> String {
        // SAFETY: The element is live.
        String::from_utf16_lossy(&unsafe { self.element.CurrentHelpText() }.unwrap())
    }

    pub(crate) fn invoke(&self) -> Result<()> {
        let pattern: IUIAutomationInvokePattern = self.pattern(UIA_InvokePatternId).unwrap();
        // SAFETY: The pattern is live.
        unsafe { pattern.Invoke() }
    }
}

pub(crate) struct Client(IUIAutomation5);

impl Client {
    pub(crate) fn new() -> Self {
        // SAFETY: The thread belongs to the test and stays in this apartment.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            Self(CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER).unwrap())
        }
    }

    fn window(&self, window: isize) -> IUIAutomationElement {
        // SAFETY: The call accepts any handle.
        unsafe { self.0.ElementFromHandle(HWND(window as _)) }.unwrap()
    }

    /// Everything in the window, in the order in which it is read. Windows adds the title bar.
    pub(crate) fn all(&self, window: isize) -> Vec<Found> {
        let mut found = Vec::new();
        // SAFETY: The elements are live, or say that they are not.
        unsafe {
            let walker = self.0.RawViewWalker().unwrap();
            // Not from the window itself, whose siblings are those of other programs.
            let first = walker.GetFirstChildElement(&self.window(window));
            let mut waiting: Vec<_> = first.into_iter().collect();
            while let Some(element) = waiting.pop() {
                waiting.extend(walker.GetNextSiblingElement(&element).ok());
                let role = element.CurrentControlType();
                // It belongs to Windows, and its buttons can have the names of ours.
                if role == Ok(UIA_TitleBarControlTypeId) {
                    continue;
                }
                waiting.extend(walker.GetFirstChildElement(&element).ok());
                let (Ok(role), Ok(name)) = (role, element.CurrentName()) else {
                    continue;
                };
                found.push(Found {
                    element,
                    role,
                    name: String::from_utf16_lossy(&name),
                });
            }
        }
        found
    }

    pub(crate) fn wait(&self, window: isize, role: UIA_CONTROLTYPE_ID, name: &str) -> Found {
        let mut all = Vec::new();
        until(|| {
            all = self.all(window);
            all.iter().find(|found| found.is(role, name)).cloned()
        })
        .unwrap_or_else(|| {
            let names = all.iter().map(|found| (found.role, &found.name));
            panic!("no {name:?} in {:#?}", names.collect::<Vec<_>>())
        })
    }

    /// What is said aloud from now on.
    pub(crate) fn listen(&self, window: isize) -> Receiver<String> {
        let (sender, heard) = channel();
        let handler: IUIAutomationNotificationEventHandler = Ear(sender).into();
        // SAFETY: The element and the handler are live; the client keeps the handler.
        unsafe {
            let element = self.window(window);
            self.0
                .AddNotificationEventHandler(&element, TreeScope_Element, None, &handler)
                .unwrap();
        }
        heard
    }
}

#[implement(IUIAutomationNotificationEventHandler)]
struct Ear(Sender<String>);

impl IUIAutomationNotificationEventHandler_Impl for Ear_Impl {
    fn HandleNotificationEvent(
        &self,
        _: Ref<IUIAutomationElement>,
        _: NotificationKind,
        _: NotificationProcessing,
        text: &BSTR,
        _: &BSTR,
    ) -> Result<()> {
        let _ = self.0.send(String::from_utf16_lossy(text));
        Ok(())
    }
}

/// `None` when it does not happen in time.
pub(crate) fn until<T>(mut there: impl FnMut() -> Option<T>) -> Option<T> {
    // Long, for a PC that is busy with other things.
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(found) = there() {
            return Some(found);
        }
        if Instant::now() > end {
            return None;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

/// The class of a window has one name in a process: the tests take turns.
pub(crate) fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// UI Automation activates the window that it uses, even a hidden one: here that would take the
/// keyboard from who works at this PC, and tell the window things that a test does not expect.
pub(crate) fn never_active(window: isize) {
    // SAFETY: The window is of this process and nothing of it is kept.
    unsafe { SetParent(window as _, HWND_MESSAGE) };
}

struct Opened {
    window: isize,
    thread: Option<JoinHandle<()>>,
}

impl Opened {
    /// On a thread of its own, about the PC of `pretended`.
    fn new(pretended: &Pretended) -> Self {
        let service = Service::pretended(&pretended.name, &pretended.owner);
        let waker = Waker::default();
        let ours = waker.clone();
        let thread = thread::spawn(move || {
            pretend::dpi(96);
            let mut live = Live::window(service, waker.clone(), None, None).unwrap();
            let (setting, option) = (Setting::Language, 1);
            live.act(UserAct::Choose { setting, option });
            let window = Window {
                title: "test".into(),
                placement: None,
                waker,
                goal: crate::args::Goal::Front,
            };
            window.open(Box::new(live), false).unwrap();
        });
        let window = until(|| Some(ours.window() as isize).filter(|window| *window != 0));
        let window = window.unwrap();
        never_active(window);
        Self {
            window,
            thread: Some(thread),
        }
    }

    fn close(&mut self) -> thread::Result<()> {
        // SAFETY: The message carries no pointer.
        unsafe { PostMessageW(self.window as _, WM_CLOSE, 0, 0) };
        self.thread.take().map_or(Ok(()), JoinHandle::join)
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

fn trees() -> impl Iterator<Item = (Tree, Layout)> {
    let names = [
        "setup.exe".to_owned(),
        "long-name-without-spaces".repeat(300),
        "\u{e8} \u{65e5}\u{672c} \u{1f980} ".repeat(200),
        String::new(),
    ];
    let views = names.into_iter().flat_map(|name| pages(&name));
    views.flat_map(|view| {
        [640.0, 1100.0].map(|width| {
            let layout = Layout::new(&view, width, 720.0, &mut Wide, None).unwrap();
            (page(&view, &layout, &labels()), layout)
        })
    })
}

#[test]
fn every_control_has_an_element_in_its_place() {
    for (tree, layout) in trees() {
        for (target, rect, enabled) in layout.controls(&State::default()) {
            let nodes = tree.nodes().iter();
            let own: Vec<_> = nodes.filter(|node| node.target == Some(target)).collect();
            let [node] = own[..] else {
                panic!("{target:?}: {own:?}");
            };
            assert_eq!((node.rect, node.enabled), (rect, enabled), "{node:?}");
        }
    }
}

#[test]
fn every_text_is_there_whole_and_in_its_place() {
    for (tree, layout) in trees() {
        let mut said = String::new();
        for node in tree.nodes() {
            if node.role == Role::Text {
                assert!(node.rect.height() > 0.0, "{node:?}");
                let parent = tree.parent(node.id).and_then(|id| tree.get(id)).unwrap();
                if parent.role == Role::Group {
                    let (inner, outer) = (node.rect, parent.rect);
                    assert!(inner.top >= outer.top && inner.bottom <= outer.bottom);
                }
            }
            said.push_str(&node.name);
        }
        let plain = |text: &str| text.split_whitespace().collect::<String>();
        let said = plain(&said);
        for piece in layout.blocks.iter().flat_map(|block| &block.texts) {
            let drawn = plain(piece.text.trim_end_matches('…'));
            assert!(said.contains(&drawn), "{drawn}");
        }
    }
}

fn status(headline: &str, notes: &[&str], state: CheckState) -> StatusView {
    StatusView {
        tone: Tone::Good,
        headline: headline.into(),
        notes: notes.iter().map(|&note| note.into()).collect(),
        check: CheckView {
            label: "Label".into(),
            state,
        },
    }
}

#[test]
fn a_check_is_told_when_it_starts_and_ends_and_not_while_it_counts() {
    let running = |done| CheckState::Running {
        done,
        total: 9,
        stop: Some("Stop".into()),
    };
    let news = super::news;
    let ready = status("Fine", &["Old."], CheckState::Ready);
    let first = status("Fine", &["Old."], running(0));
    assert_eq!(news(&ready, &ready), None);
    assert_eq!(news(&ready, &first).as_deref(), Some("Label."));
    assert_eq!(news(&first, &status("Fine", &["Old."], running(5))), None);
    let ended = status("Fine", &["Old.", "Checked"], CheckState::Ready);
    assert_eq!(news(&first, &ended).as_deref(), Some("Checked."));
    let reason = "It is stopped.".to_owned();
    let gone = status("Bad", &[], CheckState::Unavailable { reason });
    assert_eq!(news(&ended, &gone).as_deref(), Some("Bad. It is stopped."));
}

#[test]
fn a_client_reads_the_window_and_uses_it() {
    let _turn = turn();
    let pretended = Pretended::start().unwrap();
    let mut opened = Opened::new(&pretended);
    let (client, window) = (Client::new(), opened.window);
    let view = |page| {
        let service = Service::pretended(&pretended.name, &pretended.owner);
        let mut live = Live::window(service, Waker::default(), None, None).unwrap();
        let (setting, option) = (Setting::Language, 1);
        live.act(UserAct::Choose { setting, option });
        until(|| {
            Driver::woken(&mut live);
            let view = live.view(page);
            let mut cards = view.page.cards();
            // The words get better when the service has told the rest.
            let there = cards.any(|card| card.id == HIGH && card.summary.contains("winupd"));
            drop(cards);
            there.then_some(view)
        })
        .unwrap()
    };
    let expected = view(crate::view::Page::Findings);
    let PageView::Findings(findings) = &expected.page else {
        unreachable!()
    };
    let card = findings.list.cards.iter().find(|card| card.id == HIGH);
    let card = card.unwrap();

    let name = format!("{}. {}", card.title, card.summary);
    let group = client.wait(window, UIA_GroupControlTypeId, &name);
    assert_eq!(group.name, name);
    for tab in &expected.tabs {
        client.wait(window, UIA_TabItemControlTypeId, &tab.label);
    }
    client.wait(window, UIA_ButtonControlTypeId, labels().settings);
    client.wait(window, UIA_StatusBarControlTypeId, "");

    // This is a copy that is not installed: what it cannot do is off, and says why.
    let off = card.buttons.iter().find(|button| button.off.is_some());
    let off = off.unwrap();
    let button = client.wait(window, UIA_ButtonControlTypeId, &off.label);
    assert!(!button.is_enabled());
    assert_eq!(Some(button.help()), off.off);
    let refused = button.invoke().unwrap_err().code().0.cast_unsigned();
    assert_eq!(refused, UIA_E_ELEMENTNOTENABLED);

    let expand: IUIAutomationExpandCollapsePattern =
        group.pattern(UIA_ExpandCollapsePatternId).unwrap();
    // SAFETY: The pattern is live.
    let state = || unsafe { expand.CurrentExpandCollapseState() }.unwrap();
    // The first high risk opens by itself.
    until(|| (state() == ExpandCollapseState_Expanded).then_some(())).unwrap();
    let open = client.all(window).len();
    // SAFETY: As above.
    unsafe { expand.Collapse() }.unwrap();
    assert_eq!(state(), ExpandCollapseState_Collapsed);
    assert!(client.all(window).len() < open - 5);
    // SAFETY: As above.
    unsafe { expand.Expand() }.unwrap();
    // The details are read from the service again.
    until(|| (client.all(window).len() == open).then_some(())).unwrap();
    // SAFETY: As above.
    unsafe { expand.Expand() }.unwrap();
    assert_eq!(state(), ExpandCollapseState_Expanded);

    // The last card is brought in sight, and is then where its element says.
    let all = client.all(window);
    let last = all.iter().rfind(|found| {
        let item: Option<IUIAutomationScrollItemPattern> = found.pattern(UIA_ScrollItemPatternId);
        item.is_some()
    });
    let last = last.unwrap();
    assert!(last.is_offscreen());
    let item: IUIAutomationScrollItemPattern = last.pattern(UIA_ScrollItemPatternId).unwrap();
    // SAFETY: The pattern is live.
    unsafe { item.ScrollIntoView() }.unwrap();
    assert!(!last.is_offscreen());
    // SAFETY: The elements are live.
    unsafe {
        let rect = last.element.CurrentBoundingRectangle().unwrap();
        let around = client.window(window).CurrentBoundingRectangle().unwrap();
        assert!(rect.top >= around.top && rect.bottom <= around.bottom && rect.top < rect.bottom);
    }

    // To the settings, where a theme is chosen.
    client
        .wait(window, UIA_ButtonControlTypeId, labels().settings)
        .invoke()
        .unwrap();
    let dark = client.wait(window, UIA_RadioButtonControlTypeId, "Dark");
    let option: IUIAutomationSelectionItemPattern =
        dark.pattern(UIA_SelectionItemPatternId).unwrap();
    // SAFETY: The pattern is live.
    unsafe {
        assert!(!option.CurrentIsSelected().unwrap().as_bool());
        option.Select().unwrap();
        assert!(option.CurrentIsSelected().unwrap().as_bool());
    }
    let switch = all_of(&client, window, UIA_CheckBoxControlTypeId);
    assert!(!switch.is_empty());
    for switch in switch {
        assert!(
            switch
                .pattern::<IUIAutomationTogglePattern>(UIA_TogglePatternId)
                .is_some()
        );
        assert!(!switch.is_enabled() && !switch.help().is_empty());
    }
    // What was on the other page is gone, and says so.
    // SAFETY: The element is only asked for its name.
    assert!(unsafe { group.element.CurrentName() }.is_err());

    opened.close().unwrap();
    // SAFETY: As above.
    assert!(unsafe { dark.element.CurrentName() }.is_err());
}

fn all_of(client: &Client, window: isize, role: UIA_CONTROLTYPE_ID) -> Vec<Found> {
    let mut all = client.all(window);
    all.retain(|found| found.role == role);
    all
}

#[test]
fn a_client_hears_the_headline_change_once() {
    let _turn = turn();
    let mut pretended = Pretended::start().unwrap();
    let opened = Opened::new(&pretended);
    let client = Client::new();
    client.wait(opened.window, UIA_GroupControlTypeId, "High risk");
    let heard = client.listen(opened.window);
    // Nothing is said only because somebody listens.
    thread::sleep(Duration::from_millis(500));
    while heard.try_recv().is_ok() {}
    pretended.go_away();
    let said = heard.recv_timeout(Duration::from_secs(20)).unwrap();
    let headline = said.split('.').next().unwrap();
    client.wait(opened.window, UIA_TextControlTypeId, headline);
    thread::sleep(Duration::from_millis(500));
    // A client in the same process hears everything twice; one in another process does not.
    let again: Vec<_> = heard.try_iter().collect();
    assert!(
        again.len() <= 1 && again.iter().all(|again| *again == said),
        "{again:?}"
    );
}

#[test]
fn on_another_screen_the_window_takes_the_proposed_place_and_everything_its_size() {
    let _turn = turn();
    let pretended = Pretended::start().unwrap();
    let opened = Opened::new(&pretended);
    let client = Client::new();
    let gear = client.wait(opened.window, UIA_ButtonControlTypeId, labels().settings);
    for dpi in [144, 192, 96_i32] {
        let proposed = RECT {
            left: 50,
            top: 60,
            right: 50 + 900 * dpi / 96,
            bottom: 60 + 600 * dpi / 96,
        };
        let both = (dpi << 16 | dpi) as usize;
        let place = (&raw const proposed) as isize;
        // SAFETY: The rectangle lives through the call; the element is live.
        let (rect, around) = unsafe {
            SendMessageW(opened.window as _, WM_DPICHANGED, both, place);
            let rect = gear.element.CurrentBoundingRectangle().unwrap();
            let window = client.window(opened.window);
            (rect, window.CurrentBoundingRectangle().unwrap())
        };
        assert_eq!(rect.right - rect.left, 34 * dpi / 96, "{dpi}");
        let edges = [around.left, around.top, around.right, around.bottom];
        // Windows makes no window much larger than the screen, which can be a small one, unless
        // our smallest size is.
        // SAFETY: The calls only read two numbers of the system.
        let (across, down) = unsafe {
            (
                GetSystemMetrics(SM_CXMAXTRACK),
                GetSystemMetrics(SM_CYMAXTRACK),
            )
        };
        let least = |size: u32| size.cast_signed() * dpi / 96;
        let across = across.max(least(metrics::MIN_WIDTH));
        let down = down.max(least(metrics::MIN_HEIGHT));
        let expected = [
            proposed.left,
            proposed.top,
            proposed.right.min(proposed.left + across),
            proposed.bottom.min(proposed.top + down),
        ];
        assert_eq!(edges, expected);
        assert!(rect.right <= around.right && rect.top >= around.top);
    }
}
