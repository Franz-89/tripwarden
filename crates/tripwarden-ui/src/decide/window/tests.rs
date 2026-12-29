//! The window itself, hidden, with a reader and with messages like those of Windows. A hidden
//! window is never told to draw, so the tests tell it.
use super::{super::tests as decisions, *};
use crate::{
    pretend,
    pretended::{
        Pretended,
        lists::{HIGH, LINKED},
    },
    screen::{Content, Target},
    uia::{
        Act,
        tests::{Client, Found, never_active, turn, until},
    },
};
use std::{
    cell::RefCell,
    ptr::{null, null_mut},
    sync::{
        Arc, MutexGuard,
        atomic::{AtomicBool, AtomicU32, Ordering::SeqCst},
        mpsc::Receiver,
    },
    thread::JoinHandle,
};
use windows::Win32::UI::Accessibility::{
    IUIAutomationScrollPattern, UIA_ButtonControlTypeId, UIA_E_ELEMENTNOTENABLED,
    UIA_PaneControlTypeId, UIA_ScrollPatternId, UIA_TextControlTypeId,
};
use windows_sys::Win32::Foundation::RECT;

/// What a window of a test is told instead of what is so.
#[derive(Default)]
struct Pretence {
    front: AtomicBool,
    broken: AtomicBool,
    /// How many times it tried to draw while it could not.
    tries: AtomicU32,
}

thread_local! {
    static PRETENCE: RefCell<Option<Arc<Pretence>>> = const { RefCell::new(None) };
}

pub(super) fn front() -> Option<bool> {
    PRETENCE.with_borrow(|now| now.as_ref().map(|now| now.front.load(SeqCst)))
}

pub(super) fn is_broken() -> bool {
    PRETENCE.with_borrow(|now| {
        let broken = now.as_ref().filter(|now| now.broken.load(SeqCst));
        broken.is_some_and(|now| {
            now.tries.fetch_add(1, SeqCst);
            true
        })
    })
}

struct Opened {
    window: isize,
    pretence: Arc<Pretence>,
    thread: Option<JoinHandle<Closed>>,
    _turn: MutexGuard<'static, ()>,
}

impl Opened {
    /// In front, on a screen of 96 DPI.
    fn new(task: Task, show: SHOW_WINDOW_CMD) -> Self {
        let turn = turn();
        let pretence = Arc::new(Pretence::default());
        pretence.front.store(true, SeqCst);
        let ours = Arc::clone(&pretence);
        let thread = thread::spawn(move || {
            PRETENCE.set(Some(ours));
            pretend::dpi(96);
            let painter = Painter::with_fonts_of_windows().unwrap();
            open(task, ThemePreference::Light, painter, show).unwrap()
        });
        let window = until(find).unwrap();
        if show == SW_HIDE {
            never_active(window);
            let ours = tested_proc as *const () as isize;
            // SAFETY: The function has the type of a window procedure, and knows the messages
            // of the one that it takes the place of.
            unsafe { SetWindowLongPtrW(window as HWND, GWLP_WNDPROC, ours) };
        }
        let opened = Self {
            window,
            pretence,
            thread: Some(thread),
            _turn: turn,
        };
        // The window is asked for things only when it is ready.
        until(|| (opened.send(WM_NULL, 0, 0) == 0 && opened.is_ready()).then_some(())).unwrap();
        opened
    }

    fn is_ready(&self) -> bool {
        // SAFETY: The call reads a number of a window of this process, which is not used.
        unsafe { GetWindowLongPtrW(self.window as HWND, GWLP_USERDATA) != 0 }
    }

    fn send(&self, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        // SAFETY: The pointers in these messages, if any, live through the call.
        unsafe { SendMessageW(self.window as HWND, message, wparam, lparam) }
    }

    fn draw(&self) {
        self.send(WM_PAINT, 0, 0);
    }

    fn activate(&self, state: u32) {
        self.send(WM_ACTIVATE, state as WPARAM, OURS);
    }

    fn size(&self, width: i32, height: i32) {
        let flags = SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE;
        // SAFETY: The window is of this process.
        unsafe { SetWindowPos(self.window as HWND, null_mut(), 0, 0, width, height, flags) };
        self.draw();
    }

    fn ended(mut self) -> Closed {
        self.thread.take().unwrap().join().unwrap()
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            // SAFETY: The message carries no pointer.
            unsafe { PostMessageW(self.window as HWND, WM_CLOSE, 0, 0) };
            let _ = thread.join();
        }
    }
}

/// While the app is busy, a reader asks for the acts at `lparam` and then, with a `wparam`, the
/// window is told to close: as when Windows sends a message in the middle of another.
const BUSY: u32 = WM_APP + 50;
/// In `lparam`: it is the test that says who is active. What happens on this PC in the meantime
/// is not for the window.
const OURS: LPARAM = 1;

extern "system" fn tested_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_ACTIVATE && lparam != OURS {
        return 0;
    }
    if message != BUSY {
        return window_proc(window, message, wparam, lparam);
    }
    // SAFETY: Only `Opened::busy` sends this, and waits.
    let acts = unsafe { &*(lparam as *const Vec<Act>) };
    with_app(window, |app| {
        app.reader.bridge().unwrap().queue(acts);
        // SAFETY: The messages carry no pointers.
        unsafe {
            SendMessageW(window, uia::ACT, 0, 0);
            if wparam != 0 {
                SendMessageW(window, WM_CLOSE, 0, 0);
            }
        }
    });
    0
}

impl Opened {
    fn busy(&self, acts: &[Act], close: bool) {
        let acts = acts.to_vec();
        self.send(BUSY, close.into(), (&raw const acts) as LPARAM);
    }
}

/// The window of this process.
fn find() -> Option<isize> {
    let class: Vec<u16> = CLASS.encode_utf16().chain([0]).collect();
    let mut window = null_mut();
    loop {
        let mut owner = 0;
        // SAFETY: The name is terminated and null stands for every title; the output is writable.
        unsafe {
            window = FindWindowExW(null_mut(), window, class.as_ptr(), null());
            GetWindowThreadProcessId(window, &mut owner);
        }
        if window.is_null() {
            return None;
        }
        if owner == std::process::id() {
            return Some(window as isize);
        }
    }
}

/// The question about `finding`, which changed since the user saw it.
fn changed(pretended: &Pretended, finding: u64) -> Task {
    let old = decisions::act(pretended, finding, &[0, 1]);
    pretended.pc().touch(finding);
    decisions::task(pretended, old)
}

fn button(client: &Client, opened: &Opened, name: &str) -> Found {
    client.wait(opened.window, UIA_ButtonControlTypeId, name)
}

fn scroll_to_the_end(client: &Client, opened: &Opened) {
    let panes = client.all(opened.window);
    let mut panes = panes
        .iter()
        .filter(|found| found.role == UIA_PaneControlTypeId);
    let scroll: IUIAutomationScrollPattern = panes
        .find_map(|pane| pane.pattern(UIA_ScrollPatternId))
        .unwrap();
    // SAFETY: The pattern is live.
    unsafe { scroll.SetScrollPercent(-1.0, 100.0) }.unwrap();
}

/// Without what a client in the same process hears twice.
fn hear(heard: &Receiver<String>, last: &str) -> String {
    loop {
        let said = heard.recv_timeout(Duration::from_secs(20)).unwrap();
        if said != last {
            return said;
        }
    }
}

const REFUSED: Option<u32> = Some(UIA_E_ELEMENTNOTENABLED);

fn press(button: &Found) -> Option<u32> {
    let error = button.invoke().err()?;
    Some(error.code().0.cast_unsigned())
}

#[test]
fn a_reader_gets_the_whole_question_and_confirms_only_as_a_click_does() {
    let pretended = Pretended::start().unwrap();
    let task = changed(&pretended, HIGH);
    let asked = decisions::asked(&task);
    let confirm = asked.confirm.clone().unwrap();
    let opened = Opened::new(task, SW_HIDE);
    opened.size(480, 260);
    let client = Client::new();

    // The words of the question, in its order.
    let expected = uia::words(&Content::Asking(&asked));
    assert_eq!(Some(&expected[0]), asked.changed.as_ref());
    let all = client.all(opened.window);
    let texts = all
        .iter()
        .filter(|found| found.role == UIA_TextControlTypeId);
    let texts: Vec<_> = texts.map(|found| found.name.clone()).collect();
    assert_eq!(texts, expected);

    // It is in front and it is time, but its end was not in sight.
    let ok = button(&client, &opened, &confirm);
    thread::sleep(TOO_SOON + Duration::from_millis(200));
    assert!(!ok.is_enabled());
    assert_eq!(press(&ok), REFUSED);
    scroll_to_the_end(&client, &opened);
    assert_eq!(press(&ok), REFUSED, "not drawn yet");
    opened.draw();
    until(|| ok.is_enabled().then_some(())).unwrap();

    // Something else comes to the front, and Windows does not even say so.
    opened.pretence.front.store(false, SeqCst);
    // UI Automation moves the keyboard there first, which is enough for the window to look.
    assert_eq!(press(&ok), REFUSED);
    until(|| (!ok.is_enabled()).then_some(())).unwrap();
    assert_eq!(decisions::changes(&pretended), 0);

    // Back in front, it waits again.
    opened.activate(WA_INACTIVE);
    opened.pretence.front.store(true, SeqCst);
    opened.activate(WA_ACTIVE);
    assert_eq!(press(&ok), REFUSED);
    until(|| ok.is_enabled().then_some(())).unwrap();
    assert_eq!(decisions::changes(&pretended), 0);

    let heard = client.listen(opened.window);
    assert_eq!(press(&ok), None);
    let working = hear(&heard, "");
    assert!(working.starts_with("Working"), "{working}");
    let outcome = hear(&heard, &working);
    let close = button(&client, &opened, "Close");
    let title = client.all(opened.window);
    let title = title
        .iter()
        .find(|found| found.role == UIA_TextControlTypeId);
    assert!(outcome.starts_with(&title.unwrap().name), "{outcome}");
    assert_eq!(decisions::changes(&pretended), 1);
    assert_eq!(press(&close), None);
    let closed = opened.ended();
    assert_eq!(closed.end, End::Done);
    assert!(closed.untold.is_none());
    // SAFETY: The element is only asked for its name.
    assert!(unsafe { close.element.CurrentName() }.is_err());
}

/// A question that can be confirmed now.
fn ready(pretended: &Pretended) -> Opened {
    let task = decisions::task(pretended, decisions::act(pretended, LINKED, &[1]));
    let confirm = decisions::asked(&task).confirm.unwrap();
    let opened = Opened::new(task, SW_HIDE);
    let client = Client::new();
    let ok = button(&client, &opened, &confirm);
    opened.draw();
    until(|| ok.is_enabled().then_some(())).unwrap();
    opened
}

const CONFIRM: Act = Act::Press(Target::Confirm);
const CANCEL: Act = Act::Press(Target::Cancel);

#[test]
fn nothing_that_waits_is_confirmed_after_the_way_out() {
    for (acts, close) in [(&[CANCEL, CONFIRM][..], false), (&[CONFIRM][..], true)] {
        let pretended = Pretended::start().unwrap();
        let opened = ready(&pretended);
        opened.busy(acts, close);
        until(|| opened.thread.as_ref()?.is_finished().then_some(())).unwrap();
        assert_eq!(opened.ended().end, End::Cancelled);
        assert_eq!(decisions::changes(&pretended), 0);
    }
}

#[test]
fn an_act_that_waited_is_judged_when_it_runs() {
    let pretended = Pretended::start().unwrap();
    let opened = ready(&pretended);
    // The app is busy, and something else is in front when it no longer is.
    opened.pretence.front.store(false, SeqCst);
    opened.busy(&[CONFIRM], false);
    opened.send(WM_NULL, 0, 0);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(decisions::changes(&pretended), 0);
    // It is not kept for later either.
    opened.pretence.front.store(true, SeqCst);
    opened.activate(WA_ACTIVE);
    thread::sleep(TOO_SOON + Duration::from_millis(300));
    opened.send(uia::ACT, 0, 0);
    thread::sleep(Duration::from_millis(300));
    assert_eq!(decisions::changes(&pretended), 0);

    // Now it can be done, without any other message to remind the window.
    opened.busy(&[CONFIRM], false);
    until(|| (decisions::changes(&pretended) == 1).then_some(())).unwrap();
}

#[test]
fn on_another_screen_the_question_is_read_again() {
    let pretended = Pretended::start().unwrap();
    let task = changed(&pretended, HIGH);
    let confirm = decisions::asked(&task).confirm.unwrap();
    let opened = Opened::new(task, SW_HIDE);
    opened.size(480, 260);
    let client = Client::new();
    let ok = button(&client, &opened, &confirm);
    let mut before = 0;
    for dpi in [144, 192, 96_u32] {
        scroll_to_the_end(&client, &opened);
        opened.draw();
        until(|| ok.is_enabled().then_some(())).unwrap();
        // Going back up does not take away what was read.
        opened.send(WM_KEYDOWN, 0x24, 0);
        opened.draw();
        assert!(ok.is_enabled());

        let side = |dips: u32| (dips * dpi / 96).cast_signed();
        let proposed = RECT {
            left: 50,
            top: 60,
            right: 50 + side(480),
            bottom: 60 + side(260),
        };
        let both = (dpi << 16 | dpi) as WPARAM;
        opened.send(WM_DPICHANGED, both, (&raw const proposed) as LPARAM);
        opened.draw();
        let mut place = RECT::default();
        // SAFETY: The rectangle is writable.
        unsafe { GetWindowRect(opened.window as HWND, &mut place) };
        let edges = |rect: RECT| [rect.left, rect.top, rect.right, rect.bottom];
        assert_eq!(edges(place), edges(proposed));
        thread::sleep(TOO_SOON + Duration::from_millis(200));
        assert_eq!(press(&ok), REFUSED, "{dpi}");

        // SAFETY: The element is live.
        let rect = unsafe { ok.element.CurrentBoundingRectangle() }.unwrap();
        let tall = rect.bottom - rect.top;
        assert_eq!(tall, side(32));
        assert_ne!(tall, std::mem::replace(&mut before, tall));
    }
    assert_eq!(decisions::changes(&pretended), 0);
}

/// Has the window draw, in vain, until it ends.
fn give_up(opened: Opened) -> Closed {
    opened.pretence.broken.store(true, SeqCst);
    until(|| {
        opened.draw();
        opened.thread.as_ref()?.is_finished().then_some(())
    })
    .unwrap();
    opened.ended()
}

#[test]
fn a_question_that_cannot_be_drawn_ends_as_failed() {
    let pretended = Pretended::start().unwrap();
    let task = decisions::task(&pretended, decisions::act(&pretended, LINKED, &[1]));
    let closed = give_up(Opened::new(task, SW_HIDE));
    assert_eq!(closed.end, End::Failed);
    assert!(matches!(closed.untold, Some(Untold::Question)));
    assert_eq!(decisions::changes(&pretended), 0);
}

#[test]
fn an_outcome_that_cannot_be_drawn_is_told_as_it_is() {
    let pretended = Pretended::start().unwrap();
    let task = decisions::task(&pretended, decisions::act(&pretended, LINKED, &[1]));
    let confirm = decisions::asked(&task).confirm.unwrap();
    let opened = Opened::new(task, SW_HIDE);
    opened.draw();
    let client = Client::new();
    let ok = button(&client, &opened, &confirm);
    scroll_to_the_end(&client, &opened);
    opened.draw();
    until(|| ok.is_enabled().then_some(())).unwrap();
    assert_eq!(press(&ok), None);
    button(&client, &opened, "Close");
    let closed = give_up(opened);
    assert_eq!(closed.end, End::Done);
    let Some(Untold::Outcome(outcome)) = closed.untold else {
        panic!("nothing to tell");
    };
    assert_eq!(outcome.steps.len(), 1);
    assert_eq!(decisions::changes(&pretended), 1);
}

/// `cargo test -p tripwarden-ui --lib -- --ignored a_window_in_sight`
#[test]
#[ignore = "shows a window for a second"]
fn a_window_in_sight_that_cannot_draw_tries_a_few_times() {
    let pretended = Pretended::start().unwrap();
    let task = decisions::task(&pretended, decisions::act(&pretended, LINKED, &[1]));
    let opened = Opened::new(task, SW_SHOWNORMAL);
    opened.pretence.broken.store(true, SeqCst);
    window::invalidate(opened.window as HWND);
    let pretence = Arc::clone(&opened.pretence);
    let started = Instant::now();
    let closed = opened.ended();
    assert!(matches!(closed.untold, Some(Untold::Question)));
    let took = started.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    let tries = pretence.tries.load(SeqCst);
    assert!((1..=2 * MOST_FAILURES).contains(&tries), "{tries}");
}
