//! Hands a decision to the copy of this program that Windows starts with the rights to carry it
//! out, after asking the user. Only that copy asks the service for anything.
use crate::driver::{Mailbox, Waker};
use std::{
    mem::size_of,
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Path, PathBuf},
    ptr::null,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
use tripwarden_view::{Decision, Input};
use tripwarden_win::access::unchangeable;
use windows_sys::{
    Win32::{
        Foundation::HWND,
        System::{
            Com::{
                COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
            },
            Threading::{INFINITE, WaitForSingleObject},
        },
        UI::{
            Shell::{
                SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
                ShellExecuteExW,
            },
            WindowsAndMessaging::SW_SHOWNORMAL,
        },
    },
    w,
};

/// Before the words of a decision.
pub(crate) const DECIDE: &str = "--decide";

/// How decisions are asked for.
#[derive(Clone)]
pub struct Asker {
    program: PathBuf,
    arguments: Vec<String>,
    /// The program is looked at again before each start.
    installed: bool,
    /// One at a time: a second click must not ask twice.
    asking: Arc<AtomicBool>,
}

impl Asker {
    /// This program, when nobody but an administrator can have changed it: the user is about to
    /// give it the rights of one.
    pub fn installed() -> Option<Self> {
        let program = unchangeable(&std::env::current_exe().ok()?).ok()?;
        Some(Self {
            installed: true,
            ..Self::example(program, &[])
        })
    }

    /// Another program, wherever it is, that takes `arguments` first: for the examples.
    pub fn example(program: PathBuf, arguments: &[&str]) -> Self {
        Self {
            program,
            arguments: arguments.iter().map(|word| (*word).into()).collect(),
            installed: false,
            asking: Arc::default(),
        }
    }

    /// Asks on a thread of its own, which waits until the user is done and says so in `letters`.
    pub(crate) fn ask(&self, decision: &Decision, letters: Mailbox<Input>) {
        if self.asking.swap(true, Ordering::SeqCst) {
            return;
        }
        let asker = self.clone();
        let words = decision.to_args();
        let waker = letters.waker().clone();
        let asking = Arc::clone(&self.asking);
        let end = move |letters: &Mailbox<Input>| {
            asking.store(false, Ordering::SeqCst);
            letters.send(Input::DecisionOver);
        };
        let (last, letters_too) = (end.clone(), letters.clone());
        let started = thread::Builder::new()
            .name("decision".into())
            .spawn(move || {
                // A refusal, here or by the user, is an answer like the others.
                if let Some(process) = asker.start(&words, &waker) {
                    // SAFETY: the handle is open.
                    unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) };
                }
                end(&letters);
            });
        if started.is_err() {
            last(&letters_too);
        }
    }

    fn start(&self, words: &[String], waker: &Waker) -> Option<OwnedHandle> {
        if self.installed && unchangeable(&self.program).ok()? != self.program {
            return None;
        }
        let first = self.arguments.iter().map(String::as_str);
        let parameters = parameters(first.chain([DECIDE]), words)?;
        elevated(&self.program, &parameters, waker.window())
    }
}

/// `None` for a word that would need quotes: no decision has one.
fn parameters<'a>(first: impl Iterator<Item = &'a str>, words: &'a [String]) -> Option<String> {
    let plain = |word: &String| {
        let mut bytes = word.bytes();
        !word.is_empty()
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b',' | b'-' | b'_'))
    };
    if !words.iter().all(plain) {
        return None;
    }
    let all: Vec<&str> = first.chain(words.iter().map(String::as_str)).collect();
    Some(all.join(" "))
}

/// `None` when Windows or the user refused.
fn elevated(program: &Path, parameters: &str, owner: HWND) -> Option<OwnedHandle> {
    let folder = program.parent().filter(|_| program.is_absolute())?;
    let wide = |text: &std::ffi::OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
    let (file, folder, parameters) = (
        wide(program.as_os_str()),
        wide(folder.as_os_str()),
        wide(parameters.as_ref()),
    );
    let mut asked = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        // Without a message of its own when it does not start, and complete on return: the
        // thread has no message loop.
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI,
        hwnd: owner,
        lpVerb: w!("runas"),
        lpFile: file.as_ptr(),
        lpParameters: parameters.as_ptr(),
        lpDirectory: folder.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: the strings are terminated and outlive the call, the structure has its size, and
    // what COM was given on this thread is given back.
    unsafe {
        let mode = COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE;
        let com = CoInitializeEx(null(), mode as u32);
        let started = ShellExecuteExW(&mut asked);
        if com >= 0 {
            CoUninitialize();
        }
        (started != 0 && !asked.hProcess.is_null())
            .then(|| OwnedHandle::from_raw_handle(asked.hProcess))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tripwarden_protocol::Setting;

    #[test]
    fn only_the_words_of_a_decision_are_passed() {
        let decision = Decision::Act {
            finding: 12,
            revision: 7,
            actions: vec![0, 1],
        };
        let of = |words: &[String]| parameters([DECIDE].into_iter(), words);
        assert_eq!(
            of(&decision.to_args()).as_deref(),
            Some("--decide act 12 7 1,2")
        );
        for decision in [
            Decision::Dismiss {
                finding: 1,
                revision: 2,
            },
            Decision::Undo {
                run: 1,
                steps: vec![0],
            },
            Decision::Restore { item: 4 },
            Decision::Set(Setting::ObserveOnly(false)),
        ] {
            assert!(of(&decision.to_args()).is_some(), "{decision:?}");
        }
        for strange in ["", " ", "a b", "\"", "a\"b", "&", "è", "\\", "%PATH%"] {
            assert_eq!(of(&[strange.into()]), None, "{strange:?}");
        }
    }

    #[test]
    fn a_copy_that_the_user_can_change_does_not_ask() {
        // This test was just built by the user.
        assert!(Asker::installed().is_none());
    }
}
