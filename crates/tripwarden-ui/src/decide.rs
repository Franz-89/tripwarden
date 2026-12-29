//! The process that asks the user for a decision, with the rights to have it carried out. Nothing
//! that a program with fewer rights can write is taken as true here: what is shown is read again
//! from the service, and what is asked of it is made from that.
use crate::{Painter, link::Service, preferences::Preferences, reader, screen::Measure};
use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
    time::Duration,
};
use tripwarden_protocol::{Request, Response};
use tripwarden_view::{
    Decision, Failed, Fresh, Kind, Language, Model, Outcome, Theme, Tone, confirmation, not_shown,
    outcome, read_fresh, request,
};
use tripwarden_win::pipe::ClientError;
use windows_core::Result;
use windows_sys::{
    Win32::{
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
        UI::WindowsAndMessaging::{
            MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_SETFOREGROUND, MessageBoxW,
        },
    },
    w,
};

mod dialog;
mod message;
#[cfg(test)]
mod tests;
mod window;

use dialog::{Dialog, Stage, Words};
use window::{Closed, Untold};

/// For each thing read before the user is asked.
const READING: Duration = Duration::from_secs(20);
/// The service gives up long before, and says so: this is for one that hangs.
const DOING: Duration = Duration::from_secs(60 * 60);

/// How the window looks and speaks: the only things that a file may say.
#[derive(Clone, Copy, Debug)]
pub struct Look {
    pub theme: Theme,
    pub language: Language,
}

impl Look {
    /// What the user chose in the window. The environment is not looked at.
    pub fn chosen() -> Self {
        let folder = crate::preferences::known_folder();
        let kept = folder.as_deref().map(Preferences::read).unwrap_or_default();
        Self {
            theme: kept.theme,
            language: kept.language.unwrap_or_else(reader::language_of_windows),
        }
    }
}

/// How it went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Done,
    /// The user did not want it: nothing was asked of the service.
    Cancelled,
    /// Not done, not all done, or not known.
    Failed,
}

impl End {
    fn of(outcome: &Outcome) -> Self {
        match outcome.tone {
            Tone::Good => Self::Done,
            _ => Self::Failed,
        }
    }
}

/// Shows what `decision` would do now, and has it done if the user confirms.
pub fn run(service: Service, decision: Decision, look: Look) -> Result<End> {
    let painter = Painter::with_fonts_of_windows();
    open(service, decision, look, painter, window::run, message_box)
}

fn open(
    service: Service,
    decision: Decision,
    look: Look,
    painter: Result<Painter>,
    show: impl FnOnce(Task, Theme, Painter) -> Result<Closed>,
    tell: impl FnOnce(&str, End),
) -> Result<End> {
    // With other fonts the question could say anything.
    let Ok(painter) = painter else {
        tell(unseen(look.language), End::Failed);
        return Ok(End::Failed);
    };
    // There is no window until there is something to say.
    let task = Task::read(service, decision, look.language);
    let Closed { end, untold } = show(task, look.theme, painter)?;
    match untold {
        Some(Untold::Question) => tell(unseen(look.language), end),
        Some(Untold::Outcome(outcome)) => tell(&message::short(&outcome), end),
        None => {}
    }
    Ok(end)
}

/// `tripwarden-view` has no words for this.
fn unseen(language: Language) -> &'static str {
    match language {
        Language::Italian => {
            "I caratteri di Windows non si possono usare, quindi la richiesta di conferma \
             non può essere mostrata. Non è stato fatto niente."
        }
        Language::English => {
            "The fonts of Windows cannot be used, so the question cannot be shown. \
             Nothing was done."
        }
    }
}

/// Drawn by Windows, and with nothing to decide.
fn message_box(text: &str, end: End) {
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let icon = match end {
        End::Done => MB_ICONINFORMATION,
        End::Cancelled | End::Failed => MB_ICONERROR,
    };
    let style = MB_OK | icon | MB_SETFOREGROUND;
    // SAFETY: Both strings are NUL terminated and live through the call.
    unsafe { MessageBoxW(null_mut(), text.as_ptr(), w!("Tripwarden"), style) };
}

/// Whether this process has the rights of an administrator.
pub fn is_elevated() -> bool {
    let mut token = null_mut();
    // SAFETY: the pseudo handle needs no closing; `token` receives a new handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    // SAFETY: the handle is new and owned here.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION::default();
    let mut length = 0;
    // SAFETY: the output is as long as stated.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    };
    read != 0 && elevation.TokenIsElevated != 0
}

/// A decision, and what it is about as the service had it when asked.
#[derive(Clone)]
struct Task {
    service: Service,
    decision: Decision,
    language: Language,
    fresh: std::result::Result<Fresh, Failed>,
}

impl Task {
    fn read(service: Service, decision: Decision, language: Language) -> Self {
        let fresh = service.connect().map_err(failed).and_then(|mut client| {
            read_fresh(&decision, |request| {
                client.call(request, READING).map_err(failed)
            })
        });
        Self {
            service,
            decision,
            language,
            fresh,
        }
    }

    fn first_stage(&self) -> Stage {
        match &self.fresh {
            Ok(fresh) => Stage::Asking(confirmation(&self.decision, fresh, self.language)),
            Err(_) => Stage::Over(not_shown(self.language)),
        }
    }

    fn dialog(&self, size: (f32, f32), measure: &mut dyn Measure) -> Result<Dialog> {
        Dialog::new(self.first_stage(), words(self.language), size, measure)
    }

    /// Exactly what was shown, or nothing.
    fn request(&self) -> Option<Request> {
        request(&self.decision, self.fresh.as_ref().ok()?)
    }

    /// Without a thread to ask on.
    fn unanswered(&self) -> Outcome {
        outcome(&self.decision, &Err(Failed::NoAnswer), self.language)
    }

    /// Takes as long as the service does. The connection is a new one: the service closes one
    /// that is silent for as long as it takes to read.
    fn carry_out(&self, request: Request) -> Outcome {
        let answer: std::result::Result<Response, Failed> = self
            .service
            .connect()
            .and_then(|mut client| client.call(request, DOING))
            .map_err(failed);
        outcome(&self.decision, &answer, self.language)
    }
}

fn failed(error: ClientError) -> Failed {
    match error {
        ClientError::Frame(_) => Failed::Unreadable,
        ClientError::Io(error) if error.kind() == io::ErrorKind::InvalidData => Failed::Unreadable,
        _ => Failed::NoAnswer,
    }
}

fn words(language: Language) -> Words {
    let reader = reader::context(Some(language));
    Words {
        // `tripwarden-view` has no words for the time in which a decision is carried out.
        working: match language {
            Language::Italian => "In corso…",
            Language::English => "Working…",
        },
        close: Model::new(Kind::Window, reader).labels().close,
    }
}
