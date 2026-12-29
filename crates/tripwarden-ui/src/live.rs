//! The model with a service, a clock and a user: it carries out what the model asks for. The
//! window and the icon each have one, on their own thread; whatever takes time is on others,
//! which answer through a [`Mailbox`].
use crate::{
    ask::Asker,
    driver::{Driver, Mailbox, Waker},
    link::{Link, Service},
    preferences::Preferences,
    reader,
    tray::{TrayDriver, TrayHandle},
};
use std::{
    io,
    path::PathBuf,
    time::{Duration, Instant},
};
use tripwarden_view::{
    Context, Effect, Input, Kind, Labels, Model, Page, Preference, ScreenView, Theme, TrayView,
    UserAct,
};

pub struct Live {
    model: Model,
    link: Link,
    letters: Mailbox<Input>,
    /// Where notifications and changes of the icon go.
    icon: Option<TrayHandle>,
    asker: Option<Asker>,
    /// Where what the user chose is kept.
    folder: Option<PathBuf>,
    kept: Preferences,
    /// Who reads, as the model was last told.
    reader: Context,
    changed: bool,
}

impl Live {
    /// For the window that `waker` wakes. Without an `asker` no decision is offered, and the
    /// buttons say why.
    pub fn window(
        service: Service,
        waker: Waker,
        folder: Option<PathBuf>,
        asker: Option<Asker>,
    ) -> io::Result<Self> {
        let possible = asker.is_some();
        let mut live = Self::new(Kind::Window, service, waker, folder)?;
        live.asker = asker;
        live.feed(Input::Woken);
        live.feed(Input::Theme(live.kept.theme));
        live.feed(Input::Decisions { possible });
        Ok(live)
    }

    /// For the icon that `icon` changes.
    pub fn tray(service: Service, icon: TrayHandle, folder: Option<PathBuf>) -> io::Result<Self> {
        let mut live = Self::new(Kind::Tray, service, icon.waker(), folder)?;
        live.icon = Some(icon);
        live.feed(Input::Woken);
        Ok(live)
    }

    fn new(
        kind: Kind,
        service: Service,
        waker: Waker,
        folder: Option<PathBuf>,
    ) -> io::Result<Self> {
        let kept = folder.as_deref().map(Preferences::read).unwrap_or_default();
        let reader = reader::context(kept.language);
        let letters = Mailbox::new(waker);
        Ok(Self {
            model: Model::new(kind, reader.clone()),
            link: Link::start(service, letters.clone())?,
            letters,
            icon: None,
            asker: None,
            folder,
            kept,
            reader,
            changed: false,
        })
    }

    /// What the icon shows now.
    pub fn tray_view(&self) -> TrayView {
        self.model.tray()
    }

    fn feed(&mut self, input: Input) {
        let (now, instant) = (reader::now(), Instant::now());
        for effect in self.model.apply(now, input) {
            match effect {
                Effect::Connect => self.link.connect(),
                Effect::Send { ticket, request } => self.link.send(ticket, request),
                Effect::WakeAt(at) => {
                    // A distance: the clock of the PC may be set meanwhile.
                    let wait = u64::try_from(at.0.saturating_sub(now.0)).unwrap_or(0);
                    let day = Duration::from_secs(24 * 60 * 60);
                    self.link
                        .wake_at(instant + Duration::from_millis(wait).min(day));
                }
                Effect::Alert(alert) => {
                    if let Some(icon) = &self.icon {
                        icon.alert(alert);
                    }
                }
                Effect::Decide(decision) => {
                    if let Some(asker) = &self.asker {
                        asker.ask(&decision, self.letters.clone());
                    }
                }
                Effect::Prefer(preference) => self.keep(preference),
                Effect::Redraw => self.changed = true,
            }
        }
    }

    fn keep(&mut self, preference: Preference) {
        let change = |now: &mut Preferences| match preference {
            Preference::Theme(theme) => now.theme = theme,
            Preference::Language(language) => now.language = Some(language),
        };
        change(&mut self.kept);
        if let Preference::Language(language) = preference {
            self.reader.language = language;
        }
        if let Some(folder) = &self.folder {
            // Not worth a word: the choice holds until the window closes.
            let _ = Preferences::change(folder, change);
        }
    }

    /// Takes in what arrived. Returns whether what is shown may have changed.
    fn take_letters(&mut self) -> bool {
        for input in self.letters.take() {
            self.feed(input);
        }
        self.look_at_the_reader();
        std::mem::take(&mut self.changed)
    }

    /// The time zone may have changed, for one with summer time twice a year.
    fn look_at_the_reader(&mut self) {
        let offset = reader::utc_offset_minutes();
        if offset != self.reader.utc_offset_minutes {
            self.reader.utc_offset_minutes = offset;
            self.feed(Input::Reader(self.reader.clone()));
        }
    }

    /// The icon follows the language that is chosen in the window, another process.
    fn look_at_the_language(&mut self) {
        let Some(folder) = &self.folder else {
            return;
        };
        let language = Preferences::read(folder).language;
        let language = language.unwrap_or_else(reader::language_of_windows);
        if language != self.reader.language {
            self.reader.language = language;
            self.feed(Input::Reader(self.reader.clone()));
        }
    }
}

impl Driver for Live {
    fn act(&mut self, act: UserAct) {
        self.feed(Input::User(act));
    }

    fn woken(&mut self) -> bool {
        self.take_letters()
    }

    fn view(&self, page: Page) -> ScreenView {
        self.model.screen(page)
    }

    fn theme(&self) -> Theme {
        self.model.theme()
    }

    fn labels(&self) -> Labels {
        self.model.labels()
    }
}

impl TrayDriver for Live {
    fn check_now(&mut self) {
        self.feed(Input::User(UserAct::CheckNow));
    }

    fn woken(&mut self) {
        self.look_at_the_language();
        if self.take_letters()
            && let Some(icon) = &self.icon
        {
            icon.show(self.model.tray());
        }
    }

    fn labels(&mut self) -> Labels {
        self.look_at_the_language();
        self.model.labels()
    }
}

#[cfg(test)]
mod tests;
