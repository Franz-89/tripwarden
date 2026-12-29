//! An invented PC that answers the window as the real service would. Nothing here is true.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
use tripwarden_ui::{Driver, Mailbox, Waker, view::*};

mod texts;
use texts::{Entry, button};

/// What a check of the whole PC goes through.
const ITEMS: u64 = 1200;
const OFF: &str = "In sola osservazione le azioni sono spente. Si cambia nelle impostazioni.";

/// What arrives from the threads that play the service.
pub enum News {
    /// The first lists were read.
    Read,
    Progress(u64),
    /// Something more about a finding already shown.
    Changed,
    NewHigh,
    Ended,
    More,
}

/// The choices on a card, the same number for the same choice everywhere.
mod choice {
    pub const DETAILS: u32 = 0;
    pub const QUARANTINE: u32 = 1;
    pub const REMOVE_AUTOSTART: u32 = 2;
    pub const IGNORE: u32 = 3;
    pub const UNDO: u32 = 4;
    pub const RESTORE: u32 = 5;
    pub const DELETE: u32 = 6;
    pub const FORGET: u32 = 7;
}

pub struct Demo {
    mailbox: Mailbox<News>,
    reading: bool,
    pub stopped: bool,
    pub observe_only: bool,
    scripts: bool,
    hash_lists: bool,
    yara_rules: bool,
    theme: usize,
    language: usize,
    check: Option<(u64, Arc<AtomicBool>)>,
    findings: Vec<Entry>,
    informative: Vec<Entry>,
    group_open: bool,
    history: Vec<Entry>,
    /// Pages of the history not read yet.
    older: usize,
    waiting: bool,
    quarantine: Vec<Entry>,
    ignored: Vec<Entry>,
    next: u64,
}

impl Demo {
    pub fn new(waker: Waker) -> Self {
        Self {
            mailbox: Mailbox::new(waker),
            reading: true,
            stopped: false,
            observe_only: false,
            scripts: false,
            hash_lists: true,
            yara_rules: true,
            theme: 0,
            language: 0,
            check: None,
            findings: texts::findings(),
            informative: texts::informative(),
            group_open: false,
            history: texts::history(),
            older: 2,
            waiting: false,
            quarantine: texts::quarantine(),
            ignored: texts::ignored(),
            next: 1000,
        }
    }

    /// Sends news after a while, as a slow service would.
    pub fn later(&self, wait: Duration, news: News) {
        let mailbox = self.mailbox.clone();
        thread::spawn(move || {
            thread::sleep(wait);
            mailbox.send(news);
        });
    }

    fn check(&mut self) {
        let stop = Arc::new(AtomicBool::new(false));
        self.check = Some((0, Arc::clone(&stop)));
        let mailbox = self.mailbox.clone();
        thread::spawn(move || {
            for done in (0..=ITEMS).step_by(40) {
                thread::sleep(Duration::from_millis(200));
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                mailbox.send(News::Progress(done));
                match done {
                    400 => mailbox.send(News::Changed),
                    800 => mailbox.send(News::NewHigh),
                    _ => {}
                }
            }
            mailbox.send(News::Ended);
        });
    }

    pub fn hear(&mut self, news: News) {
        match news {
            News::Read => self.reading = false,
            News::Progress(done) => {
                let stop = self.check.take().map(|(_, stop)| stop);
                self.check = Some((done, stop.unwrap_or_default()));
            }
            News::Changed => {
                if let Some(entry) = self.findings.iter_mut().find(|entry| entry.id == 40) {
                    texts::change(entry);
                }
            }
            News::NewHigh => {
                self.next += 1;
                self.findings.insert(0, texts::new_high(self.next));
            }
            News::Ended => self.check = None,
            News::More => {
                self.waiting = false;
                self.older -= 1;
                for _ in 0..12 {
                    self.next += 1;
                    self.history.push(texts::older(self.next));
                }
            }
        }
    }

    fn list(&mut self, page: Page, card: u64) -> &mut Vec<Entry> {
        match page {
            Page::Findings if self.findings.iter().any(|entry| entry.id == card) => {
                &mut self.findings
            }
            Page::Findings | Page::Settings => &mut self.informative,
            Page::History => &mut self.history,
            Page::Quarantine => &mut self.quarantine,
            Page::Ignored => &mut self.ignored,
        }
    }

    fn press(&mut self, page: Page, card: u64, choice: u32) {
        let list = self.list(page, card);
        let Some(index) = list.iter().position(|entry| entry.id == card) else {
            return;
        };
        if choice == choice::UNDO {
            texts::undone(&mut list[index]);
            return;
        }
        let entry = list.remove(index);
        self.next += 1;
        let id = self.next;
        match choice {
            choice::QUARANTINE => {
                self.quarantine.insert(0, texts::quarantined(id));
                self.history.insert(0, texts::moved(id));
            }
            choice::REMOVE_AUTOSTART => self.history.insert(0, texts::removed(id)),
            choice::IGNORE => self.ignored.insert(0, texts::ignore(id, &entry)),
            choice::RESTORE => self.history.insert(0, texts::restored(id)),
            choice::DELETE => self.history.insert(0, texts::deleted(id)),
            _ => {}
        }
    }

    fn cards(&self, entries: &[Entry]) -> Vec<CardView> {
        entries.iter().map(|entry| self.card(entry)).collect()
    }

    fn card(&self, entry: &Entry) -> CardView {
        let mut buttons = Vec::new();
        for &(id, label) in &entry.choices {
            let acts = matches!(id, choice::QUARANTINE | choice::REMOVE_AUTOSTART);
            let off = (acts && self.observe_only).then(|| OFF.to_owned());
            buttons.push(ButtonView {
                kind: if acts {
                    ButtonKind::Main
                } else {
                    ButtonKind::Plain
                },
                off: off.or(entry.off.clone().filter(|_| id == choice::UNDO)),
                ..button(id, label)
            });
        }
        if let Some(details) = &entry.details {
            let after = buttons
                .iter()
                .take_while(|button| button.kind == ButtonKind::Main);
            let label = if entry.open {
                "Nascondi dettagli"
            } else {
                "Dettagli"
            };
            let at = after.count();
            let details_button = ButtonView {
                kind: ButtonKind::Details,
                ..button(choice::DETAILS, label)
            };
            buttons.insert(at, details_button);
            return entry.view(buttons, entry.open.then(|| details.clone()));
        }
        entry.view(buttons, None)
    }

    fn plain_list(&self, entries: &[Entry], empty: &str) -> ListView {
        let note = if self.stopped {
            Some("L'elenco si vede quando il servizio riparte.")
        } else if self.reading {
            Some("Lettura in corso…")
        } else {
            entries.is_empty().then_some(empty)
        };
        ListView {
            cards: if note.is_none() {
                self.cards(entries)
            } else {
                Vec::new()
            },
            note: note.map(Into::into),
            more: None,
        }
    }

    fn count(&self, level: Level) -> usize {
        let mut entries = self.findings.iter();
        let known = !self.reading && !self.stopped;
        entries
            .by_ref()
            .filter(|entry| known && entry.mark == Some(Mark::Level(level)))
            .count()
    }

    fn tabs(&self) -> Vec<TabView> {
        let (high, review) = (self.count(Level::High), self.count(Level::Review));
        let badge = (high + review > 0).then(|| BadgeView {
            count: (high + review).to_string(),
            level: if high > 0 { Level::High } else { Level::Review },
        });
        [
            (Page::Findings, "Segnalazioni", badge),
            (Page::History, "Cronologia", None),
            (Page::Quarantine, "Quarantena", None),
        ]
        .map(|(page, label, badge)| TabView {
            page,
            label: label.into(),
            badge,
        })
        .into()
    }

    fn status(&self) -> StatusView {
        let check = |label: &str, state| CheckView {
            label: label.into(),
            state,
        };
        let status = |tone, headline: &str, notes: &[&str], check| StatusView {
            tone,
            headline: headline.into(),
            notes: notes.iter().map(|note| (*note).into()).collect(),
            check,
        };
        if self.stopped {
            let reason = "Il controllo torna disponibile quando il servizio riparte.".into();
            return status(
                Tone::Off,
                "Il servizio è fermo",
                &["Tripwarden adesso non controlla niente."],
                check("Controlla ora", CheckState::Unavailable { reason }),
            );
        }
        if self.reading {
            let reason = "Il controllo è disponibile tra un momento.".into();
            return status(
                Tone::Off,
                "Collegamento al servizio…",
                &[],
                check("Controlla ora", CheckState::Unavailable { reason }),
            );
        }
        let (high, review) = (self.count(Level::High), self.count(Level::Review));
        let (tone, headline) = match (high, review) {
            (0, 0) => (Tone::Good, "Tutto funziona"),
            (0, _) => (Tone::Attention, "C'è qualcosa da controllare"),
            (1, _) => (Tone::Bad, "C'è un rischio alto da controllare"),
            _ => (Tone::Bad, "Ci sono rischi alti da controllare"),
        };
        let mut notes = Vec::new();
        if self.check.is_some() {
            notes
                .push("Controllo di tutto il PC: i programmi aperti e quelli che partono da soli.");
        }
        if self.observe_only {
            notes.push("Solo osservazione: Tripwarden segnala e non tocca niente.");
        }
        let check = match &self.check {
            Some((done, _)) => check(
                &format!("{} di 1.200", texts::number(*done)),
                CheckState::Running {
                    done: *done,
                    total: ITEMS,
                    stop: Some("Ferma".into()),
                },
            ),
            None => check("Controlla ora", CheckState::Ready),
        };
        status(tone, headline, &notes, check)
    }

    fn footer(&self) -> String {
        if self.stopped || self.reading {
            return "Non collegato al servizio".into();
        }
        let informative = self.informative.len();
        let mut parts = Vec::new();
        match self.count(Level::High) {
            0 => {}
            1 => parts.push("1 rischio alto".into()),
            many => parts.push(format!("{many} rischi alti")),
        }
        parts.push(match self.count(Level::Review) {
            0 if parts.is_empty() => "Niente da controllare".into(),
            0 => "niente da controllare".into(),
            many => format!("{many} da controllare"),
        });
        parts.push(format!("{informative} informative"));
        parts.push("nessun evento perso".into());
        parts.join(" · ")
    }

    fn findings_page(&self) -> FindingsView {
        let list = self.plain_list(
            &self.findings,
            "Nessuna segnalazione da controllare. Tripwarden non può vedere tutto: questo non \
             garantisce che il PC sia pulito.",
        );
        let known = !self.stopped && !self.reading;
        FindingsView {
            status: self.status(),
            list,
            informative: known.then(|| GroupView {
                title: "Informative".into(),
                count: self.informative.len().to_string(),
                open: self.group_open.then(|| ListView {
                    cards: self.cards(&self.informative),
                    ..ListView::default()
                }),
            }),
            closed: None,
        }
    }

    fn settings_page(&self) -> SettingsView {
        let off = self
            .stopped
            .then(|| "Si può cambiare quando il servizio riparte.".to_owned());
        let switch = |setting, on, (title, description): (&str, &str)| SettingRow {
            title: title.into(),
            description: description.into(),
            control: SettingControl::Switch { setting, on },
            off: off.clone(),
        };
        let choice =
            |setting, selected, options: &[&str], (title, description): (&str, &str)| SettingRow {
                title: title.into(),
                description: description.into(),
                control: SettingControl::Choice {
                    setting,
                    options: options.iter().map(|option| (*option).into()).collect(),
                    selected,
                },
                off: None,
            };
        let link = SettingRow {
            title: texts::IGNORED.0.into(),
            description: texts::IGNORED.1.into(),
            control: SettingControl::Link {
                page: Page::Ignored,
                label: "Mostra".into(),
            },
            off: None,
        };
        SettingsView {
            header: header("Impostazioni"),
            groups: vec![
                SettingsGroup {
                    title: "Aspetto".into(),
                    rows: vec![
                        choice(
                            Setting::Theme,
                            self.theme,
                            &["Sistema", "Chiaro", "Scuro"],
                            texts::THEME,
                        ),
                        choice(
                            Setting::Language,
                            self.language,
                            &["Italiano", "English"],
                            texts::LANGUAGE,
                        ),
                    ],
                },
                SettingsGroup {
                    title: "Protezione".into(),
                    rows: vec![
                        switch(Setting::ObserveOnly, self.observe_only, texts::OBSERVE),
                        switch(Setting::HashLists, self.hash_lists, texts::HASHES),
                        switch(Setting::YaraRules, self.yara_rules, texts::YARA),
                        switch(Setting::ScriptLogging, self.scripts, texts::SCRIPTS),
                        link,
                    ],
                },
            ],
            notes: texts::notes(),
        }
    }
}

fn header(title: &str) -> HeaderView {
    HeaderView {
        back: "Indietro".into(),
        title: title.into(),
    }
}

impl Driver for Demo {
    fn act(&mut self, act: UserAct) {
        match act {
            UserAct::Show(_) => {}
            UserAct::Find(card) => {
                self.group_open |= self.informative.iter().any(|entry| entry.id == card);
                let mut all = self.findings.iter_mut().chain(&mut self.informative);
                if let Some(entry) = all.find(|entry| entry.id == card) {
                    entry.open = true;
                }
            }
            UserAct::Card { page, card, open } => {
                let mut list = self.list(page, card).iter_mut();
                if let Some(entry) = list.find(|entry| entry.id == card) {
                    entry.open = open;
                }
            }
            UserAct::Group { open } => self.group_open = open,
            UserAct::Closed { .. } => {}
            UserAct::CheckNow => self.check(),
            UserAct::StopCheck => {
                if let Some((_, stop)) = self.check.take() {
                    stop.store(true, Ordering::SeqCst);
                }
            }
            UserAct::LoadMore(_) => {
                self.waiting = true;
                self.later(Duration::from_millis(700), News::More);
            }
            UserAct::Press { page, card, button } => self.press(page, card, button),
            UserAct::Choose { setting, option } => match setting {
                Setting::Theme => self.theme = option,
                _ => self.language = option,
            },
            UserAct::Switch { setting, on } => match setting {
                Setting::ObserveOnly => self.observe_only = on,
                Setting::HashLists => self.hash_lists = on,
                Setting::YaraRules => self.yara_rules = on,
                _ => self.scripts = on,
            },
        }
    }

    fn woken(&mut self) -> bool {
        let news = self.mailbox.take();
        let any = !news.is_empty();
        for news in news {
            self.hear(news);
        }
        any
    }

    fn view(&self, page: Page) -> ScreenView {
        let page = match page {
            Page::Findings => PageView::Findings(self.findings_page()),
            Page::History => {
                let mut list =
                    self.plain_list(&self.history, "Tripwarden non ha ancora fatto niente.");
                list.more = (self.older > 0 && list.note.is_none()).then(|| MoreView {
                    label: if self.waiting {
                        "Lettura in corso…"
                    } else {
                        "Mostra altre"
                    }
                    .into(),
                    waiting: self.waiting,
                });
                PageView::History(list)
            }
            Page::Quarantine => {
                PageView::Quarantine(self.plain_list(&self.quarantine, "La quarantena è vuota."))
            }
            Page::Settings => PageView::Settings(self.settings_page()),
            Page::Ignored => PageView::Ignored(
                header("Elementi ignorati"),
                self.plain_list(&self.ignored, "Non ignori niente."),
            ),
        };
        ScreenView {
            tabs: self.tabs(),
            page,
            footer: self.footer(),
        }
    }

    fn theme(&self) -> Theme {
        match self.theme {
            1 => Theme::Light,
            2 => Theme::Dark,
            _ => Theme::System,
        }
    }

    fn labels(&self) -> Labels {
        let nobody = Context {
            user_name: String::new(),
            computer_name: String::new(),
            now: Timestamp(0),
            utc_offset_minutes: 0,
            language: Language::Italian,
        };
        Model::new(Kind::Window, nobody).labels()
    }
}
