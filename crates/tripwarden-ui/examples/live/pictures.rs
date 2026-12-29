//! Pictures of what the model says, in both languages and in both themes, and some of them in high
//! contrast and at other sizes of the screen.
use crate::{
    contrast,
    png::png,
    pretended::{
        Pretended,
        lists::{HIGH, LINKED, LONG, SCRIPTS, SPACES},
    },
};
use std::{
    error::Error,
    fs,
    path::Path,
    thread,
    time::{Duration, Instant},
};
use tripwarden_protocol::{
    ErrorCode, Failure, Outcome as Ending, Request, Response, Run, Setting, Step,
};
use tripwarden_ui::{
    Driver, Image, Live, Painter, Service, Waker,
    metrics::{DEFAULT_HEIGHT, DEFAULT_WIDTH, Dpi},
    screen::{Content, Layout, Sheet, State, Target},
    theme::{Color, Theme},
    view::{
        Confirmation, Decision, Failed, Fresh, Language, Page, PageView, UserAct, confirmation,
        not_shown, outcome, read_fresh,
    },
};

type Done = Result<(), Box<dyn Error>>;
/// Of the window of a decision, as it opens.
const WIDTH: f32 = 680.0;
/// Low enough for the longest question to scroll.
const MOST: f32 = 600.0;

struct Album<'a> {
    folder: &'a Path,
    painter: Painter,
    /// As the process that asks has it.
    asking: Painter,
}

/// How to draw something, and what to call it.
type Look = (String, Theme, u32);

impl Album<'_> {
    /// For everything.
    fn themes() -> Vec<Look> {
        [("light", false), ("dark", true)]
            .map(|(name, dark)| (name.into(), Theme::new(dark, Color::rgb(0x0067c0)), 96))
            .into()
    }

    /// For some.
    fn others() -> Vec<Look> {
        let contrasts = contrast::names().filter_map(|name| {
            let theme = Theme::with_high_contrast(contrast::named(name)?);
            Some((format!("contrast-{name}"), theme, 96))
        });
        let sizes = [(144, false), (192, true)].map(|(dpi, dark)| {
            let theme = Theme::new(dark, Color::rgb(0x0067c0));
            (format!("{dpi}-dpi"), theme, dpi)
        });
        contrasts.chain(sizes).collect()
    }

    fn page(&mut self, name: &str, live: &Live, page: Page, scroll: f32) -> Done {
        let (width, height) = (DEFAULT_WIDTH, DEFAULT_HEIGHT);
        let view = live.view(page);
        let mut looks = Self::themes();
        if name == "en-findings-open" || name == "en-settings" {
            looks.extend(Self::others());
        }
        for (look, theme, dpi) in looks {
            let dpi = Dpi::new(dpi);
            let size = [width, height].map(|side| dpi.pixels(side as f32) as u32);
            self.painter.resize(size.into(), dpi)?;
            let (width, height) = (width as f32, height as f32);
            let layout = Layout::new(&view, width, height, &mut self.painter, None)?;
            let state = State {
                scroll,
                ..State::default()
            };
            self.painter.draw(&layout, &theme, &state)?;
            let image = self.painter.image();
            self.save(&format!("{name}-{look}"), &image)?;
        }
        Ok(())
    }

    fn sheet(&mut self, name: &str, content: &Content<'_>, scroll: f32) -> Done {
        let mut looks = Self::themes();
        if ["en-ask-changed", "en-ask-link", "en-working"].contains(&name) {
            looks.extend(Self::others());
        }
        for (look, theme, dpi) in looks {
            let dpi = Dpi::new(dpi);
            self.asking.resize((1, 1), dpi)?;
            let whole = Sheet::new(content, WIDTH, 0.0, &mut self.asking)?.whole_height();
            let height = whole.ceil().clamp(220.0, MOST);
            let size = [WIDTH, height].map(|side| dpi.pixels(side) as u32);
            self.asking.resize(size.into(), dpi)?;
            let mut sheet = Sheet::new(content, WIDTH, height, &mut self.asking)?;
            let all_seen = whole <= height || scroll > 0.0;
            sheet.allow_confirming(all_seen && matches!(content, Content::Asking(_)));
            let state = State {
                scroll,
                focus: Some(Target::Cancel),
                ..State::default()
            };
            self.asking.draw_sheet(&sheet, &theme, &state)?;
            let image = self.asking.image();
            self.save(&format!("{name}-{look}"), &image)?;
        }
        Ok(())
    }

    fn save(&self, name: &str, image: &Image) -> Done {
        let path = self.folder.join(name).with_extension("png");
        fs::write(path, png(image))?;
        Ok(())
    }
}

pub fn save(folder: &Path, pretended: &Pretended) -> Done {
    fs::create_dir_all(folder)?;
    let mut album = Album {
        folder,
        painter: Painter::new()?,
        asking: Painter::with_fonts_of_windows()?,
    };
    for (tongue, language) in [("it", Language::Italian), ("en", Language::English)] {
        pages(&mut album, pretended, tongue, language)?;
        questions(&mut album, pretended, tongue, language)?;
        outcomes(&mut album, pretended, tongue, language)?;
    }
    Ok(())
}

fn pages(album: &mut Album, pretended: &Pretended, tongue: &str, language: Language) -> Done {
    let service = Service::pretended(&pretended.name, &pretended.owner);
    // Nobody presses a button here, so there is no program to start.
    let asker = tripwarden_ui::Asker::example("nowhere.exe".into(), &[]);
    let mut live = Live::window(service.clone(), Waker::default(), None, Some(asker))?;
    // As in the settings: Italian, English.
    let option = usize::from(language == Language::English);
    let setting = tripwarden_ui::view::Setting::Language;
    live.act(UserAct::Choose { setting, option });
    settle(&mut live);
    let mut save = |name: &str, live: &Live, page, scroll| {
        album.page(&format!("{tongue}-{name}"), live, page, scroll)
    };
    save("findings", &live, Page::Findings, 0.0)?;
    let open = |page, card| UserAct::Card {
        page,
        card,
        open: true,
    };
    live.act(open(Page::Findings, HIGH));
    live.act(UserAct::Closed { open: true });
    settle(&mut live);
    save("findings-open", &live, Page::Findings, 0.0)?;
    save("findings-middle", &live, Page::Findings, 700.0)?;
    save("findings-end", &live, Page::Findings, f32::MAX)?;
    for page in [Page::History, Page::Quarantine, Page::Settings] {
        live.act(UserAct::Show(page));
        settle(&mut live);
        let first = match live.view(page).page {
            PageView::History(list) => list.cards.first().map(|card| card.id),
            _ => None,
        };
        if let Some(card) = first {
            live.act(open(page, card));
            settle(&mut live);
        }
        let name = match page {
            Page::History => "history",
            Page::Quarantine => "quarantine",
            _ => "settings",
        };
        save(name, &live, page, 0.0)?;
        if page == Page::Settings {
            save("settings-end", &live, page, f32::MAX)?;
        }
    }
    // A copy that is not installed: the buttons are off, and it says why.
    let mut copy = Live::window(service, Waker::default(), None, None)?;
    copy.act(UserAct::Choose { setting, option });
    settle(&mut copy);
    save("copy", &copy, Page::Findings, 0.0)?;
    save("copy-settings", &copy, Page::Settings, 0.0)
}

/// Takes in what arrives, until nothing does for a while.
fn settle(live: &mut Live) {
    let mut quiet = Instant::now();
    while quiet.elapsed() < Duration::from_millis(400) {
        if live.woken() {
            quiet = Instant::now();
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn read(pretended: &Pretended, decision: &Decision) -> Result<Fresh, Failed> {
    read_fresh(decision, |request| Ok(pretended.pc().reply(&request)))
}

fn act(pretended: &Pretended, finding: u64, actions: &[u32]) -> Decision {
    Decision::Act {
        finding,
        revision: pretended.pc().revision_of(finding),
        actions: actions.to_vec(),
    }
}

fn questions(album: &mut Album, pretended: &Pretended, tongue: &str, language: Language) -> Done {
    let ask = |decision: &Decision| -> Result<Confirmation, Box<dyn Error>> {
        let fresh = read(pretended, decision).map_err(|failed| format!("{failed:?}"))?;
        Ok(confirmation(decision, &fresh, language))
    };
    let seen = act(pretended, HIGH, &[0, 1, 2]);
    pretended.pc().touch(HIGH);
    let asked = [
        ("link", ask(&act(pretended, LINKED, &[0, 1]))?),
        ("long", ask(&act(pretended, LONG, &[1]))?),
        ("spaces", ask(&act(pretended, SPACES, &[1]))?),
        ("scripts", ask(&act(pretended, SCRIPTS, &[1]))?),
        ("changed", ask(&seen)?),
        ("delete", ask(&Decision::Delete { item: 2 })?),
        ("setting", ask(&Decision::Set(Setting::ObserveOnly(true)))?),
        ("refused", ask(&Decision::Delete { item: 99 })?),
    ];
    for (name, asked) in &asked {
        let name = format!("{tongue}-ask-{name}");
        album.sheet(&name, &Content::Asking(asked), 0.0)?;
    }
    let (_, changed) = &asked[4];
    let name = format!("{tongue}-ask-changed-end");
    album.sheet(&name, &Content::Asking(changed), f32::MAX)?;
    let (label, close) = match language {
        Language::Italian => ("In corso…", "Chiudi"),
        Language::English => ("Working…", "Close"),
    };
    let asked = &asked[0].1;
    let working = Content::Working {
        asked,
        label,
        close,
    };
    album.sheet(&format!("{tongue}-working"), &working, 0.0)?;

    pretended.pc().set(Setting::ObserveOnly(true));
    let off = ask(&Decision::Set(Setting::ObserveOnly(false)));
    let observing = ask(&act(pretended, HIGH, &[0]));
    pretended.pc().set(Setting::ObserveOnly(false));
    let (off, observing) = (off?, observing?);
    album.sheet(
        &format!("{tongue}-ask-observe-off"),
        &Content::Asking(&off),
        0.0,
    )?;
    album.sheet(
        &format!("{tongue}-ask-observing"),
        &Content::Asking(&observing),
        0.0,
    )
}

fn outcomes(album: &mut Album, pretended: &Pretended, tongue: &str, language: Language) -> Done {
    let decision = act(pretended, HIGH, &[0, 1, 2]);
    let Response::Finding(view) = pretended.pc().reply(&Request::Finding { id: HIGH }) else {
        return Err("no finding".into());
    };
    let ran = |endings: [Option<Ending>; 3]| {
        let actions = view.finding.actions.iter().cloned();
        let steps = actions.zip(endings).map(|(action, outcome)| Step {
            can_undo: outcome == Some(Ending::Done)
                && !matches!(action, tripwarden_core::Action::TerminateProcess(_)),
            action,
            outcome,
            undone: false,
        });
        Ok(Response::Ran(Run {
            run: 3,
            finding: HIGH,
            at: tripwarden_core::Timestamp(0),
            steps: steps.collect(),
        }))
    };
    let done = Some(Ending::Done);
    let refused = Some(Ending::Failed(Failure::Changed));
    let close = match language {
        Language::Italian => "Chiudi",
        Language::English => "Close",
    };
    for (name, view) in [
        ("done", outcome(&decision, &ran([done; 3]), language)),
        (
            "partly",
            outcome(&decision, &ran([done, refused, None]), language),
        ),
        (
            "unknown",
            outcome(&decision, &Err(Failed::NoAnswer), language),
        ),
        (
            "changed",
            outcome(
                &decision,
                &Ok(Response::Error(ErrorCode::Changed)),
                language,
            ),
        ),
        ("not-shown", not_shown(language)),
    ] {
        let outcome = &view;
        let content = Content::Over { outcome, close };
        album.sheet(&format!("{tongue}-over-{name}"), &content, 0.0)?;
    }
    Ok(())
}
