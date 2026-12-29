//! Tripwarden without its service: it says so, and shows nothing that it cannot know.
use crate::{
    driver::{Act, Driver},
    preferences::{Language, Preferences},
    texts as t,
    theme::ThemePreference,
    tray::{TrayDriver, TrayView},
    view::*,
};
use std::path::PathBuf;

const THEMES: [ThemePreference; 3] = [
    ThemePreference::System,
    ThemePreference::Light,
    ThemePreference::Dark,
];
const LANGUAGES: [Language; 2] = [Language::Italian, Language::English];

pub struct Stopped {
    /// Where to remember what the user chooses.
    folder: Option<PathBuf>,
    preferences: Preferences,
}

impl Stopped {
    pub fn new(folder: Option<PathBuf>) -> Self {
        let preferences = folder.as_deref().map(Preferences::read).unwrap_or_default();
        Self {
            folder,
            preferences,
        }
    }

    /// What the icon shows.
    pub fn tray_view() -> TrayView {
        TrayView {
            state: Tone::Off,
            tooltip: t::TOOLTIP_STOPPED.into(),
        }
    }

    fn choose(&mut self, setting: Setting, option: usize) {
        let change = |now: &mut Preferences| match setting {
            Setting::Theme => now.theme = THEMES.get(option).copied().unwrap_or_default(),
            Setting::Language => now.language = LANGUAGES.get(option).copied(),
            _ => {}
        };
        change(&mut self.preferences);
        if let Some(folder) = &self.folder {
            // Not worth a word: the choice holds until the window closes.
            let _ = Preferences::change(folder, change);
        }
    }

    fn settings(&self) -> SettingsView {
        let theme = THEMES.iter().position(|one| *one == self.preferences.theme);
        let language = self.preferences.language;
        let language = LANGUAGES.iter().position(|one| Some(*one) == language);
        let choice =
            |setting, (title, description): (&str, &str), options: &[&str], selected| SettingRow {
                title: title.into(),
                description: description.into(),
                control: SettingControl::Choice {
                    setting,
                    options: options.iter().map(|option| (*option).into()).collect(),
                    selected,
                },
                off: None,
            };
        SettingsView {
            header: header("Impostazioni"),
            groups: vec![SettingsGroup {
                title: "Aspetto".into(),
                rows: vec![
                    choice(Setting::Theme, t::THEME, &t::THEMES, theme.unwrap_or(0)),
                    choice(
                        Setting::Language,
                        t::LANGUAGE,
                        &t::LANGUAGES,
                        language.unwrap_or(0),
                    ),
                ],
            }],
            notes: vec![NoteView {
                title: t::PROTECTION.0.into(),
                paragraphs: vec![t::PROTECTION.1.into()],
            }],
        }
    }
}

fn header(title: &str) -> HeaderView {
    HeaderView {
        back: "Indietro".into(),
        title: title.into(),
    }
}

fn nothing_known() -> ListView {
    ListView {
        note: Some(t::LIST_LATER.into()),
        ..ListView::default()
    }
}

fn findings() -> FindingsView {
    FindingsView {
        status: StatusView {
            tone: Tone::Off,
            headline: "Il servizio è fermo".into(),
            notes: vec!["Tripwarden adesso non controlla niente.".into()],
            check: CheckView {
                label: "Controlla ora".into(),
                state: CheckState::Unavailable {
                    reason: "Il controllo torna disponibile quando il servizio riparte.".into(),
                },
            },
        },
        list: nothing_known(),
        informative: None,
    }
}

impl Driver for Stopped {
    fn act(&mut self, act: Act) {
        if let Act::Choose { setting, option } = act {
            self.choose(setting, option);
        }
    }

    fn woken(&mut self) -> bool {
        false
    }

    fn view(&self, page: Page) -> ScreenView {
        let tabs = [
            (Page::Findings, "Segnalazioni"),
            (Page::History, "Cronologia"),
            (Page::Quarantine, "Quarantena"),
        ];
        ScreenView {
            tabs: tabs
                .map(|(page, label)| TabView {
                    page,
                    label: label.into(),
                    badge: None,
                })
                .into(),
            page: match page {
                Page::Findings => PageView::Findings(findings()),
                Page::History => PageView::History(nothing_known()),
                Page::Quarantine => PageView::Quarantine(nothing_known()),
                Page::Settings => PageView::Settings(self.settings()),
                Page::Ignored => PageView::Ignored(header("Elementi ignorati"), nothing_known()),
            },
            footer: "Non collegato al servizio".into(),
        }
    }

    fn theme(&self) -> ThemePreference {
        self.preferences.theme
    }
}

impl TrayDriver for Stopped {
    /// The menu does not offer it while the service is stopped.
    fn check_now(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selected(driver: &Stopped) -> Vec<usize> {
        let rows = &driver.settings().groups[0].rows;
        let controls = rows.iter().map(|row| &row.control);
        controls
            .map(|control| match control {
                SettingControl::Choice { selected, .. } => *selected,
                _ => usize::MAX,
            })
            .collect()
    }

    #[test]
    fn choices_are_kept_for_the_next_window() {
        let name = format!("tripwarden-ui-{}-stopped", std::process::id());
        let folder = std::env::temp_dir().join(name);
        let mut driver = Stopped::new(Some(folder.clone()));
        assert_eq!(selected(&driver), [0, 0]);
        for (setting, option) in [(Setting::Theme, 2), (Setting::Language, 1)] {
            driver.act(Act::Choose { setting, option });
        }
        assert_eq!(driver.theme(), ThemePreference::Dark);
        let next = Stopped::new(Some(folder.clone()));
        assert_eq!(selected(&next), [2, 1]);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn nothing_is_claimed_about_the_pc() {
        let driver = Stopped::new(None);
        for page in [
            Page::Findings,
            Page::History,
            Page::Quarantine,
            Page::Settings,
            Page::Ignored,
        ] {
            let view = driver.view(page);
            assert_eq!(view.page.page(), page);
            assert_eq!(view.page.cards().count(), 0);
            assert!(view.tabs.iter().all(|tab| tab.badge.is_none()));
        }
        assert_eq!(Stopped::tray_view().state, Tone::Off);
    }
}
