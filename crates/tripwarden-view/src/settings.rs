//! The page of the settings: those of this program and those of the service.

use tripwarden_explain::Language;
use tripwarden_protocol::{Setting as Change, Settings};

use crate::decision::Decision;
use crate::offers::Rights;
use crate::views::{
    HeaderView, NoteView, Page, Setting, SettingControl, SettingRow, SettingsGroup, SettingsView,
    Theme,
};
use crate::window_texts::texts;
use crate::words::{fill, words};

/// The options of a choice, in the order shown.
const THEMES: [Theme; 3] = [Theme::System, Theme::Light, Theme::Dark];
const LANGUAGES: [Language; 2] = [Language::Italian, Language::English];

pub(crate) fn theme_at(option: usize) -> Option<Theme> {
    THEMES.get(option).copied()
}

pub(crate) fn language_at(option: usize) -> Option<Language> {
    LANGUAGES.get(option).copied()
}

/// What a switch asks of the service; `None` for a setting that has none.
pub(crate) fn change(setting: Setting, on: bool) -> Option<Decision> {
    let change = match setting {
        Setting::ObserveOnly => Change::ObserveOnly(on),
        Setting::YaraRules => Change::YaraRules(on),
        Setting::HashLists => Change::HashLists(on),
        Setting::ScriptLogging => Change::FullScriptLogging(on),
        Setting::Theme | Setting::Language => return None,
    };
    Some(Decision::Set(change))
}

pub(crate) fn header(title: &str, language: Language) -> HeaderView {
    HeaderView {
        back: texts(language).settings.back.clone(),
        title: title.to_owned(),
    }
}

/// `settings` are the last ones that the service said.
pub(crate) fn view(settings: Option<Settings>, theme: Theme, rights: Rights) -> SettingsView {
    let language = rights.language;
    let t = &texts(language).settings;
    // The names that the confirmation of a change says.
    let names = &words(language).settings;
    let choice = |setting, title: &String, more: &String, options: &[&String], selected| {
        let options = options.iter().map(|&option| option.clone()).collect();
        SettingRow {
            title: title.clone(),
            description: more.clone(),
            control: SettingControl::Choice {
                setting,
                options,
                selected: Option::unwrap_or_default(selected),
            },
            off: None,
        }
    };
    let switch = |setting, title: &String, more: &String, on: fn(Settings) -> bool| {
        let on = settings.is_some_and(on);
        let why = change(setting, !on).and_then(|change| rights.why_not(&change));
        SettingRow {
            title: title.clone(),
            description: more.clone(),
            control: SettingControl::Switch { setting, on },
            off: why.map(str::to_owned),
        }
    };
    let mut view = SettingsView {
        header: header(&t.title, language),
        groups: vec![
            SettingsGroup {
                title: t.look.clone(),
                rows: vec![
                    choice(
                        Setting::Theme,
                        &t.theme,
                        &t.theme_more,
                        &[&t.theme_system, &t.theme_light, &t.theme_dark],
                        THEMES.iter().position(|&one| one == theme),
                    ),
                    choice(
                        Setting::Language,
                        &t.language,
                        &t.language_more,
                        &[&t.italian, &t.english],
                        LANGUAGES.iter().position(|&one| one == language),
                    ),
                ],
            },
            SettingsGroup {
                title: t.protection.clone(),
                rows: vec![
                    switch(
                        Setting::ObserveOnly,
                        &names.observe_only,
                        &t.observe_only_more,
                        |settings| settings.observe_only,
                    ),
                    switch(
                        Setting::HashLists,
                        &names.hash_lists,
                        &t.hash_lists_more,
                        |settings| settings.hash_lists,
                    ),
                    switch(
                        Setting::YaraRules,
                        &names.yara_rules,
                        &t.yara_rules_more,
                        |settings| settings.yara_rules,
                    ),
                    switch(
                        Setting::ScriptLogging,
                        &names.script_logging,
                        &t.script_logging_more,
                        |settings| settings.full_script_logging,
                    ),
                    SettingRow {
                        title: t.ignored.clone(),
                        description: t.ignored_more.clone(),
                        control: SettingControl::Link {
                            page: Page::Ignored,
                            label: t.show.clone(),
                        },
                        off: None,
                    },
                ],
            },
        ],
        notes: vec![
            NoteView {
                title: t.limits.clone(),
                paragraphs: vec![
                    t.limit_late.clone(),
                    t.limit_administrator.clone(),
                    t.limit_backup.clone(),
                ],
            },
            NoteView {
                title: t.about.clone(),
                paragraphs: vec![fill(
                    &t.about_more,
                    &[("version", env!("CARGO_PKG_VERSION"))],
                )],
            },
        ],
    };
    if settings.is_none() {
        // No switch can say how something stands that nobody has told.
        view.groups.pop();
        let later = NoteView {
            title: t.protection.clone(),
            paragraphs: vec![t.protection_later.clone()],
        };
        view.notes.insert(0, later);
    }
    view
}
