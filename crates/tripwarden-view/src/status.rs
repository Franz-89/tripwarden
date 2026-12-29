//! How the service is, in one title and a few lines.

use tripwarden_explain::Context;
use tripwarden_protocol::{Part, Setting, Settings, Status};

use crate::check::Check;
use crate::decision::Decision;
use crate::input::{Lost, Tab};
use crate::rights::Rights;
use crate::views::{Labels, PageLabel, SettingView, SettingsView, StatusView, Tone};
use crate::window_texts::{Texts, texts};
use crate::words::words;

/// Title and explanation of a missing connection.
pub(crate) fn lost_words(lost: Lost, t: &Texts) -> (&str, &str) {
    let t = &t.status;
    match lost {
        Lost::Stopped => (&t.stopped, &t.stopped_more),
        Lost::NameTaken => (&t.name_taken, &t.name_taken_more),
        Lost::OtherVersion => (&t.other_version, &t.other_version_more),
        Lost::Dropped => (&t.dropped, &t.dropped_more),
    }
}

/// `status` is the last one of the connection there is now; without it, `lost` says why.
pub(crate) fn view(
    status: Option<&Status>,
    lost: Option<Lost>,
    check: &Check,
    context: &Context,
) -> StatusView {
    let all = texts(context.language);
    let t = &all.status;
    let Some(status) = status else {
        let (tone, title, lines) = match lost {
            None => (Tone::Off, &*t.connecting, Vec::new()),
            Some(why) => {
                let (title, more) = lost_words(why, all);
                let tone = match why {
                    Lost::NameTaken => Tone::Bad,
                    Lost::Stopped | Lost::OtherVersion | Lost::Dropped => Tone::Off,
                };
                (tone, title, vec![more.to_owned()])
            }
        };
        return StatusView {
            tone,
            title: title.to_owned(),
            lines,
            check: check.view(context, Some(&all.off.away)),
        };
    };

    // The worst first: it gives the title, and the others are told below.
    let mut said = Vec::new();
    if !status.protecting {
        said.push((Tone::Off, t.not_protecting.clone()));
    }
    if status.open_high > 0 {
        said.push((Tone::Bad, t.high.of(status.open_high.into())));
    }
    if status.open_review > 0 {
        said.push((Tone::Attention, t.review.of(status.open_review.into())));
    }
    let parts = [
        (Part::Collector, &t.collector),
        (Part::Store, &t.store),
        (Part::Analyzer, &t.analyzer),
        (Part::HashLists, &t.hash_lists),
        (Part::YaraRules, &t.yara_rules),
    ];
    let failed = parts.map(|(part, text)| status.failed_parts.contains(&part).then_some(text));
    if said.is_empty() {
        said.push(if failed.iter().any(Option::is_some) {
            (Tone::Attention, t.partly.clone())
        } else if status.lost_events > 0 {
            (Tone::Attention, t.events_missed.clone())
        } else {
            (Tone::Good, t.working.clone())
        });
    }
    let mut said = said.into_iter();
    let (tone, title) = said.next().unwrap_or((Tone::Off, t.connecting.clone()));
    let mut lines: Vec<String> = said.map(|(_, text)| text).collect();
    lines.extend(failed.into_iter().flatten().cloned());
    if status.lost_events > 0 {
        lines.push(t.lost_events.of(status.lost_events));
    }
    if status.settings.observe_only {
        lines.push(t.observe_only.clone());
    }
    lines.extend(check.last_line(context));
    let off = (!status.protecting).then_some(&*t.not_protecting);
    StatusView {
        tone,
        title,
        lines,
        check: check.view(context, off),
    }
}

pub(crate) fn settings(settings: Option<Settings>, rights: Rights) -> SettingsView {
    let t = &texts(rights.language).settings;
    // The names that the confirmation of a change says.
    let names = &words(rights.language).settings;
    let row = |name: &String, more: &String, on: Option<bool>, setting: fn(bool) -> Setting| {
        // While it is not known, turning on what may be on already changes nothing.
        let to = !on.unwrap_or(false);
        SettingView {
            name: name.clone(),
            explanation: more.clone(),
            on,
            button: rights.button(
                if to { &*t.turn_on } else { &*t.turn_off },
                Decision::Set(setting(to)),
            ),
        }
    };
    let on = |of: fn(Settings) -> bool| settings.map(of);
    SettingsView {
        settings: vec![
            row(
                &names.observe_only,
                &t.observe_only_more,
                on(|settings| settings.observe_only),
                Setting::ObserveOnly,
            ),
            row(
                &names.yara_rules,
                &t.yara_rules_more,
                on(|settings| settings.yara_rules),
                Setting::YaraRules,
            ),
            row(
                &names.hash_lists,
                &t.hash_lists_more,
                on(|settings| settings.hash_lists),
                Setting::HashLists,
            ),
            row(
                &names.script_logging,
                &t.full_script_logging_more,
                on(|settings| settings.full_script_logging),
                Setting::FullScriptLogging,
            ),
        ],
        limits_title: t.limits_title.clone(),
        limits: vec![
            t.limit_late.clone(),
            t.limit_administrator.clone(),
            t.limit_backup.clone(),
        ],
    }
}

pub(crate) fn labels(status: Option<&Status>, context: &Context) -> Labels {
    let t = &texts(context.language).labels;
    let count = status.map(|status| status.open_high.saturating_add(status.open_review));
    let pages = [
        (Tab::Findings, &t.findings, count),
        (Tab::History, &t.history, None),
        (Tab::Quarantine, &t.quarantine, None),
        (Tab::Ignored, &t.ignored, None),
        (Tab::Settings, &t.settings, None),
    ];
    Labels {
        app: t.app.clone(),
        pages: pages
            .map(|(page, text, count)| PageLabel {
                page,
                text: text.clone(),
                count,
            })
            .into(),
        theme: t.theme.clone(),
        theme_system: t.theme_system.clone(),
        theme_light: t.theme_light.clone(),
        theme_dark: t.theme_dark.clone(),
        language: t.language.clone(),
        italian: t.italian.clone(),
        english: t.english.clone(),
        timeline: t.timeline.clone(),
        actions: t.actions.clone(),
        clues: t.clues.clone(),
        technical: t.technical.clone(),
        open: t.open.clone(),
        quit: t.quit.clone(),
        close: t.close.clone(),
        minimize: t.minimize.clone(),
        maximize: t.maximize.clone(),
    }
}
