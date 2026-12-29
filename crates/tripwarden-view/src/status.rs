//! How the service is, in one title and a few lines, and what stands around every page.

use tripwarden_core::Level;
use tripwarden_explain::{Context, Language};
use tripwarden_protocol::{Part, Status};

use crate::alerts::fit;
use crate::check::Check;
use crate::detail::decapitalised;
use crate::input::Lost;
use crate::views::{BadgeView, CheckState, Labels, Page, StatusView, TabView, Tone, TrayView};
use crate::window_texts::{Texts, texts};
use crate::words::fill;

/// A number with its thousands apart.
pub(crate) fn number(value: impl TryInto<u64>, language: Language) -> String {
    let digits = value.try_into().unwrap_or(u64::MAX).to_string();
    let apart = &texts(language).footer.thousands;
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index) % 3 == 0 {
            out.push_str(apart);
        }
        out.push(digit);
    }
    out
}

/// A number that may be too low.
pub(crate) fn or_more(value: usize, language: Language) -> String {
    let count = number(value, language);
    fill(&texts(language).findings.or_more, &[("count", &count)])
}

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
        let Some(why) = lost else {
            return StatusView {
                tone: Tone::Off,
                headline: t.connecting.clone(),
                notes: Vec::new(),
                check: check.view(context, Some(&all.check.soon)),
            };
        };
        let (headline, more) = lost_words(why, all);
        return StatusView {
            tone: match why {
                Lost::NameTaken => Tone::Bad,
                Lost::Stopped | Lost::OtherVersion | Lost::Dropped => Tone::Off,
            },
            headline: headline.to_owned(),
            notes: vec![more.to_owned()],
            check: check.view(context, Some(&all.check.away)),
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
    let (tone, headline) = said.remove(0);
    // The footer counts them: here only what the title does not say. High risks are said again
    // when nothing is being watched.
    let mut notes: Vec<String> = said.into_iter().map(|(_, text)| text + ".").collect();
    notes.extend(failed.into_iter().flatten().cloned());
    if status.lost_events > 0 {
        notes.push(t.lost_events.of(status.lost_events));
    }
    notes.extend(check.note(context).map(str::to_owned));
    if status.settings.observe_only {
        notes.push(t.observe_only.clone());
    }
    notes.extend(check.last_line(context));
    let off = (!status.protecting).then_some(&*t.not_protecting);
    StatusView {
        tone,
        headline,
        notes,
        check: check.view(context, off),
    }
}

/// The findings waiting for the user, and the worst of them.
pub(crate) fn tabs(status: Option<&Status>, language: Language) -> Vec<TabView> {
    let t = &texts(language).tabs;
    let badge = status.and_then(|status| {
        let count = status.open_high.saturating_add(status.open_review);
        (count > 0).then(|| BadgeView {
            count: number(count, language),
            level: if status.open_high > 0 {
                Level::High
            } else {
                Level::Review
            },
        })
    });
    let tabs = [
        (Page::Findings, &t.findings, badge),
        (Page::History, &t.history, None),
        (Page::Quarantine, &t.quarantine, None),
    ];
    let tabs = tabs.map(|(page, label, badge)| TabView {
        page,
        label: label.clone(),
        badge,
    });
    tabs.into()
}

/// The findings that are only information: how many are known, and whether there may be more.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Informative {
    pub count: usize,
    pub all: bool,
}

/// One line at the bottom: what there is to look at, and whether anything was missed.
/// `informative` only when the list was read.
pub(crate) fn footer(
    status: Option<&Status>,
    informative: Option<Informative>,
    language: Language,
) -> String {
    let t = &texts(language).footer;
    let Some(status) = status else {
        return t.away.clone();
    };
    let mut parts = Vec::new();
    if status.open_high > 0 {
        parts.push(t.high.of(status.open_high.into()));
    }
    if status.open_review > 0 {
        parts.push(t.review.of(status.open_review.into()));
    } else if status.open_high == 0 {
        parts.push(t.nothing.clone());
    }
    parts.extend(informative.map(|informative| {
        let count = u64::try_from(informative.count).unwrap_or(u64::MAX);
        if informative.all {
            t.information.of(count)
        } else {
            let count = number(count, language);
            fill(&t.information_more, &[("count", &count)])
        }
    }));
    parts.push(match status.lost_events {
        0 => t.no_events.clone(),
        lost => t.events.of(lost),
    });
    let line = parts.join(" · ");
    let mut chars = line.chars();
    let first = chars.next().map(|c| c.to_uppercase().to_string());
    first.unwrap_or_default() + chars.as_str()
}

/// What the text of an icon has room for, in the units that Windows counts.
const TOOLTIP_UNITS: usize = 127;

/// `status` is the view of the window, and gives the icon its colour and its first words.
pub(crate) fn tray(status: StatusView, lost: Option<Lost>, language: Language) -> TrayView {
    let t = &texts(language).icon;
    let mut tooltip = if lost == Some(Lost::Stopped) {
        t.stopped.clone()
    } else if status.headline.contains(&*texts(language).labels.app) {
        status.headline
    } else {
        let headline = decapitalised(&status.headline);
        fill(&t.tooltip, &[("headline", &headline)])
    };
    // The menu gives no other sign of what came of its choice. Without a number, which would
    // change all the time.
    let more = match status.check.state {
        CheckState::Running { .. } => Some(&t.checking),
        CheckState::Wait => Some(&t.wait),
        CheckState::Ready | CheckState::Unavailable { .. } => None,
    };
    if let Some(more) = more {
        tooltip = format!("{tooltip}. {more}");
    }
    TrayView {
        state: status.tone,
        tooltip: fit(&tooltip, TOOLTIP_UNITS),
    }
}

/// `status` and `lost` as in [`view`].
pub(crate) fn labels(status: Option<&Status>, lost: Option<Lost>, language: Language) -> Labels {
    let t = &texts(language).labels;
    let protection = match (status, lost) {
        (Some(status), _) if status.protecting => &t.protection_goes_on,
        // Here the service is there: the window says what does not work.
        (Some(_), _) => &t.protection_not_working,
        (None, Some(Lost::Stopped)) => &t.protection_is_off,
        // A service that does not answer may be there all the same, and be protecting.
        (None, _) => &t.protection_unknown,
    };
    Labels {
        app: &t.app,
        menu_open: &t.menu_open,
        menu_check: &t.menu_check,
        menu_settings: &t.menu_settings,
        menu_close: &t.menu_close,
        menu_protection: protection,
        no_window_title: &t.no_window_title,
        no_window_text: &t.no_window_text,
        settings: &t.settings,
        close: &t.close,
        minimize: &t.minimize,
        maximize: &t.maximize,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_number_has_its_thousands_apart() {
        for (value, shown) in [
            (0, "0"),
            (999, "999"),
            (1_200, "1,200"),
            (12_345_678, "12,345,678"),
        ] {
            assert_eq!(number(value, Language::English), shown);
        }
        assert_eq!(number(1_200, Language::Italian), "1.200");
    }
}
