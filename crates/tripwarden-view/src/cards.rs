//! How the findings are drawn: cards, groups and what can be done about each.

use tripwarden_core::Level;
use tripwarden_explain::{Context, when};
use tripwarden_protocol::{IgnoreTarget, State};

use crate::decision::Decision;
use crate::detail::{Card, Read, Trouble, row as line};
use crate::findings::{Findings, Group, Open, Row, is_undecided};
use crate::lists::{Off, has_no_room, more};
use crate::offers::{Choice, Offer, Rights, buttons, number};
use crate::rows::from_rules;
use crate::status::{number as thousands, or_more};
use crate::views::{
    ButtonKind, ButtonView, CardView, DetailsView, GroupView, ListView, Mark, SectionView, Tone,
};
use crate::window_texts::{Texts, texts};

pub(crate) struct Drawing<'a> {
    pub findings: &'a Findings,
    pub rights: Rights,
    pub context: &'a Context,
    /// What the service counts.
    pub open: Option<Open>,
    pub which: Which,
}

/// The cards to draw.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Which {
    All,
    One(u64),
    None,
}

/// The parts of the page under the state of the service.
pub(crate) struct Lists {
    pub list: ListView,
    pub informative: Option<GroupView>,
    pub closed: Option<GroupView>,
}

impl Drawing<'_> {
    pub fn view(&self) -> Lists {
        let t = texts(self.rights.language);
        let findings = self.findings;
        // What the service counts and is not here is further down, and so may be what was set
        // aside.
        let here = findings.to_look_at();
        let missing = self
            .open
            .is_some_and(|open| here < open.high.saturating_add(open.review))
            || findings.has_set_aside();
        let mut list = self.list(Group::Main, missing);
        list.note = self.note(t).or(list.note);
        Lists {
            list,
            informative: self.group(Group::Information, &t.findings.information),
            closed: self.group(Group::Closed, &t.findings.closed),
        }
    }

    fn list(&self, group: Group, goes_on: bool) -> ListView {
        let findings = self.findings;
        let goes_on = goes_on && findings.is_read() && findings.has_more();
        let kept = findings.len();
        let rest = &texts(self.rights.language).lists.rest;
        ListView {
            note: has_no_room(goes_on, kept).then(|| rest.clone()),
            cards: self.cards(group),
            more: more(self.rights, goes_on, findings.is_loading_more(), kept),
        }
    }

    fn note(&self, t: &Texts) -> Option<String> {
        // A card that was asked for and has no row to be drawn in.
        let lone = self.findings.cards.iter().rev().find_map(|card| {
            let trouble = card
                .trouble
                .filter(|_| self.findings.row(card.id).is_none())?;
            Some(match trouble {
                Trouble::Gone => &t.findings.missing,
                Trouble::TooLarge | Trouble::Failed => &t.findings.unread,
            })
        });
        let text = if self.findings.pause.is_failing() {
            &t.findings.failed
        } else if let Some(lone) = lone {
            lone
        } else if self.findings.is_loading() {
            if self.rights.up {
                &t.lists.loading
            } else {
                &t.lists.away
            }
        } else if self.findings.group(Group::Main).is_empty() {
            &t.findings.none
        } else {
            return None;
        };
        Some(text.clone())
    }

    fn group(&self, group: Group, title: &str) -> Option<GroupView> {
        let count = self.findings.group(group).len();
        let shown = self.findings.shows(group);
        let is_known = match group {
            Group::Closed => count > 0 || shown,
            // Also when there are none, once that is known.
            _ => count > 0 || !self.findings.is_loading(),
        };
        is_known.then(|| GroupView {
            title: title.to_owned(),
            count: if self.findings.has_more() {
                // While something is not kept, there may be more of them.
                or_more(count, self.rights.language)
            } else {
                thousands(count, self.rights.language)
            },
            open: shown.then(|| self.list(group, true)),
        })
    }

    fn cards(&self, group: Group) -> Vec<CardView> {
        let ids = self.findings.group(group).iter();
        let ids = ids.filter(|&&id| match self.which {
            Which::All => true,
            Which::One(only) => only == id,
            Which::None => false,
        });
        ids.filter_map(|&id| self.card(id)).collect()
    }

    fn card(&self, id: u64) -> Option<CardView> {
        let row = self.findings.row(id)?;
        let card = self.findings.card(id);
        let read = card.and_then(|card| card.read.as_ref());
        let t = texts(self.rights.language);
        let c = &t.card;
        let (_, summary) = from_rules(&row.rules, t);
        let closed = match row.state {
            State::Open | State::SetAside => None,
            State::Resolved => Some(&c.resolved),
            State::Ignored => Some(&c.ignored),
            State::Superseded => Some(&c.superseded),
            State::Dismissed => Some(&c.dismissed),
        };
        let mut summary = read.map_or(summary, |read| read.summary.clone());
        if row.state == State::SetAside {
            summary = format!("{} {summary}", c.set_aside);
        }
        Some(CardView {
            id,
            // The colour of a level is for what still waits for the user.
            mark: Some(match closed {
                None => Mark::Level(row.level),
                Some(_) => Mark::Tone(Tone::Off),
            }),
            title: closed.map_or_else(|| level_word(row.level, t).to_owned(), String::clone),
            when: when(row.at, self.context),
            path: None,
            summary,
            buttons: buttons(self.offers(row, card)),
            details: card.map(|card| self.details(row, card)),
        })
    }

    /// What the button with this number on the card of a finding does, if it is there; `Err` when
    /// it is there and off.
    pub fn choice(&self, id: u64, button: u32) -> Option<Result<Choice, Off>> {
        let offers = self.offers(self.findings.row(id)?, self.findings.card(id));
        let offer = offers.into_iter().find(|one| one.button.id == button)?;
        Some(if offer.button.off.is_none() {
            Ok(offer.choice)
        } else {
            Err(Off)
        })
    }

    fn offers(&self, row: &Row, card: Option<&Card>) -> Vec<Offer> {
        let details = Offer::details(card.is_some(), self.rights.language);
        let Some(card) = card else {
            // Nothing more is known of it.
            return vec![details];
        };
        let t = texts(self.rights.language);
        let mut offers = Vec::new();
        let read = card.read.as_ref().filter(|_| is_undecided(row.state));
        if let Some(together) = read.and_then(|read| read.together.as_ref().map(|all| (read, all)))
        {
            let (read, all) = together;
            let act = act(row.id, read, (0..all.count).collect());
            let mut offer = self.rights.offer(number::ACT_ALL, &*all.label, act);
            offer.button.kind = ButtonKind::Main;
            offers.push(offer);
        }
        offers.push(details);
        if let Some(read) = read {
            offers.extend(read.alone.iter().map(|one| {
                let act = act(row.id, read, vec![one.position]);
                self.rights.offer(one.number, &*one.label, act)
            }));
            offers.extend(read.ignorable.iter().map(|one| {
                let id = one.number.unwrap_or(match one.target {
                    IgnoreTarget::Item => number::IGNORE,
                    IgnoreTarget::Folder => number::IGNORE_FOLDER,
                });
                let ignore = Decision::Ignore {
                    finding: row.id,
                    revision: read.revision,
                    clue: one.clue,
                    target: one.target,
                };
                self.rights.offer(id, &*one.label, ignore)
            }));
            let dismiss = Decision::Dismiss {
                finding: row.id,
                revision: read.revision,
            };
            let dismiss = self
                .rights
                .offer(number::DISMISS, &*t.card.dismiss, dismiss);
            offers.push(dismiss);
        }
        if card.trouble.is_some() {
            offers.push(Offer {
                button: ButtonView {
                    id: number::TRY_AGAIN,
                    kind: ButtonKind::Plain,
                    label: t.card.again.clone(),
                    off: (!self.rights.up).then(|| t.off.away.clone()),
                },
                choice: Choice::TryAgain,
            });
        }
        offers
    }

    fn details(&self, row: &Row, card: &Card) -> DetailsView {
        let t = &texts(self.rights.language).card;
        let note = match (card.trouble, &card.read) {
            (None, Some(_)) => None,
            (None, None) => Some(&t.reading),
            (Some(Trouble::Failed), Some(_)) => Some(&t.old),
            (Some(Trouble::Failed), None) => Some(&t.failed),
            (Some(Trouble::TooLarge), _) => Some(&t.too_large),
            (Some(Trouble::Gone), _) => Some(&t.gone),
        };
        let mut sections: Vec<SectionView> = note
            .map(|note| SectionView {
                title: t.details.clone(),
                rows: vec![line("", &**note)],
            })
            .into_iter()
            .collect();
        let mut timeline = Vec::new();
        if let Some(read) = &card.read {
            timeline.clone_from(&read.timeline);
            let possible = read.possible.as_ref().filter(|_| is_undecided(row.state));
            sections.extend(read.careful.clone());
            sections.extend(possible.cloned());
            sections.extend(read.sections.iter().cloned());
        }
        DetailsView {
            timeline_title: t.timeline.clone(),
            timeline,
            sections,
        }
    }
}

/// The positions are those of the version that was read, also if there is a later one.
fn act(finding: u64, read: &Read, actions: Vec<u32>) -> Decision {
    Decision::Act {
        finding,
        revision: read.revision,
        actions,
    }
}

pub(crate) fn level_word(level: Level, t: &Texts) -> &str {
    match level {
        Level::High => &t.card.high,
        Level::Review => &t.card.review,
        Level::Info => &t.card.info,
    }
}
