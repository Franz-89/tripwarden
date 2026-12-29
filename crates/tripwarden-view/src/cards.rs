//! How the findings are drawn: cards, groups and what can be done about each.

use tripwarden_core::Level;
use tripwarden_explain::{Context, when};
use tripwarden_protocol::{IgnoreTarget, State};

use crate::decision::Decision;
use crate::detail::{Card, Read, ReadClue, Trouble, left_out};
use crate::findings::{Findings, Group, Row};
use crate::input::{List, UserAct};
use crate::lists::more;
use crate::rights::Rights;
use crate::rows::from_rules;
use crate::views::{ActionView, Button, CardView, ClueView, DetailsView, FindingsView, GroupView};
use crate::window_texts::{Texts, texts};
use crate::words::fill;

pub(crate) struct Drawing<'a> {
    pub findings: &'a Findings,
    pub rights: Rights,
    pub context: &'a Context,
    /// Leaves out every other card.
    pub only: Option<u64>,
}

fn button(text: &str, act: UserAct) -> Button {
    Button {
        text: text.to_owned(),
        press: Ok(act),
    }
}

impl Drawing<'_> {
    pub fn view(&self) -> FindingsView {
        let t = texts(self.rights.language);
        let findings = self.findings;
        FindingsView {
            loading: findings.is_loading(),
            note: self.note(t),
            main: self.cards(Group::Main),
            information: self.group_view(Group::Information),
            closed: self.group_view(Group::Closed),
            more: more(
                self.rights,
                findings.has_more() && !findings.is_loading(),
                findings.is_loading_more(),
                findings.len(),
                List::Findings,
            ),
        }
    }

    fn note(&self, t: &Texts) -> Option<String> {
        let t = &t.findings;
        // A card that was asked for and has no row to be drawn in.
        let lone = self.findings.cards.iter().rev().find_map(|card| {
            let trouble = card
                .trouble
                .filter(|_| self.findings.row(card.id).is_none())?;
            Some(match trouble {
                Trouble::Gone => &t.missing,
                Trouble::TooLarge | Trouble::Failed => &t.unread,
            })
        });
        let text = if self.findings.pause.is_failing() {
            &t.failed
        } else if let Some(lone) = lone {
            lone
        } else if self.findings.is_loading() {
            &t.loading
        } else if self.findings.group(Group::Main).is_empty() && !self.findings.has_more() {
            &t.none
        } else {
            return None;
        };
        Some(text.clone())
    }

    fn group_view(&self, group: Group) -> GroupView {
        let f = &texts(self.rights.language).findings;
        let shown = self.shows(group);
        let count = self.findings.group(group).len();
        // While something is not kept, there may be more of them.
        let all = !self.findings.has_more();
        let title = match (group, all) {
            (Group::Closed, true) => &f.closed,
            (Group::Closed, false) => &f.closed_more,
            (_, true) => &f.information,
            (_, false) => &f.information_more,
        };
        GroupView {
            title: fill(title, &[("count", &count.to_string())]),
            count,
            shown,
            cards: if shown { self.cards(group) } else { Vec::new() },
        }
    }

    fn shows(&self, group: Group) -> bool {
        match group {
            Group::Main => true,
            Group::Information => self.findings.shows_information,
            Group::Closed => self.findings.shows_closed,
        }
    }

    fn cards(&self, group: Group) -> Vec<CardView> {
        let ids = self.findings.group(group).iter();
        let ids = ids.filter(|&&id| self.only.is_none_or(|only| only == id));
        ids.filter_map(|&id| self.card(id)).collect()
    }

    fn card(&self, id: u64) -> Option<CardView> {
        let row = self.findings.row(id)?;
        let card = self.findings.card(id);
        let read = card.and_then(|card| card.read.as_ref());
        let t = texts(self.rights.language);
        let (title, summary) = from_rules(&row.rules, t);
        let c = &t.card;
        let state_word = match row.state {
            State::Open => None,
            State::Resolved => Some(&c.resolved),
            State::Ignored => Some(&c.ignored),
            State::Superseded => Some(&c.superseded),
            State::SetAside => Some(&c.set_aside),
            State::Dismissed => Some(&c.dismissed),
        };
        Some(CardView {
            id,
            revision: row.revision,
            level: row.level,
            level_word: level_word(row.level, t).to_owned(),
            state: row.state,
            state_word: state_word.cloned(),
            title,
            when: when(row.at, self.context),
            summary: read.map_or(summary, |read| read.summary.clone()),
            details: card.map(|card| self.details(row, card)),
            buttons: self.buttons(row, card),
        })
    }

    fn buttons(&self, row: &Row, card: Option<&Card>) -> Vec<Button> {
        let t = &texts(self.rights.language).card;
        let finding = row.id;
        let Some(card) = card else {
            return vec![button(&t.details, UserAct::OpenCard(finding))];
        };
        let mut buttons = Vec::new();
        let read = card.read.as_ref().filter(|_| row.state == State::Open);
        if let Some(read) = read
            && let [first, others @ ..] = &*read.actions
        {
            let count = read.actions.len();
            let text = if others.is_empty() {
                first.verb.to_owned()
            } else {
                let all: &str = if read.actions_left_out == 0 {
                    &t.act_all
                } else {
                    &t.act_first
                };
                fill(all, &[("count", &count.to_string())])
            };
            let actions = read.actions.iter().map(|action| action.position);
            buttons.push(self.act(finding, read, text, actions.collect()));
        }
        buttons.push(button(&t.close, UserAct::CloseCard(finding)));
        if let Some(read) = read {
            let revision = read.revision;
            let dismiss = Decision::Dismiss { finding, revision };
            buttons.push(self.rights.button(&*t.dismiss, dismiss));
            if let [only] = &*read.clues
                && read.clues_left_out == 0
            {
                buttons.extend(self.ignore(finding, read, only));
            }
        }
        buttons
    }

    fn act(&self, finding: u64, read: &Read, text: String, actions: Vec<u32>) -> Button {
        // The positions are those of the version that was read, also if there is a later one.
        let act = Decision::Act {
            finding,
            revision: read.revision,
            actions,
        };
        self.rights.button(text, act)
    }

    fn ignore(&self, finding: u64, read: &Read, clue: &ReadClue) -> Vec<Button> {
        let t = &texts(self.rights.language).card;
        let targets = clue.targets.iter().map(|&target| {
            let text = match target {
                IgnoreTarget::Item => &t.ignore,
                IgnoreTarget::Folder => &t.ignore_folder,
            };
            let ignore = Decision::Ignore {
                finding,
                revision: read.revision,
                clue: clue.position,
                target,
            };
            self.rights.button(&**text, ignore)
        });
        targets.collect()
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
        let again = card.trouble.map(|_| {
            let press = if self.rights.up {
                Ok(UserAct::OpenCard(card.id))
            } else {
                Err(texts(self.rights.language).off.away.clone())
            };
            Button {
                text: t.again.clone(),
                press,
            }
        });
        let mut view = DetailsView {
            note: note.cloned(),
            again,
            timeline: Vec::new(),
            actions: Vec::new(),
            clues: Vec::new(),
            actions_left_out: None,
            clues_left_out: None,
            technical: Vec::new(),
        };
        let Some(read) = &card.read else {
            return view;
        };
        view.timeline.clone_from(&read.timeline);
        view.technical.clone_from(&read.technical);
        if row.state != State::Open {
            return view;
        }
        let actions = read.actions.iter().map(|action| ActionView {
            text: action.text.clone(),
            button: self.act(card.id, read, action.verb.to_owned(), vec![action.position]),
        });
        view.actions = actions.collect();
        view.actions_left_out = left_out(read.actions_left_out, &t.actions_left_out);
        if read.clues.len() > 1 {
            let clues = read.clues.iter().map(|clue| ClueView {
                text: clue.text.clone(),
                buttons: self.ignore(card.id, read, clue),
            });
            view.clues = clues.collect();
            view.clues_left_out = left_out(read.clues_left_out, &t.clues_left_out);
        }
        view
    }
}

pub(crate) fn level_word(level: Level, t: &Texts) -> &str {
    match level {
        Level::High => &t.card.high,
        Level::Review => &t.card.review,
        Level::Info => &t.card.info,
    }
}
