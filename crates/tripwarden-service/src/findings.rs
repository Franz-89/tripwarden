//! What the rules find: saved, compared with what is known already, and told.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};

use tripwarden_core::{Action, Change, FileAnalysis, Finding, Level, RuleId, Subject, Timestamp};
use tripwarden_protocol::{FindingSummary, News};
use tripwarden_store::{Error, Limit, MAX_FINDINGS, State};

use crate::core::{Core, Output};
use crate::ignore;

/// Findings that may be remembered beyond those the store can hold, before looking for the ones
/// it has removed.
const SPARE: usize = 200;

/// What is remembered of a finding; its content is read from the store.
pub(crate) struct Known {
    pub state: State,
    pub level: Level,
    /// When it changed last.
    changed: Timestamp,
    content: u64,
    /// Its rules and what they are about, as sorted digests.
    pairs: Vec<u64>,
    /// When its latest clue was raised.
    latest: Timestamp,
    /// Digests of the actions it proposes; all done, when it is resolved.
    actions: Vec<u64>,
    /// The highest level the user was told about, or knows from an earlier run.
    told: Level,
    /// Findings of earlier runs it takes the place of.
    replaces: Vec<u64>,
}

#[derive(Default)]
pub(crate) struct Findings {
    known: BTreeMap<u64, Known>,
    /// The findings of earlier runs by each of their pairs.
    earlier: HashMap<u64, Vec<u64>>,
}

impl Findings {
    /// Adds a finding of an earlier run.
    pub fn add_earlier(&mut self, finding: &Finding, state: State, changed: Timestamp) {
        let pairs = pairs(finding);
        for &pair in &pairs {
            self.earlier.entry(pair).or_default().push(finding.id);
        }
        self.known.insert(
            finding.id,
            Known {
                state,
                level: finding.level,
                changed,
                content: content(finding),
                pairs,
                latest: latest(finding),
                actions: digests(&finding.actions),
                told: finding.level,
                replaces: Vec::new(),
            },
        );
    }

    pub fn has(&self, id: u64) -> bool {
        self.known.contains_key(&id)
    }

    pub fn state(&self, id: u64) -> Option<State> {
        self.known.get(&id).map(|known| known.state)
    }

    /// The findings in a state.
    pub fn in_state(&self, state: State) -> Vec<u64> {
        let known = self.known.iter();
        known
            .filter(|(_, known)| known.state == state)
            .map(|(&id, _)| id)
            .collect()
    }

    /// Open findings to review and of high risk.
    pub fn open(&self) -> (u32, u32) {
        let count = |level| {
            let open = self
                .known
                .values()
                .filter(|known| known.state == State::Open && known.level == level);
            u32::try_from(open.count()).unwrap_or(u32::MAX)
        };
        (count(Level::Review), count(Level::High))
    }

    /// Findings of earlier runs that already said everything `pairs` say.
    fn saying(&self, pairs: &[u64]) -> impl Iterator<Item = &Known> {
        pairs
            .first()
            .and_then(|first| self.earlier.get(first))
            .into_iter()
            .flatten()
            .filter_map(|id| self.known.get(id))
            .filter(|known| known.state != State::Superseded && includes(&known.pairs, pairs))
    }

    /// Open findings of earlier runs that say nothing more than `pairs`.
    fn said_by(&self, pairs: &[u64]) -> BTreeSet<u64> {
        pairs
            .iter()
            .filter_map(|pair| self.earlier.get(pair))
            .flatten()
            .copied()
            .filter(|id| {
                self.known.get(id).is_some_and(|known| {
                    known.state == State::Open && includes(pairs, &known.pairs)
                })
            })
            .collect()
    }

    /// The oldest finding that proposes nothing and that nobody can close.
    fn oldest_information(&self, except: u64) -> Option<u64> {
        self.known
            .iter()
            .find(|&(&id, known)| {
                id != except && known.state == State::Open && known.level == Level::Info
            })
            .map(|(&id, _)| id)
    }
}

/// Whether the sorted list `all` has everything that is in `some`.
fn includes(all: &[u64], some: &[u64]) -> bool {
    some.iter().all(|pair| all.binary_search(pair).is_ok())
}

/// Where a new version of a finding stands, and what the user is to be told.
struct Verdict {
    state: State,
    told: Level,
}

impl Core {
    /// Takes a version of a finding returned by the rules: saves it, closes those it replaces,
    /// tells who has to know. Returns the results of analyses already made for its files.
    pub(crate) fn accept(
        &mut self,
        mut finding: Finding,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Vec<FileAnalysis> {
        let id = finding.id;
        let pairs = pairs(&finding);
        let mut replaces = self.findings.said_by(&pairs);
        if let Some(before) = self.findings.known.get(&id) {
            replaces.extend(&before.replaces);
        }
        finding.supersedes.extend(&replaces);
        finding.supersedes.sort_unstable();
        finding.supersedes.dedup();
        let content = content(&finding);
        if self
            .findings
            .known
            .get(&id)
            .is_some_and(|before| before.content == content)
        {
            return Vec::new();
        }

        let Verdict { state, told } = self.judge(&finding, &pairs);
        let raised = finding.level > told;
        self.findings.known.insert(
            id,
            Known {
                state,
                level: finding.level,
                changed: now,
                content,
                pairs,
                latest: latest(&finding),
                actions: digests(&finding.actions),
                told: told.max(finding.level),
                replaces: replaces.into_iter().collect(),
            },
        );
        let revision = self.save(&finding, state, now, out);
        for &other in &finding.supersedes {
            self.supersede(other, out);
        }
        out.push(Output::News(News::Finding(summary(
            &finding, revision, state,
        ))));
        if state != State::Open {
            self.notifier.forget(id);
        } else if raised {
            out.extend(self.notifier.add(id, finding.level, now));
        }
        self.forget_removed();
        self.analyses.want(&finding)
    }

    fn judge(&self, finding: &Finding, pairs: &[u64]) -> Verdict {
        // The user has decided already, whatever the rules still propose.
        if ignore::covers_all(self.archive.ignored(), finding) {
            let before = self.findings.known.get(&finding.id);
            return Verdict {
                state: State::Ignored,
                told: before.map_or(Level::Info, |before| before.told),
            };
        }
        let nothing_to_do = finding.actions.is_empty();
        if let Some(before) = self.findings.known.get(&finding.id) {
            // The same clue raised later says that the thing was there again.
            let nothing_new = includes(&before.pairs, pairs) && latest(finding) <= before.latest;
            let closed = matches!(before.state, State::Resolved | State::Ignored);
            if !closed {
                return Verdict {
                    state: State::Open,
                    told: before.told,
                };
            }
            // The rules may still propose what the user has done already.
            let nothing_to_do = includes(&before.actions, &digests(&finding.actions));
            if nothing_new && nothing_to_do && finding.level <= before.level {
                return Verdict {
                    state: before.state,
                    told: before.told,
                };
            }
            // What the user had closed is back, or something was added to it.
            let silent = nothing_new && before.state == State::Ignored;
            return Verdict {
                state: State::Open,
                told: if silent { before.told } else { Level::Info },
            };
        }

        // After a restart the rules find again what is still there, one clue after the other.
        let mut state = State::Open;
        let mut told = Level::Info;
        for known in self.findings.saying(pairs) {
            if known.state == State::Resolved && is_back(finding, known.changed) {
                continue;
            }
            told = told.max(known.level);
            if nothing_to_do && known.state != State::Open && finding.level <= known.level {
                state = known.state;
            }
        }
        // What the user was told about a finding holds for the one it became part of.
        for id in &finding.supersedes {
            if let Some(known) = self.findings.known.get(id)
                && known.state == State::Open
            {
                told = told.max(known.told);
            }
        }
        Verdict { state, told }
    }

    /// Saves a finding, or keeps it in memory. Returns its revision.
    pub(crate) fn save(
        &mut self,
        finding: &Finding,
        state: State,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> u64 {
        match self.try_to_save(finding, state, now, out) {
            Ok(revision) => revision,
            Err(error) => self.archive.keep(finding, state, now, &error),
        }
    }

    fn try_to_save(
        &mut self,
        finding: &Finding,
        state: State,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<u64, Error> {
        loop {
            let error = match self.archive.save(finding, state, now) {
                Err(error @ Error::Full(Limit::Findings)) => error,
                other => return other,
            };
            // Findings that only inform stay open until something needs their place: nobody can
            // close them, and they would fill the store in a few weeks.
            let Some(id) = self.findings.oldest_information(finding.id) else {
                return Err(error);
            };
            self.set_state(id, State::Resolved, now, out)?;
        }
    }

    /// Moves a finding to another state, unless that cannot be saved.
    pub(crate) fn set_state(
        &mut self,
        id: u64,
        state: State,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<(), Error> {
        self.archive.set_state(id, state, now)?;
        if let Some(known) = self.findings.known.get_mut(&id) {
            known.state = state;
            known.changed = now;
        }
        if state != State::Open {
            self.notifier.forget(id);
        }
        self.tell_of(id, out);
        Ok(())
    }

    /// `id` is now part of another finding, which was saved saying so.
    fn supersede(&mut self, id: u64, out: &mut Vec<Output>) {
        let Some(known) = self.findings.known.get_mut(&id) else {
            return;
        };
        if known.state == State::Superseded {
            return;
        }
        known.state = State::Superseded;
        self.notifier.forget(id);
        self.tell_of(id, out);
        self.archive.drop_unsaved(id);
    }

    /// Tells how a finding stands now.
    fn tell_of(&self, id: u64, out: &mut Vec<Output>) {
        if let Some(state) = self.findings.state(id)
            && let Ok(Some(stored)) = self.archive.finding(id)
        {
            out.push(Output::News(News::Finding(summary(
                &stored.finding,
                stored.entry.revision,
                state,
            ))));
        }
    }

    /// Tries again to save what waits.
    pub(crate) fn save_waiting(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        for id in self.archive.waiting() {
            let Ok(Some(stored)) = self.archive.finding(id) else {
                continue;
            };
            let state = self.findings.state(id).unwrap_or(stored.entry.state);
            match self.try_to_save(&stored.finding, state, now, out) {
                Ok(_) => self.tell_of(id, out),
                // A finding that is in the store already needs no room.
                Err(Error::Full(_)) => {}
                Err(_) => return,
            }
        }
    }

    /// Forgets the closed findings that the store removed to make room.
    fn forget_removed(&mut self) {
        if self.findings.known.len() <= MAX_FINDINGS + SPARE {
            return;
        }
        let Some(store) = self.archive.store() else {
            // Nothing says which ones matter: the open ones do, and the latest.
            while self.findings.known.len() > MAX_FINDINGS {
                self.findings.known.pop_first();
            }
            return;
        };
        let kept: BTreeSet<u64> = store
            .findings(None, usize::MAX)
            .into_iter()
            .map(|entry| entry.id)
            .collect();
        let archive = &self.archive;
        self.findings
            .known
            .retain(|id, _| kept.contains(id) || archive.is_unsaved(*id));
        let known = &self.findings.known;
        self.findings.earlier.retain(|_, ids| {
            ids.retain(|id| known.contains_key(id));
            !ids.is_empty()
        });
    }
}

/// Whether something in the finding was set up again after `closed`.
fn is_back(finding: &Finding, closed: Timestamp) -> bool {
    finding
        .clues
        .iter()
        .any(|clue| clue.change == Some(Change::Added) && clue.at > closed)
}

pub(crate) fn summary(finding: &Finding, revision: u64, state: State) -> FindingSummary {
    let times = finding.clues.iter().map(|clue| clue.at);
    let rules: BTreeSet<RuleId> = finding.clues.iter().map(|clue| clue.rule).collect();
    FindingSummary {
        id: finding.id,
        revision,
        state: shown(state),
        level: finding.level,
        first_at: times.clone().min().unwrap_or(Timestamp(0)),
        last_at: times.max().unwrap_or(Timestamp(0)),
        rules: rules.into_iter().collect(),
    }
}

/// The state in the words of the messages.
pub(crate) fn shown(state: State) -> tripwarden_protocol::State {
    match state {
        State::Open => tripwarden_protocol::State::Open,
        State::Resolved => tripwarden_protocol::State::Resolved,
        State::Ignored => tripwarden_protocol::State::Ignored,
        State::Superseded => tripwarden_protocol::State::Superseded,
    }
}

fn latest(finding: &Finding) -> Timestamp {
    let times = finding.clues.iter().map(|clue| clue.at);
    times.max().unwrap_or(Timestamp(i64::MIN))
}

/// Sorted digests, to tell whether a list holds what another one does.
fn digests(actions: &[Action]) -> Vec<u64> {
    let mut digests: Vec<u64> = actions
        .iter()
        .map(|action| {
            let mut hasher = DefaultHasher::new();
            action.hash(&mut hasher);
            hasher.finish()
        })
        .collect();
    digests.sort_unstable();
    digests
}

/// Which rules fired and on what: two findings with the same pairs are about the same thing.
fn pairs(finding: &Finding) -> Vec<u64> {
    let mut pairs: Vec<u64> = finding
        .clues
        .iter()
        .map(|clue| {
            let mut hasher = DefaultHasher::new();
            clue.rule.hash(&mut hasher);
            match &clue.subject {
                Subject::Exclusion { kind, value } => {
                    (kind, value.to_lowercase()).hash(&mut hasher)
                }
                // The same subject for every threat.
                Subject::Defender => clue.detail.hash(&mut hasher),
                subject => subject.hash(&mut hasher),
            }
            hasher.finish()
        })
        .collect();
    pairs.sort_unstable();
    pairs.dedup();
    pairs
}

fn content(finding: &Finding) -> u64 {
    let mut hasher = DefaultHasher::new();
    finding.level.hash(&mut hasher);
    finding.clues.hash(&mut hasher);
    finding.programs.hash(&mut hasher);
    finding.files.hash(&mut hasher);
    finding.actions.hash(&mut hasher);
    finding.supersedes.hash(&mut hasher);
    hasher.finish()
}
