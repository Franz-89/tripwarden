//! What the rules find: saved, compared with what is known already, and told.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};

use tripwarden_core::{
    Action, Clue, FileAnalysis, Finding, Level, RuleId, Subject, Timestamp, UserScope,
};
use tripwarden_protocol::{FindingSummary, News};
use tripwarden_store::{Error, Limit, MAX_FINDINGS, MovedFile, State, StoredFinding};

use crate::core::{Core, Output};
use crate::digest::{digest, hasher};
use crate::facts::{self, Fact};
use crate::flood::{FLOOD, Flood};
use crate::ignore;
use crate::proxies::{Fading, Versions, without_proxies};

/// Findings that may be remembered beyond those the store can hold, before looking for the ones
/// it has removed.
const SPARE: usize = 200;

/// Open findings to review at most: the other places of the store are for those of high risk.
/// Beyond them the service sets one aside: see [`Findings::review_too_many`].
pub(crate) const MAX_OPEN_REVIEW: usize = 1_500;
/// Findings to review that are only about the proxies of one user, over which they are taken for
/// a crowd made on purpose.
pub(crate) const CROWD: usize = 20;

/// What is remembered of a finding; its content is read from the store.
#[derive(Clone)]
pub(crate) struct Known {
    pub state: State,
    pub level: Level,
    /// When it changed last.
    changed: Timestamp,
    content: u64,
    /// The same without its proxies: see [`without_proxies`].
    steady: u64,
    versions: Versions,
    /// What its clues say, sorted.
    facts: Vec<Fact>,
    /// What the user knew already from findings of earlier runs, when it was raised.
    before: Vec<Fact>,
    /// The highest level those findings had.
    level_before: Level,
    /// Digests of the actions it proposes; all done, when it is resolved.
    actions: Vec<u64>,
    /// The highest level the user was told about, or knows from an earlier run.
    told: Level,
    /// Findings of earlier runs it takes the place of.
    pub replaces: Vec<u64>,
    /// Set when it is only about the proxies of one user, which it says without naming them.
    proxies_of: Option<u64>,
}

impl Known {
    /// Whether the user has closed it.
    fn is_closed(&self) -> bool {
        matches!(
            self.state,
            State::Resolved | State::Ignored | State::Dismissed
        )
    }

    fn knows(&self, clue: &Clue, fact: &Fact, now: Timestamp) -> bool {
        // What was dismissed was left where it was: finding it still there is not news.
        let dealt_with = self.is_closed() && self.state != State::Dismissed;
        [&self.facts, &self.before]
            .into_iter()
            .any(|known| facts::is_known(clue, fact, known, dealt_with, now))
    }

    /// Forgets what it knew about something; `false` when it knew nothing.
    fn forget(&mut self, pair: u64) -> bool {
        let before = self.facts.len() + self.before.len();
        for facts in [&mut self.facts, &mut self.before] {
            facts.retain(|fact| fact.pair != pair);
        }
        self.facts.len() + self.before.len() < before
    }
}

#[derive(Default)]
pub(crate) struct Findings {
    pub(crate) known: BTreeMap<u64, Known>,
    /// The findings of earlier runs, and those dismissed, by each of their pairs.
    earlier: HashMap<u64, Vec<u64>>,
    /// The findings that became part of another, and of which.
    became: BTreeMap<u64, u64>,
    pub(crate) fading: BTreeMap<u64, Fading>,
}

impl Findings {
    /// Adds a finding that does not come from the rules of this run: one of an earlier run, or the
    /// one about a flood.
    pub fn add_earlier(&mut self, finding: &Finding, state: State, changed: Timestamp) {
        let facts = facts::remembered(facts::of(finding));
        self.index(finding.id, &facts);
        self.known.insert(
            finding.id,
            Known {
                state,
                level: finding.level,
                changed,
                content: content(finding),
                steady: without_proxies(finding),
                versions: Versions::default(),
                facts,
                before: Vec::new(),
                level_before: Level::Info,
                actions: digests(&finding.actions),
                told: finding.level,
                replaces: Vec::new(),
                proxies_of: proxies_of(finding),
            },
        );
    }

    /// Makes a finding one that new ones are compared with: those of earlier runs, and those
    /// dismissed in this one, which what is still there must not reopen under another number.
    fn index(&mut self, id: u64, facts: &[Fact]) {
        for pair in facts.chunk_by(|one, other| one.pair == other.pair) {
            let ids = self.earlier.entry(pair[0].pair).or_default();
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }

    fn index_dismissed(&mut self, id: u64) {
        if let Some(known) = self.known.get(&id) {
            let facts = known.facts.clone();
            self.index(id, &facts);
        }
    }

    /// Defender was on again: finding it off is news, also where the user had left it so, or was
    /// told of the time before and has done nothing yet.
    pub fn defender_turned_off(&mut self) {
        let pair = facts::defender_off();
        for known in self.known.values_mut() {
            if known.forget(pair) && !is_closed(known.state) {
                known.told = Level::Info;
            }
        }
    }

    /// Files moved to quarantine are not among what was left where it was by dismissing a
    /// finding, whichever finding they were moved for. See [`facts::mark_moved`].
    pub fn forget_moved(&mut self, id: u64, revision: u64, moved: &[MovedFile]) {
        if let Some(known) = self.known.get_mut(&id)
            && known.state == State::Dismissed
        {
            for facts in [&mut known.facts, &mut known.before] {
                facts::mark_moved(facts, id, revision, moved);
            }
        }
    }

    /// Whether something about the same thing was resolved after `at`: what was dismissed then
    /// is no longer what was left there.
    fn resolved_since(&self, fact: &Fact, at: Timestamp) -> bool {
        self.known.values().any(|known| {
            known.state == State::Resolved
                && known.changed > at
                && facts::mentions(&known.facts, fact)
        })
    }

    /// When the user closed the finding about the flood, if it is closed. A time to come says
    /// nothing: the clock was moved back.
    fn flood_closed(&self, now: Timestamp) -> Option<Timestamp> {
        let flood = self.known.get(&FLOOD)?;
        (flood.state != State::Open && flood.changed <= now).then_some(flood.changed)
    }

    /// Takes note that the finding `old` is now part of `new`.
    pub fn joined(&mut self, old: u64, new: u64) {
        if old != new {
            self.became.insert(old, new);
        }
    }

    /// The finding that says now what `id` said: itself, unless it became part of another,
    /// directly or through others.
    pub fn current(&self, mut id: u64) -> u64 {
        // No more steps than there are pairs, so that damaged data cannot make this go round.
        for _ in 0..self.became.len() {
            let Some(&next) = self.became.get(&id) else {
                break;
            };
            id = next;
        }
        id
    }

    pub fn has(&self, id: u64) -> bool {
        self.known.contains_key(&id)
    }

    pub fn versions(&self, id: u64) -> Option<&Versions> {
        self.known.get(&id).map(|known| &known.versions)
    }

    pub fn state(&self, id: u64) -> Option<State> {
        self.known.get(&id).map(|known| known.state)
    }

    /// What is known of a finding, as if the user had just dealt with it: see
    /// [`Core::has_news`].
    pub fn dealt_with(&self, id: u64) -> Option<Known> {
        let mut known = self.known.get(&id)?.clone();
        known.state = State::Resolved;
        Some(known)
    }

    /// The state and the level of a finding.
    pub fn standing(&self, id: u64) -> Option<(State, Level)> {
        let known = self.known.get(&id)?;
        Some((known.state, known.level))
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

    /// Findings of earlier runs, or dismissed, about something that `facts` are about too.
    fn sharing(&self, facts: &[Fact]) -> BTreeMap<u64, &Known> {
        let ids = facts.iter().filter_map(|fact| self.earlier.get(&fact.pair));
        ids.flatten()
            .filter_map(|&id| Some((id, self.known.get(&id)?)))
            .filter(|(_, known)| known.state != State::Superseded)
            .collect()
    }

    /// Findings of earlier runs that the user has not closed and that are about nothing more
    /// than `facts`, which are sorted.
    fn said_by(&self, facts: &[Fact]) -> BTreeSet<u64> {
        self.sharing(facts)
            .into_iter()
            .filter(|(_, known)| {
                let mut said = known.facts.iter();
                matches!(known.state, State::Open | State::SetAside)
                    && said.all(|fact| facts::mentions(facts, fact))
            })
            .map(|(id, _)| id)
            .collect()
    }

    /// Whether a version of this finding, with these facts, takes the place of a finding of an
    /// earlier run that its last version did not.
    pub fn replaces_more(&self, id: u64, facts: Vec<Fact>) -> bool {
        let known = self.known.get(&id).map_or(&[][..], |known| &known.replaces);
        let said = self.said_by(&facts::remembered(facts));
        said.iter().any(|other| !known.contains(other))
    }

    /// The open findings of a level, but one, each with when it changed last.
    fn open_at(&self, level: Level, except: u64) -> impl Iterator<Item = (Timestamp, u64)> {
        let known = self.known.iter();
        known
            .filter(move |&(&id, known)| {
                id != except && known.state == State::Open && known.level == level
            })
            .map(|(&id, known)| (known.changed, id))
    }

    /// The open finding to review that leaves when they are too many: the one that has not
    /// changed for longest, unless a crowd of them is about the proxies of one user.
    ///
    /// Any program can take the port of a proxy, as many times as it has copies, and the first
    /// finding is then the one worth reading. So the latest of the crowd leaves, but not one
    /// whose proxy is in force. Which port it is does not matter: that costs nothing to change.
    fn review_too_many(&self, except: u64, in_force: impl FnOnce() -> HashSet<u64>) -> Option<u64> {
        let reviews = || self.open_at(Level::Review, except);
        if reviews().count() < MAX_OPEN_REVIEW {
            return None;
        }
        let mut crowds: HashMap<u64, Vec<u64>> = HashMap::new();
        for (_, id) in reviews() {
            if let Some(user) = self.known.get(&id).and_then(|known| known.proxies_of) {
                crowds.entry(user).or_default().push(id);
            }
        }
        // Of two as large, the one with the latest finding.
        let size = |crowd: &Vec<u64>| (crowd.len(), crowd.iter().copied().max());
        let largest = crowds.into_values().max_by_key(size);
        let crowd = largest.filter(|crowd| crowd.len() > CROWD);
        crowd
            .and_then(|crowd| {
                let in_force = in_force();
                crowd.into_iter().filter(|id| !in_force.contains(id)).max()
            })
            .or_else(|| reviews().min().map(|(_, id)| id))
    }
}

/// Whether the sorted list `all` has everything that is in `some`.
fn includes(all: &[u64], some: &[u64]) -> bool {
    some.iter().all(|pair| all.binary_search(pair).is_ok())
}

/// Where a new version of a finding stands, and what the user is to be told.
pub(crate) struct Verdict {
    pub state: State,
    pub told: Level,
    /// For a finding raised for the first time, what the user knew already and at which level.
    before: Vec<Fact>,
    level_before: Level,
    /// For a finding that stays dismissed, the actions it has proposed so far.
    proposed: Vec<u64>,
}

impl Verdict {
    fn new(state: State, told: Level) -> Self {
        Self {
            state,
            told,
            before: Vec::new(),
            level_before: Level::Info,
            proposed: Vec::new(),
        }
    }
}

impl Core {
    /// Takes a version of a finding: saves it, closes those it replaces, tells who has to know.
    /// Returns the results of analyses already made for its files. The one that waited, if any, is
    /// older and is dropped. For the versions of the rules see [`accept`](Self::accept).
    pub(crate) fn accept_now(
        &mut self,
        mut finding: Finding,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Vec<FileAnalysis> {
        let id = finding.id;
        self.pace.take(id);
        self.keep_whole_lines(&mut finding);
        let facts = facts::of(&finding);
        let sorted = facts::remembered(facts.clone());
        let mut replaces = self.findings.said_by(&sorted);
        if let Some(before) = self.findings.known.get(&id) {
            replaces.extend(&before.replaces);
        }
        // Those that the rules themselves have merged.
        let merged = finding.supersedes.clone();
        finding.supersedes.extend(&replaces);
        finding.supersedes.sort_unstable();
        finding.supersedes.dedup();
        self.findings.keep_warnings(&mut finding, now);
        let content = content(&finding);
        if self
            .findings
            .known
            .get(&id)
            .is_some_and(|before| before.content == content)
        {
            return Vec::new();
        }

        let Verdict {
            state,
            told,
            before,
            level_before,
            proposed,
        } = self.judge(&finding, &facts, &merged, now);
        let mut actions = digests(&finding.actions);
        actions.extend(proposed);
        actions.sort_unstable();
        actions.dedup();
        // What the user was not told yet about another finding is told about this one.
        let waiting = |&id: &u64| self.notifier.is_waiting(id);
        let raised = finding.level > told || finding.supersedes.iter().any(waiting);
        let raised = raised && state == State::Open && finding.level > Level::Info;
        if finding.level > Level::Info && !self.findings.has(id) {
            self.flood.count(&finding, now);
        }
        // A proxy that goes on or off is no change of what was found.
        let steady = without_proxies(&finding);
        let last = self.findings.known.get(&id);
        if last.is_some_and(|known| known.state != state) {
            self.shown.forget(id);
        }
        let same = last.filter(|known| known.steady == steady && known.state == state);
        let changed = same.map_or(now, |known| known.changed);
        let versions = same.map(|known| known.versions.clone());
        self.findings.known.insert(
            id,
            Known {
                state,
                level: finding.level,
                changed,
                content,
                steady,
                versions: Versions::default(),
                facts: sorted,
                before,
                level_before,
                actions,
                told: told.max(finding.level),
                replaces: replaces.into_iter().collect(),
                proxies_of: proxies_of(&finding),
            },
        );
        let revision = self.save(&finding, state, raised, changed, out);
        if let Some(known) = self.findings.known.get_mut(&id) {
            known.versions = versions.unwrap_or_default().next(revision, &finding);
        }
        self.note_accepted(&finding, now);
        self.forget_moved(id);
        for &other in &finding.supersedes {
            // What it had still to say is said by this one.
            self.pace.take(other);
            self.findings.joined(other, id);
            self.supersede(other, out);
        }
        out.push(Output::News(News::Finding(summary(
            &finding, revision, state,
        ))));
        if is_closed(state) {
            self.notifier.forget(id);
        } else if raised {
            let told = self.notifier.add(id, finding.level, now);
            self.notify(told, out);
        }
        if state == State::Open && finding.level == Level::Review {
            while let Some(gone) = self
                .findings
                .review_too_many(id, || self.engine.findings_of_proxies_in_force())
            {
                if self.set_aside(gone, now, out).is_err() {
                    break;
                }
            }
        }
        self.let_go(now, out);
        self.tell_of_flood(now, out);
        self.forget_removed();
        self.analyses.want(&finding)
    }

    pub(crate) fn judge(
        &self,
        finding: &Finding,
        facts: &[Fact],
        merged: &[u64],
        now: Timestamp,
    ) -> Verdict {
        let mut verdict = match self.findings.known.get(&finding.id) {
            Some(before) => {
                // What the user closed under another number, before a restart, may come back as
                // part of this one.
                let mut clues = finding.clues.iter().zip(facts);
                let of_others =
                    before.is_closed() && !clues.all(|(clue, fact)| before.knows(clue, fact, now));
                let shared =
                    of_others.then(|| self.judge_shared(finding, facts, Some(before), now));
                let own = || Verdict {
                    before: before.before.clone(),
                    level_before: before.level_before,
                    ..judge_again(finding, facts, before, now)
                };
                shared.flatten().unwrap_or_else(own)
            }
            None => self.judge_new(finding, facts, merged, now),
        };
        // The user has decided already, whatever the rules still propose.
        if ignore::covers_all(self.archive.ignored(), finding) {
            let before = self.findings.known.get(&finding.id);
            verdict.state = State::Ignored;
            verdict.told = before.map_or(Level::Info, |before| before.told);
        }
        verdict
    }

    /// After a restart the rules find again what is still there, one clue after the other.
    fn judge_new(
        &self,
        finding: &Finding,
        facts: &[Fact],
        merged: &[u64],
        now: Timestamp,
    ) -> Verdict {
        let shared = self.judge_shared(finding, facts, None, now);
        // One fact that nobody knew is enough to tell the user.
        let mut verdict = shared.unwrap_or(Verdict::new(State::Open, Level::Info));
        // What the user was told about a finding holds for the one it became part of.
        for known in merged.iter().filter_map(|id| self.findings.known.get(id)) {
            if known.state == State::Open {
                verdict.told = verdict.told.max(known.told);
            }
        }
        verdict
    }

    /// Where a finding stands when the findings of earlier runs, those dismissed, and its own last
    /// version know everything it says; `None` when they do not.
    fn judge_shared(
        &self,
        finding: &Finding,
        facts: &[Fact],
        own: Option<&Known>,
        now: Timestamp,
    ) -> Option<Verdict> {
        let sharing = self.findings.sharing(facts);
        let mut sources: BTreeMap<u64, &Known> = BTreeMap::new();
        // Whether everything is among what the user left where it was.
        let mut left_there = true;
        for (clue, fact) in finding.clues.iter().zip(facts) {
            let knowing = sharing.iter().filter(|(_, k)| {
                let outdated =
                    k.state == State::Dismissed && self.findings.resolved_since(fact, k.changed);
                !outdated && k.knows(clue, fact, now)
            });
            let own = own.filter(|own| own.knows(clue, fact, now));
            let mut known = false;
            let mut left = false;
            for (id, source) in knowing
                .map(|(&id, &source)| (id, source))
                .chain(own.map(|own| (finding.id, own)))
            {
                known = true;
                left |= source.state == State::Dismissed;
                sources.insert(id, source);
            }
            if !known {
                return None;
            }
            left_there &= left;
        }

        if sources.is_empty() {
            return None;
        }
        let sources = || sources.values().copied();
        let mut verdict = Verdict::new(State::Open, Level::Info);
        for known in sources() {
            verdict.told = verdict.told.max(known.told);
            verdict.level_before = verdict
                .level_before
                .max(known.level)
                .max(known.level_before);
            verdict.before.extend(&known.facts);
        }
        verdict
            .before
            .extend(own.iter().flat_map(|own| &own.before));
        verdict.before = facts::remembered(verdict.before);
        let sorted = |actions: Vec<u64>| {
            let mut actions = actions;
            actions.sort_unstable();
            actions
        };
        let actions = digests(&finding.actions);
        let proposed = sorted(sources().flat_map(|k| &k.actions).copied().collect());
        // An action that was not there when the user chose to run none, or when what was closed
        // was dealt with, is news, whatever else is still open.
        let decided = |known: &Known| matches!(known.state, State::Resolved | State::Dismissed);
        if sources().any(decided) && !includes(&proposed, &actions) {
            verdict.told = Level::Info;
            return Some(verdict);
        }
        // One that is open is enough: nobody has dealt with it.
        if sharing.values().any(|known| !known.is_closed()) || finding.level > verdict.level_before
        {
            return Some(verdict);
        }
        // The user knows of the actions of what was dismissed, and of those of this finding; what
        // was closed otherwise proposes none any more.
        let settled = sources().filter(|k| k.state == State::Dismissed).chain(own);
        let settled = sorted(settled.flat_map(|k| &k.actions).copied().collect());
        if includes(&settled, &actions) {
            let mut states = sources().map(|known| known.state);
            let first = states.next().unwrap_or(State::Resolved);
            verdict.state = if left_there {
                State::Dismissed
            } else if first != State::Dismissed && states.all(|state| state == first) {
                first
            } else {
                // Part of it was not left there: finding that part again is news.
                State::Resolved
            };
            verdict.proposed = settled;
        }
        Some(verdict)
    }

    /// Says that findings are losing their place to others, when there is something new about it.
    /// The finding that says so is told again when the user had closed it, or after a quiet day.
    pub(crate) fn tell_of_flood(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        let Some(finding) = self.flood.next(now) else {
            return;
        };
        let raised = self.findings.known.get(&FLOOD).is_none_or(|before| {
            before.state != State::Open || Flood::is_another(before.changed, now)
        });
        self.findings.add_earlier(&finding, State::Open, now);
        let revision = self.save(&finding, State::Open, raised, now, out);
        out.push(Output::News(News::Finding(summary(
            &finding,
            revision,
            State::Open,
        ))));
        if raised {
            let told = self.notifier.add(FLOOD, finding.level, now);
            self.notify(told, out);
        }
        self.let_go(now, out);
    }

    /// Forgets what a finding just dismissed, or still dismissed, says of files moved since.
    pub(crate) fn forget_moved(&mut self, id: u64) {
        if self.findings.state(id) == Some(State::Dismissed) {
            // No run is later than its last change: only the times tell.
            let moved = self.archive.moved_files();
            self.findings.forget_moved(id, u64::MAX, &moved);
        }
    }

    /// Whether something was found since `before` that would have opened the finding again, had
    /// the user closed it then. `before` is `None` when nothing was remembered of it.
    pub(crate) fn has_news(&self, id: u64, before: Option<&Known>, now: Timestamp) -> bool {
        let content = |known: &Known| known.content;
        if self.findings.known.get(&id).map(content) == before.map(content) {
            return false;
        }
        let Some(before) = before else {
            return true;
        };
        let Ok(Some(StoredFinding { finding, .. })) = self.archive.finding(id) else {
            return true;
        };
        judge_again(&finding, &facts::of(&finding), before, now).state != before.state
    }

    /// Saves a finding, or keeps it in memory. Returns its revision.
    pub(crate) fn save(
        &mut self,
        finding: &Finding,
        state: State,
        untold: bool,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> u64 {
        match self.try_to_save(finding, state, untold, now, out) {
            Ok(revision) => revision,
            Err(error) => {
                let full = matches!(error, Error::Full(Limit::Findings));
                if full && state == State::Open && finding.level > Level::Info {
                    self.flood.no_room();
                }
                self.archive.keep(finding, state, now, &error)
            }
        }
    }

    fn try_to_save(
        &mut self,
        finding: &Finding,
        state: State,
        untold: bool,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) -> Result<u64, Error> {
        loop {
            let error = match self.archive.save(finding, state, untold, now) {
                Err(error @ Error::Full(Limit::Findings)) => error,
                other => return other,
            };
            // Only what is in the store takes a place there. Findings that only inform stay
            // open until something needs their place: nobody can close them, and they would
            // fill the store in a few weeks.
            let saved = |&(_, id): &(Timestamp, u64)| !self.archive.is_unsaved(id);
            let open_at = |level| self.findings.open_at(level, finding.id);
            let information = open_at(Level::Info).find(saved);
            let review = open_at(Level::Review).filter(saved).min();
            match (information, review) {
                (Some((_, id)), _) => self.set_state(id, State::Resolved, now, out)?,
                (None, Some((_, id))) if state == State::Open && finding.level > Level::Info => {
                    self.set_aside(id, now, out)?;
                }
                _ => return Err(error),
            }
        }
    }

    /// Closes a finding for lack of room: the user has decided nothing about it.
    fn set_aside(&mut self, id: u64, now: Timestamp, out: &mut Vec<Output>) -> Result<(), Error> {
        let changed = self.findings.known.get(&id).map_or(now, |k| k.changed);
        self.set_state(id, State::SetAside, now, out)?;
        self.archive.count_set_aside();
        let closed = self.findings.flood_closed(now);
        self.flood.set_aside(changed, now, closed);
        Ok(())
    }

    /// Forgets the findings that memory had no room for, and says so. What the store holds of
    /// them is an old version: the next change is news, whatever it says. What the user has
    /// closed stays known: it was decided about the last version.
    pub(crate) fn let_go(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        for StoredFinding { entry, finding } in self.archive.take_dropped() {
            if is_closed(entry.state) {
                continue;
            }
            self.findings.known.remove(&entry.id);
            self.shown.forget(entry.id);
            if entry.state == State::Open {
                let summary = summary(&finding, entry.revision, State::SetAside);
                out.push(Output::News(News::Finding(summary)));
                if finding.level > Level::Info {
                    let closed = self.findings.flood_closed(now);
                    self.flood.set_aside(entry.changed, now, closed);
                }
            }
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
        self.note_state(id, state, now, out);
        Ok(())
    }

    /// Follows in memory a state that was saved, and tells of it.
    pub(crate) fn note_state(
        &mut self,
        id: u64,
        state: State,
        now: Timestamp,
        out: &mut Vec<Output>,
    ) {
        if let Some(known) = self.findings.known.get_mut(&id) {
            known.state = state;
            known.changed = now;
            known.versions = Versions::default();
        }
        self.shown.forget(id);
        if is_closed(state) {
            self.notifier.forget(id);
            if id == FLOOD {
                self.flood.closed();
            }
        }
        if state == State::Dismissed {
            self.findings.index_dismissed(id);
        }
        self.tell_of(id, out);
    }

    /// `id` is now part of another finding, which was saved saying so. One that is closed stays
    /// as it was closed: that is what was done about it.
    fn supersede(&mut self, id: u64, out: &mut Vec<Output>) {
        let Some(known) = self.findings.known.get_mut(&id) else {
            return;
        };
        if is_closed(known.state) {
            return;
        }
        known.state = State::Superseded;
        self.shown.forget(id);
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
            let untold = self.notifier.is_waiting(id);
            match self.try_to_save(&stored.finding, state, untold, now, out) {
                Ok(_) => self.tell_of(id, out),
                // A finding that is in the store already needs no room.
                Err(Error::Full(_)) => {}
                Err(_) => return,
            }
        }
        self.archive.close_outdated(now);
    }

    /// Forgets the closed findings that the store removed to make room.
    fn forget_removed(&mut self) {
        if self.findings.known.len() <= MAX_FINDINGS + SPARE {
            return;
        }
        let Some(store) = self.archive.store() else {
            // Nothing says which ones matter: the open ones do, and the latest.
            let excess = self.findings.known.len() - MAX_FINDINGS;
            let ids = self.findings.known.keys().filter(|&&id| id != FLOOD);
            for id in ids.take(excess).copied().collect::<Vec<_>>() {
                self.findings.known.remove(&id);
            }
            let known = &self.findings.known;
            self.analyses.retain(|id| known.contains_key(&id));
            self.shown.retain(|id| known.contains_key(&id));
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
        self.analyses.retain(|id| known.contains_key(&id));
        self.shown.retain(|id| known.contains_key(&id));
        self.findings.earlier.retain(|_, ids| {
            ids.retain(|id| known.contains_key(id));
            !ids.is_empty()
        });
        let became = self.findings.became.keys();
        let gone: Vec<u64> = became
            .copied()
            .filter(|&old| !known.contains_key(&self.findings.current(old)))
            .collect();
        for old in gone {
            self.findings.became.remove(&old);
        }
    }
}

/// The user, as a digest, when a finding says nothing but who serves the proxies of that one.
fn proxies_of(finding: &Finding) -> Option<u64> {
    let mut users = finding.clues.iter().map(|clue| match &clue.subject {
        Subject::Proxy(proxy) => Some(match &proxy.scope {
            UserScope::Machine => None,
            // Windows ignores the case of an identifier.
            UserScope::User(id) => Some(id.to_lowercase()),
        }),
        _ => None,
    });
    let first = users.next()??;
    users
        .all(|user| user.is_some_and(|user| user == first))
        .then(|| digest(&first))
}

/// Whether there is nothing left to say about a finding. Setting one aside was nobody's choice.
pub(crate) fn is_closed(state: State) -> bool {
    !matches!(state, State::Open | State::SetAside)
}

/// Where a finding known in this run stands with its new version.
fn judge_again(finding: &Finding, facts: &[Fact], before: &Known, now: Timestamp) -> Verdict {
    if !before.is_closed() && before.state != State::SetAside {
        return Verdict::new(State::Open, before.told);
    }
    let mut clues = finding.clues.iter().zip(facts);
    let nothing_new = clues.all(|(clue, fact)| before.knows(clue, fact, now));
    // The rules may still propose what the user has done already.
    let nothing_to_do = includes(&before.actions, &digests(&finding.actions));
    if nothing_new && nothing_to_do && finding.level <= before.level.max(before.level_before) {
        let mut verdict = Verdict::new(before.state, before.told);
        if before.state == State::Dismissed {
            verdict.proposed.clone_from(&before.actions);
        }
        return verdict;
    }
    // What the user had closed is back, or something was added to it. An action not proposed
    // before a dismissal is news even when its facts are not.
    let silent = nothing_new && !matches!(before.state, State::Resolved | State::Dismissed);
    Verdict::new(State::Open, if silent { before.told } else { Level::Info })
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
        State::SetAside => tripwarden_protocol::State::SetAside,
        State::Dismissed => tripwarden_protocol::State::Dismissed,
    }
}

/// Sorted digests, to tell whether a list holds what another one does.
fn digests(actions: &[Action]) -> Vec<u64> {
    let mut digests: Vec<u64> = actions.iter().map(digest).collect();
    digests.sort_unstable();
    digests
}

fn content(finding: &Finding) -> u64 {
    let mut hasher = hasher();
    finding.level.hash(&mut hasher);
    finding.clues.hash(&mut hasher);
    finding.programs.hash(&mut hasher);
    finding.files.hash(&mut hasher);
    finding.actions.hash(&mut hasher);
    finding.proxy_programs.hash(&mut hasher);
    finding.supersedes.hash(&mut hasher);
    hasher.finish()
}
