//! What a proxy of Windows that goes on or off changes in a saved finding: which of its actions
//! leave the browser with a proxy nobody serves.
//!
//! Whoever runs the proxy can switch it as often as they like, so this alone neither makes the
//! user's requests fail nor writes the finding again and again.

use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::num::NonZeroU64;

use tripwarden_core::{Action, Finding, RuleId, Timestamp, WinPath};
use tripwarden_store::{State, StoredFinding, path_digest};

use crate::clock::Timer;
use crate::core::{Core, Output};
use crate::findings::Findings;

/// How long a finding keeps warning about a proxy that is gone. One that comes back before is as
/// if it had never gone; a warning too many does no harm for so long.
const KEPT_FOR: i64 = 60_000;

/// The latest versions of a finding, which differ only by its proxies.
#[derive(Clone, Default)]
pub(crate) struct Versions {
    /// The first of them; zero, which is no revision, when there are none.
    first: u64,
    /// The programs whose proxies it warns about, as [`path_digest`], and since which version.
    warned: Vec<(NonZeroU64, u64)>,
}

/// Warnings about proxies that are gone, still in the finding.
pub(crate) struct Fading {
    since: Timer,
    /// The programs that still serve one.
    left: HashSet<NonZeroU64>,
}

impl Versions {
    /// With one more version.
    pub fn next(self, revision: u64, finding: &Finding) -> Self {
        let since = |program| {
            let known = self.warned.iter().find(|(known, _)| *known == program);
            known.map_or(revision, |&(_, since)| since)
        };
        let programs = finding.proxy_programs.iter().map(path_digest);
        Self {
            first: if self.first == 0 {
                revision
            } else {
                self.first
            },
            warned: programs.map(|program| (program, since(program))).collect(),
        }
    }
}

/// A digest of a finding without what a proxy that goes on or off changes in it. The clue about
/// a proxy stays when it goes, and takes another time when it is back; the programs only
/// suspected are those that were running then.
pub(crate) fn without_proxies(finding: &Finding) -> u64 {
    let mut hasher = DefaultHasher::new();
    finding.level.hash(&mut hasher);
    for clue in &finding.clues {
        (clue.rule, clue.weight, &clue.subject, &clue.detail).hash(&mut hasher);
        if clue.rule != RuleId::UnsignedProxy {
            (clue.at, clue.change).hash(&mut hasher);
        }
    }
    let named = finding.programs.iter().filter(|p| !p.suspected);
    named.for_each(|program| program.hash(&mut hasher));
    finding.files.hash(&mut hasher);
    finding.actions.hash(&mut hasher);
    finding.supersedes.hash(&mut hasher);
    hasher.finish()
}

/// The programs that the actions of a finding are about, once each and in their order.
fn programs_of(finding: &Finding) -> Vec<&WinPath> {
    // Looked up by their key: there can be a thousand to end.
    let running: HashMap<_, _> = finding
        .programs
        .iter()
        .filter_map(|program| Some((program.process, program.image.as_ref()?)))
        .collect();
    let mut seen = HashSet::new();
    let programs = finding.actions.iter().filter_map(|action| match action {
        Action::TerminateProcess(key) => running.get(key).copied(),
        _ => finding.program_of(action),
    });
    programs.filter(|program| seen.insert(*program)).collect()
}

impl Findings {
    /// Leaves in a new version of a finding the warnings about proxies gone for less than
    /// [`KEPT_FOR`].
    pub fn keep_warnings(&mut self, finding: &mut Finding, now: Timestamp) {
        if let Some(programs) = self.kept_warnings(finding, now) {
            finding.proxy_programs = programs;
        }
    }

    /// The programs that this version is to warn about, when they are not those it has. Also for
    /// one that is held back: a proxy is gone since then, not since it is accepted.
    pub fn kept_warnings(&mut self, finding: &Finding, now: Timestamp) -> Option<Vec<WinPath>> {
        let id = finding.id;
        let warned = self.versions(id).map_or(&[][..], |v| &v.warned);
        let left: HashSet<_> = finding.proxy_programs.iter().map(path_digest).collect();
        if warned.iter().all(|(program, _)| left.contains(program)) {
            self.fading.remove(&id);
            return None;
        }
        let shown: HashSet<_> = warned.iter().map(|&(program, _)| program).collect();
        let shown = &shown | &left;
        let fading = self.fading.entry(id).or_insert_with(|| Fading {
            since: Timer::started(now),
            left: HashSet::new(),
        });
        if fading.since.passed(now, KEPT_FOR) {
            self.fading.remove(&id);
            return None;
        }
        fading.left = left;
        let programs = programs_of(finding).into_iter();
        let programs = programs.filter(|program| shown.contains(&path_digest(program)));
        Some(programs.cloned().collect())
    }

    /// Whether the last version of a finding warns of all the proxies that this one does: a
    /// warning that is missing could cost the user the internet.
    pub fn warns_of_all(&self, finding: &Finding) -> bool {
        let warned = self.versions(finding.id).map_or(&[][..], |v| &v.warned);
        let mut programs = finding.proxy_programs.iter().map(path_digest);
        programs.all(|program| warned.iter().any(|&(known, _)| known == program))
    }

    /// Whether what the user asks for, having seen the version `seen`, holds for the finding as
    /// it is now: it does when nothing but proxies went on or off since, unless one of the
    /// actions `chosen` now leaves without its program a proxy that version did not warn about.
    pub fn still_holds<'a>(
        &self,
        stored: &'a StoredFinding,
        seen: u64,
        mut chosen: impl Iterator<Item = &'a Action>,
    ) -> bool {
        let StoredFinding { entry, finding } = stored;
        if seen == entry.revision {
            return true;
        }
        let Some(versions) = self.versions(entry.id) else {
            return false;
        };
        let is_untold = |program: &WinPath| {
            let program = path_digest(program);
            let mut warned = versions.warned.iter();
            warned.any(|&(known, since)| known == program && since > seen)
        };
        versions.first != 0
            && (versions.first..entry.revision).contains(&seen)
            && !chosen.any(|action| finding.program_of(action).is_some_and(is_untold))
    }
}

impl Core {
    /// Takes away the warnings about proxies that have not come back.
    pub(crate) fn drop_warnings(&mut self, now: Timestamp, out: &mut Vec<Output>) {
        let fading = self.findings.fading.iter_mut();
        let due = fading.filter_map(|(&id, fading)| {
            let is_due = fading.since.passed(now, KEPT_FOR);
            is_due.then(|| (id, std::mem::take(&mut fading.left)))
        });
        let due: Vec<_> = due.collect();
        let mut results = Vec::new();
        for (id, left) in due {
            // The version that waits knows better who serves a proxy now.
            if let Some(finding) = self.pace.take(id) {
                results.extend(self.accept_now(finding, now, out));
                self.findings.fading.remove(&id);
                continue;
            }
            let state = self.findings.state(id);
            let stored = self.archive.finding(id);
            if let Ok(Some(StoredFinding { mut finding, .. })) = stored
                && state.is_some_and(|state| state != State::Superseded)
            {
                let serves = |program: &WinPath| left.contains(&path_digest(program));
                finding.proxy_programs.retain(serves);
                results.extend(self.accept_now(finding, now, out));
            }
            self.findings.fading.remove(&id);
        }
        self.give(results, now, now, out);
    }
}
