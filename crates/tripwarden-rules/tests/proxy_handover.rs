//! A proxy setting served by one program after another: what is said of the first one stays.

use std::collections::BTreeMap;

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Engine, Event, EventKind, FileFacts, Finding,
    Level, ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject, Timestamp, Unexamined,
    UserScope, WinPath,
};
use tripwarden_rules::{Config, RulesEngine};

const FIRST: &str = r"C:\Users\u\AppData\Roaming\net\proxy.exe";
const SECOND: &str = r"C:\Users\u\AppData\Roaming\web\other.exe";
const DAY: i64 = 24 * 60 * 60 * 1_000;

struct Bench {
    engine: RulesEngine,
    at: i64,
    /// The findings as they stand.
    live: BTreeMap<u64, Finding>,
}

impl Bench {
    fn new() -> Self {
        Self {
            engine: RulesEngine::new(Config::default()),
            at: 1_700_000_000_000,
            live: BTreeMap::new(),
        }
    }

    /// Returns how many findings are new or changed.
    fn send(&mut self, kind: EventKind) -> usize {
        self.at += 1_000;
        let found = self.engine.observe(&Event {
            at: Timestamp(self.at),
            kind,
        });
        let count = found.len();
        for finding in found {
            for old in &finding.supersedes {
                self.live.remove(old);
            }
            self.live.insert(finding.id, finding);
        }
        count
    }

    /// The programs named as serving a proxy, by finding.
    fn servers(&self) -> Vec<Vec<&str>> {
        self.live
            .values()
            .map(|finding| servers_of(finding).collect())
            .collect()
    }
}

fn servers_of(finding: &Finding) -> impl Iterator<Item = &str> {
    finding.clues.iter().filter_map(|clue| match &clue.subject {
        Subject::Proxy(proxy) => Some(proxy.local_program.as_ref()?.text.as_str()),
        _ => None,
    })
}

fn served_by(program: Option<&str>) -> ProxySetting {
    ProxySetting {
        scope: Default::default(),
        kind: ProxyKind::Server,
        value: "127.0.0.1:8080".into(),
        local_program: program.map(WinPath::new),
    }
}

fn set(program: Option<&str>, change: Change) -> EventKind {
    EventKind::Proxy {
        change,
        proxy: served_by(program),
        suspects: Vec::new(),
    }
}

fn facts(path: &str, signature: Option<Signature>) -> EventKind {
    let unexamined = signature.is_none().then_some(Unexamined::Unreadable);
    EventKind::FileFacts {
        facts: FileFacts {
            path: WinPath::new(path),
            sha256: signature.is_some().then_some(Sha256([7; 32])),
            signature,
            from_internet: None,
            hidden: None,
            unexamined,
        },
    }
}

fn unsigned(path: &str) -> EventKind {
    facts(path, Some(Signature::Unsigned))
}

fn run_key(name: &str, target: &str) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: name.into(),
            command: target.into(),
            target: Some(WinPath::new(target)),
        },
        suspects: Vec::new(),
    }
}

/// An unsigned program that starts with Windows and serves the proxy.
fn malicious_first() -> (Bench, Finding) {
    let mut bench = Bench::new();
    bench.send(unsigned(FIRST));
    bench.send(run_key("Net", FIRST));
    bench.send(set(Some(FIRST), Change::Added));
    let found: Vec<Finding> = bench.live.values().cloned().collect();
    let [found] = <[Finding; 1]>::try_from(found).expect("one finding");
    assert_eq!(found.level, Level::High);
    let actions = &found.actions;
    assert!(matches!(
        actions[..],
        [Action::Quarantine { .. }, Action::RemoveAutostart(_)]
    ));
    (bench, found)
}

/// Whether the finding still says of the first program what it said, and proposes the same.
fn assert_kept(bench: &Bench, before: &Finding) {
    let now = bench.live.get(&before.id).expect("its finding stays");
    assert_eq!(now.level, before.level);
    assert_eq!(now.actions, before.actions);
    let said = |finding: &Finding| -> Vec<(RuleId, Subject)> {
        let clues = finding.clues.iter();
        clues
            .map(|clue| (clue.rule, clue.subject.clone()))
            .collect()
    };
    assert_eq!(said(now), said(before));
}

#[test]
fn a_program_that_leaves_the_port_to_another_keeps_its_clue() {
    let (mut bench, first) = malicious_first();
    bench.send(unsigned(SECOND));
    assert!(bench.send(set(Some(SECOND), Change::Added)) >= 1);
    assert_kept(&bench, &first);
    assert_eq!(bench.servers(), [[FIRST], [SECOND]]);
    // Listed again, neither is news.
    assert_eq!(bench.send(set(Some(SECOND), Change::Present)), 0);
}

#[test]
fn a_successor_does_not_close_the_finding_of_a_program_that_is_no_longer_updated() {
    let (mut bench, first) = malicious_first();
    bench.at += 2 * DAY;
    bench.send(unsigned(SECOND));
    assert_eq!(bench.send(set(Some(SECOND), Change::Added)), 1);
    assert_kept(&bench, &first);
    assert_eq!(bench.servers(), [[FIRST], [SECOND]]);
}

#[test]
fn a_successor_found_signed_later_takes_nothing_from_the_first() {
    let (mut bench, first) = malicious_first();
    bench.send(facts(SECOND, None));
    bench.send(set(Some(SECOND), Change::Added));
    let signer = "Example".into();
    bench.send(facts(SECOND, Some(Signature::Trusted { signer })));
    assert_kept(&bench, &first);
}

#[test]
fn many_successors_do_not_push_out_the_first() {
    let (mut bench, first) = malicious_first();
    for n in 0..150 {
        let next = format!(r"C:\Users\u\AppData\Roaming\{n}\next.exe");
        bench.send(unsigned(&next));
        bench.send(run_key(&format!("Next{n}"), &next));
        bench.send(set(Some(&next), Change::Added));
    }
    assert_kept(&bench, &first);
}

#[test]
fn programs_known_only_for_the_port_share_a_few_findings_and_the_first_stay() {
    let mut bench = Bench::new();
    let program = |n: usize| format!(r"C:\Users\u\AppData\Roaming\{n}\next.exe");
    for n in 0..50 {
        bench.send(unsigned(&program(n)));
        bench.send(set(Some(&program(n)), Change::Added));
    }
    let expected: Vec<[String; 1]> = [0, 1, 2, 49].map(|n| [program(n)]).into();
    assert_eq!(bench.servers(), expected);
    // One of those left out is news when it is back.
    assert_eq!(bench.send(set(Some(&program(20)), Change::Added)), 1);
    assert_eq!(bench.servers()[3], [program(20)]);
}

/// Programs that take the port of the whole PC one after the other, each known only for that.
fn take_turns(bench: &mut Bench) {
    for n in 0..20 {
        let next = format!(r"C:\Users\u\AppData\Roaming\{n}\next.exe");
        bench.send(unsigned(&next));
        bench.send(set(Some(&next), Change::Added));
    }
}

#[test]
fn taking_turns_gives_up_no_clue_of_another_user_or_still_in_force() {
    let user = UserScope::User("S-1-5-21-1001".into());
    for (kind, scope, in_force) in [
        (ProxyKind::Script, UserScope::Machine, true),
        (ProxyKind::Server, user, false),
    ] {
        let mut bench = Bench::new();
        // The latest finding when the turns begin to share one.
        for program in [r"C:\x\a.exe", r"C:\x\b.exe", r"C:\x\c.exe", FIRST] {
            bench.send(unsigned(program));
            bench.send(set(Some(program), Change::Added));
        }
        let other = ProxySetting {
            kind,
            scope,
            ..served_by(Some(FIRST))
        };
        bench.send(EventKind::Proxy {
            change: Change::Added,
            proxy: other.clone(),
            suspects: Vec::new(),
        });
        if !in_force {
            bench.send(EventKind::Proxy {
                change: Change::Removed,
                proxy: other.clone(),
                suspects: Vec::new(),
            });
        }
        take_turns(&mut bench);
        let subject = Subject::Proxy(other);
        let mut clues = bench.live.values().flat_map(|finding| &finding.clues);
        assert!(clues.any(|clue| clue.subject == subject), "{kind:?}");
        assert_eq!(bench.live.len(), 5, "{kind:?}");
    }
}

#[test]
fn a_port_with_nobody_behind_for_a_moment_says_nothing_new() {
    let (mut bench, first) = malicious_first();
    bench.send(set(None, Change::Present));
    assert_eq!(
        bench.send(set(Some(FIRST), Change::Present)),
        1,
        "it warns again"
    );
    assert_kept(&bench, &first);
    // Taken away while nobody listens: set again, it is news.
    bench.send(set(None, Change::Removed));
    assert_eq!(bench.send(set(Some(FIRST), Change::Present)), 1);
    assert_kept(&bench, &first);
}
