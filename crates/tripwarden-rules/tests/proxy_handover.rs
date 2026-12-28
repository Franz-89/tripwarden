//! A proxy setting served by one program after another: what is said of the first one stays.

use std::collections::BTreeMap;

use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Engine, Event, EventKind, FileFacts, Finding,
    Level, ProxyKind, ProxySetting, RuleId, Sha256, Signature, Subject, Timestamp, Unexamined,
    WinPath,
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
            real_path: None,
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
fn whoever_takes_turns_hides_nobody_whenever_each_came() {
    // Known only for the port, and neither the first nor the last to take it.
    let mut bench = Bench::new();
    let program = |n: usize| format!(r"C:\Users\u\AppData\Roaming\{n}\next.exe");
    for n in 0..50 {
        bench.send(unsigned(&program(n)));
        bench.send(set(Some(&program(n)), Change::Added));
    }
    for n in 0..50 {
        let path = program(n);
        let its_own = |finding: &&Finding| servers_of(finding).eq([path.as_str()]);
        let finding = bench.live.values().find(its_own).expect("it stays");
        assert_eq!(finding.level, Level::Review);
    }
    // One of them back at the port warns again, in its own finding.
    assert_eq!(bench.send(set(Some(&program(20)), Change::Added)), 1);
    assert_eq!(bench.live.len(), 50);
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

#[test]
fn the_finding_of_the_proxy_in_force_is_known_also_when_it_is_closed() {
    let mut bench = Bench::new();
    let in_force = |bench: &Bench| -> Vec<u64> {
        bench
            .engine
            .findings_of_proxies_in_force()
            .into_iter()
            .collect()
    };
    let by_program = |bench: &Bench, program: &str| {
        let mut live = bench.live.iter();
        let found = live.find(|(_, finding)| servers_of(finding).any(|by| by == program));
        *found.unwrap().0
    };
    for program in [FIRST, SECOND] {
        bench.send(unsigned(program));
        bench.send(set(Some(program), Change::Added));
        assert_eq!(in_force(&bench), [by_program(&bench, program)]);
    }
    bench.at += 2 * DAY;
    bench.send(unsigned(r"C:\x\a.exe"));
    bench.send(unsigned(r"C:\x\b.exe"));
    assert_eq!(in_force(&bench), [by_program(&bench, SECOND)]);
    bench.send(set(None, Change::Removed));
    assert!(in_force(&bench).is_empty());
}
