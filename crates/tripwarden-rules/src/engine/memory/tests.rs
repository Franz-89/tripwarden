use tripwarden_core::{
    AnalysisOutcome, AutostartEntry, AutostartKind, Change, Engine, Event, EventKind,
    ExclusionKind, FileAnalysis, FileFacts, Finding, KnownMalware, MalwareSource, ProcessKey,
    Sha256, Signature, Timestamp, WinPath,
};

use super::super::Said;
use super::*;
use crate::{Config, size};

const T0: i64 = 1_700_000_000_000;

pub(in crate::engine) struct Bench {
    pub(in crate::engine) engine: RulesEngine,
    pub(in crate::engine) at: i64,
}

impl Bench {
    pub(in crate::engine) fn new() -> Self {
        Self::with(Limits::default())
    }

    pub(in crate::engine) fn with(limits: Limits) -> Self {
        Self {
            engine: RulesEngine::with_limits(Config::default(), limits),
            at: T0,
        }
    }

    pub(in crate::engine) fn send(&mut self, kind: EventKind) -> Vec<Finding> {
        self.at += 1;
        let next = self.engine.next_id;
        let found = self.engine.observe(&Event {
            at: Timestamp(self.at),
            kind,
        });
        // Whatever the event opened is told, unless it is part of another by now.
        for id in next..self.engine.next_id {
            assert!(
                found.iter().any(|finding| finding.id == id)
                    || self.engine.became.contains_key(&id),
                "finding {id} was never returned"
            );
        }
        found
    }

    pub(in crate::engine) fn start(
        &mut self,
        pid: u32,
        parent: Option<u32>,
        image: &str,
        command: &str,
    ) {
        self.send(EventKind::ProcessStarted {
            process: key(pid),
            parent: parent.map(key),
            image: Some(WinPath::new(image)),
            command_line: Some(command.into()),
        });
    }

    pub(in crate::engine) fn end(&mut self, pid: u32) {
        self.send(EventKind::ProcessEnded { process: key(pid) });
    }

    pub(in crate::engine) fn command(&self, pid: u32) -> Option<usize> {
        let process = self.engine.processes.get(&key(pid))?;
        Some(process.command_line.as_ref().map_or(0, String::len))
    }

    /// Whether what each table is counted to take is what its records take.
    pub(in crate::engine) fn counted_right(&self) {
        let engine = &self.engine;
        let processes: usize = engine.processes.values().map(Process::size).sum();
        assert_eq!(engine.memory.processes.bytes, processes, "processes");
        let files: usize = engine
            .files
            .iter()
            .map(|(path, record)| record.counted(path))
            .sum();
        assert_eq!(engine.memory.files.bytes, files, "files");
        let autostarts: usize = engine.autostarts.values().map(Autostart::size).sum();
        assert_eq!(engine.memory.autostarts.bytes, autostarts, "autostarts");
        let settings: usize = engine.settings.keys().map(setting_bytes).sum();
        assert_eq!(engine.memory.settings.bytes, settings, "settings");
        let findings: usize = engine.groups.values().map(|group| group.bytes).sum();
        assert_eq!(engine.memory.findings.bytes, findings, "findings");
        // Each finding and each process given up know of each other.
        let listed: usize = engine.given_up.values().map(BTreeSet::len).sum();
        let given_up = engine.groups.iter().flat_map(|(&id, group)| {
            let keys = group.given_up.iter();
            keys.map(move |(key, file)| (id, key, file))
        });
        assert_eq!(given_up.clone().count(), listed, "given up");
        let files = engine.given_up_files.values().flat_map(BTreeMap::values);
        let with_file = given_up.clone().filter(|(.., file)| file.is_some());
        assert_eq!(
            with_file.count(),
            files.sum::<u32>() as usize,
            "their files"
        );
        for (id, key, file) in given_up {
            assert!(engine.given_up[key].contains(&id));
            assert!(file.is_none_or(|file| engine.given_up_files[&file].contains_key(&id)));
        }
        // What is remembered of the texts is what they say.
        for (&id, group) in &engine.groups {
            for entry in &group.entries {
                let said = Said::new(&entry.clue, &engine.keys);
                assert_eq!(entry.said.digest, said.digest);
                assert_eq!(entry.said.bytes, said.bytes);
            }
            if let Some(finding) = engine.finding(id) {
                let written = engine.written(id, &finding);
                assert_eq!(written.bytes, size::finding(&finding));
                let chain = engine.chain_bytes(id, &finding);
                let kept = chain + engine.given_up_bytes(id);
                assert_eq!(group.bytes, written.bytes + kept, "finding {id}");
            }
        }
    }
}

pub(in crate::engine) fn key(pid: u32) -> ProcessKey {
    ProcessKey {
        pid,
        started: Timestamp(T0),
    }
}

pub(in crate::engine) fn facts(path: &str) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            real_path: None,
            path: WinPath::new(path),
            sha256: Some(Sha256([1; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

pub(in crate::engine) fn autostart(name: u32, change: Change, command: String) -> EventKind {
    EventKind::Autostart {
        change,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: format!("n{name}"),
            command,
            target: Some(WinPath::new(format!(r"C:\Program Files\V\{name}.exe"))),
        },
        suspects: Vec::new(),
    }
}

pub(in crate::engine) fn known_malware(path: &str) -> EventKind {
    EventKind::FileAnalysis {
        analysis: FileAnalysis {
            path: WinPath::new(path),
            sha256: None,
            outcome: AnalysisOutcome::Completed { yara: Vec::new() },
            known: Some(KnownMalware {
                name: None,
                source: MalwareSource::HashList,
            }),
        },
    }
}

pub(in crate::engine) fn exclusion(value: String) -> EventKind {
    EventKind::DefenderExclusion {
        change: Change::Added,
        kind: ExclusionKind::Path,
        value,
        suspects: Vec::new(),
    }
}

pub(in crate::engine) const TOOL: &str = r"C:\Tools\t.exe";
pub(in crate::engine) const SUSPECT: &str = r"C:\Users\u\AppData\Local\Temp\a\s.exe";

fn line() -> String {
    "x".repeat(2_048)
}

/// Starts this many processes with long command lines, from this PID on.
fn flood(bench: &mut Bench, from: u32, count: u32, ended: bool) {
    let line = line();
    for pid in from..from + count {
        bench.start(pid, None, TOOL, &line);
        if ended {
            bench.end(pid);
        }
    }
}

#[test]
fn what_enters_changes_and_leaves_is_counted() {
    let mut bench = Bench::new();
    for round in 0..3 {
        for index in 0..200 {
            let pid = round * 10_000 + index;
            let image = format!(
                r"C:\Users\u\AppData\Local\Temp\{index}\{}.exe",
                "y".repeat(200)
            );
            bench.start(pid, Some(pid.saturating_sub(1)), &image, &line());
            bench.send(facts(&image));
            bench.send(autostart(index, Change::Added, "z".repeat(3_000)));
            bench.send(exclusion(format!(r"C:\{index}\{}", "w".repeat(3_000))));
            bench.send(autostart(index, Change::Removed, String::new()));
            bench.end(pid);
        }
        // A day later the findings close and the old records go.
        bench.at += 2 * 24 * 60 * 60 * 1_000;
        bench.counted_right();
    }
    flood(&mut bench, 100_000, 2_000, false);
    bench.counted_right();
}

#[test]
fn the_real_path_of_a_file_is_counted() {
    let mut read = facts(TOOL);
    let EventKind::FileFacts { facts } = &mut read else {
        unreachable!()
    };
    let before = facts_bytes(facts);
    facts.real_path = Some(Box::new(WinPath::new(r"D:\Store\tool.exe")));
    assert_eq!(facts_bytes(facts) - before, size_of::<WinPath>() + 17);
}

#[test]
fn long_lines_are_cut_before_anything_is_forgotten() {
    let mut bench = Bench::new();
    bench.start(1, None, TOOL, &line());
    bench.end(1);
    bench.send(facts(SUSPECT));
    bench.start(2, None, SUSPECT, &line());
    flood(&mut bench, 10, 8_000, false);
    assert!(bench.engine.memory.processes.bytes <= Limits::default().processes.bytes);
    // Cut, not forgotten, and the one a finding names keeps the whole line.
    assert!(bench.command(1).is_some_and(|length| length < 300));
    assert_eq!(bench.command(2), Some(2_048));
    assert_eq!(bench.engine.processes.len(), 8_002);
    bench.counted_right();
}

#[test]
fn the_ended_leave_before_their_running_descendants_and_the_running() {
    let mut bench = Bench::new();
    // An ordinary program, and one ended whose child still runs.
    bench.start(1, None, TOOL, "");
    bench.start(2, None, TOOL, "");
    bench.start(3, Some(2), TOOL, "");
    bench.end(2);
    bench.start(4, None, TOOL, "");
    bench.end(4);
    // More than the limit holds even with the lines cut, and none of these is a long record:
    // among them the oldest leave first.
    let image = format!(r"C:\Tools\{}.exe", "t".repeat(200));
    let line = line();
    for pid in 10..19_010 {
        bench.start(pid, None, &image, &line);
        bench.end(pid);
    }
    for pid in [100_000, 100_001] {
        bench.start(pid, None, TOOL, "");
    }
    assert!(bench.engine.memory.processes.bytes <= Limits::default().processes.bytes);
    assert!(bench.command(4).is_none(), "ended and needed by nobody");
    for pid in [1, 2, 3] {
        assert!(bench.command(pid).is_some(), "{pid}");
    }
    bench.counted_right();
}

#[test]
fn the_suspected_stay_however_many_start_after_them() {
    let mut bench = Bench::new();
    bench.send(facts(SUSPECT));
    bench.start(1, None, SUSPECT, "s.exe");
    bench.end(1);
    bench.start(2, None, r"C:\Office\winword.exe", "");
    flood(&mut bench, 10, 30_000, false);
    assert_eq!(bench.command(1), Some(5));
    // The newest are followed too.
    assert!(bench.command(30_009).is_some());
    bench.counted_right();
}

#[test]
fn many_suspected_leave_room_to_follow_the_others() {
    let mut bench = Bench::new();
    // What findings name takes all the room by itself.
    let held = &mut bench.engine.memory.processes;
    held.change(0, Limits::default().processes.bytes);
    let kept = |bench: &Bench| -> usize {
        let processes = bench.engine.processes.values();
        processes.map(Process::size).sum()
    };
    flood(&mut bench, 10, 8_000, false);
    // However often the table is gone through, never less than this stays.
    for batch in 1..100 {
        flood(&mut bench, 10_000 + batch * 100, 100, false);
        let kept = kept(&bench);
        let least = Limits::default().processes.bytes * 7 / 32;
        assert!(kept >= least - 100_000, "{kept}");
    }
}

#[test]
fn findings_that_close_join_and_come_back_are_counted() {
    const PAYLOAD: &str = r"C:\Users\u\AppData\Local\Temp\b\p.exe";
    let hidden = |change| EventKind::Autostart {
        change,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: "Net".into(),
            command: format!("powershell -w hidden -c {PAYLOAD}"),
            target: Some(WinPath::new(PAYLOAD)),
        },
        suspects: Vec::new(),
    };
    let mut bench = Bench::new();
    bench.send(hidden(Change::Added));
    bench.counted_right();
    // A day later it is closed, and its clues wait in the entry.
    bench.at += 2 * 24 * 60 * 60 * 1_000;
    bench.start(1, None, TOOL, "");
    bench.start(2, None, TOOL, "");
    assert!(bench.engine.groups.is_empty());
    bench.counted_right();
    // The file it starts runs and gets a clue of its own: they come back.
    let mut signed = facts(PAYLOAD);
    if let EventKind::FileFacts { facts } = &mut signed {
        facts.signature = Some(Signature::Trusted {
            signer: "Example".into(),
        });
    }
    bench.send(signed);
    bench.start(3, None, PAYLOAD, "");
    bench.send(known_malware(PAYLOAD));
    let clues = bench
        .engine
        .groups
        .values()
        .map(|group| group.entries.len());
    assert_eq!(clues.collect::<Vec<_>>(), [2]);
    bench.counted_right();
    // Closed again, and then removed: what waited is dropped.
    bench.at += 2 * 24 * 60 * 60 * 1_000;
    bench.start(8, None, TOOL, "");
    bench.start(9, None, TOOL, "");
    bench.send(hidden(Change::Removed));
    bench.counted_right();
    // Two programs of a parent not seen yet, then the parent: one finding instead of two.
    for pid in [5, 6] {
        let image = format!(r"C:\Users\u\AppData\Local\Temp\{pid}\c.exe");
        bench.send(facts(&image));
        bench.start(pid, Some(4), &image, "");
    }
    assert_eq!(bench.engine.groups.len(), 2);
    bench.start(4, None, TOOL, "");
    assert_eq!(bench.engine.groups.len(), 1);
    bench.counted_right();
}

#[test]
fn a_flood_of_long_texts_pushes_out_itself() {
    let mut limits = Limits::default();
    limits.files.bytes = MB;
    limits.autostarts.bytes = MB;
    let mut bench = Bench::with(limits);
    let short = r"C:\Program Files\App\app.dll";
    bench.send(facts(short));
    bench.send(autostart(1_000_000, Change::Added, "app.exe".into()));
    bench.at += 3 * 60_000;
    for index in 0..200 {
        bench.send(facts(&format!(r"C:\{index}\{}", "y".repeat(10_000))));
        bench.send(autostart(index, Change::Added, "z".repeat(10_000)));
    }
    assert!(bench.engine.memory.files.bytes <= MB);
    assert!(bench.engine.memory.autostarts.bytes <= MB);
    assert!(bench.engine.files.contains_key(&WinPath::new(short)));
    assert!(
        bench
            .engine
            .autostarts
            .values()
            .any(|known| known.entry.name == "n1000000")
    );
    bench.counted_right();
}

#[test]
fn findings_over_the_limit_close_and_let_their_settings_go() {
    let mut bench = Bench::new();
    // Each exclusion of a folder is a finding with its whole text.
    for index in 0..1_000 {
        bench.send(exclusion(format!(r"C:\{index}\{}", "w".repeat(20_000))));
    }
    assert!(bench.engine.memory.findings.bytes <= Limits::default().findings.bytes);
    // Those of open findings stay, and are no more than the findings hold.
    let most = Limits::default().settings.bytes / 2 + Limits::default().findings.bytes;
    assert!(bench.engine.memory.settings.bytes <= most);
    assert!(
        bench.engine.groups.len() > 100,
        "no more closed than needed"
    );
    bench.counted_right();
}

#[test]
fn places_in_the_large_tables_stay_small() {
    // A table that has held twenty thousand records has 65,536 places, used or not: eight bytes
    // more in a place are half a megabyte.
    assert!(size_of::<(ProcessKey, Process)>() <= 200);
    assert!(size_of::<(WinPath, FileRecord)>() <= 72);
}

#[test]
fn processes_share_the_facts_of_their_file() {
    let mut bench = Bench::new();
    let shared = |bench: &Bench, pid: u32| {
        let of_process = bench.engine.processes[&key(pid)].facts.as_ref();
        let of_file = bench.engine.files[&WinPath::new(TOOL)].facts.as_ref();
        std::sync::Arc::ptr_eq(of_process.expect("read"), of_file.expect("read"))
    };
    // Read after the start of one, before that of the other, and again with more to say.
    bench.start(1, None, TOOL, "");
    bench.send(facts(TOOL));
    bench.start(2, None, TOOL, "");
    assert!(shared(&bench, 1) && shared(&bench, 2));
    let mut more = facts(TOOL);
    if let EventKind::FileFacts { facts } = &mut more {
        facts.hidden = Some(true);
    }
    bench.send(more);
    assert!(shared(&bench, 1) && shared(&bench, 2));
    // Read again with something else to say: the process knows both.
    let mut less = facts(TOOL);
    if let EventKind::FileFacts { facts } = &mut less {
        facts.from_internet = Some(true);
    }
    bench.send(less);
    assert!(!shared(&bench, 1));
    let known = bench.engine.processes[&key(1)].facts.as_ref();
    let known = known.expect("read");
    assert_eq!(
        (known.hidden, known.from_internet),
        (Some(true), Some(true))
    );
    // Another content is that of the file, and not of what was started before it.
    bench.at += 5 * 60_000;
    let mut other = facts(TOOL);
    if let EventKind::FileFacts { facts } = &mut other {
        facts.sha256 = Some(Sha256([2; 32]));
    }
    bench.send(other);
    assert!(!shared(&bench, 1));
    let started = bench.engine.processes[&key(1)]
        .facts
        .as_ref()
        .expect("read");
    assert_eq!(started.sha256, Some(Sha256([1; 32])));
    assert_eq!(started.hidden, Some(true));
    bench.counted_right();
}

#[test]
fn what_is_outside_a_record_is_counted_with_it() {
    let mut bench = Bench::new();
    bench.start(1, None, TOOL, "");
    let before = bench.engine.memory.processes.bytes;
    bench.send(facts(TOOL));
    let facts = size_of::<FileFacts>() + TOOL.len();
    assert!(bench.engine.memory.processes.bytes >= before + facts);
    let before = bench.engine.memory.files.bytes;
    assert!(before >= facts);
    bench.send(known_malware(TOOL));
    let analysis = size_of::<FileAnalysis>() + TOOL.len();
    assert!(bench.engine.memory.files.bytes >= before + analysis);
    let before = bench.engine.memory.files.bytes;
    let mut bad = known_malware(TOOL);
    if let EventKind::FileAnalysis { analysis } = &mut bad {
        analysis.sha256 = Some(Sha256([1; 32]));
    }
    bench.send(bad);
    assert!(bench.engine.memory.files.bytes >= before + facts);
}

#[test]
fn a_file_replaced_before_a_start_is_judged_again() {
    let mut bench = Bench::new();
    let mut signed = facts(SUSPECT);
    if let EventKind::FileFacts { facts } = &mut signed {
        facts.signature = Some(Signature::Microsoft);
        facts.sha256 = Some(Sha256([2; 32]));
    }
    bench.send(signed);
    bench.start(1, None, SUSPECT, "");
    assert!(bench.engine.groups.is_empty());
    assert_eq!(bench.send(facts(SUSPECT)).len(), 1);
}

/// Malware that a value starts: its content was found bad, and then nobody can read it.
struct Hidden {
    bench: Bench,
    /// Where it is, when the value starts it through a link between folders.
    real: Option<WinPath>,
}

impl Hidden {
    fn new(link: bool) -> Self {
        let real = link.then(|| WinPath::new(r"C:\Users\u\Other\s.exe"));
        let bench = Bench::new();
        let mut hidden = Self { bench, real };
        hidden.reads(Some(1), Some(Signature::Unsigned));
        let mut value = autostart(1, Change::Added, SUSPECT.into());
        if let EventKind::Autostart { entry, .. } = &mut value {
            entry.target = Some(WinPath::new(SUSPECT));
        }
        hidden.bench.send(value);
        hidden
    }

    /// The file is read: `content` is `None` when it is there and cannot be.
    fn reads(&mut self, content: Option<u8>, signature: Option<Signature>) -> Option<Finding> {
        let mut read = facts(SUSPECT);
        if let EventKind::FileFacts { facts } = &mut read {
            facts.sha256 = content.map(|content| Sha256([content; 32]));
            facts.unexamined = content
                .is_none()
                .then_some(tripwarden_core::Unexamined::Held);
            facts.real_path = self
                .real
                .clone()
                .filter(|_| content.is_some())
                .map(Box::new);
            facts.signature = signature;
        }
        self.bench.send(read).pop()
    }

    fn found_bad(&mut self, yara: bool) -> Option<Finding> {
        let mut bad = known_malware(SUSPECT);
        if let EventKind::FileAnalysis { analysis } = &mut bad {
            analysis.sha256 = Some(Sha256([1; 32]));
            if yara {
                analysis.known = None;
                let found = tripwarden_core::YaraMatch {
                    rule: "Demo".into(),
                    weight: tripwarden_core::Weight::Medium,
                    author: None,
                };
                analysis.outcome = AnalysisOutcome::Completed { yara: vec![found] };
            }
        }
        self.bench.send(bad).pop()
    }

    /// What the only finding would put in quarantine.
    fn quarantines(&self) -> Vec<(String, Sha256)> {
        let engine = &self.bench.engine;
        let [id] = engine.groups.keys().collect::<Vec<_>>()[..] else {
            panic!("one finding");
        };
        let actions = engine.finding(*id).expect("open").actions;
        actions
            .into_iter()
            .filter_map(|action| match action {
                tripwarden_core::Action::Quarantine { path, sha256 } => Some((path.text, sha256)),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn malware_that_cannot_be_read_any_more_can_still_be_put_in_quarantine() {
    for link in [false, true] {
        for yara in [false, true] {
            for starts in [false, true] {
                let mut hidden = Hidden::new(link);
                hidden.found_bad(yara);
                let real = if link {
                    r"C:\Users\u\Other\s.exe"
                } else {
                    SUSPECT
                };
                let content = Sha256([1; 32]);
                assert_eq!(hidden.quarantines(), [(real.to_owned(), content)]);
                hidden.bench.at += 5 * 60_000;
                if starts {
                    hidden.bench.start(2, None, SUSPECT, "");
                }
                hidden.reads(None, None);
                let case = format!("{link} {yara} {starts}");
                assert_eq!(hidden.quarantines(), [(real.to_owned(), content)], "{case}");
                hidden.bench.counted_right();
            }
        }
    }
}

#[test]
fn only_what_was_found_bad_and_is_still_there_is_put_in_quarantine_unread() {
    // Never found bad: nothing says what is in it.
    let mut hidden = Hidden::new(false);
    hidden.reads(None, None);
    assert!(hidden.quarantines().is_empty());
    // Gone.
    let mut hidden = Hidden::new(false);
    hidden.found_bad(false);
    let mut gone = facts(SUSPECT);
    if let EventKind::FileFacts { facts } = &mut gone {
        facts.sha256 = None;
        facts.signature = None;
    }
    hidden.bench.send(gone);
    assert!(hidden.quarantines().is_empty());
    // Of Microsoft, or nobody knew whether it was.
    for signature in [Some(Signature::Microsoft), None] {
        let mut hidden = Hidden::new(false);
        hidden.reads(Some(1), signature);
        hidden.found_bad(false);
        hidden.reads(None, None);
        assert!(hidden.quarantines().is_empty());
    }
    // The user does not want to hear about what was found in it.
    let mut hidden = Hidden::new(false);
    let ignored = tripwarden_core::IgnoreEntry {
        rule: tripwarden_core::RuleId::KnownMalware,
        scope: tripwarden_core::IgnoreScope::File {
            path: WinPath::new(SUSPECT),
            sha256: Sha256([1; 32]),
        },
    };
    hidden.bench.engine.set_ignored(vec![ignored]);
    hidden.found_bad(false);
    hidden.reads(None, None);
    assert!(hidden.quarantines().is_empty());
    // Another content was read last, before what was found bad was told.
    let mut hidden = Hidden::new(false);
    hidden.reads(Some(2), Some(Signature::Unsigned));
    hidden.found_bad(false);
    hidden.reads(None, None);
    assert!(hidden.quarantines().is_empty());
    // Known to be unsigned only after it was found bad.
    hidden.reads(Some(1), Some(Signature::Unsigned));
    hidden.reads(None, None);
    assert_eq!(
        hidden.quarantines(),
        [(SUSPECT.to_owned(), Sha256([1; 32]))]
    );
    // Read with another content: that is what counts, and when it is hidden again nobody knows.
    hidden.reads(Some(3), Some(Signature::Unsigned));
    assert_eq!(
        hidden.quarantines(),
        [(SUSPECT.to_owned(), Sha256([3; 32]))]
    );
    hidden.reads(None, None);
    assert!(hidden.quarantines().is_empty());
}

/// What the finding shows of the file, for each program that runs it and by itself.
fn shown(hidden: &Hidden) -> Vec<FileFacts> {
    let engine = &hidden.bench.engine;
    let id = *engine.groups.keys().next().expect("a finding");
    let finding = engine.finding(id).expect("open");
    finding
        .facts()
        .filter(|facts| facts.path == WinPath::new(SUSPECT))
        .cloned()
        .collect()
}

#[test]
fn what_was_read_before_is_told_from_what_is_read_now() {
    use tripwarden_core::Unexamined;
    let read_before = |facts: &FileFacts| {
        (facts.sha256, facts.unexamined, facts.unreadable_now())
            == (
                Some(Sha256([1; 32])),
                Some(Unexamined::Held),
                Some(Unexamined::Held),
            )
    };
    for link in [false, true] {
        for (before, after) in [(false, false), (true, false), (false, true), (true, true)] {
            let case = format!("{link} {before} {after}");
            let mut hidden = Hidden::new(link);
            if before {
                hidden.bench.start(1, None, SUSPECT, "");
            }
            hidden.found_bad(false);
            assert!(
                shown(&hidden)
                    .iter()
                    .all(|facts| facts.unexamined.is_none())
            );
            hidden.bench.at += 5 * 60_000;
            let told = hidden.reads(None, None);
            assert!(told.is_some(), "{case}");
            if after {
                hidden.bench.start(2, None, SUSPECT, "");
            }
            let facts = shown(&hidden);
            assert!(
                !facts.is_empty() && facts.iter().all(read_before),
                "{case}: {facts:?}"
            );
            // The same again is nothing new.
            assert!(hidden.reads(None, None).is_none(), "{case}");
            // It can be read again.
            hidden.reads(Some(1), Some(Signature::Unsigned));
            let facts = shown(&hidden);
            let first = &facts[0];
            assert_eq!(
                (first.sha256, first.unexamined),
                (Some(Sha256([1; 32])), None),
                "{case}"
            );
            hidden.bench.counted_right();
        }
    }
}

impl Hidden {
    fn gone(&mut self) -> Option<Finding> {
        let mut gone = facts(SUSPECT);
        if let EventKind::FileFacts { facts } = &mut gone {
            facts.sha256 = None;
            facts.signature = None;
        }
        self.bench.send(gone).pop()
    }

    /// Looked for twice, minutes apart, and not there.
    fn gone_for_good(&mut self) {
        self.gone();
        self.bench.at += 5 * MINUTES;
        self.gone();
    }

    fn ends(&self) -> Vec<u32> {
        let engine = &self.bench.engine;
        let id = *engine.groups.keys().next().expect("a finding");
        let actions = engine.finding(id).expect("open").actions;
        actions
            .iter()
            .filter_map(|action| match action {
                tripwarden_core::Action::TerminateProcess(key) => Some(key.pid),
                _ => None,
            })
            .collect()
    }

    fn level(&self) -> tripwarden_core::Level {
        let engine = &self.bench.engine;
        let id = *engine.groups.keys().next().expect("a finding");
        engine.finding(id).expect("open").level
    }
}

#[test]
fn a_file_that_was_hidden_and_then_deleted_is_not_put_in_quarantine() {
    for link in [false, true] {
        for (before, after, hides) in [
            (true, false, true),
            (false, true, true),
            (true, true, true),
            (true, false, false),
            (false, false, true),
        ] {
            let case = format!("{link} {before} {after} {hides}");
            let mut hidden = Hidden::new(link);
            let mut running = Vec::new();
            if before {
                hidden.bench.start(1, None, SUSPECT, "");
                running.push(1);
            }
            hidden.found_bad(false);
            hidden.bench.at += 60_000;
            if hides {
                hidden.reads(None, None);
            }
            if after {
                hidden.bench.start(2, None, SUSPECT, "");
                running.push(2);
            }
            assert_eq!(hidden.quarantines().len(), 1, "{case}");
            if running.is_empty() {
                // Nothing runs that could have put it away for a moment.
                hidden.gone();
            } else {
                hidden.gone_for_good();
            }
            let content = Sha256([1; 32]);
            let real = if link {
                r"C:\Users\u\Other\s.exe"
            } else {
                SUSPECT
            };
            if link && !running.is_empty() {
                // Whoever made the link can take it away: the file stays where it is.
                assert_eq!(hidden.quarantines(), [(real.to_owned(), content)], "{case}");
            } else {
                assert!(hidden.quarantines().is_empty(), "{case}");
            }
            assert_eq!(hidden.ends(), running, "{case}");
            assert_eq!(hidden.level(), tripwarden_core::Level::High, "{case}");
            assert!(
                shown(&hidden)
                    .iter()
                    .all(|facts| facts.unreadable_now().is_none()),
                "{case}"
            );
            if hides && !link {
                // Nobody read what ran, and nothing is left to be compared with it.
                assert!(
                    shown(&hidden).iter().all(|facts| facts.sha256.is_none()),
                    "{case}"
                );
            }
            assert_eq!(hidden.bench.engine.groups.len(), 1, "{case}");
            hidden.bench.counted_right();
            // There again, with the same content.
            hidden.reads(Some(1), Some(Signature::Unsigned));
            assert_eq!(hidden.quarantines(), [(real.to_owned(), content)], "{case}");
        }
    }
}

#[test]
fn a_finding_about_a_program_is_told_what_becomes_of_its_file() {
    use tripwarden_core::Unexamined;
    const FALSE: &str = r"C:\Users\u\AppData\Local\Temp\a\svchost.exe";
    let read = |content: Option<u8>, unexamined| {
        let mut read = facts(FALSE);
        if let EventKind::FileFacts { facts } = &mut read {
            facts.sha256 = content.map(|content| Sha256([content; 32]));
            facts.signature = content.map(|_| Signature::Unsigned);
            facts.unexamined = unexamined;
        }
        read
    };
    let offered = |finding: &Finding| {
        let actions = finding.actions.iter();
        actions
            .map(|action| matches!(action, tripwarden_core::Action::Quarantine { .. }))
            .collect::<Vec<_>>()
    };
    let mut bench = Bench::new();
    bench.send(read(Some(1), None));
    bench.start(1, None, FALSE, "");
    let id = *bench.engine.groups.keys().next().expect("a finding");
    let finding = bench.engine.finding(id).expect("open");
    assert!(
        finding
            .clues
            .iter()
            .all(|clue| matches!(clue.subject, Subject::Process(_)))
    );
    assert_eq!(offered(&finding), [false, true]);

    bench.at += 5 * 60_000;
    let hidden = bench.send(read(None, Some(Unexamined::Held))).pop();
    let hidden = hidden.expect("told that it cannot be read");
    assert!(
        hidden
            .facts()
            .all(|facts| facts.unreadable_now() == Some(Unexamined::Held))
    );
    assert_eq!(offered(&hidden), [false, true]);

    // It is read again, all but its signature: what is shown is not only from before.
    let mut half = read(Some(1), Some(Unexamined::Unreadable));
    if let EventKind::FileFacts { facts } = &mut half {
        facts.signature = None;
    }
    let half = bench.send(half).pop().expect("told that it is read");
    assert!(half.facts().all(|facts| facts.unreadable_now().is_none()));
    bench.send(read(None, Some(Unexamined::Held)));

    bench.send(read(None, None));
    bench.at += 5 * MINUTES;
    let gone = bench
        .send(read(None, None))
        .pop()
        .expect("told that it is gone");
    assert_eq!((gone.id, gone.level), (hidden.id, hidden.level));
    assert_eq!(offered(&gone), [false]);
    assert!(bench.send(read(None, None)).is_empty());

    // Another content in its place is not what ran, and the same one is.
    bench.send(read(Some(2), None));
    let finding = bench.engine.finding(id).expect("open");
    assert_eq!(offered(&finding), [false]);
    let back = bench
        .send(read(Some(1), None))
        .pop()
        .expect("told that it is back");
    assert_eq!(offered(&back), [false, true]);
    bench.counted_right();
}

/// Malware with a program running that could not be read any more, and then was deleted. With
/// when it could not be read, and what was put in quarantine until then.
fn deleted(link: bool) -> (Hidden, i64, (String, Sha256)) {
    let mut hidden = Hidden::new(link);
    hidden.bench.start(1, None, SUSPECT, "");
    hidden.found_bad(false);
    hidden.bench.at += 60_000;
    hidden.reads(None, None);
    let before = hidden.bench.at;
    let bad = hidden.quarantines().pop().expect("offered");
    hidden.bench.at += 60_000;
    hidden.gone_for_good();
    hidden.bench.at += 60_000;
    (hidden, before, bad)
}

fn still_open_and_running(hidden: &Hidden) {
    assert_eq!(hidden.ends(), [1]);
    assert_eq!(hidden.level(), tripwarden_core::Level::High);
    assert_eq!(hidden.bench.engine.groups.len(), 1);
    hidden.bench.counted_right();
}

#[test]
fn another_file_in_the_place_of_deleted_malware_is_not_taken_for_it() {
    for link in [false, true] {
        let (mut hidden, _, bad) = deleted(link);
        hidden.reads(Some(2), Some(Signature::Unsigned));
        let offered = hidden.quarantines();
        assert!(!offered.contains(&bad), "{link}: {offered:?}");
        still_open_and_running(&hidden);
    }
}

#[test]
fn facts_of_before_a_deletion_that_come_after_it_close_nothing() {
    for link in [false, true] {
        for content in [None, Some(1)] {
            let (mut hidden, before, bad) = deleted(link);
            let now = std::mem::replace(&mut hidden.bench.at, before);
            hidden.reads(content, content.map(|_| Signature::Unsigned));
            // Nobody can tell that they are late: the action would find no file, and the next
            // reading says so.
            assert_eq!(hidden.quarantines(), [bad], "{link} {content:?}");
            still_open_and_running(&hidden);
            hidden.bench.at = now;
            hidden.gone_for_good();
            assert_eq!(hidden.quarantines().is_empty(), !link, "{link} {content:?}");
            still_open_and_running(&hidden);
        }
    }
}

#[test]
fn a_program_nobody_could_read_is_not_ended_for_what_was_found_in_another_file() {
    let mut hidden = Hidden::new(false);
    hidden.bench.start(1, None, SUSPECT, "");
    hidden.found_bad(false);
    let other = r"C:\Users\u\AppData\Local\Temp\b\big.exe";
    let mut large = facts(other);
    if let EventKind::FileFacts { facts } = &mut large {
        facts.sha256 = None;
        facts.signature = None;
        facts.unexamined = Some(tripwarden_core::Unexamined::TooLarge);
    }
    hidden.bench.send(large);
    hidden.bench.start(2, Some(1), other, "");
    assert_eq!(hidden.bench.engine.groups.len(), 1);
    assert_eq!(hidden.ends(), [1]);
}

const MINUTES: i64 = 60_000;

/// Malware with this many programs that run, and a file that was read.
fn running(link: bool, programs: u32) -> (Hidden, (String, Sha256)) {
    let mut hidden = Hidden::new(link);
    for pid in 1..=programs {
        hidden.bench.start(pid, None, SUSPECT, "");
    }
    hidden.found_bad(false);
    hidden.bench.at += 3 * MINUTES;
    let bad = hidden.quarantines().pop().expect("offered");
    (hidden, bad)
}

fn all_from_before(hidden: &Hidden) -> bool {
    let shown = shown(hidden);
    !shown.is_empty() && shown.iter().all(|facts| facts.unreadable_now().is_some())
}

#[test]
fn a_file_away_for_a_moment_keeps_its_quarantine_while_its_program_runs() {
    let (mut hidden, bad) = running(false, 1);
    for round in 0..3 {
        // The same finding says that its data are from before.
        assert!(hidden.gone().is_some(), "{round}");
        assert_eq!(hidden.quarantines(), std::slice::from_ref(&bad), "{round}");
        assert!(all_from_before(&hidden), "{round}");
        still_open_and_running(&hidden);
        // However often it is not there meanwhile, nothing more is told.
        for _ in 0..20 {
            hidden.bench.at += 10_000;
            assert!(hidden.gone().is_none(), "{round}");
        }
        assert_eq!(hidden.quarantines(), std::slice::from_ref(&bad), "{round}");
        // It is seen again: what is told is of now.
        assert!(hidden.reads(Some(1), Some(Signature::Unsigned)).is_some());
        assert_eq!(hidden.quarantines(), std::slice::from_ref(&bad), "{round}");
        assert!(!all_from_before(&hidden), "{round}");
        still_open_and_running(&hidden);
        // The next absence is a new one, however late it comes.
        hidden.bench.at += 4 * MINUTES;
    }
}

#[test]
fn a_file_still_away_some_minutes_later_loses_its_quarantine() {
    let (mut hidden, bad) = running(false, 1);
    hidden.gone();
    // Each event comes a moment after the last.
    hidden.bench.at += 5 * MINUTES - 2;
    assert!(hidden.gone().is_none());
    assert_eq!(hidden.quarantines(), std::slice::from_ref(&bad));
    hidden.bench.counted_right();
    assert!(hidden.gone().is_some());
    assert!(hidden.quarantines().is_empty());
    assert!(!all_from_before(&hidden));
    still_open_and_running(&hidden);
    // It comes back at once when the file does.
    hidden.reads(Some(1), Some(Signature::Unsigned));
    assert_eq!(hidden.quarantines(), [bad]);
    still_open_and_running(&hidden);
}

#[test]
fn a_file_that_is_away_when_its_last_program_ends_loses_its_quarantine_at_once() {
    let (mut hidden, bad) = running(false, 2);
    hidden.gone();
    hidden.bench.at += 1_000;
    hidden.bench.end(1);
    assert_eq!(hidden.quarantines(), [bad]);
    hidden.bench.end(2);
    assert!(hidden.quarantines().is_empty());
    assert!(!all_from_before(&hidden));
    hidden.bench.counted_right();
}

#[test]
fn a_clock_that_goes_back_does_not_take_a_quarantine_away() {
    let (mut hidden, bad) = running(false, 1);
    hidden.gone();
    hidden.bench.at -= 60 * MINUTES;
    assert!(hidden.gone().is_none());
    hidden.bench.at += 4 * MINUTES;
    hidden.gone();
    assert_eq!(hidden.quarantines(), [bad]);
    hidden.bench.at += MINUTES;
    hidden.gone();
    assert!(hidden.quarantines().is_empty());
}

#[test]
fn a_file_behind_a_link_that_is_away_keeps_its_quarantine_while_its_program_is_known() {
    let (mut hidden, bad) = running(true, 1);
    for _ in 0..3 {
        hidden.gone();
        assert_eq!(hidden.quarantines(), std::slice::from_ref(&bad));
        hidden.bench.at += 6 * MINUTES;
    }
    still_open_and_running(&hidden);
}

#[test]
fn the_end_of_a_program_is_not_a_second_look_at_its_file() {
    let (mut hidden, bad) = running(false, 2);
    hidden.gone();
    hidden.bench.at += 6 * MINUTES;
    hidden.bench.end(1);
    assert_eq!(hidden.quarantines(), [bad]);
}

#[test]
fn a_file_that_is_missing_takes_room_only_meanwhile() {
    let mut bench = Bench::new();
    bench.send(facts(SUSPECT));
    bench.start(1, None, SUSPECT, "");
    let bytes = bench.engine.memory.files.bytes;
    let mut gone = facts(SUSPECT);
    if let EventKind::FileFacts { facts } = &mut gone {
        facts.sha256 = None;
        facts.signature = None;
    }
    bench.send(gone);
    assert!(bench.engine.memory.files.bytes >= bytes + size_of::<crate::engine::Past>());
    bench.counted_right();
    bench.send(facts(SUSPECT));
    assert_eq!(bench.engine.memory.files.bytes, bytes);
    assert!(bench.engine.files[&WinPath::new(SUSPECT)].past.is_none());
    bench.counted_right();
}
