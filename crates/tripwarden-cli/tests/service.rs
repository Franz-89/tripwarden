//! The commands with the real service behind them, about a program that starts again and again.

mod common;

use std::cell::RefCell;
use std::collections::{BTreeSet, VecDeque};
use std::rc::Rc;
use std::time::Duration;

use serde_json::Value;
use tripwarden_actions::{Failure, System};
use tripwarden_cli::{Around, Exit, Link, LinkError, Parsed, parse, run};
use tripwarden_core::{
    Action, AutostartEntry, AutostartKind, Change, Event, EventKind, ExclusionKind, FileFacts,
    ProcessKey, Sha256, Signature, Timestamp, Unexamined, WinPath,
};
use tripwarden_protocol::{Caller, News, Request, Response, Setting};
use tripwarden_rules::SystemFolders;
use tripwarden_service::{Core, CoreConfig, Output, Reply};

const START: i64 = 1_800_000_000_000;
const TOOL: &str = r"C:\Users\user\AppData\Local\Temp\tool.exe";
const LINE: &str = "tool.exe --serve";

/// What the actions reach.
#[derive(Default)]
struct Pc {
    running: BTreeSet<ProcessKey>,
    ended: Vec<ProcessKey>,
    moved: Vec<Sha256>,
}

impl System for Pc {
    fn prepare(&mut self, _: &Action) -> Result<Option<Vec<u8>>, Failure> {
        Ok(None)
    }

    fn terminate(&mut self, process: &ProcessKey) -> Result<(), Failure> {
        if !self.running.remove(process) {
            return Err(Failure::AlreadyGone);
        }
        self.ended.push(*process);
        Ok(())
    }

    fn quarantine(&mut self, _: &WinPath, sha256: &Sha256) -> Result<(), Failure> {
        self.moved.push(*sha256);
        Ok(())
    }

    fn remove_autostart(&mut self, _: &AutostartEntry) -> Result<(), Failure> {
        Ok(())
    }

    fn remove_exclusion(&mut self, _: ExclusionKind, _: &str) -> Result<(), Failure> {
        Ok(())
    }

    fn enable_defender(&mut self) -> Result<(), Failure> {
        Ok(())
    }

    fn undo(&mut self, _: &[u8]) -> Result<(), Failure> {
        Ok(())
    }
}

/// The service, the PC it is on, and the time.
struct World {
    core: Core,
    pc: Pc,
    now: i64,
    pid: u32,
    /// What happens on the PC between two requests, in order.
    meanwhile: VecDeque<Vec<EventKind>>,
    dir: tempfile::TempDir,
}

#[derive(Clone)]
struct Service(Rc<RefCell<World>>);

impl World {
    fn time(&self) -> Timestamp {
        Timestamp(START + self.now)
    }

    fn see(&mut self, kind: EventKind) {
        self.now += 10;
        match &kind {
            EventKind::ProcessStarted { process, .. } => {
                self.pc.running.insert(*process);
            }
            EventKind::ProcessEnded { process } => {
                self.pc.running.remove(process);
            }
            _ => {}
        }
        let at = self.time();
        self.core.observe(&Event { at, kind }, at);
    }

    fn ask(&mut self, request: &Request) -> Response {
        self.ask_as(Caller::Administrator, request)
    }

    fn ask_as(&mut self, caller: Caller, request: &Request) -> Response {
        let now = self.time();
        let (reply, outputs) = self.core.handle(request, caller, now);
        let mut outputs = VecDeque::from(outputs);
        let mut answer = None;
        while let Some(output) = outputs.pop_front() {
            match output {
                Output::Job(job) => {
                    outputs.extend(self.core.job_done(job.run(&mut self.pc), now));
                }
                Output::Answer { response, .. } => answer = Some(response),
                _ => {}
            }
        }
        match reply {
            Reply::Now(response) => response,
            Reply::Later(_) => answer.expect("the last job answers"),
        }
    }
}

impl Link for Service {
    fn ask(&mut self, request: Request) -> Result<Response, LinkError> {
        let mut world = self.0.borrow_mut();
        let answer = world.ask(&request);
        for kind in world.meanwhile.pop_front().unwrap_or_default() {
            world.see(kind);
        }
        Ok(answer)
    }

    fn news(&mut self, _: Duration) -> Result<Option<News>, LinkError> {
        Ok(None)
    }
}

fn facts(content: u8) -> EventKind {
    EventKind::FileFacts {
        facts: FileFacts {
            path: WinPath::new(TOOL),
            real_path: None,
            sha256: Some(Sha256([content; 32])),
            signature: Some(Signature::Unsigned),
            from_internet: None,
            hidden: None,
            unexamined: None,
        },
    }
}

fn autostart(name: &str) -> EventKind {
    EventKind::Autostart {
        change: Change::Added,
        entry: AutostartEntry {
            kind: AutostartKind::RunKey,
            location: r"HKCU\Run".into(),
            name: name.into(),
            command: TOOL.into(),
            target: Some(WinPath::new(TOOL)),
        },
        suspects: Vec::new(),
    }
}

impl Service {
    /// A PC where an unsigned program starts with Windows, and has started.
    fn infected() -> Self {
        Self::with(&[facts(1), autostart("Tool")])
    }

    /// A PC where these things were seen, and then the program started.
    fn with(events: &[EventKind]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = CoreConfig {
            dir: dir.path().to_owned(),
            folders: SystemFolders::default(),
            separators: Vec::new(),
        };
        let (core, _) = Core::open(config, Timestamp(START)).unwrap();
        let mut world = World {
            core,
            pc: Pc::default(),
            now: 0,
            pid: 100,
            meanwhile: VecDeque::new(),
            dir,
        };
        let allow = Request::ChangeSetting(Setting::ObserveOnly(false));
        assert_eq!(world.ask(&allow), Response::Done);
        let service = Self(Rc::new(RefCell::new(world)));
        for kind in events {
            service.see(kind.clone());
        }
        service.start(LINE);
        service
    }

    fn see(&self, kind: EventKind) {
        self.0.borrow_mut().see(kind);
    }

    /// The program starts with this line; returns the process.
    fn start(&self, line: &str) -> ProcessKey {
        let (process, kind) = self.starting(line);
        self.see(kind);
        process
    }

    fn starting(&self, line: &str) -> (ProcessKey, EventKind) {
        let mut world = self.0.borrow_mut();
        world.pid += 1;
        let process = ProcessKey {
            pid: world.pid,
            started: Timestamp(START + i64::from(world.pid)),
        };
        let kind = EventKind::ProcessStarted {
            process,
            parent: Some(ProcessKey {
                pid: 4,
                started: Timestamp(START),
            }),
            image: Some(WinPath::new(TOOL)),
            command_line: Some(line.into()),
        };
        (process, kind)
    }

    /// The process that runs ends, and another begins.
    fn restart(&self, line: &str) -> ProcessKey {
        self.end();
        self.start(line)
    }

    /// Time passes, and the service is told so every second.
    fn rest(&self, milliseconds: i64) {
        let mut world = self.0.borrow_mut();
        for _ in 0..milliseconds / 1_000 {
            world.now += 1_000;
            let now = world.time();
            world.core.tick(now);
        }
    }

    /// The service is stopped and started.
    fn restarted(&self) {
        let mut world = self.0.borrow_mut();
        world.now += 1_000;
        let now = world.time();
        let config = |world: &World| CoreConfig {
            dir: world.dir.path().to_owned(),
            folders: SystemFolders::default(),
            separators: Vec::new(),
        };
        let elsewhere = tempfile::tempdir().unwrap();
        let other = CoreConfig {
            dir: elsewhere.path().to_owned(),
            ..config(&world)
        };
        let (other, _) = Core::open(other, now).unwrap();
        assert!(std::mem::replace(&mut world.core, other).close(now));
        world.core = Core::open(config(&world), now).unwrap().0;
    }

    fn end(&self) {
        let running = self.0.borrow().pc.running.clone();
        for process in running {
            self.see(EventKind::ProcessEnded { process });
        }
    }

    fn ran(&self, line: &str) -> (Value, Exit) {
        let args = common::args(&format!("{line} --json"));
        let Ok(Parsed::Run(invocation)) = parse(&args) else {
            panic!("{line}");
        };
        let (clock, tree) = (common::FakeClock::default(), common::FakeTree::default());
        let around = Around {
            elevated: true,
            clock: &clock,
            interrupted: &|| false,
            tree: &tree,
        };
        let mut out = Vec::new();
        let link = self.clone();
        let exit = run(&invocation, || Ok(link.clone()), &around, &mut out);
        let exit = exit.expect("a command of the library").unwrap();
        (serde_json::from_slice(&out).unwrap(), exit)
    }

    /// The finding as `show` gives it.
    fn show(&self) -> Value {
        self.ran("show 1").0["data"].clone()
    }
}

/// The number of the first item of a list with this value.
fn number(items: &Value, key: &str, value: &str) -> u64 {
    let items = items.as_array().unwrap();
    let item = items.iter().find(|item| item[key] == value);
    item.unwrap_or_else(|| panic!("no {value}: {items:?}"))["number"]
        .as_u64()
        .unwrap()
}

/// What somebody decides after `show`, with the number they saw.
fn command(name: &str, shown: &Value) -> String {
    let revision = shown["revision"].as_u64().unwrap();
    let end = |shown: &Value| number(&shown["actions"], "type", "terminate_process");
    let clue = |shown: &Value| number(&shown["clues"], "rule", "unsigned-unusual-folder");
    match name {
        "act" => format!("act 1 {} --yes --revision {revision}", end(shown)),
        "act all" => format!("act 1 --all --yes --revision {revision}"),
        "dismiss" => format!("dismiss 1 --yes --revision {revision}"),
        "ignore" => format!("ignore 1 {} --yes --revision {revision}", clue(shown)),
        other => panic!("{other}"),
    }
}

const COMMANDS: [&str; 4] = ["act", "act all", "dismiss", "ignore"];

impl Service {
    fn ended(&self) -> Vec<ProcessKey> {
        self.0.borrow().pc.ended.clone()
    }

    /// Whether the command is refused because the finding is no longer what was shown.
    fn refuses(&self, line: &str) -> bool {
        let (said, exit) = self.ran(line);
        let refused = said["error"]["code"] == "changed";
        assert_eq!(refused, exit == Exit::Refused, "{line}: {said}");
        assert_eq!(!refused, exit == Exit::Done, "{line}: {said}");
        refused
    }
}

#[test]
fn a_program_that_keeps_starting_does_not_stop_who_uses_the_number_shown() {
    for name in COMMANDS {
        let service = Service::infected();
        for _ in 0..3 {
            service.restart(LINE);
        }
        let shown = service.show();
        // Long enough for a few versions to be saved, some with nothing that runs.
        for step in 0..12 {
            service.restart(LINE);
            if step % 3 == 0 {
                service.end();
                service.rest(61_000);
                service.start(LINE);
            }
        }
        let alive = service.restart(LINE);
        assert!(!service.refuses(&command(name, &shown)), "{name}");
        if name.starts_with("act") {
            assert_eq!(service.ended(), [alive], "{name}");
        }
    }
}

#[test]
fn the_process_that_is_ended_is_the_one_that_runs_when_the_action_is_asked() {
    let service = Service::infected();
    let shown = service.show();
    // It starts again also after the command has looked at the finding.
    service.restart(LINE);
    let running = *service.0.borrow().pc.running.first().unwrap();
    let (last, start) = service.starting(LINE);
    let end = EventKind::ProcessEnded { process: running };
    service.0.borrow_mut().meanwhile = [vec![end, start]].into();
    assert!(!service.refuses(&command("act", &shown)));
    assert_eq!(service.ended(), [last]);
}

#[test]
fn what_an_attacker_changes_between_two_versions_makes_the_number_old() {
    type Edit = fn(&Service);
    let changes: [(&str, Edit); 9] = [
        ("another command line", |service| {
            service.restart("tool.exe --serve --steal");
        }),
        ("a command line of which nothing is known", |service| {
            service.end();
            let (_, mut start) = service.starting(LINE);
            if let EventKind::ProcessStarted { command_line, .. } = &mut start {
                *command_line = None;
            }
            service.see(start);
        }),
        ("another line that is cut in the same way", |service| {
            service.restart(&long_line('b'));
        }),
        ("another program that starts it", |service| {
            service.end();
            let (_, mut start) = service.starting(LINE);
            if let EventKind::ProcessStarted { parent, .. } = &mut start {
                *parent = Some(ProcessKey {
                    pid: 5,
                    started: Timestamp(START),
                });
            }
            service.see(start);
        }),
        ("another content of the file", |service| {
            service.end();
            service.see(facts(2));
            service.start(LINE);
        }),
        ("a file that cannot be read any more", |service| {
            service.end();
            let mut read = facts(1);
            if let EventKind::FileFacts { facts } = &mut read {
                facts.sha256 = None;
                facts.signature = None;
                facts.unexamined = Some(Unexamined::Held);
            }
            service.see(read);
            service.start(LINE);
        }),
        ("another entry that starts with Windows", |service| {
            service.see(autostart("Other"));
        }),
        ("another entry in the place of the first", |service| {
            let mut entry = autostart("Tool");
            if let EventKind::Autostart { entry, .. } = &mut entry {
                entry.command = format!("{TOOL} --again");
            }
            service.see(entry);
        }),
        ("two that run at the same time", |service| {
            service.start("tool.exe --other");
        }),
    ];
    for (what, change) in changes {
        for name in COMMANDS {
            let service = Service::infected();
            if what.contains("cut") {
                service.restart(&long_line('a'));
            }
            let shown = service.show();
            change(&service);
            assert!(service.refuses(&command(name, &shown)), "{what}: {name}");
            assert_eq!(service.ended(), [], "{what}: {name}");
            assert!(service.0.borrow().pc.moved.is_empty(), "{what}: {name}");
            // Read again, it can be decided about.
            let shown = service.show();
            assert!(!service.refuses(&command("dismiss", &shown)), "{what}");
        }
    }
}

/// Lines of which only the ends are kept, with another middle.
fn long_line(middle: char) -> String {
    let middle = middle.to_string().repeat(3_000);
    format!(
        "tool.exe {}{middle}{}",
        "x".repeat(2_000),
        "y".repeat(2_000)
    )
}

#[test]
fn numbers_of_actions_mean_nothing_when_their_list_has_changed() {
    // One more run of the very same program: there is one more action before the others.
    let service = Service::infected();
    let shown = service.show();
    service.start(LINE);
    for name in ["act", "act all"] {
        assert!(service.refuses(&command(name, &shown)), "{name}");
    }
    assert_eq!(service.ended(), []);
    // What is said is the same: nothing new was found, and nothing else is hidden.
    assert!(!service.refuses(&command("dismiss", &shown)));

    // None that runs: the first action would be another one.
    let service = Service::infected();
    let shown = service.show();
    service.end();
    service.rest(61_000);
    assert!(service.refuses(&command("act", &shown)));
    assert!(service.0.borrow().pc.moved.is_empty());
    assert!(!service.refuses(&command("ignore", &shown)));
}

#[test]
fn the_number_of_a_clue_must_mean_the_same_one() {
    let service = Service::infected();
    let running = *service.0.borrow().pc.running.first().unwrap();
    service.see(EventKind::DefenderExclusion {
        change: Change::Added,
        kind: ExclusionKind::Path,
        value: r"C:\Users\user\AppData\Local\Temp".into(),
        suspects: vec![running],
    });
    let shown = service.show();
    let rules: Vec<_> = shown["clues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|clue| clue["rule"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(rules.len(), 3, "{rules:?}");
    let ignore = |number: usize| {
        let revision = shown["revision"].as_u64().unwrap();
        format!("ignore 1 {number} --yes --revision {revision}")
    };
    // The entry is set again: its clue is now the last, and the others have another number.
    let again = |change| {
        let mut entry = autostart("Tool");
        if let EventKind::Autostart { change: of, .. } = &mut entry {
            *of = change;
        }
        entry
    };
    service.see(again(Change::Removed));
    service.rest(61_000);
    service.see(again(Change::Added));
    let now: Vec<_> = service.show()["clues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|clue| clue["rule"].as_str().unwrap().to_owned())
        .collect();
    for number in 1..=3 {
        let same = rules[number - 1] == now[number - 1];
        if !same {
            assert!(service.refuses(&ignore(number)), "{rules:?} {now:?}");
        }
    }
    assert_ne!(rules, now);
    assert_eq!(
        service.ran("ignored").0["data"]["items"],
        serde_json::json!([])
    );
}

#[test]
fn nothing_is_remembered_after_the_service_starts_again() {
    let service = Service::infected();
    let shown = service.show();
    service.restart(LINE);
    service.restarted();
    service.see(facts(1));
    service.start(LINE);
    let (said, exit) = service.ran(&command("dismiss", &shown));
    assert_eq!(
        (said["error"]["code"].as_str(), exit),
        (Some("changed"), Exit::Refused)
    );
}

#[test]
fn another_run_of_a_program_of_which_something_is_not_known_is_not_the_same() {
    let without_content = |service: &Service| {
        service.end();
        let mut unread = facts(1);
        if let EventKind::FileFacts { facts } = &mut unread {
            facts.sha256 = None;
            facts.signature = None;
            facts.unexamined = Some(Unexamined::Held);
        }
        service.see(unread);
        service.start(LINE);
    };
    let without_line = |service: &Service| {
        service.end();
        let (_, mut start) = service.starting(LINE);
        if let EventKind::ProcessStarted { command_line, .. } = &mut start {
            *command_line = None;
        }
        service.see(start);
    };
    for (what, start) in [
        ("content", &without_content as &dyn Fn(&Service)),
        ("line", &without_line),
    ] {
        let service = Service::infected();
        start(&service);
        let shown = service.show();
        start(&service);
        for name in ["dismiss", "ignore"] {
            assert!(service.refuses(&command(name, &shown)), "{what}: {name}");
        }
    }
}

#[test]
fn what_is_known_of_the_file_is_compared_also_when_no_action_names_it() {
    // Only information: nothing is proposed.
    let service = Service::with(&[facts(1)]);
    let shown = service.show();
    assert_eq!(shown["actions"], serde_json::json!([]));
    service.end();
    service.see(facts(2));
    service.start(LINE);
    assert!(service.refuses(&command("dismiss", &shown)));
}

#[test]
fn an_action_that_is_no_longer_offered_is_a_change() {
    let service = Service::infected();
    let shown = service.show();
    let mut gone = autostart("Tool");
    if let EventKind::Autostart { change, .. } = &mut gone {
        *change = Change::Removed;
    }
    service.see(gone);
    service.rest(61_000);
    for name in COMMANDS {
        assert!(service.refuses(&command(name, &shown)), "{name}");
    }
}

#[test]
fn findings_that_others_change_and_show_take_nothing_from_this_one() {
    let service = Service::infected();
    let shown = service.show();
    let entry = |number: u32| {
        let target = format!(r"C:\Users\user\AppData\Roaming\{number}\other.exe");
        let mut entry = autostart(&format!("Other{number}"));
        if let EventKind::Autostart { entry, .. } = &mut entry {
            entry.command.clone_from(&target);
            entry.target = Some(WinPath::new(target));
        }
        entry
    };
    for number in 0..300 {
        service.see(entry(number));
        if let EventKind::Autostart { entry, .. } = entry(number) {
            let mut read = facts(3);
            if let EventKind::FileFacts { facts } = &mut read {
                facts.path = entry.target.unwrap();
            }
            service.see(read);
        }
    }
    let listed = service.ran("findings").0;
    let ids: Vec<u64> = listed["data"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_u64().unwrap())
        .collect();
    assert!(ids.len() > 200, "{}", ids.len());
    for _ in 0..20 {
        for id in &ids {
            service.0.borrow_mut().ask(&Request::Finding { id: *id });
        }
    }
    service.restart(LINE);
    assert!(!service.refuses(&command("act", &shown)));
}

#[test]
fn a_revision_that_was_only_listed_is_not_one_that_was_read() {
    let service = Service::infected();
    let listed = service.ran("findings").0;
    let revision = listed["data"]["items"][0]["revision"].as_u64().unwrap();
    service.restart(LINE);
    let line = format!("dismiss 1 --yes --revision {revision}");
    assert!(service.refuses(&line));
}

#[test]
fn what_was_shown_of_a_finding_closed_since_is_forgotten() {
    let service = Service::infected();
    let shown = service.show();
    let line = command("dismiss", &shown);
    assert!(!service.refuses(&line));
    // The same program starts again, and the finding is open again.
    service.restart(LINE);
    service.rest(61_000);
    assert_eq!(service.show()["state"], "open");
    assert!(service.refuses(&line));
}

#[test]
fn what_others_read_makes_no_number_of_an_administrator_old() {
    let service = Service::infected();
    let shown = service.show();
    // Any program can ask for a finding, at every version of it.
    let read = |id| {
        let request = Request::Finding { id };
        let mut world = service.0.borrow_mut();
        world.ask_as(Caller::User, &request)
    };
    let mut revisions = std::collections::HashSet::new();
    for _ in 0..200 {
        service.restart(LINE);
        for id in 0..20 {
            if let Response::Finding(view) = read(id) {
                revisions.insert(view.revision);
            }
        }
    }
    assert!(revisions.len() >= 200, "{}", revisions.len());
    let alive = service.restart(LINE);
    assert!(!service.refuses(&command("act", &shown)));
    assert_eq!(service.ended(), [alive]);
}

#[test]
fn the_number_of_who_cannot_decide_is_only_good_while_it_is_the_last() {
    let service = Service::infected();
    let read = || {
        let mut world = service.0.borrow_mut();
        match world.ask_as(Caller::User, &Request::Finding { id: 1 }) {
            Response::Finding(view) => view.revision,
            other => panic!("{other:?}"),
        }
    };
    let line = |revision| format!("dismiss 1 --yes --revision {revision}");
    let old = read();
    service.restart(LINE);
    assert!(service.refuses(&line(old)));
    assert!(!service.refuses(&line(read())));
}
